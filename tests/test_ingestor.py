# Copyright by Fabrizio Salmi (fabrizio.salmi@gmail.com)

import asyncio
import ipaddress
import os
import random
import sys
import threading
from unittest.mock import MagicMock, patch

import pytest
import requests

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../services/ingestor"))
)

from start_ingestion_stream import (  # noqa: E402
    DataIngestor,
    is_plausible_feed_network,
    networks_overlapping,
    routes_containing_hosts,
)


@pytest.mark.parametrize(
    "value", ["0.0.0.0/0", "0.0.0.0/1", "10.0.0.0/7", "::/0", "not-a-network"]
)
def test_implausible_feed_entries_are_rejected(value):
    assert not is_plausible_feed_network(value)


@pytest.mark.parametrize("value", ["1.10.16.0/20", "5.0.0.0/8", "2a06:e480::/29"])
def test_ordinary_feed_entries_are_kept(value):
    assert is_plausible_feed_network(value)


@pytest.mark.parametrize(
    "path, upstream",
    [
        ([3356, 64500], 3356),
        ([3356, 64500, 64500, 64500], 3356),  # origin prepends itself
        ([64500], 0),
        ([64500, 64500], 0),
    ],
)
def test_upstream_is_the_first_hop_that_is_not_the_origin(path, upstream):
    message = {"path": path, "announcements": [{"prefixes": ["203.0.113.0/24"]}]}
    events = DataIngestor._parse_ripe_message(None, message)
    assert [(e["asn"], e["upstream_as"]) for e in events] == [(64500, upstream)]


def test_a_listed_host_inside_a_prefix_is_found():
    """It used to match only when the host equalled the network address."""
    assert routes_containing_hosts({"203.0.113.77"}, ["203.0.113.0/24"]) == {
        "203.0.113.0/24"
    }


def test_a_listed_host_is_attributed_to_the_most_specific_route():
    routes = ["198.0.0.0/8", "198.51.0.0/16", "198.51.100.0/24"]
    assert routes_containing_hosts({"198.51.100.9"}, routes) == {"198.51.100.0/24"}


def test_unrelated_hosts_default_routes_and_junk_match_nothing():
    routes = ["0.0.0.0/0", "203.0.113.0/24", "garbage"]
    assert routes_containing_hosts({"192.0.2.1", "nonsense"}, routes) == set()


def test_ipv6_hosts_only_match_ipv6_routes():
    routes = ["203.0.113.0/24", "2001:db8::/32"]
    assert routes_containing_hosts({"2001:db8::1"}, routes) == {"2001:db8::/32"}


def _feed_response(url, timeout, cins_status=200, spamhaus_status=200):
    spamhaus = "spamhaus" in url
    response = MagicMock(status_code=spamhaus_status if spamhaus else cins_status)
    response.text = "198.51.100.0/24 ; SBL1" if spamhaus else "203.0.113.77"
    if response.status_code != 200:
        response.raise_for_status.side_effect = requests.HTTPError("refused")
    return response


def _run_threat_loop(
    routes, cins_status=200, spamhaus_status=200, sleeps=2, get=_feed_response
):
    """Run the loop until its `sleeps`-th wait; return the waits and the mocks."""
    ingestor = DataIngestor.__new__(DataIngestor)
    ingestor.running = True
    ingestor.celery_app = MagicMock()

    def _execute(query, params=None):
        return routes() if "FROM bgp_events" in query else None

    ingestor._ch_execute_sync = MagicMock(side_effect=_execute)

    statuses = {"cins_status": cins_status, "spamhaus_status": spamhaus_status}
    waits = []

    async def _sleep(seconds):
        waits.append(seconds)
        if len(waits) == sleeps:
            raise asyncio.CancelledError

    def _download(url, timeout):
        return get(url, timeout, **statuses)

    with (
        patch("start_ingestion_stream.asyncio.sleep", _sleep),
        patch(
            "start_ingestion_stream.requests.get", side_effect=_download
        ) as mocked_get,
    ):
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(ingestor.fetch_threat_intelligence())
    return waits, ingestor, mocked_get


def test_correlation_waits_for_routes_before_downloading_feeds():
    waits, _, get = _run_threat_loop(lambda: [])
    assert waits == [300, 300]  # warm-up, then retry, not six hours
    get.assert_not_called()


def test_store_error_is_retried_soon():
    def _down():
        raise ConnectionError("clickhouse down")

    waits, _, _ = _run_threat_loop(_down)
    assert waits == [300, 300]


def test_completed_correlation_flags_the_route_and_waits_six_hours():
    waits, ingestor, get = _run_threat_loop(lambda: [("203.0.113.0/24", 64500)])

    assert waits == [300, 21600]
    assert [c.args[0] for c in get.call_args_list] == [
        "https://www.spamhaus.org/drop/drop.txt",
        "https://cinsscore.com/list/ci-badguys.txt",
    ]
    ingestor.celery_app.send_task.assert_called_once_with(
        "tasks.calculate_asn_score", args=[64500]
    )


def test_refused_feeds_are_logged_and_retried_after_an_hour(caplog):
    waits, _, _ = _run_threat_loop(
        lambda: [("203.0.113.0/24", 64500)], cins_status=410, spamhaus_status=429
    )
    assert waits == [300, 3600]
    assert "threat_fetch_failed source=spamhaus" in caplog.text
    assert "threat_fetch_failed source=cins" in caplog.text


def test_network_overlap_agrees_with_comparing_every_pair():
    rng = random.Random(20261208)

    def _network(shortest, longest):
        address = f"10.{rng.randrange(4)}.{rng.randrange(256)}.{rng.randrange(256)}"
        length = rng.randint(shortest, longest)
        return str(ipaddress.ip_network(f"{address}/{length}", strict=False))

    for _ in range(50):
        listed = {_network(14, 30) for _ in range(rng.randrange(1, 40))}
        routes = [_network(12, 32) for _ in range(200)]
        expected = {
            route
            for route in routes
            if any(
                ipaddress.ip_network(bad).overlaps(ipaddress.ip_network(route))
                for bad in listed
            )
        }
        assert networks_overlapping(routes, listed) == expected


def test_network_overlap_keeps_ip_versions_apart():
    assert networks_overlapping(["203.0.113.0/24", "junk"], ["2001:db8::/32"]) == set()
    assert networks_overlapping(["2001:db8:1::/48"], ["2001:db8::/32"]) == {
        "2001:db8:1::/48"
    }
    assert networks_overlapping(["203.0.113.0/24"], []) == set()


def test_downloads_and_matching_run_off_the_event_loop():
    import start_ingestion_stream as module

    threads = {}

    def _recording(name, function):
        def _call(*args, **kwargs):
            threads[name] = threading.get_ident()
            return function(*args, **kwargs)

        return _call

    real_hosts = module.routes_containing_hosts
    real_overlap = module.networks_overlapping
    with (
        patch.object(
            module, "routes_containing_hosts", _recording("hosts", real_hosts)
        ),
        patch.object(
            module, "networks_overlapping", _recording("overlap", real_overlap)
        ),
    ):
        _run_threat_loop(
            lambda: [("203.0.113.0/24", 64500)],
            get=_recording("download", _feed_response),
        )

    loop_thread = threading.get_ident()  # asyncio.run used this thread
    assert set(threads) == {"download", "hosts", "overlap"}
    assert loop_thread not in threads.values()


def test_a_route_inside_a_listed_network_is_flagged_as_overlap():
    _, ingestor, _ = _run_threat_loop(lambda: [("198.51.100.128/25", 64501)])
    inserted = [
        c.args[1][0]["source"]
        for c in ingestor._ch_execute_sync.call_args_list
        if len(c.args) > 1
    ]
    assert inserted == ["Spamhaus (Overlap)"]
