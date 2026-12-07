# Copyright by Fabrizio Salmi (fabrizio.salmi@gmail.com)

import asyncio
import os
import sys
from unittest.mock import MagicMock, patch

import pytest
import requests

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../services/ingestor"))
)

from start_ingestion_stream import (  # noqa: E402
    DataIngestor,
    is_plausible_feed_network,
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


def _run_threat_loop(routes, cins_status=200, spamhaus_status=200, sleeps=2):
    """Run the loop until its `sleeps`-th wait; return the waits and the mocks."""
    ingestor = DataIngestor.__new__(DataIngestor)
    ingestor.running = True
    ingestor.celery_app = MagicMock()

    def _execute(query, params=None):
        return routes() if "FROM bgp_events" in query else None

    ingestor._ch_execute_sync = MagicMock(side_effect=_execute)

    def _get(url, timeout):
        spamhaus = "spamhaus" in url
        response = MagicMock(status_code=spamhaus_status if spamhaus else cins_status)
        response.text = "198.51.100.0/24 ; SBL1" if spamhaus else "203.0.113.77"
        if response.status_code != 200:
            response.raise_for_status.side_effect = requests.HTTPError("refused")
        return response

    waits = []

    async def _sleep(seconds):
        waits.append(seconds)
        if len(waits) == sleeps:
            raise asyncio.CancelledError

    with (
        patch("start_ingestion_stream.asyncio.sleep", _sleep),
        patch("start_ingestion_stream.requests.get", side_effect=_get) as get,
    ):
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(ingestor.fetch_threat_intelligence())
    return waits, ingestor, get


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
