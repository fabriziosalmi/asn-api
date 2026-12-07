# Copyright by Fabrizio Salmi (fabrizio.salmi@gmail.com)

import os
import sys

import pytest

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
