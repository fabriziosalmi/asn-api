# Copyright by Fabrizio Salmi (fabrizio.salmi@gmail.com)

import os
import sys

import pytest

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../services/ingestor"))
)

from start_ingestion_stream import is_plausible_feed_network  # noqa: E402


@pytest.mark.parametrize(
    "value", ["0.0.0.0/0", "0.0.0.0/1", "10.0.0.0/7", "::/0", "not-a-network"]
)
def test_implausible_feed_entries_are_rejected(value):
    assert not is_plausible_feed_network(value)


@pytest.mark.parametrize("value", ["1.10.16.0/20", "5.0.0.0/8", "2a06:e480::/29"])
def test_ordinary_feed_entries_are_kept(value):
    assert is_plausible_feed_network(value)
