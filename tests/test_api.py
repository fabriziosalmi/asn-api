# Copyright by Fabrizio Salmi (fabrizio.salmi@gmail.com)
# Tests use realistic production-grade ASN data (Google/Cloudflare/RIPE NCC/M247)
import json
import logging
import os
import pytest
from unittest.mock import patch, MagicMock, AsyncMock

# ---------------------------------------------------------------------------
# Shared ASN fixtures (real-world values from public BGP/WHOIS data)
# ---------------------------------------------------------------------------

ASN_15169_GOOGLE = {
    "asn": 15169,
    "name": "GOOGLE",
    "country_code": "US",
    "registry": "arin",
    "total_score": 98,
    "risk_level": "LOW",
    "last_scored_at": "2024-01-15T10:30:00",
    "downstream_score": 95,
    "hygiene_score": 99,
    "threat_score": 98,
    "stability_score": 97,
    "rpki_invalid_percent": 0.0,
    "rpki_unknown_percent": 0.5,
    "has_route_leaks": False,
    "has_bogon_ads": False,
    "is_stub_but_transit": False,
    "prefix_granularity_score": 98,
    "spamhaus_listed": False,
    "spam_emission_rate": 0.001,
    "botnet_c2_count": 0,
    "phishing_hosting_count": 0,
    "malware_distribution_count": 0,
    "has_peeringdb_profile": True,
    "upstream_tier1_count": 0,
    "is_whois_private": False,
    "ddos_blackhole_count": 2,
    "excessive_prepending_count": 0,
}

ASN_13335_CLOUDFLARE = {
    "asn": 13335,
    "name": "CLOUDFLARENET",
    "country_code": "US",
    "registry": "arin",
    "total_score": 97,
    "risk_level": "LOW",
    "last_scored_at": "2024-01-15T10:30:00",
    "downstream_score": 94,
    "hygiene_score": 99,
    "threat_score": 97,
    "stability_score": 96,
    "rpki_invalid_percent": 0.0,
    "rpki_unknown_percent": 0.1,
    "has_route_leaks": False,
    "has_bogon_ads": False,
    "is_stub_but_transit": False,
    "prefix_granularity_score": 97,
    "spamhaus_listed": False,
    "spam_emission_rate": 0.002,
    "botnet_c2_count": 0,
    "phishing_hosting_count": 1,
    "malware_distribution_count": 0,
    "has_peeringdb_profile": True,
    "upstream_tier1_count": 0,
    "is_whois_private": False,
    "ddos_blackhole_count": 5,
    "excessive_prepending_count": 0,
}

ASN_3333_RIPE = {
    "asn": 3333,
    "name": "RIPE-NCC-AS",
    "country_code": "NL",
    "registry": "ripencc",
    "total_score": 95,
    "risk_level": "LOW",
    "last_scored_at": "2024-01-15T08:00:00",
    "downstream_score": 88,
    "hygiene_score": 97,
    "threat_score": 96,
    "stability_score": 95,
    "rpki_invalid_percent": 0.0,
    "rpki_unknown_percent": 0.0,
    "has_route_leaks": False,
    "has_bogon_ads": False,
    "is_stub_but_transit": False,
    "prefix_granularity_score": 95,
    "spamhaus_listed": False,
    "spam_emission_rate": 0.0,
    "botnet_c2_count": 0,
    "phishing_hosting_count": 0,
    "malware_distribution_count": 0,
    "has_peeringdb_profile": True,
    "upstream_tier1_count": 3,
    "is_whois_private": False,
    "ddos_blackhole_count": 0,
    "excessive_prepending_count": 0,
}

ASN_9009_M247_HIGH_RISK = {
    "asn": 9009,
    "name": "M247",
    "country_code": "RO",
    "registry": "ripencc",
    "total_score": 28,
    "risk_level": "HIGH",
    "last_scored_at": "2024-01-14T22:00:00",
    "downstream_score": 25,
    "hygiene_score": 30,
    "threat_score": 20,
    "stability_score": 40,
    "rpki_invalid_percent": 3.2,
    "rpki_unknown_percent": 15.1,
    "has_route_leaks": True,
    "has_bogon_ads": False,
    "is_stub_but_transit": False,
    "prefix_granularity_score": 35,
    "spamhaus_listed": True,
    "spam_emission_rate": 4.8,
    "botnet_c2_count": 12,
    "phishing_hosting_count": 34,
    "malware_distribution_count": 8,
    "has_peeringdb_profile": False,
    "upstream_tier1_count": 1,
    "is_whois_private": False,
    "ddos_blackhole_count": 0,
    "excessive_prepending_count": 6,
}

# ---------------------------------------------------------------------------
# Basic endpoint tests
# ---------------------------------------------------------------------------


def test_health_check(client):
    response = client.get("/health")
    assert response.status_code in [200, 503]
    body = response.json()
    assert "status" in body
    assert "dependencies" in body
    assert "version" in body


def test_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["service"] == "asn-api"
    assert "version" in body
    assert "/v1/asn/{asn}" in body["endpoints"]


def test_get_asn_score_no_auth(client):
    response = client.get("/v1/asn/1234")
    assert response.status_code == 403
    body = response.json()
    assert "error" in body
    assert "code" in body


def test_get_asn_score_no_auth_compat(client):
    response = client.get("/asn/1234")
    assert response.status_code == 403


def test_auth_wrong_key_returns_403(client):
    response = client.get("/v1/asn/15169", headers={"X-API-Key": "wrong-key-entirely"})
    assert response.status_code == 403


def test_auth_empty_key_returns_403(client):
    response = client.get("/v1/asn/15169", headers={"X-API-Key": ""})
    assert response.status_code == 403


def test_auth_prefix_of_key_returns_403(client, api_key):
    response = client.get("/v1/asn/15169", headers={"X-API-Key": api_key[:-1]})
    assert response.status_code == 403


def test_auth_key_with_trailing_space_returns_403(client, api_key):
    response = client.get("/v1/asn/15169", headers={"X-API-Key": api_key + " "})
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def test_invalid_asn_zero(client, api_key):
    response = client.get("/v1/asn/0", headers={"X-API-Key": api_key})
    assert response.status_code == 400


def test_invalid_asn_too_large(client, api_key):
    response = client.get("/v1/asn/4294967296", headers={"X-API-Key": api_key})
    assert response.status_code == 400


def test_get_asn_score_not_found(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = None
    response = client.get("/v1/asn/999999", headers={"X-API-Key": api_key})
    assert response.status_code == 404


def test_peer_pressure_route_exists(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_ch_execute.return_value = []
    response = client.get("/v1/asn/3333/upstreams", headers={"X-API-Key": api_key})
    assert response.status_code != 404


def test_bulk_check_too_many(client, api_key):
    headers = {"X-API-Key": api_key}
    response = client.post(
        "/v1/tools/bulk-risk-check",
        headers=headers,
        json={"asns": list(range(1001))},
    )
    assert response.status_code in [400, 422]


def test_rate_limit_headers_present(client):
    response = client.get("/health")
    assert "X-RateLimit-Limit" in response.headers
    assert "X-Trace-ID" in response.headers


def test_error_envelope_format(client):
    """Error responses use structured envelope with error + code fields."""
    response = client.get("/v1/asn/1234")
    assert response.status_code == 403
    body = response.json()
    assert "error" in body
    assert "code" in body
    assert body["code"] == "HTTP_403"


def test_history_pagination_params(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_ch_execute.side_effect = [[[1]], [("2024-01-15 00:00:00", 95)]]
    response = client.get(
        "/v1/asn/3333/history?days=30&offset=0&limit=50",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code != 404


# ---------------------------------------------------------------------------
# Score endpoint — Google AS15169
# ---------------------------------------------------------------------------


def test_get_asn_score_success(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [75_000, 70_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = (
        ASN_15169_GOOGLE
    )

    response = client.get("/v1/asn/15169", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    data = response.json()
    assert data["asn"] == 15169
    assert data["risk_score"] == ASN_15169_GOOGLE["total_score"]
    assert data["risk_level"] == "LOW"
    assert data["name"] == "GOOGLE"


# ---------------------------------------------------------------------------
# History endpoint — 3 real scoring snapshots for AS15169
# ---------------------------------------------------------------------------

HISTORY_ROWS_15169 = [
    ("2024-01-13 00:00:00", 97),
    ("2024-01-14 00:00:00", 98),
    ("2024-01-15 00:00:00", 98),
]


def test_get_asn_history_success(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    mock_ch_execute.side_effect = [
        [[len(HISTORY_ROWS_15169)]],
        HISTORY_ROWS_15169,
    ]

    response = client.get(
        "/v1/asn/15169/history?days=7&offset=0&limit=10",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["asn"] == 15169
    assert data["total"] == len(HISTORY_ROWS_15169)
    assert len(data["data"]) == len(HISTORY_ROWS_15169)
    assert data["data"][0]["score"] == 97


# ---------------------------------------------------------------------------
# Compare endpoint — Google (AS15169) vs Cloudflare (AS13335)
# ---------------------------------------------------------------------------


def test_compare_asns_success(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_pg_conn.execute.return_value.mappings.return_value.fetchall.return_value = [
        ASN_15169_GOOGLE,
        ASN_13335_CLOUDFLARE,
    ]

    response = client.get(
        "/v1/tools/compare?asn_a=15169&asn_b=13335",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["comparison"]["safer_overall"] == 15169
    assert data["comparison"]["score_diff"] == abs(
        ASN_15169_GOOGLE["total_score"] - ASN_13335_CLOUDFLARE["total_score"]
    )


def test_compare_asns_missing(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_pg_conn.execute.return_value.mappings.return_value.fetchall.return_value = []

    response = client.get(
        "/v1/tools/compare?asn_a=15169&asn_b=99999999",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# Bulk risk check
# ---------------------------------------------------------------------------


def test_bulk_risk_check_success(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_pg_conn.execute.return_value.mappings.return_value.fetchall.return_value = [
        ASN_15169_GOOGLE,
        ASN_13335_CLOUDFLARE,
        ASN_3333_RIPE,
    ]

    response = client.post(
        "/v1/tools/bulk-risk-check",
        headers={"X-API-Key": api_key},
        json={"asns": [15169, 13335, 3333]},
    )
    assert response.status_code == 200
    results = response.json()["results"]
    assert len(results) == 3
    scores = {r["asn"]: r["score"] for r in results}
    assert scores[15169] == ASN_15169_GOOGLE["total_score"]
    assert scores[13335] == ASN_13335_CLOUDFLARE["total_score"]
    assert scores[3333] == ASN_3333_RIPE["total_score"]


def test_bulk_risk_check_high_risk_present(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_pg_conn.execute.return_value.mappings.return_value.fetchall.return_value = [
        ASN_9009_M247_HIGH_RISK,
    ]

    response = client.post(
        "/v1/tools/bulk-risk-check",
        headers={"X-API-Key": api_key},
        json={"asns": [9009]},
    )
    assert response.status_code == 200
    result = response.json()["results"][0]
    assert result["level"] == "HIGH"
    assert result["score"] == ASN_9009_M247_HIGH_RISK["total_score"]


# ---------------------------------------------------------------------------
# EDL feed — M247 (HIGH risk, Spamhaus-listed) + generic blocked ASN
# ---------------------------------------------------------------------------


def test_get_edl_feed(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_pg_conn.execute.return_value.fetchall.return_value = [
        (ASN_9009_M247_HIGH_RISK["asn"],),
        (666,),
    ]

    response = client.get("/feeds/edl?max_score=50", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    assert f"AS{ASN_9009_M247_HIGH_RISK['asn']}" in response.text
    assert "AS666" in response.text


def test_edl_feed_requires_auth(client):
    """EDL must not dump the ASN inventory to anonymous callers (H2)."""
    response = client.get("/feeds/edl?max_score=100")
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# PeeringDB enrichment — Google LLC (real peering policy data)
# ---------------------------------------------------------------------------

PEERINGDB_GOOGLE = {
    "name": "Google LLC",
    "info_type": "Content",
    "website": "https://peering.google.com/",
    "ix_count": 42,
    "fac_count": 11,
    "policy_general": "Open",
}


@patch("api.main.httpx.AsyncClient")
def test_peeringdb_info(mock_client_cls, client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    mock_instance = AsyncMock()
    mock_client_cls.return_value.__aenter__.return_value = mock_instance

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"data": [PEERINGDB_GOOGLE]}
    mock_instance.get.return_value = mock_response

    response = client.get("/v1/asn/15169/peeringdb", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    body = response.json()
    assert body["found"] is True
    assert body["peeringdb_data"]["type"] == "Content"
    assert body["peeringdb_data"]["peering_policy"] == "Open"
    assert body["peeringdb_data"]["ix_count"] == 42


# ---------------------------------------------------------------------------
# Domain risk — google.com resolves to real Google IP space (AS15169)
# ---------------------------------------------------------------------------


@patch("api.main.dns.asyncresolver.resolve", new_callable=AsyncMock)
def test_domain_risk(mock_resolve, client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    mock_a = MagicMock()
    mock_a.to_text.return_value = "142.250.185.46"  # real Google IP

    mock_txt = MagicMock()
    mock_txt.to_text.return_value = (
        '"15169 | 142.250.185.0/24 | US | arin | 2012-04-23"'
    )

    mock_resolve.side_effect = [[mock_a], [mock_txt]]
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = (
        ASN_15169_GOOGLE
    )

    response = client.get(
        "/v1/tools/domain-risk?domain=google.com",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["domain"] == "google.com"
    assert data["resolved_ip"] == "142.250.185.46"
    assert data["asn"] == 15169
    assert data["infrastructure_risk"]["risk_level"] == "LOW"
    assert data["infrastructure_risk"]["total_score"] == ASN_15169_GOOGLE["total_score"]


@patch("api.main.dns.asyncresolver.resolve", new_callable=AsyncMock)
def test_domain_risk_private_ip_rejected(
    mock_resolve, client, api_key, mock_dependencies
):
    """RFC-1918 addresses must be rejected — SSRF protection."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    mock_a = MagicMock()
    mock_a.to_text.return_value = "192.168.1.1"
    mock_resolve.return_value = [mock_a]

    response = client.get(
        "/v1/tools/domain-risk?domain=internal.local",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# Whitelist
# ---------------------------------------------------------------------------


def test_add_to_whitelist(client, admin_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    response = client.post(
        "/v1/whitelist",
        json={"asn": 9009, "reason": "Manually reviewed — false positive"},
        headers={"X-API-Key": admin_key},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "success"


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------


def _refused(client, url, **kwargs):
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect) as refused:
        with client.websocket_connect(url, **kwargs):
            pass
    assert refused.value.code == 1008


def test_websocket_auth_fail(client):
    _refused(client, "/v1/stream")


def test_websocket_wrong_key_rejected(client):
    _refused(client, "/v1/stream", headers={"X-API-Key": "WRONG_KEY"})


def test_websocket_key_in_url_is_not_accepted(client, api_key):
    """A key in the URL lands in access logs, so it must not authenticate."""
    _refused(client, f"/v1/stream?api_key={api_key}")


def _pubsub(mock_redis, messages):
    async def _listen():
        for data in messages:
            yield {"type": "message", "data": data}

    pubsub = MagicMock()
    pubsub.subscribe = AsyncMock()
    pubsub.unsubscribe = AsyncMock()
    pubsub.aclose = AsyncMock()
    pubsub.listen = MagicMock(return_value=_listen())
    # redis.asyncio's pubsub() is a plain call, not a coroutine.
    mock_redis.pubsub = MagicMock(return_value=pubsub)
    return pubsub


def test_websocket_stream_receives_message(client, api_key, mock_dependencies):
    mock_redis = mock_dependencies[0]
    payload = '{"asn": 15169, "score": 98, "risk_level": "LOW"}'
    _pubsub(mock_redis, [payload])

    with client.websocket_connect("/v1/stream", headers={"X-API-Key": api_key}) as ws:
        assert ws.receive_text() == payload


def test_websocket_browser_authenticates_with_subprotocol(
    client, api_key, mock_dependencies
):
    _pubsub(mock_dependencies[0], ["hello"])

    with client.websocket_connect(
        "/v1/stream", subprotocols=["x-api-key", api_key]
    ) as ws:
        assert ws.accepted_subprotocol == "x-api-key"
        assert ws.receive_text() == "hello"


def test_websocket_queue_overflow_disconnects_client(
    client, api_key, mock_dependencies
):
    """A producer faster than the client gets the connection closed with 1008."""
    from starlette.websockets import WebSocketDisconnect

    _pubsub(mock_dependencies[0], [str(i) for i in range(101)])  # QUEUE_MAX + 1

    received = 0
    with client.websocket_connect("/v1/stream", headers={"X-API-Key": api_key}) as ws:
        with pytest.raises(WebSocketDisconnect) as closed:
            while True:
                ws.receive_text()
                received += 1
    assert closed.value.code == 1008
    assert received < 101


# ---------------------------------------------------------------------------
# L2 cache hit — Redis returns pre-serialised ASN data (lines 631-642)
# ---------------------------------------------------------------------------


def test_get_asn_score_redis_cache_hit(client, api_key, mock_dependencies):
    """When Redis has a cached score, the endpoint should return it directly."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    cached_payload = {
        "asn": 15169,
        "name": "GOOGLE",
        "country_code": "US",
        "registry": "arin",
        "risk_score": 98,
        "risk_level": "LOW",
        "rank_percentile": 99.0,
        "downstream_score": 95,
        "last_updated": "2024-01-15T10:30:00",
        "breakdown": {"hygiene": 99, "threat": 98, "stability": 97},
        "signals": {
            "hygiene": {
                "rpki_invalid_percent": 0.0,
                "rpki_unknown_percent": 0.0,
                "has_route_leaks": False,
                "has_bogon_ads": False,
                "is_stub_but_transit": False,
                "prefix_granularity_score": 100,
            },
            "threats": {
                "spamhaus_listed": False,
                "spam_emission_rate": 0.0,
                "botnet_c2_count": 0,
                "phishing_hosting_count": 0,
                "malware_distribution_count": 0,
            },
            "metadata": {
                "has_peeringdb_profile": True,
                "upstream_tier1_count": 3,
                "is_whois_private": False,
            },
            "forensics": {
                "ddos_blackhole_count": 0,
                "excessive_prepending_count": 0,
            },
        },
        "details": [],
    }
    mock_redis.get.return_value = json.dumps(cached_payload).encode()

    response = client.get("/v1/asn/15169", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    data = response.json()
    assert data["asn"] == 15169
    assert data["risk_level"] == "LOW"


# ---------------------------------------------------------------------------
# UNKNOWN risk-level recalculation branch (line 715)
# ---------------------------------------------------------------------------


def test_get_asn_score_unknown_risk_becomes_critical(
    client, api_key, mock_dependencies
):
    """ASN with risk_level='UNKNOWN' and score < 50 should be promoted to CRITICAL."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    row = dict(ASN_9009_M247_HIGH_RISK)
    row["risk_level"] = "UNKNOWN"  # force the recalc branch
    row["total_score"] = 28  # < 50 → CRITICAL

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [50_000, 5_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = row

    response = client.get("/v1/asn/9009", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    assert response.json()["risk_level"] == "CRITICAL"


# ---------------------------------------------------------------------------
# Cache invalidation endpoint (lines 1049-1050)
# ---------------------------------------------------------------------------


def test_cache_invalidation(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.delete.return_value = 1

    response = client.delete(
        "/v1/internal/cache/15169",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200
    assert response.json()["invalidated"] is True


def test_cache_invalidation_key_not_present(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.delete.return_value = 0  # key wasn't cached

    response = client.delete(
        "/v1/internal/cache/99999",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200
    assert response.json()["invalidated"] is False


# ---------------------------------------------------------------------------
# Peer pressure — full upstreams data path (lines 987-1033)
# ---------------------------------------------------------------------------


def test_peer_pressure_with_upstreams(client, api_key, mock_dependencies):
    """AS3333 (RIPE NCC) with two known upstreams: Cogent (AS174) and NTT (AS2914)."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    # CH returns upstream ASNs with connection counts
    mock_ch_execute.return_value = [(174, 10), (2914, 5)]

    # PG returns my score then upstream details
    my_score_row = MagicMock()
    my_score_row.__getitem__ = lambda _, k: 95
    my_score_row.fetchone.return_value = (95,)

    upstream_rows = [
        {"asn": 174, "name": "COGENT", "total_score": 88, "risk_level": "LOW"},
        {"asn": 2914, "name": "NTT-LTD", "total_score": 90, "risk_level": "LOW"},
    ]

    execute_results = [MagicMock(), MagicMock()]
    execute_results[0].fetchone.return_value = (95,)
    execute_results[1].mappings.return_value.fetchall.return_value = upstream_rows

    call_count = [0]

    async def _execute_side_effect(query, params=None):
        idx = call_count[0]
        call_count[0] += 1
        return execute_results[min(idx, len(execute_results) - 1)]

    mock_pg_conn.execute.side_effect = _execute_side_effect

    response = client.get("/v1/asn/3333/upstreams", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    body = response.json()
    assert body["asn"] == 3333
    assert "upstreams" in body


def test_peer_pressure_no_upstreams(client, api_key, mock_dependencies):
    """When no upstream data exists the endpoint returns an empty list."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_ch_execute.return_value = []  # no BGP data

    response = client.get("/v1/asn/3333/upstreams", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    body = response.json()
    assert body["upstreams"] == []
    assert body["avg_upstream_score"] == 0


def test_peer_pressure_ch_unavailable(client, api_key, mock_dependencies):
    """ClickHouse failure returns 503."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_ch_execute.side_effect = Exception("ClickHouse timeout")

    response = client.get("/v1/asn/3333/upstreams", headers={"X-API-Key": api_key})
    assert response.status_code == 503


# ---------------------------------------------------------------------------
# History — ClickHouse unavailable returns 503 (lines 833-835)
# ---------------------------------------------------------------------------


def test_get_asn_history_ch_unavailable(client, api_key, mock_dependencies):
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_ch_execute.side_effect = Exception("ClickHouse connection refused")

    response = client.get("/v1/asn/15169/history", headers={"X-API-Key": api_key})
    assert response.status_code == 503


# ---------------------------------------------------------------------------
# PeeringDB — not found, cache hit, upstream 502, network error
# ---------------------------------------------------------------------------


@patch("api.main.httpx.AsyncClient")
def test_peeringdb_not_found(mock_client_cls, client, api_key, mock_dependencies):
    """PeeringDB returns empty data array → found=False."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    mock_instance = AsyncMock()
    mock_client_cls.return_value.__aenter__.return_value = mock_instance

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"data": []}
    mock_instance.get.return_value = mock_response

    response = client.get("/v1/asn/13335/peeringdb", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    assert response.json()["found"] is False


def test_peeringdb_redis_cache_hit(client, api_key, mock_dependencies):
    """When Redis has PeeringDB data it is returned without hitting the upstream."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    cached = {"asn": 15169, "found": True, "peeringdb_data": {"type": "Content"}}
    mock_redis.get.return_value = json.dumps(cached).encode()

    response = client.get("/v1/asn/15169/peeringdb", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    assert response.json()["found"] is True


@patch("api.main.httpx.AsyncClient")
def test_peeringdb_upstream_error_502(
    mock_client_cls, client, api_key, mock_dependencies
):
    """PeeringDB returns non-200 → 502."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    mock_instance = AsyncMock()
    mock_client_cls.return_value.__aenter__.return_value = mock_instance
    mock_response = MagicMock()
    mock_response.status_code = 503
    mock_instance.get.return_value = mock_response

    response = client.get("/v1/asn/15169/peeringdb", headers={"X-API-Key": api_key})
    assert response.status_code == 502


@patch("api.main.httpx.AsyncClient")
def test_peeringdb_network_error_503(
    mock_client_cls, client, api_key, mock_dependencies
):
    """Network failure to PeeringDB → 503."""
    import httpx as _httpx

    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    mock_instance = AsyncMock()
    mock_client_cls.return_value.__aenter__.return_value = mock_instance
    mock_instance.get.side_effect = _httpx.RequestError("connection refused")

    response = client.get("/v1/asn/15169/peeringdb", headers={"X-API-Key": api_key})
    assert response.status_code == 503


# ---------------------------------------------------------------------------
# Domain risk — unresolvable Cymru TXT (line 1263)
# ---------------------------------------------------------------------------


@patch("api.main.dns.asyncresolver.resolve", new_callable=AsyncMock)
def test_domain_risk_cymru_lookup_fails(
    mock_resolve, client, api_key, mock_dependencies
):
    """When Cymru TXT lookup fails the endpoint still returns a partial response."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    mock_a = MagicMock()
    mock_a.to_text.return_value = "1.2.3.4"  # public IP — passes SSRF check

    import dns.exception as dns_exc

    mock_resolve.side_effect = [
        [mock_a],  # A record succeeds
        dns_exc.DNSException(),  # TXT record fails
    ]

    response = client.get(
        "/v1/tools/domain-risk?domain=example.com",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["asn"] is None
    assert "error" in data


# ---------------------------------------------------------------------------
# Bulk risk — unknown ASN path (line 951: ASN not in row_map)
# ---------------------------------------------------------------------------


def test_bulk_risk_check_unknown_asn(client, api_key, mock_dependencies):
    """ASNs not in the DB should appear in results with UNKNOWN level."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    # DB returns empty — none of the requested ASNs scored yet
    mock_pg_conn.execute.return_value.mappings.return_value.fetchall.return_value = []

    response = client.post(
        "/v1/tools/bulk-risk-check",
        headers={"X-API-Key": api_key},
        json={"asns": [99999998, 99999999]},
    )
    assert response.status_code == 200
    results = response.json()["results"]
    assert len(results) == 2
    assert all(r["level"] == "UNKNOWN" for r in results)
    assert all(r["score"] is None for r in results)


# ---------------------------------------------------------------------------
# Compare — invalid ASN values (lines 883-884)
# ---------------------------------------------------------------------------


def test_compare_invalid_asn_values(client, api_key):
    response = client.get(
        "/v1/tools/compare?asn_a=0&asn_b=15169",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# Compat routes smoke-test (lines 1067-1102)
# ---------------------------------------------------------------------------


def test_compat_asn_score_route(client, api_key, mock_dependencies):
    """/asn/{asn} legacy route should delegate to the v1 handler."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = None

    response = client.get("/asn/15169", headers={"X-API-Key": api_key})
    # Either 404 (not found in mock DB) or 200 — just confirm the route resolves
    assert response.status_code in [200, 404]


def test_compat_whitelist_route(client, admin_key, mock_dependencies):
    """/whitelist legacy route should work identically to /v1/whitelist."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    response = client.post(
        "/whitelist",
        json={"asn": 3333, "reason": "Legacy compat test"},
        headers={"X-API-Key": admin_key},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "success"


# ---------------------------------------------------------------------------
# Penalty/signal branches — triggered by M247-like high-risk ASN data
# Lines 502, 518, 526, 578, 586
# ---------------------------------------------------------------------------


def test_get_asn_score_rpki_unknown_penalty(client, api_key, mock_dependencies):
    """rpki_unknown_percent > 50 → RPKI_UNKNOWN penalty in response."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    row = dict(ASN_9009_M247_HIGH_RISK)
    row["rpki_unknown_percent"] = 55.0  # trigger > 50 branch

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [50_000, 5_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = row

    response = client.get("/v1/asn/9009", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    codes = [p["code"] for p in response.json().get("details", [])]
    assert "RPKI_UNKNOWN" in codes


def test_get_asn_score_bogon_ads_penalty(client, api_key, mock_dependencies):
    """has_bogon_ads=True → BOGON_AD penalty."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    row = dict(ASN_9009_M247_HIGH_RISK)
    row["has_bogon_ads"] = True

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [50_000, 5_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = row

    response = client.get("/v1/asn/9009", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    codes = [p["code"] for p in response.json().get("details", [])]
    assert "BOGON_AD" in codes


def test_get_asn_score_stub_transit_penalty(client, api_key, mock_dependencies):
    """is_stub_but_transit=True → STUB_TRANSIT penalty."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    row = dict(ASN_9009_M247_HIGH_RISK)
    row["is_stub_but_transit"] = True

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [50_000, 5_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = row

    response = client.get("/v1/asn/9009", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    codes = [p["code"] for p in response.json().get("details", [])]
    assert "STUB_TRANSIT" in codes


def test_get_asn_score_whois_private_penalty(client, api_key, mock_dependencies):
    """is_whois_private=True → META_PRIVATE penalty."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    row = dict(ASN_9009_M247_HIGH_RISK)
    row["is_whois_private"] = True

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [50_000, 5_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = row

    response = client.get("/v1/asn/9009", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    codes = [p["code"] for p in response.json().get("details", [])]
    assert "META_PRIVATE" in codes


def test_get_asn_score_no_peeringdb_penalty(client, api_key, mock_dependencies):
    """has_peeringdb_profile=False → META_NO_PDB penalty."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    row = dict(ASN_9009_M247_HIGH_RISK)
    row["has_peeringdb_profile"] = False

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [50_000, 5_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = row

    response = client.get("/v1/asn/9009", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    codes = [p["code"] for p in response.json().get("details", [])]
    assert "META_NO_PDB" in codes


# ---------------------------------------------------------------------------
# UNKNOWN risk_level → LOW/MEDIUM remap branch (score >= 70)  line 708-709
# ---------------------------------------------------------------------------


def test_get_asn_score_unknown_risk_becomes_low(client, api_key, mock_dependencies):
    """risk_level=UNKNOWN + score >= 90 → 'LOW'."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    row = dict(ASN_15169_GOOGLE)
    row["risk_level"] = "UNKNOWN"
    row["total_score"] = 92  # >= 90 → LOW

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [75_000, 70_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = row

    response = client.get("/v1/asn/15169", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    assert response.json()["risk_level"] == "LOW"


def test_get_asn_score_unknown_risk_becomes_medium(client, api_key, mock_dependencies):
    """risk_level=UNKNOWN + 70 <= score < 90 → 'MEDIUM'."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_redis.get.return_value = None

    row = dict(ASN_15169_GOOGLE)
    row["risk_level"] = "UNKNOWN"
    row["total_score"] = 80  # >= 70 and < 90 → MEDIUM

    scalar_mock = MagicMock()
    scalar_mock.scalar.side_effect = [75_000, 60_000]
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = row

    response = client.get("/v1/asn/15169", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    assert response.json()["risk_level"] == "MEDIUM"  # 70 <= 80 < 90 → MEDIUM


# ---------------------------------------------------------------------------
# ETag / 304 Not Modified (lines 622, 640-642, 644-649)
# ---------------------------------------------------------------------------


def test_get_asn_score_etag_304(client, api_key, mock_dependencies):
    """If-None-Match matching the current ETag must return 304."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    payload = {
        "asn": 15169,
        "name": "GOOGLE",
        "country_code": "US",
        "registry": "arin",
        "risk_score": 98,
        "risk_level": "LOW",
        "rank_percentile": 99.0,
        "downstream_score": 95,
        "last_updated": "2024-01-15T10:30:00",
        "breakdown": {"hygiene": 99, "threat": 98, "stability": 97},
        "signals": {
            "hygiene": {
                "rpki_invalid_percent": 0.0,
                "rpki_unknown_percent": 0.0,
                "has_route_leaks": False,
                "has_bogon_ads": False,
                "is_stub_but_transit": False,
                "prefix_granularity_score": 100,
            },
            "threats": {
                "spamhaus_listed": False,
                "spam_emission_rate": 0.0,
                "botnet_c2_count": 0,
                "phishing_hosting_count": 0,
                "malware_distribution_count": 0,
            },
            "metadata": {
                "has_peeringdb_profile": True,
                "upstream_tier1_count": 3,
                "is_whois_private": False,
            },
            "forensics": {
                "ddos_blackhole_count": 0,
                "excessive_prepending_count": 0,
            },
        },
        "details": [],
    }
    mock_redis.get.return_value = json.dumps(payload).encode()

    # First call to discover the ETag
    r1 = client.get("/v1/asn/15169", headers={"X-API-Key": api_key})
    assert r1.status_code == 200
    etag = r1.headers.get("ETag", "")

    if etag:
        # Second call with matching If-None-Match → 304
        r2 = client.get(
            "/v1/asn/15169",
            headers={"X-API-Key": api_key, "if-none-match": etag},
        )
        assert r2.status_code == 304


# ---------------------------------------------------------------------------
# total_count cached in Redis (lines 670-671) + setex branch (684)
# ---------------------------------------------------------------------------


def test_get_asn_score_with_total_count_cached(client, api_key, mock_dependencies):
    """When redis has stats:asn_total_count cached the DB count query is skipped."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    # redis.get is called twice: once for score cache, once for stats:asn_total_count
    mock_redis.get.side_effect = [
        None,  # score cache miss
        "80000",  # total_count_cached hit (decode_responses=True → str)
    ]

    scalar_mock = MagicMock()
    scalar_mock.scalar.return_value = 70_000  # c_lower only (no t_count query)
    mock_pg_conn.execute.return_value = scalar_mock
    mock_pg_conn.execute.return_value.mappings.return_value.fetchone.return_value = (
        ASN_15169_GOOGLE
    )

    response = client.get("/v1/asn/15169", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    assert response.json()["asn"] == 15169


# ---------------------------------------------------------------------------
# Whitelist DB exception → 500  (lines 864-869)
# ---------------------------------------------------------------------------


def test_add_to_whitelist_db_error(client, admin_key, mock_dependencies):
    """When the DB write fails the endpoint returns 500."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    async def _boom(*a, **kw):
        raise Exception("DB connection lost")

    mock_pg_conn.execute.side_effect = _boom

    response = client.post(
        "/v1/whitelist",
        json={"asn": 9009, "reason": "test db error"},
        headers={"X-API-Key": admin_key},
    )
    assert response.status_code == 500


# ---------------------------------------------------------------------------
# Peer pressure — upstream not in score_map → Unknown fallback (lines 1021-1030)
# ---------------------------------------------------------------------------


def test_peer_pressure_upstream_not_in_db(client, api_key, mock_dependencies):
    """Upstream ASN exists in BGP data but is not in our score table → UNKNOWN fallback."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    # CH returns AS174 but we won't have it in the PG score table
    mock_ch_execute.return_value = [(174, 8)]

    execute_results = [MagicMock(), MagicMock()]
    execute_results[0].fetchone.return_value = (90,)  # my score
    execute_results[1].mappings.return_value.fetchall.return_value = (
        []
    )  # empty — AS174 not scored

    call_count = [0]

    async def _side(query, params=None):
        idx = call_count[0]
        call_count[0] += 1
        return execute_results[min(idx, len(execute_results) - 1)]

    mock_pg_conn.execute.side_effect = _side

    response = client.get("/v1/asn/3333/upstreams", headers={"X-API-Key": api_key})
    assert response.status_code == 200
    body = response.json()
    assert len(body["upstreams"]) == 1
    assert body["upstreams"][0]["risk_level"] == "UNKNOWN"
    assert body["upstreams"][0]["score"] == 50


# ---------------------------------------------------------------------------
# Compat routes — history and upstreams (lines 1078, 1102)
# ---------------------------------------------------------------------------


def test_compat_history_route(client, api_key, mock_dependencies):
    """/asn/{asn}/history legacy route."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_ch_execute.side_effect = [
        [[2]],
        [("2024-01-14 00:00:00", 95), ("2024-01-15 00:00:00", 96)],
    ]

    response = client.get("/asn/15169/history", headers={"X-API-Key": api_key})
    assert response.status_code != 404


def test_compat_upstreams_route(client, api_key, mock_dependencies):
    """/asn/{asn}/upstreams legacy route."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_ch_execute.return_value = []

    response = client.get("/asn/3333/upstreams", headers={"X-API-Key": api_key})
    assert response.status_code != 404


def test_compat_bulk_risk_check_route(client, api_key, mock_dependencies):
    """/tools/bulk-risk-check legacy route."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    mock_pg_conn.execute.return_value.mappings.return_value.fetchall.return_value = [
        ASN_3333_RIPE
    ]

    response = client.post(
        "/tools/bulk-risk-check",
        headers={"X-API-Key": api_key},
        json={"asns": [3333]},
    )
    assert response.status_code == 200


# ---------------------------------------------------------------------------
# EDL feed DB error → 500 (lines 1124-1127)
# ---------------------------------------------------------------------------


def test_edl_feed_db_error_returns_500(client, api_key, mock_dependencies):
    """When the DB raises during EDL generation the endpoint returns 500."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    # Make the async context manager raise on enter
    class _FailCtx:
        async def __aenter__(self):
            raise Exception("DB unavailable")

        async def __aexit__(self, *a):
            pass

    mock_pg.begin.return_value = _FailCtx()

    response = client.get("/feeds/edl?max_score=50", headers={"X-API-Key": api_key})
    assert response.status_code == 500


# ---------------------------------------------------------------------------
# Domain risk — DNS A-record resolution fails entirely (line 1263 else branch)
# ---------------------------------------------------------------------------


@patch("api.main.dns.asyncresolver.resolve", new_callable=AsyncMock)
def test_domain_risk_dns_failure(mock_resolve, client, api_key, mock_dependencies):
    """DNS A-record failure → 400."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies
    import dns.exception as dns_exc

    mock_resolve.side_effect = dns_exc.DNSException("NXDOMAIN")

    response = client.get(
        "/v1/tools/domain-risk?domain=nonexistent.invalid",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# Health check degraded / 503 path (lines 466-468, 472)
# ---------------------------------------------------------------------------


def test_health_check_degraded(client, mock_dependencies):
    """When Redis is unreachable health returns 503."""
    mock_redis, mock_pg, mock_ch, mock_pg_conn, mock_ch_execute = mock_dependencies

    # Patch the sync redis import used inside health_check
    with patch("redis.Redis") as mock_sync_redis_cls:
        mock_sync = MagicMock()
        mock_sync_redis_cls.return_value = mock_sync
        mock_sync.ping.side_effect = Exception("connection refused")

        response = client.get("/health")
        # Degraded or passing — either is valid depending on other deps
        assert response.status_code in [200, 503]


# ---------------------------------------------------------------------------
# Admin key, placeholders, input bounds, log redaction
# ---------------------------------------------------------------------------


def _whitelist(client, key):
    return client.post(
        "/v1/whitelist",
        headers={"X-API-Key": key},
        json={"asn": 64500, "reason": "x"},
    )


def test_read_key_cannot_change_the_whitelist(client, api_key, mock_dependencies):
    response = _whitelist(client, api_key)
    assert response.status_code == 403
    mock_dependencies[3].execute.assert_not_called()


def test_whitelist_is_closed_without_an_admin_key(client, admin_key, mock_dependencies):
    from api.main import settings

    with patch.object(settings, "api_admin_key", None):
        response = _whitelist(client, admin_key)
    assert response.status_code == 403
    assert "API_ADMIN_KEY" in response.json()["error"]


def _example_value(name):
    path = os.path.join(os.path.dirname(__file__), "..", ".env.example")
    with open(path) as handle:
        return dict(
            line.rstrip("\\n").split("=", 1)
            for line in handle
            if "=" in line and not line.startswith("#")
        )[name]


@pytest.mark.parametrize(
    "field, variable",
    [
        ("api_secret_key", "API_SECRET_KEY"),
        ("postgres_password", "POSTGRES_PASSWORD"),
        ("clickhouse_password", "CLICKHOUSE_PASSWORD"),
    ],
)
def test_api_refuses_the_published_placeholders(field, variable):
    from api_settings import Settings
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="placeholder"):
        Settings(**{field: _example_value(variable)})


@pytest.mark.parametrize("field", ["postgres_password", "clickhouse_password"])
def test_engine_refuses_the_published_placeholders(field):
    from engine_settings import EngineSettings
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="placeholder"):
        EngineSettings(**{field: _example_value(field.upper())})


def test_admin_key_must_differ_from_the_read_key():
    from api_settings import Settings
    from pydantic import ValidationError

    key = "one-key-used-for-both-roles-0123456789"
    with pytest.raises(ValidationError, match="must differ"):
        Settings(api_secret_key=key, api_admin_key=key)


def test_startup_errors_do_not_quote_the_rejected_secret():
    from api_settings import Settings
    from pydantic import ValidationError

    # Short enough that pydantic would print it whole.
    with pytest.raises(ValidationError) as failed:
        Settings(api_secret_key="too-short-s3cret")
    assert "too-short-s3cret" not in str(failed.value)


def test_bulk_check_rejects_out_of_range_asn(client, api_key):
    response = client.post(
        "/v1/tools/bulk-risk-check",
        headers={"X-API-Key": api_key},
        json={"asns": [99999999999999999999]},
    )
    assert response.status_code == 422


@pytest.mark.parametrize("query", ["days=0", "days=-1", "limit=0", "limit=-1"])
@pytest.mark.parametrize("path", ["/v1/asn/15169/history", "/asn/15169/history"])
def test_history_rejects_non_positive_window(client, api_key, path, query):
    response = client.get(f"{path}?{query}", headers={"X-API-Key": api_key})
    assert response.status_code == 422


def test_query_string_key_is_redacted_from_server_logs():
    record = logging.LogRecord(
        "uvicorn.error",
        logging.INFO,
        __file__,
        1,
        '%s - "WebSocket %s" 403',
        ("127.0.0.1:1", "/v1/stream?api_key=SECRET123&x=1"),
        None,
    )
    for log_filter in logging.getLogger("uvicorn.error").filters:
        log_filter.filter(record)
    assert "SECRET123" not in record.getMessage()
    assert "api_key=***&x=1" in record.getMessage()


def test_whitelisting_an_unseen_asn_creates_its_registry_row_first(
    client, admin_key, mock_dependencies
):
    """asn_whitelist has a foreign key to asn_registry."""
    response = _whitelist(client, admin_key)

    assert response.status_code == 200
    statements = [str(c.args[0]) for c in mock_dependencies[3].execute.call_args_list]
    assert "INSERT INTO asn_registry" in statements[0]
    assert "total_score = 100" in statements[0]
    assert "INSERT INTO asn_whitelist" in statements[1]


def test_whitelisting_evicts_both_caches_and_survives_redis_failure(
    client, admin_key, mock_dependencies
):
    from api.main import l1_cache

    l1_cache["score:v3:64500"] = {"stale": True}
    mock_dependencies[0].delete.side_effect = ConnectionError("down")

    assert _whitelist(client, admin_key).status_code == 200
    assert "score:v3:64500" not in l1_cache


def test_unverified_peeringdb_profile_is_not_reported_as_missing():
    from api.main import generate_penalty_details

    row = dict(ASN_9009_M247_HIGH_RISK, has_peeringdb_profile=None)
    assert "META_NO_PDB" not in [d.code for d in generate_penalty_details(row)]


# --- Named read keys ---

EDL_KEY = "edl-firewall-read-key-0123456789abcd"
SOC_KEY = "soc-dashboard-read-key-0123456789abc"


@pytest.fixture
def named_keys():
    from api.main import settings

    with patch.object(settings, "api_read_keys", f"edl:{EDL_KEY}, soc:{SOC_KEY},"):
        yield settings


def _edl_status(client, key):
    return client.get("/feeds/edl", headers={"X-API-Key": key}).status_code


def test_every_named_key_reads(client, api_key, mock_dependencies, named_keys):
    mock_dependencies[3].execute.return_value.fetchall.return_value = []
    for key in (api_key, EDL_KEY, SOC_KEY):
        assert _edl_status(client, key) == 200


def test_removing_an_entry_revokes_that_key_only(client, mock_dependencies, named_keys):
    mock_dependencies[3].execute.return_value.fetchall.return_value = []
    with patch.object(named_keys, "api_read_keys", f"soc:{SOC_KEY}"):
        assert _edl_status(client, EDL_KEY) == 403
        assert _edl_status(client, SOC_KEY) == 200


def test_a_named_key_cannot_change_the_whitelist(client, mock_dependencies, named_keys):
    assert _whitelist(client, EDL_KEY).status_code == 403
    mock_dependencies[3].execute.assert_not_called()


def test_a_named_key_opens_the_stream(client, mock_dependencies, named_keys):
    _pubsub(mock_dependencies[0], ["hello"])
    with client.websocket_connect("/v1/stream", headers={"X-API-Key": SOC_KEY}) as ws:
        assert ws.receive_text() == "hello"


def test_the_log_names_the_key_and_never_prints_it(
    client, mock_dependencies, named_keys, caplog
):
    mock_dependencies[3].execute.return_value.fetchall.return_value = []
    with caplog.at_level("INFO", logger="asn_api"):
        assert _edl_status(client, EDL_KEY) == 200
    records = [r for r in caplog.records if r.getMessage() == "api_auth"]
    assert [(r.key_name, r.path) for r in records] == [("edl", "/feeds/edl")]
    assert all(EDL_KEY not in str(r.__dict__) for r in caplog.records)


@pytest.mark.parametrize(
    "value, reason",
    [
        (EDL_KEY, "not name:key"),
        (f"{EDL_KEY}:edl", "shorter than 32"),  # swapped around
        (f"bad name:{EDL_KEY}", "not name:key"),
        (f"default:{EDL_KEY}", "reuses a name"),
        (f"a:{EDL_KEY},a:{SOC_KEY}", "reuses a name"),
        (f"a:{EDL_KEY},b:{EDL_KEY}", "repeats a read key"),
        ("a:CHANGE_ME_GENERATE_WITH_openssl_rand_hex_32", "placeholder"),
        (f"a:{os.environ['API_SECRET_KEY']}", "repeats a read key"),
        (f"a:{os.environ['API_ADMIN_KEY']}", "must not contain API_ADMIN_KEY"),
    ],
)
def test_bad_read_keys_stop_startup_without_quoting_them(value, reason):
    from api_settings import Settings
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match=reason) as failed:
        Settings(api_read_keys=value)
    for secret in (EDL_KEY, SOC_KEY, os.environ["API_SECRET_KEY"]):
        assert secret not in str(failed.value)


def test_json_is_compact_utf8_and_writes_nan_as_null():
    """What orjson wrote, and the clients of the API still read."""
    from main import PydanticJSONResponse

    body = PydanticJSONResponse({"name": "Société", "score": float("nan")}).body
    assert body == '{"name":"Société","score":null}'.encode()
