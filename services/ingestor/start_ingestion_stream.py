# Copyright by Fabrizio Salmi (fabrizio.salmi@gmail.com)

import asyncio
import bisect
import ipaddress
import os
import threading
import time
import json
import logging
from datetime import datetime

import websockets
import requests
from clickhouse_driver import Client
import redis
from celery import Celery

# Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger("ingestor")

# Configuration
CLICKHOUSE_HOST = os.getenv("DB_TS_HOST", "db-timeseries")
CLICKHOUSE_USER = os.getenv("CLICKHOUSE_USER", "default")
CLICKHOUSE_PASSWORD = os.getenv("CLICKHOUSE_PASSWORD", "")
REDIS_URL = os.getenv("BROKER_URL", "redis://broker-cache:6379/0")

# --- Task interval constants ---
THREAT_INTEL_INTERVAL = 21600  # 6 hours
# Correlation needs a BGP view: on a fresh start there is none for a while.
THREAT_INTEL_WARMUP = 300
THREAT_INTEL_RETRY = 300  # no routes yet, or the store failed
THREAT_FEED_RETRY = 3600  # no feed answered; do not hammer the providers
ROUTE_LEAK_SCAN_INTERVAL = 300  # 5 minutes

# --- ClickHouse deadlines ---
# Without these the driver waits 300s by default, which stalls the shared event
# loop (batch flushing runs on it too) behind one slow query.
CH_CONNECT_TIMEOUT = 5
CH_SEND_RECEIVE_TIMEOUT = 120


# The broadest block a feed may name, by IP version. A truncated or tampered
# list containing 0.0.0.0/0 would otherwise flag every origin on the internet.
MIN_FEED_PREFIXLEN = {4: 8, 6: 16}


def is_plausible_feed_network(value: str, strict: bool = True) -> bool:
    try:
        network = ipaddress.ip_network(value, strict=strict)
    except ValueError:
        return False
    return network.prefixlen >= MIN_FEED_PREFIXLEN[network.version]


def routes_containing_hosts(hosts, prefixes) -> set[str]:
    """The announced prefixes that carry at least one of the host addresses.

    Each host is attributed to its longest matching prefix, the route traffic to
    it would follow. Implausibly broad routes are ignored."""
    table: dict[tuple[int, int], dict[int, str]] = {}
    for prefix in prefixes:
        if not is_plausible_feed_network(prefix, strict=False):
            continue
        net = ipaddress.ip_network(prefix, strict=False)
        key = (net.version, net.prefixlen)
        table.setdefault(key, {})[int(net.network_address)] = prefix
    longest_first = sorted(table, key=lambda key: key[1], reverse=True)

    matched: set[str] = set()
    for host in hosts:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            continue
        for version, length in longest_first:
            if version != address.version:
                continue
            shift = address.max_prefixlen - length
            prefix = table[(version, length)].get(int(address) >> shift << shift)
            if prefix:
                matched.add(prefix)
                break
    return matched


def networks_overlapping(prefixes, networks) -> set[str]:
    """The prefixes that overlap any of the networks.

    The networks are merged into disjoint ranges, so each prefix costs one binary
    search instead of a comparison with every network."""
    ranges: dict[int, list[list[int]]] = {4: [], 6: []}
    for net in sorted(
        (ipaddress.ip_network(network) for network in networks),
        key=lambda net: (net.version, int(net.network_address)),
    ):
        first, last = int(net.network_address), int(net.broadcast_address)
        merged = ranges[net.version]
        if merged and first <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    starts = {version: [r[0] for r in merged] for version, merged in ranges.items()}

    found: set[str] = set()
    for prefix in prefixes:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        index = bisect.bisect_right(starts[net.version], int(net.broadcast_address)) - 1
        if index >= 0 and ranges[net.version][index][1] >= int(net.network_address):
            found.add(prefix)
    return found


class DataIngestor:
    def __init__(self) -> None:
        self.ch_client = Client(
            host=CLICKHOUSE_HOST,
            user=CLICKHOUSE_USER,
            password=CLICKHOUSE_PASSWORD,
            connect_timeout=CH_CONNECT_TIMEOUT,
            send_receive_timeout=CH_SEND_RECEIVE_TIMEOUT,
        )
        # clickhouse-driver Client is NOT thread-safe; protect all execute() calls
        self._ch_lock = threading.Lock()
        self.redis_client = redis.Redis.from_url(REDIS_URL)
        self.celery_app = Celery("ingestor", broker=REDIS_URL)
        self.running = True

    def _ch_execute_sync(self, query: str, params=None):
        """Thread-safe wrapper around ch_client.execute()."""
        with self._ch_lock:
            if params is not None:
                return self.ch_client.execute(query, params)
            return self.ch_client.execute(query)

    async def connect_ripe_ris(self) -> None:
        """Connects to RIPE RIS Live WebSocket to process REAL BGP updates."""
        uri = "wss://ris-live.ripe.net/v1/ws/"
        logger.info("ris_connecting uri=%s", uri)

        backoff = 1
        while self.running:
            try:
                async with websockets.connect(uri) as websocket:
                    backoff = 1
                    subscribe_msg = {
                        "type": "ris_subscribe",
                        "data": {
                            "host": "rrc21",
                            "type": "UPDATE",
                            "require": "announcements",
                        },
                    }
                    await websocket.send(json.dumps(subscribe_msg))
                    logger.info("ris_subscribed host=rrc21")

                    batch: list[dict] = []
                    last_flush = time.time()

                    async for message in websocket:
                        data = json.loads(message)
                        if data["type"] == "ris_message":
                            parsed_list = self._parse_ripe_message(data["data"])
                            if parsed_list:
                                batch.extend(parsed_list)

                        if len(batch) >= 1000 or (
                            time.time() - last_flush > 2.0 and batch
                        ):
                            await self._flush_bgp_batch(batch, "REAL")
                            batch = []
                            last_flush = time.time()

            except Exception as e:
                logger.warning("ris_connection_error error=%s backoff=%ss", e, backoff)
                await asyncio.sleep(backoff)
                backoff = min(60, backoff * 2)

    def _parse_ripe_message(self, msg: dict) -> list[dict] | None:
        """Robust Multi-Prefix Parsing."""
        try:
            path = msg.get("path", [])
            if not path:
                return None

            origin_asn = path[-1]
            # The origin may repeat itself (prepending), so the upstream is the
            # first hop that differs from it, not simply the second to last.
            upstream_asn = next((hop for hop in reversed(path) if hop != origin_asn), 0)

            announcements = msg.get("announcements", [])
            if not announcements:
                return None

            communities: list[int] = []
            raw_comms = msg.get("communities", [])
            for c in raw_comms:
                try:
                    if isinstance(c, list) and len(c) == 2:
                        val = c[0] * 65536 + c[1]
                        communities.append(val)
                    elif isinstance(c, int):
                        communities.append(c)
                except (TypeError, ValueError):
                    continue

            events = []
            for announce in announcements:
                prefixes = announce.get("prefixes", [])
                for prefix in prefixes:
                    events.append(
                        {
                            "timestamp": datetime.now(),
                            "asn": int(origin_asn),
                            "prefix": str(prefix),
                            "event_type": "announce",
                            "upstream_as": int(upstream_asn),
                            "path": [int(p) for p in path if isinstance(p, int)],
                            "community": communities,
                        }
                    )
            return events
        except (KeyError, ValueError, TypeError) as e:
            logger.debug("parse_error error=%s", e)
            return None

    async def _flush_bgp_batch(self, batch: list[dict], source_label: str) -> None:
        if not batch:
            return
        try:
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None,
                lambda b=batch: self._ch_execute_sync(
                    "INSERT INTO bgp_events (timestamp, asn, prefix, event_type, upstream_as, path, community) VALUES",
                    b,
                ),
            )
        except Exception as e:
            logger.error("bgp_flush_error source=%s error=%s", source_label, e)

    async def fetch_threat_intelligence(self) -> None:
        """Fetches REAL Threat Intel Feeds and correlates them. Runs every 6 hours."""
        logger.info("threat_intel_start")
        await asyncio.sleep(THREAT_INTEL_WARMUP)

        while self.running:
            delay = THREAT_INTEL_INTERVAL
            try:
                # The active BGP view comes first: with nothing to correlate
                # there is no reason to download the feeds.
                query = """
                SELECT prefix, argMax(asn, timestamp) as asn
                FROM bgp_events
                WHERE timestamp > now() - INTERVAL 1 HOUR
                GROUP BY prefix
                """
                active_routes = await asyncio.get_running_loop().run_in_executor(
                    None, lambda: self._ch_execute_sync(query)
                )
                if not active_routes:
                    logger.warning("threat_intel_waiting reason=no_routes")
                    await asyncio.sleep(THREAT_INTEL_RETRY)
                    continue

                threat_prefixes: set[str] = set()
                threat_ips: set[str] = set()
                stats = {"spamhaus": 0, "cins": 0}

                # Source 1: Spamhaus DROP
                try:
                    logger.info("threat_fetch source=spamhaus")
                    r = await asyncio.to_thread(
                        requests.get,
                        "https://www.spamhaus.org/drop/drop.txt",
                        timeout=15,
                    )
                    r.raise_for_status()  # a refused feed must be logged
                    if r.status_code == 200:
                        for line in r.text.splitlines():
                            if line.strip() and not line.startswith(";"):
                                parts = line.split(";")
                                if parts:
                                    p = parts[0].strip()
                                    if not is_plausible_feed_network(p):
                                        logger.warning(
                                            "threat_entry_rejected source=spamhaus value=%s",
                                            p[:64],
                                        )
                                        continue
                                    threat_prefixes.add(p)
                                    stats["spamhaus"] += 1
                except Exception as e:
                    logger.warning("threat_fetch_failed source=spamhaus error=%s", e)

                # Source 2: CINS Army
                try:
                    logger.info("threat_fetch source=cins")
                    r = await asyncio.to_thread(
                        requests.get,
                        "https://cinsscore.com/list/ci-badguys.txt",
                        timeout=15,
                    )
                    r.raise_for_status()  # a refused feed must be logged
                    if r.status_code == 200:
                        for line in r.text.splitlines():
                            ip = line.strip()
                            if ip:
                                threat_ips.add(ip)
                                stats["cins"] += 1
                except Exception as e:
                    logger.warning("threat_fetch_failed source=cins error=%s", e)

                logger.info(
                    "threat_fetch_complete stats=%s networks=%s ips=%s",
                    stats,
                    len(threat_prefixes),
                    len(threat_ips),
                )
                if not threat_prefixes and not threat_ips:
                    delay = THREAT_FEED_RETRY

                logger.info(
                    "threat_correlation_start threats=%s routes=%s",
                    len(threat_prefixes) + len(threat_ips),
                    len(active_routes),
                )

                found_threats = 0

                # CPU work in a thread: on the event loop it stalled the RIS
                # stream long enough for the connection to drop.
                prefixes = [prefix for prefix, _ in active_routes]
                host_routes, listed_routes = await asyncio.to_thread(
                    lambda: (
                        routes_containing_hosts(threat_ips, prefixes),
                        networks_overlapping(prefixes, threat_prefixes),
                    )
                )

                for route_prefix, route_asn in active_routes:
                    try:
                        source_match = None

                        if route_prefix in threat_prefixes:
                            source_match = "Spamhaus (Exact)"
                        elif route_prefix in host_routes:
                            source_match = "CINS (Listed Host)"
                        elif route_prefix in listed_routes:
                            source_match = "Spamhaus (Overlap)"

                        if source_match:
                            # Precise category so the scorer can derive the
                            # right signal (spamhaus_listed vs malware count).
                            category = (
                                "spamhaus"
                                if source_match.startswith("Spamhaus")
                                else "malware"
                            )
                            threat_event = [
                                {
                                    "timestamp": datetime.now(),
                                    "asn": route_asn,
                                    "source": source_match,
                                    "category": category,
                                    "target_ip": route_prefix,
                                    "description": f"{source_match} detection on {route_prefix}",
                                }
                            ]

                            _loop = asyncio.get_running_loop()
                            _fut = _loop.run_in_executor(
                                None,
                                lambda te=threat_event: self._ch_execute_sync(
                                    "INSERT INTO threat_events (timestamp, asn, source, category, target_ip, description) VALUES",
                                    te,
                                ),
                            )

                            def _log_ch_threat_error(fut):
                                exc = fut.exception()
                                if exc:
                                    logger.warning(
                                        "ch_threat_insert_failed error=%s", exc
                                    )

                            _fut.add_done_callback(_log_ch_threat_error)
                            self.celery_app.send_task(
                                "tasks.calculate_asn_score", args=[route_asn]
                            )
                            found_threats += 1

                    except (ValueError, TypeError):
                        continue

                    if found_threats % 100 == 0 and found_threats > 0:
                        await asyncio.sleep(0)

                logger.info("threat_correlation_complete flagged=%s", found_threats)

            except Exception as e:
                logger.error("threat_intel_error error=%s", e)
                delay = THREAT_INTEL_RETRY

            await asyncio.sleep(delay)

    async def scan_noisy_neighbors(self) -> None:
        """Periodically scans for high-volume ASNs and queues them for scoring."""
        logger.info("scanner_start")
        while self.running:
            try:
                query = """
                SELECT asn
                FROM bgp_events
                WHERE timestamp > now() - INTERVAL 1 MINUTE
                GROUP BY asn
                HAVING count() > 5
                LIMIT 50
                """
                rows = await asyncio.get_running_loop().run_in_executor(
                    None, lambda: self._ch_execute_sync(query)
                )

                if rows:
                    logger.info("scanner_found active_asns=%s", len(rows))
                    for row in rows:
                        asn = row[0]
                        self.celery_app.send_task(
                            "tasks.calculate_asn_score", args=[asn]
                        )

            except Exception as e:
                logger.error("scanner_error error=%s", e)

            await asyncio.sleep(10)

    async def detect_route_leaks(self) -> None:
        """[The Guard] - Route Leak Hunter. Runs every 5 minutes."""
        logger.info("guard_start")

        TIER_1_ASNS = {
            3356,
            1299,
            174,
            2914,
            3257,
            6453,
            3491,
            701,
            1239,
            7018,
            6461,
            5511,
            3549,
        }

        while self.running:
            try:
                query = """
                SELECT DISTINCT asn, prefix
                FROM bgp_events
                WHERE timestamp > now() - INTERVAL 5 MINUTE
                  AND event_type = 'announce'
                """
                rows = await asyncio.get_running_loop().run_in_executor(
                    None, lambda: self._ch_execute_sync(query)
                )

                leaks_found = 0
                for row in rows:
                    asn, prefix = row

                    try:
                        if "/" in prefix:
                            cidr = int(prefix.split("/")[1])

                            if cidr <= 10 and asn not in TIER_1_ASNS:
                                description = f"Route Leak Risk: Non-Tier1 ASN {asn} announced huge block {prefix}."
                                logger.warning(
                                    "route_leak asn=%s prefix=%s", asn, prefix
                                )

                                threat_event = [
                                    {
                                        "timestamp": datetime.now(),
                                        "asn": asn,
                                        "source": "Route Leak Guard",
                                        "category": "route_leak",
                                        "target_ip": prefix,
                                        "description": description,
                                    }
                                ]

                                _loop = asyncio.get_running_loop()
                                _fut = _loop.run_in_executor(
                                    None,
                                    lambda te=threat_event: self._ch_execute_sync(
                                        "INSERT INTO threat_events (timestamp, asn, source, category, target_ip, description) VALUES",
                                        te,
                                    ),
                                )

                                def _log_ch_leak_error(fut):
                                    exc = fut.exception()
                                    if exc:
                                        logger.warning(
                                            "ch_leak_insert_failed error=%s", exc
                                        )

                                _fut.add_done_callback(_log_ch_leak_error)
                                self.celery_app.send_task(
                                    "tasks.calculate_asn_score", args=[asn]
                                )
                                leaks_found += 1

                    except (ValueError, TypeError):
                        continue

                if leaks_found > 0:
                    logger.info("guard_cycle_complete leaks=%s", leaks_found)

            except Exception as e:
                logger.error("guard_error error=%s", e)

            await asyncio.sleep(ROUTE_LEAK_SCAN_INTERVAL)

    async def start(self) -> None:
        logger.info("ingestor_starting")
        while True:
            try:
                self._ch_execute_sync("SELECT 1")
                self.redis_client.ping()
                logger.info("dependencies_online")
                break
            except Exception as e:
                logger.warning("waiting_for_deps error=%s", e)
                await asyncio.sleep(2)

        task3 = asyncio.create_task(self.connect_ripe_ris())
        task4 = asyncio.create_task(self.scan_noisy_neighbors())
        task5 = asyncio.create_task(self.fetch_threat_intelligence())
        task6 = asyncio.create_task(self.detect_route_leaks())

        await asyncio.gather(task3, task4, task5, task6)


if __name__ == "__main__":
    ingestor = DataIngestor()
    asyncio.run(ingestor.start())
