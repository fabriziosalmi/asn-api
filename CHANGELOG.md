# Changelog

All notable changes to the ASN Risk Intelligence Platform.

## [Unreleased]
### Security
- The API no longer uses orjson. Every release up to 3.13.0 has memory-safety
  defects (PYSEC-2026-4403 to 4406) and none fixes them. pydantic-core, already
  installed with pydantic, writes the same JSON.

## [7.5.4] - Separate ClickHouse accounts (Dec 2026)
### Breaking
- **`INGESTOR_DB_PASSWORD` is required.** Add it to `.env`, then run
  `docker compose up -d --build`. Without it Compose stops with a message and the
  running stack is left as it is.

### Security
- The API, the engine and the ingestor each have their own ClickHouse account
  (`asn_api`, `asn_engine`, `asn_ingestor`) with only the privileges their
  queries use, instead of sharing the administrator account. `API_DB_PASSWORD`
  and `ENGINE_DB_PASSWORD` now cover Postgres and ClickHouse.
- A privilege granted by hand to one of these accounts, or to Grafana's, is
  removed at the next `up`.

## [7.5.3] - Least-privilege database accounts (Dec 2026)
### Breaking
- **`API_DB_PASSWORD` and `ENGINE_DB_PASSWORD` are required.** Add both to
  `.env` before upgrading, then run
  `docker compose up -d --build --remove-orphans`. Without them Compose stops
  with a message and the running stack is left as it is.
- **Migrations need the owner account.** The services can no longer change the
  schema: see "Database Migrations" in `docs/guide/configuration.md`.
- **Grafana's ClickHouse panels need `GRAFANA_DB_PASSWORD`** too, not only the
  Postgres ones.

### Security
- The API and the engine log in to Postgres as `asn_api` and `asn_engine`, which
  are not superusers and hold only the privileges their queries use.
- Grafana reads ClickHouse as `grafana_ro`, which can only SELECT. It used the
  application account, which could create and drop tables and, with `url()`,
  reach other services on the internal network.
- The accounts are created by `db-metadata-roles` and `db-timeseries-roles` on
  every `up`; `db-metadata-roles` replaces `db-grafana-role`.

## [7.5.2] - Audit remediation (Dec 2026)
### Breaking
- **Whitelist changes need `API_ADMIN_KEY`.** The read key can no longer call
  `POST /v1/whitelist`. Set a second key of at least 32 characters; until then
  the route answers 403.
- **The WebSocket no longer reads `?api_key=`.** Send the `X-API-Key` header, or
  from a browser offer the subprotocols `["x-api-key", KEY]`.
- **`CHANGE_ME` placeholders are refused at startup** by the API and the engine.
  On an existing database, change the password inside the database as well
  (`ALTER USER`), because the volume keeps the one it was created with.
- **Grafana needs `GRAFANA_DB_PASSWORD`.** It no longer connects to Postgres as
  the database superuser. Add the variable to `.env` and run
  `docker compose up -d`; until then the Postgres panels do not load.

### Added
- `API_READ_KEYS`: one named read key per consumer. Removing an entry and
  running `docker compose up -d` revokes that key only. The API logs the name of
  the key used on each authenticated request, never the key.

### Security
- Grafana reads Postgres through `grafana_ro`, which can only SELECT from the
  three application tables, and its container no longer receives the superuser
  password. A one-shot `db-grafana-role` service creates the role on every
  `up`, so existing volumes get it too.
- Backups are taken with `--no-privileges`, so a dump restores into a database
  where `grafana_ro` does not exist yet.
- A key still sent in the URL is redacted from the uvicorn logs.
- `scripts/generate-secrets.sh` writes `.env` readable by its owner only.
- Bulk checks reject out-of-range ASNs and history rejects `days`/`limit` below 1
  with 422 instead of failing in the database.
- Spamhaus entries broader than /8 (IPv4) are rejected.

### Removed
- The URLhaus feed. Its legacy export URL answers 410 Gone, so it was no longer
  delivering any data.

### Fixed
- The engine and the Alembic migrations name the `psycopg2` driver, so a fresh
  build starts with SQLAlchemy 2.1.
- Whitelisting an ASN that was never scored no longer returns 500, and a
  whitelisted ASN gets score 100 at once instead of at its next rescoring.
- `/v1/stream` delivers score updates: the engine now publishes them.
- A failed ClickHouse query aborts the scoring instead of being read as 0, so the
  previous score is kept.
- With AS path prepending the recorded upstream was the origin itself. Rows
  already stored keep the old value until they expire (90 days).
- CINS addresses are matched when they fall inside an announced
  prefix (longest match), not only when they equal its network address. Expect
  more malware detections, and therefore lower scores for the origins involved.
- A new ASN no longer gets the PeeringDB bonus before PeeringDB has answered,
  and an unanswered lookup is retried (at most every 6 hours per ASN). Rows
  already stored are not changed.
- The documentation no longer lists the botnet C2, phishing, route withdrawal
  and Tier-1 rules: nothing feeds them, so they never change a score.
- The first threat correlation waits 5 minutes for routes instead of running on
  an empty table and then sleeping 6 hours. A cycle with no routes or a store
  error is retried after 5 minutes, one with no feed answering after an hour.
- A threat feed answering with an error status is logged.
- Feed downloads and route matching no longer run on the ingestor's event loop,
  and Spamhaus matching is one binary search per route. A correlation no longer
  stalls the BGP stream.
- The `THREAT_MALWARE` description now says what was observed (hosts on the CINS
  Army list) instead of claiming malware distribution. The code is unchanged.
- The ingestor healthcheck authenticates to ClickHouse.
- The documented ClickHouse backup works (a dedicated `backups` disk and volume),
  restore is documented, and the health check script uses the published port.
- `asn-api` and `asn-engine` have no fixed `container_name`, so `--scale` works.
  Scripts that addressed `asn_api_gateway` or `asn_worker_scoring` must use the
  service name.

_Also in 7.5.2, from the first audit pass (Sep 2026) and the weeks after 7.5.1:_

### Build and licence
- The project is now MIT licensed (it was under a custom non-commercial
  licence). `DATA_SOURCES.md` lists the terms of the upstream feeds.
- The API installs `greenlet`, which its async database engine needs.

### Fixed
- **Internal control plane no longer reachable from the edge**: nginx blocked
  only `/api/metrics`, so `DELETE /api/v1/internal/cache/{asn}` was proxied to
  the public internet. Added a matching `^~ /api/v1/internal/` deny, which also
  makes the claim in `docs/architecture/index.md` true.
- **Database deadlines**: neither Postgres nor ClickHouse had any timeout, so a
  store that accepted connections and answered slowly pinned request handlers
  (and ClickHouse pool threads, for up to the driver's 300s default) until nginx
  cut the connection at 60s. All three services now set connect and
  statement/receive timeouts, sized under the proxy's budget on the API.
- **Credential fail-fast now matches the README**: `POSTGRES_USER` and
  `POSTGRES_PASSWORD` were required but unconstrained, and docker compose turns
  an unset variable into an empty string, which satisfies a bare `str`. Both now
  carry `min_length=1`, so a missing credential fails at startup naming the
  field instead of at the first query.
- **`CORS_ORIGINS` in `.env.example`** was `*`, contradicting the README's own
  production advice two sections away, and `.env.example` is what the quickstart
  and CI copy. Now defaults to the documented `http://localhost:3000`.

### Changed
- **Pinned the two stateful images** (`clickhouse-server:26.6`, `grafana:13.0`)
  that were on `latest`, since the documented monthly maintenance step is
  `docker-compose pull && docker-compose up -d` — which could move a database
  across major versions on a live volume.

### Documentation
- `docs/api/schema.md`: the error-envelope contract now records that
  `GET /feeds/edl` is the exception and returns an empty `text/plain` body.
- `docs/guide/configuration.md`: replaced the `alembic revision --autogenerate`
  instruction, which silently emits an empty migration because
  `migrations/env.py` sets `target_metadata = None`, with the hand-written form
  plus a note explaining why.

## [7.5.1] - Complete the Signals & Dynamic Upstreams (Jul 2026)
### Added
- **Three remaining signals now populated** from real data (no fabrication):
  - `whois_entropy` — Shannon entropy of the enriched holder name (generated
    names score high; penalised above 4.5).
  - `prefix_granularity_score` — percentage of the ASN's prefixes that are
    more-specifics of another prefix it also announces (self de-aggregation).
  - `spam_emission_rate` — fraction of the ASN's prefixes flagged by Spamhaus.
  With this, every scoring rule that reads `asn_signals` is now fed by live data.
- Scorer unit tests for `_shannon_entropy` and `_prefix_granularity`.

### Changed
- **nginx uses a dynamic resolver** (Docker embedded DNS `127.0.0.11`) with
  variable-based `proxy_pass` instead of static `upstream` blocks. A backend
  container recreated with a new IP is now picked up automatically — no proxy
  restart needed, eliminating the stale-upstream 502 after a redeploy.

## [7.5.0] - Scoring Activation & Reliability (Jul 2026)
### Added
- **Live routing-hygiene signals**: the scoring engine now derives `has_bogon_ads`,
  `is_stub_but_transit` and RPKI validity (`rpki_invalid_percent`/`rpki_unknown_percent`)
  from the local BGP view and RIPE Stat (cached 6h, circuit-breaker gated). Previously
  these signals were never populated and their penalties never fired.
- **Threat-signal materialization**: ingestor detections in ClickHouse (`threat_events`)
  are now aggregated into `asn_signals` (spamhaus/malware/route-leak), so Category-B
  scoring reflects real detections instead of insert-time defaults.
- **Scorer test suite**: expanded from 2 to 53 unit tests (every penalty, cap, bonus,
  clamping, risk-level threshold, and the bogon/stub/RPKI helpers).

### Changed
- **Rate limiting is now per real client IP** (reads `X-Real-IP`/`X-Forwarded-For` set by
  nginx + uvicorn `--proxy-headers`) instead of collapsing all traffic into the nginx
  container's IP (a single global bucket).
- **Rate limiter fails OPEN** on a Redis outage (serves the request, logs loudly) and
  **`/health`, `/`, `/metrics` are exempt** — a Redis blip no longer 503s every request
  or kills liveness probes. (Reverses the 7.4.1 "returns 503" behavior, which was worse.)
- **`/feeds/edl` now requires `X-API-Key`** — previously it exposed the full scored-ASN
  inventory to anonymous callers. ⚠️ EDL consumers must now send the key (Palo Alto /
  Fortinet EDL sources support a custom header).
- **WebSocket auth** accepts the `X-API-Key` handshake header (query param kept as
  fallback); nginx access log no longer records the query string, keeping the key out of logs.
- **`/metrics`** is blocked at the edge (nginx returns 403 for `/api/metrics`).
- Enrichment (RIPE/PeeringDB) no longer runs on every re-score of an already-known ASN.

### Fixed
- **ClickHouse thread-safety**: the API used a single non-thread-safe `clickhouse-driver`
  client across a 20-thread pool → protocol corruption under concurrency. Now one client
  per pool thread (`threading.local`).
- **nginx would not start** on open-source nginx: removed the NGINX-Plus-only
  `health_check_timeout` directive that failed `nginx -t`.
- **Broken CI**: the 7.4.1 `min_length=32` secret constraint broke the whole test suite
  (conftest/CI used a 15-char key); also fixed an unused import (ruff) and applied `black`.
  Test suite is green again (119 tests) and lint-clean.
- **WebSocket pubsub leak**: the per-connection Redis pubsub is now closed on disconnect.

## [7.4.1] - Security Hardening (Apr 2026)
### Fixed
- **CORS Wildcard**: Removed `*` default, now requires explicit `CORS_ORIGINS` configuration.
- **API Key Validation**: Added `min_length=32` requirement for API secret keys.
- **Rate Limit Bypass**: Fixed fallback that disabled rate limiting when Redis was unavailable (now returns 503).
- **GitLab CI Credentials**: Removed hardcoded `POSTGRES_PASSWORD` from CI variables.

### Changed
- **Nginx Health Check**: Now proxies to upstream API instead of returning static OK.
- **ASN Validation**: Added range validation in scorer engine (1-4,294,967,295).

## [7.2.0] - P3 Hardening (Mar 2026)
### Added
- **Load Testing**: Locust load test suite with two user profiles and performance targets.
- **CI Matrix**: GitHub Actions tests against Python 3.11 + 3.12.
- **Docker Hardening**: Multi-stage builds, non-root `appuser`, health checks on all containers.
- **Data Retention**: ClickHouse TTL policies (BGP 90d, threats 180d, API logs 30d).
- **Redis Config**: `maxmemory 256mb` with `allkeys-lru` eviction.

## [7.1.0] - P2 Improvements (Mar 2026)
### Added
- **Pydantic Settings**: Validated configuration via `api_settings.py` and `engine_settings.py`.
- **Structured JSON Logging**: `python-json-logger` across all services, configurable via `LOG_FORMAT`.
- **Error Envelope**: Standardized `{error, code, request_id}` on all error responses.
- **Cache Invalidation**: Scorer busts Redis cache after score updates.
- **Correlation IDs**: `trace_id` propagated from API middleware through Celery to scorer.
- **History Pagination**: `/v1/asn/{asn}/history` supports `offset` and `limit` query params.
- **Alembic Migrations**: Baseline migration matching init.sql schema.
- **FastAPI Lifespan**: Proper startup/shutdown with Redis cleanup.

## [7.0.0] - State-of-the-Art Overhaul (Mar 2026)
### Changed (Breaking)
- **API Versioning**: All endpoints now under `/v1/` prefix. Legacy routes supported but hidden.
- **Async Redis**: Replaced sync `redis.Redis` with `redis.asyncio.Redis`.
- **No Default Credentials**: `POSTGRES_USER`, `POSTGRES_PASSWORD`, `API_SECRET_KEY` are required.
- **Unified Env Vars**: `DB_HOST`/`CLICKHOUSE_HOST` renamed to `DB_META_HOST`/`DB_TS_HOST`.

### Added
- **CORS Middleware**: Configurable via `CORS_ORIGINS` env var.
- **Atomic Rate Limiting**: Redis Lua script replacing racy INCR+EXPIRE.
- **ASN Validation**: 1-4,294,967,295 range check returns 400.
- **Stable ETags**: SHA256-based instead of Python `hash()`.
- **Auth Logging**: Failed authentication attempts logged with client IP.
- **DB Pool Tuning**: `pool_size=20`, `max_overflow=10`, `pool_pre_ping=True`.
- **DB Indexes**: `idx_signals_asn`, `idx_whitelist_asn`.
- **Pre-commit Hooks**: ruff, black, detect-private-key.
- **pip-audit**: Dependency security scanning in CI.

### Removed
- Unused `pandas` and `numpy` from engine requirements.
- All `print()` calls replaced with structured `logger` calls.
- Bare `except:` clauses replaced with typed exception handling.

## [Phase 6] - Enterprise Hardening (Mar 2026)
### Added
- Disabled Grafana anonymous admin access; hardened API key gateway.
- Distributed Tracing (`X-Trace-ID`) and `/health` endpoint.
- Circuit Breaker pattern for RIPEstat/PeeringDB enrichment.
- Redis-backed Rate Limiting and ClickHouse Materialized Views.
- Nginx Reverse Proxy and Docker resource limits.
- Multi-prefix BGP parsing and exponential backoff for ingestor.

## [Phase 5] - BGP Forensics (Jan 2026)
### Added
- DDoS Sponge Detection via Blackhole communities.
- Traffic Engineering Chaos: excessive AS Path Prepending detection.
- Space Squatting: RIR allocation validation.
- New forensic signals: `ddos_blackhole_count`, `excessive_prepending_count`.

## [Phase 4] - Advanced Intelligence (Jan 2026)
### Added
- Downstream Risk Analysis ("Cone of Silence" algorithm).
- Zombie ASN Detection.
- WHOIS Entropy Scoring.
- Peer Pressure Dashboard.

## [Phase 3] - Production Readiness (Jan 2026)
### Added
- Automated Test Suite (`pytest`).
- CI/CD: GitLab CI pipeline.
- Rate Limiting strategy documentation.

## [Phase 2] - Intelligence Features (Dec 2025)
### Added
- BGP Topology Visualization.
- Route Leak Detection.
- Predictive Stability (ML-based).

## [Phase 1] - MVP (Dec 2025)
### Added
- Real threat feeds (Spamhaus, URLhaus, PhishTank).
- API authentication with API keys.
- Historical score timeline.
- PeeringDB enrichment.
- Whitelist management.
- System health monitoring.
- Bulk analysis endpoint.
