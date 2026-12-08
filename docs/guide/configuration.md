# Configuration

## Overview

All services use **Pydantic Settings** for validated configuration. Invalid or missing required values cause a startup error with a clear message.

## Environment Variables

Create a `.env` file from the template:

```bash
cp .env.example .env
```

### Required Variables

| Variable | Description |
|----------|-------------|
| `POSTGRES_USER` | PostgreSQL username |
| `POSTGRES_PASSWORD` | PostgreSQL password |
| `API_DB_PASSWORD` | Password of `asn_api`, the account of the API in Postgres and ClickHouse |
| `ENGINE_DB_PASSWORD` | Password of `asn_engine`, the account of the engine in Postgres and ClickHouse |
| `INGESTOR_DB_PASSWORD` | Password of `asn_ingestor`, the account of the ingestor in ClickHouse |
| `API_SECRET_KEY` | API authentication key (`openssl rand -hex 32`) |

### Database Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `POSTGRES_DB` | asn_registry | PostgreSQL database name |
| `DB_META_HOST` | db-metadata | PostgreSQL host |
| `DB_TS_HOST` | db-timeseries | ClickHouse host |
| `CLICKHOUSE_USER` | default | ClickHouse administrator, for setup and backups; the services use their own accounts |
| `CLICKHOUSE_PASSWORD` | (empty) | ClickHouse password |
| `REDIS_HOST` | broker-cache | Redis host |
| `BROKER_URL` | redis://broker-cache:6379/0 | Celery broker URL |

### API Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `CACHE_TTL` | 60 | API cache duration in seconds (0-3600) |
| `API_RATE_LIMIT` | 100 | Requests per minute per IP (1-10000) |
| `API_ADMIN_KEY` | (empty) | Key for whitelist changes; if empty they are refused |
| `API_READ_KEYS` | (empty) | More read keys as `name:key,name:key`, revocable one at a time |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated allowed origins (`*` disables credentialed requests) |

### Logging Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `LOG_FORMAT` | json | Log format: `json` or `text` |
| `LOG_LEVEL` | INFO | Log level: DEBUG, INFO, WARNING, ERROR |

### Pool Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `DB_POOL_SIZE` | 20 | PostgreSQL connection pool size (1-100) |
| `DB_MAX_OVERFLOW` | 10 | Max overflow connections (0-50) |

### Engine Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `ENRICHMENT_TIMEOUT` | 3 | External API timeout in seconds (1-30) |
| `CIRCUIT_BREAKER_THRESHOLD` | 5 | Failures before circuit opens (1-50) |
| `CIRCUIT_BREAKER_COOLDOWN` | 300 | Cooldown period in seconds (30-3600) |

### Grafana

| Variable | Default | Description |
|----------|---------|-------------|
| `GRAFANA_ADMIN_PASSWORD` | (required) | Grafana admin password — no default, must be set explicitly |
| `GRAFANA_DB_PASSWORD` | (empty) | Password of `grafana_ro`, the SELECT-only account of the dashboards in Postgres and ClickHouse; if empty the panels do not load |

## Docker Compose Overrides

For production, create a `docker-compose.override.yml`:

```yaml
services:
  asn-api:
    deploy:
      replicas: 3

  db-metadata:
    volumes:
      - /data/postgres:/var/lib/postgresql/data

  db-timeseries:
    volumes:
      - /data/clickhouse:/var/lib/clickhouse
```

## Database Migrations

Schema changes are managed with Alembic. `POSTGRES_USER` owns the schema; the
accounts of the services cannot change it, so run migrations as the owner:

```bash
set -a; . ./.env; set +a
migrate() { docker compose run --rm -e POSTGRES_USER -e POSTGRES_PASSWORD asn-api alembic "$@"; }

# For existing databases (mark current schema as baseline)
migrate stamp 001_baseline

# For new databases
migrate upgrade head

# After a migration that adds a table or a kind of query, add the grant to
# services/db-metadata/roles.sh and apply it
docker compose run --rm db-metadata-roles
```

Write a new migration with `cd services/api && alembic revision -m "description"`.

Migrations are **written by hand**. `migrations/env.py` sets `target_metadata = None`
because the project has no declarative SQLAlchemy models, so `--autogenerate` would
emit an empty migration rather than detecting your change.

## Resource Allocation

Recommended resources for production:

| Service | CPU | Memory |
|---------|-----|--------|
| API | 0.5 core | 512MB |
| Engine | 1 core | 1GB |
| Ingestor | 0.5 core | 512MB |
| PostgreSQL | 0.5 core | 512MB |
| ClickHouse | 1 core | 2GB |
| Redis | - | 256MB (capped) |
