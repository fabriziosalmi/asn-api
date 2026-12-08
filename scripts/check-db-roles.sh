#!/usr/bin/env bash
# Starts the two databases, creates the service accounts and checks what each one
# may and may not do. For CI and disposable checkouts: it removes the volumes of
# the compose project it ran in.
set -euo pipefail

cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=asn-role-check
set -a; . ./.env; set +a
trap 'docker compose down -v >/dev/null 2>&1' EXIT

docker compose up -d --wait db-metadata db-timeseries
docker compose run --rm db-metadata-roles
docker compose run --rm db-timeseries-roles

pg() { # role password statement
  docker compose exec -T -e PGPASSWORD="$2" db-metadata \
    psql -q -v ON_ERROR_STOP=1 -h db-metadata -U "$1" -d "$POSTGRES_DB" -c "$3" >/dev/null 2>&1
}
ch() { # statement
  docker compose exec -T db-timeseries \
    clickhouse-client --user grafana_ro --password "$GRAFANA_DB_PASSWORD" --query "$1" >/dev/null 2>&1
}

failed=0
allowed() { "$@" || { echo "REFUSED, should work: ${*: -1}"; failed=1; }; }
denied() { if "$@"; then echo "ALLOWED, should fail: ${*: -1}"; failed=1; fi; }

api=(pg asn_api "$API_DB_PASSWORD")
engine=(pg asn_engine "$ENGINE_DB_PASSWORD")
grafana=(pg grafana_ro "$GRAFANA_DB_PASSWORD")

upsert="INSERT INTO asn_registry (asn) VALUES (64500) ON CONFLICT (asn) DO UPDATE SET total_score = 100"
allowed "${api[@]}" "$upsert"
allowed "${api[@]}" "INSERT INTO asn_whitelist (asn, reason) VALUES (64500, 'x') ON CONFLICT (asn) DO UPDATE SET reason = 'y'"
allowed "${api[@]}" "SELECT * FROM asn_registry r LEFT JOIN asn_signals s ON s.asn = r.asn"
allowed "${engine[@]}" "INSERT INTO asn_signals (asn) VALUES (64500) ON CONFLICT DO NOTHING"
allowed "${engine[@]}" "UPDATE asn_signals SET updated_at = NOW()"
allowed "${engine[@]}" "$upsert"
allowed "${engine[@]}" "SELECT * FROM asn_whitelist"
allowed "${grafana[@]}" "SELECT count(*) FROM asn_registry, asn_signals, asn_whitelist"

denied "${api[@]}" "UPDATE asn_signals SET updated_at = NOW()"
denied "${engine[@]}" "DELETE FROM asn_whitelist"
denied "${grafana[@]}" "UPDATE asn_registry SET total_score = 0"
no_role_may() {
  for statement in "DELETE FROM asn_registry" "DROP TABLE asn_signals" \
    "CREATE TABLE intruder (x int)" "COPY asn_registry TO PROGRAM 'true'"; do
    denied "$@" "$statement"
  done
}
no_role_may "${api[@]}"
no_role_may "${engine[@]}"
no_role_may "${grafana[@]}"

allowed ch "SELECT count() FROM bgp_events"
allowed ch "SELECT table FROM system.parts LIMIT 1"
denied ch "INSERT INTO bgp_events (asn) VALUES (1)"
denied ch "DROP TABLE bgp_events"
denied ch "TRUNCATE TABLE threat_events"
denied ch "CREATE TABLE intruder (x Int8) ENGINE = Memory"
denied ch "SELECT * FROM url('http://db-timeseries:8123/ping', 'LineAsString')"
denied ch "CREATE USER intruder"

[ "$failed" = 0 ] && echo "database accounts: ok"
exit "$failed"
