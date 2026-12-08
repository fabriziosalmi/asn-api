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
    psql -q -v ON_ERROR_STOP=1 -h db-metadata -U "$1" -d "$POSTGRES_DB" -c "$3" </dev/null >/dev/null 2>&1
}
# stdin is closed: with an INSERT, clickhouse-client would wait for more rows.
ch() { # user password statement
  docker compose exec -T db-timeseries \
    clickhouse-client --user "$1" --password "$2" --query "$3" </dev/null >/dev/null 2>&1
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

ch_api=(ch asn_api "$API_DB_PASSWORD")
ch_engine=(ch asn_engine "$ENGINE_DB_PASSWORD")
ch_ingestor=(ch asn_ingestor "$INGESTOR_DB_PASSWORD")
ch_grafana=(ch grafana_ro "$GRAFANA_DB_PASSWORD")

# The ingestor's inserts also feed the materialized views.
allowed "${ch_ingestor[@]}" "INSERT INTO bgp_events (timestamp, asn, prefix, event_type) VALUES (now(), 64500, '192.0.2.0/24', 'announce')"
allowed "${ch_ingestor[@]}" "INSERT INTO threat_events (timestamp, asn, source, category) VALUES (now(), 64500, 'check', 'spamhaus')"
allowed "${ch_ingestor[@]}" "SELECT count() FROM bgp_events"
allowed "${ch_api[@]}" "INSERT INTO api_requests (timestamp, endpoint) VALUES (now(), '/check')"
allowed "${ch_api[@]}" "SELECT count() FROM asn_score_history"
allowed "${ch_api[@]}" "SELECT count() FROM bgp_events"
allowed "${ch_engine[@]}" "INSERT INTO asn_score_history (timestamp, asn, score) VALUES (now(), 64500, 100)"
for table in bgp_events threat_events daily_metrics forensic_metrics; do
  allowed "${ch_engine[@]}" "SELECT count() FROM $table"
done
allowed "${ch_grafana[@]}" "SELECT count() FROM bgp_events"
allowed "${ch_grafana[@]}" "SELECT table FROM system.parts LIMIT 1"

denied "${ch_api[@]}" "INSERT INTO bgp_events (asn) VALUES (1)"
denied "${ch_api[@]}" "SELECT count() FROM threat_events"
denied "${ch_engine[@]}" "INSERT INTO bgp_events (asn) VALUES (1)"
denied "${ch_engine[@]}" "INSERT INTO threat_events (asn) VALUES (1)"
denied "${ch_ingestor[@]}" "INSERT INTO asn_score_history (asn) VALUES (1)"
denied "${ch_ingestor[@]}" "SELECT count() FROM api_requests"
denied "${ch_ingestor[@]}" "SELECT source FROM threat_events"
denied "${ch_grafana[@]}" "INSERT INTO bgp_events (asn) VALUES (1)"

no_user_may() {
  for statement in "DROP TABLE bgp_events" "TRUNCATE TABLE threat_events" \
    "ALTER TABLE bgp_events DELETE WHERE 1" \
    "CREATE TABLE intruder (x Int8) ENGINE = Memory" "CREATE USER intruder" \
    "SELECT * FROM url('http://db-timeseries:8123/ping', 'LineAsString')"; do
    denied "$@" "$statement"
  done
}
no_user_may "${ch_api[@]}"
no_user_may "${ch_engine[@]}"
no_user_may "${ch_ingestor[@]}"
no_user_may "${ch_grafana[@]}"

[ "$failed" = 0 ] && echo "database accounts: ok"
exit "$failed"
