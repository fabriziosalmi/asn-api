#!/bin/sh
# Creates or updates the ClickHouse accounts of the services, each with only the
# privileges its queries need. Compose runs this on every `up`.
# CLICKHOUSE_USER stays the administrator (this script, backups, restores);
# clickhouse-client takes its credentials from the environment.
# A new table or a new kind of query needs a grant here.
set -eu

for variable in API_DB_PASSWORD ENGINE_DB_PASSWORD INGESTOR_DB_PASSWORD; do
    eval "value=\${$variable:-}"
    case "$value" in
    "" | CHANGE_ME*)
        echo "$variable is not set (see .env.example)" >&2
        exit 1
        ;;
    esac
done

tries=0
until clickhouse-client --host "$CH_HOST" --query "SELECT 1" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || { echo "ClickHouse did not become ready" >&2; exit 1; }
    sleep 1
done

# account NAME PASSWORD GRANTS
# Only the hash goes to the server, so no quoting issue and no password in its
# logs. REPLACE OPTION swaps the grants in one step: a running service is never
# left without them, and a grant removed here is removed there.
account() {
    hash=$(printf '%s' "$2" | sha256sum | cut -d ' ' -f 1)
    clickhouse-client --host "$CH_HOST" --multiquery <<SQL
CREATE USER IF NOT EXISTS $1 IDENTIFIED WITH sha256_hash BY '$hash';
ALTER USER $1 IDENTIFIED WITH sha256_hash BY '$hash';
GRANT $3 TO $1 WITH REPLACE OPTION;
SQL
}

db="\`$CH_DATABASE\`"
account asn_api "$API_DB_PASSWORD" \
    "INSERT ON $db.api_requests, SELECT ON $db.asn_score_history, SELECT ON $db.bgp_events"
account asn_engine "$ENGINE_DB_PASSWORD" \
    "INSERT ON $db.asn_score_history, SELECT ON $db.bgp_events, SELECT ON $db.threat_events, SELECT ON $db.daily_metrics, SELECT ON $db.forensic_metrics"
# The materialized views run as whoever inserts, so the ingestor also needs to
# read the columns threat_daily_mv takes from threat_events.
account asn_ingestor "$INGESTOR_DB_PASSWORD" \
    "INSERT ON $db.bgp_events, SELECT ON $db.bgp_events, INSERT ON $db.threat_events, SELECT(timestamp, asn) ON $db.threat_events"

case "${GRAFANA_DB_PASSWORD:-}" in
"" | CHANGE_ME*)
    # Not an error: failing here would also keep the API and the proxy down.
    echo "GRAFANA_DB_PASSWORD is not set: no Grafana user, its panels will not load" >&2
    ;;
*)
    account grafana_ro "$GRAFANA_DB_PASSWORD" "SELECT ON $db.*, SELECT ON system.parts"
    ;;
esac
echo "ClickHouse users are ready"
