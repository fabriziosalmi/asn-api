#!/bin/sh
# Creates or replaces grafana_ro, the SELECT-only ClickHouse account of the
# dashboards. Compose runs this on every `up`. clickhouse-client takes the admin
# credentials from CLICKHOUSE_USER and CLICKHOUSE_PASSWORD.
set -eu

case "${GRAFANA_DB_PASSWORD:-}" in
"" | CHANGE_ME*)
    # Not an error: failing here would also keep Grafana and the proxy down.
    echo "GRAFANA_DB_PASSWORD is not set: no Grafana user, its panels will not load" >&2
    exit 0
    ;;
esac

tries=0
until clickhouse-client --host "$CH_HOST" --query "SELECT 1" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || { echo "ClickHouse did not become ready" >&2; exit 1; }
    sleep 1
done

# Only the hash goes to the server, so no quoting issue and no password in its logs.
hash=$(printf '%s' "$GRAFANA_DB_PASSWORD" | sha256sum | cut -d ' ' -f 1)

clickhouse-client --host "$CH_HOST" --multiquery <<SQL
CREATE USER OR REPLACE grafana_ro IDENTIFIED WITH sha256_hash BY '$hash';
GRANT SELECT ON \`$CH_DATABASE\`.* TO grafana_ro;
GRANT SELECT ON system.parts TO grafana_ro;
SQL
echo "ClickHouse user grafana_ro is ready"
