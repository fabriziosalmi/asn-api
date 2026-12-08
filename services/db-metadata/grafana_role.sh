#!/bin/sh
# Creates or updates grafana_ro, the SELECT-only role the dashboards connect
# with. Compose runs this on every `up`, so it also reaches databases created
# before the role existed (init.sql only runs on an empty volume).
set -eu

case "${GRAFANA_DB_PASSWORD:-}" in
"" | CHANGE_ME*)
    # Not an error: failing here would also keep Grafana and the proxy down.
    echo "GRAFANA_DB_PASSWORD is not set: no Grafana role, its Postgres panels will not load" >&2
    exit 0
    ;;
esac

# Over TCP: during first initialisation the server only listens on its socket,
# so this waits until init.sql has created the tables.
tries=0
until pg_isready -q; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || { echo "Postgres did not become ready" >&2; exit 1; }
    sleep 1
done

psql -q -v ON_ERROR_STOP=1 <<'SQL'
\getenv password GRAFANA_DB_PASSWORD
BEGIN;
SELECT 'CREATE ROLE grafana_ro'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'grafana_ro') \gexec
ALTER ROLE grafana_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD :'password';
SELECT format('GRANT CONNECT ON DATABASE %I TO grafana_ro', current_database()) \gexec
GRANT USAGE ON SCHEMA public TO grafana_ro;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM grafana_ro;
GRANT SELECT ON asn_registry, asn_signals, asn_whitelist TO grafana_ro;
COMMIT;
SQL
echo "grafana_ro is ready"
