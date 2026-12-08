#!/bin/sh
# Creates or updates the Postgres accounts of the services, none of them a
# superuser, with only the privileges their queries need. Compose runs this on
# every `up`, so it also reaches databases created earlier (init.sql only runs on
# an empty volume). A new table or a new kind of query needs a grant here.
set -eu

for variable in API_DB_PASSWORD ENGINE_DB_PASSWORD; do
    eval "value=\${$variable:-}"
    case "$value" in
    "" | CHANGE_ME*)
        echo "$variable is not set (see .env.example)" >&2
        exit 1
        ;;
    esac
done

# Over TCP: during first initialisation the server only listens on its socket,
# so this waits until init.sql has created the tables.
tries=0
until pg_isready -q; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || { echo "Postgres did not become ready" >&2; exit 1; }
    sleep 1
done

psql -q -v ON_ERROR_STOP=1 <<'SQL'
\getenv api_password API_DB_PASSWORD
\getenv engine_password ENGINE_DB_PASSWORD
BEGIN;
SELECT format('CREATE ROLE %I', name)
FROM (VALUES ('asn_api'), ('asn_engine')) AS wanted (name)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = name) \gexec
ALTER ROLE asn_api WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD :'api_password';
ALTER ROLE asn_engine WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD :'engine_password';
SELECT format('GRANT CONNECT ON DATABASE %I TO asn_api, asn_engine', current_database()) \gexec
GRANT USAGE ON SCHEMA public TO asn_api, asn_engine;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM asn_api, asn_engine;
GRANT SELECT, INSERT, UPDATE ON asn_registry TO asn_api, asn_engine;
GRANT SELECT ON asn_signals TO asn_api;
GRANT SELECT, INSERT, UPDATE ON asn_signals TO asn_engine;
GRANT SELECT, INSERT, UPDATE ON asn_whitelist TO asn_api;
GRANT SELECT ON asn_whitelist TO asn_engine;
COMMIT;
SQL

case "${GRAFANA_DB_PASSWORD:-}" in
"" | CHANGE_ME*)
    # Not an error: failing here would also keep the API and the proxy down.
    echo "GRAFANA_DB_PASSWORD is not set: no Grafana role, its panels will not load" >&2
    ;;
*)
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
    ;;
esac
echo "Postgres roles are ready"
