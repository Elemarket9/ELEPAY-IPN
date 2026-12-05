#!/usr/bin/env bash
# A private disposable PostgreSQL database on loopback (no real accounts or external services).
set -euo pipefail
workspace=$(mktemp -d)
port=${IPN_TEST_PORT:-55467}
cleanup() { pg_ctl -D "$workspace/db" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$workspace"; }
trap cleanup EXIT
initdb -D "$workspace/db" -A trust -U ipn_owner --no-locale -E UTF8 >/dev/null
pg_ctl -D "$workspace/db" -l "$workspace/postgres.log" -o "-h 127.0.0.1 -k '' -p $port" -w start
export PGHOST=127.0.0.1 PGPORT=$port PGUSER=ipn_owner
createdb elepay_ipn_test
psql -X -v ON_ERROR_STOP=1 -d elepay_ipn_test -c 'CREATE ROLE ipn_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE'
export IPN_DB_DSN="host=127.0.0.1 port=$port dbname=elepay_ipn_test user=ipn_owner"
python3 -m ipn.server init-db --demo --runtime-role ipn_app
export IPN_TEST_DSN="host=127.0.0.1 port=$port dbname=elepay_ipn_test user=ipn_app"
python3 -m pytest -q "$@"
IPN_DB_DSN="$IPN_TEST_DSN" python3 -m ipn.server audit
