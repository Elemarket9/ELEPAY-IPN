#!/usr/bin/env bash
# Network stress test on a disposable local PostgreSQL: many banks paying each other at once, end to end.
# Usage: scripts/run-network-stress.sh [banks] [transfers_per_bank] [clearing_lanes] [authority_processes] [senders] [responders] [max_amount]
# Build first: mvn -B clean package. Prints progress every 5 s and a STRESS RESULT / LATENCY / INTEGRITY report.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${IPN_LIBS:=ipn-app/target/lib}"
LIBS=$(ls "$IPN_LIBS"/postgresql-*.jar "$IPN_LIBS"/HikariCP-*.jar "$IPN_LIBS"/slf4j-api-*.jar | paste -sd: -)
JUNIT_JAR=$(ls ipn-verification/target/junit/junit-platform-console-standalone-*.jar)
umask 077
workspace=$(mktemp -d)
port=${IPN_TEST_PORT:-55481}
keep=${IPN_STRESS_KEEP_LOG:-}
pg_max_connections="${IPN_STRESS_PG_MAX_CONNECTIONS:-700}"
pg_shared_buffers="${IPN_STRESS_PG_SHARED_BUFFERS:-1GB}"
pg_max_wal_size="${IPN_STRESS_PG_MAX_WAL_SIZE:-8GB}"
pg_log_lock_waits="${IPN_STRESS_PG_LOG_LOCK_WAITS:-on}"
stress_xmx="${IPN_STRESS_XMX:-3g}"
cleanup() {
  [[ -n "$keep" ]] && cp "$workspace/postgres.log" "$keep" 2>/dev/null || true
  pg_ctl -D "$workspace/db" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$workspace"
}
trap cleanup EXIT
[[ "$port" =~ ^[0-9]{4,5}$ ]]
initdb -D "$workspace/db" -A trust -U ipn_owner --no-locale -E UTF8 >/dev/null
pg_ctl -D "$workspace/db" -l "$workspace/postgres.log" -o "-h 127.0.0.1 -k '' -p $port -c max_connections=$pg_max_connections -c shared_buffers=$pg_shared_buffers -c max_wal_size=$pg_max_wal_size -c log_lock_waits=$pg_log_lock_waits" -w start >/dev/null
export PGHOST=127.0.0.1 PGPORT=$port PGUSER=ipn_owner
createdb elepay_ipn_stress
psql -X -q -v ON_ERROR_STOP=1 -d elepay_ipn_stress -c 'CREATE ROLE ipn_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE'
psql -X -q -v ON_ERROR_STOP=1 -d elepay_ipn_stress -c "CREATE ROLE ipn_maker NOLOGIN; CREATE ROLE ipn_checker NOLOGIN; CREATE ROLE ipn_emergency NOLOGIN"
for migration in ipn-schema/src/main/resources/db/migration/V*.sql; do
  psql -X -q -v ON_ERROR_STOP=1 --single-transaction -d elepay_ipn_stress -f "$migration" >/dev/null
done
psql -X -q -v ON_ERROR_STOP=1 -d elepay_ipn_stress -f scripts/bootstrap-development.sql >/dev/null
export IPN_OWNER_URL="jdbc:postgresql://127.0.0.1:$port/elepay_ipn_stress" IPN_OWNER_USER=ipn_owner
export IPN_DB_URL="$IPN_OWNER_URL" IPN_DB_USER=ipn_app IPN_ENV=development
unset IPN_OWNER_PASSWORD IPN_DB_PASSWORD
mkdir -p "$workspace/classes"
mapfile -t SOURCES < <(find ipn-*/src -name '*.java' | sort)
javac --release 25 -Xlint:all -Werror -cp "$LIBS:$JUNIT_JAR" -d "$workspace/classes" "${SOURCES[@]}"
export IPN_TEST_CLASSPATH="$workspace/classes:$LIBS:ipn-iso20022/src/main/resources"
java "-Xmx${stress_xmx}" -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.verification.NetworkStressTest "$@"
echo "deadlocks_in_server_log=$(grep -c 'deadlock detected' "$workspace/postgres.log" || true)"
