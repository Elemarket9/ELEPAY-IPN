#!/usr/bin/env bash
set -euo pipefail
# Clearing-core load test on a disposable local PostgreSQL. Args: banks rounds per-round workers preparers
cd "$(dirname "$0")/.."
: "${IPN_LIBS:=ipn-app/target/lib}"
# Third-party runtime jars only (PostgreSQL JDBC, HikariCP, SLF4J API); run "mvn -B clean package" first.
PGJDBC_JAR=$(ls "$IPN_LIBS"/postgresql-*.jar "$IPN_LIBS"/HikariCP-*.jar "$IPN_LIBS"/slf4j-api-*.jar | paste -sd: -)
workspace=$(mktemp -d)
port=${IPN_TEST_PORT:-55471}
cleanup() { pg_ctl -D "$workspace/db" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$workspace"; }
trap cleanup EXIT
[[ "$port" =~ ^[0-9]{4,5}$ ]]
initdb -D "$workspace/db" -A trust -U ipn_owner --no-locale -E UTF8 >/dev/null
pg_ctl -D "$workspace/db" -l "$workspace/postgres.log" -o "-h 127.0.0.1 -k '' -p $port" -w start
export PGHOST=127.0.0.1 PGPORT=$port PGUSER=ipn_owner
createdb elepay_ipn_java_test
psql -X -v ON_ERROR_STOP=1 -d elepay_ipn_java_test -c 'CREATE ROLE ipn_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE'
psql -X -v ON_ERROR_STOP=1 -d elepay_ipn_java_test -c "CREATE ROLE ipn_maker NOLOGIN; CREATE ROLE ipn_checker NOLOGIN; CREATE ROLE ipn_emergency NOLOGIN"
for migration in ipn-schema/src/main/resources/db/migration/V*.sql; do
  psql -X -v ON_ERROR_STOP=1 --single-transaction -d elepay_ipn_java_test -f "$migration" >/dev/null
done
psql -X -v ON_ERROR_STOP=1 -d elepay_ipn_java_test -f scripts/bootstrap-development.sql >/dev/null
export IPN_OWNER_URL="jdbc:postgresql://127.0.0.1:$port/elepay_ipn_java_test" IPN_OWNER_USER=ipn_owner
export IPN_DB_URL="$IPN_OWNER_URL" IPN_DB_USER=ipn_app IPN_ENV=development
unset IPN_OWNER_PASSWORD IPN_DB_PASSWORD
mkdir -p "$workspace/classes"
mapfile -t SOURCES < <(find ipn-*/src -name '*.java' | sort)
javac --release 25 -Xlint:all -Werror -cp "$PGJDBC_JAR:$(ls ipn-verification/target/junit/junit-platform-console-standalone-*.jar)" -d "$workspace/classes" "${SOURCES[@]}"
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.ClearingLoadTest "$@"
