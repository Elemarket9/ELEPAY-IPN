#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PGJDBC_JAR:?Set PGJDBC_JAR to a PostgreSQL JDBC 42.7.11 JAR}"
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
for migration in src/main/resources/db/migration/V*.sql; do
  psql -X -v ON_ERROR_STOP=1 --single-transaction -d elepay_ipn_java_test -f "$migration" >/dev/null
done
psql -X -v ON_ERROR_STOP=1 -d elepay_ipn_java_test -f scripts/bootstrap-development.sql >/dev/null
export IPN_OWNER_URL="jdbc:postgresql://127.0.0.1:$port/elepay_ipn_java_test" IPN_OWNER_USER=ipn_owner
export IPN_DB_URL="$IPN_OWNER_URL" IPN_DB_USER=ipn_app IPN_ENV=development
unset IPN_OWNER_PASSWORD IPN_DB_PASSWORD
mkdir -p "$workspace/classes"
mapfile -t SOURCES < <(find src/main/java src/test/java -name '*.java' | sort)
javac --release 25 -Xlint:all -Werror -cp "$PGJDBC_JAR" -d "$workspace/classes" "${SOURCES[@]}"
java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.SecurityChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.PostgresChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.ParticipantAuthChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.IngressChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.IsoChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.FinalityChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.SecurityMonitorChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.GovernanceChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.FinancialRiskChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.RecoveryChecks
java -cp "$workspace/classes:$PGJDBC_JAR:src/main/resources" com.elepay.ipn.FundsAuthorityChecks
java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.Main audit
if IPN_ENV=production java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.Main audit; then
  echo 'Unexpected acceptance of production mode' >&2
  exit 1
fi
# Offline logical restore drill on the disposable local cluster.
export IPN_RECOVERY_DB_URL="$IPN_OWNER_URL" IPN_RECOVERY_DB_USER=test_recovery_reader
anchor=$(java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.RecoveryCheckpoint)
[[ "$anchor" =~ ^[a-f0-9]{64}$ ]]
pg_dump -U ipn_owner -d elepay_ipn_java_test -Fc > "$workspace/backup.dump"
createdb elepay_ipn_restore_test
pg_restore -U ipn_owner -d elepay_ipn_restore_test --exit-on-error "$workspace/backup.dump"
export IPN_RECOVERY_DB_URL="jdbc:postgresql://127.0.0.1:$port/elepay_ipn_restore_test"
java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.RecoveryCheckpoint "$anchor"
psql -X -v ON_ERROR_STOP=1 -d elepay_ipn_restore_test -c "UPDATE risk_policy_v1 SET burst_count=burst_count+1 WHERE participant='RISK-A'"
if java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.RecoveryCheckpoint "$anchor"; then
  echo 'Unexpected acceptance of modified restored data' >&2
  exit 1
fi
echo 'PASS: real backup restore checkpoint and tamper rejection'
