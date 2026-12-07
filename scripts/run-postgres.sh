#!/usr/bin/env bash
set -euo pipefail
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
# JUnit 5 console launcher (Jupiter API + engine), copied by "mvn package"; the adversarial tests compile against it.
JUNIT_JAR=$(ls ipn-verification/target/junit/junit-platform-console-standalone-*.jar)
javac --release 25 -Xlint:all -Werror -cp "$PGJDBC_JAR:$JUNIT_JAR" -d "$workspace/classes" "${SOURCES[@]}"
java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.verification.ArchitectureChecks .
java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.verification.ConfigurationChecks .
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.SecurityChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.PostgresChecks
# Adversarial JUnit 5 tests: minting or redirecting money as the runtime role, a process killed between reserve
# and decide, and a compromised gateway login reaching another participant.
export IPN_TEST_CLASSPATH="$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources"
java -jar "$JUNIT_JAR" execute --class-path "$IPN_TEST_CLASSPATH" --select-package com.elepay.ipn.verification \
  --include-classname '.*AdversarialTest' --fail-if-no-tests --disable-banner --details=tree
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.ParticipantAuthChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.IngressChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.IsoChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.FinalityChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.SecurityMonitorChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.GovernanceChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.FinancialRiskChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.RecoveryChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.FundsAuthorityChecks
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.PaymentBindingChecks
java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.operations.Main audit
if IPN_ENV=production java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.operations.Main audit; then
  echo 'Unexpected acceptance of production mode' >&2
  exit 1
fi
# Runtime mode fails closed: no IPN_ENV, a wrong value, or production for a development-only role all refuse to
# start; the production gateway refuses development keys, signers and unverified database TLS.
for envspec in "IPN_ENV=" "IPN_ENV=Production" "IPN_ENV=production"; do
  if env $envspec java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.clearing.NativeClearingService BANK-A >/dev/null 2>&1; then
    echo "clearing started with $envspec" >&2; exit 1; fi
done
if out=$(env IPN_ENV=production IPN_RESPONSE_BACKEND=development-file IPN_RESPONSE_PQ_PKCS8=/dev/null IPN_GATEWAY_BIND=10.0.0.5:8443 \
    java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.gateway.ProductionGatewayService BANK-A 2>&1); then
  echo 'production gateway started with development components' >&2; exit 1; fi
grep -q "IPN_RESPONSE_PQ_PKCS8" <<<"$out" && grep -q "IPN_DB_URL" <<<"$out"
if env IPN_ENV=development java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.gateway.ProductionGatewayService BANK-A >/dev/null 2>&1; then
  echo 'production gateway started in development mode' >&2; exit 1; fi
for role in clearing-production finality-production authority-production; do
  if out=$(env IPN_ENV=production IPN_FINALITY_BACKEND=development-file java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Production role accepted development components: $role" >&2; exit 1
  fi
  grep -q 'IPN_FINALITY_BACKEND' <<<"$out" || { echo "$out" >&2; exit 1; }
  if out=$(env IPN_ENV=development java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Production role accepted development mode: $role" >&2; exit 1
  fi
  grep -q 'IPN_ENV' <<<"$out" || { echo "$out" >&2; exit 1; }
done
for role in clearing finality authority; do
  if out=$(env IPN_ENV=production java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Development role accepted production mode: $role" >&2; exit 1
  fi
  grep -q 'IPN_ENV' <<<"$out" || { echo "$out" >&2; exit 1; }
done
# Satisfy the environment preflight without connecting to a database: argument checks must run first.
for role in clearing clearing-production; do
  mode=development
  [[ "$role" != clearing-production ]] || mode=production
  if out=$(env IPN_ENV="$mode" IPN_DB_URL="$IPN_DB_URL?sslmode=verify-full" IPN_OWNER_URL="$IPN_OWNER_URL?sslmode=verify-full" \
      java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Clearing role accepted missing participant: $role" >&2; exit 1
  fi
  grep -q 'Usage: .*PARTICIPANT' <<<"$out" || { echo "$out" >&2; exit 1; }
  if out=$(env IPN_ENV="$mode" IPN_DB_URL="$IPN_DB_URL?sslmode=verify-full" IPN_OWNER_URL="$IPN_OWNER_URL?sslmode=verify-full" \
      java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.app.Ipn "$role" 'bad participant' 2>&1); then
    echo "Clearing role accepted invalid participant: $role" >&2; exit 1
  fi
  grep -q 'IllegalArgumentException: participant' <<<"$out" || { echo "$out" >&2; exit 1; }
done
# Each real production entry point must reject a software key before argument parsing or DB access.
for role in clearing-production authority-production finality-production gateway-production; do
  if out=$(env IPN_ENV=production IPN_RESPONSE_PQ_PKCS8=/nonexistent/software-key \
      java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Production role accepted a software key: $role" >&2; exit 1
  fi
  grep -q 'IPN_RESPONSE_PQ_PKCS8' <<<"$out" || { echo "$out" >&2; exit 1; }
done
IPN_ENV=production java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.verification.ProductionSigningChecks
echo "PASS: production money roles refuse development components; clearing validates participant before database access"
# Offline logical restore drill on the disposable local cluster.
export IPN_RECOVERY_DB_URL="$IPN_OWNER_URL" IPN_RECOVERY_DB_USER=test_recovery_reader
anchor=$(java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.operations.RecoveryCheckpoint)
[[ "$anchor" =~ ^[a-f0-9]{64}$ ]]
pg_dump -U ipn_owner -d elepay_ipn_java_test -Fc > "$workspace/backup.dump"
createdb elepay_ipn_restore_test
pg_restore -U ipn_owner -d elepay_ipn_restore_test --exit-on-error "$workspace/backup.dump"
export IPN_RECOVERY_DB_URL="jdbc:postgresql://127.0.0.1:$port/elepay_ipn_restore_test"
java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.operations.RecoveryCheckpoint "$anchor"
psql -X -v ON_ERROR_STOP=1 -d elepay_ipn_restore_test -c "UPDATE risk_policy_v1 SET burst_count=burst_count+1 WHERE participant='RISK-A'"
if java -cp "$workspace/classes:$PGJDBC_JAR" com.elepay.ipn.operations.RecoveryCheckpoint "$anchor"; then
  echo 'Unexpected acceptance of modified restored data' >&2
  exit 1
fi
echo 'PASS: real backup restore checkpoint and tamper rejection'
# Last: it tampers with balances as the database owner would, so the audit above must already have run.
java -cp "$workspace/classes:$PGJDBC_JAR:ipn-iso20022/src/main/resources" com.elepay.ipn.verification.WitnessChecks
