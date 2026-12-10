#!/usr/bin/env bash
set -euo pipefail
: "${IPN_TEST_CLASSPATH:?test classpath required}"
# Deliberately synthetic environment: none of these checks may open a production connection.
export IPN_DB_URL=jdbc:postgresql://127.0.0.1/elepay_ipn_startup_test
export IPN_OWNER_URL="$IPN_DB_URL"
unset IPN_DB_PASSWORD IPN_OWNER_PASSWORD
export IPN_NETWORK_ID=disposable-startup-test
# Runtime mode fails closed: no IPN_ENV, a wrong value, or production for a development-only role all refuse to
# start; the production gateway refuses development keys, signers and unverified database TLS.
for envspec in "IPN_ENV=" "IPN_ENV=Production" "IPN_ENV=production"; do
  if env $envspec java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.clearing.NativeClearingService BANK-A >/dev/null 2>&1; then
    echo "clearing started with $envspec" >&2; exit 1; fi
done
if out=$(env IPN_ENV=production IPN_RESPONSE_BACKEND=development-file IPN_RESPONSE_PQ_PKCS8=/dev/null IPN_GATEWAY_BIND=10.0.0.5:8443 \
    java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.gateway.ProductionGatewayService BANK-A 2>&1); then
  echo 'production gateway started with development components' >&2; exit 1; fi
grep -q "IPN_RESPONSE_PQ_PKCS8" <<<"$out" || { echo "$out" >&2; exit 1; }
grep -q "IPN_DB_URL" <<<"$out" || { echo "$out" >&2; exit 1; }
if env IPN_ENV=development java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.gateway.ProductionGatewayService BANK-A >/dev/null 2>&1; then
  echo 'production gateway started in development mode' >&2; exit 1; fi
for role in clearing-production finality-production authority-production; do
  if out=$(env IPN_ENV=production IPN_FINALITY_BACKEND=development-file java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Production role accepted development components: $role" >&2; exit 1
  fi
  grep -q 'IPN_FINALITY_BACKEND' <<<"$out" || { echo "$out" >&2; exit 1; }
  if out=$(env IPN_ENV=development java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Production role accepted development mode: $role" >&2; exit 1
  fi
  grep -q 'IPN_ENV' <<<"$out" || { echo "$out" >&2; exit 1; }
done
for role in clearing finality authority; do
  if out=$(env IPN_ENV=production java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Development role accepted production mode: $role" >&2; exit 1
  fi
  grep -q 'IPN_ENV' <<<"$out" || { echo "$out" >&2; exit 1; }
done
# Satisfy the environment preflight without connecting to a database: argument checks must run first.
for role in clearing clearing-production; do
  mode=development
  network=()
  if [[ "$role" == clearing-production ]]; then mode=production; else network=(-u IPN_NETWORK_ID); fi
  if out=$(env "${network[@]}" IPN_ENV="$mode" IPN_DB_URL="$IPN_DB_URL?sslmode=verify-full" IPN_OWNER_URL="$IPN_OWNER_URL?sslmode=verify-full" \
      java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Clearing role accepted missing participant: $role" >&2; exit 1
  fi
  grep -q 'Usage: .*PARTICIPANT' <<<"$out" || { echo "$out" >&2; exit 1; }
  if out=$(env "${network[@]}" IPN_ENV="$mode" IPN_DB_URL="$IPN_DB_URL?sslmode=verify-full" IPN_OWNER_URL="$IPN_OWNER_URL?sslmode=verify-full" \
      java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 'bad participant' 2>&1); then
    echo "Clearing role accepted invalid participant: $role" >&2; exit 1
  fi
  grep -q 'IllegalArgumentException: participant' <<<"$out" || { echo "$out" >&2; exit 1; }
done
# Each real production entry point must reject a software key before argument parsing or DB access.
for role in clearing-production authority-production finality-production gateway-production; do
  if out=$(env IPN_ENV=production IPN_RESPONSE_PQ_PKCS8=/nonexistent/software-key \
      java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Production role accepted a software key: $role" >&2; exit 1
  fi
  grep -q 'IPN_RESPONSE_PQ_PKCS8' <<<"$out" || { echo "$out" >&2; exit 1; }
done
# Production branch verification must have an explicit trusted scheme anchor before database access.
if out=$(env -u IPN_AUTHORITY_ANCHOR_KEY_ID -u IPN_AUTHORITY_ANCHOR_PQ -u IPN_AUTHORITY_ANCHOR_EC \
    IPN_ENV=production IPN_DB_URL="$IPN_DB_URL?sslmode=verify-full" IPN_OWNER_URL="$IPN_OWNER_URL?sslmode=verify-full" \
    java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn authority-production 2>&1); then
  echo 'production authority accepted missing identity trust anchor' >&2; exit 1
fi
grep -q 'IPN_AUTHORITY_ANCHOR_KEY_ID' <<<"$out" || { echo "$out" >&2; exit 1; }
all_prod_roles=$(grep -oE '"[a-z0-9-]+-production"' ipn-app/src/main/java/com/elepay/ipn/app/Ipn.java | tr -d '"' | sort -u)
test -n "$all_prod_roles" || { echo "failed to enumerate production roles from Ipn.java" >&2; exit 1; }
for role in $all_prod_roles witness; do
  mode_val=development
  if [[ "$role" == witness ]]; then mode_val=invalid; fi
  if out=$(env IPN_ENV="$mode_val" java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Role accepted bad IPN_ENV=$mode_val: $role" >&2; exit 1
  fi
  grep -q 'IPN_ENV' <<<"$out" || { echo "$role (mode): $out" >&2; exit 1; }
  if out=$(env -u IPN_NETWORK_ID \
      IPN_ENV=production \
      IPN_RESPONSE_PQ_PKCS8=/nonexistent/software-key \
      IPN_DB_PASSWORD=disposable-raw-password \
      IPN_DB_URL=jdbc:postgresql://127.0.0.1/elepay_ipn_startup_test \
      java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Role accepted unsafe production env: $role" >&2; exit 1
  fi
  for expected in IPN_NETWORK_ID IPN_RESPONSE_PQ_PKCS8 IPN_DB_PASSWORD IPN_DB_URL; do
    grep -q "$expected" <<<"$out" || { echo "$role (missing $expected): $out" >&2; exit 1; }
  done
  if out=$(env IPN_ENV=production IPN_ISO_BIZ_SVC=elepay.ipn.dev.v1 \
      java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.app.Ipn "$role" 2>&1); then
    echo "Role accepted .dev. IPN_ISO_BIZ_SVC in production: $role" >&2; exit 1
  fi
  grep -q 'IPN_ISO_BIZ_SVC' <<<"$out" || { echo "$role (bizSvc): $out" >&2; exit 1; }
done
IPN_ENV=production java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.verification.ProductionSigningChecks
echo "PASS: all production roles and witness fail closed on mode, network ID, software keys, raw DB passwords, unverified DB TLS, and .dev. BizSvc"

# Verify the actual production data-source factory, not only the environment preflight.
secret=$(mktemp)
trap 'rm -f "$secret"' EXIT
chmod 600 "$secret"
printf '%s' 'disposable-mounted-test-password' > "$secret"
export IPN_ENV=production IPN_STARTUP_DB_USER=test_login
export IPN_STARTUP_DB_URL='jdbc:postgresql://127.0.0.1/elepay_ipn_startup_test?sslmode=verify-full'
export IPN_STARTUP_DB_PASSWORD_FILE="$secret"
java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.verification.ProductionDatabaseChecks
chmod 644 "$secret"
if out=$(java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.verification.ProductionDatabaseChecks 2>&1); then
  echo 'world-readable database password accepted' >&2; exit 1
fi
grep -q 'IPN_STARTUP_DB_PASSWORD_FILE' <<<"$out" || { echo "$out" >&2; exit 1; }
chmod 600 "$secret"
if out=$(env IPN_STARTUP_DB_PASSWORD=disposable-test-only java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.verification.ProductionDatabaseChecks 2>&1); then
  echo 'raw production password accepted' >&2; exit 1
fi
grep -q 'IPN_STARTUP_DB_PASSWORD' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'PASS: production JDBC factory reads only private password files'
