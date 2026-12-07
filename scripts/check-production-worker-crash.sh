#!/usr/bin/env bash
# CI-only: clone the empty migrated database, provision a disposable network, enable authenticated TLS.
set -euo pipefail
: "${POSTGRES_CONTAINER:?CI container required}" "${IPN_TEST_CLASSPATH:?test classpath required}"
[[ "${IPN_ENV:-}" == development && "${IPN_OWNER_URL:-}" == jdbc:postgresql://127.0.0.1:55471/elepay_ipn_ci ]]
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pg=(docker exec -i "$POSTGRES_CONTAINER" psql -X -v ON_ERROR_STOP=1 -U ipn_owner)
"${pg[@]}" -d postgres -c 'CREATE DATABASE ipn_production_crash_ci TEMPLATE elepay_ipn_ci'
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -subj /CN=127.0.0.1 -addext 'subjectAltName=IP:127.0.0.1' -keyout "$tmp/server.key" -out "$tmp/server.crt" >/dev/null 2>&1
docker cp "$tmp/server.key" "$POSTGRES_CONTAINER":/tmp/ipn-ci-server.key
docker cp "$tmp/server.crt" "$POSTGRES_CONTAINER":/tmp/ipn-ci-server.crt
docker exec -u root "$POSTGRES_CONTAINER" sh -c 'chown postgres:postgres /tmp/ipn-ci-server.key /tmp/ipn-ci-server.crt; chmod 600 /tmp/ipn-ci-server.key'
"${pg[@]}" -d postgres -c "ALTER SYSTEM SET ssl_cert_file='/tmp/ipn-ci-server.crt'"
"${pg[@]}" -d postgres -c "ALTER SYSTEM SET ssl_key_file='/tmp/ipn-ci-server.key'"
"${pg[@]}" -d postgres -c "ALTER SYSTEM SET ssl=on"
"${pg[@]}" -d postgres -c "SELECT pg_reload_conf()"
for i in $(seq 1 50); do
  if [[ "$("${pg[@]}" -d postgres -Atc 'SHOW ssl')" == on ]]; then break; fi
  sleep 0.1
done
[[ "$("${pg[@]}" -d postgres -Atc 'SHOW ssl')" == on ]]
"${pg[@]}" -d ipn_production_crash_ci -c "INSERT INTO ipn_network_identity(network_id) VALUES ('disposable-production-crash-ci')"
# Synthetic test funds only; never run this fixture against a deployed network.
"${pg[@]}" -d ipn_production_crash_ci -f - < scripts/bootstrap-development.sql
"${pg[@]}" -d ipn_production_crash_ci -c "UPDATE ipn_settings SET value=3 WHERE key='dispatch_lease_seconds'"
printf '%s' "$IPN_DB_PASSWORD" > "$tmp/app-password"
printf '%s' "$IPN_OWNER_PASSWORD" > "$tmp/owner-password"
unset IPN_DB_PASSWORD IPN_OWNER_PASSWORD
export IPN_DB_PASSWORD_FILE="$tmp/app-password" IPN_OWNER_PASSWORD_FILE="$tmp/owner-password"
export IPN_ENV=production IPN_NETWORK_ID=disposable-production-crash-ci
export IPN_DB_URL="jdbc:postgresql://127.0.0.1:55471/ipn_production_crash_ci?sslmode=verify-full&sslrootcert=$tmp/server.crt"
export IPN_OWNER_URL="$IPN_DB_URL"
java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.verification.IsoChecks production-crash
