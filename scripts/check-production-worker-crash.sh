#!/usr/bin/env bash
# CI-only: clone the empty migrated database, provision a disposable network, enable authenticated TLS.
set -euo pipefail
: "${POSTGRES_CONTAINER:?CI container required}" "${IPN_TEST_CLASSPATH:?test classpath required}"
expected_owner_url="${IPN_CRASH_EXPECTED_OWNER_URL:-jdbc:postgresql://127.0.0.1:55471/elepay_ipn_ci}"
template_db="${IPN_CRASH_TEMPLATE_DB:-${expected_owner_url##*/}}"
crash_db="${IPN_CRASH_DB:-ipn_production_crash_ci}"
lease_seconds="${IPN_CRASH_LEASE_SECONDS:-3}"
ssl_retries="${IPN_CRASH_SSL_RETRIES:-50}"
cert_days="${IPN_CRASH_CERT_DAYS:-1}"
network_id="${IPN_CRASH_NETWORK_ID:-disposable-production-crash-ci}"
biz_svc="${IPN_CRASH_BIZ_SVC:-elepay.ipn.ci.v1}"
[[ "$lease_seconds" =~ ^[0-9]+$ && "$ssl_retries" =~ ^[0-9]+$ && "$cert_days" =~ ^[0-9]+$ ]]
[[ "$template_db" =~ ^[a-zA-Z0-9_]+$ && "$crash_db" =~ ^[a-zA-Z0-9_]+$ ]]
[[ "$network_id" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]
[[ -n "$biz_svc" && "$biz_svc" != *.dev.* ]]
[[ "${IPN_ENV:-}" == development && "${IPN_OWNER_URL:-}" == "$expected_owner_url" ]]
owner_base_url="${IPN_OWNER_URL%/*}"
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pg=(docker exec -i "$POSTGRES_CONTAINER" psql -X -v ON_ERROR_STOP=1 -U ipn_owner)
"${pg[@]}" -d postgres -c "CREATE DATABASE ${crash_db} TEMPLATE ${template_db}"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -sha256 -nodes -days "$cert_days" \
  -subj /CN=127.0.0.1 -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$tmp/server.key" -out "$tmp/server.crt" >/dev/null 2>&1
docker cp "$tmp/server.key" "$POSTGRES_CONTAINER":/tmp/ipn-ci-server.key
docker cp "$tmp/server.crt" "$POSTGRES_CONTAINER":/tmp/ipn-ci-server.crt
docker exec -u root "$POSTGRES_CONTAINER" sh -c 'chown postgres:postgres /tmp/ipn-ci-server.key /tmp/ipn-ci-server.crt; chmod 600 /tmp/ipn-ci-server.key'
"${pg[@]}" -d postgres -c "ALTER SYSTEM SET ssl_cert_file='/tmp/ipn-ci-server.crt'"
"${pg[@]}" -d postgres -c "ALTER SYSTEM SET ssl_key_file='/tmp/ipn-ci-server.key'"
"${pg[@]}" -d postgres -c "ALTER SYSTEM SET ssl=on"
"${pg[@]}" -d postgres -c "SELECT pg_reload_conf()"
for i in $(seq 1 "$ssl_retries"); do
  if [[ "$("${pg[@]}" -d postgres -Atc 'SHOW ssl')" == on ]]; then break; fi
  sleep 0.1
done
[[ "$("${pg[@]}" -d postgres -Atc 'SHOW ssl')" == on ]]
"${pg[@]}" -d "$crash_db" -c "INSERT INTO ipn_network_identity(network_id) VALUES ('${network_id}')"
# Synthetic test funds only; never run this fixture against a deployed network.
"${pg[@]}" -d "$crash_db" -f - < scripts/bootstrap-development.sql
"${pg[@]}" -d "$crash_db" -c "UPDATE ipn_settings SET value=${lease_seconds} WHERE key='dispatch_lease_seconds'"
printf '%s' "$IPN_DB_PASSWORD" > "$tmp/app-password"
printf '%s' "$IPN_OWNER_PASSWORD" > "$tmp/owner-password"
unset IPN_DB_PASSWORD IPN_OWNER_PASSWORD
export IPN_DB_PASSWORD_FILE="$tmp/app-password" IPN_OWNER_PASSWORD_FILE="$tmp/owner-password"
export IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc"
export IPN_DB_URL="${owner_base_url}/${crash_db}?sslmode=verify-full&sslrootcert=$tmp/server.crt"
export IPN_OWNER_URL="$IPN_DB_URL"
java -cp "$IPN_TEST_CLASSPATH" com.elepay.ipn.verification.IsoChecks production-crash
