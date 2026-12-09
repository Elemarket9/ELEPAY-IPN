#!/usr/bin/env bash
# End-to-end production preflight drill over TLS (sslmode=verify-full) with non-login schema ownership,
# exclusive least-privilege service logins, private password files, recovery fence, and synchronous standby config.
set -euo pipefail

port="${IPN_PREFLIGHT_PORT:-55479}"
container="ipn-prod-preflight-$$"
work=$(mktemp -d)
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

test -f ipn-app/target/ipn-app.jar || { echo "ipn-app/target/ipn-app.jar missing; build with mvn package first" >&2; exit 1; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$work/ca.key" -out "$work/ca.crt" -days 7 -subj "/CN=IPN-Preflight-CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$work/server.key" -out "$work/server.csr" -subj "/CN=127.0.0.1" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$work/ext.cnf"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial \
  -out "$work/server.crt" -days 7 -extfile "$work/ext.cnf" 2>/dev/null
chmod 644 "$work/ca.crt" "$work/server.crt"
chmod 600 "$work/server.key"

docker run -d --name "$container" \
  -e POSTGRES_DB=elepay_ipn_prod \
  -e POSTGRES_USER=pgadmin \
  -e POSTGRES_PASSWORD=disposable-bootstrap-admin \
  -p "127.0.0.1:${port}:5432" postgres:18 \
  -c fsync=on -c full_page_writes=on -c wal_level=replica >/dev/null

until docker exec "$container" pg_isready -h 127.0.0.1 -U pgadmin -d elepay_ipn_prod >/dev/null 2>&1; do sleep 1; done
sleep 2

docker cp "$work/server.crt" "$container:/var/lib/postgresql/server.crt"
docker cp "$work/server.key" "$container:/var/lib/postgresql/server.key"
docker exec -u root "$container" sh -c \
  "chown postgres:postgres /var/lib/postgresql/server.crt /var/lib/postgresql/server.key && chmod 600 /var/lib/postgresql/server.key && chmod 644 /var/lib/postgresql/server.crt"

docker exec -i "$container" psql -X -q -v ON_ERROR_STOP=1 -U pgadmin -d elepay_ipn_prod >/dev/null <<'SQL'
ALTER SYSTEM SET ssl='on';
ALTER SYSTEM SET ssl_cert_file='/var/lib/postgresql/server.crt';
ALTER SYSTEM SET ssl_key_file='/var/lib/postgresql/server.key';
SQL

docker restart "$container" >/dev/null
until docker exec "$container" pg_isready -h 127.0.0.1 -U pgadmin -d elepay_ipn_prod >/dev/null 2>&1; do sleep 1; done
sleep 2

pg=(docker exec -i "$container" psql -X -q -v ON_ERROR_STOP=1 -U pgadmin -d elepay_ipn_prod)

"${pg[@]}" <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE ROLE ipn_schema_owner NOLOGIN NOSUPERUSER NOCREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT CREATE, USAGE ON SCHEMA public TO ipn_schema_owner;
CREATE ROLE ipn_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE ipn_maker NOLOGIN;
CREATE ROLE ipn_checker NOLOGIN;
CREATE ROLE ipn_emergency NOLOGIN;
SQL

for migration in ipn-schema/src/main/resources/db/migration/V*.sql; do
  { echo "SET LOCAL ROLE ipn_schema_owner;"; cat "$migration"; } | "${pg[@]}" --single-transaction -f - >/dev/null
done

"${pg[@]}" <<'SQL'
ALTER ROLE ipn_schema_owner NOCREATEROLE;
SET ROLE ipn_schema_owner;
INSERT INTO public.ipn_network_identity(network_id) VALUES ('gh-preflight-1');
RESET ROLE;
CREATE ROLE svc_emergency LOGIN CONNECTION LIMIT 2 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-emerg-pass';
GRANT ipn_emergency TO svc_emergency;
CREATE ROLE svc_recovery LOGIN CONNECTION LIMIT 4 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-recovery-pass';
GRANT ipn_recovery_reader TO svc_recovery;
CREATE ROLE svc_clearing LOGIN CONNECTION LIMIT 20 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-clearing-pass';
GRANT ipn_app TO svc_clearing;
SQL

"${pg[@]}" -f - < scripts/check-deployment-roles.sql

docker exec "$container" psql -X -q -v ON_ERROR_STOP=1 -U svc_emergency -d elepay_ipn_prod \
  -c "SELECT public.recovery_begin('PRODUCTION-PREFLIGHT-FENCE');" >/dev/null

"${pg[@]}" <<'SQL'
ALTER SYSTEM SET synchronous_standby_names='preflight_standby_1';
SELECT pg_reload_conf();
SQL

printf '%s' 'disposable-recovery-pass' > "$work/rec.pw"
chmod 600 "$work/rec.pw"
url="jdbc:postgresql://127.0.0.1:${port}/elepay_ipn_prod?sslmode=verify-full&sslrootcert=${work}/ca.crt"

env_args=(env -i "PATH=${PATH}")
if [[ -n "${JAVA_HOME:-}" ]]; then
  env_args+=("JAVA_HOME=${JAVA_HOME}")
fi

digest=$("${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID=gh-preflight-1 \
  IPN_RECOVERY_DB_URL="$url" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$work/rec.pw" \
  java -jar ipn-app/target/ipn-app.jar recovery-checkpoint-production)
[[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid checkpoint digest: $digest" >&2; exit 1; }

"${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID=gh-preflight-1 \
  IPN_RECOVERY_DB_URL="$url" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$work/rec.pw" \
  java -jar ipn-app/target/ipn-app.jar release-preflight-production "$digest"

"${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID=gh-preflight-1 \
  IPN_RECOVERY_DB_URL="$url" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$work/rec.pw" \
  java -jar ipn-app/target/ipn-app.jar operator-production audit

echo "PASS: production TLS preflight, role audit, checkpoint, and operator audit"
