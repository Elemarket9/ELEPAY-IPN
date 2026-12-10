#!/usr/bin/env bash
# End-to-end production preflight drill over TLS (sslmode=verify-full) with non-login schema ownership,
# exclusive least-privilege service logins, private password files, recovery fence, and synchronous standby config.
set -euo pipefail

umask 077
port="${IPN_PREFLIGHT_PORT:-55479}"
image="${IPN_PREFLIGHT_IMAGE:-postgres:18}"
network_id="${IPN_PREFLIGHT_NETWORK_ID:-gh-preflight-1}"
biz_svc="${IPN_PREFLIGHT_BIZ_SVC:-elepay.ipn.preflight.v1}"
participant="${IPN_PREFLIGHT_PARTICIPANT:-PREFLIGHT-BANK}"
conn_limit_emergency="${IPN_PREFLIGHT_CONN_LIMIT_EMERGENCY:-2}"
conn_limit_recovery="${IPN_PREFLIGHT_CONN_LIMIT_RECOVERY:-4}"
conn_limit_clearing="${IPN_PREFLIGHT_CONN_LIMIT_CLEARING:-20}"
conn_limit_security_monitor="${IPN_PREFLIGHT_CONN_LIMIT_SECURITY_MONITOR:-4}"
conn_limit_risk="${IPN_PREFLIGHT_CONN_LIMIT_RISK:-4}"
conn_limit_authority="${IPN_PREFLIGHT_CONN_LIMIT_AUTHORITY:-8}"
conn_limit_witness="${IPN_PREFLIGHT_CONN_LIMIT_WITNESS:-4}"
ready_timeout="${IPN_PREFLIGHT_READY_TIMEOUT:-60}"
cert_days="${IPN_PREFLIGHT_CERT_DAYS:-7}"
health_port_base="${IPN_PREFLIGHT_HEALTH_PORT_BASE:-55480}"
daemon_timeout="${IPN_PREFLIGHT_DAEMON_TIMEOUT:-30}"

[[ "$network_id" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "invalid IPN_PREFLIGHT_NETWORK_ID: $network_id" >&2; exit 1; }
[[ -n "$biz_svc" && "$biz_svc" != *.dev.* ]] || { echo "invalid IPN_PREFLIGHT_BIZ_SVC: $biz_svc" >&2; exit 1; }
[[ "$participant" =~ ^[A-Z0-9][A-Z0-9-]{0,31}$ ]] || { echo "invalid IPN_PREFLIGHT_PARTICIPANT: $participant" >&2; exit 1; }
for n in "$port" "$conn_limit_emergency" "$conn_limit_recovery" "$conn_limit_clearing" \
         "$conn_limit_security_monitor" "$conn_limit_risk" "$conn_limit_authority" "$conn_limit_witness" \
         "$ready_timeout" "$cert_days" "$health_port_base" "$daemon_timeout"; do
  [[ "$n" =~ ^[0-9]+$ ]] || { echo "expected non-negative integer setting, got: $n" >&2; exit 1; }
done

container="ipn-prod-preflight-$$"
work=$(mktemp -d)
daemon_pids=()
cleanup() {
  for p in "${daemon_pids[@]}"; do
    kill "$p" >/dev/null 2>&1 || true
    wait "$p" >/dev/null 2>&1 || true
  done
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

wait_pg_ready() {
  local deadline=$((SECONDS + ready_timeout))
  until docker exec "$container" pg_isready -h 127.0.0.1 -U pgadmin -d elepay_ipn_prod >/dev/null 2>&1; do
    if (( SECONDS >= deadline )); then
      docker logs "$container" | tail -20 >&2 || true
      echo "PostgreSQL did not become ready within ${ready_timeout}s" >&2
      exit 1
    fi
    sleep 1
  done
}

test -f ipn-app/target/ipn-app.jar || { echo "ipn-app/target/ipn-app.jar missing; build with mvn package first" >&2; exit 1; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$work/ca.key" -out "$work/ca.crt" -days "$cert_days" -subj "/CN=IPN-Preflight-CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$work/server.key" -out "$work/server.csr" -subj "/CN=127.0.0.1" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$work/ext.cnf"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial \
  -out "$work/server.crt" -days "$cert_days" -extfile "$work/ext.cnf" 2>/dev/null
chmod 644 "$work/ca.crt" "$work/server.crt"
chmod 600 "$work/ca.key" "$work/server.key"

docker run -d --name "$container" \
  -e POSTGRES_DB=elepay_ipn_prod \
  -e POSTGRES_USER=pgadmin \
  -e POSTGRES_PASSWORD=disposable-bootstrap-admin \
  -p "127.0.0.1:${port}:5432" "$image" \
  -c fsync=on -c full_page_writes=on -c wal_level=replica >/dev/null

wait_pg_ready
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
wait_pg_ready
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

"${pg[@]}" <<SQL
ALTER ROLE ipn_schema_owner NOCREATEROLE;
SET ROLE ipn_schema_owner;
INSERT INTO public.ipn_network_identity(network_id) VALUES ('${network_id}');
RESET ROLE;
CREATE ROLE svc_emergency LOGIN CONNECTION LIMIT ${conn_limit_emergency} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-emerg-pass';
GRANT ipn_emergency TO svc_emergency;
CREATE ROLE svc_recovery LOGIN CONNECTION LIMIT ${conn_limit_recovery} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-recovery-pass';
GRANT ipn_recovery_reader TO svc_recovery;
CREATE ROLE svc_clearing LOGIN CONNECTION LIMIT ${conn_limit_clearing} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-clearing-pass';
GRANT ipn_app TO svc_clearing;
CREATE ROLE svc_security_monitor LOGIN CONNECTION LIMIT ${conn_limit_security_monitor} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-secmon-pass';
GRANT ipn_security_monitor TO svc_security_monitor;
CREATE ROLE svc_risk LOGIN CONNECTION LIMIT ${conn_limit_risk} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-risk-pass';
GRANT ipn_risk_worker TO svc_risk;
CREATE ROLE svc_authority LOGIN CONNECTION LIMIT ${conn_limit_authority} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-auth-pass';
GRANT ipn_authority TO svc_authority;
CREATE ROLE svc_witness LOGIN CONNECTION LIMIT ${conn_limit_witness} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-witness-pass';
GRANT ipn_witness TO svc_witness;
SQL

"${pg[@]}" -f - < scripts/check-deployment-roles.sql

docker exec "$container" psql -X -q -v ON_ERROR_STOP=1 -U svc_emergency -d elepay_ipn_prod \
  -c "SELECT public.recovery_begin('PRODUCTION-PREFLIGHT-FENCE');" >/dev/null

"${pg[@]}" <<'SQL'
ALTER SYSTEM SET synchronous_standby_names='preflight_standby_1';
SELECT pg_reload_conf();
SQL

write_secret() {
  printf '%s' "$2" > "$work/$1"
  chmod 600 "$work/$1"
}
write_secret rec.pw 'disposable-recovery-pass'
write_secret clearing.pw 'disposable-clearing-pass'
write_secret secmon.pw 'disposable-secmon-pass'
write_secret risk.pw 'disposable-risk-pass'
write_secret auth.pw 'disposable-auth-pass'
write_secret witness.pw 'disposable-witness-pass'

url="jdbc:postgresql://127.0.0.1:${port}/elepay_ipn_prod?sslmode=verify-full&sslrootcert=${work}/ca.crt"

env_args=(env -i "PATH=${PATH}")
if [[ -n "${JAVA_HOME:-}" ]]; then
  env_args+=("JAVA_HOME=${JAVA_HOME}")
fi

digest=$("${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc" \
  IPN_RECOVERY_DB_URL="$url" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$work/rec.pw" \
  java -jar ipn-app/target/ipn-app.jar recovery-checkpoint-production)
[[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid checkpoint digest: $digest" >&2; exit 1; }

"${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc" \
  IPN_RECOVERY_DB_URL="$url" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$work/rec.pw" \
  java -jar ipn-app/target/ipn-app.jar release-preflight-production "$digest"

"${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc" \
  IPN_RECOVERY_DB_URL="$url" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$work/rec.pw" \
  java -jar ipn-app/target/ipn-app.jar operator-production audit

# Reset synchronous_standby_names after HA preflight check so background daemon heartbeats/writes do not stall
# waiting for a nonexistent standby during the live /health readiness probes below, and seed a disposable
# participant row for the clearing-production /health probe.
"${pg[@]}" <<SQL
ALTER SYSTEM RESET synchronous_standby_names;
SELECT pg_reload_conf();
SET ROLE ipn_schema_owner;
INSERT INTO public.participants(id) VALUES ('${participant}') ON CONFLICT DO NOTHING;
RESET ROLE;
SQL

# Generate disposable scheme-authority public keys for authority-production and witness probes; remove private keys.
"${env_args[@]}" IPN_ENV=development java -jar ipn-app/target/ipn-app.jar scheme-authority keygen "$work/sa" >/dev/null
rm -f "$work/sa/"*.pk8

probe_daemon() {
  local name=$1 hport=$2
  shift 2
  local log="$work/${name}.log"
  "$@" >"$log" 2>&1 &
  local pid=$!
  daemon_pids+=("$pid")
  local deadline=$((SECONDS + daemon_timeout))
  local body=""
  while (( SECONDS < deadline )); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "Daemon $name exited before /health became ready:" >&2
      cat "$log" >&2 || true
      exit 1
    fi
    if body=$(curl -fsS --max-time 2 "http://127.0.0.1:${hport}/health" 2>/dev/null); then
      if grep -q '"UP"' <<<"$body" && ! grep -q '"DOWN"' <<<"$body"; then
        kill "$pid" >/dev/null 2>&1 || true
        wait "$pid" >/dev/null 2>&1 || true
        echo "PASS: $name /health OK (port $hport)"
        return 0
      fi
    fi
    sleep 0.5
  done
  echo "Daemon $name did not report UP on /health within ${daemon_timeout}s (last=$body):" >&2
  cat "$log" >&2 || true
  exit 1
}

# Live production daemon /health readiness probes over sslmode=verify-full TLS.
# Notes:
# - gateway-production & finality-production require a PKCS#11 HSM/hardware signer provider.
# - portal-production forbids DB env vars and is live-tested with Chromium in IngressChecks.
probe_daemon security-monitor-production "$((health_port_base + 1))" \
  "${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc" \
  IPN_SECURITY_DB_URL="$url" IPN_SECURITY_DB_USER=svc_security_monitor IPN_SECURITY_DB_PASSWORD_FILE="$work/secmon.pw" \
  IPN_HEALTH_BIND=127.0.0.1 IPN_HEALTH_PORT="$((health_port_base + 1))" \
  java -jar ipn-app/target/ipn-app.jar security-monitor-production

probe_daemon risk-production "$((health_port_base + 2))" \
  "${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc" \
  IPN_RISK_DB_URL="$url" IPN_RISK_DB_USER=svc_risk IPN_RISK_DB_PASSWORD_FILE="$work/risk.pw" \
  IPN_HEALTH_BIND=127.0.0.1 IPN_HEALTH_PORT="$((health_port_base + 2))" \
  java -jar ipn-app/target/ipn-app.jar risk-production

probe_daemon authority-production "$((health_port_base + 3))" \
  "${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc" \
  IPN_AUTHORITY_DB_URL="$url" IPN_AUTHORITY_DB_USER=svc_authority IPN_AUTHORITY_DB_PASSWORD_FILE="$work/auth.pw" \
  IPN_AUTHORITY_ANCHOR_KEY_ID=preflight-sa \
  IPN_AUTHORITY_ANCHOR_PQ="$work/sa/authority-pq.spki" \
  IPN_AUTHORITY_ANCHOR_EC="$work/sa/authority-ec.spki" \
  IPN_HEALTH_BIND=127.0.0.1 IPN_HEALTH_PORT="$((health_port_base + 3))" \
  java -jar ipn-app/target/ipn-app.jar authority-production

probe_daemon witness "$((health_port_base + 4))" \
  "${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc" \
  IPN_WITNESS_DB_URL="$url" IPN_WITNESS_DB_USER=svc_witness IPN_WITNESS_DB_PASSWORD_FILE="$work/witness.pw" \
  IPN_WITNESS_ANCHOR_KEY_ID=preflight-sa \
  IPN_WITNESS_ANCHOR_PQ="$work/sa/authority-pq.spki" \
  IPN_WITNESS_ANCHOR_EC="$work/sa/authority-ec.spki" \
  IPN_WITNESS_LOG="$work/witness.log" \
  IPN_HEALTH_BIND=127.0.0.1 IPN_HEALTH_PORT="$((health_port_base + 4))" \
  java -jar ipn-app/target/ipn-app.jar witness

probe_daemon clearing-production "$((health_port_base + 5))" \
  "${env_args[@]}" \
  IPN_ENV=production IPN_NETWORK_ID="$network_id" IPN_ISO_BIZ_SVC="$biz_svc" \
  IPN_DB_URL="$url" IPN_DB_USER=svc_clearing IPN_DB_PASSWORD_FILE="$work/clearing.pw" \
  IPN_HEALTH_BIND=127.0.0.1 IPN_HEALTH_PORT="$((health_port_base + 5))" \
  java -jar ipn-app/target/ipn-app.jar clearing-production "$participant"

echo "PASS: production TLS preflight, role audit, checkpoint, operator audit, and 5 daemon /health probes"
