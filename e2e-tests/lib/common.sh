#!/usr/bin/env bash
# Shared opaque-box E2E test harness for Elemarket9/ELEPAY-IPN.
# Zero internal Java class coupling, zero Python, zero npm dependencies.

set -euo pipefail

export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="${JAVA_HOME}/bin:${PATH}"

E2E_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_ROOT="$(cd "${E2E_LIB_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${E2E_ROOT}/.." && pwd)"
IPN_JAR="${REPO_ROOT}/ipn-app/target/ipn-app.jar"
IPN_RUN=(timeout 25s java -jar "$IPN_JAR")

E2E_PASS_COUNT=0
E2E_FAIL_COUNT=0
E2E_RUN_TMP_ROOT="$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/ipn-e2e-$$-root-XXXXXX")"
E2E_CLEANUP_DIRS=()
E2E_CLEANUP_CONTAINERS=()
E2E_CLEANUP_PIDS=()
_E2E_CLEANED=0

_e2e_cleanup() {
  if [[ "$_E2E_CLEANED" -eq 1 ]]; then
    return 0
  fi
  _E2E_CLEANED=1
  local pid container dir
  for pid in "${E2E_CLEANUP_PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      sleep 0.2
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  for container in "${E2E_CLEANUP_CONTAINERS[@]:-}"; do
    if [[ -n "$container" ]]; then
      docker rm -f "$container" >/dev/null 2>&1 || true
    fi
  done
  for dir in "${E2E_CLEANUP_DIRS[@]:-}"; do
    if [[ -n "$dir" && -d "$dir" ]]; then
      rm -rf "$dir"
    fi
  done
  if [[ -n "${E2E_RUN_TMP_ROOT:-}" && -d "$E2E_RUN_TMP_ROOT" ]]; then
    rm -rf "$E2E_RUN_TMP_ROOT"
  fi
}
trap _e2e_cleanup EXIT
trap '_e2e_cleanup; exit 130' INT
trap '_e2e_cleanup; exit 143' TERM

e2e_mktemp_dir() {
  local d
  d="$(umask 077 && mktemp -d "${E2E_RUN_TMP_ROOT}/sub-XXXXXX")"
  printf '%s\n' "$d"
}

e2e_register_pid() {
  E2E_CLEANUP_PIDS+=("$1")
}

e2e_register_container() {
  E2E_CLEANUP_CONTAINERS+=("$1")
}

e2e_pass() {
  local id="$1"
  local desc="$2"
  E2E_PASS_COUNT=$((E2E_PASS_COUNT + 1))
  printf '[PASS] %s %s\n' "$id" "$desc"
}

e2e_fail() {
  local id="$1"
  local desc="$2"
  local reason="${3:-assertion failed}"
  E2E_FAIL_COUNT=$((E2E_FAIL_COUNT + 1))
  # Keep reason single-line and bounded for readable diagnostics
  local clean_reason
  clean_reason="$(printf '%s' "$reason" | tr '\r\n' '  ' | cut -c1-320)"
  printf '[FAIL] %s %s — %s\n' "$id" "$desc" "$clean_reason"
}

e2e_summary() {
  local suite_name="${1:-suite}"
  printf '=== %s SUMMARY: PASS=%d FAIL=%d ===\n' "$suite_name" "$E2E_PASS_COUNT" "$E2E_FAIL_COUNT"
  if [[ "$E2E_FAIL_COUNT" -gt 0 ]]; then
    return 1
  fi
  return 0
}

e2e_require_jar() {
  if [[ ! -f "$IPN_JAR" ]]; then
    echo "ERROR: ${IPN_JAR} not found. Run ./e2e-tests/run-e2e.sh or mvn -B -q -DskipTests package first." >&2
    exit 1
  fi
}

e2e_free_port() {
  node -e 'const net=require("node:net");const s=net.createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close();});'
}

# Start an ephemeral PostgreSQL 18 container with EC P-256 TLS (verify-full ready).
# Exports: E2E_PG_CONTAINER, E2E_PG_PORT, E2E_PG_WORK, E2E_PG_CA_CERT, E2E_PG_DB, E2E_PG_URL_BASE
e2e_pg_start() {
  local label="${1:-pg}"
  local work port container
  work="$(e2e_mktemp_dir)"
  port="$(e2e_free_port)"
  container="ipn-e2e-pg-$$-${label}-${RANDOM}"
  e2e_register_container "$container"

  (
    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "$work/ca.key" -out "$work/ca.crt" -days 7 -subj "/CN=IPN-E2E-CA" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "$work/server.key" -out "$work/server.csr" -subj "/CN=127.0.0.1" 2>/dev/null
    printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$work/ext.cnf"
    openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial \
      -out "$work/server.crt" -days 7 -extfile "$work/ext.cnf" 2>/dev/null
    chmod 600 "$work/ca.key" "$work/server.key"
    chmod 644 "$work/ca.crt" "$work/server.crt"
  )

  docker run -d --name "$container" \
    -e POSTGRES_DB=elepay_ipn_e2e \
    -e POSTGRES_USER=pgadmin \
    -e POSTGRES_PASSWORD=disposable-e2e-admin \
    -p "127.0.0.1:${port}:5432" \
    postgres:18 \
    -c fsync=on -c full_page_writes=on -c wal_level=replica >/dev/null

  e2e_pg_wait_ready "$container" 45

  docker cp "$work/server.crt" "$container:/var/lib/postgresql/server.crt"
  docker cp "$work/server.key" "$container:/var/lib/postgresql/server.key"
  docker exec -u root "$container" sh -c \
    "chown postgres:postgres /var/lib/postgresql/server.crt /var/lib/postgresql/server.key && chmod 600 /var/lib/postgresql/server.key && chmod 644 /var/lib/postgresql/server.crt"

  docker exec -i "$container" psql -X -q -v ON_ERROR_STOP=1 -U pgadmin -d elepay_ipn_e2e >/dev/null <<'SQL'
ALTER SYSTEM SET ssl='on';
ALTER SYSTEM SET ssl_cert_file='/var/lib/postgresql/server.crt';
ALTER SYSTEM SET ssl_key_file='/var/lib/postgresql/server.key';
SQL

  docker restart "$container" >/dev/null
  e2e_pg_wait_ready "$container" 45

  export E2E_PG_CONTAINER="$container"
  export E2E_PG_PORT="$port"
  export E2E_PG_WORK="$work"
  export E2E_PG_CA_CERT="$work/ca.crt"
  export E2E_PG_DB="elepay_ipn_e2e"
  export E2E_PG_URL_BASE="jdbc:postgresql://127.0.0.1:${port}/elepay_ipn_e2e?sslmode=verify-full&sslrootcert=${work}/ca.crt"
}

e2e_pg_wait_ready() {
  local container="$1"
  local max_sec="${2:-45}"
  local i=0
  while [[ "$i" -lt "$max_sec" ]]; do
    if docker exec "$container" pg_isready -h 127.0.0.1 -U pgadmin -d elepay_ipn_e2e >/dev/null 2>&1; then
      # Verify psql actually accepts queries (avoid initdb transient ready state)
      if docker exec "$container" psql -X -q -U pgadmin -d elepay_ipn_e2e -c "SELECT 1;" >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 1
    i=$((i + 1))
  done
  echo "ERROR: PostgreSQL container ${container} did not become ready within ${max_sec}s" >&2
  return 1
}

e2e_pg_psql() {
  docker exec -i "$E2E_PG_CONTAINER" psql -X -q -v ON_ERROR_STOP=1 -U pgadmin -d "$E2E_PG_DB" "$@"
}

# Apply all migrations V*.sql under non-login ipn_schema_owner and create least-privilege logins.
e2e_pg_bootstrap_schema() {
  local network_id="${1:-e2e-net-1}"
  e2e_pg_psql <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE ROLE ipn_schema_owner NOLOGIN NOSUPERUSER NOCREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT CREATE, USAGE ON SCHEMA public TO ipn_schema_owner;
CREATE ROLE ipn_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE ipn_maker NOLOGIN;
CREATE ROLE ipn_checker NOLOGIN;
CREATE ROLE ipn_emergency NOLOGIN;
SQL

  local migration
  for migration in "$REPO_ROOT"/ipn-schema/src/main/resources/db/migration/V*.sql; do
    { printf 'SET LOCAL ROLE ipn_schema_owner;\n'; cat "$migration"; } | e2e_pg_psql --single-transaction -f - >/dev/null
  done

  e2e_pg_psql <<SQL
ALTER ROLE ipn_schema_owner NOCREATEROLE;
SET ROLE ipn_schema_owner;
INSERT INTO public.ipn_network_identity(network_id) VALUES ('${network_id}');
RESET ROLE;
CREATE ROLE svc_emergency LOGIN CONNECTION LIMIT 2 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-emerg-pass';
GRANT ipn_emergency TO svc_emergency;
CREATE ROLE svc_recovery LOGIN CONNECTION LIMIT 4 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-recovery-pass';
GRANT ipn_recovery_reader TO svc_recovery;
CREATE ROLE svc_clearing LOGIN CONNECTION LIMIT 20 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-clearing-pass';
GRANT ipn_app TO svc_clearing;
CREATE ROLE svc_authority LOGIN CONNECTION LIMIT 8 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-authority-pass';
GRANT ipn_authority TO svc_authority;
SQL

  (
    umask 077
    printf '%s' 'disposable-recovery-pass' > "$E2E_PG_WORK/recovery.pw"
    printf '%s' 'disposable-clearing-pass' > "$E2E_PG_WORK/clearing.pw"
    printf '%s' 'disposable-emerg-pass' > "$E2E_PG_WORK/emergency.pw"
    printf '%s' 'disposable-authority-pass' > "$E2E_PG_WORK/authority.pw"
    chmod 600 "$E2E_PG_WORK/recovery.pw" "$E2E_PG_WORK/clearing.pw" "$E2E_PG_WORK/emergency.pw" "$E2E_PG_WORK/authority.pw"
  )
}

e2e_run_jar() {
  timeout 25s java -jar "$IPN_JAR" "$@"
}
