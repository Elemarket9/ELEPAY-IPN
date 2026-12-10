#!/usr/bin/env bash
# CI-only: commit throughput with a real synchronous standby (needed for RPO=0).
#
# PostgreSQL serializes the commits of transactions that NOTIFY, holding one database-wide lock through the WAL flush
# and the standby's acknowledgement. V063 therefore sends every wake-up after commit, in a statement that writes
# nothing. This step measures the three patterns against a synchronous standby and fails if waking after commit
# stops being clearly better than notifying inside the commit. It also prints the ceilings for the record.
set -euo pipefail
: "${POSTGRES_CONTAINER:?CI container required}" "${IPN_OWNER_PASSWORD:?owner password required}"
standby="ipn-ci-sync-standby-$$"
app_name="ipn_ci_standby_$$"
bench_db="ipn_commit_bench_$$"
seconds=${IPN_CI_COMMIT_BENCH_SECONDS:-8}
clients=${IPN_CI_COMMIT_BENCH_CLIENTS:-32}
jobs=${IPN_CI_COMMIT_BENCH_JOBS:-4}
stream_retries=${IPN_CI_COMMIT_STREAM_RETRIES:-120}
sync_retries=${IPN_CI_COMMIT_SYNC_RETRIES:-40}
min_speedup=${IPN_CI_COMMIT_MIN_SPEEDUP:-2}
pg() { docker exec -i -e PGPASSWORD="$IPN_OWNER_PASSWORD" "$POSTGRES_CONTAINER" psql -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U ipn_owner "$@"; }
cleanup() {
  pg -d postgres -c "ALTER SYSTEM RESET synchronous_standby_names" -c "SELECT pg_reload_conf()" >/dev/null 2>&1 || true
  docker rm -f "$standby" >/dev/null 2>&1 || true
  pg -d postgres -c "DROP DATABASE IF EXISTS ${bench_db}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

hba=$(pg -d postgres -Atc 'SHOW hba_file')
docker exec -u root "$POSTGRES_CONTAINER" sh -c "printf 'host replication ipn_owner 127.0.0.1/32 scram-sha-256\n' >> '$hba'"
pg -d postgres -c "SELECT pg_reload_conf()" >/dev/null
image=$(docker inspect -f '{{.Config.Image}}' "$POSTGRES_CONTAINER")
# Shares the primary's network namespace: the primary is 127.0.0.1:5432, the standby listens on 5433. The base
# backup copies the primary's ALTER SYSTEM settings, including TLS files that exist only in its container: ssl=off.
docker run -d --name "$standby" --network "container:$POSTGRES_CONTAINER" --user postgres -e PGPASSWORD="$IPN_OWNER_PASSWORD" -e APP_NAME="$app_name" \
  --entrypoint bash "$image" -c 'set -e; d=/tmp/ipn-standby
    pg_basebackup -h 127.0.0.1 -p 5432 -U ipn_owner -D "$d" -R -X stream -c fast
    echo "primary_conninfo = '\''host=127.0.0.1 port=5432 user=ipn_owner application_name=${APP_NAME}'\''" >> "$d/postgresql.auto.conf"
    exec postgres -D "$d" -p 5433 -c listen_addresses=127.0.0.1 -c hot_standby=on -c ssl=off' >/dev/null
for i in $(seq 1 "$stream_retries"); do
  state=$(pg -d postgres -Atc "SELECT state FROM pg_stat_replication WHERE application_name='${app_name}'" || true)
  [[ "$state" == streaming ]] && break
  sleep 0.5
done
[[ "$state" == streaming ]] || { docker logs "$standby" | tail -20 >&2; echo 'standby did not start streaming' >&2; exit 1; }
pg -d postgres -c "ALTER SYSTEM SET synchronous_standby_names='${app_name}'" -c "SELECT pg_reload_conf()" >/dev/null
for i in $(seq 1 "$sync_retries"); do
  [[ "$(pg -d postgres -Atc "SELECT sync_state FROM pg_stat_replication WHERE application_name='${app_name}'")" == sync ]] && break
  sleep 0.25
done
[[ "$(pg -d postgres -Atc "SELECT sync_state FROM pg_stat_replication WHERE application_name='${app_name}'")" == sync ]]

pg -d postgres -c "CREATE DATABASE ${bench_db}"
pg -d "$bench_db" -c "CREATE TABLE t(id bigserial PRIMARY KEY, v int)"
docker exec "$POSTGRES_CONTAINER" sh -c "printf 'INSERT INTO t(v) VALUES (1);\n' > /tmp/ipn-plain.sql
  printf 'BEGIN;\nINSERT INTO t(v) VALUES (1);\nSELECT pg_notify(%s,%s);\nCOMMIT;\n' \"'ipn_wake'\" \"''\" > /tmp/ipn-inside.sql
  printf 'INSERT INTO t(v) VALUES (1);\nSELECT pg_notify(%s,%s);\n' \"'ipn_wake'\" \"''\" > /tmp/ipn-after.sql"
bench() {
  docker exec -e PGPASSWORD="$IPN_OWNER_PASSWORD" "$POSTGRES_CONTAINER" pgbench -h 127.0.0.1 -U ipn_owner -n -c "$clients" -j "$jobs" -T "$seconds" \
    -f "/tmp/ipn-$1.sql" "$bench_db" 2>/dev/null | awk '/^tps/{printf "%d", $3}'
}
plain=$(bench plain); inside=$(bench inside); after=$(bench after)
echo "SYNC STANDBY COMMITS (${clients} clients): plain_tps=$plain notify_inside_commit_tps=$inside wake_after_commit_tps=$after"
(( inside > 0 && after >= min_speedup * inside )) || { echo 'waking after commit is no longer clearly better than notifying inside the commit' >&2; exit 1; }
echo 'PASS: with a synchronous standby, after-commit wake-ups avoid the serialized notify commit'
