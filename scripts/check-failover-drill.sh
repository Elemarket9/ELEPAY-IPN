#!/usr/bin/env bash
# CI-only failover drill (PFMI Principle 17): lose the primary under write load, promote the synchronous standby,
# and prove that every write the primary acknowledged is on the new primary (RPO 0) and how long it took (RTO).
#
# Runs its own primary and standby containers on a private Docker network, so the CI database is never touched.
# The old primary is fenced by removing its container before the standby is promoted: a local epoch or lock is not
# distributed consensus (see docs/DISASTER_RECOVERY.md), so fencing is an infrastructure action, as in production.
#
# Settings: IPN_CI_FAILOVER_LOAD_SECONDS (write load before the loss), IPN_CI_FAILOVER_MAX_RTO_SECONDS (gate; the
# build specification's target is under 5 minutes, PFMI's outer limit is 2 hours).
set -euo pipefail
load=${IPN_CI_FAILOVER_LOAD_SECONDS:-6}
max_rto=${IPN_CI_FAILOVER_MAX_RTO_SECONDS:-300}
ready_retries=${IPN_CI_FAILOVER_READY_RETRIES:-120}
sync_retries=${IPN_CI_FAILOVER_SYNC_RETRIES:-120}
writer_timeout=${IPN_CI_FAILOVER_WRITER_TIMEOUT_SECONDS:-15}
promote_timeout=${IPN_CI_FAILOVER_PROMOTE_TIMEOUT_SECONDS:-60}
post_timeout=${IPN_CI_FAILOVER_POST_TIMEOUT_SECONDS:-10}
writer_stop_retries=${IPN_CI_FAILOVER_WRITER_STOP_RETRIES:-40}
image=${IPN_CI_POSTGRES_IMAGE:-}
if [[ -z "$image" && -n "${POSTGRES_CONTAINER:-}" ]]; then image=$(docker inspect -f '{{.Config.Image}}' "$POSTGRES_CONTAINER"); fi
image=${image:-postgres:18}
net="ipn-failover-net-$$" primary="ipn-failover-primary-$$" standby="ipn-failover-standby-$$"
password=disposable-failover-password
cleanup() { docker rm -f "$primary" "$standby" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
on() { local c=$1; shift; docker exec -i -e PGPASSWORD="$password" "$c" psql -X -q -v ON_ERROR_STOP=1 -h "$c" -U postgres "$@"; }
wait_ready() { for _ in $(seq 1 "$ready_retries"); do docker exec "$1" pg_isready -q -h "$1" -U postgres 2>/dev/null && return 0; sleep 0.5; done; docker logs "$1" | tail -20 >&2; return 1; }

docker network create "$net" >/dev/null
docker run -d --name "$primary" --network "$net" -e POSTGRES_PASSWORD="$password" "$image" \
  -c wal_level=replica -c max_wal_senders=5 -c synchronous_standby_names=ipn_failover_standby -c listen_addresses='*' >/dev/null
wait_ready "$primary"
# The image's initial start is a temporary server; wait until the final one is up before changing access rules.
sleep 2; wait_ready "$primary"
docker exec "$primary" sh -c 'printf "host replication postgres all scram-sha-256\n" >> "$PGDATA/pg_hba.conf"'
on "$primary" -d postgres -c "SELECT pg_reload_conf()" >/dev/null

docker run -d --name "$standby" --network "$net" --user postgres -e PGPASSWORD="$password" -e PRIMARY_HOST="$primary" --entrypoint bash "$image" -c '
  set -e; d=/tmp/ipn-standby
  pg_basebackup -h "$PRIMARY_HOST" -U postgres -D "$d" -R -X stream -c fast
  echo "primary_conninfo = '\''host=${PRIMARY_HOST} user=postgres password=${PGPASSWORD} application_name=ipn_failover_standby'\''" >> "$d/postgresql.auto.conf"
  exec postgres -D "$d" -c listen_addresses="*" -c hot_standby=on' >/dev/null
for _ in $(seq 1 "$sync_retries"); do
  state=$(on "$primary" -d postgres -Atc "SELECT sync_state FROM pg_stat_replication WHERE application_name='ipn_failover_standby'" 2>/dev/null || true)
  [[ "$state" == sync ]] && break
  sleep 0.5
done
[[ "$state" == sync ]] || { docker logs "$standby" | tail -20 >&2; echo 'standby never became synchronous' >&2; exit 1; }

on "$primary" -d postgres -c "CREATE DATABASE drill"
on "$primary" -d drill -c "CREATE TABLE acknowledged(id uuid PRIMARY KEY, at timestamptz NOT NULL DEFAULT clock_timestamp())"

# The writer runs beside the standby, so it survives the primary. A write counts as acknowledged only after the
# server confirmed its commit; a write cut off by the loss is uncertain and is not counted either way.
docker exec -d -e PGPASSWORD="$password" -e PRIMARY_HOST="$primary" -e WRITER_TIMEOUT="$writer_timeout" "$standby" bash -c '
  : > /tmp/acked
  trap "touch /tmp/writer-done" EXIT
  while [ ! -e /tmp/stop ]; do
    u=$(cat /proc/sys/kernel/random/uuid)
    if timeout "${WRITER_TIMEOUT}s" env PGCONNECT_TIMEOUT=3 psql -X -q -v ON_ERROR_STOP=1 -h "$PRIMARY_HOST" -U postgres -d drill -c "INSERT INTO acknowledged(id) VALUES ('"'"'$u'"'"')" >/dev/null 2>&1; then echo "$u" >> /tmp/acked; fi
  done'
sleep "$load"
before=$(docker exec "$standby" sh -c 'wc -l < /tmp/acked')
(( before > 0 )) || { echo 'no write was acknowledged before the loss' >&2; exit 1; }

# Loss of the primary, then fencing: its container is removed, so it can never accept another write.
lost=$(date +%s%N)
docker kill "$primary" >/dev/null
docker rm -f "$primary" >/dev/null
docker exec -e PGPASSWORD="$password" "$standby" psql -X -q -h "$standby" -U postgres -d postgres -c "SELECT pg_promote(true,${promote_timeout})" >/dev/null
# Stop the old-target writer and wait for its final acknowledgement before reading its log.
docker exec "$standby" touch /tmp/stop
post_id=$(cat /proc/sys/kernel/random/uuid)
writable=0
while (( $(date +%s%N) - lost < max_rto * 1000000000 )); do
  if timeout "${post_timeout}s" docker exec -e PGPASSWORD="$password" -e PGCONNECT_TIMEOUT=3 "$standby" \
      psql -X -q -v ON_ERROR_STOP=1 -h "$standby" -U postgres -d drill \
      -c "INSERT INTO acknowledged(id) VALUES ('$post_id') ON CONFLICT (id) DO NOTHING" >/dev/null 2>&1; then
    writable=$(date +%s%N); break
  fi
  sleep 0.1
done
(( writable > 0 )) || { echo 'promoted standby never acknowledged a write' >&2; exit 1; }
rto_ms=$(( (writable - lost) / 1000000 ))
[[ "$(on "$standby" -d postgres -Atc 'SELECT pg_is_in_recovery()')" == f ]] || { echo 'standby was not promoted' >&2; exit 1; }
[[ "$(on "$standby" -d drill -Atc "SELECT count(*) FROM acknowledged WHERE id='$post_id'")" == 1 ]] || { echo 'post-promotion acknowledgement missing' >&2; exit 1; }
for _ in $(seq 1 "$writer_stop_retries"); do
  docker exec "$standby" test -e /tmp/writer-done && break
  sleep 0.5
done
docker exec "$standby" test -e /tmp/writer-done || { echo 'old-target writer did not stop' >&2; exit 1; }

acked=$(docker exec "$standby" sh -c 'wc -l < /tmp/acked')
(( acked >= before )) || { echo 'acknowledgement log shrank' >&2; exit 1; }
docker exec "$standby" sh -c 'sort -u /tmp/acked > /tmp/acked.sorted'
missing=$(on "$standby" -d drill -Atc "CREATE TEMP TABLE a(id uuid); COPY a FROM '/tmp/acked.sorted'; SELECT count(*) FROM a LEFT JOIN acknowledged k USING(id) WHERE k.id IS NULL;" | tail -1)
timeline=$(on "$standby" -d postgres -Atc "SELECT left(pg_walfile_name(pg_current_wal_lsn()),8)")
[[ "$timeline" != 00000001 ]] || { echo 'WAL timeline did not advance' >&2; exit 1; }
echo "FAILOVER DRILL: acknowledged_before_loss=$before acknowledged_primary=$acked post_promotion_acknowledged=1 lost_acknowledged=$missing rto_ms=$rto_ms new_timeline=$timeline"
(( missing == 0 )) || { echo "acknowledged writes lost in failover: $missing" >&2; exit 1; }
(( rto_ms <= max_rto * 1000 )) || { echo "recovery took ${rto_ms} ms, over ${max_rto} s" >&2; exit 1; }
echo 'PASS: primary lost under write load; fenced, standby promoted; zero acknowledged writes lost'
