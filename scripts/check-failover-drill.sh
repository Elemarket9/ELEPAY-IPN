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
image=${IPN_CI_POSTGRES_IMAGE:-}
if [[ -z "$image" && -n "${POSTGRES_CONTAINER:-}" ]]; then image=$(docker inspect -f '{{.Config.Image}}' "$POSTGRES_CONTAINER"); fi
image=${image:-postgres:18}
net=ipn-failover-net primary=ipn-failover-primary standby=ipn-failover-standby
password=disposable-failover-password
cleanup() { docker rm -f "$primary" "$standby" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
on() { local c=$1; shift; docker exec -i -e PGPASSWORD="$password" "$c" psql -X -q -v ON_ERROR_STOP=1 -h "$c" -U postgres "$@"; }
wait_ready() { for _ in $(seq 1 120); do docker exec "$1" pg_isready -q -h "$1" -U postgres 2>/dev/null && return 0; sleep 0.5; done; docker logs "$1" | tail -20 >&2; return 1; }

docker network create "$net" >/dev/null
docker run -d --name "$primary" --network "$net" -e POSTGRES_PASSWORD="$password" "$image" \
  -c wal_level=replica -c max_wal_senders=5 -c synchronous_standby_names=ipn_failover_standby -c listen_addresses='*' >/dev/null
wait_ready "$primary"
# The image's initial start is a temporary server; wait until the final one is up before changing access rules.
sleep 2; wait_ready "$primary"
docker exec "$primary" sh -c 'printf "host replication postgres all scram-sha-256\n" >> "$PGDATA/pg_hba.conf"'
on "$primary" -d postgres -c "SELECT pg_reload_conf()" >/dev/null

docker run -d --name "$standby" --network "$net" --user postgres -e PGPASSWORD="$password" --entrypoint bash "$image" -c '
  set -e; d=/tmp/ipn-standby
  pg_basebackup -h ipn-failover-primary -U postgres -D "$d" -R -X stream -c fast
  echo "primary_conninfo = '"'"'host=ipn-failover-primary user=postgres password='"$password"' application_name=ipn_failover_standby'"'"'" >> "$d/postgresql.auto.conf"
  exec postgres -D "$d" -c listen_addresses="*" -c hot_standby=on' >/dev/null
for _ in $(seq 1 120); do
  state=$(on "$primary" -d postgres -Atc "SELECT sync_state FROM pg_stat_replication WHERE application_name='ipn_failover_standby'" 2>/dev/null || true)
  [[ "$state" == sync ]] && break
  sleep 0.5
done
[[ "$state" == sync ]] || { docker logs "$standby" | tail -20 >&2; echo 'standby never became synchronous' >&2; exit 1; }

on "$primary" -d postgres -c "CREATE DATABASE drill"
on "$primary" -d drill -c "CREATE TABLE acknowledged(id uuid PRIMARY KEY, at timestamptz NOT NULL DEFAULT clock_timestamp())"

# The writer runs beside the standby, so it survives the primary. A write counts as acknowledged only after the
# server confirmed its commit; a write cut off by the loss is uncertain and is not counted either way.
docker exec -d -e PGPASSWORD="$password" "$standby" bash -c '
  echo ipn-failover-primary > /tmp/target; : > /tmp/acked
  while [ ! -e /tmp/stop ]; do
    u=$(cat /proc/sys/kernel/random/uuid); t=$(cat /tmp/target)
    if psql -X -q -h "$t" -U postgres -d drill -c "INSERT INTO acknowledged(id) VALUES ('"'"'$u'"'"')" >/dev/null 2>&1; then echo "$u" >> /tmp/acked; fi
  done'
sleep "$load"
before=$(docker exec "$standby" sh -c 'wc -l < /tmp/acked')
(( before > 0 )) || { echo 'no write was acknowledged before the loss' >&2; exit 1; }

# Loss of the primary, then fencing: its container is removed, so it can never accept another write.
lost=$(date +%s%N)
docker kill "$primary" >/dev/null
docker rm -f "$primary" >/dev/null
docker exec -e PGPASSWORD="$password" "$standby" psql -X -q -h "$standby" -U postgres -d postgres -c "SELECT pg_promote(true,60)" >/dev/null
docker exec "$standby" sh -c "echo $standby > /tmp/target"
for _ in $(seq 1 600); do
  if on "$standby" -d drill -c "INSERT INTO acknowledged(id) VALUES (gen_random_uuid())" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
writable=$(date +%s%N)
rto_ms=$(( (writable - lost) / 1000000 ))
[[ "$(on "$standby" -d postgres -Atc 'SELECT pg_is_in_recovery()')" == f ]] || { echo 'standby was not promoted' >&2; exit 1; }
sleep 2
docker exec "$standby" touch /tmp/stop; sleep 1

acked=$(docker exec "$standby" sh -c 'wc -l < /tmp/acked')
docker exec "$standby" sh -c 'sort -u /tmp/acked > /tmp/acked.sorted'
missing=$(on "$standby" -d drill -Atc "CREATE TEMP TABLE a(id uuid); COPY a FROM '/tmp/acked.sorted'; SELECT count(*) FROM a LEFT JOIN acknowledged k USING(id) WHERE k.id IS NULL;" | tail -1)
timeline=$(on "$standby" -d postgres -Atc "SELECT timeline_id FROM pg_control_checkpoint()")
echo "FAILOVER DRILL: acknowledged_before_loss=$before acknowledged_total=$acked lost_acknowledged=$missing rto_ms=$rto_ms new_timeline=$timeline"
(( missing == 0 )) || { echo "acknowledged writes lost in failover: $missing" >&2; exit 1; }
(( acked > before )) || { echo 'no write was acknowledged by the promoted standby' >&2; exit 1; }
(( rto_ms <= max_rto * 1000 )) || { echo "recovery took ${rto_ms} ms, over ${max_rto} s" >&2; exit 1; }
echo 'PASS: primary lost under write load; fenced, standby promoted; zero acknowledged writes lost'
