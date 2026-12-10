#!/usr/bin/env bash
# Live system check: starts the real ipn-app.jar roles as separate processes on a disposable local PostgreSQL,
# then drives signed payments end to end over mTLS HTTPS. Run "mvn -B clean package" first.
# Settings: IPN_LIVE_DB_PORT, IPN_LIVE_PORT_A, IPN_LIVE_PORT_B, IPN_LIVE_PAYMENTS, and any IPN_* process setting.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${IPN_LIBS:=ipn-app/target/lib}" "${IPN_LIVE_DB_PORT:=55520}" "${IPN_LIVE_PORT_A:=9443}" "${IPN_LIVE_PORT_B:=9444}" "${IPN_LIVE_PAYMENTS:=3}"
: "${IPN_LIVE_FUNDING_AMOUNT:=1000.00}" "${IPN_LIVE_TAMPER_AMOUNT:=500}" "${IPN_LIVE_ATTESTATION_DAYS:=30}" "${IPN_LIVE_FLOOD_COUNT:=50}"
: "${IPN_LIVE_WITNESS_POLL_MS:=500}" "${IPN_LIVE_GATEWAY_WAIT_RETRIES:=60}" "${IPN_LIVE_GATEWAY_WAIT_SLEEP:=0.5}" "${IPN_LIVE_SETTLE_SLEEP:=2}"
: "${IPN_LIVE_ALARM_WAIT_RETRIES:=40}" "${IPN_LIVE_ALARM_WAIT_SLEEP:=0.25}" "${IPN_LIVE_CURRENCY:=${IPN_SETTLEMENT_CURRENCY:-GHS}}"
umask 077
ws=$(mktemp -d); port=$IPN_LIVE_DB_PORT; d=$ws/live
pids=()
cleanup(){ for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; pg_ctl -D "$ws/db" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$ws"; }
trap cleanup EXIT
initdb -D "$ws/db" -A trust -U ipn_owner --no-locale -E UTF8 >/dev/null
pg_ctl -D "$ws/db" -l "$ws/pg.log" -o "-h 127.0.0.1 -k '' -p $port" -w start >/dev/null
export PGHOST=127.0.0.1 PGPORT=$port PGUSER=ipn_owner
createdb elepay_ipn_e2e
psql -qX -d elepay_ipn_e2e -c "CREATE ROLE ipn_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE; CREATE ROLE ipn_maker NOLOGIN; CREATE ROLE ipn_checker NOLOGIN; CREATE ROLE ipn_emergency NOLOGIN"
for m in ipn-schema/src/main/resources/db/migration/V*.sql; do psql -qX -v ON_ERROR_STOP=1 --single-transaction -d elepay_ipn_e2e -f "$m" >/dev/null; done
psql -qX -v ON_ERROR_STOP=1 -d elepay_ipn_e2e -f scripts/bootstrap-development.sql >/dev/null
URL=jdbc:postgresql://127.0.0.1:$port/elepay_ipn_e2e
export IPN_ENV=development IPN_OWNER_URL=$URL IPN_OWNER_USER=ipn_owner
mkdir -p "$ws/classes"
mapfile -t SOURCES < <(find ipn-*/src -name '*.java' | sort)
javac --release 25 -Xlint:all -Werror -cp "$IPN_LIBS/*:$(ls ipn-verification/target/junit/junit-platform-console-standalone-*.jar)" -d "$ws/classes" "${SOURCES[@]}"
CP="$ws/classes:$IPN_LIBS/*:ipn-iso20022/src/main/resources"
java -cp "$CP" com.elepay.ipn.verification.LiveSystemCheck setup "$d" 2>&1 | { grep -v "Picked up" || true; }
JAR=ipn-app/target/ipn-app.jar
# Scheme authority (a separate custodian, outside IPN): new keys, then attest the public keys each bank handed over.
java -jar "$JAR" scheme-authority keygen "$d/sa" 2>&1 | { grep -v "Picked up" || true; }
for b in a b; do
  BANK=E2E-$(echo "$b" | tr a-z A-Z)
  att=$(java -jar "$JAR" scheme-authority attest "$d/sa" scheme-testnet "$BANK" e2e "$d/bank-$b-pq.spki" "$d/bank-$b-ec.spki" "$IPN_LIVE_ATTESTATION_DAYS" 2>/dev/null | grep -v "Picked up")
  psql -qX -v ON_ERROR_STOP=1 -d elepay_ipn_e2e -c "INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES ('$BANK','e2e','$att')" >/dev/null
done
echo "--- scheme authority attested both banks' keys; IPN imported the attestations"
# Settlement agent (holder of the scheme settlement account, outside IPN): attested keys, then signed funding.
java -jar "$JAR" settlement-agent keygen "$d/agent" 2>&1 | { grep -v "Picked up" || true; }
java -jar "$JAR" scheme-authority attest "$d/sa" scheme-testnet SETTLEMENT-AGENT agent-1 "$d/agent/agent-pq.spki" "$d/agent/agent-ec.spki" "$IPN_LIVE_ATTESTATION_DAYS" 2>/dev/null | grep -v "Picked up" > "$d/agent/attestation"
for BANK in E2E-A E2E-B; do
  line=$(java -jar "$JAR" settlement-agent fund "$d/agent" agent-1 "$d/agent/attestation" "$BANK" FUND "$IPN_LIVE_FUNDING_AMOUNT" 2>/dev/null | grep -v "Picked up")
  psql -qX -v ON_ERROR_STOP=1 -d elepay_ipn_e2e -c "SELECT ipn_apply_funding('$line')" >/dev/null
done
# Identity verification provider (outside IPN and outside the banks): attested signing keys.
java -jar "$JAR" identity-provider keygen "$d/ivsp" 2>&1 | { grep -v "Picked up" || true; }
java -jar "$JAR" scheme-authority attest "$d/sa" scheme-testnet IVSP-DEMO ivsp-1 "$d/ivsp/ivsp-pq.spki" "$d/ivsp/ivsp-ec.spki" "$IPN_LIVE_ATTESTATION_DAYS" 2>/dev/null | grep -v "Picked up" > "$d/ivsp/attestation"
# The check sends five payments to E2E-B ACCT002 within a minute, which the default incoming-flood rule (5 in 60 s)
# rightly flags for customer review. E2E-B sets its own policy, as a receiving bank may, so the scripted flow is not
# held for a review nobody answers. The flood rule itself is exercised by IsoChecks.
psql -qX -v ON_ERROR_STOP=1 -d elepay_ipn_e2e -c "INSERT INTO customer_risk_policy(participant,flood_count) VALUES('E2E-B',${IPN_LIVE_FLOOD_COUNT})" >/dev/null
echo "--- settlement agent funded E2E-A and E2E-B with ${IPN_LIVE_FUNDING_AMOUNT} ${IPN_LIVE_CURRENCY} each (signed instructions; the only source of liquidity)"
start(){ local name=$1; shift; ( env "$@" ) > "$ws/$name.log" 2>&1 & pids+=($!); }
start authority  IPN_AUTHORITY_DB_URL=$URL IPN_AUTHORITY_DB_USER=e2e_authority IPN_AUTHORITY_DB_PASSWORD=x \
  IPN_AUTHORITY_ANCHOR_KEY_ID=scheme-testnet IPN_AUTHORITY_ANCHOR_PQ=$d/sa/authority-pq.spki IPN_AUTHORITY_ANCHOR_EC=$d/sa/authority-ec.spki java -jar "$JAR" authority
start witness IPN_WITNESS_DB_URL=$URL IPN_WITNESS_DB_USER=e2e_witness IPN_WITNESS_DB_PASSWORD=x IPN_WITNESS_ANCHOR_KEY_ID=scheme-testnet \
  IPN_WITNESS_ANCHOR_PQ=$d/sa/authority-pq.spki IPN_WITNESS_ANCHOR_EC=$d/sa/authority-ec.spki IPN_WITNESS_LOG=$ws/witness-trail.log IPN_WITNESS_POLL_MS=$IPN_LIVE_WITNESS_POLL_MS java -jar "$JAR" witness
start clearing-a IPN_DB_URL=$URL IPN_DB_USER=ipn_app java -jar "$JAR" clearing E2E-A
start clearing-b IPN_DB_URL=$URL IPN_DB_USER=ipn_app java -jar "$JAR" clearing E2E-B
for b in a b; do
  P=$([ "$b" = a ] && echo "$IPN_LIVE_PORT_A" || echo "$IPN_LIVE_PORT_B"); BANK=E2E-$(echo "$b" | tr a-z A-Z)
  start gateway-$b IPN_GATEWAY_DB_URL=$URL IPN_GATEWAY_DB_USER=e2e_gw_$b IPN_GATEWAY_DB_PASSWORD=x \
    IPN_TLS_KEYSTORE=$d/server.p12 IPN_TLS_TRUSTSTORE=$d/gateway-trust-$b.p12 IPN_TLS_KEY_PASSWORD_FILE=$d/store.pass IPN_TLS_TRUST_PASSWORD_FILE=$d/store.pass \
    IPN_RESPONSE_BACKEND=development-file IPN_RESPONSE_PQ_PKCS8=$d/resp-$b-pq.pk8 IPN_RESPONSE_EC_PKCS8=$d/resp-$b-ec.pk8 IPN_RESPONSE_KEY_ID=resp \
    java -jar "$JAR" gateway "$BANK" "$P"
done
gw_ready=0
for i in $(seq 1 "$IPN_LIVE_GATEWAY_WAIT_RETRIES"); do
  if (exec 3<>/dev/tcp/127.0.0.1/"$IPN_LIVE_PORT_B") 2>/dev/null; then gw_ready=1; break; fi
  sleep "$IPN_LIVE_GATEWAY_WAIT_SLEEP"
done
(( gw_ready == 1 )) || { echo "Gateway did not open port $IPN_LIVE_PORT_B within $IPN_LIVE_GATEWAY_WAIT_RETRIES attempts" >&2; exit 1; }
echo "--- roles running as separate processes from one jar:"; ps -eo args | grep "ipn-app.jar [a-z]" | grep -v grep | sed -E 's/.*ipn-app.jar/  ipn-app.jar/' || true
rc=0
java -cp "$CP" com.elepay.ipn.verification.LiveSystemCheck run "$d" "$IPN_LIVE_PORT_A" "$IPN_LIVE_PORT_B" "$IPN_LIVE_PAYMENTS" 2>&1 | { grep -v "Picked up" || true; } || rc=${PIPESTATUS[0]}
echo "--- operator audit (separate process, restricted role):"
IPN_DB_URL=$URL IPN_DB_USER=ipn_app java -jar "$JAR" operator audit 2>&1 | { grep -v "Picked up" || true; }
sleep "$IPN_LIVE_SETTLE_SLEEP"
q(){ psql -qXtA -d elepay_ipn_e2e -c "$1"; }
echo "--- outside witness after the payments (it trusts only the scheme authority's keys):"
echo "  alarms for E2E banks: $(q "SELECT count(*) FROM witness_alarms WHERE participant LIKE 'E2E-%'")  (bootstrap test banks with unsigned liquidity: $(q "SELECT count(DISTINCT participant) FROM witness_alarms WHERE participant LIKE 'BANK-%' AND kind='UNBACKED_OPENING'") flagged)"
[ "$(q "SELECT count(*) FROM witness_alarms WHERE participant LIKE 'E2E-%'")" = 0 ] || rc=1
echo "--- attack: the database owner disables the guard and adds ${IPN_LIVE_TAMPER_AMOUNT} ${IPN_LIVE_CURRENCY} to E2E-A's opening balance"
q "ALTER TABLE position_accounts DISABLE TRIGGER positions_opening_signed; UPDATE positions SET opening=opening+${IPN_LIVE_TAMPER_AMOUNT},available=available+${IPN_LIVE_TAMPER_AMOUNT} WHERE participant='E2E-A'; ALTER TABLE position_accounts ENABLE TRIGGER positions_opening_signed"
t0=$(date +%s%N)
for i in $(seq 1 "$IPN_LIVE_ALARM_WAIT_RETRIES"); do
  [ "$(q "SELECT count(*) FROM witness_alarms WHERE participant='E2E-A' AND kind='UNBACKED_OPENING'")" != 0 ] && break
  sleep "$IPN_LIVE_ALARM_WAIT_SLEEP"
done
echo "  witness: $(q "SELECT kind||' -> '||action||': '||detail FROM witness_alarms WHERE participant='E2E-A' ORDER BY sequence LIMIT 1") (after $(( ($(date +%s%N)-t0)/1000000 )) ms)"
echo "  E2E-A paused: $(q "SELECT coalesce(bool_or(paused),false) FROM governance_controls WHERE scope='E2E-A'")"
[ "$(q "SELECT count(*) FROM governance_controls WHERE scope='E2E-A' AND paused")" = 1 ] || rc=1
echo "  witness trail outside the database: $(wc -l < "$ws/witness-trail.log") hash-chained lines"
echo "--- process logs (errors only):"; grep -hiE "exception|error|deferred" "$ws"/*.log | grep -v "Picked up" | sort | uniq -c | head -10 || true
exit "$rc"
