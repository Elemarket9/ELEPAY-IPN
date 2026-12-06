-- Striped positions: remove per-participant row-lock serialization on the money path.
--
-- Measured before this migration (ClearingLoadTest, 32 workers, 8 banks): about 24 of 32 backends were always
-- waiting, almost all on positions row locks inside ipn_reserve and ipn_decide. Every reservation locked BOTH
-- parties' single positions row and every settlement locked both again, so all payments touching a participant
-- ran one at a time.
--
-- Now:
--  * position_accounts(participant, opening, opened_at) holds the signed-funding total (one row, written only by
--    funding); position_stripes(participant, stripe, available, reserved) holds the money, in
--    participants.position_stripes buckets (1..64, default 1; change with ipn_set_position_stripes).
--  * A reservation debits ONE sender stripe and records it in transfers.stripe; the receiver is not locked.
--    Settlement takes that exact stripe's reservation and credits one receiver stripe; rejection releases it.
--  * Row locks across participants are always taken in ascending (participant, stripe) order; locks over all of
--    one participant's stripes (rebalance, funding, resize) are taken in ascending stripe order. No cycles.
--  * positions is now a VIEW summing the stripes, so every reader (audit, liquidity, reports, risk, witness) sees
--    the same totals as before. INSTEAD OF triggers keep owner inserts and the existing guards working.
--  * The transfer event outbox (per-recipient gap-free cursor) runs as a deferred constraint trigger, so the
--    cursor rows are locked only during commit. Transition validation stays immediate.
-- Invariants (checked by operator audit and the witness): per participant SUM(available + reserved) =
-- opening + credits - debits and SUM(reserved) = pending transfers; now also per stripe: reserved = pending
-- transfers reserved on that stripe.

ALTER TABLE participants ADD COLUMN position_stripes integer NOT NULL DEFAULT 1 CHECK (position_stripes BETWEEN 1 AND 64);

CREATE TABLE position_accounts(
 participant text PRIMARY KEY REFERENCES participants(id),
 opening numeric(20,4) NOT NULL CHECK (opening >= 0),
 opened_at timestamptz DEFAULT clock_timestamp()
);
CREATE TABLE position_stripes(
 participant text NOT NULL REFERENCES position_accounts(participant),
 stripe smallint NOT NULL CHECK (stripe BETWEEN 0 AND 63),
 available numeric(20,4) NOT NULL CHECK (available >= 0),
 reserved numeric(20,4) NOT NULL DEFAULT 0 CHECK (reserved >= 0),
 PRIMARY KEY (participant, stripe)
);
INSERT INTO position_accounts(participant,opening,opened_at) SELECT participant,opening,opened_at FROM positions;
INSERT INTO position_stripes(participant,stripe,available,reserved) SELECT participant,0,available,reserved FROM positions;

ALTER TABLE transfers ADD COLUMN stripe smallint NOT NULL DEFAULT 0 CHECK (stripe BETWEEN 0 AND 63);
ALTER TABLE transfers DROP CONSTRAINT transfers_sender_fkey, DROP CONSTRAINT transfers_receiver_fkey;
ALTER TABLE journal DROP CONSTRAINT journal_debit_fkey, DROP CONSTRAINT journal_credit_fkey;
ALTER TABLE transfers ADD CONSTRAINT transfers_sender_fkey FOREIGN KEY (sender) REFERENCES position_accounts(participant),
 ADD CONSTRAINT transfers_receiver_fkey FOREIGN KEY (receiver) REFERENCES position_accounts(participant);
ALTER TABLE journal ADD CONSTRAINT journal_debit_fkey FOREIGN KEY (debit) REFERENCES position_accounts(participant),
 ADD CONSTRAINT journal_credit_fkey FOREIGN KEY (credit) REFERENCES position_accounts(participant);
CREATE INDEX transfers_pending_stripe ON transfers(sender,stripe) WHERE state IN ('AWAITING','PENDING_INQUIRY');

DROP TABLE positions;

CREATE OR REPLACE FUNCTION gov_guard_money() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $g$
BEGIN
 IF TG_TABLE_NAME IN ('positions','position_accounts','position_stripes') THEN PERFORM public.gov_assert_open(NEW.participant,NEW.participant);
 ELSIF TG_TABLE_NAME='journal' THEN PERFORM public.gov_assert_open(NEW.debit,NEW.credit);
 ELSIF TG_OP='INSERT' THEN PERFORM public.gov_assert_open(NEW.sender,NEW.receiver);
 ELSIF NEW.state IS DISTINCT FROM OLD.state AND NEW.state IN ('SETTLED_FINAL','REJECTED')
 THEN PERFORM public.gov_assert_open(NEW.sender,NEW.receiver); END IF;
 RETURN NEW;
END;
$g$;
CREATE TRIGGER aa_governance_position BEFORE UPDATE ON position_accounts FOR EACH ROW EXECUTE FUNCTION gov_guard_money();
CREATE TRIGGER aa_governance_position BEFORE UPDATE ON position_stripes FOR EACH ROW EXECUTE FUNCTION gov_guard_money();
CREATE TRIGGER position_opening_time_immutable BEFORE UPDATE ON position_accounts FOR EACH ROW EXECUTE FUNCTION protect_position_opening_time();
CREATE TRIGGER positions_opening_signed BEFORE UPDATE ON position_accounts FOR EACH ROW EXECUTE FUNCTION positions_opening_guard();

CREATE VIEW positions AS
 SELECT a.participant, a.opening, s.available, s.reserved, a.opened_at
 FROM position_accounts a
 CROSS JOIN LATERAL (SELECT coalesce(sum(x.available),0)::numeric(20,4) AS available,
                            coalesce(sum(x.reserved),0)::numeric(20,4) AS reserved
                     FROM position_stripes x WHERE x.participant=a.participant) s;
REVOKE ALL ON positions,position_accounts,position_stripes FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON positions,position_accounts,position_stripes TO ipn_recovery_reader;

-- Owner inserts through the view (fixtures, provisioning): one account, its stripes, all funds in stripe 0.
-- Liquidity created this way is not backed by signed funding; the witness reports it.
CREATE FUNCTION positions_view_write() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE n integer; delta_a numeric; delta_r numeric;
BEGIN
 IF TG_OP='INSERT' THEN
   INSERT INTO public.position_accounts(participant,opening,opened_at)
   VALUES(NEW.participant,NEW.opening,coalesce(NEW.opened_at,clock_timestamp()));
   SELECT position_stripes INTO STRICT n FROM public.participants WHERE id=NEW.participant;
   INSERT INTO public.position_stripes(participant,stripe,available,reserved)
   SELECT NEW.participant,s,CASE WHEN s=0 THEN NEW.available ELSE 0 END,CASE WHEN s=0 THEN coalesce(NEW.reserved,0) ELSE 0 END
   FROM generate_series(0,n-1) s;
   RETURN NEW;
 ELSIF TG_OP='UPDATE' THEN
   IF NEW.participant IS DISTINCT FROM OLD.participant THEN RAISE EXCEPTION 'participant is immutable' USING ERRCODE='23514'; END IF;
   IF NEW.opening IS DISTINCT FROM OLD.opening OR NEW.opened_at IS DISTINCT FROM OLD.opened_at THEN
     UPDATE public.position_accounts SET opening=NEW.opening,opened_at=NEW.opened_at WHERE participant=NEW.participant;
   END IF;
   delta_a:=NEW.available-OLD.available; delta_r:=NEW.reserved-OLD.reserved;
   -- Always written, even with no change, so the governance trigger on stripes gates every owner write.
   UPDATE public.position_stripes SET available=available+delta_a,reserved=reserved+delta_r
   WHERE participant=NEW.participant AND stripe=0;
   RETURN NEW;
 END IF;
 RAISE EXCEPTION 'positions rows cannot be deleted' USING ERRCODE='23514';
END $$;
REVOKE ALL ON FUNCTION positions_view_write() FROM PUBLIC;
CREATE TRIGGER positions_view_write INSTEAD OF INSERT OR UPDATE OR DELETE ON positions FOR EACH ROW EXECUTE FUNCTION positions_view_write();

-- Spreads a participant's available funds (plus `adjust`) evenly over its stripes, keeping `need` extra on `favoured`.
-- The caller must hold every stripe of that participant (locked in ascending order). Reserved funds never move.
CREATE FUNCTION position_spread(p text,favoured smallint,need numeric,adjust numeric) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n integer; total numeric; share numeric;
BEGIN
 SELECT count(*),sum(available)+adjust INTO n,total FROM public.position_stripes WHERE participant=p;
 IF total<need THEN RAISE EXCEPTION 'insufficient prefund' USING ERRCODE='P3403'; END IF;
 share:=trunc((total-need)/n,4);
 UPDATE public.position_stripes SET available=CASE WHEN stripe=favoured THEN total-share*(n-1) ELSE share END
 WHERE participant=p;
END $$;
REVOKE ALL ON FUNCTION position_spread(text,smallint,numeric,numeric) FROM PUBLIC;

-- Moves `amount` from available to reserved on one sender stripe and returns the stripe.
--  1. the first unlocked stripe with enough funds, starting at hash(transfer) mod n (SKIP LOCKED: no waiting);
--  2. otherwise wait for the hashed stripe if it has enough;
--  3. otherwise lock all stripes in ascending order, rebalance evenly and take it, or refuse (P3403).
CREATE FUNCTION position_take(p text,tid uuid,amount numeric) RETURNS smallint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n integer; home smallint; s smallint; total numeric;
BEGIN
 SELECT position_stripes INTO STRICT n FROM public.participants WHERE id=p;
 home:=((hashtextextended(tid::text,47) % n)+n) % n;
 UPDATE public.position_stripes x SET available=x.available-amount,reserved=x.reserved+amount
 WHERE x.participant=p AND x.stripe=(SELECT y.stripe FROM public.position_stripes y
   WHERE y.participant=p AND y.available>=amount ORDER BY (y.stripe-home+n) % n LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED)
 RETURNING x.stripe INTO s;
 IF s IS NOT NULL THEN RETURN s; END IF;
 -- Wait for the hashed stripe. An UPDATE whose recheck fails still keeps the row lock it waited for, and holding
 -- one stripe while locking all of them in order deadlocks against another rebalance. The wait runs in a
 -- subtransaction that is rolled back when it does not take, which releases that lock.
 BEGIN
   UPDATE public.position_stripes x SET available=x.available-amount,reserved=x.reserved+amount
   WHERE x.participant=p AND x.stripe=home AND x.available>=amount RETURNING x.stripe INTO s;
   IF s IS NULL THEN RAISE EXCEPTION 'stripe short' USING ERRCODE='P3499'; END IF;
   RETURN s;
 EXCEPTION WHEN SQLSTATE 'P3499' THEN NULL;
 END;
 PERFORM 1 FROM public.position_stripes WHERE participant=p ORDER BY stripe FOR NO KEY UPDATE;
 SELECT sum(available) INTO total FROM public.position_stripes WHERE participant=p;
 IF total IS NULL OR total<amount THEN RAISE EXCEPTION 'insufficient prefund' USING ERRCODE='P3403'; END IF;
 PERFORM public.position_spread(p,home,amount,0);
 UPDATE public.position_stripes SET available=available-amount,reserved=reserved+amount WHERE participant=p AND stripe=home;
 RETURN home;
END $$;
REVOKE ALL ON FUNCTION position_take(text,uuid,numeric) FROM PUBLIC;

-- Credits `amount` to one receiver stripe: the first unlocked one starting at hash(transfer), else the hashed one.
CREATE FUNCTION position_credit(p text,tid uuid,amount numeric) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n integer; home smallint; s smallint;
BEGIN
 SELECT position_stripes INTO STRICT n FROM public.participants WHERE id=p;
 home:=((hashtextextended(tid::text,48) % n)+n) % n;
 UPDATE public.position_stripes x SET available=x.available+amount
 WHERE x.participant=p AND x.stripe=(SELECT y.stripe FROM public.position_stripes y
   WHERE y.participant=p ORDER BY (y.stripe-home+n) % n LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED)
 RETURNING x.stripe INTO s;
 IF s IS NULL THEN
   UPDATE public.position_stripes SET available=available+amount WHERE participant=p AND stripe=home RETURNING stripe INTO s;
 END IF;
 IF s IS NULL THEN RAISE EXCEPTION 'receiver position missing' USING ERRCODE='P3408'; END IF;
END $$;
REVOKE ALL ON FUNCTION position_credit(text,uuid,numeric) FROM PUBLIC;

-- Owner-only: change how many stripes a participant has. Refused while a removed stripe holds a reservation.
CREATE FUNCTION ipn_set_position_stripes(p text,n integer) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE total numeric;
BEGIN
 IF n IS NULL OR n NOT BETWEEN 1 AND 64 THEN RAISE EXCEPTION 'stripe count must be 1-64' USING ERRCODE='22023'; END IF;
 PERFORM 1 FROM public.participants WHERE id=p FOR UPDATE;
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM public.position_accounts WHERE participant=p) THEN
   RAISE EXCEPTION 'unknown position' USING ERRCODE='22023'; END IF;
 PERFORM 1 FROM public.position_stripes WHERE participant=p ORDER BY stripe FOR NO KEY UPDATE;
 IF EXISTS(SELECT 1 FROM public.position_stripes WHERE participant=p AND stripe>=n AND reserved<>0) THEN
   RAISE EXCEPTION 'a stripe being removed still holds reserved funds' USING ERRCODE='55000'; END IF;
 SELECT sum(available) INTO total FROM public.position_stripes WHERE participant=p;
 UPDATE public.position_stripes SET available=available+(SELECT coalesce(sum(available),0) FROM public.position_stripes WHERE participant=p AND stripe>=n)
 WHERE participant=p AND stripe=0;
 DELETE FROM public.position_stripes WHERE participant=p AND stripe>=n;
 INSERT INTO public.position_stripes(participant,stripe,available,reserved)
 SELECT p,s,0,0 FROM generate_series(0,n-1) s ON CONFLICT DO NOTHING;
 UPDATE public.participants SET position_stripes=n WHERE id=p;
 PERFORM public.position_spread(p,0::smallint,0,0);
 IF (SELECT sum(available) FROM public.position_stripes WHERE participant=p)<>total THEN
   RAISE EXCEPTION 'stripe resize did not conserve funds' USING ERRCODE='XX000'; END IF;
END $$;
REVOKE ALL ON FUNCTION ipn_set_position_stripes(text,integer) FROM PUBLIC;

-- Signed funding now spreads over stripes (V044 semantics otherwise unchanged).
CREATE OR REPLACE FUNCTION ipn_apply_funding(line text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE parts text[]; f text[]; iid uuid; who text; dir text; amt numeric; n integer; total numeric;
BEGIN
 parts:=string_to_array(line,'|');
 IF cardinality(parts)<>6 THEN RAISE EXCEPTION 'funding instruction must have 6 fields' USING ERRCODE='22023'; END IF;
 f:=string_to_array(convert_from(decode(parts[1],'base64'),'UTF8'),E'\n');
 IF cardinality(f)<>7 OR f[1]<>'ELEPAY-IPN-FUNDING-V1' OR f[4] NOT IN ('FUND','DEFUND') OR f[5]!~'^[0-9]{1,16}(\.[0-9]{1,4})?$'
 THEN RAISE EXCEPTION 'not a funding instruction' USING ERRCODE='22023'; END IF;
 iid:=f[2]::uuid; who:=f[3]; dir:=f[4]; amt:=f[5]::numeric;
 IF amt<=0 OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=who) THEN RAISE EXCEPTION 'invalid funding target' USING ERRCODE='22023'; END IF;
 PERFORM set_config('ipn.signed_funding','on',true);
 INSERT INTO public.funding_instructions(instruction_id,participant,direction,amount,encoded) VALUES(iid,who,dir,amt,line);
 IF NOT EXISTS(SELECT 1 FROM public.position_accounts WHERE participant=who) THEN
   IF dir='DEFUND' THEN RAISE EXCEPTION 'defund exceeds available liquidity' USING ERRCODE='P3403'; END IF;
   INSERT INTO public.positions(participant,opening,available) VALUES(who,0,0);
 END IF;
 PERFORM 1 FROM public.position_stripes WHERE participant=who ORDER BY stripe FOR NO KEY UPDATE;
 SELECT sum(available) INTO total FROM public.position_stripes WHERE participant=who;
 IF dir='DEFUND' AND total<amt THEN RAISE EXCEPTION 'defund exceeds available liquidity' USING ERRCODE='P3403'; END IF;
 UPDATE public.position_accounts SET opening=opening+CASE WHEN dir='FUND' THEN amt ELSE -amt END WHERE participant=who;
 PERFORM public.position_spread(who,0::smallint,0,CASE WHEN dir='FUND' THEN amt ELSE -amt END);
 PERFORM set_config('ipn.signed_funding','off',true);
 RETURN iid;
END $$;
REVOKE ALL ON FUNCTION ipn_apply_funding(text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ipn_reserve(p_sender text,p_receiver text,p_id uuid,p_amount numeric,p_payload_hash text,p_source uuid)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE active int; cap numeric; v jsonb; original public.transfers%ROWTYPE; used numeric; taken smallint;
BEGIN
 PERFORM public.gov_read_committed();
 PERFORM public.gov_assert_open(p_sender,p_receiver);
 SELECT terms INTO v FROM public.financial_authorizations WHERE participant=p_sender AND request_id=p_source AND kind='DEBIT';
 IF v IS NULL THEN RAISE EXCEPTION 'independent debit authorization required' USING ERRCODE='P3501'; END IF;
 IF v->>'receiver' IS DISTINCT FROM p_receiver OR (v->>'amount')::numeric IS DISTINCT FROM p_amount
 OR (v->>'transfer' IS NOT NULL AND (v->>'transfer')::uuid IS DISTINCT FROM p_id)
 OR (v->>'digest' IS NOT NULL AND v->>'digest' IS DISTINCT FROM p_payload_hash)
 THEN RAISE EXCEPTION 'authorization terms mismatch' USING ERRCODE='P3402'; END IF;
 PERFORM public.financial_assert_credential(p_sender,p_source);
 -- Existing ids are immutable; never create another risk observation on retry.
 IF EXISTS(SELECT 1 FROM public.transfers WHERE id=p_id) THEN
   IF NOT EXISTS(SELECT 1 FROM public.transfers WHERE id=p_id AND sender=p_sender AND receiver=p_receiver AND amount=p_amount AND payload_hash=p_payload_hash AND source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 -- Protect logical payment identifiers even when the normal Java ISO path is bypassed.
 IF v->>'operation'='pacs.008' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-message:'||p_sender||':'||(v->>'message'),350035));
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-transaction:'||p_sender||':'||(v->>'transaction'),350035));
   IF EXISTS(SELECT 1 FROM public.transfers t JOIN public.financial_authorizations f ON f.participant=t.sender AND f.request_id=t.source_request
     WHERE t.sender=p_sender AND f.terms->>'operation'='pacs.008'
     AND (f.terms->>'message'=v->>'message' OR f.terms->>'transaction'=v->>'transaction'))
   THEN RAISE EXCEPTION 'duplicate signed payment identity' USING ERRCODE='P3402'; END IF;
   PERFORM public.customer_observe(p_sender,p_receiver,p_id,p_amount,v->>'payer',v->>'payee',v->>'channel',
      (v->>'added')::timestamptz,(v->>'verification')::uuid,(v->>'verified')::timestamptz);
 ELSIF v->>'operation'='pacs.004' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-return:'||p_sender||':'||(v->>'returnId'),350035));
   IF EXISTS(SELECT 1 FROM public.transfers t JOIN public.financial_authorizations f ON f.participant=t.sender AND f.request_id=t.source_request
     WHERE t.sender=p_sender AND f.terms->>'operation'='pacs.004' AND f.terms->>'returnId'=v->>'returnId')
   THEN RAISE EXCEPTION 'duplicate return identifier' USING ERRCODE='P3402'; END IF;
   SELECT * INTO original FROM public.transfers WHERE id=(v->>'original')::uuid FOR UPDATE;
   IF NOT FOUND OR original.state<>'SETTLED_FINAL' OR original.sender<>p_receiver OR original.receiver<>p_sender
   OR original.amount IS DISTINCT FROM (v->>'originalAmount')::numeric
   OR NOT EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=original.sender AND f.request_id=original.source_request
      AND f.terms->>'message'=v->>'originalMessage' AND f.terms->>'end'=v->>'originalEnd' AND f.terms->>'transaction'=v->>'originalTransaction')
   THEN RAISE EXCEPTION 'return authorization reference mismatch' USING ERRCODE='P3402'; END IF;
   SELECT coalesce(sum(t.amount),0) INTO used FROM public.transfers t JOIN public.financial_authorizations f
     ON f.participant=t.sender AND f.request_id=t.source_request
     WHERE f.terms->>'operation'='pacs.004' AND f.terms->>'original'=v->>'original' AND t.state<>'REJECTED';
   IF used+p_amount>original.amount THEN RAISE EXCEPTION 'return cap exceeded' USING ERRCODE='P3402'; END IF;
 END IF;
 IF p_source IS NULL THEN RAISE EXCEPTION 'debit is not authorized by the sending participant' USING ERRCODE='P3402'; END IF;
 SELECT count(*) FILTER (WHERE l.status='ACTIVE'),max(l.per_transfer) FILTER (WHERE l.id=p_sender)
   INTO active,cap FROM public.lock_ipn_participants(p_sender,p_receiver) l;
 IF active<>2 OR p_sender=p_receiver THEN RAISE EXCEPTION 'participant unavailable' USING ERRCODE='P3404'; END IF;
 IF p_amount>cap THEN RAISE EXCEPTION 'per-transfer limit exceeded' USING ERRCODE='P3405'; END IF;
 -- One sender stripe only; the receiver's money rows are not touched until settlement.
 taken:=public.position_take(p_sender,p_id,p_amount);
 INSERT INTO public.transfers(id,sender,receiver,amount,payload_hash,source_request,stripe)
 VALUES (p_id,p_sender,p_receiver,p_amount,p_payload_hash,p_source,taken) ON CONFLICT (id) DO NOTHING;
 IF NOT FOUND THEN   -- a concurrent identical reservation won: give the funds back on the stripe this call still holds
   UPDATE public.position_stripes SET available=available+p_amount,reserved=reserved-p_amount WHERE participant=p_sender AND stripe=taken;
   RETURN;
 END IF;
 RETURN QUERY SELECT t.id,t.sender,t.receiver,t.amount,t.state FROM public.transfers t WHERE t.id=p_id;
END;
$f$;

CREATE OR REPLACE FUNCTION ipn_decide(p_receiver text,p_id uuid,p_settle boolean)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE t public.transfers; desired text := CASE WHEN p_settle THEN 'SETTLED_FINAL' ELSE 'REJECTED' END;
        h public.chain_head; next_seq bigint; next_hash bytea; req uuid; original_terms jsonb;
BEGIN
 PERFORM public.gov_read_committed();
 SELECT * INTO t FROM public.transfers x WHERE x.id=p_id AND x.receiver=p_receiver FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'transfer not found' USING ERRCODE='P3406'; END IF;
 IF t.state<>desired THEN
   IF t.state NOT IN ('AWAITING','PENDING_INQUIRY') THEN RAISE EXCEPTION 'decision conflict' USING ERRCODE='P3407'; END IF;
   PERFORM public.gov_assert_open(t.sender,t.receiver);
   PERFORM public.native_assert_participants_active(t.sender,t.receiver);
   SELECT terms INTO original_terms FROM public.financial_authorizations WHERE participant=t.sender AND request_id=t.source_request;
   SELECT f.request_id INTO req FROM public.financial_authorizations f
    WHERE f.participant=t.receiver AND f.kind=CASE WHEN p_settle THEN 'ACCEPT' ELSE 'REJECT' END
    AND ((original_terms->>'operation'='ipn.transfer' AND f.terms->>'operation'='ipn.decision' AND f.terms->>'transfer'=t.id::text)
     OR (original_terms->>'operation'='pacs.008' AND f.terms->>'operation'='pacs.002'
       AND f.terms->>'originalVersion'='pacs.008.001.08' AND f.terms->>'transfer'=t.id::text
       AND f.terms->>'message'=original_terms->>'message' AND f.terms->>'end'=original_terms->>'end' AND f.terms->>'transaction'=original_terms->>'transaction')
     OR (original_terms->>'operation'='pacs.004' AND f.terms->>'operation'='pacs.002'
       AND f.terms->>'originalVersion'='pacs.004.001.09' AND f.terms->>'message'=original_terms->>'message' AND f.terms->>'transaction'=original_terms->>'returnId'))
    AND EXISTS(SELECT 1 FROM public.authenticated_requests ar JOIN public.participant_signing_keys k USING(participant,key_id)
      JOIN public.participant_certificates cert ON cert.fingerprint=ar.cert_fingerprint
      WHERE ar.participant=f.participant AND ar.request_id=f.request_id AND k.revoked_at IS NULL AND cert.revoked_at IS NULL)
    ORDER BY f.created_at,f.request_id LIMIT 1;
   IF req IS NULL THEN RAISE EXCEPTION 'independent receiver decision required' USING ERRCODE='P3502'; END IF;
   PERFORM public.financial_assert_credential(t.receiver,req);
     IF p_settle THEN
     -- The journal head is taken before any stripe. Every settlement needs it, so taking it last made each decide
     -- hold two participants' stripes while queueing for it, and reserves on those stripes queued behind the whole
     -- convoy. Taken first, a stripe is held only for the stripe updates themselves. Reserves never take the head,
     -- so the global order (head, then stripes ascending by participant and stripe) has no cycle.
     SELECT * INTO h FROM public.chain_head WHERE singleton FOR UPDATE;
     -- Lock order across participants is ascending by participant id: the lower one's row first.
     IF t.receiver<t.sender THEN PERFORM public.position_credit(t.receiver,t.id,t.amount); END IF;
     UPDATE public.position_stripes SET reserved=reserved-t.amount WHERE participant=t.sender AND stripe=t.stripe AND reserved>=t.amount;
     IF NOT FOUND THEN RAISE EXCEPTION 'expected reserved funds are absent' USING ERRCODE='P3408'; END IF;
     IF t.receiver>t.sender THEN PERFORM public.position_credit(t.receiver,t.id,t.amount); END IF;
     next_seq := h.seq+1;
     next_hash := public.ipn_journal_hash(h.hash,next_seq,t.id,t.sender,t.receiver,t.amount);
     INSERT INTO public.journal(seq,transfer,debit,credit,amount,prev_hash,entry_hash)
     VALUES (next_seq,t.id,t.sender,t.receiver,t.amount,h.hash,next_hash);
     UPDATE public.chain_head SET seq=next_seq,hash=next_hash WHERE singleton;
   ELSE
     UPDATE public.position_stripes SET reserved=reserved-t.amount,available=available+t.amount
     WHERE participant=t.sender AND stripe=t.stripe AND reserved>=t.amount;
     IF NOT FOUND THEN RAISE EXCEPTION 'expected reserved funds are absent' USING ERRCODE='P3408'; END IF;
   END IF;
   UPDATE public.transfers x SET state=desired,decided_at=clock_timestamp() WHERE x.id=p_id;
 END IF;
 RETURN QUERY SELECT x.id,x.sender,x.receiver,x.amount,x.state FROM public.transfers x WHERE x.id=p_id;
END;
$f$;

-- Transfer state machine checks stay immediate; event emission (per-recipient cursor locks) moves to commit time.
CREATE FUNCTION validate_transfer_transition() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.state <> 'AWAITING' THEN
      RAISE EXCEPTION 'new transfer must first await receiver' USING ERRCODE = 'check_violation';
    END IF;
  ELSE
    IF OLD.state = NEW.state THEN RETURN NEW; END IF;
    IF NOT (
      (OLD.state = 'AWAITING' AND NEW.state IN ('PENDING_INQUIRY','SETTLED_FINAL','REJECTED'))
      OR (OLD.state = 'PENDING_INQUIRY' AND NEW.state IN ('SETTLED_FINAL','REJECTED'))
    ) THEN
      RAISE EXCEPTION 'invalid transfer transition' USING ERRCODE = 'check_violation';
    END IF;
  END IF;

  IF NEW.state = 'SETTLED_FINAL' AND NOT EXISTS (
     SELECT 1 FROM public.journal j WHERE j.transfer=NEW.id AND j.debit=NEW.sender
            AND j.credit=NEW.receiver AND j.amount=NEW.amount
  ) THEN
    RAISE EXCEPTION 'settlement is missing a matching journal entry' USING ERRCODE = 'check_violation';
  END IF;

  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION validate_transfer_transition() FROM PUBLIC;
CREATE OR REPLACE FUNCTION record_participant_transfer_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  party text;
  event_kind text;
  event_sequence bigint;
BEGIN
  -- Validation runs immediately in validate_transfer_transition(); this deferred part only emits events.
  IF TG_OP='UPDATE' AND OLD.state=NEW.state THEN RETURN NEW; END IF;
  event_kind := CASE NEW.state
    WHEN 'AWAITING' THEN 'TRANSFER_RESERVED'
    WHEN 'PENDING_INQUIRY' THEN 'INQUIRY_REQUIRED'
    WHEN 'SETTLED_FINAL' THEN 'TRANSFER_SETTLED'
    WHEN 'REJECTED' THEN 'TRANSFER_REJECTED' END;

  FOR party IN SELECT identity FROM unnest(ARRAY[NEW.sender,NEW.receiver]) AS p(identity) ORDER BY identity LOOP
    INSERT INTO public.participant_event_cursor AS c(recipient,last_sequence)
    VALUES (party,1)
    ON CONFLICT (recipient) DO UPDATE SET last_sequence=c.last_sequence+1
    RETURNING last_sequence INTO event_sequence;

    INSERT INTO public.participant_event(recipient,sequence,transfer,kind,sender,receiver,amount)
    VALUES (party,event_sequence,NEW.id,event_kind,NEW.sender,NEW.receiver,NEW.amount);
  END LOOP;
  RETURN NEW;
END;
$$;
DROP TRIGGER transfer_outbox ON transfers;
CREATE TRIGGER transfer_transition AFTER INSERT OR UPDATE OF state ON transfers
 FOR EACH ROW EXECUTE FUNCTION validate_transfer_transition();
CREATE CONSTRAINT TRIGGER transfer_outbox AFTER INSERT OR UPDATE OF state ON transfers
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION record_participant_transfer_event();

-- Daily admission quota, striped the same way (it was the next per-sender hot row: one row per sender per day,
-- locked by every reservation until commit). Each stripe row has an allowance; allowances of a day always sum to
-- the participant's daily_limit, so the admitted total can never exceed it. A reservation consumes allowance on
-- its own stripe; when that runs out, all of that day's rows are locked in ascending order and the remaining
-- headroom (daily_limit now, minus everything admitted) is spread again. Changing daily_limit re-spreads the
-- current and future days' allowances in the same transaction, so a lowered limit applies at once.
ALTER TABLE participant_daily_usage DROP CONSTRAINT participant_daily_usage_pkey;
ALTER TABLE participant_daily_usage DROP CONSTRAINT participant_daily_usage_admitted_check;
ALTER TABLE participant_daily_usage ADD COLUMN stripe smallint NOT NULL DEFAULT 0 CHECK (stripe BETWEEN 0 AND 63);
ALTER TABLE participant_daily_usage ADD COLUMN allowance numeric(24,4);
UPDATE participant_daily_usage u SET allowance=greatest(p.daily_limit,u.admitted) FROM participants p WHERE p.id=u.participant;
ALTER TABLE participant_daily_usage ALTER COLUMN allowance SET NOT NULL;
ALTER TABLE participant_daily_usage ADD CONSTRAINT participant_daily_usage_admitted_check CHECK (admitted >= 0 AND allowance >= 0);
ALTER TABLE participant_daily_usage ADD PRIMARY KEY (participant,business_day,stripe);

CREATE OR REPLACE FUNCTION enforce_admission_quota() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE cap numeric; n integer; k integer; used numeric; remaining numeric; share numeric;
BEGIN
 SELECT daily_limit,position_stripes INTO STRICT cap,n FROM public.participants WHERE id=NEW.sender FOR SHARE;
 IF NEW.amount > cap THEN RAISE EXCEPTION 'daily admission limit exceeded' USING ERRCODE='P1001'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.participant_daily_usage WHERE participant=NEW.sender AND business_day=NEW.admission_day) THEN
   INSERT INTO public.participant_daily_usage(participant,business_day,stripe,admitted,allowance)
   SELECT NEW.sender,NEW.admission_day,s,0,CASE WHEN s=0 THEN cap-trunc(cap/n,4)*(n-1) ELSE trunc(cap/n,4) END
   FROM generate_series(0,n-1) s ON CONFLICT DO NOTHING;
 END IF;
 -- As in position_take: a failed conditional UPDATE keeps its row lock unless its subtransaction is rolled back.
 BEGIN
   UPDATE public.participant_daily_usage SET admitted=admitted+NEW.amount
   WHERE participant=NEW.sender AND business_day=NEW.admission_day AND stripe=NEW.stripe AND admitted+NEW.amount<=allowance;
   IF NOT FOUND THEN RAISE EXCEPTION 'allowance short' USING ERRCODE='P1099'; END IF;
   RETURN NEW;
 EXCEPTION WHEN SQLSTATE 'P1099' THEN NULL;
 END;
 -- Rebalance the day's headroom: every row of this sender and day, locked in ascending stripe order.
 INSERT INTO public.participant_daily_usage(participant,business_day,stripe,admitted,allowance)
 VALUES(NEW.sender,NEW.admission_day,NEW.stripe,0,0) ON CONFLICT DO NOTHING;
 PERFORM 1 FROM public.participant_daily_usage WHERE participant=NEW.sender AND business_day=NEW.admission_day ORDER BY stripe FOR UPDATE;
 SELECT count(*),sum(admitted) INTO k,used FROM public.participant_daily_usage WHERE participant=NEW.sender AND business_day=NEW.admission_day;
 remaining:=cap-used-NEW.amount;
 IF remaining < 0 THEN RAISE EXCEPTION 'daily admission limit exceeded' USING ERRCODE='P1001'; END IF;
 share:=trunc(remaining/k,4);
 UPDATE public.participant_daily_usage
 SET allowance=admitted+share+CASE WHEN stripe=NEW.stripe THEN NEW.amount+(remaining-share*k) ELSE 0 END,
     admitted=admitted+CASE WHEN stripe=NEW.stripe THEN NEW.amount ELSE 0 END
 WHERE participant=NEW.sender AND business_day=NEW.admission_day;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION enforce_admission_quota() FROM PUBLIC;

CREATE FUNCTION participant_quota_respread() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE d date; k integer; used numeric; remaining numeric; share numeric;
BEGIN
 IF NEW.daily_limit IS NOT DISTINCT FROM OLD.daily_limit THEN RETURN NEW; END IF;
 FOR d IN SELECT DISTINCT business_day FROM public.participant_daily_usage
          WHERE participant=NEW.id AND business_day>=(clock_timestamp() AT TIME ZONE 'Africa/Accra')::date ORDER BY 1 LOOP
   PERFORM 1 FROM public.participant_daily_usage WHERE participant=NEW.id AND business_day=d ORDER BY stripe FOR UPDATE;
   SELECT count(*),sum(admitted) INTO k,used FROM public.participant_daily_usage WHERE participant=NEW.id AND business_day=d;
   remaining:=greatest(NEW.daily_limit-used,0); share:=trunc(remaining/k,4);
   UPDATE public.participant_daily_usage SET allowance=admitted+share+CASE WHEN stripe=0 THEN remaining-share*k ELSE 0 END
   WHERE participant=NEW.id AND business_day=d;
 END LOOP;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION participant_quota_respread() FROM PUBLIC;
CREATE TRIGGER participant_quota_respread AFTER UPDATE OF daily_limit ON participants FOR EACH ROW EXECUTE FUNCTION participant_quota_respread();
