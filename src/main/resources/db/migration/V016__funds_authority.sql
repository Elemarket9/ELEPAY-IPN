-- Funds authority. A compromised runtime must not be able to move a participant's funds.
--
-- Two separately credentialed roles must agree before money moves:
--   ipn_gateway  verifies the participant's hybrid signature, stores the exact signed message and
--                records the debit it instructs (debit_mandates). It cannot touch positions or transfers.
--   ipn_app      the clearing runtime. It has no direct write access to positions, transfers, the journal
--                or the chain head. It moves money only through the owner-defined functions below, and a
--                debit is accepted only when it matches a mandate from the debited participant, once.
-- Both roles are created by the operator before migration (LOGIN, NOSUPERUSER, no other membership).

-- 1. Signed admission belongs to the gateway, not the clearing runtime.
REVOKE INSERT ON authenticated_requests, ingress_inbox FROM ipn_app;
REVOKE EXECUTE ON FUNCTION locked_ingress_credentials(text,text,text) FROM ipn_app;
GRANT USAGE ON SCHEMA public TO ipn_gateway;
GRANT INSERT ON authenticated_requests, ingress_inbox TO ipn_gateway;
GRANT EXECUTE ON FUNCTION locked_ingress_credentials(text,text,text) TO ipn_gateway;
-- The exact signed timestamp text: timestamptz keeps microseconds, signatures cover full precision.
ALTER TABLE authenticated_requests ADD COLUMN signed_instant text CHECK (length(signed_instant) BETWEEN 20 AND 40);

-- 2. Debit mandates: what the debited participant's verified, signed message instructs.
CREATE TABLE debit_mandates (
 participant text NOT NULL,
 request_id uuid NOT NULL,
 receiver text NOT NULL REFERENCES participants(id),
 transfer_id uuid,                       -- NULL: the switch assigns the id (payment returns)
 amount numeric(20,4) NOT NULL CHECK (amount > 0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (participant,request_id),
 FOREIGN KEY (participant,request_id) REFERENCES ingress_inbox(participant,request_id),
 CHECK (participant <> receiver)
);
CREATE INDEX debit_mandates_transfer ON debit_mandates(participant,transfer_id) WHERE transfer_id IS NOT NULL;
CREATE TRIGGER debit_mandates_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON debit_mandates
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
-- The database clock, not the writer, dates a mandate, so its usable window cannot be stretched.
CREATE FUNCTION stamp_debit_mandate() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN NEW.created_at := clock_timestamp(); RETURN NEW; END;
$f$;
CREATE TRIGGER debit_mandate_stamp BEFORE INSERT ON debit_mandates FOR EACH ROW EXECUTE FUNCTION stamp_debit_mandate();
REVOKE ALL ON debit_mandates FROM PUBLIC;
GRANT INSERT ON debit_mandates TO ipn_gateway;
GRANT SELECT ON debit_mandates TO ipn_app;

-- Every new transfer consumes exactly one mandate of its sender, with identical receiver and amount.
ALTER TABLE transfers ADD COLUMN source_request uuid;
ALTER TABLE transfers ADD CONSTRAINT transfer_mandate FOREIGN KEY (sender,source_request)
 REFERENCES debit_mandates(participant,request_id);
ALTER TABLE transfers ADD CONSTRAINT transfer_mandate_once UNIQUE (sender,source_request);

CREATE FUNCTION require_debit_mandate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m public.debit_mandates;
BEGIN
 IF TG_OP='UPDATE' THEN
   IF NEW.source_request IS DISTINCT FROM OLD.source_request THEN
     RAISE EXCEPTION 'transfer mandate is immutable' USING ERRCODE='23514';
   END IF;
   RETURN NEW;
 END IF;
 IF NEW.source_request IS NOT NULL THEN
   SELECT * INTO m FROM public.debit_mandates WHERE participant=NEW.sender AND request_id=NEW.source_request;
 END IF;
 -- A mandate is usable for 120 seconds after admission; a later debit needs a fresh signed instruction.
 IF m.participant IS NULL OR m.receiver<>NEW.receiver OR m.amount<>NEW.amount
    OR (m.transfer_id IS NOT NULL AND m.transfer_id<>NEW.id)
    OR clock_timestamp() > m.created_at + interval '120 seconds' THEN
   RAISE EXCEPTION 'debit is not authorized by the sending participant' USING ERRCODE='P1601';
 END IF;
 RETURN NEW;
END;
$f$;
REVOKE ALL ON FUNCTION require_debit_mandate() FROM PUBLIC;
CREATE TRIGGER ab_debit_mandate BEFORE INSERT OR UPDATE ON transfers
 FOR EACH ROW EXECUTE FUNCTION require_debit_mandate();

-- 3. Remove every direct money write from the runtime. Column grants go with the table grants.
REVOKE INSERT, UPDATE ON transfers FROM ipn_app;
REVOKE UPDATE ON positions FROM ipn_app;
REVOKE INSERT ON journal FROM ipn_app;
REVOKE UPDATE ON chain_head FROM ipn_app;

-- Same encoding as JournalDigest (Java), so the independent audit can recompute every link.
CREATE FUNCTION ipn_journal_hash(prev bytea,seq bigint,t uuid,debit text,credit text,amount numeric)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $f$
 SELECT sha256(convert_to('ELEPAY-IPN-JOURNAL-JAVA-V1','UTF8') || '\x00'::bytea || prev || int8send(seq) || uuid_send(t)
   || int4send(octet_length(convert_to(debit,'UTF8'))) || convert_to(debit,'UTF8')
   || int4send(octet_length(convert_to(credit,'UTF8'))) || convert_to(credit,'UTF8')
   || int4send(octet_length(convert_to(round(amount,4)::text,'UTF8'))) || convert_to(round(amount,4)::text,'UTF8')
   || int4send(3) || convert_to('GHS','UTF8'))
$f$;
REVOKE ALL ON FUNCTION ipn_journal_hash(bytea,bigint,uuid,text,text,numeric) FROM PUBLIC;

-- Reserve: debit the sender into a hold, only as its mandate allows. Returns no row if the id already exists.
CREATE FUNCTION ipn_reserve(p_sender text,p_receiver text,p_id uuid,p_amount numeric,p_payload_hash text,p_source uuid)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE active int; cap numeric;
BEGIN
 PERFORM public.gov_read_committed();
 IF p_source IS NULL THEN RAISE EXCEPTION 'debit is not authorized by the sending participant' USING ERRCODE='P1601'; END IF;
 SELECT count(*) FILTER (WHERE l.status='ACTIVE'),max(l.per_transfer) FILTER (WHERE l.id=p_sender)
   INTO active,cap FROM public.lock_ipn_participants(p_sender,p_receiver) l;
 IF active<>2 OR p_sender=p_receiver THEN RAISE EXCEPTION 'participant unavailable' USING ERRCODE='P1603'; END IF;
 IF p_amount>cap THEN RAISE EXCEPTION 'per-transfer limit exceeded' USING ERRCODE='P1604'; END IF;
 PERFORM 1 FROM public.positions p WHERE p.participant IN (p_sender,p_receiver) ORDER BY p.participant FOR NO KEY UPDATE;
 INSERT INTO public.transfers(id,sender,receiver,amount,payload_hash,source_request)
 VALUES (p_id,p_sender,p_receiver,p_amount,p_payload_hash,p_source) ON CONFLICT (id) DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 UPDATE public.positions SET available=available-p_amount,reserved=reserved+p_amount
 WHERE participant=p_sender AND available>=p_amount;
 IF NOT FOUND THEN RAISE EXCEPTION 'insufficient prefund' USING ERRCODE='P1602'; END IF;
 RETURN QUERY SELECT t.id,t.sender,t.receiver,t.amount,t.state FROM public.transfers t WHERE t.id=p_id;
END;
$f$;

-- Decide: settle a hold to the transfer's own receiver, or release it to the transfer's own sender.
-- No other destination is expressible.
CREATE FUNCTION ipn_decide(p_receiver text,p_id uuid,p_settle boolean)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE t public.transfers; desired text := CASE WHEN p_settle THEN 'SETTLED_FINAL' ELSE 'REJECTED' END;
        h public.chain_head; next_seq bigint; next_hash bytea;
BEGIN
 PERFORM public.gov_read_committed();
 SELECT * INTO t FROM public.transfers x WHERE x.id=p_id AND x.receiver=p_receiver FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'transfer not found' USING ERRCODE='P1605'; END IF;
 IF t.state<>desired THEN
   IF t.state NOT IN ('AWAITING','PENDING_INQUIRY') THEN RAISE EXCEPTION 'decision conflict' USING ERRCODE='P1606'; END IF;
   PERFORM 1 FROM public.positions p WHERE p.participant IN (t.sender,t.receiver) ORDER BY p.participant FOR NO KEY UPDATE;
   IF p_settle THEN
     UPDATE public.positions SET reserved=reserved-t.amount WHERE participant=t.sender AND reserved>=t.amount;
     IF NOT FOUND THEN RAISE EXCEPTION 'expected reserved funds are absent' USING ERRCODE='P1607'; END IF;
     UPDATE public.positions SET available=available+t.amount WHERE participant=t.receiver;
     SELECT * INTO h FROM public.chain_head WHERE singleton FOR UPDATE;
     next_seq := h.seq+1;
     next_hash := public.ipn_journal_hash(h.hash,next_seq,t.id,t.sender,t.receiver,t.amount);
     INSERT INTO public.journal(seq,transfer,debit,credit,amount,prev_hash,entry_hash)
     VALUES (next_seq,t.id,t.sender,t.receiver,t.amount,h.hash,next_hash);
     UPDATE public.chain_head SET seq=next_seq,hash=next_hash WHERE singleton;
   ELSE
     UPDATE public.positions SET reserved=reserved-t.amount,available=available+t.amount
     WHERE participant=t.sender AND reserved>=t.amount;
     IF NOT FOUND THEN RAISE EXCEPTION 'expected reserved funds are absent' USING ERRCODE='P1607'; END IF;
   END IF;
   UPDATE public.transfers x SET state=desired,decided_at=clock_timestamp() WHERE x.id=p_id;
 END IF;
 RETURN QUERY SELECT x.id,x.sender,x.receiver,x.amount,x.state FROM public.transfers x WHERE x.id=p_id;
END;
$f$;

-- Deadline expiry: moves overdue transfers to inquiry. Never credits or releases funds.
CREATE FUNCTION ipn_mark_overdue(p_limit int) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ids uuid[]; parties text[]; moved int;
BEGIN
 IF p_limit IS NULL OR p_limit<1 OR p_limit>1000 THEN RAISE EXCEPTION 'expiry batch limit' USING ERRCODE='22023'; END IF;
 SELECT array_agg(d.id) INTO ids FROM (
   SELECT t.id FROM public.transfers t WHERE t.state='AWAITING' AND t.deadline<=clock_timestamp()
   ORDER BY t.deadline,t.id LIMIT p_limit FOR UPDATE SKIP LOCKED) d;
 IF ids IS NULL THEN RETURN 0; END IF;
 SELECT array_agg(DISTINCT p.party ORDER BY p.party) INTO parties
   FROM public.transfers t CROSS JOIN LATERAL unnest(ARRAY[t.sender,t.receiver]) p(party) WHERE t.id=ANY(ids);
 PERFORM public.lock_participant_event_cursors(parties);
 UPDATE public.transfers SET state='PENDING_INQUIRY' WHERE id=ANY(ids);
 GET DIAGNOSTICS moved = ROW_COUNT;
 RETURN moved;
END;
$f$;

-- The clearing runtime re-verifies the participant's signature itself before any debit, so a forged
-- admission by a compromised gateway is refused too. Public keys only; no secrets.
CREATE FUNCTION read_signed_request(p_participant text,p_request uuid)
RETURNS TABLE(key_id text,operation text,signed_at timestamptz,signed_instant text,body bytea,pq_signature bytea,ec_signature bytea,
              ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT a.key_id,a.operation,a.signed_at,a.signed_instant,i.body,i.pq_signature,i.ec_signature,k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until
 FROM public.authenticated_requests a
 JOIN public.ingress_inbox i USING (participant,request_id)
 JOIN public.participant_signing_keys k ON k.participant=a.participant AND k.key_id=a.key_id
 WHERE a.participant=p_participant AND a.request_id=p_request
$f$;

REVOKE ALL ON FUNCTION ipn_reserve(text,text,uuid,numeric,text,uuid),ipn_decide(text,uuid,boolean),
 ipn_mark_overdue(int),read_signed_request(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_reserve(text,text,uuid,numeric,text,uuid),ipn_decide(text,uuid,boolean),
 ipn_mark_overdue(int),read_signed_request(text,uuid) TO ipn_app;

-- 4. Read access the gateway needs to derive a debit from a signed ISO 8583 frame. Read-only.
GRANT SELECT ON participants,transfers,iso_transfer_reference,iso8583_dev_profiles TO ipn_gateway;
GRANT EXECUTE ON FUNCTION resolve_transaction_identity(text,text,text,text),
 locked_iso8583_mac_key(text,text,timestamptz) TO ipn_gateway;
DO $d$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['interop_contracts','interop_contract_revocations','interop_field_definitions',
   'interop_field_bindings','interop_message_mappings','interop_code_mappings','interop_institutions',
   'interop_currencies','interop_participant_contracts'] LOOP
   EXECUTE format('GRANT SELECT ON %I TO ipn_gateway',t);
 END LOOP;
END $d$;

-- Row locks need UPDATE privilege, which the runtime no longer has. Lock-only helpers for the
-- serialization the ISO case and return paths rely on; they write nothing.
CREATE FUNCTION lock_ipn_transfer(p_id uuid) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT t.id FROM public.transfers t WHERE t.id=p_id FOR UPDATE
$f$;
REVOKE ALL ON FUNCTION lock_ipn_transfer(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lock_ipn_transfer(uuid) TO ipn_app;
