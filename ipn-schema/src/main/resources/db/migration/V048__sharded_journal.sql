-- V048 sharded journal.
--
-- One hash chain with one head made every settlement in the network queue for the same row. The journal is now
-- split into shards chosen by transfer ID, each with its own contiguous chain (shard, shard_seq, prev_hash) and its
-- own head in journal_heads. journal.seq stays a unique global posting number for ordering (it may have gaps).
--
-- Compatibility: shard 0 keeps the V1 hash domain and its existing history unchanged, so every entry and every
-- settlement proof issued before V048 still verifies. Other shards hash under a V2 domain that names the shard.
-- chain_head becomes a view: the combined root over all shard heads, equal to shard 0's head while no other shard
-- has entries, so recovery fences and checkpoints written before V048 still match.

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('journal_shards',16,'count',1,64,'Hash-chained journal shards new settlements are spread over by transfer ID. Each has its own head, so settlements on different shards never wait for each other. Lowering it only stops new entries on the higher shards.');

CREATE TABLE journal_heads(
 shard smallint PRIMARY KEY CHECK (shard BETWEEN 0 AND 63),
 seq bigint NOT NULL CHECK (seq >= 0),
 hash bytea NOT NULL CHECK (length(hash)=32)
);
INSERT INTO journal_heads(shard,seq,hash) SELECT 0,seq,hash FROM chain_head WHERE singleton;
INSERT INTO journal_heads(shard,seq,hash) SELECT s,0,decode(repeat('00',32),'hex') FROM generate_series(1,63) s;
REVOKE ALL ON journal_heads FROM PUBLIC;
GRANT SELECT ON journal_heads TO ipn_recovery_reader;
DROP TABLE chain_head;

ALTER TABLE journal ADD COLUMN shard smallint NOT NULL DEFAULT 0 CHECK (shard BETWEEN 0 AND 63), ADD COLUMN shard_seq bigint;
ALTER TABLE journal DISABLE TRIGGER journal_no_mutation;
UPDATE journal SET shard_seq=seq;
ALTER TABLE journal ENABLE TRIGGER journal_no_mutation;
ALTER TABLE journal ALTER COLUMN shard_seq SET NOT NULL, ADD CHECK (shard_seq > 0), ADD UNIQUE (shard,shard_seq);
ALTER TABLE journal ALTER COLUMN shard DROP DEFAULT;
CREATE SEQUENCE journal_posting OWNED BY journal.seq;
SELECT setval('journal_posting',coalesce((SELECT max(seq) FROM journal),0)+1,false);
REVOKE ALL ON SEQUENCE journal_posting FROM PUBLIC;

CREATE VIEW chain_head AS
 SELECT true AS singleton,sum(h.seq)::bigint AS seq,
  CASE WHEN bool_and(h.shard=0 OR h.seq=0) THEN (array_agg(h.hash) FILTER (WHERE h.shard=0))[1]
       ELSE sha256(convert_to('ELEPAY-IPN-JOURNAL-ROOT-V1','UTF8')||'\x00'::bytea
            ||string_agg(int2send(h.shard)||int8send(h.seq)||h.hash,''::bytea ORDER BY h.shard) FILTER (WHERE h.seq>0)) END AS hash
 FROM journal_heads h;
REVOKE ALL ON chain_head FROM PUBLIC;
GRANT SELECT ON chain_head TO ipn_recovery_reader;

-- Shard 0: the V1 hash, unchanged. Other shards: a V2 domain that binds the shard number.
CREATE FUNCTION ipn_journal_hash(shard smallint,prev bytea,seq bigint,t uuid,debit text,credit text,amount numeric)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $f$
 SELECT CASE WHEN shard=0 THEN public.ipn_journal_hash(prev,seq,t,debit,credit,amount)
  ELSE sha256(convert_to('ELEPAY-IPN-JOURNAL-JAVA-V2','UTF8') || '\x00'::bytea || int2send(shard) || prev || int8send(seq) || uuid_send(t)
   || int4send(octet_length(convert_to(debit,'UTF8'))) || convert_to(debit,'UTF8')
   || int4send(octet_length(convert_to(credit,'UTF8'))) || convert_to(credit,'UTF8')
   || int4send(octet_length(convert_to(round(amount,4)::text,'UTF8'))) || convert_to(round(amount,4)::text,'UTF8')
   || int4send(3) || convert_to('GHS','UTF8')) END
$f$;
REVOKE ALL ON FUNCTION ipn_journal_hash(smallint,bytea,bigint,uuid,text,text,numeric) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ipn_decide(p_receiver text,p_id uuid,p_settle boolean)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE t public.transfers; desired text := CASE WHEN p_settle THEN 'SETTLED_FINAL' ELSE 'REJECTED' END;
        h public.journal_heads; js smallint; next_seq bigint; next_hash bytea; req uuid; original_terms jsonb;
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
     -- V048: the journal is sharded by transfer. Only this shard's head is taken, still before any stripe.
     js:=((hashtextextended(t.id::text,49) % public.ipn_setting('journal_shards')::integer)+public.ipn_setting('journal_shards')::integer)
         % public.ipn_setting('journal_shards')::integer;
     SELECT * INTO h FROM public.journal_heads x WHERE x.shard=js FOR UPDATE;
     -- Lock order across participants is ascending by participant id: the lower one's row first.
     IF t.receiver<t.sender THEN PERFORM public.position_credit(t.receiver,t.id,t.amount); END IF;
     UPDATE public.position_stripes SET reserved=reserved-t.amount WHERE participant=t.sender AND stripe=t.stripe AND reserved>=t.amount;
     IF NOT FOUND THEN RAISE EXCEPTION 'expected reserved funds are absent' USING ERRCODE='P3408'; END IF;
     IF t.receiver>t.sender THEN PERFORM public.position_credit(t.receiver,t.id,t.amount); END IF;
     next_seq := h.seq+1;
     next_hash := public.ipn_journal_hash(js,h.hash,next_seq,t.id,t.sender,t.receiver,t.amount);
     INSERT INTO public.journal(seq,shard,shard_seq,transfer,debit,credit,amount,prev_hash,entry_hash)
     VALUES (nextval('public.journal_posting'),js,next_seq,t.id,t.sender,t.receiver,t.amount,h.hash,next_hash);
     UPDATE public.journal_heads x SET seq=next_seq,hash=next_hash WHERE x.shard=js;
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

-- Witness: per-shard heads and per-shard journal pages. The old single-chain functions are removed.
DROP FUNCTION witness_journal(bigint,integer);
CREATE FUNCTION witness_journal_heads() RETURNS TABLE(shard smallint,seq bigint,hash bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT h.shard,h.seq,h.hash FROM public.journal_heads h ORDER BY h.shard;
END $$;
CREATE FUNCTION witness_journal(p_shard smallint,after_seq bigint,max_rows integer)
RETURNS TABLE(seq bigint,prev_hash bytea,entry_hash bytea,transfer uuid,debit text,credit text,amount numeric,
 i_key_id text,i_operation text,i_request uuid,i_signed text,i_body bytea,i_pq bytea,i_ec bytea,i_ml_dsa bytea,i_ecdsa bytea,i_attestation text,
 a_key_id text,a_operation text,a_request uuid,a_signed text,a_body bytea,a_pq bytea,a_ec bytea,a_ml_dsa bytea,a_ecdsa bytea,a_attestation text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 IF p_shard IS NULL OR p_shard NOT BETWEEN 0 AND 63 OR after_seq IS NULL OR after_seq<0 OR max_rows IS NULL OR max_rows NOT BETWEEN 1 AND 10000 THEN
   RAISE EXCEPTION 'invalid witness cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY
 SELECT j.shard_seq,j.prev_hash,j.entry_hash,j.transfer,j.debit,j.credit,j.amount,
  m.ik,m.iop,m.ireq,m.isig,m.ibody,m.ipq,m.iec,m.iml,m.iecd,m.iatt,
  m.ak,m.aop,m.areq,m.asig,m.abody,m.apq,m.aec,m.aml,m.aecd,m.aatt
 FROM public.journal j
 LEFT JOIN LATERAL (
   SELECT ia.key_id ik,ia.operation iop,ia.request_id ireq,ia.signed_at_exact isig,ii.body ibody,ii.pq_signature ipq,ii.ec_signature iec,
          ikk.ml_dsa iml,ikk.ecdsa iecd,iat.attestation iatt,
          aa.key_id ak,aa.operation aop,aa.request_id areq,aa.signed_at_exact asig,ai.body abody,ai.pq_signature apq,ai.ec_signature aec,
          akk.ml_dsa aml,akk.ecdsa aecd,aat.attestation aatt
   FROM public.transfers t
   JOIN public.authenticated_requests ia ON ia.participant=t.sender AND ia.request_id=t.source_request
   JOIN public.ingress_inbox ii ON ii.participant=ia.participant AND ii.request_id=ia.request_id
   JOIN public.participant_signing_keys ikk ON ikk.participant=ia.participant AND ikk.key_id=ia.key_id
   LEFT JOIN public.participant_key_attestations iat ON iat.participant=ia.participant AND iat.key_id=ia.key_id
   JOIN LATERAL (SELECT public.settlement_acceptance(t.id) AS request_id) acc ON acc.request_id IS NOT NULL
   JOIN public.authenticated_requests aa ON aa.participant=t.receiver AND aa.request_id=acc.request_id
   JOIN public.ingress_inbox ai ON ai.participant=aa.participant AND ai.request_id=aa.request_id
   JOIN public.participant_signing_keys akk ON akk.participant=aa.participant AND akk.key_id=aa.key_id
   LEFT JOIN public.participant_key_attestations aat ON aat.participant=aa.participant AND aat.key_id=aa.key_id
   WHERE t.id=j.transfer) m ON true
 WHERE j.shard=p_shard AND j.shard_seq>after_seq ORDER BY j.shard_seq LIMIT max_rows;
END $f$;
REVOKE ALL ON FUNCTION witness_journal_heads(),witness_journal(smallint,bigint,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witness_journal_heads(),witness_journal(smallint,bigint,integer) TO ipn_witness;

-- Settlement proofs name the shard their ledger entry belongs to.
DROP FUNCTION settlement_proof_material(text,uuid);
CREATE FUNCTION settlement_proof_material(actor text,tid uuid)
RETURNS TABLE(sender text,receiver text,amount numeric,journal_shard smallint,journal_seq bigint,journal_prev bytea,journal_hash bytea,
 i_key_id text,i_operation text,i_request uuid,i_signed text,i_body bytea,i_pq bytea,i_ec bytea,i_ml_dsa bytea,i_ecdsa bytea,i_attestation text,
 a_key_id text,a_operation text,a_request uuid,a_signed text,a_body bytea,a_pq bytea,a_ec bytea,a_ml_dsa bytea,a_ecdsa bytea,a_attestation text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY
 WITH t AS (SELECT x.* FROM public.transfers x WHERE x.id=tid AND x.state='SETTLED_FINAL' AND actor IN (x.sender,x.receiver)),
 acc AS (SELECT public.settlement_acceptance(t.id) AS request_id FROM t)
 SELECT t.sender,t.receiver,t.amount,j.shard,j.shard_seq,j.prev_hash,j.entry_hash,
  ia.key_id,ia.operation,ia.request_id,ia.signed_at_exact,ii.body,ii.pq_signature,ii.ec_signature,ik.ml_dsa,ik.ecdsa,iat.attestation,
  aa.key_id,aa.operation,aa.request_id,aa.signed_at_exact,ai.body,ai.pq_signature,ai.ec_signature,ak.ml_dsa,ak.ecdsa,aat.attestation
 FROM t
 JOIN public.journal j ON j.transfer=t.id
 JOIN public.authenticated_requests ia ON ia.participant=t.sender AND ia.request_id=t.source_request
 JOIN public.ingress_inbox ii ON ii.participant=ia.participant AND ii.request_id=ia.request_id
 JOIN public.participant_signing_keys ik ON ik.participant=ia.participant AND ik.key_id=ia.key_id
 LEFT JOIN public.participant_key_attestations iat ON iat.participant=ia.participant AND iat.key_id=ia.key_id
 JOIN acc ON acc.request_id IS NOT NULL
 JOIN public.authenticated_requests aa ON aa.participant=t.receiver AND aa.request_id=acc.request_id
 JOIN public.ingress_inbox ai ON ai.participant=aa.participant AND ai.request_id=aa.request_id
 JOIN public.participant_signing_keys ak ON ak.participant=aa.participant AND ak.key_id=aa.key_id
 LEFT JOIN public.participant_key_attestations aat ON aat.participant=aa.participant AND aat.key_id=aa.key_id;
END $f$;
REVOKE ALL ON FUNCTION settlement_proof_material(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION settlement_proof_material(text,uuid) TO ipn_gateway,ipn_app;

-- Core finality evidence: shard 0 keeps the V1 layout (identical bytes for every entry before V048, now using the
-- shard's own sequence, which equals the old global one there); other shards use V2, which adds the shard.
CREATE OR REPLACE FUNCTION finality_evidence(tid uuid,kid text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT convert_to(CASE WHEN j.shard=0 THEN concat_ws(chr(10),'ELEPAY-IPN-CORE-LEDGER-FINALITY-DEVELOPMENT-V1',kid,t.id::text,
   t.sender,t.receiver,t.amount::text,'GHS','SETTLED_FINAL',j.shard_seq::text,encode(j.prev_hash,'hex'),
   encode(j.entry_hash,'hex'),t.payload_hash,to_char(t.decided_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
  ELSE concat_ws(chr(10),'ELEPAY-IPN-CORE-LEDGER-FINALITY-DEVELOPMENT-V2',kid,t.id::text,
   t.sender,t.receiver,t.amount::text,'GHS','SETTLED_FINAL',j.shard::text,j.shard_seq::text,encode(j.prev_hash,'hex'),
   encode(j.entry_hash,'hex'),t.payload_hash,to_char(t.decided_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) END,'UTF8')
 FROM public.transfers t JOIN public.journal j ON j.transfer=t.id
 WHERE t.id=tid AND t.state='SETTLED_FINAL' AND j.debit=t.sender AND j.credit=t.receiver AND j.amount=t.amount
$$;

-- Fix (found once settlements stopped queueing on one journal head): stray stripe locks before the ordered sweep.
CREATE OR REPLACE FUNCTION position_take(p text,tid uuid,amount numeric) RETURNS smallint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n integer; home smallint; s smallint; total numeric;
BEGIN
 SELECT position_stripes INTO STRICT n FROM public.participants WHERE id=p;
 home:=((hashtextextended(tid::text,47) % n)+n) % n;
 -- Both quick paths run in one subtransaction that is rolled back unless one of them takes the funds. A locking
 -- read keeps the lock on a row it then skips because its recheck failed (here: another reserve drained that
 -- stripe), and a waiting UPDATE whose recheck fails keeps the row it waited for. Either stray lock, held into the
 -- ordered sweep below, deadlocks against another sweep on the same participant. Rolling back releases them.
 BEGIN
   UPDATE public.position_stripes x SET available=x.available-amount,reserved=x.reserved+amount
   WHERE x.participant=p AND x.stripe=(SELECT y.stripe FROM public.position_stripes y
     WHERE y.participant=p AND y.available>=amount ORDER BY (y.stripe-home+n) % n LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED)
   RETURNING x.stripe INTO s;
   IF s IS NOT NULL THEN RETURN s; END IF;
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
