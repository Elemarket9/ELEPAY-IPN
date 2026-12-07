-- V052: serialize the reservation identity at the money boundary; reject ambiguous arguments.
-- Existing grants, signed authority checks, balance updates and settlement order are retained.
CREATE OR REPLACE FUNCTION ipn_reserve(p_sender text,p_receiver text,p_id uuid,p_amount numeric,p_payload_hash text,p_source uuid)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE active int; cap numeric; v jsonb; original public.transfers%ROWTYPE; used numeric; taken smallint;
BEGIN
 PERFORM public.gov_read_committed();
 IF p_id IS NULL OR p_sender IS NULL OR p_receiver IS NULL OR p_source IS NULL
    OR p_amount IS NULL OR p_amount<=0 OR p_amount<>trunc(p_amount,4)
    OR p_payload_hash IS NULL OR p_payload_hash !~ '^[0-9a-f]{64}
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
   IF NOT EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=p_id AND t.sender=p_sender
      AND t.receiver=p_receiver AND t.amount=p_amount AND t.payload_hash=p_payload_hash AND t.source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 RETURN QUERY SELECT t.id,t.sender,t.receiver,t.amount,t.state FROM public.transfers t WHERE t.id=p_id;
END;
$f$;
 THEN RAISE EXCEPTION 'invalid reservation arguments' USING ERRCODE='22023'; END IF;
 -- Same transfer lock as Java. Direct SQL callers cannot race past the identity check.
 PERFORM pg_advisory_xact_lock(hashtextextended('uetr:'||p_id::text,0));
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
        h public.journal_heads; js smallint; next_seq bigint; next_hash bytea; req uuid; original_terms jsonb;
BEGIN
 PERFORM public.gov_read_committed();
 IF p_id IS NULL OR p_receiver IS NULL OR p_settle IS NULL
 THEN RAISE EXCEPTION 'invalid decision arguments' USING ERRCODE='22023'; END IF;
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

-- Only a boolean is exposed: the app role does not gain access to independent authorization terms.
CREATE FUNCTION financial_debit_evidence_consistent() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT NOT EXISTS(
   SELECT 1 FROM public.transfers t
   LEFT JOIN public.financial_authorizations f ON f.participant=t.sender AND f.request_id=t.source_request
   WHERE f.kind IS DISTINCT FROM 'DEBIT'
      OR f.terms->>'receiver' IS DISTINCT FROM t.receiver
      OR (f.terms->>'amount')::numeric IS DISTINCT FROM t.amount
      OR (f.terms->>'operation' NOT IN ('ipn.transfer','pacs.008','pacs.004'))
      OR (f.terms->>'operation' IN ('ipn.transfer','pacs.008') AND f.terms->>'transfer' IS DISTINCT FROM t.id::text)
      OR (f.terms->>'operation' IN ('pacs.008','pacs.004') AND f.terms->>'digest' IS DISTINCT FROM t.payload_hash)
 )
$$;
REVOKE ALL ON FUNCTION financial_debit_evidence_consistent() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION financial_debit_evidence_consistent() TO ipn_app,ipn_recovery_reader;
