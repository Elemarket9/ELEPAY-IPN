-- Code-review hardening (SQL money path and dispatch concurrency):
-- 1. Partial expression indexes on financial_authorizations so ipn_reserve duplicate checks and
--    pacs.004 return-cap sums use index lookups instead of scanning full history under locks.
-- 2. Canonical UUID comparison ((f.terms->>'original')::uuid = original.id) in ipn_reserve so
--    alternate UUID spellings cannot bypass the return cap.
-- 3. Network-wide uniqueness of (message, returnId) for pacs.004 returns so another bank cannot
--    collide with a return decision matched by (message, returnId) in ipn_decide.
-- 4. positions_opening_guard requires a matching funding_instructions row recorded in the same
--    transaction (pg_current_xact_id()) with the exact signed delta, not just a session GUC.
-- 5. FOR UPDATE OF a SKIP LOCKED on claim_customer_review and claim_verified_cop so parallel
--    workers do not serialize on the same oldest row.

CREATE INDEX IF NOT EXISTS fa_pacs008_message_idx
  ON public.financial_authorizations (participant, (terms->>'message'))
  WHERE kind='DEBIT' AND terms->>'operation'='pacs.008';

CREATE INDEX IF NOT EXISTS fa_pacs008_tx_idx
  ON public.financial_authorizations (participant, (terms->>'transaction'))
  WHERE kind='DEBIT' AND terms->>'operation'='pacs.008';

CREATE INDEX IF NOT EXISTS fa_pacs004_return_idx
  ON public.financial_authorizations (participant, (terms->>'returnId'))
  WHERE kind='DEBIT' AND terms->>'operation'='pacs.004';

CREATE INDEX IF NOT EXISTS fa_pacs004_global_msg_ret_idx
  ON public.financial_authorizations ((terms->>'message'), (terms->>'returnId'))
  WHERE kind='DEBIT' AND terms->>'operation'='pacs.004';

CREATE INDEX IF NOT EXISTS fa_pacs004_original_uuid_idx
  ON public.financial_authorizations (((terms->>'original')::uuid))
  WHERE kind='DEBIT' AND terms->>'operation'='pacs.004' AND terms->>'original' IS NOT NULL;

CREATE OR REPLACE FUNCTION ipn_reserve(p_sender text,p_receiver text,p_id uuid,p_amount numeric,p_payload_hash text,p_source uuid)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE active int; cap numeric; v jsonb; original public.transfers%ROWTYPE; used numeric; taken smallint;
BEGIN
 PERFORM public.gov_read_committed();
 IF p_id IS NULL OR p_sender IS NULL OR p_receiver IS NULL
    OR p_amount IS NULL OR p_amount<=0 OR p_amount<>trunc(p_amount,4)
    OR p_payload_hash IS NULL OR p_payload_hash !~ '^[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'invalid reservation arguments' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('uetr:'||p_id::text,0));
 PERFORM public.gov_assert_open(p_sender,p_receiver);
 SELECT terms INTO v FROM public.financial_authorizations WHERE participant=p_sender AND request_id=p_source AND kind='DEBIT';
 IF v IS NULL THEN RAISE EXCEPTION 'independent debit authorization required' USING ERRCODE='P3501'; END IF;
 IF v->>'receiver' IS DISTINCT FROM p_receiver OR (v->>'amount')::numeric IS DISTINCT FROM p_amount
 OR (v->>'transfer' IS NOT NULL AND (v->>'transfer')::uuid IS DISTINCT FROM p_id)
 OR (v->>'digest' IS NOT NULL AND v->>'digest' IS DISTINCT FROM p_payload_hash)
 THEN RAISE EXCEPTION 'authorization terms mismatch' USING ERRCODE='P3402'; END IF;
 PERFORM public.financial_assert_credential(p_sender,p_source);
 IF EXISTS(SELECT 1 FROM public.transfers WHERE id=p_id) THEN
   IF NOT EXISTS(SELECT 1 FROM public.transfers WHERE id=p_id AND sender=p_sender AND receiver=p_receiver AND amount=p_amount AND payload_hash=p_payload_hash AND source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 IF v->>'operation'='pacs.008' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-message:'||p_sender||':'||(v->>'message'),350035));
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-transaction:'||p_sender||':'||(v->>'transaction'),350035));
   IF EXISTS(SELECT 1 FROM public.financial_authorizations f JOIN public.transfers t ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.participant=p_sender AND f.kind='DEBIT' AND f.terms->>'operation'='pacs.008' AND f.terms->>'message'=v->>'message')
   OR EXISTS(SELECT 1 FROM public.financial_authorizations f JOIN public.transfers t ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.participant=p_sender AND f.kind='DEBIT' AND f.terms->>'operation'='pacs.008' AND f.terms->>'transaction'=v->>'transaction')
   THEN RAISE EXCEPTION 'duplicate signed payment identity' USING ERRCODE='P3402'; END IF;
   PERFORM public.customer_observe(p_sender,p_receiver,p_id,p_amount,v->>'payer',v->>'payee',v->>'channel',
      (v->>'added')::timestamptz,(v->>'verification')::uuid,(v->>'verified')::timestamptz,p_source);
 ELSIF v->>'operation'='pacs.004' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-return:'||p_sender||':'||(v->>'returnId'),350035));
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-return-global:'||(v->>'message')||':'||(v->>'returnId'),350035));
   IF EXISTS(SELECT 1 FROM public.financial_authorizations f JOIN public.transfers t ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.participant=p_sender AND f.kind='DEBIT' AND f.terms->>'operation'='pacs.004' AND f.terms->>'returnId'=v->>'returnId')
   OR EXISTS(SELECT 1 FROM public.financial_authorizations f JOIN public.transfers t ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.kind='DEBIT' AND f.terms->>'operation'='pacs.004' AND f.terms->>'message'=v->>'message' AND f.terms->>'returnId'=v->>'returnId')
   THEN RAISE EXCEPTION 'duplicate return identifier' USING ERRCODE='P3402'; END IF;
   SELECT * INTO original FROM public.transfers WHERE id=(v->>'original')::uuid FOR UPDATE;
   IF NOT FOUND OR original.state<>'SETTLED_FINAL' OR original.sender<>p_receiver OR original.receiver<>p_sender
   OR original.amount IS DISTINCT FROM (v->>'originalAmount')::numeric
   OR NOT EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=original.sender AND f.request_id=original.source_request
      AND f.terms->>'message'=v->>'originalMessage' AND f.terms->>'end'=v->>'originalEnd' AND f.terms->>'transaction'=v->>'originalTransaction')
   THEN RAISE EXCEPTION 'return authorization reference mismatch' USING ERRCODE='P3402'; END IF;
   SELECT coalesce(sum(t.amount),0) INTO used FROM public.financial_authorizations f JOIN public.transfers t
     ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.kind='DEBIT' AND f.terms->>'operation'='pacs.004' AND f.terms->>'original' IS NOT NULL
       AND (f.terms->>'original')::uuid=original.id AND t.state<>'REJECTED';
   IF used+p_amount>original.amount THEN RAISE EXCEPTION 'return cap exceeded' USING ERRCODE='P3402'; END IF;
 END IF;
 IF p_source IS NULL THEN RAISE EXCEPTION 'debit is not authorized by the sending participant' USING ERRCODE='P3402'; END IF;
 SELECT count(*) FILTER (WHERE l.status='ACTIVE'),max(l.per_transfer) FILTER (WHERE l.id=p_sender)
   INTO active,cap FROM public.lock_ipn_participants(p_sender,p_receiver) l;
 IF active<>2 OR p_sender=p_receiver THEN RAISE EXCEPTION 'participant unavailable' USING ERRCODE='P3404'; END IF;
 IF p_amount>cap THEN RAISE EXCEPTION 'per-transfer limit exceeded' USING ERRCODE='P3405'; END IF;
 taken:=public.claim_conversion_slot(p_id,p_sender,p_receiver,p_amount,p_source,v->>'operation',v->>'payee');
 IF taken IS NULL THEN taken:=public.position_take(p_sender,p_id,p_amount); END IF;
 INSERT INTO public.transfers(id,sender,receiver,amount,payload_hash,source_request,stripe)
 VALUES (p_id,p_sender,p_receiver,p_amount,p_payload_hash,p_source,taken) ON CONFLICT (id) DO NOTHING;
 IF NOT FOUND THEN
   IF EXISTS(SELECT 1 FROM public.id_claim_conversions WHERE attempt_id=p_id) THEN
     RAISE EXCEPTION 'claim transfer identity conflict' USING ERRCODE='P3402'; END IF;
   UPDATE public.position_stripes SET available=available+p_amount,reserved=reserved-p_amount WHERE participant=p_sender AND stripe=taken;
   IF NOT EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=p_id AND t.sender=p_sender
      AND t.receiver=p_receiver AND t.amount=p_amount AND t.payload_hash=p_payload_hash AND t.source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 RETURN QUERY SELECT t.id,t.sender,t.receiver,t.amount,t.state FROM public.transfers t WHERE t.id=p_id;
END;
$f$;

ALTER TABLE public.funding_instructions
  ADD COLUMN IF NOT EXISTS applied_xid xid8 NOT NULL DEFAULT pg_current_xact_id();

CREATE INDEX IF NOT EXISTS funding_instructions_xid_idx
  ON public.funding_instructions (applied_xid, participant);

CREATE OR REPLACE FUNCTION positions_opening_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE delta numeric;
BEGIN
 IF NEW.opening IS DISTINCT FROM OLD.opening THEN
   delta := NEW.opening - OLD.opening;
   IF coalesce(current_setting('ipn.signed_funding',true),'')<>'on'
      OR NOT EXISTS(
        SELECT 1 FROM public.funding_instructions fi
        WHERE fi.applied_xid = pg_current_xact_id()
          AND fi.participant = NEW.participant
          AND (CASE WHEN fi.direction='FUND' THEN fi.amount ELSE -fi.amount END) = delta
      )
   THEN
     RAISE EXCEPTION 'opening balances change only through a signed funding instruction (ipn_apply_funding)' USING ERRCODE='55000';
   END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION positions_opening_guard() FROM PUBLIC;

CREATE OR REPLACE FUNCTION claim_customer_review(actor text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE result uuid;
BEGIN
 WITH candidate AS (
 SELECT a.request_id FROM public.dispatch_queue q
 JOIN public.authenticated_requests a ON a.participant=q.participant AND a.request_id=q.request_id
 JOIN public.ingress_inbox i ON i.participant=q.participant AND i.request_id=q.request_id
 JOIN public.participants p ON p.id=q.participant AND p.status='ACTIVE'
 LEFT JOIN public.customer_review_receipts r ON r.participant=q.participant AND r.request_id=q.request_id
 LEFT JOIN public.native_dispatch_leases l ON l.participant=q.participant AND l.request_id=q.request_id
 WHERE q.participant=actor AND q.lane='REVIEW' AND a.operation='ipn.customer.review'
 AND EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id)
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY q.accepted_at,q.request_id LIMIT 1
 FOR UPDATE OF a SKIP LOCKED
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
 INTO result;
 RETURN result;
END $plan$;

CREATE OR REPLACE FUNCTION claim_verified_cop(actor text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE result uuid;
BEGIN
 WITH candidate AS (
 SELECT a.request_id FROM public.dispatch_queue q
 JOIN public.authenticated_requests a ON a.participant=q.participant AND a.request_id=q.request_id
 JOIN public.ingress_inbox i ON i.participant=q.participant AND i.request_id=q.request_id
 JOIN public.participants p ON p.id=q.participant AND p.status='ACTIVE'
 LEFT JOIN public.verified_cop_receipts r ON r.participant=q.participant AND r.request_id=q.request_id
 LEFT JOIN public.native_dispatch_leases l ON l.participant=q.participant AND l.request_id=q.request_id
 WHERE q.participant=actor AND q.lane='COP' AND a.operation IN ('ipn.cop.request','ipn.cop.answer')
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY q.accepted_at,q.request_id LIMIT 1
 FOR UPDATE OF a SKIP LOCKED
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
 INTO result;
 RETURN result;
END $plan$;
