-- Independent authorization boundary: neither gateway nor money runtime can publish verification.
CREATE ROLE ipn_authority NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_authority;
CREATE TABLE financial_authorizations(
 participant text NOT NULL,request_id uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('DEBIT','ACCEPT','REJECT','REVIEW','IGNORED')),
 terms jsonb NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(participant,request_id),FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE TRIGGER financial_authorizations_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON financial_authorizations
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON financial_authorizations FROM PUBLIC,ipn_app,ipn_gateway,ipn_authority;
GRANT SELECT ON financial_authorizations TO ipn_recovery_reader;
CREATE INDEX financial_authority_decision ON financial_authorizations(participant,kind,(terms->>'transfer'));
CREATE FUNCTION authority_role_ok() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolcanlogin AND rolconnlimit BETWEEN 1 AND 8
 AND NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
 AND pg_has_role(session_user,'ipn_authority','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER') AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER') AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER') AND NOT pg_has_role(session_user,'ipn_finality','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_security_monitor','MEMBER') AND NOT pg_has_role(session_user,'ipn_security_auditor','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_recovery_reader','MEMBER') AND NOT pg_has_role(session_user,'ipn_risk_worker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_risk_reader','MEMBER')
$$;
CREATE FUNCTION authority_pending() RETURNS TABLE(participant text,request_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT a.participant,a.request_id FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
 LEFT JOIN public.financial_authorizations f USING(participant,request_id)
 WHERE a.operation IN ('pacs.008','pacs.004','pacs.002','ipn.customer.review','ipn.transfer','ipn.decision') AND f.request_id IS NULL
 ORDER BY a.accepted_at,a.request_id LIMIT 64;
END $$;
CREATE FUNCTION authority_record(actor text,req uuid,k text,data jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT operation INTO STRICT op FROM public.authenticated_requests WHERE participant=actor AND request_id=req;
 IF data IS NULL OR jsonb_typeof(data)<>'object' OR octet_length(data::text)>8192 OR data->>'operation' IS DISTINCT FROM op
 OR NOT (k='IGNORED' OR (k='DEBIT' AND op IN ('pacs.008','pacs.004','ipn.transfer'))
 OR (k IN ('ACCEPT','REJECT') AND op IN ('pacs.002','ipn.decision')) OR (k='REVIEW' AND op='ipn.customer.review'))
 THEN RAISE EXCEPTION 'invalid independent evidence' USING ERRCODE='22023'; END IF;
 INSERT INTO public.financial_authorizations(participant,request_id,kind,terms) VALUES(actor,req,k,data) ON CONFLICT DO NOTHING;
END $$;
CREATE FUNCTION authority_ignore(actor text,req uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 INSERT INTO public.financial_authorizations(participant,request_id,kind,terms)
 SELECT a.participant,a.request_id,'IGNORED',jsonb_build_object('operation',a.operation)
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req ON CONFLICT DO NOTHING;
END $$;
REVOKE ALL ON FUNCTION authority_ignore(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION authority_ignore(text,uuid) TO ipn_authority;
CREATE FUNCTION financial_assert_credential(actor text,req uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.native_locked_dispatch(actor,req) WHERE NOT revoked AND participant_status='ACTIVE')
 THEN RAISE EXCEPTION 'financial authorization revoked' USING ERRCODE='P3503'; END IF;
END $$;
REVOKE ALL ON FUNCTION authority_role_ok(),authority_pending(),authority_record(text,uuid,text,jsonb),financial_assert_credential(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION authority_role_ok(),authority_pending(),authority_record(text,uuid,text,jsonb),native_locked_dispatch(text,uuid) TO ipn_authority;
-- Canonical operations remain inaccessible via network gateway; used by internal disposable tests.
ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality','ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision'));
REVOKE EXECUTE ON FUNCTION customer_observe(text,text,uuid,numeric,text,text,text,timestamptz,uuid,timestamptz) FROM ipn_app;
CREATE OR REPLACE FUNCTION ipn_reserve(p_sender text,p_receiver text,p_id uuid,p_amount numeric,p_payload_hash text,p_source uuid)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE active int; cap numeric; v jsonb; original public.transfers%ROWTYPE; used numeric;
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
 PERFORM 1 FROM public.positions p WHERE p.participant IN (p_sender,p_receiver) ORDER BY p.participant FOR NO KEY UPDATE;
 INSERT INTO public.transfers(id,sender,receiver,amount,payload_hash,source_request)
 VALUES (p_id,p_sender,p_receiver,p_amount,p_payload_hash,p_source) ON CONFLICT (id) DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 UPDATE public.positions SET available=available-p_amount,reserved=reserved+p_amount
 WHERE participant=p_sender AND available>=p_amount;
 IF NOT FOUND THEN RAISE EXCEPTION 'insufficient prefund' USING ERRCODE='P3403'; END IF;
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
   PERFORM 1 FROM public.positions p WHERE p.participant IN (t.sender,t.receiver) ORDER BY p.participant FOR NO KEY UPDATE;
   IF p_settle THEN
     UPDATE public.positions SET reserved=reserved-t.amount WHERE participant=t.sender AND reserved>=t.amount;
     IF NOT FOUND THEN RAISE EXCEPTION 'expected reserved funds are absent' USING ERRCODE='P3408'; END IF;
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
     IF NOT FOUND THEN RAISE EXCEPTION 'expected reserved funds are absent' USING ERRCODE='P3408'; END IF;
   END IF;
   UPDATE public.transfers x SET state=desired,decided_at=clock_timestamp() WHERE x.id=p_id;
 END IF;
 RETURN QUERY SELECT x.id,x.sender,x.receiver,x.amount,x.state FROM public.transfers x WHERE x.id=p_id;
END;
$f$;


CREATE OR REPLACE FUNCTION apply_customer_review(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE parts text[]; tid uuid; ref uuid; confirmed timestamptz; method text; digest text; payment public.transfers%ROWTYPE; existing public.customer_review_decisions%ROWTYPE;
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.financial_authorizations WHERE participant=actor AND request_id=req)
 THEN RAISE EXCEPTION 'independent review pending' USING ERRCODE='P3501'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.financial_authorizations WHERE participant=actor AND request_id=req AND kind='REVIEW')
 THEN RAISE EXCEPTION 'independent review verification required' USING ERRCODE='P3103'; END IF;
 PERFORM public.financial_assert_credential(actor,req);
 SELECT string_to_array(convert_from(i.body,'UTF8'),'|') INTO STRICT parts
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.customer_review_authorities k ON k.participant=a.participant AND k.key_id=a.key_id
 WHERE a.participant=actor AND a.request_id=req AND a.operation='ipn.customer.review'
 AND a.accepted_at>=clock_timestamp()-interval '5 minutes';
 IF parts[2] IS NULL OR parts[2] NOT IN ('APPROVE','DENY') OR (parts[2]='APPROVE' AND cardinality(parts)<>6) OR (parts[2]='DENY' AND cardinality(parts)<>3) THEN RAISE EXCEPTION 'invalid review' USING ERRCODE='P3103'; END IF;
 tid:=parts[1]::uuid;ref:=parts[3]::uuid;
 IF NOT EXISTS(SELECT 1 FROM public.customer_review_requirements WHERE recipient=actor AND transfer=tid)
 THEN RAISE EXCEPTION 'review not found' USING ERRCODE='P3103'; END IF;
 SELECT * INTO STRICT payment FROM public.transfers WHERE id=tid AND sender=actor FOR UPDATE;
 IF parts[2]='APPROVE' THEN
   method:=parts[4];confirmed:=parts[5]::timestamptz;digest:=parts[6];
   IF method NOT IN ('REGISTERED_CONTACT_CALLBACK','IN_PERSON_NIA_BIOMETRIC','TRUSTED_DEVICE_CONFIRMATION')
   OR confirmed IS NULL OR confirmed>clock_timestamp() OR confirmed<clock_timestamp()-interval '5 minutes'
   OR confirmed<(SELECT max(created_at) FROM public.customer_review_alerts WHERE recipient=actor AND transfer=tid)
   OR digest IS DISTINCT FROM payment.payload_hash
   THEN RAISE EXCEPTION 'independent customer confirmation required' USING ERRCODE='P3103'; END IF;
 END IF;
 SELECT * INTO existing FROM public.customer_review_decisions WHERE recipient=actor AND transfer=tid;
 IF FOUND THEN
 IF existing.decision=parts[2] AND existing.reference=ref AND existing.verification_method IS NOT DISTINCT FROM method AND existing.verified_at IS NOT DISTINCT FROM confirmed AND existing.payment_digest IS NOT DISTINCT FROM digest THEN RETURN; END IF;
 RAISE EXCEPTION 'review immutable' USING ERRCODE='P3103'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.transfers WHERE id=tid AND state IN ('AWAITING','PENDING_INQUIRY'))
 THEN RAISE EXCEPTION 'review no longer pending' USING ERRCODE='P3103'; END IF;
 BEGIN
 INSERT INTO public.customer_review_decisions(recipient,transfer,decision,reference,request_id,verification_method,verified_at,payment_digest) VALUES(actor,tid,parts[2],ref,req,method,confirmed,digest);
 EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'review reference reused' USING ERRCODE='P3103'; END;
EXCEPTION WHEN no_data_found OR invalid_text_representation OR invalid_datetime_format OR datetime_field_overflow THEN RAISE EXCEPTION 'review authority or freshness invalid' USING ERRCODE='P3103';
END $$;



-- Internal canonical test lookup must never choose an unverified newer gateway claim.
CREATE FUNCTION financial_pick_debit(actor text,target text,tid uuid,value numeric) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT m.request_id FROM public.debit_mandates m JOIN public.financial_authorizations f USING(participant,request_id)
 WHERE m.participant=actor AND m.transfer_id=tid AND m.receiver=target AND m.amount=value AND f.kind='DEBIT'
 AND f.terms->>'receiver'=target AND (f.terms->>'amount')::numeric=value
 AND f.terms->>'transfer'=tid::text
 AND NOT EXISTS(SELECT 1 FROM public.transfers t WHERE t.sender=m.participant AND t.source_request=m.request_id)
 ORDER BY m.created_at DESC LIMIT 1
$$;
REVOKE ALL ON FUNCTION financial_pick_debit(text,text,uuid,numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION financial_pick_debit(text,text,uuid,numeric) TO ipn_app;

-- Do not lease monetary work before the independent verifier has recorded its outcome.
CREATE OR REPLACE FUNCTION claim_native_dispatch(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH candidate AS (
  SELECT a.request_id FROM public.authenticated_requests a
  JOIN public.ingress_inbox i USING(participant,request_id)
  JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
  LEFT JOIN public.iso_processing_results r USING(participant,request_id)
  LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
  WHERE a.participant=actor AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
    AND (a.operation='pacs.028' OR EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
    AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
  ORDER BY a.accepted_at,a.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+interval '15 seconds',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE
 SET next_attempt=clock_timestamp()+interval '15 seconds',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp()
 RETURNING request_id
$$;

CREATE OR REPLACE FUNCTION claim_customer_review(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH candidate AS (
 SELECT a.request_id FROM public.authenticated_requests a
 JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
 LEFT JOIN public.customer_review_receipts r USING(participant,request_id)
 LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
 WHERE a.participant=actor AND a.operation='ipn.customer.review'
 AND EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id)
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY a.accepted_at,a.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+interval '15 seconds',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+interval '15 seconds',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
$$;
