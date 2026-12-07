-- Quote execution and sponsor allocation evidence are not new funding instructions.
-- Only previously funded switch liquidity can be reserved.
CREATE TABLE claim_fx_execution_receipts(
 claim_id uuid PRIMARY KEY REFERENCES claim_fx_bindings(claim_id),
 quote_id uuid NOT NULL UNIQUE REFERENCES claim_fx_bindings(quote_id),
 partner text NOT NULL,partner_key text NOT NULL,sponsor text NOT NULL,sponsor_key text NOT NULL,
 execution_reference uuid NOT NULL,allocation_reference uuid NOT NULL,
 partner_proof uuid NOT NULL UNIQUE,sponsor_proof uuid NOT NULL UNIQUE CHECK(partner_proof<>sponsor_proof),
 intent_digest text NOT NULL CHECK(intent_digest ~ '^[0-9a-f]{64}$'),
 executed_at timestamptz NOT NULL,executed_exact text NOT NULL,
 allocated_at timestamptz NOT NULL,allocated_exact text NOT NULL,
 signed_at timestamptz NOT NULL,signed_exact text NOT NULL,
 partner_pq bytea NOT NULL CHECK(octet_length(partner_pq)=3309),
 partner_ec bytea NOT NULL CHECK(octet_length(partner_ec) BETWEEN 8 AND 72),
 sponsor_pq bytea NOT NULL CHECK(octet_length(sponsor_pq)=3309),
 sponsor_ec bytea NOT NULL CHECK(octet_length(sponsor_ec) BETWEEN 8 AND 72),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(partner,execution_reference),UNIQUE(sponsor,allocation_reference),
 FOREIGN KEY(partner,partner_key) REFERENCES claim_fx_keys(partner,key_id),
 FOREIGN KEY(sponsor,sponsor_key) REFERENCES participant_signing_keys(participant,key_id),
 CHECK(executed_at<=allocated_at AND allocated_at<=signed_at AND signed_at<=recorded_at)
);
CREATE TABLE claim_fx_execution_proofs(
 reference uuid PRIMARY KEY,claim_id uuid NOT NULL REFERENCES claim_fx_execution_receipts(claim_id),
 role text NOT NULL CHECK(role IN ('PARTNER','SPONSOR')),UNIQUE(claim_id,role)
);
REVOKE ALL ON claim_fx_execution_receipts,claim_fx_execution_proofs FROM PUBLIC,ipn_app,ipn_gateway,ipn_claim_intake,ipn_authority;
GRANT SELECT ON claim_fx_execution_receipts,claim_fx_execution_proofs TO ipn_recovery_reader;
CREATE TRIGGER claim_fx_execution_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON claim_fx_execution_receipts FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER claim_fx_execution_proofs_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON claim_fx_execution_proofs FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION claim_fx_execution_context(cid uuid,qid uuid,pkid text,skid text)
RETURNS TABLE(platform text,platform_reference uuid,sponsor text,currency text,source_amount numeric,partner text,
 partner_reference uuid,rate numeric,gross_ghs numeric,markup_bps integer,markup_ghs numeric,net_ghs numeric,
 intent_digest text,bound_at timestamptz,quote_expiry timestamptz,
 partner_pq bytea,partner_ec bytea,partner_from timestamptz,partner_until timestamptz,partner_attestation text,
 sponsor_pq bytea,sponsor_ec bytea,sponsor_from timestamptz,sponsor_until timestamptz,sponsor_attestation text,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE sp text;stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT i.sponsor INTO sp FROM public.id_claim_intents i WHERE i.claim_id=cid;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM public.gov_assert_open(sp,sp);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 stamp:=clock_timestamp();
 RETURN QUERY SELECT q.platform,q.platform_reference,q.sponsor,q.currency,q.source_amount,q.partner,q.partner_reference,q.rate,
 q.gross_ghs,q.markup_bps,q.markup_ghs,q.net_ghs,i.intent_digest,b.bound_at,q.expires_at,
 k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,k.attestation,
 s.ml_dsa,s.ecdsa,s.valid_from,s.valid_until,a.attestation,stamp
 FROM public.claim_fx_bindings b JOIN public.claim_fx_quotes q ON q.quote_id=b.quote_id AND q.claim_id=b.claim_id
 JOIN public.id_claim_intents i ON i.claim_id=b.claim_id AND i.sponsor=q.sponsor AND i.amount=q.net_ghs
 AND i.platform=q.platform AND i.platform_reference=q.platform_reference
 JOIN public.claim_fx_keys k ON k.partner=q.partner AND k.key_id=pkid
 JOIN public.participant_signing_keys s ON s.participant=q.sponsor AND s.key_id=skid
 JOIN public.participant_key_attestations a ON a.participant=s.participant AND a.key_id=s.key_id
 JOIN public.participants p ON p.id=i.sponsor
 WHERE b.claim_id=cid AND b.quote_id=qid AND k.revoked_at IS NULL AND s.revoked_at IS NULL
 AND stamp>=greatest(k.valid_from,s.valid_from) AND stamp<least(k.valid_until,s.valid_until)
 AND p.status='ACTIVE' AND NOT EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant=p.id)
 FOR SHARE OF b,q,i,k,s,a,p;
END $$;
REVOKE ALL ON FUNCTION claim_fx_execution_context(uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_fx_execution_context(uuid,uuid,text,text) TO ipn_authority;

CREATE FUNCTION claim_fx_execution_record(cid uuid,qid uuid,pkid text,skid text,exref uuid,alref uuid,pr uuid,sr uuid,digest text,
 exstamp text,alstamp text,sstamp text,ppq bytea,pec bytea,spq bytea,sec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record;ex_at timestamptz;al_at timestamptz;si_at timestamptz;prior public.claim_fx_execution_receipts%ROWTYPE;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_fx_execution_context(cid,qid,pkid,skid);
 IF NOT FOUND OR ctx.intent_digest IS DISTINCT FROM digest THEN RAISE EXCEPTION 'FX execution terms unavailable' USING ERRCODE='P3501'; END IF;
 IF exstamp IS NULL OR alstamp IS NULL OR sstamp IS NULL OR exstamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR alstamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR sstamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid FX execution timestamps' USING ERRCODE='22023'; END IF;
 ex_at:=exstamp::timestamptz;al_at:=alstamp::timestamptz;si_at:=sstamp::timestamptz;
 IF ex_at<ctx.bound_at OR ex_at>=ctx.quote_expiry OR al_at<ex_at OR si_at<al_at OR si_at>ctx.checked_at
 OR si_at<ctx.checked_at-interval '30 seconds' OR si_at<greatest(ctx.partner_from,ctx.sponsor_from)
 OR si_at>=least(ctx.partner_until,ctx.sponsor_until)
 THEN RAISE EXCEPTION 'invalid or stale FX execution evidence' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.claim_fx_execution_receipts WHERE claim_id=cid;
 IF FOUND THEN
  IF (prior.quote_id,prior.execution_reference,prior.allocation_reference,prior.intent_digest,prior.executed_exact,prior.allocated_exact)
  IS DISTINCT FROM (qid,exref,alref,digest,exstamp,alstamp)
  THEN RAISE EXCEPTION 'FX execution conflict' USING ERRCODE='23505'; END IF;
  RETURN cid;
 END IF;
 INSERT INTO public.claim_fx_execution_receipts(claim_id,quote_id,partner,partner_key,sponsor,sponsor_key,execution_reference,allocation_reference,
 partner_proof,sponsor_proof,intent_digest,executed_at,executed_exact,allocated_at,allocated_exact,signed_at,signed_exact,partner_pq,partner_ec,sponsor_pq,sponsor_ec)
 VALUES(cid,qid,ctx.partner,pkid,ctx.sponsor,skid,exref,alref,pr,sr,digest,ex_at,exstamp,al_at,alstamp,si_at,sstamp,ppq,pec,spq,sec);
 INSERT INTO public.claim_fx_execution_proofs VALUES(pr,cid,'PARTNER'),(sr,cid,'SPONSOR');
 RETURN cid;
END $$;
REVOKE ALL ON FUNCTION claim_fx_execution_record(uuid,uuid,text,text,uuid,uuid,uuid,uuid,text,text,text,text,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_fx_execution_record(uuid,uuid,text,text,uuid,uuid,uuid,uuid,text,text,text,text,bytea,bytea,bytea,bytea) TO ipn_authority;

-- Gate both authorization and reservation, not just the public API. Domestic claims remain unchanged.
CREATE FUNCTION claim_fx_funding_gate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i public.id_claim_intents%ROWTYPE;
BEGIN
 SELECT * INTO STRICT i FROM public.id_claim_intents WHERE claim_id=NEW.claim_id;
 IF EXISTS(SELECT 1 FROM public.claim_fx_quotes q WHERE q.claim_id=i.claim_id OR (q.platform=i.platform AND q.platform_reference=i.platform_reference))
 AND NOT EXISTS(
 SELECT 1 FROM public.claim_fx_bindings b JOIN public.claim_fx_quotes q ON q.quote_id=b.quote_id
 JOIN public.claim_fx_execution_receipts e ON e.claim_id=b.claim_id AND e.quote_id=b.quote_id
 WHERE b.claim_id=i.claim_id AND q.claim_id=i.claim_id AND q.platform=i.platform AND q.platform_reference=i.platform_reference
 AND q.sponsor=i.sponsor AND q.net_ghs=i.amount AND e.intent_digest=i.intent_digest AND e.partner=q.partner AND e.sponsor=i.sponsor
 AND e.executed_at>=b.bound_at AND e.executed_at<q.expires_at AND e.recorded_at<=clock_timestamp())
 THEN RAISE EXCEPTION 'verified FX execution and sponsor allocation required' USING ERRCODE='P3501'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_fx_funding_gate() FROM PUBLIC;
CREATE TRIGGER claim_fx_authorization_gate BEFORE INSERT ON id_claim_funding_authorizations FOR EACH ROW EXECUTE FUNCTION claim_fx_funding_gate();
CREATE TRIGGER claim_fx_hold_gate BEFORE INSERT ON id_claim_holds FOR EACH ROW EXECUTE FUNCTION claim_fx_funding_gate();

-- Narrow reconciliation projection including unexecuted bound quotes, not a new ledger.
CREATE FUNCTION claim_fx_reconciliation(p_actor text,after_id uuid,lim integer)
RETURNS TABLE(quote_id uuid,claim_id uuid,currency text,source_amount numeric,partner text,rate numeric,gross_ghs numeric,
 markup_ghs numeric,net_ghs numeric,execution_reference uuid,allocation_reference uuid,state text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 IF lim IS NULL OR lim NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid reconciliation page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT q.quote_id,b.claim_id,q.currency,q.source_amount,q.partner,q.rate,q.gross_ghs,q.markup_ghs,q.net_ghs,
 e.execution_reference,e.allocation_reference,CASE WHEN h.claim_id IS NOT NULL THEN 'RESERVATION_RECORDED'
 WHEN e.claim_id IS NOT NULL THEN 'EXECUTION_ATTESTED' ELSE 'AWAITING_EXECUTION_EVIDENCE' END
 FROM public.claim_fx_bindings b JOIN public.claim_fx_quotes q ON q.quote_id=b.quote_id
 LEFT JOIN public.claim_fx_execution_receipts e ON e.claim_id=b.claim_id
 LEFT JOIN public.id_claim_holds h ON h.claim_id=b.claim_id
 WHERE q.sponsor=p_actor AND (after_id IS NULL OR q.quote_id>after_id) ORDER BY q.quote_id LIMIT lim;
END $$;
REVOKE ALL ON FUNCTION claim_fx_reconciliation(text,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_fx_reconciliation(text,uuid,integer) TO ipn_authority;
