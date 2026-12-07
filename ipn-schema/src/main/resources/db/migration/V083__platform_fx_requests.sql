-- Durable non-financial quote requests. Intake cannot record quotes; authority cannot create claims.
INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('claim_fx_request_lifetime_seconds',60,'seconds',10,300,'Maximum time to obtain a fresh partner quote after platform submission.');
CREATE TABLE claim_platform_fx_requests(
 quote_id uuid PRIMARY KEY,claim_id uuid NOT NULL,platform text NOT NULL,sponsor text NOT NULL REFERENCES participants(id),
 platform_reference uuid NOT NULL,currency text NOT NULL CHECK(currency ~ '^[A-Z]{3}$' AND currency<>'GHS'),
 source_amount numeric(20,4) NOT NULL CHECK(source_amount>0),principal name NOT NULL REFERENCES claim_platform_principals(login),
 requested_at timestamptz NOT NULL,deadline timestamptz NOT NULL CHECK(deadline>requested_at)
);
CREATE INDEX platform_fx_request_reference ON claim_platform_fx_requests(platform,platform_reference);
CREATE INDEX platform_fx_request_claim ON claim_platform_fx_requests(claim_id);
CREATE INDEX platform_fx_request_deadline ON claim_platform_fx_requests(deadline,requested_at);
REVOKE ALL ON claim_platform_fx_requests FROM PUBLIC,ipn_app,ipn_gateway,ipn_authority,ipn_claim_intake;
GRANT SELECT ON claim_platform_fx_requests TO ipn_recovery_reader;
CREATE TRIGGER platform_fx_request_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON claim_platform_fx_requests
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION claim_platform_fx_status(cert text,qid uuid)
RETURNS TABLE(quote_id uuid,claim_id uuid,platform_reference uuid,currency text,source_amount numeric,
 rate numeric,gross_ghs numeric,markup_bps integer,markup_ghs numeric,net_ghs numeric,expires_at timestamptz,state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope record;
BEGIN
 SELECT * INTO scope FROM public.claim_platform_auth(cert);
 IF NOT FOUND OR NOT scope.allow_foreign THEN RAISE EXCEPTION 'platform FX scope rejected' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT r.quote_id,r.claim_id,r.platform_reference,r.currency,r.source_amount,q.rate,q.gross_ghs,q.markup_bps,q.markup_ghs,q.net_ghs,q.expires_at,
 CASE WHEN b.quote_id IS NOT NULL THEN 'BOUND'
 WHEN q.quote_id IS NOT NULL AND (q.expires_at<=statement_timestamp() OR k.revoked_at IS NOT NULL OR NOT coalesce(route.enabled,false)) THEN 'QUOTE_UNAVAILABLE'
 WHEN q.quote_id IS NOT NULL THEN 'QUOTED'
 WHEN r.deadline<=statement_timestamp() THEN 'REQUEST_EXPIRED'
 ELSE 'PENDING_QUOTE' END
 FROM public.claim_platform_fx_requests r
 LEFT JOIN public.claim_fx_quotes q ON q.quote_id=r.quote_id
 LEFT JOIN public.claim_fx_bindings b ON b.quote_id=q.quote_id
 LEFT JOIN public.claim_fx_keys k ON k.partner=q.partner AND k.key_id=q.key_id
 LEFT JOIN public.claim_fx_routes route ON route.partner=q.partner AND route.sponsor=q.sponsor AND route.currency=q.currency
 WHERE r.quote_id=qid AND r.platform=scope.platform AND r.sponsor=scope.sponsor;
END $$;
REVOKE ALL ON FUNCTION claim_platform_fx_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_fx_status(text,uuid) TO ipn_claim_intake;

CREATE FUNCTION claim_platform_fx_submit(cert text,qid uuid,cid uuid,ref uuid,ccy text,src numeric)
RETURNS TABLE(quote_id uuid,claim_id uuid,platform_reference uuid,currency text,source_amount numeric,
 rate numeric,gross_ghs numeric,markup_bps integer,markup_ghs numeric,net_ghs numeric,expires_at timestamptz,state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope record;prior public.claim_platform_fx_requests%ROWTYPE;stamp timestamptz;
BEGIN
 SELECT * INTO scope FROM public.claim_platform_auth(cert);
 IF NOT FOUND OR NOT scope.allow_foreign THEN RAISE EXCEPTION 'platform FX scope rejected' USING ERRCODE='42501'; END IF;
 IF qid IS NULL OR cid IS NULL OR ref IS NULL OR ccy IS NULL OR ccy !~ '^[A-Z]{3}$' OR ccy='GHS'
 OR src IS NULL OR src<=0 OR src<>trunc(src,4) OR src>=10000000000000000::numeric THEN RAISE EXCEPTION 'invalid FX request' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(scope.platform||'|'||ref::text,710071));
 SELECT * INTO prior FROM public.claim_platform_fx_requests r WHERE r.quote_id=qid;
 IF FOUND THEN
  IF (prior.claim_id,prior.platform,prior.sponsor,prior.platform_reference,prior.currency,prior.source_amount)
  IS DISTINCT FROM (cid,scope.platform,scope.sponsor,ref,ccy,src) THEN RAISE EXCEPTION 'FX request conflict' USING ERRCODE='23505'; END IF;
  RETURN QUERY SELECT * FROM public.claim_platform_fx_status(cert,qid);RETURN;
 END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_intents i WHERE i.claim_id=cid OR (i.platform=scope.platform AND i.platform_reference=ref))
 OR EXISTS(SELECT 1 FROM public.claim_fx_quotes q WHERE q.quote_id=qid) THEN RAISE EXCEPTION 'claim or quote exists' USING ERRCODE='23505'; END IF;
 PERFORM public.gov_assert_open(scope.sponsor,scope.sponsor);
 IF NOT EXISTS(SELECT 1 FROM public.claim_fx_routes r WHERE r.sponsor=scope.sponsor AND r.currency=ccy AND r.enabled AND src=trunc(src,r.source_scale))
 THEN RAISE EXCEPTION 'FX route unavailable' USING ERRCODE='P3501'; END IF;
 stamp:=clock_timestamp();
 INSERT INTO public.claim_platform_fx_requests VALUES(qid,cid,scope.platform,scope.sponsor,ref,ccy,src,session_user,stamp,
 stamp+public.ipn_setting('claim_fx_request_lifetime_seconds')*interval '1 second');
 RETURN QUERY SELECT * FROM public.claim_platform_fx_status(cert,qid);
END $$;
REVOKE ALL ON FUNCTION claim_platform_fx_submit(text,uuid,uuid,uuid,text,numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_fx_submit(text,uuid,uuid,uuid,text,numeric) TO ipn_claim_intake;

-- Stateless read for independently configured quote workers. Calls to FX providers obtain offers only,
-- not execution. Duplicate worker fetches are harmless; one immutable quote can be recorded per request.
CREATE FUNCTION claim_platform_fx_pending(partner_id text,lim integer)
RETURNS TABLE(quote_id uuid,claim_id uuid,platform text,platform_reference uuid,sponsor text,currency text,source_amount numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 IF lim IS NULL OR lim NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid FX queue page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT r.quote_id,r.claim_id,r.platform,r.platform_reference,r.sponsor,r.currency,r.source_amount
 FROM public.claim_platform_fx_requests r
 JOIN public.claim_platform_principals p ON p.login=r.principal AND p.platform=r.platform AND p.sponsor=r.sponsor
 JOIN public.claim_fx_routes route ON route.partner=partner_id AND route.sponsor=r.sponsor AND route.currency=r.currency
 WHERE r.deadline>statement_timestamp() AND p.disabled_at IS NULL AND p.allow_foreign
 AND statement_timestamp()>=p.valid_from AND statement_timestamp()<p.valid_until
 AND route.enabled AND r.source_amount=trunc(r.source_amount,route.source_scale)
 AND NOT EXISTS(SELECT 1 FROM public.claim_fx_quotes q WHERE q.quote_id=r.quote_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_intents i WHERE i.claim_id=r.claim_id OR (i.platform=r.platform AND i.platform_reference=r.platform_reference))
 ORDER BY r.requested_at,r.quote_id LIMIT lim;
END $$;
REVOKE ALL ON FUNCTION claim_platform_fx_pending(text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_fx_pending(text,integer) TO ipn_authority;

-- Reject a mismatched or stale response at the actual quote insert, including during revocation.
CREATE FUNCTION claim_platform_fx_quote_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r public.claim_platform_fx_requests%ROWTYPE;
BEGIN
 SELECT * INTO r FROM public.claim_platform_fx_requests WHERE quote_id=NEW.quote_id;
 IF NOT FOUND THEN RETURN NEW; END IF;
 IF (r.claim_id,r.platform,r.platform_reference,r.sponsor,r.currency,r.source_amount)
 IS DISTINCT FROM (NEW.claim_id,NEW.platform,NEW.platform_reference,NEW.sponsor,NEW.currency,NEW.source_amount)
 OR NEW.issued_at<r.requested_at OR clock_timestamp()>=r.deadline
 THEN RAISE EXCEPTION 'FX response mismatched or expired' USING ERRCODE='P3503'; END IF;
 PERFORM 1 FROM public.claim_platform_principals p WHERE p.login=r.principal AND p.disabled_at IS NULL AND p.allow_foreign
 AND clock_timestamp()>=p.valid_from AND clock_timestamp()<p.valid_until FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'FX platform disabled' USING ERRCODE='42501'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_platform_fx_quote_guard() FROM PUBLIC;
CREATE TRIGGER platform_fx_quote_guard BEFORE INSERT ON claim_fx_quotes FOR EACH ROW EXECUTE FUNCTION claim_platform_fx_quote_guard();

CREATE OR REPLACE FUNCTION claim_intake_submit(cid uuid,plat text,ref uuid,sp text,kv integer,tag text,amt numeric,why text,expiry timestamptz,digest text)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.claim_intake_role_ok() THEN RAISE EXCEPTION 'exclusive claim intake required' USING ERRCODE='42501'; END IF;
 PERFORM public.claim_platform_scope(plat,sp,false);
 PERFORM pg_advisory_xact_lock(hashtextextended(plat||'|'||ref::text,710071));
 IF EXISTS(SELECT 1 FROM public.claim_platform_fx_requests r WHERE r.claim_id=cid OR (r.platform=plat AND r.platform_reference=ref))
 THEN RAISE EXCEPTION 'foreign claim requires quote binding' USING ERRCODE='P3501'; END IF;
 IF EXISTS(SELECT 1 FROM public.claim_fx_quotes q WHERE q.claim_id=cid OR (q.platform=plat AND q.platform_reference=ref))
 THEN RAISE EXCEPTION 'foreign claim requires quote binding' USING ERRCODE='P3501'; END IF;
 RETURN public.claim_intake_submit_internal(cid,plat,ref,sp,kv,tag,amt,why,expiry,digest);
END $$;
REVOKE ALL ON FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) TO ipn_claim_intake;

