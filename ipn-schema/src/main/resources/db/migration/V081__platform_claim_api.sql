-- One named intake login and pinned TLS certificate per platform/sponsor integration.
-- Existing internal unbound intake logins retain their original privileges, never exposed by the platform listener.
CREATE TABLE claim_platform_principals(
 login name PRIMARY KEY,
 platform text NOT NULL CHECK(platform ~ '^[A-Z0-9][A-Z0-9-]{0,31}$'),
 sponsor text NOT NULL REFERENCES participants(id),
 certificate text NOT NULL UNIQUE CHECK(certificate ~ '^[0-9a-f]{64}$'),
 allow_domestic boolean NOT NULL DEFAULT false,
 allow_foreign boolean NOT NULL DEFAULT true,
 valid_from timestamptz NOT NULL,valid_until timestamptz NOT NULL CHECK(valid_until>valid_from),
 disabled_at timestamptz,
 CHECK(allow_domestic OR allow_foreign)
);
REVOKE ALL ON claim_platform_principals FROM PUBLIC,ipn_app,ipn_authority,ipn_gateway,ipn_claim_intake;
GRANT SELECT ON claim_platform_principals TO ipn_recovery_reader;
CREATE FUNCTION claim_platform_principal_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF (NEW.login,NEW.platform,NEW.sponsor,NEW.certificate,NEW.allow_domestic,NEW.allow_foreign,NEW.valid_from,NEW.valid_until)
 IS DISTINCT FROM (OLD.login,OLD.platform,OLD.sponsor,OLD.certificate,OLD.allow_domestic,OLD.allow_foreign,OLD.valid_from,OLD.valid_until)
 OR (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS DISTINCT FROM OLD.disabled_at)
 THEN RAISE EXCEPTION 'platform principal immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_platform_principal_identity() FROM PUBLIC;
CREATE TRIGGER claim_platform_principal_identity BEFORE UPDATE ON claim_platform_principals FOR EACH ROW EXECUTE FUNCTION claim_platform_principal_identity();
CREATE TRIGGER claim_platform_principal_no_delete BEFORE DELETE OR TRUNCATE ON claim_platform_principals FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION claim_platform_scope(plat text,sp text,is_foreign boolean) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE p public.claim_platform_principals%ROWTYPE;
BEGIN
 IF NOT public.claim_intake_role_ok() THEN RAISE EXCEPTION 'exclusive claim intake required' USING ERRCODE='42501'; END IF;
 SELECT * INTO p FROM public.claim_platform_principals WHERE login=session_user FOR SHARE;
 IF FOUND AND (p.platform IS DISTINCT FROM plat OR p.sponsor IS DISTINCT FROM sp OR p.disabled_at IS NOT NULL
 OR clock_timestamp()<p.valid_from OR clock_timestamp()>=p.valid_until
 OR (is_foreign AND NOT p.allow_foreign) OR (NOT is_foreign AND NOT p.allow_domestic))
 THEN RAISE EXCEPTION 'platform scope rejected' USING ERRCODE='42501'; END IF;
END $$;
REVOKE ALL ON FUNCTION claim_platform_scope(text,text,boolean) FROM PUBLIC;

CREATE FUNCTION claim_platform_auth(cert text)
RETURNS TABLE(platform text,sponsor text,allow_domestic boolean,allow_foreign boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.claim_intake_role_ok() THEN RAISE EXCEPTION 'exclusive claim intake required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT p.platform,p.sponsor,p.allow_domestic,p.allow_foreign FROM public.claim_platform_principals p
 WHERE p.login=session_user AND p.certificate=cert AND p.disabled_at IS NULL
 AND clock_timestamp()>=p.valid_from AND clock_timestamp()<p.valid_until FOR SHARE OF p;
END $$;
REVOKE ALL ON FUNCTION claim_platform_auth(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_auth(text) TO ipn_claim_intake;

CREATE OR REPLACE FUNCTION claim_intake_submit(cid uuid,plat text,ref uuid,sp text,kv integer,tag text,amt numeric,why text,expiry timestamptz,digest text)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.claim_intake_role_ok() THEN RAISE EXCEPTION 'exclusive claim intake required' USING ERRCODE='42501'; END IF;
 PERFORM public.claim_platform_scope(plat,sp,false);
 PERFORM pg_advisory_xact_lock(hashtextextended(plat||'|'||ref::text,710071));
 IF EXISTS(SELECT 1 FROM public.claim_fx_quotes q WHERE q.claim_id=cid OR (q.platform=plat AND q.platform_reference=ref))
 THEN RAISE EXCEPTION 'foreign claim requires quote binding' USING ERRCODE='P3501'; END IF;
 RETURN public.claim_intake_submit_internal(cid,plat,ref,sp,kv,tag,amt,why,expiry,digest);
END $$;
REVOKE ALL ON FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) TO ipn_claim_intake;

CREATE OR REPLACE FUNCTION claim_fx_bind(qid uuid,cid uuid,plat text,ref uuid,sp text,kv integer,tag text,amt numeric,why text,expiry timestamptz,digest text)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q public.claim_fx_quotes%ROWTYPE; existing uuid; result uuid; stamp timestamptz;
BEGIN
 IF NOT public.claim_intake_role_ok() THEN RAISE EXCEPTION 'exclusive claim intake required' USING ERRCODE='42501'; END IF;
 PERFORM public.claim_platform_scope(plat,sp,true);
 PERFORM pg_advisory_xact_lock(hashtextextended(plat||'|'||ref::text,710071));
 SELECT * INTO q FROM public.claim_fx_quotes WHERE quote_id=qid FOR SHARE;
 IF NOT FOUND OR (q.claim_id,q.platform,q.platform_reference,q.sponsor,q.net_ghs) IS DISTINCT FROM (cid,plat,ref,sp,amt)
 THEN RAISE EXCEPTION 'quote terms mismatch' USING ERRCODE='P3501'; END IF;
 SELECT b.quote_id INTO existing FROM public.claim_fx_bindings b WHERE b.claim_id=cid;
 IF FOUND THEN
  IF existing<>qid THEN RAISE EXCEPTION 'claim already bound to another quote' USING ERRCODE='23505'; END IF;
  RETURN public.claim_intake_submit_internal(cid,plat,ref,sp,kv,tag,amt,why,expiry,digest);
 END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_intents i WHERE i.claim_id=cid OR (i.platform=plat AND i.platform_reference=ref))
 THEN RAISE EXCEPTION 'claim already exists' USING ERRCODE='23505'; END IF;
 PERFORM public.gov_assert_open(sp,sp);
 PERFORM 1 FROM public.claim_fx_keys k JOIN public.claim_fx_routes r ON r.partner=k.partner
 WHERE k.partner=q.partner AND k.key_id=q.key_id AND r.sponsor=sp AND r.currency=q.currency
 AND r.enabled AND k.revoked_at IS NULL AND clock_timestamp()<k.valid_until FOR SHARE OF k,r;
 IF NOT FOUND THEN RAISE EXCEPTION 'FX route unavailable' USING ERRCODE='P3501'; END IF;
 stamp:=clock_timestamp();
 IF stamp>=q.expires_at THEN RAISE EXCEPTION 'quote expired' USING ERRCODE='P3503'; END IF;
 result:=public.claim_intake_submit_internal(cid,plat,ref,sp,kv,tag,amt,why,expiry,digest);
 IF clock_timestamp()>=q.expires_at THEN RAISE EXCEPTION 'quote expired' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.claim_fx_bindings VALUES(qid,result,clock_timestamp());
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION claim_fx_bind(uuid,uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_fx_bind(uuid,uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) TO ipn_claim_intake;

-- No identity tag, account, signing key, other platform or arbitrary beneficiary lookup is returned.
CREATE FUNCTION claim_platform_status(cert text,ref uuid)
RETURNS TABLE(claim_id uuid,amount numeric,expires_at timestamptz,state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope record;
BEGIN
 SELECT * INTO scope FROM public.claim_platform_auth(cert);
 IF NOT FOUND THEN RAISE EXCEPTION 'platform scope rejected' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT i.claim_id,i.amount,i.expires_at,
 CASE WHEN lr.claim_id IS NOT NULL THEN 'LOCAL_COMPLETED'
 WHEN ld.claim_id IS NOT NULL AND lc.claim_id IS NOT NULL THEN 'LOCAL_CREDIT_ATTESTED'
 WHEN ld.claim_id IS NOT NULL THEN 'LOCAL_PENDING'
 WHEN e.claim_id IS NOT NULL THEN 'EXPIRED'
 WHEN cr.claim_id IS NOT NULL AND t.state='SETTLED_FINAL' THEN 'BENEFICIARY_CREDIT_ATTESTED'
 WHEN t.state='SETTLED_FINAL' THEN 'INTERBANK_SETTLED'
 WHEN t.state='REJECTED' THEN 'REJECTED'
 WHEN t.state='PENDING_INQUIRY' THEN 'PENDING_INQUIRY'
 WHEN x.claim_id IS NOT NULL THEN 'INTERBANK_PENDING'
 WHEN h.claim_id IS NOT NULL AND i.expires_at<=statement_timestamp() THEN 'EXPIRY_PENDING_RELEASE'
 WHEN h.claim_id IS NOT NULL THEN 'RESERVED'
 WHEN i.expires_at<=statement_timestamp() THEN 'INTENT_EXPIRED'
 WHEN a.claim_id IS NOT NULL THEN 'FUNDING_AUTHORIZED'
 WHEN b.claim_id IS NOT NULL AND fx.claim_id IS NULL THEN 'AWAITING_FX_EXECUTION'
 ELSE 'PENDING_FUNDING' END
 FROM public.id_claim_intents i
 LEFT JOIN public.claim_fx_bindings b ON b.claim_id=i.claim_id
 LEFT JOIN public.claim_fx_execution_receipts fx ON fx.claim_id=i.claim_id
 LEFT JOIN public.id_claim_funding_authorizations a ON a.claim_id=i.claim_id
 LEFT JOIN public.id_claim_holds h ON h.claim_id=i.claim_id
 LEFT JOIN public.id_claim_expirations e ON e.claim_id=i.claim_id
 LEFT JOIN public.id_claim_conversions x ON x.claim_id=i.claim_id
 LEFT JOIN public.transfers t ON t.id=x.attempt_id
 LEFT JOIN public.id_claim_credit_receipts cr ON cr.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_dispatch ld ON ld.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_receipts lc ON lc.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_releases lr ON lr.claim_id=i.claim_id
 WHERE i.platform=scope.platform AND i.sponsor=scope.sponsor AND i.platform_reference=ref;
END $$;
REVOKE ALL ON FUNCTION claim_platform_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_status(text,uuid) TO ipn_claim_intake;
