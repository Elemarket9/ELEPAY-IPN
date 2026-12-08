-- Foreign-currency quote and claim binding. Quotes are not funds, settlement or proof of FX execution.
INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('claim_fx_markup_bps',50,'count',0,10000,'Basis points deducted from gross converted GHS before claim creation.'),
 ('claim_fx_quote_lifetime_seconds',120,'seconds',10,900,'Maximum usable lifetime of a partner FX offer.');

CREATE TABLE claim_fx_keys(
 partner text NOT NULL CHECK(partner ~ '^FXP-[A-Z0-9-]{1,28}$'),
 key_id text NOT NULL CHECK(key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 ml_dsa bytea NOT NULL CHECK(octet_length(ml_dsa) BETWEEN 1900 AND 2200),
 ecdsa bytea NOT NULL CHECK(octet_length(ecdsa) BETWEEN 80 AND 160),
 valid_from timestamptz NOT NULL,valid_until timestamptz NOT NULL CHECK(valid_until>valid_from),
 attestation text NOT NULL CHECK(length(attestation) BETWEEN 100 AND 16384),
 revoked_at timestamptz,
 PRIMARY KEY(partner,key_id)
);
CREATE UNIQUE INDEX claim_fx_pq_unique ON claim_fx_keys(sha256(ml_dsa));
CREATE UNIQUE INDEX claim_fx_ec_unique ON claim_fx_keys(sha256(ecdsa));
CREATE TRIGGER claim_fx_key_immutable BEFORE UPDATE ON claim_fx_keys FOR EACH ROW EXECUTE FUNCTION immutable_credential();
CREATE TRIGGER claim_fx_key_no_delete BEFORE DELETE OR TRUNCATE ON claim_fx_keys FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Currency precision and permitted sponsor/partner combinations are provisioned, not baked into Java.
CREATE TABLE claim_fx_routes(
 partner text NOT NULL,
 sponsor text NOT NULL REFERENCES participants(id),
 currency text NOT NULL CHECK(currency ~ '^[A-Z]{3}$' AND currency<>'GHS'),
 source_scale smallint NOT NULL CHECK(source_scale BETWEEN 0 AND 4),
 enabled boolean NOT NULL DEFAULT false,
 PRIMARY KEY(partner,sponsor,currency)
);
CREATE TABLE claim_fx_quotes(
 quote_id uuid PRIMARY KEY,
 claim_id uuid NOT NULL,platform text NOT NULL CHECK(platform ~ '^[A-Z0-9][A-Z0-9-]{0,31}$'),
 platform_reference uuid NOT NULL,sponsor text NOT NULL REFERENCES participants(id),
 currency text NOT NULL CHECK(currency ~ '^[A-Z]{3}$' AND currency<>'GHS'),
 source_amount numeric(20,4) NOT NULL CHECK(source_amount>0),
 partner text NOT NULL,key_id text NOT NULL,partner_reference uuid NOT NULL,
 rate numeric(24,8) NOT NULL CHECK(rate>0),
 gross_ghs numeric(20,2) NOT NULL CHECK(gross_ghs>0),
 markup_bps integer NOT NULL CHECK(markup_bps BETWEEN 0 AND 10000),
 markup_ghs numeric(20,2) NOT NULL CHECK(markup_ghs>=0),
 net_ghs numeric(20,2) NOT NULL CHECK(net_ghs>0 AND net_ghs=gross_ghs-markup_ghs),
 issued_at timestamptz NOT NULL,issued_at_exact text NOT NULL,
 partner_expires_at timestamptz NOT NULL,partner_expires_exact text NOT NULL,
 expires_at timestamptz NOT NULL,verified_at timestamptz NOT NULL,
 pq_signature bytea NOT NULL CHECK(octet_length(pq_signature)=3309),
 ec_signature bytea NOT NULL CHECK(octet_length(ec_signature) BETWEEN 8 AND 72),
 FOREIGN KEY(partner,key_id) REFERENCES claim_fx_keys(partner,key_id),
 UNIQUE(partner,partner_reference),
 CHECK(issued_at<=verified_at AND verified_at<expires_at AND expires_at<=partner_expires_at)
);
CREATE INDEX claim_fx_quote_reference ON claim_fx_quotes(platform,platform_reference);
CREATE TABLE claim_fx_bindings(
 quote_id uuid PRIMARY KEY REFERENCES claim_fx_quotes(quote_id),
 claim_id uuid NOT NULL UNIQUE REFERENCES id_claim_intents(claim_id),
 bound_at timestamptz NOT NULL
);
REVOKE ALL ON claim_fx_keys,claim_fx_routes,claim_fx_quotes,claim_fx_bindings FROM PUBLIC,ipn_app,ipn_gateway,ipn_claim_intake,ipn_authority;
GRANT SELECT ON claim_fx_keys,claim_fx_routes,claim_fx_quotes,claim_fx_bindings TO ipn_recovery_reader;
CREATE TRIGGER claim_fx_quotes_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON claim_fx_quotes FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER claim_fx_bindings_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON claim_fx_bindings FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- PostgreSQL round(numeric) rounds ties away from zero. Match Java HALF_EVEN explicitly.
CREATE FUNCTION claim_fx_round_cents(v numeric) RETURNS numeric LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN v*100-trunc(v*100)=0.5 AND mod(trunc(v*100),2)=0 THEN trunc(v*100)/100 ELSE round(v,2) END
$$;
REVOKE ALL ON FUNCTION claim_fx_round_cents(numeric) FROM PUBLIC;

CREATE FUNCTION claim_fx_context(p text,kid text,sp text,ccy text)
RETURNS TABLE(ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,attestation text,
 source_scale smallint,markup_bps integer,ttl_seconds integer,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM public.gov_assert_open(sp,sp);
 PERFORM 1 FROM public.ipn_settings WHERE key IN ('claim_fx_markup_bps','claim_fx_quote_lifetime_seconds') ORDER BY key FOR SHARE;
 stamp:=clock_timestamp();
 RETURN QUERY SELECT k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,k.attestation,r.source_scale,
 public.ipn_setting('claim_fx_markup_bps')::integer,public.ipn_setting('claim_fx_quote_lifetime_seconds')::integer,stamp
 FROM public.claim_fx_keys k JOIN public.claim_fx_routes r ON r.partner=k.partner
 JOIN public.participants s ON s.id=r.sponsor
 WHERE k.partner=p AND k.key_id=kid AND r.sponsor=sp AND r.currency=ccy AND r.enabled
 AND k.revoked_at IS NULL AND stamp>=k.valid_from AND stamp<k.valid_until AND s.status='ACTIVE'
 AND NOT EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant=s.id)
 FOR SHARE OF k,r,s;
END $$;
REVOKE ALL ON FUNCTION claim_fx_context(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_fx_context(text,text,text,text) TO ipn_authority;

CREATE FUNCTION claim_fx_record(qid uuid,cid uuid,plat text,ref uuid,sp text,ccy text,src numeric,
 p text,kid text,pref uuid,fx numeric,issued text,partner_exp text,pq bytea,ec bytea)
RETURNS TABLE(gross numeric,markup numeric,net numeric,bps integer,expiry timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; it timestamptz; et timestamptz; until_at timestamptz; g numeric; fee numeric; n numeric;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_fx_context(p,kid,sp,ccy);
 IF NOT FOUND THEN RAISE EXCEPTION 'FX route unavailable' USING ERRCODE='P3501'; END IF;
 IF src IS NULL OR src<=0 OR src<>trunc(src,ctx.source_scale) OR src>=10000000000000000::numeric
 OR fx IS NULL OR fx<=0 OR fx<>trunc(fx,8) OR fx>=10000000000000000::numeric
 THEN RAISE EXCEPTION 'invalid FX terms' USING ERRCODE='22023'; END IF;
 IF issued IS NULL OR partner_exp IS NULL OR issued !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR partner_exp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid quote timestamps' USING ERRCODE='22023'; END IF;
 it:=issued::timestamptz;et:=partner_exp::timestamptz;
 until_at:=least(et,it+ctx.ttl_seconds*interval '1 second',ctx.valid_until);
 IF it>ctx.checked_at OR it<ctx.checked_at-interval '30 seconds' OR it<ctx.valid_from OR until_at<=ctx.checked_at
 THEN RAISE EXCEPTION 'stale FX offer' USING ERRCODE='P3503'; END IF;
 g:=public.claim_fx_round_cents(src*fx);
 fee:=public.claim_fx_round_cents(g*ctx.markup_bps/10000);
 n:=g-fee;
 IF n<=0 OR g>=10000000000000000::numeric THEN RAISE EXCEPTION 'invalid converted amount' USING ERRCODE='22023'; END IF;
 -- Lock the same business reference used by claim intake. A domestic claim cannot race a foreign quote.
 PERFORM pg_advisory_xact_lock(hashtextextended(plat||'|'||ref::text,710071));
 IF EXISTS(SELECT 1 FROM public.id_claim_intents i WHERE i.claim_id=cid OR (i.platform=plat AND i.platform_reference=ref))
 THEN RAISE EXCEPTION 'claim already exists' USING ERRCODE='23505'; END IF;
 IF clock_timestamp()>=until_at THEN RAISE EXCEPTION 'quote expired' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.claim_fx_quotes(quote_id,claim_id,platform,platform_reference,sponsor,currency,source_amount,
 partner,key_id,partner_reference,rate,gross_ghs,markup_bps,markup_ghs,net_ghs,issued_at,issued_at_exact,
 partner_expires_at,partner_expires_exact,expires_at,verified_at,pq_signature,ec_signature)
 VALUES(qid,cid,plat,ref,sp,ccy,src,p,kid,pref,fx,g,ctx.markup_bps,fee,n,it,issued,et,partner_exp,until_at,ctx.checked_at,pq,ec);
 RETURN QUERY SELECT g,fee,n,ctx.markup_bps,until_at;
END $$;
REVOKE ALL ON FUNCTION claim_fx_record(uuid,uuid,text,uuid,text,text,numeric,text,text,uuid,numeric,text,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_fx_record(uuid,uuid,text,uuid,text,text,numeric,text,text,uuid,numeric,text,text,bytea,bytea) TO ipn_authority;

-- Keep existing GHS intake signature, but isolate its implementation from callers.
ALTER FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) RENAME TO claim_intake_submit_internal;
REVOKE ALL ON FUNCTION claim_intake_submit_internal(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) FROM PUBLIC,ipn_claim_intake;
CREATE FUNCTION claim_intake_submit(cid uuid,plat text,ref uuid,sp text,kv integer,tag text,amt numeric,why text,expiry timestamptz,digest text)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.claim_intake_role_ok() THEN RAISE EXCEPTION 'exclusive claim intake required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(plat||'|'||ref::text,710071));
 IF EXISTS(SELECT 1 FROM public.claim_fx_quotes q WHERE q.claim_id=cid OR (q.platform=plat AND q.platform_reference=ref))
 THEN RAISE EXCEPTION 'foreign claim requires quote binding' USING ERRCODE='P3501'; END IF;
 RETURN public.claim_intake_submit_internal(cid,plat,ref,sp,kv,tag,amt,why,expiry,digest);
END $$;
REVOKE ALL ON FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) TO ipn_claim_intake;

CREATE FUNCTION claim_fx_bind(qid uuid,cid uuid,plat text,ref uuid,sp text,kv integer,tag text,amt numeric,why text,expiry timestamptz,digest text)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q public.claim_fx_quotes%ROWTYPE; existing uuid; result uuid; stamp timestamptz;
BEGIN
 IF NOT public.claim_intake_role_ok() THEN RAISE EXCEPTION 'exclusive claim intake required' USING ERRCODE='42501'; END IF;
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
