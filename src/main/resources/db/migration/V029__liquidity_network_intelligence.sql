-- Periodic liquidity observations and bounded cross-member security correlation.
CREATE TABLE risk_liquidity_samples(
 participant text NOT NULL REFERENCES participants(id),minute_bucket bigint NOT NULL,
 observed_at timestamptz NOT NULL,available numeric(20,4) NOT NULL CHECK(available>=0),
 reserved numeric(20,4) NOT NULL CHECK(reserved>=0),previous_available numeric(20,4),
 previous_observed_at timestamptz,signals text[] NOT NULL,
 PRIMARY KEY(participant,minute_bucket)
);
CREATE TABLE risk_network_samples(
 minute_bucket bigint PRIMARY KEY,observed_at timestamptz NOT NULL,hard_requests integer NOT NULL CHECK(hard_requests>=0),
 members integer NOT NULL CHECK(members>=0),sample_capped boolean NOT NULL,signal boolean NOT NULL
);
CREATE TRIGGER liquidity_sample_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON risk_liquidity_samples
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER network_sample_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON risk_network_samples
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON risk_liquidity_samples,risk_network_samples FROM PUBLIC,ipn_risk_worker,ipn_risk_reader,ipn_gateway,ipn_app;
CREATE INDEX risk_security_recent ON security_events(observed_at DESC) WHERE signal IN ('DIGEST_MISMATCH','SIGNATURE_INVALID');

CREATE FUNCTION risk_liquidity_observe(actor text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz; b bigint; a numeric; h numeric; prev public.risk_liquidity_samples%ROWTYPE;
 floor_amount numeric; reserve_pct integer; why text[]:=ARRAY[]::text[];
BEGIN
 IF NOT public.risk_authorized(true) THEN RAISE EXCEPTION 'risk worker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(140029,hashtext(actor));
 stamp:=clock_timestamp();b:=floor(extract(epoch FROM stamp)/60)::bigint;
 IF EXISTS(SELECT 1 FROM public.risk_liquidity_samples WHERE participant=actor AND minute_bucket>=b) THEN RETURN -1; END IF;
 SELECT available,reserved INTO STRICT a,h FROM public.positions WHERE participant=actor;
 SELECT coalesce(p.minimum_available,0),coalesce(p.reserved_percent,80) INTO floor_amount,reserve_pct
 FROM public.participants x LEFT JOIN public.risk_policy_v1 p ON p.participant=x.id WHERE x.id=actor;
 SELECT * INTO prev FROM public.risk_liquidity_samples WHERE participant=actor ORDER BY minute_bucket DESC LIMIT 1;
 IF a<floor_amount THEN why:=array_append(why,'LOW_LIQUIDITY'); END IF;
 IF a+h>0 AND h*100>=(a+h)*reserve_pct THEN why:=array_append(why,'RESERVATION_PRESSURE'); END IF;
 -- Compare nearby observations only; avoid extrapolating from a stale sample.
 IF prev.observed_at BETWEEN stamp-interval '5 minutes' AND stamp
 AND prev.available-a>=50 AND a*2<=prev.available
 THEN why:=array_append(why,'AVAILABLE_BALANCE_DROP'); END IF;
 INSERT INTO public.risk_liquidity_samples VALUES(actor,b,stamp,a,h,prev.available,prev.observed_at,why);
 RETURN cardinality(why);
END $$;
CREATE FUNCTION risk_network_observe() RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz; b bigint; n integer; m integer; sampled integer;
BEGIN
 IF NOT public.risk_authorized(true) THEN RAISE EXCEPTION 'risk worker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(140029,0);
 stamp:=clock_timestamp();b:=floor(extract(epoch FROM stamp)/60)::bigint;
 IF EXISTS(SELECT 1 FROM public.risk_network_samples WHERE minute_bucket>=b) THEN RETURN false; END IF;
 WITH sample AS MATERIALIZED (
 SELECT participant,request_id FROM public.security_events
 WHERE signal IN ('DIGEST_MISMATCH','SIGNATURE_INVALID') AND observed_at BETWEEN stamp-interval '60 seconds' AND stamp
 ORDER BY observed_at DESC,participant,sequence LIMIT 1001
 )
 SELECT count(*)::integer,count(DISTINCT (participant,request_id))::integer,count(DISTINCT participant)::integer
 INTO sampled,n,m FROM sample;
 INSERT INTO public.risk_network_samples VALUES(b,stamp,n,m,sampled>=1001,n>=4 AND m>=2);
 RETURN n>=4 AND m>=2;
END $$;
CREATE FUNCTION risk_liquidity_feed(actor text,after_bucket bigint)
RETURNS TABLE(minute_bucket bigint,observed_at timestamptz,available numeric,reserved numeric,previous_available numeric,previous_observed_at timestamptz,signals text[])
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.risk_authorized(false) THEN RAISE EXCEPTION 'risk reader required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT s.minute_bucket,s.observed_at,s.available,s.reserved,s.previous_available,s.previous_observed_at,s.signals
 FROM public.risk_liquidity_samples s WHERE s.participant=actor AND s.minute_bucket>after_bucket ORDER BY s.minute_bucket LIMIT 100;
END $$;
CREATE FUNCTION risk_network_feed(after_bucket bigint)
RETURNS TABLE(minute_bucket bigint,observed_at timestamptz,hard_requests integer,members integer,sample_capped boolean,signal boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.risk_authorized(false) THEN RAISE EXCEPTION 'risk reader required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT s.minute_bucket,s.observed_at,s.hard_requests,s.members,s.sample_capped,s.signal
 FROM public.risk_network_samples s WHERE s.minute_bucket>after_bucket ORDER BY s.minute_bucket LIMIT 100;
END $$;
REVOKE ALL ON FUNCTION risk_liquidity_observe(text),risk_network_observe(),risk_liquidity_feed(text,bigint),risk_network_feed(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION risk_liquidity_observe(text),risk_network_observe() TO ipn_risk_worker;
GRANT EXECUTE ON FUNCTION risk_liquidity_feed(text,bigint),risk_network_feed(bigint) TO ipn_risk_reader;
