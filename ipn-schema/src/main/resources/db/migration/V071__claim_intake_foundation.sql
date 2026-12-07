-- Claim-only intake. No money functions, position reservations, payout or activation grants.
CREATE ROLE ipn_claim_intake NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_claim_intake;
GRANT EXECUTE ON FUNCTION ipn_network_id() TO ipn_claim_intake;
CREATE OR REPLACE FUNCTION ipn_exclusive_service_role(expected text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=expected
   AND pg_has_role(session_user,r.oid,'MEMBER'))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r
   WHERE r.rolname IN ('ipn_app','ipn_gateway','ipn_authority','ipn_finality','ipn_emergency',
    'ipn_maker','ipn_checker','ipn_security_monitor','ipn_security_auditor','ipn_risk_worker',
    'ipn_risk_reader','ipn_recovery_reader','ipn_witness','ipn_claim_intake')
   AND r.rolname<>expected AND pg_has_role(session_user,r.oid,'MEMBER'))
$$;
REVOKE ALL ON FUNCTION ipn_exclusive_service_role(text) FROM PUBLIC;


CREATE TABLE id_claim_intents(
 claim_id uuid PRIMARY KEY,
 platform text NOT NULL CHECK(platform ~ '^[A-Z0-9][A-Z0-9-]{0,31}$'),
 platform_reference uuid NOT NULL,
 sponsor text NOT NULL REFERENCES participants(id),
 identity_key_version integer NOT NULL CHECK(identity_key_version>0),
 identity_tag text NOT NULL CHECK(identity_tag ~ '^[0-9a-f]{64}$'),
 amount numeric(20,4) NOT NULL CHECK(amount>0),
 purpose text NOT NULL CHECK(purpose IN ('REMITTANCE','CREATOR_EARNINGS','FREELANCER_EARNINGS','SALARY','MERCHANT_SETTLEMENT','GOVERNMENT_DISBURSEMENT','OTHER_APPROVED_PAYOUT')),
 expires_at timestamptz NOT NULL,
 intent_digest text NOT NULL CHECK(intent_digest ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(platform,platform_reference),
 CHECK(expires_at>created_at)
);
REVOKE ALL ON id_claim_intents FROM PUBLIC,ipn_claim_intake,ipn_app,ipn_gateway;
GRANT SELECT ON id_claim_intents TO ipn_recovery_reader;
CREATE TRIGGER id_claim_intents_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_intents
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION claim_intake_role_ok() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolcanlogin AND rolconnlimit BETWEEN 1 AND 8
   AND NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
 AND public.ipn_exclusive_service_role('ipn_claim_intake')
 AND NOT has_schema_privilege(session_user,'public','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f')
  AND (pg_has_role(session_user,c.relowner,'MEMBER')
   OR has_table_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
   OR has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
$$;
REVOKE ALL ON FUNCTION claim_intake_role_ok() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_intake_role_ok() TO ipn_claim_intake;

CREATE FUNCTION claim_intake_submit(cid uuid,plat text,ref uuid,sp text,kv integer,tag text,amt numeric,why text,expiry timestamptz,digest text)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior public.id_claim_intents%ROWTYPE;
BEGIN
 IF NOT public.claim_intake_role_ok() THEN RAISE EXCEPTION 'exclusive claim intake required' USING ERRCODE='42501'; END IF;
 IF amt IS NULL OR amt<=0 OR amt<>trunc(amt,4) OR amt>=10000000000000000::numeric THEN
   RAISE EXCEPTION 'invalid amount' USING ERRCODE='22023'; END IF;
 -- Serialize retries even when two requests use the same platform reference with different UUIDs.
 PERFORM pg_advisory_xact_lock(hashtextextended(plat||'|'||ref::text,710071));
 SELECT * INTO prior FROM public.id_claim_intents WHERE platform=plat AND platform_reference=ref;
 IF FOUND THEN
   IF (prior.claim_id,prior.sponsor,prior.identity_key_version,prior.identity_tag,prior.amount,prior.purpose,prior.expires_at,prior.intent_digest)
       IS DISTINCT FROM (cid,sp,kv,tag,amt,why,expiry,digest) THEN
     RAISE EXCEPTION 'claim idempotency conflict' USING ERRCODE='23505'; END IF;
   RETURN prior.claim_id;
 END IF;
 INSERT INTO public.id_claim_intents(claim_id,platform,platform_reference,sponsor,identity_key_version,identity_tag,amount,purpose,expires_at,intent_digest)
 VALUES(cid,plat,ref,sp,kv,tag,amt,why,expiry,digest);
 RETURN cid;
END $$;
REVOKE ALL ON FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_intake_submit(uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text) TO ipn_claim_intake;
