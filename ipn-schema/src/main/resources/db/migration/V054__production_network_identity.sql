-- Provision an explicit network identity before onboarding ANY participant. A database containing development
-- state cannot be promoted by changing a flag. Historical evidence stays in its original database.
CREATE TABLE ipn_network_identity(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 network_id text NOT NULL CHECK(network_id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
 provisioned_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON ipn_network_identity FROM PUBLIC;
-- The offline recovery checkpoint hashes all base tables, including network identity.
GRANT SELECT ON ipn_network_identity TO ipn_recovery_reader;
CREATE FUNCTION ipn_network_id() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT network_id FROM public.ipn_network_identity WHERE singleton
$$;
REVOKE ALL ON FUNCTION ipn_network_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_network_id() TO ipn_app,ipn_gateway,ipn_authority,ipn_finality,ipn_witness,
 ipn_recovery_reader,ipn_maker,ipn_checker,ipn_emergency,ipn_security_monitor,ipn_security_auditor,ipn_risk_worker,ipn_risk_reader;

CREATE FUNCTION provision_network_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 LOCK TABLE public.participants,public.authenticated_requests,public.transfers,public.funding_instructions,
 public.core_finality_keys IN ACCESS EXCLUSIVE MODE;
 IF EXISTS(SELECT 1 FROM public.participants) OR EXISTS(SELECT 1 FROM public.authenticated_requests)
 OR EXISTS(SELECT 1 FROM public.transfers) OR EXISTS(SELECT 1 FROM public.funding_instructions)
 OR EXISTS(SELECT 1 FROM public.core_finality_keys)
 THEN RAISE EXCEPTION 'production identity requires a freshly migrated, empty network' USING ERRCODE='23514'; END IF;
 IF public.ipn_setting('branch_identity_attestation_required')<>1 THEN
 RAISE EXCEPTION 'production requires branch identity attestation' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION provision_network_guard() FROM PUBLIC;
CREATE TRIGGER ipn_network_provision BEFORE INSERT ON ipn_network_identity FOR EACH ROW EXECUTE FUNCTION provision_network_guard();
CREATE TRIGGER ipn_network_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON ipn_network_identity
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Even a direct gateway SQL call cannot insert a development fixture into a production inbox.
CREATE FUNCTION production_inbox_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.ipn_network_id() IS NOT NULL AND NEW.operation IN ('ipn.transfer','ipn.decision') THEN
 RAISE EXCEPTION 'development instruction forbidden on production network' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION production_inbox_guard() FROM PUBLIC;
CREATE TRIGGER production_inbox_guard BEFORE INSERT ON authenticated_requests
 FOR EACH ROW EXECUTE FUNCTION production_inbox_guard();

CREATE FUNCTION production_identity_policy_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.key='branch_identity_attestation_required' AND NEW.value<>1 AND public.ipn_network_id() IS NOT NULL THEN
 RAISE EXCEPTION 'production requires branch identity attestation' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION production_identity_policy_guard() FROM PUBLIC;
CREATE TRIGGER production_identity_policy_guard BEFORE INSERT OR UPDATE ON ipn_settings
 FOR EACH ROW EXECUTE FUNCTION production_identity_policy_guard();

CREATE OR REPLACE FUNCTION finality_evidence(tid uuid,kid text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT convert_to(CASE WHEN j.shard=0 THEN concat_ws(chr(10),CASE WHEN public.ipn_network_id() IS NULL THEN 'ELEPAY-IPN-CORE-LEDGER-FINALITY-DEVELOPMENT-V1' ELSE 'ELEPAY-IPN-CORE-LEDGER-FINALITY-PRODUCTION-V1:'||public.ipn_network_id() END,kid,t.id::text,
   t.sender,t.receiver,t.amount::text,'GHS','SETTLED_FINAL',j.shard_seq::text,encode(j.prev_hash,'hex'),
   encode(j.entry_hash,'hex'),t.payload_hash,to_char(t.decided_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
  ELSE concat_ws(chr(10),CASE WHEN public.ipn_network_id() IS NULL THEN 'ELEPAY-IPN-CORE-LEDGER-FINALITY-DEVELOPMENT-V2' ELSE 'ELEPAY-IPN-CORE-LEDGER-FINALITY-PRODUCTION-V2:'||public.ipn_network_id() END,kid,t.id::text,
   t.sender,t.receiver,t.amount::text,'GHS','SETTLED_FINAL',j.shard::text,j.shard_seq::text,encode(j.prev_hash,'hex'),
   encode(j.entry_hash,'hex'),t.payload_hash,to_char(t.decided_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) END,'UTF8')
 FROM public.transfers t JOIN public.journal j ON j.transfer=t.id
 WHERE t.id=tid AND t.state='SETTLED_FINAL' AND j.debit=t.sender AND j.credit=t.receiver AND j.amount=t.amount
$$;

CREATE OR REPLACE FUNCTION ipn_apply_funding(line text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE parts text[]; f text[]; iid uuid; who text; dir text; amt numeric; n integer; total numeric;
BEGIN
 parts:=string_to_array(line,'|');
 IF cardinality(parts)<>6 THEN RAISE EXCEPTION 'funding instruction must have 6 fields' USING ERRCODE='22023'; END IF;
 f:=string_to_array(convert_from(decode(parts[1],'base64'),'UTF8'),E'\n');
 IF cardinality(f)<>7 OR f[1] IS DISTINCT FROM (CASE WHEN public.ipn_network_id() IS NULL THEN 'ELEPAY-IPN-FUNDING-V1' ELSE 'ELEPAY-IPN-FUNDING-PRODUCTION-V2:'||public.ipn_network_id() END) OR f[4] NOT IN ('FUND','DEFUND') OR f[5]!~'^[0-9]{1,16}(\.[0-9]{1,4})?$'
 THEN RAISE EXCEPTION 'not a funding instruction' USING ERRCODE='22023'; END IF;
 iid:=f[2]::uuid; who:=f[3]; dir:=f[4]; amt:=f[5]::numeric;
 IF amt<=0 OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=who) THEN RAISE EXCEPTION 'invalid funding target' USING ERRCODE='22023'; END IF;
 PERFORM set_config('ipn.signed_funding','on',true);
 INSERT INTO public.funding_instructions(instruction_id,participant,direction,amount,encoded) VALUES(iid,who,dir,amt,line);
 IF NOT EXISTS(SELECT 1 FROM public.position_accounts WHERE participant=who) THEN
   IF dir='DEFUND' THEN RAISE EXCEPTION 'defund exceeds available liquidity' USING ERRCODE='P3403'; END IF;
   INSERT INTO public.positions(participant,opening,available) VALUES(who,0,0);
 END IF;
 PERFORM 1 FROM public.position_stripes WHERE participant=who ORDER BY stripe FOR NO KEY UPDATE;
 SELECT sum(available) INTO total FROM public.position_stripes WHERE participant=who;
 IF dir='DEFUND' AND total<amt THEN RAISE EXCEPTION 'defund exceeds available liquidity' USING ERRCODE='P3403'; END IF;
 UPDATE public.position_accounts SET opening=opening+CASE WHEN dir='FUND' THEN amt ELSE -amt END WHERE participant=who;
 PERFORM public.position_spread(who,0::smallint,0,CASE WHEN dir='FUND' THEN amt ELSE -amt END);
 PERFORM set_config('ipn.signed_funding','off',true);
 RETURN iid;
END $$;
REVOKE ALL ON FUNCTION ipn_apply_funding(text) FROM PUBLIC;
