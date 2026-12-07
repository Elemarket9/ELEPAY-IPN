-- Durable lifecycle milestones written in the same transaction as their source records.
CREATE ROLE ipn_claim_webhook NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_claim_webhook;
GRANT EXECUTE ON FUNCTION ipn_network_id() TO ipn_claim_webhook;
CREATE OR REPLACE FUNCTION ipn_exclusive_service_role(expected text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=expected
   AND pg_has_role(session_user,r.oid,'MEMBER'))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r
   WHERE r.rolname IN ('ipn_app','ipn_gateway','ipn_authority','ipn_finality','ipn_emergency',
    'ipn_maker','ipn_checker','ipn_security_monitor','ipn_security_auditor','ipn_risk_worker',
    'ipn_risk_reader','ipn_recovery_reader','ipn_witness','ipn_claim_intake','ipn_claim_webhook')
   AND r.rolname<>expected AND pg_has_role(session_user,r.oid,'MEMBER'))
$$;
REVOKE ALL ON FUNCTION ipn_exclusive_service_role(text) FROM PUBLIC;



CREATE TABLE claim_webhook_principals(
 login name PRIMARY KEY,platform text NOT NULL CHECK(platform ~ '^[A-Z0-9][A-Z0-9-]{0,31}$'),
 sponsor text NOT NULL REFERENCES participants(id),key_id text NOT NULL CHECK(key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 ml_dsa bytea NOT NULL CHECK(octet_length(ml_dsa) BETWEEN 1900 AND 2200),
 ecdsa bytea NOT NULL CHECK(octet_length(ecdsa) BETWEEN 80 AND 160),
 valid_from timestamptz NOT NULL,valid_until timestamptz NOT NULL CHECK(valid_until>valid_from),
 disabled_at timestamptz
);
CREATE FUNCTION claim_webhook_principal_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF (NEW.login,NEW.platform,NEW.sponsor,NEW.key_id,NEW.ml_dsa,NEW.ecdsa,NEW.valid_from,NEW.valid_until)
 IS DISTINCT FROM (OLD.login,OLD.platform,OLD.sponsor,OLD.key_id,OLD.ml_dsa,OLD.ecdsa,OLD.valid_from,OLD.valid_until)
 OR (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS DISTINCT FROM OLD.disabled_at)
 THEN RAISE EXCEPTION 'webhook principal immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_webhook_principal_identity() FROM PUBLIC;
CREATE TRIGGER claim_webhook_principal_identity BEFORE UPDATE ON claim_webhook_principals FOR EACH ROW EXECUTE FUNCTION claim_webhook_principal_identity();
CREATE TRIGGER claim_webhook_principal_no_delete BEFORE DELETE OR TRUNCATE ON claim_webhook_principals FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TABLE claim_webhook_events(
 event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 platform text NOT NULL,sponsor text NOT NULL,claim_id uuid NOT NULL REFERENCES id_claim_intents(claim_id),
 platform_reference uuid NOT NULL,amount numeric(20,4) NOT NULL CHECK(amount>0),
 kind text NOT NULL CHECK(kind IN ('CLAIM_CREATED','FX_BOUND','FX_EXECUTION_ATTESTED','FUNDING_AUTHORIZED','RESERVED',
 'EXPIRED','REDEMPTION_AUTHORIZED','INTERBANK_PENDING','PENDING_INQUIRY','INTERBANK_SETTLED','REJECTED',
 'BENEFICIARY_CREDIT_ATTESTED','LOCAL_PENDING','LOCAL_CREDIT_ATTESTED','LOCAL_COMPLETED')),
 source_id uuid NOT NULL,occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(claim_id,kind,source_id)
);
CREATE INDEX claim_webhook_tenant_events ON claim_webhook_events(platform,sponsor,occurred_at,event_id);
CREATE TABLE claim_webhook_delivery(
 event_id uuid PRIMARY KEY REFERENCES claim_webhook_events(event_id),
 attempts bigint NOT NULL CHECK(attempts>0),
 lease_token uuid NOT NULL,lease_until timestamptz NOT NULL,
 next_at timestamptz NOT NULL,acknowledged_at timestamptz,
 CHECK(acknowledged_at IS NULL OR acknowledged_at<=lease_until)
);
REVOKE ALL ON claim_webhook_principals,claim_webhook_events,claim_webhook_delivery FROM PUBLIC,ipn_app,ipn_gateway,ipn_authority,ipn_claim_intake,ipn_claim_webhook;
GRANT SELECT ON claim_webhook_principals,claim_webhook_events,claim_webhook_delivery TO ipn_recovery_reader;
CREATE TRIGGER claim_webhook_events_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON claim_webhook_events FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER claim_webhook_delivery_no_delete BEFORE DELETE OR TRUNCATE ON claim_webhook_delivery FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION claim_webhook_capture() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cid uuid;sid uuid;event_kind text;
BEGIN
 IF TG_TABLE_NAME='transfers' THEN
  IF TG_OP='UPDATE' THEN IF OLD.state=NEW.state THEN RETURN NEW; END IF; END IF;
  SELECT x.claim_id INTO cid FROM public.id_claim_conversions x WHERE x.attempt_id=NEW.id;
  IF NOT FOUND THEN RETURN NEW; END IF;
  sid:=NEW.id;
  event_kind:=CASE NEW.state WHEN 'AWAITING' THEN 'INTERBANK_PENDING' WHEN 'PENDING_INQUIRY' THEN 'PENDING_INQUIRY'
    WHEN 'SETTLED_FINAL' THEN 'INTERBANK_SETTLED' WHEN 'REJECTED' THEN 'REJECTED' END;
 ELSE
  cid:=NEW.claim_id;sid:=cid;event_kind:=TG_ARGV[0];
  IF TG_TABLE_NAME='id_claim_redemption_authorizations' THEN sid:=NEW.attempt_id; END IF;
 END IF;
 INSERT INTO public.claim_webhook_events(platform,sponsor,claim_id,platform_reference,amount,kind,source_id)
 SELECT i.platform,i.sponsor,i.claim_id,i.platform_reference,i.amount,event_kind,sid
 FROM public.id_claim_intents i WHERE i.claim_id=cid
 ON CONFLICT(claim_id,kind,source_id) DO NOTHING;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_webhook_capture() FROM PUBLIC;
CREATE TRIGGER claim_event_created AFTER INSERT ON id_claim_intents FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('CLAIM_CREATED');
CREATE TRIGGER claim_event_fx_bound AFTER INSERT ON claim_fx_bindings FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('FX_BOUND');
CREATE TRIGGER claim_event_fx_executed AFTER INSERT ON claim_fx_execution_receipts FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('FX_EXECUTION_ATTESTED');
CREATE TRIGGER claim_event_funded AFTER INSERT ON id_claim_funding_authorizations FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('FUNDING_AUTHORIZED');
CREATE TRIGGER claim_event_reserved AFTER INSERT ON id_claim_holds FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('RESERVED');
CREATE TRIGGER claim_event_expired AFTER INSERT ON id_claim_expirations FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('EXPIRED');
CREATE TRIGGER claim_event_redemption AFTER INSERT ON id_claim_redemption_authorizations FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('REDEMPTION_AUTHORIZED');
CREATE TRIGGER claim_event_transfer AFTER INSERT OR UPDATE OF state ON transfers FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture();
CREATE TRIGGER claim_event_credit AFTER INSERT ON id_claim_credit_receipts FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('BENEFICIARY_CREDIT_ATTESTED');
CREATE TRIGGER claim_event_local_dispatch AFTER INSERT ON id_claim_local_dispatch FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('LOCAL_PENDING');
CREATE TRIGGER claim_event_local_credit AFTER INSERT ON id_claim_local_receipts FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('LOCAL_CREDIT_ATTESTED');
CREATE TRIGGER claim_event_local_release AFTER INSERT ON id_claim_local_releases FOR EACH ROW EXECUTE FUNCTION claim_webhook_capture('LOCAL_COMPLETED');

CREATE FUNCTION claim_webhook_scope() RETURNS public.claim_webhook_principals
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE p public.claim_webhook_principals%ROWTYPE;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_claim_webhook')
 OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin AND r.rolconnlimit BETWEEN 1 AND 8
 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
 OR has_schema_privilege(session_user,'public','CREATE')
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
 AND c.relkind IN ('r','p','v','m','f') AND (pg_has_role(session_user,c.relowner,'MEMBER')
 OR has_table_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
 OR has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
 THEN RAISE EXCEPTION 'exclusive webhook login required' USING ERRCODE='42501'; END IF;
 SELECT * INTO p FROM public.claim_webhook_principals WHERE login=session_user AND disabled_at IS NULL
 AND clock_timestamp()>=valid_from AND clock_timestamp()<valid_until FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'webhook principal unavailable' USING ERRCODE='42501'; END IF;
 RETURN p;
END $$;
REVOKE ALL ON FUNCTION claim_webhook_scope() FROM PUBLIC;

-- Lease one event, not a cursor. A crash or ambiguous response may deliver it again; never skip it.
CREATE FUNCTION claim_webhook_lease(lease_seconds integer)
RETURNS TABLE(event_id uuid,platform text,sponsor text,claim_id uuid,platform_reference uuid,amount numeric,kind text,
 occurred_at timestamptz,lease_token uuid,attempts bigint,checked_at timestamptz,lease_until timestamptz,key_id text,
 ml_dsa bytea,ecdsa bytea,key_until timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope public.claim_webhook_principals%ROWTYPE;chosen uuid;token uuid;stamp timestamptz;until_at timestamptz;
BEGIN
 scope:=public.claim_webhook_scope();
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 IF lease_seconds IS NULL OR lease_seconds NOT BETWEEN 10 AND 300 THEN RAISE EXCEPTION 'invalid lease duration' USING ERRCODE='22023'; END IF;
 stamp:=clock_timestamp();until_at:=least(stamp+lease_seconds*interval '1 second',scope.valid_until);
 IF until_at<=stamp THEN RETURN; END IF;
 SELECT e.event_id INTO chosen FROM public.claim_webhook_events e LEFT JOIN public.claim_webhook_delivery d ON d.event_id=e.event_id
 WHERE e.platform=scope.platform AND e.sponsor=scope.sponsor AND d.acknowledged_at IS NULL
 AND (d.event_id IS NULL OR (d.lease_until<=stamp AND d.next_at<=stamp))
 ORDER BY e.occurred_at,e.event_id LIMIT 1 FOR UPDATE OF e SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 token:=gen_random_uuid();
 INSERT INTO public.claim_webhook_delivery(event_id,attempts,lease_token,lease_until,next_at)
 VALUES(chosen,1,token,until_at,until_at)
 ON CONFLICT ON CONSTRAINT claim_webhook_delivery_pkey DO UPDATE SET attempts=public.claim_webhook_delivery.attempts+1,
 lease_token=token,lease_until=until_at,next_at=until_at
 WHERE public.claim_webhook_delivery.acknowledged_at IS NULL AND public.claim_webhook_delivery.lease_until<=stamp AND public.claim_webhook_delivery.next_at<=stamp;
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT e.event_id,e.platform,e.sponsor,e.claim_id,e.platform_reference,e.amount,e.kind,e.occurred_at,
 d.lease_token,d.attempts,stamp,d.lease_until,scope.key_id,scope.ml_dsa,scope.ecdsa,scope.valid_until
 FROM public.claim_webhook_events e JOIN public.claim_webhook_delivery d ON d.event_id=e.event_id WHERE e.event_id=chosen;
END $$;
REVOKE ALL ON FUNCTION claim_webhook_lease(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_webhook_lease(integer) TO ipn_claim_webhook;

CREATE FUNCTION claim_webhook_finish(eid uuid,token uuid,success boolean,retry_seconds integer) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope public.claim_webhook_principals%ROWTYPE;stamp timestamptz;
BEGIN
 scope:=public.claim_webhook_scope();
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 IF success IS NULL OR retry_seconds IS NULL OR retry_seconds NOT BETWEEN 1 AND 3600
 THEN RAISE EXCEPTION 'invalid delivery result' USING ERRCODE='22023'; END IF;
 stamp:=clock_timestamp();
 UPDATE public.claim_webhook_delivery d SET acknowledged_at=CASE WHEN success THEN stamp ELSE NULL END,
 next_at=CASE WHEN success THEN stamp ELSE stamp+retry_seconds*interval '1 second' END,
 lease_until=CASE WHEN success THEN d.lease_until ELSE stamp END
 FROM public.claim_webhook_events e WHERE e.event_id=eid AND e.platform=scope.platform AND e.sponsor=scope.sponsor
 AND d.event_id=e.event_id AND d.lease_token=token AND d.acknowledged_at IS NULL AND d.lease_until>stamp;
 RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION claim_webhook_finish(uuid,uuid,boolean,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_webhook_finish(uuid,uuid,boolean,integer) TO ipn_claim_webhook;
