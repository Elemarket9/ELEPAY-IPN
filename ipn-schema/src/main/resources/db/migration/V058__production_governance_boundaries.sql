-- Exclusive, current human roles for every privileged operation; no direct grants to financial tables.
CREATE FUNCTION ipn_exclusive_named_role(login_name text,expected text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles u JOIN pg_catalog.pg_roles r ON r.rolname=expected
   WHERE u.rolname=login_name AND u.rolcanlogin AND NOT(u.rolsuper OR u.rolcreaterole OR u.rolcreatedb OR u.rolreplication OR u.rolbypassrls)
   AND pg_has_role(u.oid,r.oid,'MEMBER')
   AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles g
   WHERE g.rolname IN ('ipn_app','ipn_gateway','ipn_authority','ipn_finality','ipn_emergency','ipn_maker','ipn_checker',
     'ipn_security_monitor','ipn_security_auditor','ipn_risk_worker','ipn_risk_reader','ipn_recovery_reader','ipn_witness')
     AND g.rolname<>expected AND pg_has_role(u.oid,g.oid,'MEMBER')))
$$;
REVOKE ALL ON FUNCTION ipn_exclusive_named_role(text,text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION ipn_exclusive_service_role(expected text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT public.ipn_exclusive_named_role(session_user::text,expected)
$$;

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('governance_approval_seconds',900,'seconds',60,900,'Maximum lifetime of a new governance or recovery proposal; existing expiry is immutable.');

CREATE OR REPLACE FUNCTION gov_pause(target_scope text,why text) RETURNS bigint
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE rev bigint;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_emergency') THEN
 RAISE EXCEPTION 'emergency authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500 OR length(why)>500 OR target_scope IS NULL OR
 (target_scope<>'*' AND NOT EXISTS(SELECT 1 FROM public.participants WHERE id=target_scope))
 THEN RAISE EXCEPTION 'invalid pause' USING ERRCODE='22023'; END IF;
 IF target_scope='*' THEN PERFORM pg_advisory_xact_lock(140014,1);
 ELSE PERFORM pg_advisory_xact_lock_shared(140014,1);
      PERFORM pg_advisory_xact_lock(140015,hashtext(target_scope)); END IF;
 INSERT INTO public.governance_controls AS g VALUES(target_scope,true,1)
 ON CONFLICT(scope) DO UPDATE SET paused=true,revision=g.revision+1 RETURNING revision INTO rev;
 INSERT INTO public.governance_audit(action,actor,target,reason) VALUES('PAUSE',session_user,target_scope,why);
 RETURN rev;
END;
$g$;

CREATE OR REPLACE FUNCTION gov_propose(pid uuid,op text,target_scope text,kid text,kh text,
 starts timestamptz,ends timestamptz,why text) RETURNS text
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE rev bigint; stamp timestamptz; fingerprint text;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_maker') OR pg_has_role(session_user,'ipn_checker','MEMBER')
 THEN RAISE EXCEPTION 'exclusive maker authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF pid IS NULL OR op IS NULL OR target_scope IS NULL OR why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500
 THEN RAISE EXCEPTION 'invalid proposal' USING ERRCODE='22023'; END IF;
 IF op='RESUME' THEN
   IF kid IS NOT NULL OR kh IS NOT NULL OR starts IS NOT NULL OR ends IS NOT NULL
   THEN RAISE EXCEPTION 'unexpected resume fields' USING ERRCODE='22023'; END IF;
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   SELECT revision INTO rev FROM public.governance_controls WHERE scope=target_scope AND paused;
   IF NOT FOUND THEN RAISE EXCEPTION 'scope not suspended' USING ERRCODE='P1403'; END IF;
 ELSE RAISE EXCEPTION 'unsupported action' USING ERRCODE='22023'; END IF;
 stamp=clock_timestamp();
 fingerprint=encode(sha256(convert_to(jsonb_build_array('IPN-GOV-V1',pid,session_user::text,op,target_scope,kid,kh,
   extract(epoch FROM starts),extract(epoch FROM ends),rev,why,extract(epoch FROM stamp))::text,'UTF8')),'hex');
 INSERT INTO public.governance_proposals VALUES(pid,session_user,op,target_scope,kid,kh,starts,ends,rev,why,stamp,stamp+public.ipn_setting('governance_approval_seconds')*interval '1 second',fingerprint);
 INSERT INTO public.governance_audit(action,actor,target,proposal,reason) VALUES('PROPOSE_'||op,session_user,target_scope,pid,why);
 RETURN fingerprint;
END;
$g$;

CREATE OR REPLACE FUNCTION gov_review(pid uuid) RETURNS SETOF public.governance_proposals
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_checker') OR pg_has_role(session_user,'ipn_maker','MEMBER')
 THEN RAISE EXCEPTION 'checker authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT * FROM public.governance_proposals WHERE id=pid;
END;
$g$;

CREATE OR REPLACE FUNCTION gov_approve(pid uuid,expected_digest text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE p public.governance_proposals%ROWTYPE;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_checker') OR pg_has_role(session_user,'ipn_maker','MEMBER')
 THEN RAISE EXCEPTION 'exclusive checker authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT * INTO p FROM public.governance_proposals WHERE id=pid FOR UPDATE;
 IF NOT FOUND OR p.maker=session_user OR NOT public.ipn_exclusive_named_role(p.maker,'ipn_maker')
 OR pg_has_role(p.maker,'ipn_checker','MEMBER')
 THEN RAISE EXCEPTION 'invalid maker or proposal' USING ERRCODE='42501'; END IF;
 IF p.digest IS DISTINCT FROM expected_digest OR p.expires_at<=clock_timestamp()
 OR EXISTS(SELECT 1 FROM public.governance_approvals WHERE proposal=pid)
 THEN RAISE EXCEPTION 'stale, mismatched or consumed approval' USING ERRCODE='P1403'; END IF;
 IF p.action='RESUME' THEN
   IF p.target='*' THEN PERFORM pg_advisory_xact_lock(140014,1);
   ELSE PERFORM pg_advisory_xact_lock_shared(140014,1);
        PERFORM pg_advisory_xact_lock(140015,hashtext(p.target)); END IF;
   IF p.target='*' AND NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
   THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
   UPDATE public.governance_controls SET paused=false,revision=revision+1
   WHERE scope=p.target AND paused AND revision=p.expected_revision;
   IF NOT FOUND THEN RAISE EXCEPTION 'pause revision changed' USING ERRCODE='P1403'; END IF;
 END IF;
 IF p.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'expired approval' USING ERRCODE='P1403'; END IF;
 INSERT INTO public.governance_approvals(proposal,checker,digest) VALUES(pid,session_user,p.digest);
 INSERT INTO public.governance_audit(action,actor,target,proposal,reason) VALUES('APPLY_'||p.action,session_user,p.target,pid,p.reason);
END;
$g$;

CREATE OR REPLACE FUNCTION gov_revoke_participant_credentials(target_scope text,why text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE keys_changed integer; certs_changed integer;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_emergency') THEN
  RAISE EXCEPTION 'emergency authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF target_scope IS NULL OR why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500
 OR length(why)>500 OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=target_scope)
 THEN RAISE EXCEPTION 'invalid incident' USING ERRCODE='22023'; END IF;
 -- No global lock; serialize only on this participant and its own credential records.
 PERFORM 1 FROM public.participants WHERE id=target_scope FOR UPDATE;
 UPDATE public.participant_signing_keys SET revoked_at=clock_timestamp()
 WHERE participant=target_scope AND revoked_at IS NULL;
 GET DIAGNOSTICS keys_changed=ROW_COUNT;
 UPDATE public.participant_certificates SET revoked_at=clock_timestamp()
 WHERE participant=target_scope AND revoked_at IS NULL;
 GET DIAGNOSTICS certs_changed=ROW_COUNT;
 INSERT INTO public.governance_audit(action,actor,target,reason)
 VALUES('REVOKE_PARTICIPANT_CREDENTIALS',session_user,target_scope,why);
 RETURN keys_changed+certs_changed;
END;
$g$;

CREATE OR REPLACE FUNCTION gov_disable_gateway(target_scope text,why text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE changed integer;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_emergency') THEN
  RAISE EXCEPTION 'emergency authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF target_scope IS NULL OR why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500
 OR length(why)>500 OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=target_scope)
 THEN RAISE EXCEPTION 'invalid incident' USING ERRCODE='22023'; END IF;
 UPDATE public.gateway_principals SET disabled_at=clock_timestamp()
 WHERE participant=target_scope AND disabled_at IS NULL;
 GET DIAGNOSTICS changed=ROW_COUNT;
 INSERT INTO public.governance_audit(action,actor,target,reason)
 VALUES('DISABLE_GATEWAY',session_user,target_scope,why);
 RETURN changed;
END $$;

CREATE OR REPLACE FUNCTION gov_revoke_response_keys(actor text,why text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE changed integer;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_emergency') THEN
 RAISE EXCEPTION 'emergency authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500 OR length(why)>500
 OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid incident' USING ERRCODE='22023'; END IF;
 UPDATE public.gateway_response_keys SET revoked_at=clock_timestamp()
 WHERE participant=actor AND revoked_at IS NULL;
 GET DIAGNOSTICS changed=ROW_COUNT;
 INSERT INTO public.governance_audit(action,actor,target,reason)
 VALUES('REVOKE_RESPONSE_KEYS',session_user,actor,why);
 RETURN changed;
END $$;

CREATE OR REPLACE FUNCTION recovery_propose(e bigint,expected_anchor text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz; n bigint; h bytea;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_maker') OR pg_has_role(session_user,'ipn_checker','MEMBER')
 THEN RAISE EXCEPTION 'exclusive maker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(140014,1);
 IF expected_anchor IS NULL OR expected_anchor!~'^[0-9a-f]{64}$'
 OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND recovering AND epoch=e)
 OR NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope='*' AND paused)
 THEN RAISE EXCEPTION 'invalid recovery review' USING ERRCODE='P3001'; END IF;
 SELECT seq,hash INTO STRICT n,h FROM public.chain_head WHERE singleton;
 stamp:=clock_timestamp();
 INSERT INTO public.recovery_reviews VALUES(e,session_user,expected_anchor,n,h,stamp,stamp+public.ipn_setting('governance_approval_seconds')*interval '1 second');
 INSERT INTO public.governance_audit(action,actor,target,reason) VALUES('RECOVERY_REVIEW',session_user,'*',expected_anchor);
END $$;

CREATE OR REPLACE FUNCTION recovery_approve(e bigint,expected_anchor text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE review public.recovery_reviews%ROWTYPE;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_checker') OR pg_has_role(session_user,'ipn_maker','MEMBER')
 THEN RAISE EXCEPTION 'exclusive checker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(140014,1);
 SELECT * INTO review FROM public.recovery_reviews WHERE epoch=e;
 IF NOT FOUND OR review.anchor IS DISTINCT FROM expected_anchor OR review.maker=session_user
 OR NOT public.ipn_exclusive_named_role(review.maker,'ipn_maker') OR pg_has_role(review.maker,'ipn_checker','MEMBER')
 OR review.expires_at<=clock_timestamp()
 OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND recovering AND epoch=e)
 OR NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope='*' AND paused)
 OR NOT EXISTS(SELECT 1 FROM public.chain_head WHERE singleton AND seq=review.head_seq AND hash=review.head_hash)
 THEN RAISE EXCEPTION 'invalid or stale recovery approval' USING ERRCODE='P3001'; END IF;
 INSERT INTO public.recovery_approvals(epoch,checker,anchor) VALUES(e,session_user,expected_anchor);
 UPDATE public.recovery_state SET recovering=false WHERE singleton;
 -- Invalidate every earlier global resume proposal. A new normal maker/checker resume remains required.
 UPDATE public.governance_controls SET revision=revision+1 WHERE scope='*';
 INSERT INTO public.governance_audit(action,actor,target,reason) VALUES('RECOVERY_APPROVED',session_user,'*',expected_anchor);
END $$;

CREATE OR REPLACE FUNCTION security_monitor_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
 AND r.rolconnlimit BETWEEN 1 AND 8 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
 AND public.ipn_exclusive_service_role('ipn_security_monitor')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_finality','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
$$;

CREATE OR REPLACE FUNCTION security_auditor_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
 AND r.rolconnlimit BETWEEN 1 AND 8 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
 AND public.ipn_exclusive_service_role('ipn_security_auditor')
 AND NOT pg_has_role(session_user,'ipn_security_monitor','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_finality','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
$$;

CREATE OR REPLACE FUNCTION risk_authorized(want_worker boolean) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
 AND r.rolconnlimit BETWEEN 1 AND 8 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
 AND public.ipn_exclusive_service_role(CASE WHEN want_worker THEN 'ipn_risk_worker' ELSE 'ipn_risk_reader' END)
 AND NOT pg_has_role(session_user,CASE WHEN want_worker THEN 'ipn_risk_reader' ELSE 'ipn_risk_worker' END,'MEMBER')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_finality','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_security_monitor','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_security_auditor','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
$$;
