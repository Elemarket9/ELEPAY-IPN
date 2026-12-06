-- Global freeze drains all financial writers; participant freeze drains only the affected scope.
-- Global shared gate first, then sorted participant lock keys. Hash collisions conservatively serialize.
CREATE OR REPLACE FUNCTION gov_assert_open(a text,b text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE member_lock integer;
BEGIN
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 FOR member_lock IN SELECT DISTINCT hashtext(member) FROM unnest(ARRAY[a,b]) AS x(member) ORDER BY 1 LOOP
   PERFORM pg_advisory_xact_lock_shared(140015,member_lock);
 END LOOP;
 IF NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope='*')
 OR EXISTS(SELECT 1 FROM public.governance_controls WHERE paused AND scope IN ('*',a,b))
 THEN RAISE EXCEPTION 'financial operations suspended' USING ERRCODE='P1401'; END IF;
END;
$g$;

CREATE OR REPLACE FUNCTION gov_pause(target_scope text,why text) RETURNS bigint
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE rev bigint;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_emergency','MEMBER') THEN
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

CREATE OR REPLACE FUNCTION gov_approve(pid uuid,expected_digest text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE p public.governance_proposals%ROWTYPE;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_checker','MEMBER') OR pg_has_role(session_user,'ipn_maker','MEMBER')
 THEN RAISE EXCEPTION 'exclusive checker authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT * INTO p FROM public.governance_proposals WHERE id=pid FOR UPDATE;
 IF NOT FOUND OR p.maker=session_user OR NOT pg_has_role(p.maker,'ipn_maker','MEMBER')
 OR pg_has_role(p.maker,'ipn_checker','MEMBER')
 THEN RAISE EXCEPTION 'invalid maker or proposal' USING ERRCODE='42501'; END IF;
 IF p.digest IS DISTINCT FROM expected_digest OR p.expires_at<=clock_timestamp()
 OR EXISTS(SELECT 1 FROM public.governance_approvals WHERE proposal=pid)
 THEN RAISE EXCEPTION 'stale, mismatched or consumed approval' USING ERRCODE='P1403'; END IF;
 IF p.action='RESUME' THEN
   IF p.target='*' THEN PERFORM pg_advisory_xact_lock(140014,1);
   ELSE PERFORM pg_advisory_xact_lock_shared(140014,1);
        PERFORM pg_advisory_xact_lock(140015,hashtext(p.target)); END IF;
   UPDATE public.governance_controls SET paused=false,revision=revision+1
   WHERE scope=p.target AND paused AND revision=p.expected_revision;
   IF NOT FOUND THEN RAISE EXCEPTION 'pause revision changed' USING ERRCODE='P1403'; END IF;
 END IF;
 IF p.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'expired approval' USING ERRCODE='P1403'; END IF;
 INSERT INTO public.governance_approvals(proposal,checker,digest) VALUES(pid,session_user,p.digest);
 INSERT INTO public.governance_audit(action,actor,target,proposal,reason) VALUES('APPLY_'||p.action,session_user,p.target,pid,p.reason);
END;
$g$;

-- Emergency credential revocation is deliberately separate from the monetary freeze:
-- commit the pause first, then revoke, avoiding inverted lock acquisition between the two mechanisms.
CREATE FUNCTION gov_revoke_participant_credentials(target_scope text,why text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE keys_changed integer; certs_changed integer;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_emergency','MEMBER') THEN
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
REVOKE ALL ON FUNCTION gov_revoke_participant_credentials(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gov_revoke_participant_credentials(text,text) TO ipn_emergency;
