-- V102: dual-control governed fee tariff actions for operator dashboard and governance CLI.
--
-- Before: scheme fee tariffs (scheme_fee_fixed_ghs, scheme_fee_basis_points, scheme_fee_cap_ghs)
-- could only be changed by direct SQL as the database owner. Now:
--   - named operators (ipn_maker, ipn_checker, ipn_emergency) can read the active fee tariff and
--     its database-enforced bounds via scheme_fee_schedule().
--   - ipn_maker can propose a tariff change via gov_propose(..., 'SET_FEE', <key>, <value>, ...).
--   - an independent ipn_checker reviews the immutable proposal digest via gov_review() and
--     commits the change via gov_approve(), updating public.ipn_settings (which also appends to
--     ipn_settings_history, governance_approvals, and governance_audit).
-- Bounds are always read dynamically from public.ipn_settings; nothing is hard-coded.

ALTER TABLE governance_proposals DROP CONSTRAINT governance_proposals_action_check;
ALTER TABLE governance_proposals ADD CONSTRAINT governance_proposals_action_check
 CHECK(action IN ('RESUME','DEFAULT','EXIT','SET_FEE'));

CREATE OR REPLACE FUNCTION gov_propose(pid uuid,op text,target_scope text,kid text,kh text,
 starts timestamptz,ends timestamptz,why text) RETURNS text
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE rev bigint; stamp timestamptz; fingerprint text; fee_val numeric; s_min numeric; s_max numeric;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_maker') OR pg_has_role(session_user,'ipn_checker','MEMBER')
 THEN RAISE EXCEPTION 'exclusive maker authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF pid IS NULL OR op IS NULL OR target_scope IS NULL OR why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500
 THEN RAISE EXCEPTION 'invalid proposal' USING ERRCODE='22023'; END IF;
 IF kh IS NOT NULL OR starts IS NOT NULL OR ends IS NOT NULL
 THEN RAISE EXCEPTION 'unexpected proposal fields' USING ERRCODE='22023'; END IF;
 IF op<>'SET_FEE' AND kid IS NOT NULL
 THEN RAISE EXCEPTION 'unexpected proposal fields' USING ERRCODE='22023'; END IF;
 IF op='RESUME' THEN
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   IF EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=target_scope AND state='EXITED')
   THEN RAISE EXCEPTION 'participant has exited' USING ERRCODE='P1403'; END IF;
   SELECT revision INTO rev FROM public.governance_controls WHERE scope=target_scope AND paused;
   IF NOT FOUND THEN RAISE EXCEPTION 'scope not suspended' USING ERRCODE='P1403'; END IF;
 ELSIF op='DEFAULT' THEN
   IF NOT EXISTS(SELECT 1 FROM public.participants WHERE id=target_scope)
   THEN RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023'; END IF;
   IF EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=target_scope)
   THEN RAISE EXCEPTION 'participant already in default' USING ERRCODE='P1403'; END IF;
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   -- The emergency role suspends first; the default is bound to that exact suspension.
   SELECT revision INTO rev FROM public.governance_controls WHERE scope=target_scope AND paused;
   IF NOT FOUND THEN RAISE EXCEPTION 'suspend the participant before declaring default' USING ERRCODE='P1403'; END IF;
 ELSIF op='EXIT' THEN
   IF NOT EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=target_scope AND state='DEFAULTED')
   THEN RAISE EXCEPTION 'participant is not in default' USING ERRCODE='P1403'; END IF;
 ELSIF op='SET_FEE' THEN
   IF target_scope NOT IN ('scheme_fee_fixed_ghs','scheme_fee_basis_points','scheme_fee_cap_ghs')
   THEN RAISE EXCEPTION 'unsupported fee setting' USING ERRCODE='22023'; END IF;
   IF kid IS NULL OR kid !~ '^[0-9]{1,8}(\.[0-9]{1,4})?$'
   THEN RAISE EXCEPTION 'invalid fee value' USING ERRCODE='22023'; END IF;
   SELECT min_value,max_value INTO s_min,s_max FROM public.ipn_settings WHERE key=target_scope;
   IF NOT FOUND THEN RAISE EXCEPTION 'unknown fee setting' USING ERRCODE='22023'; END IF;
   fee_val:=kid::numeric;
   IF fee_val<s_min OR fee_val>s_max
   THEN RAISE EXCEPTION 'fee value outside governed bounds' USING ERRCODE='22023'; END IF;
 ELSE RAISE EXCEPTION 'unsupported action' USING ERRCODE='22023'; END IF;
 stamp=clock_timestamp();
 fingerprint=encode(sha256(convert_to(jsonb_build_array('IPN-GOV-V1',pid,session_user::text,op,target_scope,kid,kh,
   extract(epoch FROM starts),extract(epoch FROM ends),rev,why,extract(epoch FROM stamp))::text,'UTF8')),'hex');
 INSERT INTO public.governance_proposals VALUES(pid,session_user,op,target_scope,kid,kh,starts,ends,rev,why,stamp,stamp+public.ipn_setting('governance_approval_seconds')*interval '1 second',fingerprint);
 INSERT INTO public.governance_audit(action,actor,target,proposal,reason) VALUES('PROPOSE_'||op,session_user,target_scope,pid,why);
 RETURN fingerprint;
END;
$g$;

CREATE OR REPLACE FUNCTION gov_approve(pid uuid,expected_digest text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE p public.governance_proposals%ROWTYPE; rev bigint; fee_val numeric; s_min numeric; s_max numeric;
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
 IF p.action='SET_FEE' THEN
   PERFORM pg_advisory_xact_lock(140016,hashtext(p.target));
 ELSIF p.target='*' THEN
   PERFORM pg_advisory_xact_lock(140014,1);
 ELSE
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   -- Exclusive on the participant: every money writer for it has finished and none can start meanwhile.
   PERFORM pg_advisory_xact_lock(140015,hashtext(p.target));
 END IF;
 IF p.action='RESUME' THEN
   IF p.target='*' AND NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
   THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
   IF EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=p.target AND state='EXITED')
   THEN RAISE EXCEPTION 'participant has exited' USING ERRCODE='P1403'; END IF;
   UPDATE public.governance_controls SET paused=false,revision=revision+1
   WHERE scope=p.target AND paused AND revision=p.expected_revision;
   IF NOT FOUND THEN RAISE EXCEPTION 'pause revision changed' USING ERRCODE='P1403'; END IF;
 ELSIF p.action='DEFAULT' THEN
   IF NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope=p.target AND paused AND revision=p.expected_revision)
   THEN RAISE EXCEPTION 'pause revision changed' USING ERRCODE='P1403'; END IF;
   IF EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=p.target)
   THEN RAISE EXCEPTION 'participant already in default' USING ERRCODE='P1403'; END IF;
   INSERT INTO public.participant_lifecycle(participant,state,defaulted_by,defaulted_at,default_proposal)
   VALUES(p.target,'DEFAULTED',session_user,clock_timestamp(),pid);
 ELSIF p.action='EXIT' THEN
   IF NOT EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=p.target AND state='DEFAULTED')
   THEN RAISE EXCEPTION 'participant is not in default' USING ERRCODE='P1403'; END IF;
   IF EXISTS(SELECT 1 FROM public.transfers WHERE (sender=p.target OR receiver=p.target) AND state IN ('AWAITING','PENDING_INQUIRY'))
   THEN RAISE EXCEPTION 'payments still in flight' USING ERRCODE='P1406'; END IF;
   IF EXISTS(SELECT 1 FROM public.position_stripes WHERE participant=p.target AND (available<>0 OR reserved<>0))
   THEN RAISE EXCEPTION 'balance not yet returned through signed DEFUND' USING ERRCODE='P1406'; END IF;
   UPDATE public.participant_lifecycle SET state='EXITED',exited_by=session_user,exited_at=clock_timestamp(),exit_proposal=pid
   WHERE participant=p.target;
   UPDATE public.participants SET status='SUSPENDED' WHERE id=p.target;
   INSERT INTO public.governance_controls AS g VALUES(p.target,true,1)
   ON CONFLICT(scope) DO UPDATE SET paused=true,revision=g.revision+1;
 ELSIF p.action='SET_FEE' THEN
   IF p.target NOT IN ('scheme_fee_fixed_ghs','scheme_fee_basis_points','scheme_fee_cap_ghs')
   OR p.key_id IS NULL OR p.key_id !~ '^[0-9]{1,8}(\.[0-9]{1,4})?$'
   THEN RAISE EXCEPTION 'invalid fee proposal' USING ERRCODE='22023'; END IF;
   SELECT min_value,max_value INTO s_min,s_max FROM public.ipn_settings WHERE key=p.target FOR UPDATE;
   IF NOT FOUND THEN RAISE EXCEPTION 'unknown fee setting' USING ERRCODE='22023'; END IF;
   fee_val:=p.key_id::numeric;
   IF fee_val<s_min OR fee_val>s_max
   THEN RAISE EXCEPTION 'fee value outside governed bounds' USING ERRCODE='22023'; END IF;
   UPDATE public.ipn_settings SET value=fee_val WHERE key=p.target;
 END IF;
 IF p.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'expired approval' USING ERRCODE='P1403'; END IF;
 INSERT INTO public.governance_approvals(proposal,checker,digest) VALUES(pid,session_user,p.digest);
 INSERT INTO public.governance_audit(action,actor,target,proposal,reason) VALUES('APPLY_'||p.action,session_user,p.target,pid,p.reason);
END;
$g$;

-- Read-only view of the active scheme fee tariff and its database-enforced bounds.
CREATE OR REPLACE FUNCTION scheme_fee_schedule()
RETURNS TABLE(key text,value numeric,unit text,min_value numeric,max_value numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.scheme_operator_authorized() THEN RAISE EXCEPTION 'operator authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY
 SELECT s.key,s.value,s.unit,s.min_value,s.max_value
 FROM public.ipn_settings s
 WHERE s.key IN ('scheme_fee_fixed_ghs','scheme_fee_basis_points','scheme_fee_cap_ghs')
 ORDER BY s.key;
END $$;
REVOKE ALL ON FUNCTION scheme_fee_schedule() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION scheme_fee_schedule() TO ipn_maker,ipn_checker,ipn_emergency;
