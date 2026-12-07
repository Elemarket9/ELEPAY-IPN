-- V065: participant default and orderly exit (PFMI Principles 13 and 18).
--
-- Before: an emergency operator could pause a failing participant and revoke its credentials, but nothing recorded
-- that it had defaulted, an ordinary maker-checker resume could reopen it in full, and there was no way to take a
-- participant out of the scheme. Now both steps are maker-checker governance actions:
--
--   DEFAULT  the participant must already be suspended by the emergency role. Approval records the default.
--            From then on no new transfer may involve it and no new liquidity may be funded to it. A later
--            maker-checker RESUME of its scope only lets payments already in flight finish through the normal
--            signed decision path (wind-down); nothing is force-released or force-settled.
--   EXIT     allowed only once nothing is in flight to or from it and its balance has been returned in full
--            through settlement-agent-signed DEFUND instructions (V044). Approval suspends it permanently.
--
-- The money functions and the funds-authority path are unchanged; the refusals are triggers on the tables they
-- write, so they also hold for the owner.

CREATE TABLE participant_lifecycle(
 participant text PRIMARY KEY REFERENCES participants(id),
 state text NOT NULL CHECK(state IN ('DEFAULTED','EXITED')),
 defaulted_by text NOT NULL,
 defaulted_at timestamptz NOT NULL,
 default_proposal uuid NOT NULL REFERENCES governance_proposals(id),
 exited_by text,
 exited_at timestamptz,
 exit_proposal uuid REFERENCES governance_proposals(id),
 CHECK((state='DEFAULTED' AND exited_by IS NULL AND exited_at IS NULL AND exit_proposal IS NULL)
    OR (state='EXITED' AND exited_by IS NOT NULL AND exited_at IS NOT NULL AND exit_proposal IS NOT NULL))
);
REVOKE ALL ON participant_lifecycle FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON participant_lifecycle TO ipn_recovery_reader;   -- offline checkpoint covers every table

-- One way only: DEFAULTED may become EXITED; nothing else changes and nothing is removed.
CREATE FUNCTION participant_lifecycle_one_way() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF OLD.state<>'DEFAULTED' OR NEW.state<>'EXITED' OR NEW.participant<>OLD.participant
 OR NEW.defaulted_by<>OLD.defaulted_by OR NEW.defaulted_at<>OLD.defaulted_at OR NEW.default_proposal<>OLD.default_proposal
 THEN RAISE EXCEPTION 'participant lifecycle is one way' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION participant_lifecycle_one_way() FROM PUBLIC;
CREATE TRIGGER participant_lifecycle_one_way BEFORE UPDATE ON participant_lifecycle
 FOR EACH ROW EXECUTE FUNCTION participant_lifecycle_one_way();
CREATE TRIGGER participant_lifecycle_immutable BEFORE DELETE OR TRUNCATE ON participant_lifecycle
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- No new transfer to or from a defaulted or exited participant. P3404 is the existing "participant unavailable"
-- refusal, which the clearing store already reports as a definitive rejection.
CREATE FUNCTION participant_lifecycle_admission() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant IN (NEW.sender,NEW.receiver))
 THEN RAISE EXCEPTION 'participant in default or exited' USING ERRCODE='P3404'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION participant_lifecycle_admission() FROM PUBLIC;
CREATE TRIGGER ab_participant_lifecycle BEFORE INSERT ON transfers
 FOR EACH ROW EXECUTE FUNCTION participant_lifecycle_admission();

-- No new liquidity for a defaulted or exited participant; returning its balance (DEFUND) stays possible.
CREATE FUNCTION participant_lifecycle_funding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.direction='FUND' AND EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=NEW.participant)
 THEN RAISE EXCEPTION 'participant in default or exited' USING ERRCODE='P3404'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION participant_lifecycle_funding() FROM PUBLIC;
CREATE TRIGGER participant_lifecycle_funding BEFORE INSERT ON funding_instructions
 FOR EACH ROW EXECUTE FUNCTION participant_lifecycle_funding();

-- An exited participant stays suspended.
CREATE FUNCTION participant_exit_permanent() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.status IS DISTINCT FROM 'SUSPENDED'
 AND EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=OLD.id AND state='EXITED')
 THEN RAISE EXCEPTION 'exited participant stays suspended' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION participant_exit_permanent() FROM PUBLIC;
CREATE TRIGGER participant_exit_permanent BEFORE UPDATE OF status ON participants
 FOR EACH ROW EXECUTE FUNCTION participant_exit_permanent();

ALTER TABLE governance_proposals DROP CONSTRAINT governance_proposals_action_check;
ALTER TABLE governance_proposals ADD CONSTRAINT governance_proposals_action_check CHECK(action IN ('RESUME','DEFAULT','EXIT'));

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
 IF kid IS NOT NULL OR kh IS NOT NULL OR starts IS NOT NULL OR ends IS NOT NULL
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
DECLARE p public.governance_proposals%ROWTYPE; rev bigint;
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
 IF p.target='*' THEN PERFORM pg_advisory_xact_lock(140014,1);
 ELSE PERFORM pg_advisory_xact_lock_shared(140014,1);
      -- Exclusive on the participant: every money writer for it has finished and none can start meanwhile.
      PERFORM pg_advisory_xact_lock(140015,hashtext(p.target)); END IF;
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
 END IF;
 IF p.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'expired approval' USING ERRCODE='P1403'; END IF;
 INSERT INTO public.governance_approvals(proposal,checker,digest) VALUES(pid,session_user,p.digest);
 INSERT INTO public.governance_audit(action,actor,target,proposal,reason) VALUES('APPLY_'||p.action,session_user,p.target,pid,p.reason);
END;
$g$;

-- Read-only view for named operators and the recovery reader: who is in default or has left.
CREATE FUNCTION participant_lifecycle_status()
RETURNS TABLE(participant text,state text,defaulted_at timestamptz,exited_at timestamptz,in_flight bigint,balance numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT (public.ipn_exclusive_service_role('ipn_maker') OR public.ipn_exclusive_service_role('ipn_checker')
      OR public.ipn_exclusive_service_role('ipn_emergency'))
 THEN RAISE EXCEPTION 'operator authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT l.participant,l.state,l.defaulted_at,l.exited_at,
   (SELECT count(*) FROM public.transfers t WHERE (t.sender=l.participant OR t.receiver=l.participant) AND t.state IN ('AWAITING','PENDING_INQUIRY')),
   (SELECT coalesce(sum(s.available+s.reserved),0) FROM public.position_stripes s WHERE s.participant=l.participant)
 FROM public.participant_lifecycle l ORDER BY l.participant;
END $$;
REVOKE ALL ON FUNCTION participant_lifecycle_status() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION participant_lifecycle_status() TO ipn_maker,ipn_checker,ipn_emergency;
