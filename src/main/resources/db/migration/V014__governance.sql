-- Security administrator provisions NOLOGIN groups before migration.
CREATE TABLE governance_controls (
 scope text PRIMARY KEY, paused boolean NOT NULL, revision bigint NOT NULL CHECK(revision>=0)
);
INSERT INTO governance_controls VALUES ('*',false,0);
CREATE TABLE governance_proposals (
 id uuid PRIMARY KEY, maker text NOT NULL,
 action text NOT NULL CHECK(action IN ('RESUME','MAC_PROVISION','MAC_REVOKE')),
 target text NOT NULL, key_id text, handle text,
 valid_from timestamptz, valid_until timestamptz, expected_revision bigint,
 reason text NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
 created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$')
);
CREATE TABLE governance_approvals (
 proposal uuid PRIMARY KEY REFERENCES governance_proposals(id),
 checker text NOT NULL, digest text NOT NULL,
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE governance_audit (
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 action text NOT NULL, actor text NOT NULL, target text NOT NULL,
 proposal uuid REFERENCES governance_proposals(id), reason text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER gov_proposals_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON governance_proposals
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER gov_approvals_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON governance_approvals
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER gov_audit_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON governance_audit
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON governance_controls,governance_proposals,governance_approvals,governance_audit FROM PUBLIC,ipn_app;
CREATE FUNCTION gov_read_committed() RETURNS void LANGUAGE plpgsql AS $g$
BEGIN
 IF current_setting('transaction_isolation')<>'read committed'
 THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='P1402'; END IF;
END;
$g$;
-- All financial writers retain the shared gate until commit.
CREATE FUNCTION gov_assert_open(a text,b text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
BEGIN
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope='*')
 OR EXISTS(SELECT 1 FROM public.governance_controls WHERE paused AND scope IN ('*',a,b))
 THEN RAISE EXCEPTION 'financial operations suspended' USING ERRCODE='P1401'; END IF;
END;
$g$;
CREATE FUNCTION gov_guard_money() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $g$
BEGIN
 IF TG_TABLE_NAME='positions' THEN PERFORM public.gov_assert_open(NEW.participant,NEW.participant);
 ELSIF TG_TABLE_NAME='journal' THEN PERFORM public.gov_assert_open(NEW.debit,NEW.credit);
 ELSIF TG_OP='INSERT' THEN PERFORM public.gov_assert_open(NEW.sender,NEW.receiver);
 ELSIF NEW.state IS DISTINCT FROM OLD.state AND NEW.state IN ('SETTLED_FINAL','REJECTED')
 THEN PERFORM public.gov_assert_open(NEW.sender,NEW.receiver); END IF;
 RETURN NEW;
END;
$g$;
CREATE TRIGGER aa_governance_transfer BEFORE INSERT OR UPDATE OF state ON transfers
 FOR EACH ROW EXECUTE FUNCTION gov_guard_money();
CREATE TRIGGER aa_governance_position BEFORE UPDATE ON positions FOR EACH ROW EXECUTE FUNCTION gov_guard_money();
CREATE TRIGGER aa_governance_journal BEFORE INSERT ON journal FOR EACH ROW EXECUTE FUNCTION gov_guard_money();
CREATE FUNCTION gov_pause(target_scope text,why text) RETURNS bigint
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE rev bigint;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_emergency','MEMBER') THEN
 RAISE EXCEPTION 'emergency authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500 OR length(why)>500 OR target_scope IS NULL OR
 (target_scope<>'*' AND NOT EXISTS(SELECT 1 FROM public.participants WHERE id=target_scope))
 THEN RAISE EXCEPTION 'invalid pause' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(140014,1);
 INSERT INTO public.governance_controls AS g VALUES(target_scope,true,1)
 ON CONFLICT(scope) DO UPDATE SET paused=true,revision=g.revision+1 RETURNING revision INTO rev;
 INSERT INTO public.governance_audit(action,actor,target,reason) VALUES('PAUSE',session_user,target_scope,why);
 RETURN rev;
END;
$g$;
CREATE FUNCTION gov_propose(pid uuid,op text,target_scope text,kid text,kh text,
 starts timestamptz,ends timestamptz,why text) RETURNS text
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE rev bigint; stamp timestamptz; fingerprint text;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_maker','MEMBER') OR pg_has_role(session_user,'ipn_checker','MEMBER')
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
 ELSIF op IN ('MAC_PROVISION','MAC_REVOKE') THEN
   IF NOT EXISTS(SELECT 1 FROM public.participants WHERE id=target_scope)
   OR kid IS NULL OR kid !~ '^[A-Za-z0-9_-]{1,64}$' OR kh IS NULL OR kh !~ '^[A-Za-z0-9_.:-]{1,128}$'
   THEN RAISE EXCEPTION 'invalid key reference' USING ERRCODE='22023'; END IF;
   IF (op='MAC_PROVISION' AND (starts IS NULL OR ends IS NULL OR starts>=ends OR ends<=clock_timestamp()))
   OR (op='MAC_REVOKE' AND (starts IS NOT NULL OR ends IS NOT NULL))
   THEN RAISE EXCEPTION 'invalid key validity' USING ERRCODE='22023'; END IF;
 ELSE RAISE EXCEPTION 'unsupported action' USING ERRCODE='22023'; END IF;
 stamp=clock_timestamp();
 fingerprint=encode(sha256(convert_to(jsonb_build_array('IPN-GOV-V1',pid,session_user::text,op,target_scope,kid,kh,
   extract(epoch FROM starts),extract(epoch FROM ends),rev,why,extract(epoch FROM stamp))::text,'UTF8')),'hex');
 INSERT INTO public.governance_proposals VALUES(pid,session_user,op,target_scope,kid,kh,starts,ends,rev,why,stamp,stamp+interval '15 minutes',fingerprint);
 INSERT INTO public.governance_audit(action,actor,target,proposal,reason) VALUES('PROPOSE_'||op,session_user,target_scope,pid,why);
 RETURN fingerprint;
END;
$g$;
CREATE FUNCTION gov_approve(pid uuid,expected_digest text) RETURNS void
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
   PERFORM pg_advisory_xact_lock(140014,1);
   UPDATE public.governance_controls SET paused=false,revision=revision+1
   WHERE scope=p.target AND paused AND revision=p.expected_revision;
   IF NOT FOUND THEN RAISE EXCEPTION 'pause revision changed' USING ERRCODE='P1403'; END IF;
 ELSIF p.action='MAC_PROVISION' THEN
   IF p.valid_until<=clock_timestamp() THEN RAISE EXCEPTION 'key expired' USING ERRCODE='P1403'; END IF;
   INSERT INTO public.iso8583_mac_keys(participant,key_id,handle,valid_from,valid_until)
   VALUES(p.target,p.key_id,p.handle,p.valid_from,p.valid_until);
 ELSIF p.action='MAC_REVOKE' THEN
   UPDATE public.iso8583_mac_keys SET revoked_at=clock_timestamp()
   WHERE participant=p.target AND key_id=p.key_id AND handle=p.handle AND revoked_at IS NULL;
   IF NOT FOUND THEN RAISE EXCEPTION 'key reference changed or revoked' USING ERRCODE='P1403'; END IF;
 END IF;
 IF p.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'expired approval' USING ERRCODE='P1403'; END IF;
 INSERT INTO public.governance_approvals(proposal,checker,digest) VALUES(pid,session_user,p.digest);
 INSERT INTO public.governance_audit(action,actor,target,proposal,reason) VALUES('APPLY_'||p.action,session_user,p.target,pid,p.reason);
END;
$g$;
CREATE FUNCTION gov_review(pid uuid) RETURNS SETOF public.governance_proposals
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
BEGIN
 IF NOT pg_has_role(session_user,'ipn_checker','MEMBER') OR pg_has_role(session_user,'ipn_maker','MEMBER')
 THEN RAISE EXCEPTION 'checker authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT * FROM public.governance_proposals WHERE id=pid;
END;
$g$;
REVOKE ALL ON FUNCTION gov_read_committed(),gov_assert_open(text,text),gov_guard_money(),
 gov_pause(text,text),gov_propose(uuid,text,text,text,text,timestamptz,timestamptz,text),
 gov_approve(uuid,text),gov_review(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gov_assert_open(text,text) TO ipn_app;
GRANT USAGE ON SCHEMA public TO ipn_maker,ipn_checker,ipn_emergency;
GRANT EXECUTE ON FUNCTION gov_pause(text,text) TO ipn_emergency;
GRANT EXECUTE ON FUNCTION gov_propose(uuid,text,text,text,text,timestamptz,timestamptz,text) TO ipn_maker;
GRANT EXECUTE ON FUNCTION gov_approve(uuid,text),gov_review(uuid) TO ipn_checker;
