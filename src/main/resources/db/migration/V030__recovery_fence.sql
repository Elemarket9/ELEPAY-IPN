-- A local database recovery fence. External primary fencing is still required.
CREATE TABLE recovery_state(
 singleton boolean PRIMARY KEY CHECK(singleton),epoch bigint NOT NULL CHECK(epoch>=0),recovering boolean NOT NULL
);
INSERT INTO recovery_state VALUES(true,0,false);
CREATE TABLE recovery_reviews(
 epoch bigint PRIMARY KEY,maker text NOT NULL,anchor text NOT NULL CHECK(anchor~'^[0-9a-f]{64}$'),
 head_seq bigint NOT NULL,head_hash bytea NOT NULL CHECK(octet_length(head_hash)=32),
 created_at timestamptz NOT NULL,expires_at timestamptz NOT NULL
);
CREATE TABLE recovery_approvals(
 epoch bigint PRIMARY KEY REFERENCES recovery_reviews(epoch),checker text NOT NULL,
 anchor text NOT NULL CHECK(anchor~'^[0-9a-f]{64}$'),approved_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER recovery_reviews_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON recovery_reviews
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER recovery_approvals_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON recovery_approvals
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON recovery_state,recovery_reviews,recovery_approvals FROM PUBLIC,ipn_app,ipn_gateway;

CREATE OR REPLACE FUNCTION gov_assert_open(a text,b text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $g$
DECLARE member_lock integer;
BEGIN
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 FOR member_lock IN SELECT DISTINCT hashtext(member) FROM unnest(ARRAY[a,b]) AS x(member) ORDER BY 1 LOOP
   PERFORM pg_advisory_xact_lock_shared(140015,member_lock);
 END LOOP;
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope='*')
 OR EXISTS(SELECT 1 FROM public.governance_controls WHERE paused AND scope IN ('*',a,b))
 THEN RAISE EXCEPTION 'financial operations suspended' USING ERRCODE='P1401'; END IF;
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


CREATE FUNCTION recovery_begin(why text) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE e bigint;
BEGIN
 -- gov_pause verifies emergency role and obtains exclusive global transaction gate.
 PERFORM public.gov_pause('*',why);
 UPDATE public.recovery_state SET epoch=epoch+1,recovering=true WHERE singleton RETURNING epoch INTO e;
 IF NOT FOUND THEN RAISE EXCEPTION 'missing recovery state' USING ERRCODE='P3001'; END IF;
 INSERT INTO public.governance_audit(action,actor,target,reason) VALUES('RECOVERY_BEGIN',session_user,'*',why);
 RETURN e;
END $$;
CREATE FUNCTION recovery_propose(e bigint,expected_anchor text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz; n bigint; h bytea;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_maker','MEMBER') OR pg_has_role(session_user,'ipn_checker','MEMBER')
 THEN RAISE EXCEPTION 'exclusive maker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(140014,1);
 IF expected_anchor IS NULL OR expected_anchor!~'^[0-9a-f]{64}$'
 OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND recovering AND epoch=e)
 OR NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope='*' AND paused)
 THEN RAISE EXCEPTION 'invalid recovery review' USING ERRCODE='P3001'; END IF;
 SELECT seq,hash INTO STRICT n,h FROM public.chain_head WHERE singleton;
 stamp:=clock_timestamp();
 INSERT INTO public.recovery_reviews VALUES(e,session_user,expected_anchor,n,h,stamp,stamp+interval '15 minutes');
 INSERT INTO public.governance_audit(action,actor,target,reason) VALUES('RECOVERY_REVIEW',session_user,'*',expected_anchor);
END $$;
CREATE FUNCTION recovery_approve(e bigint,expected_anchor text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE review public.recovery_reviews%ROWTYPE;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_checker','MEMBER') OR pg_has_role(session_user,'ipn_maker','MEMBER')
 THEN RAISE EXCEPTION 'exclusive checker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(140014,1);
 SELECT * INTO review FROM public.recovery_reviews WHERE epoch=e;
 IF NOT FOUND OR review.anchor IS DISTINCT FROM expected_anchor OR review.maker=session_user
 OR NOT pg_has_role(review.maker,'ipn_maker','MEMBER') OR pg_has_role(review.maker,'ipn_checker','MEMBER')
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
REVOKE ALL ON FUNCTION recovery_begin(text),recovery_propose(bigint,text),recovery_approve(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION recovery_begin(text) TO ipn_emergency;
GRANT EXECUTE ON FUNCTION recovery_propose(bigint,text) TO ipn_maker;
GRANT EXECUTE ON FUNCTION recovery_approve(bigint,text) TO ipn_checker;

-- Offline recovery reader can inspect sensitive data; never give this role to a gateway or online service.
CREATE ROLE ipn_recovery_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_recovery_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ipn_recovery_reader;
GRANT EXECUTE ON FUNCTION resolve_transaction_identity(text,text,text,text) TO ipn_recovery_reader;
