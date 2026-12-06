-- Shadow-only transaction intelligence. No risk role can reserve, settle, freeze or resume.
CREATE ROLE ipn_risk_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE ipn_risk_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_risk_worker,ipn_risk_reader;
CREATE TABLE risk_policy_v1(
 participant text PRIMARY KEY REFERENCES participants(id),
 large_amount numeric(20,4) NOT NULL DEFAULT 5000 CHECK(large_amount>0),
 burst_count integer NOT NULL DEFAULT 50 CHECK(burst_count BETWEEN 2 AND 1000),
 repeat_count integer NOT NULL DEFAULT 20 CHECK(repeat_count BETWEEN 2 AND 1000),
 fanout_count integer NOT NULL DEFAULT 10 CHECK(fanout_count BETWEEN 2 AND 1000),
 minimum_available numeric(20,4) NOT NULL DEFAULT 0 CHECK(minimum_available>=0),
 reserved_percent integer NOT NULL DEFAULT 80 CHECK(reserved_percent BETWEEN 1 AND 100)
);
CREATE TABLE risk_cursor_v1(participant text PRIMARY KEY REFERENCES participants(id),last_sequence bigint NOT NULL CHECK(last_sequence>=0));
CREATE TABLE risk_assessments_v1(
 participant text NOT NULL,sequence bigint NOT NULL,transfer uuid NOT NULL REFERENCES transfers(id),
 evaluated_at timestamptz NOT NULL DEFAULT clock_timestamp(),score integer NOT NULL CHECK(score BETWEEN 0 AND 100),
 reasons text[] NOT NULL,features jsonb NOT NULL,policy jsonb NOT NULL,
 PRIMARY KEY(participant,sequence),UNIQUE(transfer),
 FOREIGN KEY(participant,sequence) REFERENCES participant_event(recipient,sequence)
);
CREATE TRIGGER risk_assessment_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON risk_assessments_v1
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON risk_policy_v1,risk_cursor_v1,risk_assessments_v1 FROM PUBLIC,ipn_app,ipn_gateway,ipn_risk_worker,ipn_risk_reader;
CREATE INDEX risk_outgoing_history ON participant_event(recipient,emitted_at,sequence)
 WHERE kind='TRANSFER_RESERVED' AND recipient=sender;
CREATE INDEX risk_outgoing_sequence ON participant_event(recipient,sequence)
 WHERE kind='TRANSFER_RESERVED' AND recipient=sender;

CREATE FUNCTION risk_authorized(want_worker boolean) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
 AND r.rolconnlimit BETWEEN 1 AND 8 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
 AND pg_has_role(session_user,CASE WHEN want_worker THEN 'ipn_risk_worker' ELSE 'ipn_risk_reader' END,'MEMBER')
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
CREATE FUNCTION risk_members() RETURNS TABLE(participant text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.risk_authorized(true) THEN RAISE EXCEPTION 'risk worker required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT p.id FROM public.participants p ORDER BY p.id;
END $$;

-- Assess each committed outgoing reservation exactly once. Features use event-time history;
-- liquidity is a current observation (explicitly timestamped), not reconstructed historical balance.
CREATE FUNCTION risk_evaluate(actor text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE p public.risk_policy_v1%ROWTYPE; ev public.participant_event%ROWTYPE;
 cursor_seq bigint; recent_n integer; prior_n integer; repeat_n integer; fanout_n integer; sample_n integer;
 graph_n integer; reciprocal boolean; triangle boolean; avail numeric; held numeric; observed timestamptz;
 points integer:=0; why text[]:=ARRAY[]::text[]; cfg jsonb; feat jsonb;
BEGIN
 IF NOT public.risk_authorized(true) THEN RAISE EXCEPTION 'risk worker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023'; END IF;
 -- Only the risk worker's per-member cursor is locked. No locks on monetary positions.
 INSERT INTO public.risk_cursor_v1 VALUES(actor,0) ON CONFLICT DO NOTHING;
 SELECT last_sequence INTO STRICT cursor_seq FROM public.risk_cursor_v1 WHERE participant=actor FOR UPDATE;
 SELECT * INTO ev FROM public.participant_event e WHERE e.recipient=actor AND e.sender=actor
 AND e.kind='TRANSFER_RESERVED' AND e.sequence>cursor_seq ORDER BY e.sequence LIMIT 1;
 IF NOT FOUND THEN RETURN -1; END IF;
 SELECT * INTO p FROM public.risk_policy_v1 WHERE participant=actor;
 IF NOT FOUND THEN
 p.participant:=actor;p.large_amount:=5000;p.burst_count:=50;p.repeat_count:=20;p.fanout_count:=10;
 p.minimum_available:=0;p.reserved_percent:=80;
 END IF;
 cfg:=to_jsonb(p);
 WITH sample AS MATERIALIZED (
 SELECT e.receiver,e.emitted_at FROM public.participant_event e
 WHERE e.recipient=actor AND e.sender=actor AND e.kind='TRANSFER_RESERVED'
 AND e.sequence<=ev.sequence AND e.emitted_at BETWEEN ev.emitted_at-interval '11 minutes' AND ev.emitted_at
 ORDER BY e.emitted_at DESC,e.sequence DESC LIMIT 1001
 )
 SELECT count(*)::integer,count(*) FILTER(WHERE emitted_at>ev.emitted_at-interval '1 minute')::integer,
 count(*) FILTER(WHERE emitted_at<=ev.emitted_at-interval '1 minute')::integer,
 count(*) FILTER(WHERE receiver=ev.receiver AND emitted_at>ev.emitted_at-interval '1 minute')::integer,
 count(DISTINCT receiver) FILTER(WHERE emitted_at>ev.emitted_at-interval '1 minute')::integer
 INTO sample_n,recent_n,prior_n,repeat_n,fanout_n FROM sample;
 -- Bounded graph sample; positive edges are evidence, missing edges never prove absence.
 WITH recent_journal AS MATERIALIZED (
 SELECT j.debit,j.credit,j.transfer FROM public.journal j ORDER BY j.seq DESC LIMIT 2001
 ), edges AS MATERIALIZED (
 SELECT DISTINCT j.debit,j.credit FROM recent_journal j JOIN public.transfers t ON t.id=j.transfer
 WHERE t.state='SETTLED_FINAL' AND t.decided_at BETWEEN ev.emitted_at-interval '15 minutes' AND ev.emitted_at
 )
 SELECT (SELECT count(*)::integer FROM recent_journal),
 EXISTS(SELECT 1 FROM edges e WHERE e.debit=ev.receiver AND e.credit=actor),
 EXISTS(SELECT 1 FROM edges x JOIN edges y ON x.credit=y.debit
 WHERE x.debit=ev.receiver AND y.credit=actor AND x.credit NOT IN(actor,ev.receiver))
 INTO graph_n,reciprocal,triangle;
 SELECT available,reserved INTO STRICT avail,held FROM public.positions WHERE participant=actor;
 observed:=clock_timestamp();
 IF ev.amount>=p.large_amount THEN points:=points+25;why:=array_append(why,'LARGE_AMOUNT'); END IF;
 IF recent_n>=p.burst_count THEN points:=points+20;why:=array_append(why,'VELOCITY_BURST'); END IF;
 -- Prior ten-minute mean; require a non-sparse and unsaturated baseline.
 IF sample_n<1001 AND prior_n>=10 AND recent_n>=5 AND recent_n*10>=3*prior_n
 THEN points:=points+20;why:=array_append(why,'BASELINE_SURGE'); END IF;
 IF repeat_n>=p.repeat_count THEN points:=points+15;why:=array_append(why,'REPEATED_CORRIDOR'); END IF;
 IF fanout_n>=p.fanout_count THEN points:=points+15;why:=array_append(why,'COUNTERPARTY_FANOUT'); END IF;
 IF reciprocal THEN points:=points+10;why:=array_append(why,'RECIPROCAL_FLOW'); END IF;
 IF triangle THEN points:=points+25;why:=array_append(why,'THREE_MEMBER_CYCLE'); END IF;
 IF avail<p.minimum_available THEN points:=points+20;why:=array_append(why,'LOW_LIQUIDITY'); END IF;
 IF avail+held>0 AND held*100>=(avail+held)*p.reserved_percent
 THEN points:=points+20;why:=array_append(why,'RESERVATION_PRESSURE'); END IF;
 feat:=jsonb_build_object('profile','RULES_V1','eventTime',ev.emitted_at,'amount',ev.amount,'currency','GHS',
 'counterparty',ev.receiver,'recentCount',recent_n,'baselineCount',prior_n,'repeatCount',repeat_n,'fanoutCount',fanout_n,
 'historyCapped',sample_n>=1001,'graphCapped',graph_n>=2001,'reciprocal',reciprocal,'cycle',triangle,
 'liquidityObservedAt',observed,'available',avail,'reserved',held);
 INSERT INTO public.risk_assessments_v1(participant,sequence,transfer,score,reasons,features,policy)
 VALUES(actor,ev.sequence,ev.transfer,least(points,100),why,feat,cfg);
 UPDATE public.risk_cursor_v1 SET last_sequence=ev.sequence WHERE participant=actor;
 RETURN least(points,100);
END $$;
CREATE FUNCTION risk_feed(actor text,after_sequence bigint)
RETURNS TABLE(sequence bigint,transfer uuid,evaluated_at timestamptz,score integer,reasons text[],features jsonb,policy jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.risk_authorized(false) THEN RAISE EXCEPTION 'risk reader required' USING ERRCODE='42501'; END IF;
 IF after_sequence IS NULL OR after_sequence<0 OR actor IS NULL OR
 NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT a.sequence,a.transfer,a.evaluated_at,a.score,a.reasons,a.features,a.policy
 FROM public.risk_assessments_v1 a WHERE a.participant=actor AND a.sequence>after_sequence
 ORDER BY a.sequence LIMIT 100;
END $$;
REVOKE ALL ON FUNCTION risk_authorized(boolean),risk_members(),risk_evaluate(text),risk_feed(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION risk_authorized(boolean),risk_members(),risk_evaluate(text) TO ipn_risk_worker;
GRANT EXECUTE ON FUNCTION risk_authorized(boolean),risk_feed(text,bigint) TO ipn_risk_reader;
