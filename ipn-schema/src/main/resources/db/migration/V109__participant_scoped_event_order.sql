-- V109: Publish a committed prefix per participant, not per database snapshot xmin.
-- Allocate in the deferred transfer trigger. A writer cannot reserve a later sequence for a
-- participant until the previous allocation commits or rolls back. Unrelated transactions
-- no longer hide committed payment or risk events. Keep emitted_xid as historical metadata.
-- This migration must run in one transaction. Fence transfer writers before reading their
-- committed high-water marks, including writers that still have deferred outbox triggers.
LOCK TABLE public.transfers IN SHARE ROW EXCLUSIVE MODE;

INSERT INTO public.participant_event_cursor AS c(recipient,last_sequence)
SELECT p.id, last_event.sequence
FROM public.participants p
CROSS JOIN LATERAL (
  SELECT e.sequence FROM public.participant_event e WHERE e.recipient=p.id
  ORDER BY e.sequence DESC LIMIT 1
) last_event
ON CONFLICT (recipient) DO UPDATE
SET last_sequence=greatest(c.last_sequence,excluded.last_sequence);

CREATE OR REPLACE FUNCTION record_participant_transfer_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
  event_kind text;
BEGIN
  IF TG_OP='UPDATE' AND OLD.state=NEW.state THEN RETURN NEW; END IF;
  event_kind := CASE NEW.state
    WHEN 'AWAITING' THEN 'TRANSFER_RESERVED'
    WHEN 'PENDING_INQUIRY' THEN 'INQUIRY_REQUIRED'
    WHEN 'SETTLED_FINAL' THEN 'TRANSFER_SETTLED'
    WHEN 'REJECTED' THEN 'TRANSFER_REJECTED' END;

  WITH next_cursor AS (
    INSERT INTO public.participant_event_cursor AS c(recipient,last_sequence)
    SELECT party,1 FROM unnest(ARRAY[NEW.sender,NEW.receiver]) AS p(party)
    ORDER BY party COLLATE "C"
    ON CONFLICT (recipient) DO UPDATE SET last_sequence=c.last_sequence+1
    RETURNING c.recipient,c.last_sequence
  )
  INSERT INTO public.participant_event(recipient,sequence,transfer,kind,sender,receiver,amount)
  SELECT n.recipient,n.last_sequence,NEW.id,event_kind,NEW.sender,NEW.receiver,NEW.amount FROM next_cursor n;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION record_participant_transfer_event() FROM PUBLIC;

-- A deadline sweep can update several transfers in one transaction. Lock all their
-- existing cursors in the same order before any deferred event writes fire.
CREATE OR REPLACE FUNCTION lock_participant_event_cursors(parties text[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  PERFORM 1 FROM public.participant_event_cursor c WHERE c.recipient=ANY(parties)
    ORDER BY c.recipient COLLATE "C" FOR UPDATE;
END $$;
REVOKE ALL ON FUNCTION lock_participant_event_cursors(text[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION gateway_events(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,transfer uuid,kind text,sender text,receiver text,amount numeric,emitted_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT e.sequence,e.transfer,e.kind,e.sender,e.receiver,e.amount,e.emitted_at
 FROM public.participant_event e
 WHERE e.recipient=actor AND e.sequence>after_seq
 ORDER BY e.sequence
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;
REVOKE ALL ON FUNCTION gateway_events(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_events(text,bigint) TO ipn_gateway;

CREATE OR REPLACE FUNCTION risk_evaluate(actor text) RETURNS integer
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
 INSERT INTO public.risk_cursor_v1 VALUES(actor,0) ON CONFLICT DO NOTHING;
 SELECT last_sequence INTO STRICT cursor_seq FROM public.risk_cursor_v1 WHERE participant=actor FOR UPDATE;
 SELECT * INTO ev FROM public.participant_event e WHERE e.recipient=actor AND e.sender=actor
 AND e.kind='TRANSFER_RESERVED' AND e.sequence>cursor_seq
 ORDER BY e.sequence LIMIT 1;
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
 IF sample_n<1001 AND prior_n>=10 AND recent_n>=5 AND recent_n*10>=3*prior_n
 THEN points:=points+20;why:=array_append(why,'BASELINE_SURGE'); END IF;
 IF repeat_n>=p.repeat_count THEN points:=points+15;why:=array_append(why,'REPEATED_CORRIDOR'); END IF;
 IF fanout_n>=p.fanout_count THEN points:=points+15;why:=array_append(why,'COUNTERPARTY_FANOUT'); END IF;
 IF reciprocal THEN points:=points+10;why:=array_append(why,'RECIPROCAL_FLOW'); END IF;
 IF triangle THEN points:=points+25;why:=array_append(why,'THREE_MEMBER_CYCLE'); END IF;
 IF avail<p.minimum_available THEN points:=points+20;why:=array_append(why,'LOW_LIQUIDITY'); END IF;
 IF avail+held>0 AND held*100>=(avail+held)*p.reserved_percent
 THEN points:=points+20;why:=array_append(why,'RESERVATION_PRESSURE'); END IF;
 feat:=jsonb_build_object('profile','RULES_V1','eventTime',ev.emitted_at,'amount',ev.amount,'currency',public.ipn_text_setting('settlement_currency'),
 'counterparty',ev.receiver,'recentCount',recent_n,'baselineCount',prior_n,'repeatCount',repeat_n,'fanoutCount',fanout_n,
 'historyCapped',sample_n>=1001,'graphCapped',graph_n>=2001,'reciprocal',reciprocal,'cycle',triangle,
 'liquidityObservedAt',observed,'available',avail,'reserved',held);
 INSERT INTO public.risk_assessments_v1(participant,sequence,transfer,score,reasons,features,policy)
 VALUES(actor,ev.sequence,ev.transfer,least(points,100),why,feat,cfg);
 UPDATE public.risk_cursor_v1 SET last_sequence=ev.sequence WHERE participant=actor;
 RETURN least(points,100);
END $$;
REVOKE ALL ON FUNCTION risk_evaluate(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION risk_evaluate(text) TO ipn_risk_worker;
