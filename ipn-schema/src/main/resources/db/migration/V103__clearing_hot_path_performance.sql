-- V103: Clearing hot-path performance — lock-free, xid8-ordered participant event sequencing
-- with snapshot visibility, plus batched native dispatch claiming.
--
-- Before: record_participant_transfer_event() took an exclusive row lock on
-- participant_event_cursor(recipient) at COMMIT for both sender and receiver, creating
-- a per-bank commit bottleneck and cascading lock convoys onto journal_heads.
-- Now: events derive their sequence directly from (pg_current_xact_id()::text::bigint * 10000 + tx_ord)
-- where tx_ord is a transaction-local ordinal (1..9999) and record pg_current_xact_id() in emitted_xid.
-- Readers filter emitted_xid < pg_snapshot_xmin(pg_current_snapshot()). Because every uncommitted or
-- future transaction has xid >= xmin, every future event has sequence >= xmin * 10000 > any visible
-- event's sequence — mathematically preventing sequence/xid inversion and permanent event loss with
-- zero lock contention.

ALTER TABLE public.participant_event
  ADD COLUMN emitted_xid xid8 NOT NULL DEFAULT pg_current_xact_id();

CREATE OR REPLACE FUNCTION record_participant_transfer_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  party text;
  event_kind text;
  event_sequence bigint;
  tx_xid xid8;
  tx_xid_num bigint;
  tx_ord integer;
BEGIN
  IF TG_OP='UPDATE' AND OLD.state=NEW.state THEN RETURN NEW; END IF;
  event_kind := CASE NEW.state
    WHEN 'AWAITING' THEN 'TRANSFER_RESERVED'
    WHEN 'PENDING_INQUIRY' THEN 'INQUIRY_REQUIRED'
    WHEN 'SETTLED_FINAL' THEN 'TRANSFER_SETTLED'
    WHEN 'REJECTED' THEN 'TRANSFER_REJECTED' END;
  tx_xid := pg_current_xact_id();
  tx_xid_num := tx_xid::text::bigint;

  FOR party IN SELECT identity FROM unnest(ARRAY[NEW.sender,NEW.receiver]) AS p(identity) ORDER BY identity LOOP
    tx_ord := coalesce(nullif(current_setting('ipn.tx_ev_ord', true), ''), '0')::integer + 1;
    IF tx_ord >= 10000 THEN
      RAISE EXCEPTION 'per-transaction event ordinal limit exceeded' USING ERRCODE='54000';
    END IF;
    PERFORM set_config('ipn.tx_ev_ord', tx_ord::text, true);
    event_sequence := tx_xid_num * 10000 + tx_ord;
    INSERT INTO public.participant_event(recipient,sequence,transfer,kind,sender,receiver,amount,emitted_xid)
    VALUES (party,event_sequence,NEW.id,event_kind,NEW.sender,NEW.receiver,NEW.amount,tx_xid);
  END LOOP;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION record_participant_transfer_event() FROM PUBLIC;

CREATE OR REPLACE FUNCTION lock_participant_event_cursors(parties text[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  RETURN;
END;
$$;
REVOKE ALL ON FUNCTION lock_participant_event_cursors(text[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION gateway_events(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,transfer uuid,kind text,sender text,receiver text,amount numeric,emitted_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT e.sequence,e.transfer,e.kind,e.sender,e.receiver,e.amount,e.emitted_at
 FROM public.participant_event e
 WHERE e.recipient=actor AND e.sequence>after_seq
   AND e.emitted_xid < pg_snapshot_xmin(pg_current_snapshot())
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
 AND e.emitted_xid < pg_snapshot_xmin(pg_current_snapshot())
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

-- Batched native dispatch claim: leases up to max_count requests in one commit while
-- preserving identical crash-recovery and poison-message attempt semantics.
INSERT INTO public.ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('dispatch_claim_max_batch',64,'count',1,256,'Maximum pending payment messages claimed in a single batched native dispatch call (V103).')
ON CONFLICT (key) DO NOTHING;

CREATE OR REPLACE FUNCTION claim_native_dispatch_batch(actor text,max_count integer) RETURNS SETOF uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE lim integer := least(greatest(coalesce(max_count, 1), 1), public.ipn_setting('dispatch_claim_max_batch')::integer);
BEGIN
 RETURN QUERY
 WITH candidate AS (
  SELECT a.request_id FROM public.dispatch_queue q
  JOIN public.authenticated_requests a ON a.participant=q.participant AND a.request_id=q.request_id
  JOIN public.ingress_inbox i ON i.participant=q.participant AND i.request_id=q.request_id
  JOIN public.participants p ON p.id=q.participant AND p.status='ACTIVE'
  LEFT JOIN public.iso_processing_results r ON r.participant=q.participant AND r.request_id=q.request_id
  LEFT JOIN public.native_dispatch_leases l ON l.participant=q.participant AND l.request_id=q.request_id
  WHERE q.participant=actor AND q.lane='PAYMENT'
    AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014')
    AND (a.operation IN ('pacs.028','camt.056','camt.029','pain.013','pain.014')
         OR EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
    AND (public.ipn_network_id() IS NULL OR EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering))
    AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
  ORDER BY q.accepted_at,q.request_id LIMIT lim FOR UPDATE OF a SKIP LOCKED
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE
 SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp()
 RETURNING request_id;
END $plan$;
REVOKE ALL ON FUNCTION claim_native_dispatch_batch(text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_native_dispatch_batch(text,integer) TO ipn_app;
