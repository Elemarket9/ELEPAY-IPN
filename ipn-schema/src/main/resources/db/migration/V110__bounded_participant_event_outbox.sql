-- V109: Bounded, durable per-recipient event projection (eliminates V103 global pg_snapshot_xmin
-- head-of-line blocking, mutable ipn.tx_ev_ord session GUC, and pg_dump/pg_restore xid8 hazards)
-- plus independent witness verification of V107 sponsored routing.
--
-- Settlement hot path (record_participant_transfer_event): lock-free INSERT into participant_event_outbox.
-- Per-recipient projection (project_participant_events): acquires FOR UPDATE only on that recipient's
-- participant_event_cursor, atomically moves committed outbox rows into participant_event with dense,
-- strictly monotonic per-recipient sequences, and never blocks settlements or unrelated participants.

INSERT INTO public.ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('event_projection_batch_size',256,'count',1,4096,
  'Maximum staged participant transfer events projected into participant_event per bounded projection pass (V109).')
ON CONFLICT (key) DO NOTHING;

CREATE TABLE public.participant_event_outbox (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 recipient text NOT NULL REFERENCES public.participants(id),
 transfer uuid NOT NULL REFERENCES public.transfers(id),
 kind text NOT NULL CHECK (kind IN ('TRANSFER_RESERVED','INQUIRY_REQUIRED','TRANSFER_SETTLED','TRANSFER_REJECTED')),
 sender text NOT NULL REFERENCES public.participants(id),
 receiver text NOT NULL REFERENCES public.participants(id),
 amount numeric(20,4) NOT NULL CHECK (amount > 0),
 emitted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX participant_event_outbox_pending ON public.participant_event_outbox(recipient, id);
REVOKE ALL ON public.participant_event_outbox FROM PUBLIC, ipn_app, ipn_gateway;
GRANT SELECT ON public.participant_event_outbox TO ipn_app, ipn_recovery_reader;

-- Allow 0 as initial cursor lock-anchor before a recipient's first projected event (participant_event.sequence remains > 0).
ALTER TABLE public.participant_event_cursor
  DROP CONSTRAINT participant_event_cursor_last_sequence_check,
  ADD CONSTRAINT participant_event_cursor_last_sequence_check CHECK (last_sequence >= 0);

-- Fence transfer writers before reading committed high-water marks (including deferred triggers).
LOCK TABLE public.transfers IN SHARE ROW EXCLUSIVE MODE;

-- Synchronize per-recipient cursors with all existing participant_event rows (migration & restore safe).
INSERT INTO public.participant_event_cursor(recipient, last_sequence)
SELECT recipient, max(sequence) FROM public.participant_event GROUP BY recipient
ON CONFLICT (recipient) DO UPDATE
  SET last_sequence = GREATEST(public.participant_event_cursor.last_sequence, EXCLUDED.last_sequence);

-- Lock-free settlement trigger: appends staged events to participant_event_outbox with zero shared-counter locks
-- and zero reliance on mutable session GUCs or xid8/pg_snapshot_xmin.
CREATE OR REPLACE FUNCTION public.record_participant_transfer_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  party text;
  event_kind text;
BEGIN
  IF TG_OP='UPDATE' AND OLD.state=NEW.state THEN RETURN NEW; END IF;
  event_kind := CASE NEW.state
    WHEN 'AWAITING' THEN 'TRANSFER_RESERVED'
    WHEN 'PENDING_INQUIRY' THEN 'INQUIRY_REQUIRED'
    WHEN 'SETTLED_FINAL' THEN 'TRANSFER_SETTLED'
    WHEN 'REJECTED' THEN 'TRANSFER_REJECTED' END;
  FOR party IN SELECT identity FROM unnest(ARRAY[NEW.sender,NEW.receiver]) AS p(identity) ORDER BY identity LOOP
    INSERT INTO public.participant_event_outbox(recipient,transfer,kind,sender,receiver,amount)
    VALUES (party,NEW.id,event_kind,NEW.sender,NEW.receiver,NEW.amount);
  END LOOP;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.record_participant_transfer_event() FROM PUBLIC;

-- Bounded per-recipient event projection: moves committed staged rows for one recipient into
-- participant_event with dense, strictly monotonic sequences. Never blocks settlements or other participants.
CREATE FUNCTION public.project_participant_events(actor text, max_batch integer) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_min integer;
  v_max integer;
  v_lim integer;
  v_seq bigint;
  v_count integer;
  v_new_seq bigint;
BEGIN
  PERFORM public.gov_read_committed();
  IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor) THEN
    RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023';
  END IF;
  SELECT min_value::integer, max_value::integer INTO STRICT v_min, v_max
    FROM public.ipn_settings WHERE key='event_projection_batch_size';
  v_lim := least(greatest(coalesce(max_batch, public.ipn_setting('event_projection_batch_size')::integer), v_min), v_max);

  -- Fast path: avoid locking participant_event_cursor when this recipient has no pending staged events.
  IF NOT EXISTS(SELECT 1 FROM public.participant_event_outbox o WHERE o.recipient=actor) THEN
    RETURN 0;
  END IF;

  INSERT INTO public.participant_event_cursor(recipient, last_sequence)
  VALUES (actor, coalesce((SELECT max(sequence) FROM public.participant_event WHERE recipient=actor), 0))
  ON CONFLICT (recipient) DO NOTHING;

  SELECT last_sequence INTO STRICT v_seq
    FROM public.participant_event_cursor WHERE recipient=actor FOR UPDATE;

  WITH batch AS (
    SELECT o.id
    FROM public.participant_event_outbox o
    WHERE o.recipient=actor
    ORDER BY o.id
    LIMIT v_lim
    FOR UPDATE SKIP LOCKED
  ),
  claimed AS (
    DELETE FROM public.participant_event_outbox o
    USING batch b
    WHERE o.id=b.id
    RETURNING o.id, o.recipient, o.transfer, o.kind, o.sender, o.receiver, o.amount, o.emitted_at
  ),
  numbered AS (
    SELECT c.recipient, v_seq + row_number() OVER (ORDER BY c.id) AS seq,
           c.transfer, c.kind, c.sender, c.receiver, c.amount, c.emitted_at
    FROM claimed c
  ),
  ins AS (
    INSERT INTO public.participant_event(recipient,sequence,transfer,kind,sender,receiver,amount,emitted_at)
    SELECT recipient,seq,transfer,kind,sender,receiver,amount,emitted_at
    FROM numbered
    RETURNING sequence
  )
  SELECT count(*)::integer, coalesce(max(sequence), v_seq) INTO v_count, v_new_seq FROM ins;

  IF v_count > 0 THEN
    UPDATE public.participant_event_cursor SET last_sequence=v_new_seq WHERE recipient=actor;
  END IF;
  RETURN v_count;
END $$;
REVOKE ALL ON FUNCTION public.project_participant_events(text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.project_participant_events(text,integer) TO ipn_app;

-- Bounded sweep across recipients with pending staged events (used by Reconciliation / maintenance).
CREATE FUNCTION public.project_all_participant_events(max_batch integer) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r text;
  total integer := 0;
BEGIN
  PERFORM public.gov_read_committed();
  FOR r IN SELECT DISTINCT o.recipient FROM public.participant_event_outbox o ORDER BY o.recipient LOOP
    total := total + public.project_participant_events(r, max_batch);
  END LOOP;
  RETURN total;
END $$;
REVOKE ALL ON FUNCTION public.project_all_participant_events(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.project_all_participant_events(integer) TO ipn_app;

-- Lossless gateway event feed: projects this participant's own committed staged events first,
-- with zero global pg_snapshot_xmin head-of-line blocking from unrelated participants.
CREATE OR REPLACE FUNCTION public.gateway_events(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,transfer uuid,kind text,sender text,receiver text,amount numeric,emitted_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 PERFORM public.gov_read_committed();
 PERFORM public.project_participant_events(actor, NULL);
 RETURN QUERY SELECT e.sequence,e.transfer,e.kind,e.sender,e.receiver,e.amount,e.emitted_at
 FROM public.participant_event e
 WHERE e.recipient=actor AND e.sequence>after_seq
 ORDER BY e.sequence
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;
REVOKE ALL ON FUNCTION public.gateway_events(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_events(text,bigint) TO ipn_gateway;

-- Lossless risk evaluator: projects actor's own committed staged events first, with zero global xmin delay.
CREATE OR REPLACE FUNCTION public.risk_evaluate(actor text) RETURNS integer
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
 PERFORM public.project_participant_events(actor, NULL);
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
REVOKE ALL ON FUNCTION public.risk_evaluate(text) FROM PUBLIC, ipn_app;
GRANT EXECUTE ON FUNCTION public.risk_evaluate(text) TO ipn_risk_worker;

-- Independent witness read of V107 sponsored routing attribution (granted strictly to ipn_witness).
CREATE FUNCTION public.witness_sponsored_routing(p_transfer uuid)
RETURNS TABLE(sending_sponsor text, receiving_sponsor text, debtor_agent text, creditor_agent text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.sending_sponsor, r.receiving_sponsor, r.debtor_agent, r.creditor_agent
  FROM public.transfer_sponsored_routing r
  WHERE r.transfer = p_transfer;
$$;
REVOKE ALL ON FUNCTION public.witness_sponsored_routing(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.witness_sponsored_routing(uuid) TO ipn_witness;

ALTER TABLE public.witness_alarms DROP CONSTRAINT witness_alarms_kind_check;
ALTER TABLE public.witness_alarms ADD CONSTRAINT witness_alarms_kind_check CHECK(kind IN (
  'UNBACKED_OPENING','BALANCE_MISMATCH','HOLDS_MISMATCH','UNSIGNED_SETTLEMENT','BROKEN_CHAIN',
  'INVALID_FUNDING','HISTORY_REWRITTEN','CLEARED','INVALID_STATEMENT','SETTLEMENT_ACCOUNT_MISMATCH',
  'SPONSORED_ROUTING_MISMATCH'));
