-- V063 national-scale wake-ups and authority queue.
--
-- 1. No NOTIFY inside a writing transaction. PostgreSQL serializes the commits of transactions that NOTIFY under
--    one database-wide lock, held through the WAL flush and the synchronous-standby acknowledgement. Measured with
--    a synchronous standby: 1,452 commits/s with NOTIFY inside the commit against 7,304/s when the same NOTIFY is
--    sent after commit in a statement that writes nothing. V042 (name enquiry) and V062 (payments) notified inside
--    up to 8 commits per payment. Now the committing code calls a wake function after its commit:
--      gateway_wake(actor, request)        gateway, after admitting a message
--      authority_wake(participant)         independent authority, after recording a verdict
--      clearing_wake_cop(actor, request)   clearing, after applying a name enquiry request or answer
--    They only notify; they grant nothing. A lost wake-up costs one poll interval, never correctness.
--
-- 2. authority_pending() scanned every request a bank had ever sent (oldest first, skipping verified ones): 14-17 s
--    per call over 2 million verified requests. Admission now queues financial messages in authority_queue and a
--    verdict removes them, so the authority reads only its backlog.
--
-- 3. authority_pending() claims what it returns for authority_claim_lease_seconds, so several independent authority
--    processes can share the queue without verifying a message twice; a failed verification releases its claim
--    (authority_release) and an expired lease (crashed process) is claimed again. Verdicts stay idempotent.

DROP TRIGGER wake_on_admission ON authenticated_requests;
DROP FUNCTION wake_on_admission();
DROP TRIGGER wake_on_authority_verdict ON financial_authorizations;
DROP FUNCTION wake_on_authority_verdict();

CREATE OR REPLACE FUNCTION native_admission_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; now_s bigint; cap integer; cop_cap integer;
BEGIN
 SELECT operation INTO STRICT op FROM public.authenticated_requests
 WHERE participant=NEW.participant AND request_id=NEW.request_id;
 SELECT coalesce(l.per_second,public.ipn_setting('request_per_second_default')::integer),
        coalesce(l.cop_per_minute,public.ipn_setting('name_enquiry_per_minute_default')::integer) INTO STRICT cap,cop_cap
 FROM public.participants p LEFT JOIN public.native_request_limits l ON p.id=l.participant WHERE p.id=NEW.participant;
 now_s:=floor(extract(epoch FROM clock_timestamp()))::bigint;
 PERFORM public.native_take_budget(NEW.participant,'ALL',now_s,cap);
 IF op='ipn.cop.request' THEN
   IF public.name_enquiry_suspended(NEW.participant) THEN
     RAISE EXCEPTION 'name enquiry suspended' USING ERRCODE='P1704'; END IF;
   PERFORM public.native_take_budget(NEW.participant,'COP',now_s/60,cop_cap);
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION apply_verified_cop(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; payload bytea; admitted timestamptz; v text[]; q public.native_cop_queries%ROWTYPE; nm text;
 ttl interval:=public.ipn_setting('name_enquiry_ttl_seconds')*interval '1 second';
BEGIN
 SELECT a.operation,i.body,a.accepted_at INTO STRICT op,payload,admitted
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req;
 IF admitted<=clock_timestamp()-ttl OR op NOT IN ('ipn.cop.request','ipn.cop.answer')
 THEN RAISE EXCEPTION 'expired or invalid lookup' USING ERRCODE='P1702'; END IF;
 v:=string_to_array(convert_from(payload,'UTF8'),'|');
 IF op='ipn.cop.request' THEN
   IF cardinality(v)<>2 OR v[1]!~'^[A-Z0-9][A-Z0-9-]{0,31}$'
      OR v[2]!~'^[A-Za-z0-9][A-Za-z0-9./-]{0,33}$' OR v[1]=actor
      OR NOT public.native_participant_available(actor,v[1])
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF public.name_enquiry_suspended(actor) THEN
     RAISE EXCEPTION 'name enquiry suspended' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_queries(requester,recipient,request_id,account,expires_at)
   VALUES(actor,v[1],req,v[2],clock_timestamp()+ttl);
 ELSE
   IF cardinality(v)<>3 OR v[1]!~'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      OR v[2] NOT IN ('FOUND','NOT_FOUND')
   THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   SELECT * INTO q FROM public.native_cop_queries WHERE lookup_id=v[1]::uuid AND recipient=actor FOR UPDATE;
   IF NOT FOUND OR q.expires_at<=clock_timestamp() OR NOT public.native_participant_available(q.requester,q.recipient)
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF v[2]='FOUND' THEN
      nm:=convert_from(decode(v[3],'base64'),'UTF8');
      IF nm IS NULL OR char_length(nm) NOT BETWEEN 1 AND 140 OR nm~'[[:cntrl:]]' OR btrim(nm)=''
      THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   ELSIF v[3]<>'-' THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_answers(lookup_id,responder,request_id,outcome,name)
   VALUES(q.lookup_id,actor,req,v[2],nm) ON CONFLICT(lookup_id) DO NOTHING;
   IF NOT FOUND THEN
     IF NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id
         AND a.outcome=v[2] AND a.name IS NOT DISTINCT FROM nm)
     THEN RAISE EXCEPTION 'conflicting lookup answer' USING ERRCODE='P1702'; END IF;
   ELSE
     IF v[2]='NOT_FOUND' THEN PERFORM public.name_enquiry_harvest_check(q.requester,q.request_id); END IF;
   END IF;
 END IF;
END $$;

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('authority_claim_lease_seconds',15,'seconds',1,600,'How long an independent authority process holds the messages it took from the queue. A crashed process''s messages are taken again after this; a failed verification releases them at once.');

CREATE TABLE authority_queue(
 participant text NOT NULL,
 request_id uuid NOT NULL,
 accepted_at timestamptz NOT NULL,
 claimed_until timestamptz,
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE INDEX authority_queue_order ON authority_queue(participant,accepted_at,request_id);
REVOKE ALL ON authority_queue FROM PUBLIC;
GRANT SELECT ON authority_queue TO ipn_recovery_reader;   -- offline checkpoint covers every table
INSERT INTO authority_queue(participant,request_id,accepted_at)
 SELECT a.participant,a.request_id,a.accepted_at FROM authenticated_requests a JOIN ingress_inbox i USING(participant,request_id)
 WHERE a.operation IN ('pacs.008','pacs.004','pacs.002','ipn.customer.review','ipn.transfer','ipn.decision')
   AND NOT EXISTS(SELECT 1 FROM financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id);

CREATE FUNCTION authority_enqueue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO public.authority_queue(participant,request_id,accepted_at)
 SELECT a.participant,a.request_id,a.accepted_at FROM public.authenticated_requests a
 WHERE a.participant=NEW.participant AND a.request_id=NEW.request_id
   AND a.operation IN ('pacs.008','pacs.004','pacs.002','ipn.customer.review','ipn.transfer','ipn.decision')
 ON CONFLICT DO NOTHING;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION authority_enqueue() FROM PUBLIC;
CREATE TRIGGER authority_enqueue AFTER INSERT ON ingress_inbox FOR EACH ROW EXECUTE FUNCTION authority_enqueue();

CREATE FUNCTION authority_dequeue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 DELETE FROM public.authority_queue WHERE participant=NEW.participant AND request_id=NEW.request_id;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION authority_dequeue() FROM PUBLIC;
CREATE TRIGGER authority_dequeue AFTER INSERT ON financial_authorizations FOR EACH ROW EXECUTE FUNCTION authority_dequeue();

-- Same fair order as V057 (each bank's oldest first, banks interleaved), over the backlog only, and claimed.
-- Two processes may pick the same candidates; the UPDATE rechecks the lease under the row lock, so only one wins.
CREATE OR REPLACE FUNCTION authority_pending() RETURNS TABLE(participant text,request_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE batch int:=public.ipn_setting('authority_batch_size')::int;
 lease interval:=public.ipn_setting('authority_claim_lease_seconds')*interval '1 second';
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY
 WITH candidates AS (
   SELECT q.participant,q.request_id,q.accepted_at,q.priority FROM (
     SELECT q.participant,q.request_id,q.accepted_at,
            row_number() OVER (PARTITION BY q.participant ORDER BY q.accepted_at,q.request_id) AS priority
     FROM public.authority_queue q JOIN public.participants p ON p.id=q.participant AND p.status='ACTIVE'
     WHERE q.claimed_until IS NULL OR q.claimed_until<clock_timestamp()) q
   ORDER BY q.priority,q.accepted_at,q.participant,q.request_id LIMIT batch),
 claimed AS (
   UPDATE public.authority_queue q SET claimed_until=clock_timestamp()+lease
   FROM candidates c WHERE q.participant=c.participant AND q.request_id=c.request_id
     AND (q.claimed_until IS NULL OR q.claimed_until<clock_timestamp())
   RETURNING q.participant,q.request_id)
 SELECT c.participant,c.request_id FROM claimed k JOIN candidates c USING(participant,request_id)
 ORDER BY c.priority,c.accepted_at,c.participant,c.request_id;
END $$;

CREATE FUNCTION authority_release(p_participant text,p_request uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 UPDATE public.authority_queue SET claimed_until=NULL WHERE participant=p_participant AND request_id=p_request;
END $$;
REVOKE ALL ON FUNCTION authority_release(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION authority_release(text,uuid) TO ipn_authority;

CREATE INDEX native_cop_answers_request ON native_cop_answers(responder,request_id);   -- clearing_wake_cop lookup

-- Wake-ups, called after commit in their own statement (no writes, so no WAL flush under the notify lock).
CREATE FUNCTION gateway_wake(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text;
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 SELECT a.operation INTO op FROM public.authenticated_requests a WHERE a.participant=actor AND a.request_id=req;
 IF op IN ('pacs.008','pacs.004','pacs.002','ipn.customer.review','ipn.transfer','ipn.decision') THEN
   PERFORM pg_notify((SELECT channel FROM public.ipn_authority_channel WHERE singleton),'');
 ELSIF op IN ('pacs.028','ipn.cop.request','ipn.cop.answer') THEN
   PERFORM pg_notify(public.native_notify_channel('CLEARING',actor),'');
 END IF;
END $$;
REVOKE ALL ON FUNCTION gateway_wake(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_wake(text,uuid) TO ipn_gateway,ipn_app;

CREATE FUNCTION authority_wake(p_participant text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 IF EXISTS(SELECT 1 FROM public.participants WHERE id=p_participant) THEN
   PERFORM pg_notify(public.native_notify_channel('CLEARING',p_participant),'');
 END IF;
END $$;
REVOKE ALL ON FUNCTION authority_wake(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION authority_wake(text) TO ipn_authority;

-- After clearing applies a name enquiry: a request wakes the receiving bank's /v1/cop/pending, an answer wakes the
-- asking bank's /v1/cop/status. Only the clearing runtime may call it, and only for its own participant's message.
CREATE FUNCTION clearing_wake_cop(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE target text;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_app','MEMBER') THEN
   RAISE EXCEPTION 'clearing runtime required' USING ERRCODE='42501'; END IF;
 SELECT q.recipient INTO target FROM public.native_cop_queries q WHERE q.requester=actor AND q.request_id=req;
 IF target IS NULL THEN
   SELECT q.requester INTO target FROM public.native_cop_answers a JOIN public.native_cop_queries q USING(lookup_id)
   WHERE a.responder=actor AND a.request_id=req;
 END IF;
 IF target IS NOT NULL THEN PERFORM pg_notify(public.native_notify_channel('GATEWAY',target),''); END IF;
END $$;
REVOKE ALL ON FUNCTION clearing_wake_cop(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION clearing_wake_cop(text,uuid) TO ipn_app;
