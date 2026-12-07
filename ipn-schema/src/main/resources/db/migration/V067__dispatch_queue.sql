-- V067: clearing workers read only their backlog (PFMI Principle 21: efficiency at national scale).
--
-- Before: claim_native_dispatch, claim_customer_review and claim_verified_cop each walked every request a bank had
-- ever sent and anti-joined it against the receipts, so each claim got slower as months of history built up, the
-- same problem V063 fixed for the independent authority. Now a request enters dispatch_queue when it becomes
-- dispatchable and leaves when its receipt is written, and each claim reads the queue.
--
-- Unchanged, so crash recovery (V060, V061) behaves exactly as before:
--   - the claim still locks the authenticated request (FOR UPDATE ... SKIP LOCKED) and takes or renews the same
--     native_dispatch_leases row with the same lease setting;
--   - every condition of the old query is still checked at claim time (active participant, recovery fence, no
--     receipt, lease expired or absent); the queue only narrows the rows looked at.
-- A request is dispatchable when:
--   PAYMENT  pacs.008, pacs.002, pacs.004 once the independent authority has verified it; pacs.028 on admission
--   REVIEW   ipn.customer.review once verified
--   COP      ipn.cop.request and ipn.cop.answer on admission

CREATE TABLE dispatch_queue(
 participant text NOT NULL,
 request_id uuid NOT NULL,
 lane text NOT NULL CHECK(lane IN ('PAYMENT','REVIEW','COP')),
 accepted_at timestamptz NOT NULL,
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE INDEX dispatch_queue_order ON dispatch_queue(participant,lane,accepted_at,request_id);
REVOKE ALL ON dispatch_queue FROM PUBLIC;
GRANT SELECT ON dispatch_queue TO ipn_recovery_reader;   -- offline checkpoint covers every table

-- Backfill: everything dispatchable under the old definitions and not yet processed.
INSERT INTO dispatch_queue(participant,request_id,lane,accepted_at)
SELECT a.participant,a.request_id,'PAYMENT',a.accepted_at FROM authenticated_requests a JOIN ingress_inbox i USING(participant,request_id)
 WHERE a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
   AND (a.operation='pacs.028' OR EXISTS(SELECT 1 FROM financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
   AND NOT EXISTS(SELECT 1 FROM iso_processing_results r WHERE r.participant=a.participant AND r.request_id=a.request_id)
UNION ALL
SELECT a.participant,a.request_id,'REVIEW',a.accepted_at FROM authenticated_requests a JOIN ingress_inbox i USING(participant,request_id)
 WHERE a.operation='ipn.customer.review'
   AND EXISTS(SELECT 1 FROM financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id)
   AND NOT EXISTS(SELECT 1 FROM customer_review_receipts r WHERE r.participant=a.participant AND r.request_id=a.request_id)
UNION ALL
SELECT a.participant,a.request_id,'COP',a.accepted_at FROM authenticated_requests a JOIN ingress_inbox i USING(participant,request_id)
 WHERE a.operation IN ('ipn.cop.request','ipn.cop.answer')
   AND NOT EXISTS(SELECT 1 FROM verified_cop_receipts r WHERE r.participant=a.participant AND r.request_id=a.request_id);

-- Admission: requests that need no independent verification.
CREATE FUNCTION dispatch_enqueue_admitted() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO public.dispatch_queue(participant,request_id,lane,accepted_at)
 SELECT a.participant,a.request_id,CASE WHEN a.operation='pacs.028' THEN 'PAYMENT' ELSE 'COP' END,a.accepted_at
 FROM public.authenticated_requests a
 WHERE a.participant=NEW.participant AND a.request_id=NEW.request_id
   AND a.operation IN ('pacs.028','ipn.cop.request','ipn.cop.answer')
 ON CONFLICT DO NOTHING;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION dispatch_enqueue_admitted() FROM PUBLIC;
CREATE TRIGGER dispatch_enqueue_admitted AFTER INSERT ON ingress_inbox FOR EACH ROW EXECUTE FUNCTION dispatch_enqueue_admitted();

-- Verification: requests the independent authority has just verified.
CREATE FUNCTION dispatch_enqueue_verified() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO public.dispatch_queue(participant,request_id,lane,accepted_at)
 SELECT a.participant,a.request_id,CASE WHEN a.operation='ipn.customer.review' THEN 'REVIEW' ELSE 'PAYMENT' END,a.accepted_at
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 WHERE a.participant=NEW.participant AND a.request_id=NEW.request_id
   AND a.operation IN ('pacs.008','pacs.002','pacs.004','ipn.customer.review')
 ON CONFLICT DO NOTHING;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION dispatch_enqueue_verified() FROM PUBLIC;
CREATE TRIGGER dispatch_enqueue_verified AFTER INSERT ON financial_authorizations FOR EACH ROW EXECUTE FUNCTION dispatch_enqueue_verified();

-- Processing: a receipt takes the request out.
CREATE FUNCTION dispatch_dequeue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 DELETE FROM public.dispatch_queue WHERE participant=NEW.participant AND request_id=NEW.request_id;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION dispatch_dequeue() FROM PUBLIC;
CREATE TRIGGER dispatch_dequeue AFTER INSERT ON iso_processing_results FOR EACH ROW EXECUTE FUNCTION dispatch_dequeue();
CREATE TRIGGER dispatch_dequeue AFTER INSERT ON customer_review_receipts FOR EACH ROW EXECUTE FUNCTION dispatch_dequeue();
CREATE TRIGGER dispatch_dequeue AFTER INSERT ON verified_cop_receipts FOR EACH ROW EXECUTE FUNCTION dispatch_dequeue();

CREATE OR REPLACE FUNCTION claim_native_dispatch(actor text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE result uuid;
BEGIN
 WITH candidate AS (
  SELECT a.request_id FROM public.dispatch_queue q
  JOIN public.authenticated_requests a ON a.participant=q.participant AND a.request_id=q.request_id
  JOIN public.ingress_inbox i ON i.participant=q.participant AND i.request_id=q.request_id
  JOIN public.participants p ON p.id=q.participant AND p.status='ACTIVE'
  LEFT JOIN public.iso_processing_results r ON r.participant=q.participant AND r.request_id=q.request_id
  LEFT JOIN public.native_dispatch_leases l ON l.participant=q.participant AND l.request_id=q.request_id
  WHERE q.participant=actor AND q.lane='PAYMENT' AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
    AND (a.operation='pacs.028' OR EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
    AND (public.ipn_network_id() IS NULL OR EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering))
    AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
  ORDER BY q.accepted_at,q.request_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE
 SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp()
 RETURNING request_id
 INTO result;
 RETURN result;
END $plan$;

CREATE OR REPLACE FUNCTION claim_customer_review(actor text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE result uuid;
BEGIN
 WITH candidate AS (
 SELECT a.request_id FROM public.dispatch_queue q
 JOIN public.authenticated_requests a ON a.participant=q.participant AND a.request_id=q.request_id
 JOIN public.ingress_inbox i ON i.participant=q.participant AND i.request_id=q.request_id
 JOIN public.participants p ON p.id=q.participant AND p.status='ACTIVE'
 LEFT JOIN public.customer_review_receipts r ON r.participant=q.participant AND r.request_id=q.request_id
 LEFT JOIN public.native_dispatch_leases l ON l.participant=q.participant AND l.request_id=q.request_id
 WHERE q.participant=actor AND q.lane='REVIEW' AND a.operation='ipn.customer.review'
 AND EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id)
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY q.accepted_at,q.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
 INTO result;
 RETURN result;
END $plan$;

CREATE OR REPLACE FUNCTION claim_verified_cop(actor text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE result uuid;
BEGIN
 WITH candidate AS (
 SELECT a.request_id FROM public.dispatch_queue q
 JOIN public.authenticated_requests a ON a.participant=q.participant AND a.request_id=q.request_id
 JOIN public.ingress_inbox i ON i.participant=q.participant AND i.request_id=q.request_id
 JOIN public.participants p ON p.id=q.participant AND p.status='ACTIVE'
 LEFT JOIN public.verified_cop_receipts r ON r.participant=q.participant AND r.request_id=q.request_id
 LEFT JOIN public.native_dispatch_leases l ON l.participant=q.participant AND l.request_id=q.request_id
 WHERE q.participant=actor AND q.lane='COP' AND a.operation IN ('ipn.cop.request','ipn.cop.answer')
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY q.accepted_at,q.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
 INTO result;
 RETURN result;
END $plan$;
