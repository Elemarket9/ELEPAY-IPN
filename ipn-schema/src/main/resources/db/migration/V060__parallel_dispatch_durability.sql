-- Concurrent workers claim different durable inbox entries, without a process-local queue.
CREATE OR REPLACE FUNCTION claim_native_dispatch(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH candidate AS (
  SELECT a.request_id FROM public.authenticated_requests a
  JOIN public.ingress_inbox i USING(participant,request_id)
  JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
  LEFT JOIN public.iso_processing_results r USING(participant,request_id)
  LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
  WHERE a.participant=actor AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
    AND (a.operation='pacs.028' OR EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
    AND (public.ipn_network_id() IS NULL OR EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering))
    AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
  ORDER BY a.accepted_at,a.request_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE
 SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp()
 RETURNING request_id
$$;

-- For production money operations, do not acknowledge an asynchronous WAL commit.
-- Synchronous replication availability is still an independently verified deployment requirement.
CREATE OR REPLACE FUNCTION gov_read_committed() RETURNS void LANGUAGE plpgsql AS $g$
BEGIN
 IF current_setting('transaction_isolation')<>'read committed'
 THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='P1402'; END IF;
 IF public.ipn_network_id() IS NOT NULL THEN
   PERFORM set_config('synchronous_commit',CASE WHEN current_setting('synchronous_commit')='remote_apply' THEN 'remote_apply' ELSE 'on' END,true);
 END IF;
END;
$g$;

CREATE INDEX iso_result_actor_processed ON iso_processing_results(participant,processed_at);
-- Receipt latency is durable admission-to-result time, not CPU execution or end-to-end settlement time.
CREATE FUNCTION clearing_receipt_metrics(actor text,window_seconds integer)
RETURNS TABLE(operation text,completed bigint,failed bigint,le_10ms bigint,le_100ms bigint,le_1s bigint,le_3s bigint,le_10s bigint,latency_seconds numeric)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT a.operation,count(*),count(*) FILTER (WHERE r.error_code IS NOT NULL),
   count(*) FILTER (WHERE r.processed_at-a.accepted_at<=interval '10 milliseconds'),
   count(*) FILTER (WHERE r.processed_at-a.accepted_at<=interval '100 milliseconds'),
   count(*) FILTER (WHERE r.processed_at-a.accepted_at<=interval '1 second'),
   count(*) FILTER (WHERE r.processed_at-a.accepted_at<=interval '3 seconds'),
   count(*) FILTER (WHERE r.processed_at-a.accepted_at<=interval '10 seconds'),
   sum(greatest(0,extract(epoch FROM r.processed_at-a.accepted_at)))
 FROM public.iso_processing_results r JOIN public.authenticated_requests a USING(participant,request_id)
 WHERE public.ipn_exclusive_service_role('ipn_app') AND window_seconds BETWEEN 10 AND 3600
   AND r.participant=actor AND r.processed_at>=statement_timestamp()-window_seconds*interval '1 second'
   AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
 GROUP BY a.operation ORDER BY a.operation
$$;
REVOKE ALL ON FUNCTION clearing_receipt_metrics(text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION clearing_receipt_metrics(text,integer) TO ipn_app;

-- Called on every physical pooled connection (also after failover or reconnection).
CREATE FUNCTION ipn_assert_connection_network(expected text) RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.ipn_network_id() IS DISTINCT FROM expected
 THEN RAISE EXCEPTION 'IPN network identity mismatch' USING ERRCODE='28000'; END IF;
 IF expected IS NOT NULL AND pg_is_in_recovery()
 THEN RAISE EXCEPTION 'production requires a primary database' USING ERRCODE='25006'; END IF;
END $$;
REVOKE ALL ON FUNCTION ipn_assert_connection_network(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_assert_connection_network(text) TO ipn_app,ipn_gateway,ipn_authority,ipn_finality,
 ipn_witness,ipn_recovery_reader,ipn_maker,ipn_checker,ipn_emergency,ipn_security_monitor,ipn_security_auditor,ipn_risk_worker,ipn_risk_reader;
