-- Expose recall (camt.056, camt.029) and request-to-pay (pain.013, pain.014) on the native gateway
-- and dispatch queue. None of these four operations reserve or move money directly; IsoClearingProcessor
-- still verifies the participant's hybrid signature from the immutable inbox before recording state.

CREATE OR REPLACE FUNCTION production_inbox_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.ipn_network_id() IS NOT NULL THEN
   PERFORM public.gov_read_committed();
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
   THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
   IF NEW.operation NOT IN (
    'pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014',
    'ipn.status','ipn.events','ipn.delivery',
    'ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer',
    'ipn.cop.status','ipn.liquidity','ipn.finality','ipn.settlement.proof',
    'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.liquidity.alerts','ipn.claim.local.dispatch',
    'ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION production_inbox_guard() FROM PUBLIC;

CREATE OR REPLACE FUNCTION dispatch_enqueue_admitted() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO public.dispatch_queue(participant,request_id,lane,accepted_at)
 SELECT a.participant,a.request_id,
        CASE WHEN a.operation IN ('pacs.028','camt.056','camt.029','pain.013','pain.014') THEN 'PAYMENT' ELSE 'COP' END,
        a.accepted_at
 FROM public.authenticated_requests a
 WHERE a.participant=NEW.participant AND a.request_id=NEW.request_id
   AND a.operation IN ('pacs.028','camt.056','camt.029','pain.013','pain.014','ipn.cop.request','ipn.cop.answer')
 ON CONFLICT DO NOTHING;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION dispatch_enqueue_admitted() FROM PUBLIC;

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
  WHERE q.participant=actor AND q.lane='PAYMENT'
    AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014')
    AND (a.operation IN ('pacs.028','camt.056','camt.029','pain.013','pain.014')
         OR EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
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
REVOKE ALL ON FUNCTION claim_native_dispatch(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_native_dispatch(text) TO ipn_app;

CREATE OR REPLACE FUNCTION gateway_status(actor text,req uuid)
RETURNS TABLE(uetr uuid,status text,error_code text,admitted boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT r.uetr,r.status,r.error_code,
 EXISTS(SELECT 1 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req
   AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014'))
 FROM (SELECT 1) x LEFT JOIN public.iso_processing_results r ON r.participant=actor AND r.request_id=req;
END $$;
REVOKE ALL ON FUNCTION gateway_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_status(text,uuid) TO ipn_gateway;
