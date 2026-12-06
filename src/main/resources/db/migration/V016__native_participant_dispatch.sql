-- Native common-protocol inbox dispatch. No translation dependency.
CREATE TABLE native_dispatch_leases (
 participant text NOT NULL, request_id uuid NOT NULL,
 next_attempt timestamptz NOT NULL, attempts bigint NOT NULL CHECK(attempts>0),
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE INDEX native_dispatch_admission ON authenticated_requests(participant,accepted_at,request_id)
 WHERE operation IN ('pacs.008','pacs.002','pacs.028','pacs.004');
CREATE FUNCTION claim_native_dispatch(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH candidate AS (
  SELECT a.request_id FROM public.authenticated_requests a
  JOIN public.ingress_inbox i USING(participant,request_id)
  JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
  LEFT JOIN public.iso_processing_results r USING(participant,request_id)
  LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
  WHERE a.participant=actor AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
    AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
  ORDER BY a.accepted_at,a.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+interval '15 seconds',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE
 SET next_attempt=clock_timestamp()+interval '15 seconds',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp()
 RETURNING request_id
$$;
REVOKE ALL ON FUNCTION claim_native_dispatch(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_native_dispatch(text) TO ipn_app;

-- Directory exposes routability, never balances or customer account data.
CREATE FUNCTION native_participant_available(actor text,target text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM public.participants p JOIN public.positions z ON z.participant=p.id
 WHERE p.id=target AND p.status='ACTIVE')
 AND EXISTS(SELECT 1 FROM public.participants p WHERE p.id=actor AND p.status='ACTIVE')
 AND EXISTS(SELECT 1 FROM public.governance_controls WHERE scope='*')
 AND NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE paused AND scope IN ('*',actor,target))
$$;
REVOKE ALL ON FUNCTION native_participant_available(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_participant_available(text,text) TO ipn_app;

-- Only the receiving participant may retrieve an outstanding native payment.
-- Match the accepted result and its exact business receipt digest. Never synthesize
-- account details, deliver an already final payment, or expose translated payloads.
CREATE FUNCTION native_payment_delivery(actor text,transfer_id uuid)
RETURNS TABLE(operation text,body bytea,sender text,source_request uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT a.operation,i.body,t.sender,a.request_id
 FROM public.transfers t
 JOIN public.participants p ON p.id=t.receiver AND p.status='ACTIVE'
 JOIN public.participants s ON s.id=t.sender AND s.status='ACTIVE'
 JOIN public.iso_processing_results r ON r.uetr=t.id AND r.participant=t.sender AND r.status='PDNG'
 JOIN public.authenticated_requests a ON a.participant=r.participant AND a.request_id=r.request_id
 JOIN public.ingress_inbox i ON i.participant=a.participant AND i.request_id=a.request_id
 JOIN public.iso_message_receipts m ON m.participant=a.participant AND m.uetr=t.id
  AND m.operation=a.operation AND m.body_hash=encode(sha256(i.body),'hex') AND m.status='PDNG'
 WHERE t.id=transfer_id AND t.receiver=actor AND t.state IN ('AWAITING','PENDING_INQUIRY')
 AND EXISTS(SELECT 1 FROM public.governance_controls WHERE scope='*')
 AND NOT EXISTS(SELECT 1 FROM public.governance_controls WHERE paused AND scope IN ('*',t.sender,t.receiver))
 AND a.operation IN ('pacs.008','pacs.004')
 ORDER BY a.accepted_at,a.request_id LIMIT 1
$$;
REVOKE ALL ON FUNCTION native_payment_delivery(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_payment_delivery(text,uuid) TO ipn_app;
