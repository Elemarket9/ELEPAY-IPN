-- Partner attempt status (V089) learns the definitive local non-credit closure (V088).
-- NOT_CREDITED means the receiving institution has permanently closed the attempt and independently reconciled
-- that no customer credit occurred. The funds stay reserved (V088 has no release); it is not a refund, not a
-- retry signal and not a failure the app may resubmit. Without this, such an attempt would show PROCESSING forever.
CREATE OR REPLACE FUNCTION gateway_claim_status(actor text,aid uuid)
RETURNS TABLE(claim_id uuid,receiver text,amount numeric,route text,state text,usable_until timestamptz,paid_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.gateway_bound_actor() IS DISTINCT FROM actor THEN RAISE EXCEPTION 'participant scope rejected' USING ERRCODE='42501'; END IF;
 RETURN QUERY
 SELECT a.claim_id,a.receiver,h.amount,
  CASE WHEN a.receiver=h.sponsor THEN 'LOCAL' ELSE 'INTERBANK' END,
  CASE
   WHEN lr.claim_id IS NOT NULL OR cr.claim_id IS NOT NULL THEN 'PAID'
   WHEN nc.claim_id IS NOT NULL THEN 'NOT_CREDITED'
   WHEN x.claim_id IS NOT NULL AND t.state='REJECTED' THEN 'RETURNED'
   WHEN x.claim_id IS NOT NULL OR d.claim_id IS NOT NULL THEN 'PROCESSING'
   WHEN e.claim_id IS NOT NULL THEN 'EXPIRED'
   WHEN a.usable_until>clock_timestamp() THEN 'AUTHORIZED'
   ELSE 'AUTHORIZATION_EXPIRED' END,
  a.usable_until,coalesce(lr.credited_at,cr.credited_at)
 FROM public.id_claim_redemption_authorizations a
 JOIN public.id_claim_holds h ON h.claim_id=a.claim_id
 LEFT JOIN public.id_claim_conversions x ON x.claim_id=a.claim_id AND x.attempt_id=a.attempt_id
 LEFT JOIN public.transfers t ON t.id=x.attempt_id
 LEFT JOIN public.id_claim_credit_receipts cr ON cr.claim_id=a.claim_id AND cr.attempt_id=a.attempt_id
 LEFT JOIN public.id_claim_local_dispatch d ON d.claim_id=a.claim_id AND d.attempt_id=a.attempt_id
 LEFT JOIN public.id_claim_local_receipts lr ON lr.claim_id=a.claim_id AND lr.attempt_id=a.attempt_id
 LEFT JOIN public.id_claim_local_noncredit nc ON nc.claim_id=a.claim_id AND nc.attempt_id=a.attempt_id
 LEFT JOIN public.id_claim_expirations e ON e.claim_id=a.claim_id
 WHERE a.attempt_id=aid AND (a.receiver=actor OR h.sponsor=actor);
END $$;
REVOKE ALL ON FUNCTION gateway_claim_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_claim_status(text,uuid) TO ipn_gateway;
