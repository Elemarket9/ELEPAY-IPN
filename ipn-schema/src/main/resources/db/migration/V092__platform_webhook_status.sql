-- Tenant-scoped observation of existing webhook delivery; no new queue or delivery mutations.
CREATE FUNCTION claim_platform_webhook_status(cert text,eid uuid)
RETURNS TABLE(event_id uuid,claim_id uuid,platform_reference uuid,kind text,occurred_at timestamptz,
 attempts bigint,state text,acknowledged_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope record;
BEGIN
 SELECT * INTO scope FROM public.claim_platform_auth(cert);
 IF NOT FOUND THEN RAISE EXCEPTION 'platform scope rejected' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT e.event_id,e.claim_id,e.platform_reference,e.kind,e.occurred_at,coalesce(d.attempts,0::bigint),
 CASE WHEN d.acknowledged_at IS NOT NULL THEN 'ACKNOWLEDGED'
 WHEN d.event_id IS NULL THEN 'QUEUED'
 WHEN d.lease_until>statement_timestamp() THEN 'LEASED'
 WHEN d.next_at>statement_timestamp() THEN 'RETRY_SCHEDULED'
 ELSE 'PENDING_RETRY' END,d.acknowledged_at
 FROM public.claim_webhook_events e LEFT JOIN public.claim_webhook_delivery d ON d.event_id=e.event_id
 WHERE e.event_id=eid AND e.platform=scope.platform AND e.sponsor=scope.sponsor;
END $$;
REVOKE ALL ON FUNCTION claim_platform_webhook_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_webhook_status(text,uuid) TO ipn_claim_intake;
