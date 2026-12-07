-- Restart-safe work discovery from committed source records, not an independently mutable queue.
-- Existing clearing procedures remain the only financial mutation path.
CREATE INDEX claim_worker_sponsor_id ON id_claim_intents(sponsor,claim_id);
CREATE FUNCTION claim_worker_candidates(actor text,action text,after_id uuid,lim integer)
RETURNS TABLE(claim_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 IF actor IS NULL OR actor !~ '^[A-Z0-9][A-Z0-9-]{0,31}$' OR lim IS NULL OR lim NOT BETWEEN 1 AND 1000
 THEN RAISE EXCEPTION 'invalid claim worker page' USING ERRCODE='22023'; END IF;
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 IF action='RESERVE' THEN
  RETURN QUERY SELECT i.claim_id FROM public.id_claim_intents i
  JOIN public.id_claim_funding_authorizations a ON a.claim_id=i.claim_id AND a.sponsor=i.sponsor AND a.intent_digest=i.intent_digest
  WHERE i.sponsor=actor AND (after_id IS NULL OR i.claim_id>after_id)
  AND i.expires_at>statement_timestamp() AND a.signed_at>=statement_timestamp()-interval '30 seconds'
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_holds h WHERE h.claim_id=i.claim_id)
  ORDER BY i.claim_id LIMIT lim;
 ELSIF action='EXPIRE' THEN
  RETURN QUERY SELECT i.claim_id FROM public.id_claim_intents i
  JOIN public.id_claim_holds h ON h.claim_id=i.claim_id AND h.sponsor=i.sponsor
  WHERE i.sponsor=actor AND (after_id IS NULL OR i.claim_id>after_id) AND i.expires_at<=statement_timestamp()
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch d WHERE d.claim_id=i.claim_id)
  ORDER BY i.claim_id LIMIT lim;
 ELSIF action='FINISH_LOCAL' THEN
  RETURN QUERY SELECT i.claim_id FROM public.id_claim_intents i
  JOIN public.id_claim_local_receipts r ON r.claim_id=i.claim_id AND r.receiver=i.sponsor
  WHERE i.sponsor=actor AND (after_id IS NULL OR i.claim_id>after_id)
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_releases l WHERE l.claim_id=i.claim_id)
  ORDER BY i.claim_id LIMIT lim;
 ELSE RAISE EXCEPTION 'invalid claim worker action' USING ERRCODE='22023';
 END IF;
END $$;
REVOKE ALL ON FUNCTION claim_worker_candidates(text,text,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_worker_candidates(text,text,uuid,integer) TO ipn_app;

-- Counts only, so operators can detect evidence that needs intervention instead of silently dropping it.
CREATE FUNCTION claim_worker_backlog(actor text)
RETURNS TABLE(stale_funding bigint,unknown_local_credit bigint,expired_unreleased bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT
 (SELECT count(*) FROM public.id_claim_intents i JOIN public.id_claim_funding_authorizations a ON a.claim_id=i.claim_id
 WHERE i.sponsor=actor AND a.signed_at<statement_timestamp()-interval '30 seconds'
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_holds h WHERE h.claim_id=i.claim_id)),
 (SELECT count(*) FROM public.id_claim_local_dispatch d JOIN public.id_claim_intents i ON i.claim_id=d.claim_id
 WHERE i.sponsor=actor AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_receipts r WHERE r.claim_id=d.claim_id)),
 (SELECT count(*) FROM public.id_claim_intents i JOIN public.id_claim_holds h ON h.claim_id=i.claim_id
 WHERE i.sponsor=actor AND i.expires_at<=statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch d WHERE d.claim_id=i.claim_id));
END $$;
REVOKE ALL ON FUNCTION claim_worker_backlog(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_worker_backlog(text) TO ipn_app;
