-- Durable candidate query for same-institution (LOCAL) claim dispatch fencing (ipn_claim_local_begin).
-- Exclusive to the clearing role (ipn_app); never exposed to PUBLIC or authority roles.
CREATE FUNCTION claim_worker_local_begin_candidates(actor text, after_attempt uuid, lim integer)
RETURNS TABLE(attempt_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 IF actor IS NULL OR actor !~ '^[A-Z0-9][A-Z0-9-]{0,31}$' OR lim IS NULL OR lim NOT BETWEEN 1 AND 1000
 THEN RAISE EXCEPTION 'invalid claim worker page' USING ERRCODE='22023'; END IF;
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 RETURN QUERY SELECT a.attempt_id
 FROM public.id_claim_redemption_authorizations a
 JOIN public.id_claim_holds h ON h.claim_id=a.claim_id AND h.sponsor=a.receiver
 JOIN public.id_claim_intents i ON i.claim_id=a.claim_id AND i.sponsor=h.sponsor
 WHERE h.sponsor=actor AND (after_attempt IS NULL OR a.attempt_id>after_attempt)
 AND statement_timestamp()<least(a.usable_until,i.expires_at)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch d WHERE d.claim_id=a.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=a.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=a.claim_id)
 ORDER BY a.attempt_id LIMIT lim;
END $$;
REVOKE ALL ON FUNCTION claim_worker_local_begin_candidates(text,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_worker_local_begin_candidates(text,uuid,integer) TO ipn_app;
