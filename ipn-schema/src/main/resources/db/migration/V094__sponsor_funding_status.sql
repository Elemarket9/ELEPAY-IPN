-- Read-only exact claim/request inquiry on the existing independent authority host.
-- No raw identity tag, account token, signature, or customer identifier is disclosed.
CREATE FUNCTION claim_sponsor_funding_status(actor text,cert text,cid uuid,rid uuid)
RETURNS TABLE(claim_id uuid,platform text,platform_reference uuid,amount numeric,purpose text,
 expires_at timestamptz,intent_digest text,request_recorded boolean,request_verified_at timestamptz,
 effective_request uuid,effective_signed_at timestamptz,reserved_at timestamptz,state text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.participant_certificates c WHERE c.participant=actor
   AND c.fingerprint=cert AND c.revoked_at IS NULL
   AND c.valid_from<=statement_timestamp() AND c.valid_until>statement_timestamp())
 THEN RETURN; END IF;
 RETURN QUERY SELECT i.claim_id,i.platform,i.platform_reference,i.amount,i.purpose,i.expires_at,i.intent_digest,
   original.request_id IS NOT NULL,original.verified_at,a.request_id,a.signed_at,h.reserved_at,
   CASE WHEN lr.claim_id IS NOT NULL THEN 'LOCAL_RELEASE_RECORDED'
        WHEN nc.claim_id IS NOT NULL THEN 'LOCAL_NONCREDIT_UNDER_REVIEW'
        WHEN ld.claim_id IS NOT NULL THEN 'LOCAL_DISPATCH_RECORDED'
        WHEN x.claim_id IS NOT NULL THEN 'INTERBANK_CONVERSION_RECORDED'
        WHEN e.claim_id IS NOT NULL THEN 'EXPIRED_RELEASED'
        WHEN h.claim_id IS NOT NULL AND i.expires_at<=statement_timestamp() THEN 'EXPIRY_PENDING_RELEASE'
        WHEN h.claim_id IS NOT NULL THEN 'RESERVED'
        WHEN i.expires_at<=statement_timestamp() THEN 'INTENT_EXPIRED'
        WHEN b.claim_id IS NOT NULL AND fx.claim_id IS NULL THEN 'AWAITING_FX_EXECUTION'
        WHEN a.claim_id IS NULL THEN 'PENDING_FUNDING'
        WHEN a.signed_at<statement_timestamp()-interval '30 seconds' THEN 'AUTHORIZATION_STALE'
        ELSE 'AUTHORIZED_NOT_RESERVED' END
 FROM public.id_claim_intents i
 LEFT JOIN LATERAL (
   SELECT f.request_id,f.signed_at,f.claim_id FROM public.claim_effective_funding f WHERE f.claim_id=i.claim_id
 ) a ON true
 LEFT JOIN LATERAL (
   SELECT f.request_id,f.verified_at FROM public.id_claim_funding_authorizations f
    WHERE f.claim_id=i.claim_id AND f.sponsor=actor AND f.request_id=rid
   UNION ALL SELECT f.request_id,f.verified_at FROM public.id_claim_funding_renewals f
    WHERE f.claim_id=i.claim_id AND f.sponsor=actor AND f.request_id=rid
 ) original ON true
 LEFT JOIN public.id_claim_holds h ON h.claim_id=i.claim_id
 LEFT JOIN public.id_claim_expirations e ON e.claim_id=i.claim_id
 LEFT JOIN public.id_claim_conversions x ON x.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_dispatch ld ON ld.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_releases lr ON lr.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_noncredit nc ON nc.claim_id=i.claim_id
 LEFT JOIN public.claim_fx_bindings b ON b.claim_id=i.claim_id
 LEFT JOIN public.claim_fx_execution_receipts fx ON fx.claim_id=i.claim_id
 WHERE i.claim_id=cid AND i.sponsor=actor;
END $$;
REVOKE ALL ON FUNCTION claim_sponsor_funding_status(text,text,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_sponsor_funding_status(text,text,uuid,uuid) TO ipn_authority;
