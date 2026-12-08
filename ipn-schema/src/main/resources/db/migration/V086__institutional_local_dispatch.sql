ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof',
 'ipn.liquidity.alerts','ipn.claim.local.dispatch'));

-- The production wire contract gains the read-only alert operation; everything else is as in V059.
CREATE OR REPLACE FUNCTION production_inbox_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.ipn_network_id() IS NOT NULL THEN
   PERFORM public.gov_read_committed();
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
   THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
   IF NEW.operation NOT IN (
    'pacs.008','pacs.002','pacs.028','pacs.004','ipn.status','ipn.events','ipn.delivery',
    'ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer',
    'ipn.cop.status','ipn.liquidity','ipn.finality','ipn.settlement.proof',
    'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.liquidity.alerts','ipn.claim.local.dispatch')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;

-- Participant-initiated pull of a committed local dispatch. This never creates a dispatch or moves money.
-- The receiver already owns the attempt and maps its own opaque account token to its customer.
CREATE FUNCTION gateway_claim_local_dispatch(actor text,aid uuid)
RETURNS TABLE(claim_id uuid,attempt_id uuid,receiver text,amount numeric,intent_digest text,account_digest text,
 identity_reference uuid,ownership_reference uuid,dispatched_at timestamptz,post_until timestamptz,state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cid uuid;stamp timestamptz;
BEGIN
 IF public.gateway_bound_actor() IS DISTINCT FROM actor THEN RAISE EXCEPTION 'participant scope rejected' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM public.gov_assert_open(actor,actor);
 SELECT d.claim_id INTO cid FROM public.id_claim_local_dispatch d
 JOIN public.id_claim_holds h ON h.claim_id=d.claim_id
 JOIN public.id_claim_redemption_authorizations a ON a.attempt_id=d.attempt_id AND a.claim_id=d.claim_id
 WHERE d.attempt_id=aid AND h.sponsor=actor AND a.receiver=actor;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 stamp:=clock_timestamp();
 RETURN QUERY SELECT d.claim_id,d.attempt_id,a.receiver,h.amount,a.intent_digest,a.account_digest,
 a.identity_reference,a.ownership_reference,d.dispatched_at,
 CASE WHEN r.claim_id IS NULL AND l.claim_id IS NULL AND k.revoked_at IS NULL AND v.revoked_at IS NULL
 AND rk.disabled_at IS NULL AND stamp>=greatest(k.valid_from,v.valid_from)
 AND stamp<least(a.usable_until,i.expires_at,k.valid_until,v.valid_until,
 a.identity_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second',
 a.ownership_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second')
 THEN least(a.usable_until,i.expires_at,k.valid_until,v.valid_until,
 a.identity_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second',
 a.ownership_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second')
 ELSE NULL END,
 CASE WHEN l.claim_id IS NOT NULL THEN 'LOCAL_COMPLETED'
 WHEN r.claim_id IS NOT NULL THEN 'LOCAL_CREDIT_ATTESTED'
 ELSE 'LOCAL_PENDING' END
 FROM public.id_claim_local_dispatch d JOIN public.id_claim_holds h ON h.claim_id=d.claim_id
 JOIN public.id_claim_intents i ON i.claim_id=d.claim_id AND i.sponsor=h.sponsor AND i.amount=h.amount
 JOIN public.id_claim_redemption_authorizations a ON a.claim_id=d.claim_id AND a.attempt_id=d.attempt_id AND a.intent_digest=i.intent_digest
 JOIN public.claim_payout_keys rk ON rk.receiver=a.receiver AND rk.key_id=a.receiver_key
 JOIN public.participant_signing_keys k ON k.participant=rk.receiver AND k.key_id=rk.key_id
 JOIN public.claim_ivsp_keys v ON v.provider=a.provider AND v.key_id=a.provider_key
 LEFT JOIN public.id_claim_local_receipts r ON r.claim_id=d.claim_id
 LEFT JOIN public.id_claim_local_releases l ON l.claim_id=d.claim_id
 WHERE d.claim_id=cid AND d.attempt_id=aid AND h.sponsor=actor AND a.receiver=actor
 AND d.dispatched_at>=a.authorized_at AND d.dispatched_at<a.usable_until
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=d.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=d.claim_id)
 FOR SHARE OF rk,k,v;
END $$;
REVOKE ALL ON FUNCTION gateway_claim_local_dispatch(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_claim_local_dispatch(text,uuid) TO ipn_gateway;
