-- Prefer one queued instruction per institution before taking the next from the same institution.
-- Bounded lateral scan per active participant; existing signed verification and money permissions are unchanged.
CREATE INDEX authority_pending_order ON authenticated_requests(participant,accepted_at,request_id)
 WHERE operation IN ('pacs.008','pacs.004','pacs.002','ipn.customer.review','ipn.transfer','ipn.decision');

CREATE OR REPLACE FUNCTION authority_pending() RETURNS TABLE(participant text,request_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE batch int:=public.ipn_setting('authority_batch_size')::int;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT q.participant,q.request_id FROM public.participants p
 CROSS JOIN LATERAL (
   SELECT a.participant,a.request_id,a.accepted_at,
     row_number() OVER (ORDER BY a.accepted_at,a.request_id) AS priority
   FROM public.authenticated_requests a
   JOIN public.ingress_inbox i USING(participant,request_id)
   WHERE a.participant=p.id
    AND a.operation IN ('pacs.008','pacs.004','pacs.002','ipn.customer.review','ipn.transfer','ipn.decision')
    AND NOT EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id)
   ORDER BY a.accepted_at,a.request_id LIMIT batch
 ) q
 WHERE p.status='ACTIVE'
 ORDER BY q.priority,q.accepted_at,q.participant,q.request_id LIMIT batch;
END $$;
