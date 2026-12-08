-- A request beyond a participant's first batch eligible rows cannot enter the global batch.
-- Bound input to the fair rank using the existing (participant,accepted_at,request_id) index.
-- Claim ownership, lease expiry, activation and the independent-role checks are unchanged.
CREATE OR REPLACE FUNCTION authority_pending() RETURNS TABLE(participant text,request_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE batch int:=public.ipn_setting('authority_batch_size')::int;
 cutoff timestamptz:=clock_timestamp();
 lease interval:=public.ipn_setting('authority_claim_lease_seconds')*interval '1 second';
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY
 WITH candidates AS (
   SELECT q.participant,q.request_id,q.accepted_at,q.priority FROM (
     SELECT q.participant,q.request_id,q.accepted_at,
            row_number() OVER (PARTITION BY q.participant ORDER BY q.accepted_at,q.request_id) AS priority
     FROM public.participants p
     CROSS JOIN LATERAL (
       SELECT pending.participant,pending.request_id,pending.accepted_at
       FROM public.authority_queue pending
       WHERE pending.participant=p.id AND (pending.claimed_until IS NULL OR pending.claimed_until<cutoff)
       ORDER BY pending.accepted_at,pending.request_id LIMIT batch
     ) q
     WHERE p.status='ACTIVE') q
   ORDER BY q.priority,q.accepted_at,q.participant,q.request_id LIMIT batch),
 claimed AS (
   UPDATE public.authority_queue q SET claimed_until=clock_timestamp()+lease
   FROM candidates c WHERE q.participant=c.participant AND q.request_id=c.request_id
     AND (q.claimed_until IS NULL OR q.claimed_until<clock_timestamp())
   RETURNING q.participant,q.request_id)
 SELECT c.participant,c.request_id FROM claimed k JOIN candidates c USING(participant,request_id)
 ORDER BY c.priority,c.accepted_at,c.participant,c.request_id;
END $$;
