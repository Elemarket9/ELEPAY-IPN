-- Scope the clearing worker's deadline pass to its own outgoing transfers.
-- Keep the existing operator sweep for recovery. Neither path changes a balance.
CREATE INDEX transfers_expiry_by_sender ON transfers(sender,deadline,id) WHERE state='AWAITING';

CREATE FUNCTION ipn_sweep_overdue(p_sender text,p_limit int) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ids uuid[]; parties text[]; moved int; cutoff timestamptz:=statement_timestamp();
BEGIN
 IF p_limit IS NULL OR p_limit<1 OR p_limit>1000 THEN
   RAISE EXCEPTION 'expiry batch limit' USING ERRCODE='22023';
 END IF;
 IF p_sender IS NULL THEN
   SELECT array_agg(d.id) INTO ids FROM (
     SELECT t.id FROM public.transfers t WHERE t.state='AWAITING' AND t.deadline<=cutoff
     ORDER BY t.deadline,t.id LIMIT p_limit FOR UPDATE SKIP LOCKED) d;
 ELSE
   SELECT array_agg(d.id) INTO ids FROM (
     SELECT t.id FROM public.transfers t WHERE t.sender=p_sender AND t.state='AWAITING' AND t.deadline<=cutoff
     ORDER BY t.deadline,t.id LIMIT p_limit FOR UPDATE SKIP LOCKED) d;
 END IF;
 IF ids IS NULL THEN RETURN 0; END IF;
 SELECT array_agg(DISTINCT p.party ORDER BY p.party) INTO parties
   FROM public.transfers t CROSS JOIN LATERAL unnest(ARRAY[t.sender,t.receiver]) p(party) WHERE t.id=ANY(ids);
 PERFORM public.lock_participant_event_cursors(parties);
 UPDATE public.transfers SET state='PENDING_INQUIRY' WHERE id=ANY(ids);
 GET DIAGNOSTICS moved = ROW_COUNT;
 RETURN moved;
END $f$;
REVOKE ALL ON FUNCTION ipn_sweep_overdue(text,int) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ipn_mark_overdue(p_limit int) RETURNS int
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT public.ipn_sweep_overdue(NULL,p_limit)
$f$;

CREATE FUNCTION ipn_mark_overdue(p_sender text,p_limit int) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF p_sender IS NULL THEN RAISE EXCEPTION 'sender required' USING ERRCODE='22023'; END IF;
 RETURN public.ipn_sweep_overdue(p_sender,p_limit);
END $f$;
REVOKE ALL ON FUNCTION ipn_mark_overdue(text,int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_mark_overdue(text,int) TO ipn_app;
