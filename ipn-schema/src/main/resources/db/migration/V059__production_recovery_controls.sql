-- A local fence is not distributed consensus. External fencing of the previous primary is mandatory.
-- Stop accepting new production requests while recovering, and drain admission transactions on recovery_begin.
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
    'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION recovery_reader_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT public.ipn_exclusive_service_role('ipn_recovery_reader')
$$;
REVOKE ALL ON FUNCTION recovery_reader_authorized() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION recovery_reader_authorized() TO ipn_recovery_reader;

-- Narrow, read-only operator view. Does not expose customer information or grant table access.
CREATE FUNCTION recovery_status() RETURNS TABLE(epoch bigint,recovering boolean,paused boolean,revision bigint,journal_sequence bigint,journal_hash text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT (public.ipn_exclusive_service_role('ipn_emergency') OR public.ipn_exclusive_service_role('ipn_maker')
 OR public.ipn_exclusive_service_role('ipn_checker') OR public.ipn_exclusive_service_role('ipn_recovery_reader'))
 THEN RAISE EXCEPTION 'exclusive recovery role required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT r.epoch,r.recovering,g.paused,g.revision,h.seq,encode(h.hash,'hex')
 FROM public.recovery_state r CROSS JOIN public.chain_head h CROSS JOIN public.governance_controls g
 WHERE r.singleton AND h.singleton AND g.scope='*';
END $$;
REVOKE ALL ON FUNCTION recovery_status() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION recovery_status() TO ipn_emergency,ipn_maker,ipn_checker,ipn_recovery_reader;
