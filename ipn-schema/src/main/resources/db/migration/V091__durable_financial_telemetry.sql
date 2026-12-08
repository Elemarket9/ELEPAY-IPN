-- Aggregate-only telemetry. No payment procedure, financial table grant, trigger, index or hot-path change.
CREATE ROLE ipn_telemetry_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_telemetry_reader;
GRANT EXECUTE ON FUNCTION ipn_network_id() TO ipn_telemetry_reader;

CREATE FUNCTION durable_telemetry_reader_ok() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_roles u WHERE u.rolname=session_user AND u.rolcanlogin
   AND u.rolconnlimit BETWEEN 1 AND 2
   AND NOT(u.rolsuper OR u.rolcreaterole OR u.rolcreatedb OR u.rolreplication OR u.rolbypassrls)
   AND pg_has_role(u.oid,'ipn_telemetry_reader','MEMBER')
   AND NOT EXISTS(SELECT 1 FROM pg_roles g WHERE g.oid<>u.oid AND g.rolname<>'ipn_telemetry_reader'
     AND pg_has_role(u.oid,g.oid,'MEMBER')))
 AND NOT has_schema_privilege(session_user,'public','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace
   WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f')
   AND (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
     OR has_any_column_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
$$;
REVOKE ALL ON FUNCTION durable_telemetry_reader_ok() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION durable_telemetry_reader_ok() TO ipn_telemetry_reader;

CREATE FUNCTION durable_financial_telemetry(row_cap integer)
RETURNS TABLE(observed_at timestamptz, journal_postings bigint, authority_count bigint, authority_sample_age_ms bigint,
 dispatch_count bigint, dispatch_sample_age_ms bigint, outstanding_count bigint, outstanding_sample_age_ms bigint,
 lock_waiting_backends bigint, lock_sample_age_ms bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz:=statement_timestamp();
BEGIN
 IF NOT public.durable_telemetry_reader_ok() THEN RAISE EXCEPTION 'exclusive telemetry reader required' USING ERRCODE='42501'; END IF;
 IF row_cap IS NULL OR row_cap NOT BETWEEN 1 AND 100000 THEN RAISE EXCEPTION 'invalid sample cap' USING ERRCODE='22023'; END IF;
 IF public.ipn_network_id() IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='55000'; END IF;
 -- LIMIT cap+1 signals truncation. The age is the maximum observed among sampled rows,
 -- not the exact global oldest when truncated. No lock acquisition on money rows.
 RETURN QUERY
 WITH a AS MATERIALIZED (SELECT q.accepted_at AS since FROM public.authority_queue q LIMIT row_cap+1),
 d AS MATERIALIZED (SELECT q.accepted_at AS since FROM public.dispatch_queue q LIMIT row_cap+1),
 t AS MATERIALIZED (SELECT tr.created_at AS since FROM public.transfers tr WHERE tr.state IN ('AWAITING','PENDING_INQUIRY') LIMIT row_cap+1),
 l AS MATERIALIZED (SELECT DISTINCT ON (k.pid) k.pid,k.waitstart
   FROM pg_locks k JOIN pg_stat_activity s ON s.pid=k.pid
   WHERE NOT k.granted AND k.waitstart IS NOT NULL AND s.datname=current_database()
   ORDER BY k.pid,k.waitstart)
 SELECT stamp,(SELECT sum(h.seq)::bigint FROM public.journal_heads h HAVING count(*)=64),
   (SELECT count(*) FROM a),(SELECT greatest(0,floor(extract(epoch FROM stamp-min(since))*1000))::bigint FROM a HAVING count(*)>0),
   (SELECT count(*) FROM d),(SELECT greatest(0,floor(extract(epoch FROM stamp-min(since))*1000))::bigint FROM d HAVING count(*)>0),
   (SELECT count(*) FROM t),(SELECT greatest(0,floor(extract(epoch FROM stamp-min(since))*1000))::bigint FROM t HAVING count(*)>0),
   (SELECT count(*) FROM l),(SELECT greatest(0,floor(extract(epoch FROM stamp-min(waitstart))*1000))::bigint FROM l HAVING count(*)>0);
END $$;
REVOKE ALL ON FUNCTION durable_financial_telemetry(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION durable_financial_telemetry(integer) TO ipn_telemetry_reader;
