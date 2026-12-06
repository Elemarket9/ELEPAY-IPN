-- Separate read-only external audit identity. No pause, clearing or event-write authority.
CREATE ROLE ipn_security_auditor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_security_auditor;
CREATE FUNCTION security_auditor_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
 AND r.rolconnlimit BETWEEN 1 AND 8 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
 AND pg_has_role(session_user,'ipn_security_auditor','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_security_monitor','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_finality','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
$$;
CREATE FUNCTION security_audit_events(actor text,after_sequence bigint)
RETURNS TABLE(sequence bigint,request_id uuid,signal text,stamp text,previous_hash bytea,event_hash bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.security_auditor_authorized() THEN RAISE EXCEPTION 'security auditor required' USING ERRCODE='42501'; END IF;
 IF after_sequence IS NULL OR after_sequence<0 OR actor IS NULL OR
 NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid audit cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT e.sequence,e.request_id,e.signal,
 to_char(e.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 e.previous_hash,e.event_hash FROM public.security_events e
 WHERE e.participant=actor AND e.sequence>after_sequence ORDER BY e.sequence LIMIT 100;
END $$;
CREATE FUNCTION security_audit_head(actor text)
RETURNS TABLE(sequence bigint,hash bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.security_auditor_authorized() THEN RAISE EXCEPTION 'security auditor required' USING ERRCODE='42501'; END IF;
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid participant' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT coalesce(h.sequence,0),coalesce(h.hash,decode(repeat('00',32),'hex'))
 FROM (SELECT 1) x LEFT JOIN public.security_stream_head h ON h.participant=actor;
END $$;
CREATE OR REPLACE FUNCTION security_incident_feed(actor text,after_sequence bigint)
RETURNS TABLE(through_sequence bigint,detected_at timestamptz,hard_count bigint,soft_count bigint,action text,anchor_hash bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT(public.security_monitor_authorized() OR public.security_auditor_authorized()) THEN
 RAISE EXCEPTION 'security audit identity required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT i.through_sequence,i.detected_at,i.hard_count,i.soft_count,i.action,e.event_hash
 FROM public.security_incidents i JOIN public.security_events e ON e.participant=i.participant AND e.sequence=i.through_sequence
 WHERE i.participant=actor AND i.through_sequence>after_sequence ORDER BY i.through_sequence LIMIT 100;
END $$;
REVOKE ALL ON FUNCTION security_auditor_authorized(),security_audit_events(text,bigint),security_audit_head(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION security_auditor_authorized(),security_audit_events(text,bigint),security_audit_head(text),security_incident_feed(text,bigint) TO ipn_security_auditor;
