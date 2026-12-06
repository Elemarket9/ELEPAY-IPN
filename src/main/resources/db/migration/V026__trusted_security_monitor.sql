-- Trusted security telemetry and narrowly scoped automated containment.
CREATE ROLE ipn_security_monitor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_security_monitor;
CREATE TABLE security_policy(
 participant text PRIMARY KEY REFERENCES participants(id),
 auto_pause boolean NOT NULL DEFAULT false,
 hard_threshold integer NOT NULL DEFAULT 3 CHECK(hard_threshold BETWEEN 2 AND 1000),
 soft_threshold integer NOT NULL DEFAULT 20 CHECK(soft_threshold BETWEEN 2 AND 10000),
 window_seconds integer NOT NULL DEFAULT 60 CHECK(window_seconds BETWEEN 10 AND 600)
);
CREATE TABLE security_stream_head(
 participant text PRIMARY KEY REFERENCES participants(id),sequence bigint NOT NULL CHECK(sequence>=0),
 hash bytea NOT NULL CHECK(octet_length(hash)=32)
);
CREATE TABLE security_events(
 participant text NOT NULL,sequence bigint NOT NULL,request_id uuid NOT NULL,
 signal text NOT NULL CHECK(signal IN ('DIGEST_MISMATCH','SIGNATURE_INVALID','CREDENTIAL_INVALID','MESSAGE_REJECTED','IDENTITY_CONFLICT')),
 observed_at timestamptz NOT NULL,previous_hash bytea NOT NULL CHECK(octet_length(previous_hash)=32),
 event_hash bytea NOT NULL CHECK(octet_length(event_hash)=32),
 PRIMARY KEY(participant,sequence),UNIQUE(participant,request_id,signal),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE INDEX security_events_time ON security_events(participant,observed_at);
CREATE TRIGGER security_event_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON security_events
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TABLE security_incidents(
 participant text NOT NULL REFERENCES participants(id),through_sequence bigint NOT NULL,
 detected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 hard_count bigint NOT NULL,soft_count bigint NOT NULL,
 action text NOT NULL CHECK(action IN ('ALERT','SCOPED_PAUSE','ALREADY_PAUSED')),
 PRIMARY KEY(participant,through_sequence),
 FOREIGN KEY(participant,through_sequence) REFERENCES security_events(participant,sequence)
);
CREATE TRIGGER security_incident_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON security_incidents
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON security_policy,security_stream_head,security_events,security_incidents FROM PUBLIC,ipn_app,ipn_gateway,ipn_security_monitor;

CREATE FUNCTION security_record(actor text,req uuid,kind text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n bigint; prev bytea; h bytea; stamp timestamptz;
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 IF kind IS NULL OR kind NOT IN ('DIGEST_MISMATCH','SIGNATURE_INVALID','CREDENTIAL_INVALID','MESSAGE_REJECTED','IDENTITY_CONFLICT')
 THEN RAISE EXCEPTION 'invalid security signal' USING ERRCODE='22023'; END IF;
 INSERT INTO public.security_stream_head VALUES(actor,0,decode(repeat('00',32),'hex')) ON CONFLICT DO NOTHING;
 SELECT sequence,hash INTO STRICT n,prev FROM public.security_stream_head WHERE participant=actor FOR UPDATE;
 IF EXISTS(SELECT 1 FROM public.security_events WHERE participant=actor AND request_id=req AND signal=kind) THEN RETURN; END IF;
 n:=n+1;stamp:=clock_timestamp();
 h:=sha256(prev||convert_to(concat_ws(chr(10),'ELEPAY-IPN-SECURITY-EVENT-V1',actor,n::text,req::text,kind,
 to_char(stamp AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')),'UTF8'));
 INSERT INTO public.security_events VALUES(actor,n,req,kind,stamp,prev,h);
 UPDATE public.security_stream_head SET sequence=n,hash=h WHERE participant=actor;
END $$;
REVOKE ALL ON FUNCTION security_record(text,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION security_record(text,uuid,text) TO ipn_app;

CREATE FUNCTION security_monitor_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
 AND r.rolconnlimit BETWEEN 1 AND 8 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
 AND pg_has_role(session_user,'ipn_security_monitor','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_finality','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
$$;
CREATE FUNCTION security_evaluate(actor text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE p public.security_policy%ROWTYPE; cutoff bigint; highwater bigint; hard bigint; soft bigint; result text; paused_now boolean;
BEGIN
 IF NOT public.security_monitor_authorized() THEN RAISE EXCEPTION 'security monitor required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR actor='*' OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid participant' USING ERRCODE='22023'; END IF;
 -- Serialize evaluations for the affected member only. Never lock the event head
 -- while acquiring the monetary gate (writers may append telemetry).
 PERFORM pg_advisory_xact_lock(140026,hashtext(actor));
 SELECT * INTO p FROM public.security_policy WHERE participant=actor;
 IF NOT FOUND THEN p.auto_pause:=false;p.hard_threshold:=3;p.soft_threshold:=20;p.window_seconds:=60; END IF;
 SELECT coalesce(max(through_sequence),0) INTO cutoff FROM public.security_incidents WHERE participant=actor;
 SELECT max(sequence),count(DISTINCT request_id) FILTER(WHERE signal IN ('DIGEST_MISMATCH','SIGNATURE_INVALID')),
 count(DISTINCT request_id) FILTER(WHERE signal IN ('CREDENTIAL_INVALID','MESSAGE_REJECTED','IDENTITY_CONFLICT'))
 INTO highwater,hard,soft FROM public.security_events WHERE participant=actor AND sequence>cutoff
 AND observed_at>=clock_timestamp()-make_interval(secs=>p.window_seconds);
 IF highwater IS NULL OR (hard<p.hard_threshold AND soft<p.soft_threshold) THEN RETURN 'NONE'; END IF;
 result:='ALERT';
 IF p.auto_pause AND hard>=p.hard_threshold THEN
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   PERFORM pg_advisory_xact_lock(140015,hashtext(actor));
   SELECT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope=actor AND paused) INTO paused_now;
   IF paused_now THEN result:='ALREADY_PAUSED';
   ELSE
     INSERT INTO public.governance_controls AS g VALUES(actor,true,1)
       ON CONFLICT(scope) DO UPDATE SET paused=true,revision=g.revision+1;
     INSERT INTO public.governance_audit(action,actor,target,reason)
       VALUES('AUTO_SCOPED_PAUSE',session_user,actor,'Independent cryptographic verification failures');
     result:='SCOPED_PAUSE';
   END IF;
 END IF;
 INSERT INTO public.security_incidents(participant,through_sequence,hard_count,soft_count,action)
 VALUES(actor,highwater,hard,soft,result);
 RETURN result;
END $$;
CREATE FUNCTION security_members() RETURNS TABLE(participant text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.security_monitor_authorized() THEN RAISE EXCEPTION 'security monitor required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT p.id FROM public.participants p ORDER BY p.id;
END $$;
CREATE FUNCTION security_incident_feed(actor text,after_sequence bigint)
RETURNS TABLE(through_sequence bigint,detected_at timestamptz,hard_count bigint,soft_count bigint,action text,anchor_hash bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.security_monitor_authorized() THEN RAISE EXCEPTION 'security monitor required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT i.through_sequence,i.detected_at,i.hard_count,i.soft_count,i.action,e.event_hash
 FROM public.security_incidents i JOIN public.security_events e ON e.participant=i.participant AND e.sequence=i.through_sequence
 WHERE i.participant=actor AND i.through_sequence>after_sequence ORDER BY i.through_sequence LIMIT 100;
END $$;
REVOKE ALL ON FUNCTION security_monitor_authorized(),security_evaluate(text),security_members(),security_incident_feed(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION security_monitor_authorized(),security_evaluate(text),security_members(),security_incident_feed(text,bigint) TO ipn_security_monitor;
