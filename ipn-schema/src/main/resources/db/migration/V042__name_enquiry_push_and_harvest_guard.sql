-- Name enquiry: push delivery and anti-harvesting.
--
-- Push. Each participant gateway, and each participant's clearing worker, gets a private random
-- notification channel. Only database functions know the names (pg_notify needs no privilege, so a fixed
-- name would let any login send spurious wake-ups or learn traffic timing). The flow is then:
--   bank A's request admitted     -> wake A's clearing worker (verifies signatures at once)
--   lookup created for bank B     -> wake B's gateway: a waiting /v1/cop/pending returns immediately
--   B's answer admitted           -> wake B's clearing worker
--   answer stored                 -> wake A's gateway: a waiting /v1/cop/status returns immediately
-- Workers and gateways still re-check on a timer, so a lost notification only costs latency.
--
-- Anti-harvesting. Someone guessing account numbers to collect names gets mostly NOT_FOUND answers.
-- When a sending institution's NOT_FOUND answers in the window reach both the count and the share in
-- ipn_settings, its name enquiries are suspended for name_enquiry_block_seconds, and a NAME_HARVESTING
-- event goes into its tamper-evident security stream (exported by the audit feed). Payments are not paused.

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('name_enquiry_harvest_window_seconds',3600,'seconds',300,86400,'Look-back window for spotting name harvesting: NOT_FOUND answers to one sending institution are counted over this period.'),
 ('name_enquiry_harvest_not_found',15,'count',3,100000,'NOT_FOUND answers within the window at which a sending institution is suspected of guessing account numbers.'),
 ('name_enquiry_harvest_ratio_percent',40,'count',1,100,'Share of NOT_FOUND among all answers in the window (percent) that must also be reached before suspension.'),
 ('name_enquiry_block_seconds',900,'seconds',60,86400,'How long a sending institution suspected of name harvesting may not send name enquiries. The owner can lift it early.');

CREATE TABLE ipn_notify_channels(
 kind text NOT NULL CHECK(kind IN ('GATEWAY','CLEARING')),
 participant text NOT NULL REFERENCES participants(id),
 channel text NOT NULL UNIQUE CHECK(channel ~ '^ipn_[0-9a-f]{32}$'),
 PRIMARY KEY(kind,participant)
);
REVOKE ALL ON ipn_notify_channels FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON ipn_notify_channels TO ipn_recovery_reader;   -- offline checkpoint covers every table
CREATE FUNCTION native_notify_channel(k text,p text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ch text;
BEGIN
 SELECT channel INTO ch FROM public.ipn_notify_channels WHERE kind=k AND participant=p;
 IF ch IS NOT NULL THEN RETURN ch; END IF;
 INSERT INTO public.ipn_notify_channels VALUES(k,p,'ipn_'||replace(gen_random_uuid()::text,'-',''))
 ON CONFLICT(kind,participant) DO NOTHING;
 SELECT channel INTO STRICT ch FROM public.ipn_notify_channels WHERE kind=k AND participant=p;
 RETURN ch;
END $$;
REVOKE ALL ON FUNCTION native_notify_channel(text,text) FROM PUBLIC;
CREATE FUNCTION gateway_notify_channel(actor text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN public.native_notify_channel('GATEWAY',actor);
END $$;
CREATE FUNCTION clearing_notify_channel(actor text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 RETURN public.native_notify_channel('CLEARING',actor);
END $$;
REVOKE ALL ON FUNCTION gateway_notify_channel(text),clearing_notify_channel(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_notify_channel(text) TO ipn_gateway,ipn_app;
GRANT EXECUTE ON FUNCTION clearing_notify_channel(text) TO ipn_app;

-- Suspensions. Owner lifts one early with: UPDATE name_enquiry_suspensions SET lifted_at=now(),lifted_by=session_user WHERE ...
CREATE TABLE name_enquiry_suspensions(
 participant text NOT NULL REFERENCES participants(id),
 started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 until timestamptz NOT NULL,
 not_found bigint NOT NULL CHECK(not_found>0), answered bigint NOT NULL CHECK(answered>=not_found),
 lifted_at timestamptz, lifted_by name,
 PRIMARY KEY(participant,started_at), CHECK(until>started_at)
);
REVOKE ALL ON name_enquiry_suspensions FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON name_enquiry_suspensions TO ipn_app,ipn_recovery_reader;
CREATE FUNCTION name_enquiry_suspended(p text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM public.name_enquiry_suspensions s WHERE s.participant=p
   AND s.lifted_at IS NULL AND s.until>clock_timestamp())
$$;
REVOKE ALL ON FUNCTION name_enquiry_suspended(text) FROM PUBLIC;

ALTER TABLE security_events DROP CONSTRAINT security_events_signal_check;
ALTER TABLE security_events ADD CONSTRAINT security_events_signal_check CHECK(signal IN
 ('DIGEST_MISMATCH','SIGNATURE_INVALID','CREDENTIAL_INVALID','MESSAGE_REJECTED','IDENTITY_CONFLICT','NAME_HARVESTING'));
CREATE OR REPLACE FUNCTION security_record(actor text,req uuid,kind text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n bigint; prev bytea; h bytea; stamp timestamptz;
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 IF kind IS NULL OR kind NOT IN ('DIGEST_MISMATCH','SIGNATURE_INVALID','CREDENTIAL_INVALID','MESSAGE_REJECTED','IDENTITY_CONFLICT','NAME_HARVESTING')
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

-- Runs when a NOT_FOUND answer is stored. Serialised per sending institution.
CREATE FUNCTION name_enquiry_harvest_check(p_requester text,p_req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE misses bigint; total bigint; stamp timestamptz:=clock_timestamp();
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('name-harvest:'||p_requester,420042));
 IF public.name_enquiry_suspended(p_requester) THEN RETURN; END IF;
 SELECT count(*) FILTER(WHERE a.outcome='NOT_FOUND'),count(*) INTO misses,total
 FROM public.native_cop_queries q JOIN public.native_cop_answers a USING(lookup_id)
 WHERE q.requester=p_requester
   AND q.created_at>=stamp-public.ipn_setting('name_enquiry_harvest_window_seconds')*interval '1 second'
   AND NOT EXISTS(SELECT 1 FROM public.name_enquiry_suspensions s WHERE s.participant=p_requester AND q.created_at<coalesce(s.lifted_at,s.until));
 IF misses>=public.ipn_setting('name_enquiry_harvest_not_found')
    AND misses*100>=total*public.ipn_setting('name_enquiry_harvest_ratio_percent') THEN
   INSERT INTO public.name_enquiry_suspensions(participant,started_at,until,not_found,answered)
   VALUES(p_requester,stamp,stamp+public.ipn_setting('name_enquiry_block_seconds')*interval '1 second',misses,total);
   PERFORM public.security_record(p_requester,p_req,'NAME_HARVESTING');
 END IF;
END $$;
REVOKE ALL ON FUNCTION name_enquiry_harvest_check(text,uuid) FROM PUBLIC;

-- Admission: refuse suspended senders at the gateway (429 name_enquiry_suspended), and wake the
-- sending participant's clearing worker for name enquiry traffic.
CREATE OR REPLACE FUNCTION native_admission_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; now_s bigint; cap integer; cop_cap integer;
BEGIN
 SELECT operation INTO STRICT op FROM public.authenticated_requests
 WHERE participant=NEW.participant AND request_id=NEW.request_id;
 SELECT coalesce(l.per_second,public.ipn_setting('request_per_second_default')::integer),
        coalesce(l.cop_per_minute,public.ipn_setting('name_enquiry_per_minute_default')::integer) INTO STRICT cap,cop_cap
 FROM public.participants p LEFT JOIN public.native_request_limits l ON p.id=l.participant WHERE p.id=NEW.participant;
 now_s:=floor(extract(epoch FROM clock_timestamp()))::bigint;
 PERFORM public.native_take_budget(NEW.participant,'ALL',now_s,cap);
 IF op='ipn.cop.request' THEN
   IF public.name_enquiry_suspended(NEW.participant) THEN
     RAISE EXCEPTION 'name enquiry suspended' USING ERRCODE='P1704'; END IF;
   PERFORM public.native_take_budget(NEW.participant,'COP',now_s/60,cop_cap);
 END IF;
 IF op IN ('ipn.cop.request','ipn.cop.answer') THEN
   PERFORM pg_notify(public.native_notify_channel('CLEARING',NEW.participant),'');
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION apply_verified_cop(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; payload bytea; admitted timestamptz; v text[]; q public.native_cop_queries%ROWTYPE; nm text;
 ttl interval:=public.ipn_setting('name_enquiry_ttl_seconds')*interval '1 second';
BEGIN
 SELECT a.operation,i.body,a.accepted_at INTO STRICT op,payload,admitted
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req;
 IF admitted<=clock_timestamp()-ttl OR op NOT IN ('ipn.cop.request','ipn.cop.answer')
 THEN RAISE EXCEPTION 'expired or invalid lookup' USING ERRCODE='P1702'; END IF;
 v:=string_to_array(convert_from(payload,'UTF8'),'|');
 IF op='ipn.cop.request' THEN
   IF cardinality(v)<>2 OR v[1]!~'^[A-Z0-9][A-Z0-9-]{0,31}$'
      OR v[2]!~'^[A-Za-z0-9][A-Za-z0-9./-]{0,33}$' OR v[1]=actor
      OR NOT public.native_participant_available(actor,v[1])
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF public.name_enquiry_suspended(actor) THEN
     RAISE EXCEPTION 'name enquiry suspended' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_queries(requester,recipient,request_id,account,expires_at)
   VALUES(actor,v[1],req,v[2],clock_timestamp()+ttl);
   -- Push: wake the receiving institution's waiting /v1/cop/pending call (delivered on commit).
   PERFORM pg_notify(public.native_notify_channel('GATEWAY',v[1]),'');
 ELSE
   IF cardinality(v)<>3 OR v[1]!~'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      OR v[2] NOT IN ('FOUND','NOT_FOUND')
   THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   SELECT * INTO q FROM public.native_cop_queries WHERE lookup_id=v[1]::uuid AND recipient=actor FOR UPDATE;
   IF NOT FOUND OR q.expires_at<=clock_timestamp() OR NOT public.native_participant_available(q.requester,q.recipient)
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF v[2]='FOUND' THEN
      nm:=convert_from(decode(v[3],'base64'),'UTF8');
      IF nm IS NULL OR char_length(nm) NOT BETWEEN 1 AND 140 OR nm~'[[:cntrl:]]' OR btrim(nm)=''
      THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   ELSIF v[3]<>'-' THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_answers(lookup_id,responder,request_id,outcome,name)
   VALUES(q.lookup_id,actor,req,v[2],nm) ON CONFLICT(lookup_id) DO NOTHING;
   IF NOT FOUND THEN
     IF NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id
         AND a.outcome=v[2] AND a.name IS NOT DISTINCT FROM nm)
     THEN RAISE EXCEPTION 'conflicting lookup answer' USING ERRCODE='P1702'; END IF;
   ELSE
     -- Push: wake the sending bank's waiting /v1/cop/status call.
     PERFORM pg_notify(public.native_notify_channel('GATEWAY',q.requester),'');
     IF v[2]='NOT_FOUND' THEN PERFORM public.name_enquiry_harvest_check(q.requester,q.request_id); END IF;
   END IF;
 END IF;
END $$;
