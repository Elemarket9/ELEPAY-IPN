-- The gateway can queue, but cannot directly create/answer a payee inquiry.
CREATE OR REPLACE FUNCTION native_admission_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; now_s bigint; cap integer; cop_cap integer;
BEGIN
 SELECT operation INTO STRICT op FROM public.authenticated_requests
 WHERE participant=NEW.participant AND request_id=NEW.request_id;
 
 SELECT coalesce(l.per_second,200),coalesce(l.cop_per_minute,20) INTO STRICT cap,cop_cap
 FROM public.participants p LEFT JOIN public.native_request_limits l ON p.id=l.participant WHERE p.id=NEW.participant;
 now_s:=floor(extract(epoch FROM clock_timestamp()))::bigint;
 PERFORM public.native_take_budget(NEW.participant,'ALL',now_s,cap);
 IF op='ipn.cop.request' THEN
   PERFORM public.native_take_budget(NEW.participant,'COP',now_s/60,cop_cap);
 END IF;
 RETURN NEW;
END $$;

CREATE TABLE verified_cop_receipts(
 participant text NOT NULL,request_id uuid NOT NULL,
 outcome text NOT NULL CHECK(outcome IN ('ACCEPTED','DENIED')),
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE TRIGGER cop_receipt_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON verified_cop_receipts
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON verified_cop_receipts FROM PUBLIC,ipn_gateway;
GRANT SELECT,INSERT ON verified_cop_receipts TO ipn_app;
CREATE FUNCTION claim_verified_cop(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH candidate AS (
 SELECT a.request_id FROM public.authenticated_requests a
 JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
 LEFT JOIN public.verified_cop_receipts r USING(participant,request_id)
 LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
 WHERE a.participant=actor AND a.operation IN ('ipn.cop.request','ipn.cop.answer')
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY a.accepted_at,a.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+interval '15 seconds',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+interval '15 seconds',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
$$;
CREATE FUNCTION apply_verified_cop(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; payload bytea; admitted timestamptz; v text[]; q public.native_cop_queries%ROWTYPE; nm text;
BEGIN
 SELECT a.operation,i.body,a.accepted_at INTO STRICT op,payload,admitted
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req;
 IF admitted<=clock_timestamp()-interval '5 minutes' OR op NOT IN ('ipn.cop.request','ipn.cop.answer')
 THEN RAISE EXCEPTION 'expired or invalid lookup' USING ERRCODE='P1702'; END IF;
 IF op='ipn.cop.request' THEN
   v:=string_to_array(convert_from(payload,'UTF8'),'|');
   IF cardinality(v)<>2 OR v[1]!~'^[A-Z0-9][A-Z0-9-]{0,31}$'
      OR v[2]!~'^[A-Za-z0-9][A-Za-z0-9./-]{0,33}$' OR v[1]=actor
      OR NOT public.native_participant_available(actor,v[1])
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_queries(requester,recipient,request_id,account,expires_at)
   VALUES(actor,v[1],req,v[2],clock_timestamp()+interval '5 minutes');
 ELSIF op='ipn.cop.answer' THEN
   v:=string_to_array(convert_from(payload,'UTF8'),'|');
   IF cardinality(v)<>3 OR v[1]!~'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      OR v[2] NOT IN ('FOUND','NOT_FOUND')
   THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   SELECT * INTO q FROM public.native_cop_queries WHERE lookup_id=v[1]::uuid
     AND recipient=actor FOR UPDATE;
   IF NOT FOUND OR q.expires_at<=clock_timestamp() OR NOT public.native_participant_available(q.requester,q.recipient)
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF v[2]='FOUND' THEN
      nm:=convert_from(decode(v[3],'base64'),'UTF8');
      IF nm IS NULL OR char_length(nm) NOT BETWEEN 1 AND 140 OR nm~'[[:cntrl:]]' OR btrim(nm)=''
      THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   ELSIF v[3]<>'-' THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_answers(lookup_id,responder,request_id,outcome,name)
   VALUES(q.lookup_id,actor,req,v[2],nm) ON CONFLICT(lookup_id) DO NOTHING;
   IF NOT FOUND AND NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id
       AND a.outcome=v[2] AND a.name IS NOT DISTINCT FROM nm)
   THEN RAISE EXCEPTION 'conflicting lookup answer' USING ERRCODE='P1702'; END IF;
 END IF;

END $$;
CREATE OR REPLACE FUNCTION gateway_cop_status(actor text,req uuid)
RETURNS TABLE(outcome text,name text,recipient text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.native_cop_status(actor,req);
 IF FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT coalesce(r.outcome,'QUEUED'),NULL::text,NULL::text
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 LEFT JOIN public.verified_cop_receipts r USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req AND a.operation IN ('ipn.cop.request','ipn.cop.answer');
END $$;
REVOKE ALL ON FUNCTION claim_verified_cop(text),apply_verified_cop(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_verified_cop(text),apply_verified_cop(text,uuid) TO ipn_app;
