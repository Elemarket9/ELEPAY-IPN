-- Name enquiry returns the registered account name only.
-- Account status is between the customer and their bank; it is not shared with the sending bank or the payer.
-- Reverses the account_status field added in V040.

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
   INSERT INTO public.native_cop_queries(requester,recipient,request_id,account,expires_at)
   VALUES(actor,v[1],req,v[2],clock_timestamp()+ttl);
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
   IF NOT FOUND AND NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id
       AND a.outcome=v[2] AND a.name IS NOT DISTINCT FROM nm)
   THEN RAISE EXCEPTION 'conflicting lookup answer' USING ERRCODE='P1702'; END IF;
 END IF;
END $$;

DROP FUNCTION gateway_cop_status(text,uuid);
DROP FUNCTION native_cop_status(text,uuid);
CREATE FUNCTION native_cop_status(actor text,req uuid)
 RETURNS TABLE(outcome text,name text,recipient text,institution text,institution_type text,answered_at timestamptz)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN q.expires_at<=clock_timestamp() THEN 'EXPIRED'
             WHEN NOT public.native_participant_available(q.requester,q.recipient) THEN 'UNAVAILABLE'
             ELSE coalesce(a.outcome,'PENDING') END,
 CASE WHEN q.expires_at>clock_timestamp() AND public.native_participant_available(q.requester,q.recipient) THEN a.name END,
 q.recipient,
 coalesce(p.display_name,p.id),p.institution_type,a.answered_at
 FROM public.native_cop_queries q LEFT JOIN public.native_cop_answers a USING(lookup_id)
 JOIN public.participants p ON p.id=q.recipient
 WHERE q.requester=actor AND q.request_id=req
$$;
CREATE FUNCTION gateway_cop_status(actor text,req uuid)
RETURNS TABLE(outcome text,name text,recipient text,institution text,institution_type text,answered_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.native_cop_status(actor,req);
 IF FOUND THEN RETURN; END IF;
 -- Not yet verified (QUEUED), or an answer's own receipt (ACCEPTED / DENIED), as in V024.
 RETURN QUERY SELECT coalesce(r.outcome,'QUEUED'),NULL::text,NULL::text,NULL::text,NULL::text,NULL::timestamptz
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 LEFT JOIN public.verified_cop_receipts r USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req AND a.operation IN ('ipn.cop.request','ipn.cop.answer');
END $$;
REVOKE ALL ON FUNCTION native_cop_status(text,uuid),gateway_cop_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_cop_status(text,uuid) TO ipn_app;
GRANT EXECUTE ON FUNCTION gateway_cop_status(text,uuid) TO ipn_gateway,ipn_app;

CREATE OR REPLACE FUNCTION name_confirmation_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE k bytea; a public.native_cop_answers%ROWTYPE;
BEGIN
 IF public.ipn_setting('name_confirmation_required')=0 THEN RETURN NEW; END IF;
 SELECT secret INTO STRICT k FROM public.customer_token_secret WHERE singleton;
 SELECT x.* INTO a FROM public.native_cop_queries q JOIN public.native_cop_answers x USING(lookup_id)
 WHERE q.requester=NEW.sender AND q.recipient=NEW.receiver
   AND q.created_at>=NEW.observed_at-public.ipn_setting('name_confirmation_window_seconds')*interval '1 second'
   AND x.answered_at>=NEW.observed_at-public.ipn_setting('name_confirmation_window_seconds')*interval '1 second'
   AND NEW.payee_token IN (sha256(k||sha256(convert_to(NEW.receiver||':LOCAL:'||q.account,'UTF8'))),
                           sha256(k||sha256(convert_to(NEW.receiver||':IBAN:'||upper(q.account),'UTF8'))))
 ORDER BY x.answered_at DESC,x.lookup_id DESC LIMIT 1;
 IF NOT FOUND OR a.outcome<>'FOUND' THEN
   RAISE EXCEPTION 'receiving account name not confirmed' USING ERRCODE='P4001';
 END IF;
 RETURN NEW;
END $$;

ALTER TABLE native_cop_answers DROP CONSTRAINT native_cop_answer_status;
ALTER TABLE native_cop_answers DROP COLUMN account_status;
