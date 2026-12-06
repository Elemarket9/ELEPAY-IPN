-- Native participant admission quotas and routed confirmation of payee.
-- No central customer account directory or GhIPSS lookup.
CREATE TABLE native_request_limits (
 participant text PRIMARY KEY REFERENCES participants(id),
 per_second integer NOT NULL CHECK(per_second BETWEEN 1 AND 10000),
 cop_per_minute integer NOT NULL CHECK(cop_per_minute BETWEEN 1 AND 1000)
);
CREATE TABLE native_request_budget (
 participant text NOT NULL REFERENCES participants(id), bucket_kind text NOT NULL CHECK(bucket_kind IN ('ALL','COP')),
 bucket bigint NOT NULL, used integer NOT NULL CHECK(used>0),
 PRIMARY KEY(participant,bucket_kind,bucket)
);
CREATE TABLE native_cop_queries (
 lookup_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 requester text NOT NULL REFERENCES participants(id), recipient text NOT NULL REFERENCES participants(id),
 request_id uuid NOT NULL, account text NOT NULL CHECK(account ~ '^[A-Za-z0-9][A-Za-z0-9./-]{0,33}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 UNIQUE(requester,request_id), FOREIGN KEY(requester,request_id) REFERENCES ingress_inbox(participant,request_id),
 CHECK(requester<>recipient), CHECK(expires_at>created_at)
);
CREATE INDEX native_cop_recipient ON native_cop_queries(recipient,created_at,lookup_id);
CREATE TABLE native_cop_answers (
 lookup_id uuid PRIMARY KEY REFERENCES native_cop_queries(lookup_id),
 responder text NOT NULL, request_id uuid NOT NULL,
 outcome text NOT NULL CHECK(outcome IN ('FOUND','NOT_FOUND')),
 name text, answered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(responder,request_id) REFERENCES ingress_inbox(participant,request_id),
 CHECK((outcome='FOUND' AND name IS NOT NULL AND char_length(name) BETWEEN 1 AND 140)
       OR (outcome='NOT_FOUND' AND name IS NULL))
);
CREATE TRIGGER native_cop_query_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON native_cop_queries
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER native_cop_answer_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON native_cop_answers
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON native_request_limits,native_request_budget,native_cop_queries,native_cop_answers FROM PUBLIC,ipn_app;

CREATE FUNCTION native_take_budget(actor text,kind text,b bigint,cap integer) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO public.native_request_budget AS q VALUES(actor,kind,b,1)
 ON CONFLICT(participant,bucket_kind,bucket) DO UPDATE SET used=q.used+1 WHERE q.used<cap;
 IF NOT FOUND THEN RAISE EXCEPTION 'native rate quota exceeded' USING ERRCODE='P1701'; END IF;
END $$;
REVOKE ALL ON FUNCTION native_take_budget(text,text,bigint,integer) FROM PUBLIC;

CREATE FUNCTION native_admission_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; now_s bigint; cap integer; cop_cap integer; v text[]; q public.native_cop_queries%ROWTYPE; nm text;
BEGIN
 SELECT operation INTO STRICT op FROM public.authenticated_requests
 WHERE participant=NEW.participant AND request_id=NEW.request_id;
 IF op NOT IN ('pacs.008','pacs.002','pacs.028','pacs.004','ipn.status','ipn.events','ipn.delivery','ipn.directory',
               'ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity') THEN RETURN NEW; END IF;
 SELECT coalesce(l.per_second,200),coalesce(l.cop_per_minute,20) INTO STRICT cap,cop_cap
 FROM public.participants p LEFT JOIN public.native_request_limits l ON p.id=l.participant WHERE p.id=NEW.participant;
 now_s:=floor(extract(epoch FROM clock_timestamp()))::bigint;
 PERFORM public.native_take_budget(NEW.participant,'ALL',now_s,cap);
 IF op='ipn.cop.request' THEN
   PERFORM public.native_take_budget(NEW.participant,'COP',now_s/60,cop_cap);
   v:=string_to_array(convert_from(NEW.body,'UTF8'),'|');
   IF cardinality(v)<>2 OR v[1]!~'^[A-Z0-9][A-Z0-9-]{0,31}$'
      OR v[2]!~'^[A-Za-z0-9][A-Za-z0-9./-]{0,33}$' OR v[1]=NEW.participant
      OR NOT public.native_participant_available(NEW.participant,v[1])
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_queries(requester,recipient,request_id,account,expires_at)
   VALUES(NEW.participant,v[1],NEW.request_id,v[2],clock_timestamp()+interval '5 minutes');
 ELSIF op='ipn.cop.answer' THEN
   v:=string_to_array(convert_from(NEW.body,'UTF8'),'|');
   IF cardinality(v)<>3 OR v[1]!~'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      OR v[2] NOT IN ('FOUND','NOT_FOUND')
   THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   SELECT * INTO q FROM public.native_cop_queries WHERE lookup_id=v[1]::uuid
     AND recipient=NEW.participant FOR UPDATE;
   IF NOT FOUND OR q.expires_at<=clock_timestamp() OR NOT public.native_participant_available(q.requester,q.recipient)
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF v[2]='FOUND' THEN
      nm:=convert_from(decode(v[3],'base64'),'UTF8');
      IF nm IS NULL OR char_length(nm) NOT BETWEEN 1 AND 140 OR nm~'[[:cntrl:]]' OR btrim(nm)=''
      THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   ELSIF v[3]<>'-' THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_answers(lookup_id,responder,request_id,outcome,name)
   VALUES(q.lookup_id,NEW.participant,NEW.request_id,v[2],nm) ON CONFLICT(lookup_id) DO NOTHING;
   IF NOT FOUND AND NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id
       AND a.outcome=v[2] AND a.name IS NOT DISTINCT FROM nm)
   THEN RAISE EXCEPTION 'conflicting lookup answer' USING ERRCODE='P1702'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION native_admission_guard() FROM PUBLIC;
CREATE TRIGGER native_admission AFTER INSERT ON ingress_inbox FOR EACH ROW EXECUTE FUNCTION native_admission_guard();

CREATE FUNCTION native_cop_pending(actor text)
 RETURNS TABLE(lookup_id uuid,requester text,account text)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT q.lookup_id,q.requester,q.account FROM public.native_cop_queries q
 WHERE q.recipient=actor AND q.expires_at>clock_timestamp()
 AND public.native_participant_available(q.requester,q.recipient)
 AND NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id)
 ORDER BY q.created_at,q.lookup_id LIMIT 20
$$;
CREATE FUNCTION native_cop_status(actor text,req uuid)
 RETURNS TABLE(outcome text,name text,recipient text)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN q.expires_at<=clock_timestamp() THEN 'EXPIRED'
             WHEN NOT public.native_participant_available(q.requester,q.recipient) THEN 'UNAVAILABLE'
             ELSE coalesce(a.outcome,'PENDING') END,
 CASE WHEN q.expires_at>clock_timestamp() AND public.native_participant_available(q.requester,q.recipient) THEN a.name END,
 q.recipient
 FROM public.native_cop_queries q LEFT JOIN public.native_cop_answers a USING(lookup_id)
 WHERE q.requester=actor AND q.request_id=req
$$;
REVOKE ALL ON FUNCTION native_cop_pending(text),native_cop_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_cop_pending(text),native_cop_status(text,uuid) TO ipn_app;

-- Owner-managed deterministic velocity risk rule. Zero/default means disabled.
CREATE TABLE native_velocity_policy (
 participant text PRIMARY KEY REFERENCES participants(id),
 max_transfers_per_minute integer NOT NULL CHECK(max_transfers_per_minute BETWEEN 1 AND 100000)
);
CREATE TABLE native_velocity_usage (
 participant text NOT NULL REFERENCES participants(id), bucket bigint NOT NULL, used integer NOT NULL CHECK(used>0),
 PRIMARY KEY(participant,bucket)
);
REVOKE ALL ON native_velocity_policy,native_velocity_usage FROM PUBLIC,ipn_app;
CREATE FUNCTION native_velocity_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cap integer; b bigint;
BEGIN
 SELECT max_transfers_per_minute INTO cap FROM public.native_velocity_policy WHERE participant=NEW.sender;
 IF NOT FOUND THEN RETURN NEW; END IF;
 b:=floor(extract(epoch FROM clock_timestamp())/60)::bigint;
 INSERT INTO public.native_velocity_usage AS u VALUES(NEW.sender,b,1)
 ON CONFLICT(participant,bucket) DO UPDATE SET used=u.used+1 WHERE u.used<cap;
 IF NOT FOUND THEN RAISE EXCEPTION 'velocity risk limit exceeded' USING ERRCODE='P1703'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION native_velocity_guard() FROM PUBLIC;
CREATE TRIGGER native_velocity AFTER INSERT ON transfers FOR EACH ROW EXECUTE FUNCTION native_velocity_guard();

-- Read-only liquidity visibility, not an external settlement or top-up instruction.
CREATE TABLE native_liquidity_threshold (
 participant text PRIMARY KEY REFERENCES participants(id),
 minimum_available numeric(20,4) NOT NULL CHECK(minimum_available>=0)
);
REVOKE ALL ON native_liquidity_threshold FROM PUBLIC,ipn_app;
CREATE FUNCTION native_liquidity(actor text)
 RETURNS TABLE(available numeric,reserved numeric,low boolean,open_transfers bigint,oldest_pending timestamptz)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT p.available,p.reserved,p.available<coalesce(l.minimum_available,0),
 (SELECT count(*) FROM public.transfers t WHERE t.sender=actor AND t.state IN ('AWAITING','PENDING_INQUIRY')),
 (SELECT min(t.created_at) FROM public.transfers t WHERE t.sender=actor AND t.state IN ('AWAITING','PENDING_INQUIRY'))
 FROM public.positions p LEFT JOIN public.native_liquidity_threshold l USING(participant)
 WHERE p.participant=actor
$$;
REVOKE ALL ON FUNCTION native_liquidity(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_liquidity(text) TO ipn_app;
