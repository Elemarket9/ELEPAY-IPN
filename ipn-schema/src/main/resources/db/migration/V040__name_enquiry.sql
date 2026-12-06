-- Account name enquiry (confirmation of payee) for production use.
--  * Participant directory: the sending bank's app lists the banks and wallets a customer can pay.
--  * The receiving institution answers with the registered account name and the account's status,
--    nothing else (Data Protection Act 2012, Act 843: data minimisation).
--  * A credit is refused unless the sending bank confirmed that exact account at that receiving
--    institution recently. The receiving institution, not IPN, vouches for the name.
--  * Every limit an operator may tune lives in ipn_settings.

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('name_enquiry_ttl_seconds',300,'seconds',30,3600,'How long a name enquiry stays answerable by the receiving institution and how long a queued enquiry may wait for verification.'),
 ('name_enquiry_per_minute_default',20,'count',1,1000,'Name enquiries one institution may send per minute when it has no row of its own in native_request_limits.'),
 ('request_per_second_default',200,'count',1,10000,'Signed requests one institution may send per second when it has no row of its own in native_request_limits.'),
 ('name_confirmation_window_seconds',600,'seconds',60,86400,'How long a confirmed account name may back a payment to that account. After this the sending bank must ask again.'),
 ('name_confirmation_required',1,'count',0,1,'1: a credit is refused unless the sending bank confirmed the receiving account name with the receiving institution first. 0: off; never in production.');

-- Directory profile. Owner-maintained; banks and wallets see only active, reachable institutions.
ALTER TABLE participants ADD COLUMN display_name text
 CHECK (display_name IS NULL OR (char_length(display_name) BETWEEN 2 AND 80 AND display_name !~ '[[:cntrl:]]' AND btrim(display_name)=display_name));
ALTER TABLE participants ADD COLUMN institution_type text NOT NULL DEFAULT 'BANK'
 CHECK (institution_type IN ('BANK','MOBILE_MONEY','SAVINGS_AND_LOANS','RURAL_BANK','MICROFINANCE'));

-- Account status reported by the receiving institution with a FOUND answer.
--  ACTIVE: normal. DORMANT: exists but inactive; the customer is told. NO_CREDIT: may not receive credits.
ALTER TABLE native_cop_answers ADD COLUMN account_status text
 CHECK (account_status IN ('ACTIVE','DORMANT','NO_CREDIT'));
ALTER TABLE native_cop_answers ADD CONSTRAINT native_cop_answer_status
 CHECK ((outcome='FOUND' AND account_status IS NOT NULL) OR (outcome='NOT_FOUND' AND account_status IS NULL)) NOT VALID;
CREATE INDEX native_cop_pair ON native_cop_queries(requester,recipient,created_at);

ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof'));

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
   PERFORM public.native_take_budget(NEW.participant,'COP',now_s/60,cop_cap);
 END IF;
 RETURN NEW;
END $$;

-- Answers: "lookup|FOUND|base64(name)|STATUS" or "lookup|NOT_FOUND|-".
-- The older three-field FOUND answer is still accepted and recorded as ACTIVE.
CREATE OR REPLACE FUNCTION apply_verified_cop(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; payload bytea; admitted timestamptz; v text[]; q public.native_cop_queries%ROWTYPE; nm text; st text;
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
   IF cardinality(v) NOT IN (3,4) OR v[1]!~'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      OR v[2] NOT IN ('FOUND','NOT_FOUND') OR (v[2]='NOT_FOUND' AND cardinality(v)<>3)
   THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   SELECT * INTO q FROM public.native_cop_queries WHERE lookup_id=v[1]::uuid AND recipient=actor FOR UPDATE;
   IF NOT FOUND OR q.expires_at<=clock_timestamp() OR NOT public.native_participant_available(q.requester,q.recipient)
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF v[2]='FOUND' THEN
      nm:=convert_from(decode(v[3],'base64'),'UTF8');
      st:=CASE WHEN cardinality(v)=4 THEN v[4] ELSE 'ACTIVE' END;
      IF nm IS NULL OR char_length(nm) NOT BETWEEN 1 AND 140 OR nm~'[[:cntrl:]]' OR btrim(nm)=''
         OR st NOT IN ('ACTIVE','DORMANT','NO_CREDIT')
      THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   ELSIF v[3]<>'-' THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_answers(lookup_id,responder,request_id,outcome,name,account_status)
   VALUES(q.lookup_id,actor,req,v[2],nm,st) ON CONFLICT(lookup_id) DO NOTHING;
   IF NOT FOUND AND NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id
       AND a.outcome=v[2] AND a.name IS NOT DISTINCT FROM nm AND a.account_status IS NOT DISTINCT FROM st)
   THEN RAISE EXCEPTION 'conflicting lookup answer' USING ERRCODE='P1702'; END IF;
 END IF;
END $$;

DROP FUNCTION gateway_cop_status(text,uuid);
DROP FUNCTION native_cop_status(text,uuid);
CREATE FUNCTION native_cop_status(actor text,req uuid)
 RETURNS TABLE(outcome text,name text,recipient text,account_status text,institution text,institution_type text,answered_at timestamptz)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN q.expires_at<=clock_timestamp() THEN 'EXPIRED'
             WHEN NOT public.native_participant_available(q.requester,q.recipient) THEN 'UNAVAILABLE'
             ELSE coalesce(a.outcome,'PENDING') END,
 CASE WHEN q.expires_at>clock_timestamp() AND public.native_participant_available(q.requester,q.recipient) THEN a.name END,
 q.recipient,
 CASE WHEN q.expires_at>clock_timestamp() AND public.native_participant_available(q.requester,q.recipient) THEN a.account_status END,
 coalesce(p.display_name,p.id),p.institution_type,a.answered_at
 FROM public.native_cop_queries q LEFT JOIN public.native_cop_answers a USING(lookup_id)
 JOIN public.participants p ON p.id=q.recipient
 WHERE q.requester=actor AND q.request_id=req
$$;
CREATE FUNCTION gateway_cop_status(actor text,req uuid)
RETURNS TABLE(outcome text,name text,recipient text,account_status text,institution text,institution_type text,answered_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.native_cop_status(actor,req);
 IF FOUND THEN RETURN; END IF;
 -- Not yet verified (QUEUED), or an answer's own receipt (ACCEPTED / DENIED), as in V024.
 RETURN QUERY SELECT coalesce(r.outcome,'QUEUED'),NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::timestamptz
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 LEFT JOIN public.verified_cop_receipts r USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req AND a.operation IN ('ipn.cop.request','ipn.cop.answer');
END $$;

-- The list a customer picks the receiving bank or wallet from: active, reachable institutions other than the caller.
CREATE FUNCTION gateway_participant_list(actor text)
RETURNS TABLE(id text,display_name text,institution_type text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT p.id,coalesce(p.display_name,p.id),p.institution_type FROM public.participants p
  WHERE p.id<>actor AND public.native_participant_available(actor,p.id)
  ORDER BY coalesce(p.display_name,p.id),p.id;
END $$;
REVOKE ALL ON FUNCTION native_cop_status(text,uuid),gateway_cop_status(text,uuid),gateway_participant_list(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_cop_status(text,uuid) TO ipn_app;
GRANT EXECUTE ON FUNCTION gateway_cop_status(text,uuid),gateway_participant_list(text) TO ipn_gateway,ipn_app;

-- Payment binding to the confirmed name. customer_payment_observations is written inside ipn_reserve for
-- every customer credit, from the authority-verified payee account. The newest answer the receiving
-- institution gave this sender for that account, inside the window, must be FOUND and able to take credits.
CREATE FUNCTION name_confirmation_guard() RETURNS trigger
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
 IF a.account_status='NO_CREDIT' THEN
   RAISE EXCEPTION 'receiving account cannot accept credits' USING ERRCODE='P4002';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION name_confirmation_guard() FROM PUBLIC;
CREATE TRIGGER name_confirmation BEFORE INSERT ON customer_payment_observations
 FOR EACH ROW EXECUTE FUNCTION name_confirmation_guard();
