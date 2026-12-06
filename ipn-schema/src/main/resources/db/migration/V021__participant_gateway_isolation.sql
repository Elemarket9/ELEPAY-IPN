-- Separate gateway identities from the trusted clearing writer. Provision one login per participant.
CREATE ROLE ipn_gateway NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO ipn_gateway;
CREATE TABLE gateway_principals(
 login name PRIMARY KEY, participant text NOT NULL UNIQUE REFERENCES participants(id)
);
REVOKE ALL ON gateway_principals FROM PUBLIC,ipn_gateway,ipn_app;

CREATE FUNCTION gateway_bound_actor() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT g.participant FROM public.gateway_principals g
 JOIN pg_catalog.pg_roles r ON r.rolname=g.login
 WHERE g.login=session_user AND r.rolcanlogin
 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
 AND pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
$$;
CREATE FUNCTION gateway_assert_actor(actor text) RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 -- The trusted core remains available for internal integration checks and operators.
 IF session_user='ipn_app' THEN RETURN; END IF;
 IF actor IS NULL OR public.gateway_bound_actor() IS DISTINCT FROM actor THEN
  RAISE EXCEPTION 'gateway participant mismatch' USING ERRCODE='42501'; END IF;
END $$;
CREATE FUNCTION gateway_credentials(actor text,kid text,cert text)
RETURNS TABLE(ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.locked_ingress_credentials(actor,kid,cert);
END $$;
-- No direct table access for the gateway. The Java admission gate verifies both
-- signatures; the trusted core independently re-verifies payment evidence before clearing.
CREATE FUNCTION gateway_claim(actor text,req uuid,kid text,cert text,op text,digest bytea,
 signed_exact text,verified timestamptz,payload bytea,pq bytea,ec bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF NOT EXISTS(SELECT 1 FROM public.locked_ingress_credentials(actor,kid,cert)) THEN RETURN false; END IF;
 IF verified NOT BETWEEN clock_timestamp()-interval '10 seconds' AND clock_timestamp()+interval '1 second'
 OR abs(extract(epoch FROM (signed_exact::timestamptz-verified)))>30 THEN RETURN false; END IF;
 INSERT INTO public.authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_at_exact,verified_at)
 VALUES(actor,req,kid,cert,op,digest,signed_exact::timestamptz,signed_exact,verified) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO public.ingress_inbox(participant,request_id,body,pq_signature,ec_signature)
 VALUES(actor,req,payload,pq,ec);
 RETURN true;
END $$;

CREATE FUNCTION gateway_status(actor text,req uuid)
RETURNS TABLE(uetr uuid,status text,error_code text,admitted boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT r.uetr,r.status,r.error_code,
 EXISTS(SELECT 1 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004'))
 FROM (SELECT 1) x LEFT JOIN public.iso_processing_results r ON r.participant=actor AND r.request_id=req;
END $$;
CREATE FUNCTION gateway_events(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,transfer uuid,kind text,sender text,receiver text,amount numeric,emitted_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT e.sequence,e.transfer,e.kind,e.sender,e.receiver,e.amount,e.emitted_at
 FROM public.participant_event e WHERE e.recipient=actor AND e.sequence>after_seq ORDER BY e.sequence LIMIT 100;
END $$;
CREATE FUNCTION gateway_delivery(actor text,transfer_id uuid)
RETURNS TABLE(operation text,body bytea,sender text,source_request uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.native_payment_delivery(actor,transfer_id);
END $$;
CREATE FUNCTION gateway_directory(actor text,target text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN public.native_participant_available(actor,target);
END $$;
CREATE FUNCTION gateway_cop_pending(actor text)
RETURNS TABLE(lookup_id uuid,requester text,account text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.native_cop_pending(actor);
END $$;
CREATE FUNCTION gateway_cop_status(actor text,req uuid)
RETURNS TABLE(outcome text,name text,recipient text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.native_cop_status(actor,req);
END $$;
CREATE FUNCTION gateway_liquidity(actor text)
RETURNS TABLE(available numeric,reserved numeric,low boolean,open_transfers bigint,oldest_pending timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.native_liquidity(actor);
END $$;

REVOKE ALL ON FUNCTION gateway_bound_actor(),gateway_assert_actor(text),gateway_credentials(text,text,text),
 gateway_claim(text,uuid,text,text,text,bytea,text,timestamptz,bytea,bytea,bytea),
 gateway_status(text,uuid),gateway_events(text,bigint),gateway_delivery(text,uuid),
 gateway_directory(text,text),gateway_cop_pending(text),gateway_cop_status(text,uuid),gateway_liquidity(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_bound_actor(),gateway_credentials(text,text,text),
 gateway_claim(text,uuid,text,text,text,bytea,text,timestamptz,bytea,bytea,bytea),
 gateway_status(text,uuid),gateway_events(text,bigint),gateway_delivery(text,uuid),
 gateway_directory(text,text),gateway_cop_pending(text),gateway_cop_status(text,uuid),gateway_liquidity(text) TO ipn_gateway,ipn_app;
-- Core authentication tests use the same scoped admission API. Do not grant inbox writes to gateways.
REVOKE INSERT ON ingress_inbox FROM ipn_app;
REVOKE INSERT(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_at_exact,verified_at)
 ON authenticated_requests FROM ipn_app;
