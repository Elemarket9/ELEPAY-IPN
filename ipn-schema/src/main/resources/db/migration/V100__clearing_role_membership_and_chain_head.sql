-- V100: Allow exclusive clearing logins (members of ipn_app via ipn_exclusive_service_role)
-- to read chain_head for /health and invoke clearing/security/gateway-override functions.

GRANT SELECT ON public.chain_head TO ipn_app;

CREATE OR REPLACE FUNCTION public.clearing_notify_channel(actor text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 RETURN public.native_notify_channel('CLEARING',actor);
END $$;
REVOKE ALL ON FUNCTION public.clearing_notify_channel(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.clearing_notify_channel(text) TO ipn_app;

CREATE OR REPLACE FUNCTION public.security_record(actor text,req uuid,kind text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n bigint; prev bytea; h bytea; stamp timestamptz;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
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
REVOKE ALL ON FUNCTION public.security_record(text,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.security_record(text,uuid,text) TO ipn_app;

CREATE OR REPLACE FUNCTION public.gateway_assert_actor(actor text) RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 -- The trusted core remains available for internal integration checks and operators.
 IF public.ipn_exclusive_service_role('ipn_app') THEN RETURN; END IF;
 IF actor IS NULL OR public.gateway_bound_actor() IS DISTINCT FROM actor THEN
  RAISE EXCEPTION 'gateway participant mismatch' USING ERRCODE='42501'; END IF;
END $$;
REVOKE ALL ON FUNCTION public.gateway_assert_actor(text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.gateway_lock_actor(actor text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.ipn_exclusive_service_role('ipn_app') THEN RETURN; END IF;
 PERFORM 1 FROM public.gateway_principals g
 WHERE g.login=session_user AND g.participant=actor AND g.disabled_at IS NULL FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'gateway participant unavailable' USING ERRCODE='42501'; END IF;
 PERFORM public.gateway_assert_actor(actor);
END $$;
REVOKE ALL ON FUNCTION public.gateway_lock_actor(text) FROM PUBLIC;
