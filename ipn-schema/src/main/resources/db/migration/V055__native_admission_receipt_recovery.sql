-- Recover an existing admission receipt without repeating a claim, mandate or business operation.
CREATE FUNCTION gateway_admission_exists(actor text,req uuid,kid text,cert text,op text,digest bytea,
 signed_exact text,payload bytea,pq bytea,ec bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.gateway_bound_actor() IS DISTINCT FROM actor OR actor IS NULL THEN
   RAISE EXCEPTION 'gateway participant mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM public.gateway_lock_actor(actor);
 IF op IS NULL OR op NOT IN ('pacs.008','pacs.002','pacs.028','pacs.004') THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.locked_ingress_credentials(actor,kid,cert)) THEN RETURN false; END IF;
 RETURN EXISTS(
   SELECT 1 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
   WHERE a.participant=actor AND a.request_id=req AND a.key_id=kid AND a.cert_fingerprint=cert
     AND a.operation=op AND a.message_digest=digest AND a.signed_at_exact=gateway_admission_exists.signed_exact
     AND i.body=payload AND i.pq_signature=pq AND i.ec_signature=ec
 );
END $$;
REVOKE ALL ON FUNCTION gateway_admission_exists(text,uuid,text,text,text,bytea,text,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_admission_exists(text,uuid,text,text,text,bytea,text,bytea,bytea,bytea) TO ipn_gateway;
