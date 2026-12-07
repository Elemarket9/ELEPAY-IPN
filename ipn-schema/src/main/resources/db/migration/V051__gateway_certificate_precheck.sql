-- V049 gateway certificate pre-check.
--
-- The gateway already proves the client certificate during signature authentication, but only after it has read
-- headers and body. A production listener on a real interface checks first: right after the TLS handshake, the
-- certificate's SHA-256 fingerprint must be a registered, unrevoked, currently valid certificate of this
-- participant, and the participant must be active. Anything else is refused before the request is parsed.
-- Read-only and lock-free: authentication later locks the same rows for the payment's duration.
CREATE FUNCTION gateway_certificate_active(actor text,fingerprint text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF fingerprint IS NULL OR fingerprint !~ '^[0-9a-f]{64}$' THEN RETURN false; END IF;
 RETURN EXISTS(
  SELECT 1 FROM public.participant_certificates c JOIN public.participants p ON p.id=c.participant
  WHERE c.participant=actor AND c.fingerprint=gateway_certificate_active.fingerprint AND c.revoked_at IS NULL
    AND clock_timestamp()>=c.valid_from AND clock_timestamp()<c.valid_until AND p.status='ACTIVE');
END $$;
REVOKE ALL ON FUNCTION gateway_certificate_active(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_certificate_active(text,text) TO ipn_gateway,ipn_app;
