-- V038 created trigger function ipn_settings_audit() as SECURITY DEFINER without revoking PUBLIC EXECUTE,
-- causing ReleaseAcceptance's no_public_security_definer_execute production preflight control to fail.
REVOKE ALL ON FUNCTION public.ipn_settings_audit() FROM PUBLIC;
