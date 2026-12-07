-- Run on the disposable, freshly migrated database before the development fixtures.
BEGIN;
INSERT INTO ipn_network_identity(network_id) VALUES ('test-production-identity');
DO $$
BEGIN
 IF public.ipn_network_id() IS DISTINCT FROM 'test-production-identity' THEN RAISE EXCEPTION 'network identity missing'; END IF;
 BEGIN
   UPDATE public.ipn_network_identity SET network_id='test-other-network';
   RAISE EXCEPTION 'network identity was mutable';
 EXCEPTION WHEN raise_exception THEN
   IF SQLERRM<>'journal postings are append-only' THEN RAISE; END IF;
 END;
 BEGIN
   UPDATE public.ipn_settings SET value=0 WHERE key='branch_identity_attestation_required';
   RAISE EXCEPTION 'production identity verification disabled';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
END $$;
ROLLBACK;
DO $$ BEGIN
 IF public.ipn_network_id() IS NOT NULL THEN RAISE EXCEPTION 'test identity escaped rollback'; END IF;
END $$;
