-- ELEPAY IPN — database roles (run once per cluster by a DBA, before migrations).
--
-- ipn_owner     owns the schema; used only by the migration pipeline. Never used by services.
-- ipn_clearing  the clearing-engine / positions-ledger runtime identity (the sole writer).
-- ipn_sealer    the hash-chain sealer process (insert-only on ledger_chain).
-- ipn_readonly  reconciliation, reporting, case-manager reads.
-- ipn_alias     alias-directory service (no access to positions or postings).
--
-- In production these map to per-service credentials issued from the secrets manager / KMS,
-- rotated, never shared with ELEPAY merchant products (Invariant 3).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ipn_owner')    THEN CREATE ROLE ipn_owner NOLOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ipn_clearing') THEN CREATE ROLE ipn_clearing NOLOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ipn_sealer')   THEN CREATE ROLE ipn_sealer NOLOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ipn_readonly') THEN CREATE ROLE ipn_readonly NOLOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ipn_alias')    THEN CREATE ROLE ipn_alias NOLOGIN; END IF;
END
$$;
