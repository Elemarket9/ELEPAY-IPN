-- ELEPAY IPN — published default scheme fee (business decision of 2026-12-05).
--
-- 0.5% of the transfer amount, billed to the SENDING participant on settlement only.
-- Rejected, released and returned transfers are not charged. Returns are free so that
-- fraud recovery is never discouraged.
--
-- No cap is set (max_fee NULL), as decided. Note: uncapped, a GHS 1,000,000 transfer
-- costs the sending bank GHS 5,000. To add a cap, set max_fee below and re-run through
-- DualControl (a new effective_from row supersedes this one).
--
-- Apply through FeeBook.request_schedule / execute_schedule in production so the change
-- carries a dual-control record. This file is for bootstrapping non-production environments.

SET search_path = ipn;

INSERT INTO fee_schedule (fee_code, event_type, tier, currency, fixed_fee, rate_bps, min_fee, max_fee, effective_from)
VALUES
    ('SCHEME-CT-DIRECT',    'CREDIT_TRANSFER', 'DIRECT',    'GHS', 0, 50, 0, NULL, now()),
    ('SCHEME-CT-SPONSORED', 'CREDIT_TRANSFER', 'SPONSORED', 'GHS', 0, 50, 0, NULL, now())
ON CONFLICT DO NOTHING;
