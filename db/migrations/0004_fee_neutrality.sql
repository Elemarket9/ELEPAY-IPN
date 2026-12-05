-- ELEPAY IPN — 0004 neutral fee model
--
-- * One published default rate per (event, tier, currency) in fee_schedule, the same for everyone.
-- * Participants may negotiate CHEAPER terms in fee_agreements (dual-controlled). An agreement
--   can never cost more than the published default: parameter dominance is checked when it is
--   made, and at accrual the participant pays min(agreement fee, default fee).
-- * The switch bills participants only. Whether a bank absorbs the fee or passes it to its
--   customer is the bank's decision; banks declare that policy here for transparency.

BEGIN;
SET LOCAL search_path = ipn;

CREATE TABLE fee_agreements (
    agreement_id        UUID PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    event_type          VARCHAR(24) NOT NULL CHECK (event_type IN ('CREDIT_TRANSFER', 'RETURN', 'ALIAS_LOOKUP', 'RTP_REQUEST')),
    currency            CHAR(3) NOT NULL DEFAULT 'GHS',
    fixed_fee           NUMERIC(20, 4) NOT NULL DEFAULT 0 CHECK (fixed_fee >= 0),
    rate_bps            NUMERIC(10, 4) NOT NULL DEFAULT 0 CHECK (rate_bps >= 0 AND rate_bps <= 10000),
    min_fee             NUMERIC(20, 4) NOT NULL DEFAULT 0 CHECK (min_fee >= 0),
    max_fee             NUMERIC(20, 4) CHECK (max_fee IS NULL OR max_fee >= min_fee),
    effective_from      TIMESTAMPTZ NOT NULL,
    effective_to        TIMESTAMPTZ CHECK (effective_to IS NULL OR effective_to > effective_from),
    contract_ref        VARCHAR(64) NOT NULL,
    dual_control_request UUID NOT NULL REFERENCES dual_control_requests(request_id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT one_agreement_version UNIQUE (participant_id, event_type, currency, effective_from)
);
CREATE INDEX fee_agreements_lookup ON fee_agreements (participant_id, event_type, currency, effective_from DESC);

CREATE TABLE customer_fee_policy_declarations (
    declaration_id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    policy              VARCHAR(12) NOT NULL CHECK (policy IN ('ABSORB', 'PASS_THROUGH', 'PARTIAL')),
    customer_fee_note   VARCHAR(280) NOT NULL DEFAULT '',
    declared_by         VARCHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX customer_fee_policy_latest ON customer_fee_policy_declarations (participant_id, declaration_id DESC);

-- What the published default would have charged, and which agreement (if any) lowered it.
ALTER TABLE fee_entries ADD COLUMN default_fee NUMERIC(20, 4) CHECK (default_fee IS NULL OR default_fee >= 0);
ALTER TABLE fee_entries ADD COLUMN agreement_id UUID REFERENCES fee_agreements(agreement_id);
ALTER TABLE fee_entries ADD CONSTRAINT fee_never_above_default CHECK (default_fee IS NULL OR fee_amount <= default_fee);

CREATE TRIGGER fee_agreements_immutable BEFORE UPDATE OR DELETE ON fee_agreements
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER fee_agreements_no_truncate BEFORE TRUNCATE ON fee_agreements
    FOR EACH STATEMENT EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER customer_fee_policy_immutable BEFORE UPDATE OR DELETE ON customer_fee_policy_declarations
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();

REVOKE ALL ON fee_agreements, customer_fee_policy_declarations FROM PUBLIC;
GRANT SELECT ON fee_agreements, customer_fee_policy_declarations TO ipn_readonly;
GRANT SELECT, INSERT ON fee_agreements, customer_fee_policy_declarations TO ipn_clearing;

COMMIT;
