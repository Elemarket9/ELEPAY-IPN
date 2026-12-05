-- ELEPAY IPN — 0003 alias directory (Task 4) and shared fraud marks
-- Raw aliases (phone numbers, emails) are never stored: the key is HMAC-SHA256 under a KMS key,
-- so a database dump cannot be reversed into a phone book. Display names are stored masked only.

BEGIN;
SET LOCAL search_path = ipn;

CREATE TABLE alias_entries (
    alias_hash          CHAR(64) PRIMARY KEY CHECK (alias_hash ~ '^[0-9a-f]{64}$'),
    key_version         SMALLINT NOT NULL,
    alias_type          VARCHAR(8) NOT NULL CHECK (alias_type IN ('PHONE', 'EMAIL', 'HANDLE')),
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    account_token       VARCHAR(64) NOT NULL,
    account_type        VARCHAR(16) NOT NULL CHECK (account_type IN ('PERSONAL', 'MERCHANT')),
    kyb_verified        BOOLEAN NOT NULL DEFAULT FALSE,
    masked_name         VARCHAR(64) NOT NULL,
    owner_ref_hash      CHAR(64) NOT NULL,      -- HMAC of the KYC owner reference: same owner => portability
    otp_verified_at     TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT handles_are_kyb_merchants CHECK (alias_type <> 'HANDLE' OR (account_type = 'MERCHANT' AND kyb_verified))
);
CREATE INDEX alias_by_account ON alias_entries (participant_id, account_token);

CREATE TABLE alias_claims (
    claim_id            UUID PRIMARY KEY,
    alias_hash          CHAR(64) NOT NULL REFERENCES alias_entries(alias_hash),
    claim_type          VARCHAR(12) NOT NULL CHECK (claim_type IN ('PORTABILITY', 'OWNERSHIP')),
    claimer_participant VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    donor_participant   VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    new_account_token   VARCHAR(64) NOT NULL,
    new_account_type    VARCHAR(16) NOT NULL,
    new_kyb_verified    BOOLEAN NOT NULL,
    new_masked_name     VARCHAR(64) NOT NULL,
    new_owner_ref_hash  CHAR(64) NOT NULL,
    status              VARCHAR(12) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'COMPLETED', 'CANCELLED')),
    resolution_deadline TIMESTAMPTZ NOT NULL,
    resolution          VARCHAR(48),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at         TIMESTAMPTZ
);
CREATE UNIQUE INDEX one_open_claim_per_alias ON alias_claims (alias_hash) WHERE status = 'OPEN';
CREATE INDEX alias_claims_deadline ON alias_claims (resolution_deadline) WHERE status = 'OPEN';

CREATE TABLE alias_events (
    event_id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alias_hash          CHAR(64) NOT NULL,
    event_type          VARCHAR(32) NOT NULL,
    participant_id      VARCHAR(32) NOT NULL,
    detail              JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Anti-harvesting: lookups per payer (requester) per day, misses included.
CREATE TABLE alias_lookup_counters (
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    requester_ref_hash  CHAR(64) NOT NULL,
    day                 DATE NOT NULL,
    lookups             INTEGER NOT NULL DEFAULT 0,
    misses              INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (participant_id, requester_ref_hash, day)
);

-- Shared early fraud marks (POST /v1/fraud/marks): visible to every participant as risk_flag.
CREATE TABLE fraud_marks (
    mark_id             UUID PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),  -- account-holding PSP
    account_token       VARCHAR(64) NOT NULL,
    reason_code         VARCHAR(16) NOT NULL,
    marked_by           VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    case_ref            VARCHAR(64),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL
);
CREATE INDEX fraud_marks_active ON fraud_marks (participant_id, account_token, expires_at);

CREATE TRIGGER alias_events_immutable BEFORE UPDATE OR DELETE ON alias_events
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER fraud_marks_immutable BEFORE UPDATE OR DELETE ON fraud_marks
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();

REVOKE ALL ON alias_entries, alias_claims, alias_events, alias_lookup_counters, fraud_marks FROM PUBLIC;
GRANT SELECT ON alias_entries, alias_claims, alias_events, alias_lookup_counters, fraud_marks TO ipn_readonly;
GRANT USAGE ON SCHEMA ipn TO ipn_alias;
GRANT SELECT ON participants TO ipn_alias;
GRANT SELECT, INSERT, UPDATE ON alias_entries, alias_claims, alias_lookup_counters TO ipn_alias;
GRANT SELECT, INSERT ON alias_events, fraud_marks, outbox TO ipn_alias;

COMMIT;
