-- ELEPAY IPN — 0007 Ghana Card identity layer (L.I. 2523)
--
-- The switch never stores a raw Ghana Card PIN. Every table keys off
--   ghana_card_hash = HMAC-SHA256(identity_key_vN, "ghana-card" || normalised PIN)
-- computed in the HSM with a key used for nothing else (not the alias key).
-- Biometric verification is done by the participant against the NIA IVSP; the switch
-- verifies the participant's signed, single-use attestation and never waits on NIA.
--
-- Claim funds are reserved in the SENDER'S PREFUNDED POSITION AT THE SWITCH, so a claim
-- can always be paid when redeemed. Open claims count in reserved_balance and daily usage.

BEGIN;
SET LOCAL search_path = ipn;

-- Who may pay out a Ghana Card claim: only banks and e-money issuers (bank account or MoMo
-- wallet held by the claimant). IMTOs, agents, bridges and overlays never pay out claims.
ALTER TABLE participants ADD COLUMN institution_type VARCHAR(12) NOT NULL DEFAULT 'BANK'
    CHECK (institution_type IN ('BANK', 'EMI', 'IMTO', 'PSP', 'GOVERNMENT', 'BRIDGE', 'SYSTEM'));
ALTER TABLE participants ALTER COLUMN institution_type DROP DEFAULT;
UPDATE participants SET institution_type = 'SYSTEM' WHERE tier = 'SYSTEM';
UPDATE participants SET institution_type = 'BRIDGE' WHERE tier = 'BRIDGE';

-- ---------------------------------------------------------------------------
-- Routes: where a person wants to be paid (primary + optional fallback)
-- ---------------------------------------------------------------------------
CREATE TABLE id_routes (
    ghana_card_hash     CHAR(64) NOT NULL CHECK (ghana_card_hash ~ '^[0-9a-f]{64}$'),
    key_version         SMALLINT NOT NULL,
    priority            SMALLINT NOT NULL CHECK (priority IN (1, 2)),
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    account_token       VARCHAR(64) NOT NULL,
    masked_name         VARCHAR(64) NOT NULL,
    nia_verification_ref VARCHAR(128) NOT NULL,
    verified_at         TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (ghana_card_hash, priority)
);

-- ---------------------------------------------------------------------------
-- Claims: funds reserved at the switch for a Ghana Card holder to pull into any account
-- ---------------------------------------------------------------------------
CREATE TABLE id_claims (
    claim_id                UUID PRIMARY KEY,
    mtcn_hash               CHAR(64) NOT NULL UNIQUE,
    ghana_card_hash         CHAR(64) NOT NULL,
    key_version             SMALLINT NOT NULL,
    instructing_participant VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    debit_participant       VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    amount                  NUMERIC(20, 4) NOT NULL CHECK (amount > 0),
    currency                CHAR(3) NOT NULL DEFAULT 'GHS',
    payload_hash            CHAR(64) NOT NULL,
    business_date           DATE NOT NULL,
    status                  VARCHAR(12) NOT NULL CHECK (status IN ('RESERVED', 'CLAIMED', 'EXPIRED', 'CANCELLED')),
    expires_at              TIMESTAMPTZ NOT NULL,
    failed_attempts         SMALLINT NOT NULL DEFAULT 0,
    locked_until            TIMESTAMPTZ,
    metadata                JSONB NOT NULL DEFAULT '{}'::jsonb,   -- IMTO references only; never PII
    redeemed_by_participant VARCHAR(32) REFERENCES participants(participant_id),
    redeemed_transfer_id    UUID,
    on_us                   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finalised_at            TIMESTAMPTZ,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX id_claims_open_by_person ON id_claims (ghana_card_hash) WHERE status = 'RESERVED';
CREATE INDEX id_claims_expiry ON id_claims (expires_at) WHERE status = 'RESERVED';
CREATE INDEX id_claims_open_by_debtor ON id_claims (debit_participant, currency) WHERE status = 'RESERVED';

CREATE FUNCTION id_claims_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'RESERVED' THEN
            RAISE EXCEPTION 'claims are created RESERVED' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.claim_id, NEW.mtcn_hash, NEW.ghana_card_hash, NEW.key_version, NEW.instructing_participant,
        NEW.debit_participant, NEW.amount, NEW.currency, NEW.payload_hash, NEW.business_date, NEW.created_at)
       IS DISTINCT FROM
       (OLD.claim_id, OLD.mtcn_hash, OLD.ghana_card_hash, OLD.key_version, OLD.instructing_participant,
        OLD.debit_participant, OLD.amount, OLD.currency, OLD.payload_hash, OLD.business_date, OLD.created_at) THEN
        RAISE EXCEPTION 'claim % identity fields are immutable', OLD.claim_id USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status <> 'RESERVED' THEN
        RAISE EXCEPTION 'claim % is final (%)', OLD.claim_id, OLD.status USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status = 'CLAIMED' AND NEW.redeemed_by_participant IS NULL THEN
        RAISE EXCEPTION 'a claimed claim names the redeeming participant' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status = 'CLAIMED' AND NOT NEW.on_us AND NEW.redeemed_transfer_id IS NULL THEN
        RAISE EXCEPTION 'a claim settled through the switch names its transfer' USING ERRCODE = 'check_violation';
    END IF;
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;
CREATE TRIGGER id_claims_guard BEFORE INSERT OR UPDATE ON id_claims FOR EACH ROW EXECUTE FUNCTION id_claims_guard();
CREATE TRIGGER id_claims_no_delete BEFORE DELETE ON id_claims FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();

-- A redemption becomes an ordinary settled transfer; link it back to the claim.
ALTER TABLE transfers ADD COLUMN claim_id UUID REFERENCES id_claims(claim_id);
CREATE UNIQUE INDEX transfers_one_per_claim ON transfers (claim_id) WHERE claim_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Direct-to-ID payments: which identity and route each transfer used (for safe reroute)
-- ---------------------------------------------------------------------------
CREATE TABLE id_payments (
    transfer_id         UUID PRIMARY KEY REFERENCES transfers(transfer_id),
    ghana_card_hash     CHAR(64) NOT NULL,
    route_priority      SMALLINT NOT NULL CHECK (route_priority IN (1, 2)),
    parent_transfer_id  UUID REFERENCES transfers(transfer_id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX id_payments_one_reroute ON id_payments (parent_transfer_id) WHERE parent_transfer_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Attestations: participant-signed proof of a fresh NIA biometric match. Single use.
-- ---------------------------------------------------------------------------
CREATE TABLE id_attestations (
    jti                 VARCHAR(64) PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    purpose             VARCHAR(16) NOT NULL CHECK (purpose IN ('CLAIM_REDEEM', 'LIST_CLAIMS', 'VERIFY_MATCH', 'ROUTE_BIND', 'HOLD_OVERRIDE')),
    ghana_card_hash     CHAR(64) NOT NULL,
    nia_ref             VARCHAR(128) NOT NULL,
    method              VARCHAR(16) NOT NULL CHECK (method IN ('FINGERPRINT', 'FACE_LIVENESS', 'MATCH_ON_CARD', 'IRIS')),
    verified_at         TIMESTAMPTZ NOT NULL,
    bound_ref           VARCHAR(64),
    signature_sha256    CHAR(64) NOT NULL,
    audit_status        VARCHAR(12) NOT NULL DEFAULT 'PENDING' CHECK (audit_status IN ('PENDING', 'CONFIRMED', 'MISMATCH')),
    received_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX id_attestations_audit ON id_attestations (received_at) WHERE audit_status = 'PENDING';

-- ---------------------------------------------------------------------------
-- Identity-level fraud marks (industry blacklist) with appeal / clearance
-- ---------------------------------------------------------------------------
CREATE TABLE id_fraud_marks (
    mark_id             UUID PRIMARY KEY,
    ghana_card_hash     CHAR(64) NOT NULL,
    reason_code         VARCHAR(16) NOT NULL,
    marked_by           VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    case_ref            VARCHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL CHECK (expires_at > created_at)
);
CREATE INDEX id_fraud_marks_active ON id_fraud_marks (ghana_card_hash, expires_at);
CREATE TABLE id_fraud_mark_clearances (
    mark_id             UUID PRIMARY KEY REFERENCES id_fraud_marks(mark_id),
    dual_control_request UUID NOT NULL REFERENCES dual_control_requests(request_id),
    reason              VARCHAR(280) NOT NULL,
    cleared_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- Cross-institution activity per identity, and the risk view built on it
-- ---------------------------------------------------------------------------
CREATE TABLE id_activity (
    activity_id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ghana_card_hash     CHAR(64) NOT NULL,
    role                VARCHAR(8) NOT NULL CHECK (role IN ('PAYEE', 'PAYER')),
    participant_id      VARCHAR(32) NOT NULL,
    account_token       VARCHAR(64),
    amount              NUMERIC(20, 4) NOT NULL CHECK (amount > 0),
    kind                VARCHAR(16) NOT NULL CHECK (kind IN ('CLAIM_CREATED', 'CLAIM_REDEEMED', 'DIRECT_TO_ID')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX id_activity_recent ON id_activity (ghana_card_hash, created_at);

CREATE VIEW id_risk_profile AS
SELECT h.ghana_card_hash,
       EXISTS (SELECT 1 FROM id_fraud_marks m LEFT JOIN id_fraud_mark_clearances c USING (mark_id)
               WHERE m.ghana_card_hash = h.ghana_card_hash AND m.expires_at > now() AND c.mark_id IS NULL)
           AS active_fraud_mark,
       (SELECT count(*) FROM id_activity a WHERE a.ghana_card_hash = h.ghana_card_hash
           AND a.created_at > now() - interval '24 hours') AS rolling_24h_count,
       (SELECT COALESCE(SUM(amount), 0) FROM id_activity a WHERE a.ghana_card_hash = h.ghana_card_hash
           AND a.created_at > now() - interval '24 hours') AS rolling_24h_amount,
       (SELECT count(DISTINCT (participant_id, account_token)) FROM id_activity a
           WHERE a.ghana_card_hash = h.ghana_card_hash AND a.account_token IS NOT NULL
             AND a.created_at > now() - interval '30 days') AS distinct_wallets_30d
FROM (SELECT DISTINCT ghana_card_hash FROM id_activity
      UNION SELECT ghana_card_hash FROM id_fraud_marks) h;

DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['id_payments', 'id_fraud_marks', 'id_fraud_mark_clearances', 'id_activity'] LOOP
        EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation()',
                       t || '_immutable', t);
    END LOOP;
END
$$;
-- Attestations: only the audit result may change, nothing else.
CREATE FUNCTION id_attestations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR (to_jsonb(NEW) - 'audit_status') IS DISTINCT FROM (to_jsonb(OLD) - 'audit_status')
       OR OLD.audit_status <> 'PENDING' THEN
        RAISE EXCEPTION 'attestation % is immutable except for its one audit result', OLD.jti
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER id_attestations_guard BEFORE UPDATE OR DELETE ON id_attestations
    FOR EACH ROW EXECUTE FUNCTION id_attestations_guard();

REVOKE ALL ON id_routes, id_claims, id_payments, id_attestations, id_fraud_marks, id_fraud_mark_clearances,
              id_activity, id_risk_profile FROM PUBLIC;
GRANT SELECT ON id_routes, id_claims, id_payments, id_attestations, id_fraud_marks, id_fraud_mark_clearances,
               id_activity, id_risk_profile TO ipn_readonly;
GRANT SELECT, INSERT, UPDATE ON id_routes, id_claims, id_attestations TO ipn_clearing;
GRANT SELECT, INSERT ON id_payments, id_fraud_marks, id_fraud_mark_clearances, id_activity TO ipn_clearing;
GRANT SELECT ON id_risk_profile TO ipn_clearing;

COMMIT;
