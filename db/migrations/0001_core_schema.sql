-- ELEPAY IPN — 0001 core schema (Phase 1, Tasks 1–2)
-- Target: PostgreSQL 16+, dedicated IPN cluster (never shared with merchant products).
-- Apply as ipn_owner after db/roles.sql. All money is NUMERIC(20,4); never float.
--
-- Differences from spec v2.1 §5 are deliberate; see docs/SPEC_REVIEW.md:
--   * hash chain moved to ledger_chain, sealed by one serialised sealer (R1, R2, R3)
--   * positions carry an enforced prefund = available + reserved invariant (R5)
--   * transfers / daily usage / outbox / idempotency tables added (R6)
--   * immutability enforced by triggers, not only REVOKE (R4)

BEGIN;

CREATE SCHEMA IF NOT EXISTS ipn;
SET LOCAL search_path = ipn;

-- ---------------------------------------------------------------------------
-- 1. Participant registry & isolation state
-- ---------------------------------------------------------------------------
CREATE TABLE participants (
    participant_id      VARCHAR(32) PRIMARY KEY CHECK (participant_id ~ '^[A-Z0-9-]{3,32}$'),
    tier                VARCHAR(16) NOT NULL CHECK (tier IN ('DIRECT', 'SPONSORED', 'OVERLAY', 'SYSTEM')),
    sponsor_id          VARCHAR(32) REFERENCES participants(participant_id),
    status              VARCHAR(16) NOT NULL CHECK (status IN ('ACTIVE', 'THROTTLED', 'QUARANTINED', 'SUSPENDED')),
    per_tx_limit        NUMERIC(20, 4) NOT NULL CHECK (per_tx_limit >= 0),
    daily_limit         NUMERIC(20, 4) NOT NULL CHECK (daily_limit >= 0),
    cert_fingerprint    VARCHAR(128) NOT NULL UNIQUE,
    jwks_uri            TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Only SPONSORED participants have a sponsor, and never themselves.
    CONSTRAINT sponsor_matches_tier CHECK (
        (tier = 'SPONSORED' AND sponsor_id IS NOT NULL AND sponsor_id <> participant_id)
        OR (tier <> 'SPONSORED' AND sponsor_id IS NULL)
    )
);
COMMENT ON TABLE participants IS
  'SYSTEM tier = the switch''s mirror of the BoG settlement account; counterparty for LIQUIDITY_TOPUP/SWEEP postings. Never a payment party.';

-- ---------------------------------------------------------------------------
-- 2. Real-time prefunded positions (DIRECT participants; sponsors settle for SPONSORED)
-- ---------------------------------------------------------------------------
CREATE TABLE participant_positions (
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    currency            CHAR(3) NOT NULL DEFAULT 'GHS' CHECK (currency ~ '^[A-Z]{3}$'),
    prefund_balance     NUMERIC(20, 4) NOT NULL CHECK (prefund_balance >= 0),
    available_balance   NUMERIC(20, 4) NOT NULL CHECK (available_balance >= 0),
    reserved_balance    NUMERIC(20, 4) NOT NULL CHECK (reserved_balance >= 0),
    crisis_cap_active   BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (participant_id, currency),
    -- Invariant 4 at the storage layer: no intraday credit, and the three balances never drift.
    CONSTRAINT position_balances_consistent CHECK (prefund_balance = available_balance + reserved_balance)
) WITH (fillfactor = 20, autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 1000);
-- Few rows, updated thousands of times per second: leave page room for HOT updates and vacuum
-- by absolute dead-row count, or row-lock acquisition slows as version chains grow (SPEC_REVIEW R14).

-- ---------------------------------------------------------------------------
-- 3. Transfers — the clearing state machine's durable record (spec §4)
-- ---------------------------------------------------------------------------
CREATE TABLE transfers (
    transfer_id                 UUID PRIMARY KEY,
    end_to_end_id               VARCHAR(64) NOT NULL,
    instructing_participant     VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    debit_participant           VARCHAR(32) NOT NULL REFERENCES participants(participant_id),  -- settling account (self or sponsor)
    receiving_participant       VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    credit_participant          VARCHAR(32) NOT NULL REFERENCES participants(participant_id),  -- receiver's settling account
    amount                      NUMERIC(20, 4) NOT NULL CHECK (amount > 0),
    currency                    CHAR(3) NOT NULL DEFAULT 'GHS',
    payload_hash                CHAR(64) NOT NULL CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
    business_date               DATE NOT NULL,
    state                       VARCHAR(24) NOT NULL CHECK (state IN (
                                    'RECEIVED', 'VALIDATED', 'RESERVED', 'FORWARDED_TO_RECEIVER',
                                    'PENDING_INQUIRY', 'SETTLED_FINAL', 'REJECTED_BY_RECEIVER',
                                    'REJECTED', 'RELEASED')),
    reason_code                 VARCHAR(8),
    release_evidence            VARCHAR(32) CHECK (release_evidence IN (
                                    'RECEIVER_REJECTION', 'NOT_DISPATCHED', 'DUAL_CONTROL_RECONCILIATION')),
    release_approvals           TEXT[],
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    forwarded_at                TIMESTAMPTZ,
    response_deadline_at        TIMESTAMPTZ,
    finalised_at                TIMESTAMPTZ,
    -- EndToEndId is assigned by the instructing party, so uniqueness is scoped to it.
    -- This also stops one participant probing another's references (Invariant 1).
    CONSTRAINT transfers_e2e_unique UNIQUE (instructing_participant, end_to_end_id),
    CONSTRAINT transfers_distinct_parties CHECK (debit_participant <> credit_participant)
);
CREATE INDEX transfers_open_by_debtor ON transfers (debit_participant, currency)
    WHERE state IN ('RESERVED', 'FORWARDED_TO_RECEIVER', 'PENDING_INQUIRY');
CREATE INDEX transfers_pending_inquiry_age ON transfers (response_deadline_at)
    WHERE state = 'PENDING_INQUIRY';

-- Allowed state transitions. Terminal: SETTLED_FINAL, REJECTED_BY_RECEIVER, REJECTED, RELEASED.
CREATE FUNCTION transfers_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state NOT IN ('RECEIVED', 'VALIDATED', 'RESERVED', 'REJECTED') THEN
            RAISE EXCEPTION 'transfer % cannot be created in state %', NEW.transfer_id, NEW.state
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;

    IF (NEW.transfer_id, NEW.end_to_end_id, NEW.instructing_participant, NEW.debit_participant,
        NEW.receiving_participant, NEW.credit_participant, NEW.amount, NEW.currency,
        NEW.payload_hash, NEW.business_date, NEW.created_at)
       IS DISTINCT FROM
       (OLD.transfer_id, OLD.end_to_end_id, OLD.instructing_participant, OLD.debit_participant,
        OLD.receiving_participant, OLD.credit_participant, OLD.amount, OLD.currency,
        OLD.payload_hash, OLD.business_date, OLD.created_at) THEN
        RAISE EXCEPTION 'transfer % identity fields are immutable', OLD.transfer_id
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.state = OLD.state THEN
        RAISE EXCEPTION 'transfer % no-op update in state %', OLD.transfer_id, OLD.state
            USING ERRCODE = 'check_violation';
    END IF;

    IF NOT (
        (OLD.state = 'RECEIVED'              AND NEW.state IN ('VALIDATED', 'REJECTED')) OR
        (OLD.state = 'VALIDATED'             AND NEW.state IN ('RESERVED', 'REJECTED')) OR
        (OLD.state = 'RESERVED'              AND NEW.state IN ('FORWARDED_TO_RECEIVER', 'RELEASED')) OR
        (OLD.state = 'FORWARDED_TO_RECEIVER' AND NEW.state IN ('SETTLED_FINAL', 'REJECTED_BY_RECEIVER', 'PENDING_INQUIRY')) OR
        (OLD.state = 'PENDING_INQUIRY'       AND NEW.state IN ('SETTLED_FINAL', 'REJECTED_BY_RECEIVER', 'RELEASED'))
    ) THEN
        RAISE EXCEPTION 'illegal transfer transition % -> % for %', OLD.state, NEW.state, OLD.transfer_id
            USING ERRCODE = 'check_violation';
    END IF;

    -- A release from PENDING_INQUIRY is never silent: it needs two distinct approvers (spec §4).
    IF NEW.state = 'RELEASED' AND OLD.state = 'PENDING_INQUIRY' AND (
        NEW.release_evidence IS DISTINCT FROM 'DUAL_CONTROL_RECONCILIATION'
        OR NEW.release_approvals IS NULL
        OR (SELECT count(DISTINCT a) FROM unnest(NEW.release_approvals) a) < 2
    ) THEN
        RAISE EXCEPTION 'release of % from PENDING_INQUIRY requires dual-control evidence', OLD.transfer_id
            USING ERRCODE = 'check_violation';
    END IF;

    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;
CREATE TRIGGER transfers_guard BEFORE INSERT OR UPDATE ON transfers
    FOR EACH ROW EXECUTE FUNCTION transfers_guard();

-- ---------------------------------------------------------------------------
-- 4. Daily limit usage (per instructing participant, business day in Africa/Accra)
-- ---------------------------------------------------------------------------
CREATE TABLE participant_daily_usage (
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    business_date       DATE NOT NULL,
    currency            CHAR(3) NOT NULL DEFAULT 'GHS',
    used_amount         NUMERIC(20, 4) NOT NULL DEFAULT 0 CHECK (used_amount >= 0),
    PRIMARY KEY (participant_id, business_date, currency)
) WITH (fillfactor = 20, autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 1000);

-- ---------------------------------------------------------------------------
-- 5. Immutable double-entry postings
-- ---------------------------------------------------------------------------
CREATE TABLE ledger_postings (
    posting_seq         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    transfer_id         UUID NOT NULL,
    end_to_end_id       VARCHAR(64) NOT NULL,
    debit_participant   VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    credit_participant  VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    amount              NUMERIC(20, 4) NOT NULL CHECK (amount > 0),
    currency            CHAR(3) NOT NULL DEFAULT 'GHS',
    posting_type        VARCHAR(24) NOT NULL CHECK (posting_type IN ('CREDIT_TRANSFER', 'RETURN', 'LIQUIDITY_TOPUP', 'LIQUIDITY_SWEEP')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT postings_distinct_parties CHECK (debit_participant <> credit_participant),
    -- Storage-level guard against double settlement: one posting of each type per transfer.
    CONSTRAINT postings_once_per_transfer UNIQUE (transfer_id, posting_type)
);

-- ---------------------------------------------------------------------------
-- 6. Hash chain over postings, appended by a single serialised sealer
-- ---------------------------------------------------------------------------
CREATE TABLE ledger_chain (
    chain_seq           BIGINT PRIMARY KEY CHECK (chain_seq >= 1),
    posting_seq         BIGINT NOT NULL UNIQUE REFERENCES ledger_postings(posting_seq),
    prev_hash           CHAR(64) NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),  -- genesis: 64 x '0'
    entry_hash          CHAR(64) NOT NULL UNIQUE CHECK (entry_hash ~ '^[0-9a-f]{64}$'),
    sealed_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 7. Transactional outbox (confirmations, camt.052/053, alerts)
-- ---------------------------------------------------------------------------
CREATE TABLE outbox (
    outbox_id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    aggregate_id        UUID NOT NULL,
    destination         VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    event_type          VARCHAR(48) NOT NULL,
    payload             JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at        TIMESTAMPTZ
);
CREATE INDEX outbox_unpublished ON outbox (outbox_id) WHERE published_at IS NULL;

-- ---------------------------------------------------------------------------
-- 8. Transport-level idempotency (X-Idempotency-Key), separate from transfer dedup
-- ---------------------------------------------------------------------------
CREATE TABLE request_idempotency (
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    idempotency_key     UUID NOT NULL,
    request_hash        CHAR(64) NOT NULL,
    response_status     SMALLINT,
    response_body       BYTEA,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (participant_id, idempotency_key)
);

-- ---------------------------------------------------------------------------
-- 9. Immutability enforcement (REVOKE alone does not bind the table owner)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ipn_forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% on %.% is forbidden: append-only table', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER ledger_postings_immutable BEFORE UPDATE OR DELETE ON ledger_postings
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER ledger_postings_no_truncate BEFORE TRUNCATE ON ledger_postings
    FOR EACH STATEMENT EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER ledger_chain_immutable BEFORE UPDATE OR DELETE ON ledger_chain
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER ledger_chain_no_truncate BEFORE TRUNCATE ON ledger_chain
    FOR EACH STATEMENT EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER transfers_no_delete BEFORE DELETE ON transfers
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER transfers_no_truncate BEFORE TRUNCATE ON transfers
    FOR EACH STATEMENT EXECUTE FUNCTION ipn_forbid_mutation();

-- ---------------------------------------------------------------------------
-- 10. Least-privilege grants
-- ---------------------------------------------------------------------------
REVOKE ALL ON ALL TABLES IN SCHEMA ipn FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON ledger_postings, ledger_chain FROM PUBLIC;

GRANT USAGE ON SCHEMA ipn TO ipn_clearing, ipn_sealer, ipn_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA ipn TO ipn_readonly;

GRANT SELECT ON participants TO ipn_clearing;
GRANT SELECT, INSERT, UPDATE ON participant_positions, transfers, participant_daily_usage, request_idempotency TO ipn_clearing;
GRANT SELECT, INSERT ON ledger_postings, outbox TO ipn_clearing;
GRANT SELECT ON ledger_chain TO ipn_clearing;

GRANT SELECT ON ledger_postings, participants TO ipn_sealer;
GRANT SELECT, INSERT ON ledger_chain TO ipn_sealer;

COMMIT;
