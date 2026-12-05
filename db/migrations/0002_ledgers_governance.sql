-- ELEPAY IPN — 0002 supporting books and governance
--   * dual control (four-eyes) and KillSwitch audit trail
--   * sponsor sub-accounts (carve-outs of a sponsor's position) + movements journal
--   * pacs.004 returns
--   * BRIDGE tier (GhIPSS bridge settles through its own position: the suspense book)
--   * fees ledger, invoices, payments
--   * RTGS statement reconciliation
--   * liquidity alert state
--   * signed Merkle checkpoints over the hash chain
-- See docs/LEDGERS.md for how each book reconciles to the settlement ledger.

BEGIN;
SET LOCAL search_path = ipn;

-- ---------------------------------------------------------------------------
-- BRIDGE tier
-- ---------------------------------------------------------------------------
ALTER TABLE participants DROP CONSTRAINT participants_tier_check;
ALTER TABLE participants ADD CONSTRAINT participants_tier_check
    CHECK (tier IN ('DIRECT', 'SPONSORED', 'OVERLAY', 'SYSTEM', 'BRIDGE'));

-- ---------------------------------------------------------------------------
-- 1. Dual control (four-eyes). Maker and checker must differ; payload is frozen.
-- ---------------------------------------------------------------------------
CREATE TABLE dual_control_requests (
    request_id          UUID PRIMARY KEY,
    action              VARCHAR(48) NOT NULL,
    subject             VARCHAR(64) NOT NULL,
    payload             JSONB NOT NULL,
    payload_hash        CHAR(64) NOT NULL,
    requested_by        VARCHAR(64) NOT NULL,
    decided_by          VARCHAR(64),
    status              VARCHAR(16) NOT NULL DEFAULT 'PENDING'
                        CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXECUTED', 'EXPIRED')),
    reason              TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL,
    decided_at          TIMESTAMPTZ,
    executed_at         TIMESTAMPTZ,
    CONSTRAINT four_eyes CHECK (decided_by IS NULL OR decided_by <> requested_by)
);
CREATE INDEX dual_control_pending ON dual_control_requests (action, subject) WHERE status IN ('PENDING', 'APPROVED');

CREATE FUNCTION dual_control_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.request_id, NEW.action, NEW.subject, NEW.payload, NEW.payload_hash, NEW.requested_by, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.request_id, OLD.action, OLD.subject, OLD.payload, OLD.payload_hash, OLD.requested_by, OLD.created_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'dual control request % is immutable', OLD.request_id USING ERRCODE = 'check_violation';
    END IF;
    IF NOT ((OLD.status = 'PENDING'  AND NEW.status IN ('APPROVED', 'REJECTED', 'EXPIRED')) OR
            (OLD.status = 'APPROVED' AND NEW.status IN ('EXECUTED', 'EXPIRED'))) THEN
        RAISE EXCEPTION 'illegal dual control transition % -> %', OLD.status, NEW.status USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status = 'APPROVED' AND (NEW.decided_by IS NULL OR NEW.decided_by = OLD.requested_by) THEN
        RAISE EXCEPTION 'approval requires a second person' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER dual_control_guard BEFORE UPDATE ON dual_control_requests
    FOR EACH ROW EXECUTE FUNCTION dual_control_guard();

-- ---------------------------------------------------------------------------
-- 2. Participant status audit (KillSwitch, manual, dual-controlled reactivation)
-- ---------------------------------------------------------------------------
CREATE TABLE participant_status_events (
    event_id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    from_status         VARCHAR(16) NOT NULL,
    to_status           VARCHAR(16) NOT NULL,
    trigger             VARCHAR(48) NOT NULL,
    detail              JSONB NOT NULL DEFAULT '{}'::jsonb,
    actor               VARCHAR(64) NOT NULL,
    dual_control_request UUID REFERENCES dual_control_requests(request_id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 3. Sponsor sub-accounts: a sponsored participant's carve-out of its sponsor's position.
--    Sponsor free liquidity = sponsor.available - SUM(sub.available). Neither side can
--    spend the other's money. Rows change only while the sponsor position row is locked.
-- ---------------------------------------------------------------------------
CREATE TABLE sponsor_sub_accounts (
    sponsored_id        VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    sponsor_id          VARCHAR(32) NOT NULL,
    currency            CHAR(3) NOT NULL DEFAULT 'GHS',
    available_balance   NUMERIC(20, 4) NOT NULL DEFAULT 0 CHECK (available_balance >= 0),
    reserved_balance    NUMERIC(20, 4) NOT NULL DEFAULT 0 CHECK (reserved_balance >= 0),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (sponsored_id, currency),
    FOREIGN KEY (sponsor_id, currency) REFERENCES participant_positions(participant_id, currency)
) WITH (fillfactor = 20, autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 1000);

CREATE INDEX sponsor_sub_accounts_by_sponsor ON sponsor_sub_accounts (sponsor_id, currency);

CREATE TABLE sub_account_movements (
    movement_id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sponsored_id        VARCHAR(32) NOT NULL,
    currency            CHAR(3) NOT NULL,
    movement_type       VARCHAR(16) NOT NULL CHECK (movement_type IN
                        ('ALLOCATE', 'DEALLOCATE', 'TRANSFER_OUT', 'TRANSFER_IN', 'RETURN_OUT', 'RETURN_IN')),
    amount              NUMERIC(20, 4) NOT NULL CHECK (amount > 0),
    reference_id        UUID NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (sponsored_id, currency) REFERENCES sponsor_sub_accounts(sponsored_id, currency),
    CONSTRAINT sub_movement_once UNIQUE (reference_id, movement_type, sponsored_id)
);

-- ---------------------------------------------------------------------------
-- 4. Returns (pacs.004). Funds move from the original receiver back to the original sender.
-- ---------------------------------------------------------------------------
CREATE TABLE transfer_returns (
    return_id               UUID PRIMARY KEY,
    original_transfer_id    UUID NOT NULL REFERENCES transfers(transfer_id),
    return_end_to_end_id    VARCHAR(64) NOT NULL,
    instructing_participant VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    debit_participant       VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    credit_participant      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    amount                  NUMERIC(20, 4) NOT NULL CHECK (amount > 0),
    currency                CHAR(3) NOT NULL,
    reason_code             VARCHAR(8) NOT NULL,
    payload_hash            CHAR(64) NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT returns_e2e_unique UNIQUE (instructing_participant, return_end_to_end_id)
);
CREATE INDEX transfer_returns_original ON transfer_returns (original_transfer_id);

-- ---------------------------------------------------------------------------
-- 5. Fees ledger. Fees never touch instant-settlement positions; they are invoiced per
--    period and paid over RTGS, matched in rtgs_matches.
-- ---------------------------------------------------------------------------
CREATE TABLE fee_schedule (
    fee_code            VARCHAR(32) NOT NULL,
    event_type          VARCHAR(24) NOT NULL CHECK (event_type IN ('CREDIT_TRANSFER', 'RETURN', 'ALIAS_LOOKUP', 'RTP_REQUEST')),
    tier                VARCHAR(16) NOT NULL,
    currency            CHAR(3) NOT NULL DEFAULT 'GHS',
    fixed_fee           NUMERIC(20, 4) NOT NULL DEFAULT 0 CHECK (fixed_fee >= 0),
    rate_bps            NUMERIC(10, 4) NOT NULL DEFAULT 0 CHECK (rate_bps >= 0 AND rate_bps <= 10000),
    min_fee             NUMERIC(20, 4) NOT NULL DEFAULT 0 CHECK (min_fee >= 0),
    max_fee             NUMERIC(20, 4) CHECK (max_fee IS NULL OR max_fee >= min_fee),
    effective_from      TIMESTAMPTZ NOT NULL,
    dual_control_request UUID REFERENCES dual_control_requests(request_id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (fee_code, effective_from),
    CONSTRAINT fee_schedule_one_version UNIQUE (event_type, tier, currency, effective_from)
);

CREATE TABLE fee_entries (
    fee_entry_id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    event_type          VARCHAR(24) NOT NULL,
    reference_id        UUID NOT NULL,
    fee_code            VARCHAR(32) NOT NULL,
    schedule_effective_from TIMESTAMPTZ NOT NULL,
    base_amount         NUMERIC(20, 4) NOT NULL CHECK (base_amount >= 0),
    fee_amount          NUMERIC(20, 4) NOT NULL CHECK (fee_amount >= 0),
    currency            CHAR(3) NOT NULL,
    business_date       DATE NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (fee_code, schedule_effective_from) REFERENCES fee_schedule(fee_code, effective_from),
    CONSTRAINT fee_once_per_event UNIQUE (reference_id, event_type, participant_id)
);
CREATE INDEX fee_entries_billing ON fee_entries (participant_id, currency, business_date);

CREATE TABLE fee_invoices (
    invoice_id          UUID PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    currency            CHAR(3) NOT NULL,
    period_start        DATE NOT NULL,
    period_end          DATE NOT NULL CHECK (period_end >= period_start),
    total_amount        NUMERIC(20, 4) NOT NULL CHECK (total_amount >= 0),
    line_count          INTEGER NOT NULL CHECK (line_count > 0),
    invoice_hash        CHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT one_invoice_per_period UNIQUE (participant_id, currency, period_start, period_end)
);

CREATE TABLE fee_invoice_lines (
    invoice_id          UUID NOT NULL REFERENCES fee_invoices(invoice_id),
    fee_entry_id        BIGINT NOT NULL UNIQUE REFERENCES fee_entries(fee_entry_id),
    PRIMARY KEY (invoice_id, fee_entry_id)
);

-- ---------------------------------------------------------------------------
-- 6. RTGS reconciliation: BoG settlement-account statement lines and their matches.
--    direction is from the IPN settlement account's point of view.
-- ---------------------------------------------------------------------------
CREATE TABLE rtgs_statement_lines (
    line_id             UUID PRIMARY KEY,
    statement_ref       VARCHAR(64) NOT NULL,
    line_ref            VARCHAR(64) NOT NULL UNIQUE,
    value_date          DATE NOT NULL,
    direction           VARCHAR(6) NOT NULL CHECK (direction IN ('CREDIT', 'DEBIT')),
    amount              NUMERIC(20, 4) NOT NULL CHECK (amount > 0),
    currency            CHAR(3) NOT NULL,
    counterparty        VARCHAR(64) NOT NULL,
    reference           VARCHAR(140) NOT NULL,
    imported_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE rtgs_matches (
    line_id             UUID PRIMARY KEY REFERENCES rtgs_statement_lines(line_id),
    match_type          VARCHAR(24) NOT NULL CHECK (match_type IN ('LIQUIDITY_TOPUP', 'LIQUIDITY_SWEEP', 'FEE_PAYMENT')),
    posting_seq         BIGINT UNIQUE REFERENCES ledger_postings(posting_seq),
    invoice_id          UUID REFERENCES fee_invoices(invoice_id),
    matched_by          VARCHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT match_target CHECK (
        (match_type = 'FEE_PAYMENT' AND invoice_id IS NOT NULL AND posting_seq IS NULL) OR
        (match_type <> 'FEE_PAYMENT' AND posting_seq IS NOT NULL AND invoice_id IS NULL))
);

-- ---------------------------------------------------------------------------
-- 7. Liquidity alert state (75% utilisation alert, 70% clear: hysteresis)
-- ---------------------------------------------------------------------------
CREATE TABLE liquidity_alert_config (
    participant_id      VARCHAR(32) NOT NULL,
    currency            CHAR(3) NOT NULL DEFAULT 'GHS',
    reference_balance   NUMERIC(20, 4) NOT NULL CHECK (reference_balance > 0),
    alert_ratio         NUMERIC(5, 4) NOT NULL DEFAULT 0.7500,
    clear_ratio         NUMERIC(5, 4) NOT NULL DEFAULT 0.7000,
    alert_active        BOOLEAN NOT NULL DEFAULT FALSE,
    last_changed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (participant_id, currency),
    FOREIGN KEY (participant_id, currency) REFERENCES participant_positions(participant_id, currency),
    CONSTRAINT ratios_ordered CHECK (0 < clear_ratio AND clear_ratio < alert_ratio AND alert_ratio < 1)
);

-- ---------------------------------------------------------------------------
-- 8. Signed Merkle checkpoints over ledger_chain (anchor these outside the cluster)
-- ---------------------------------------------------------------------------
CREATE TABLE ledger_checkpoints (
    checkpoint_seq      BIGINT PRIMARY KEY CHECK (checkpoint_seq >= 1),
    first_chain_seq     BIGINT NOT NULL,
    last_chain_seq      BIGINT NOT NULL,
    head_entry_hash     CHAR(64) NOT NULL,
    merkle_root         CHAR(64) NOT NULL,
    prev_checkpoint_hash CHAR(64) NOT NULL,
    checkpoint_hash     CHAR(64) NOT NULL UNIQUE,
    signer_kid          VARCHAR(128) NOT NULL,
    signature           TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (first_chain_seq >= 1 AND last_chain_seq >= first_chain_seq)
);

-- ---------------------------------------------------------------------------
-- Append-only enforcement for the new journals
-- ---------------------------------------------------------------------------
DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['participant_status_events', 'sub_account_movements', 'transfer_returns',
                             'fee_schedule', 'fee_entries', 'fee_invoices', 'fee_invoice_lines',
                             'rtgs_statement_lines', 'rtgs_matches', 'ledger_checkpoints'] LOOP
        EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation()',
                       t || '_immutable', t);
        EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION ipn_forbid_mutation()',
                       t || '_no_truncate', t);
        EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
        EXECUTE format('GRANT SELECT ON %I TO ipn_readonly', t);
    END LOOP;
END
$$;
CREATE TRIGGER dual_control_no_delete BEFORE DELETE ON dual_control_requests
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();

REVOKE ALL ON dual_control_requests, sponsor_sub_accounts, liquidity_alert_config FROM PUBLIC;
GRANT SELECT ON dual_control_requests, sponsor_sub_accounts, liquidity_alert_config TO ipn_readonly;
GRANT SELECT, INSERT, UPDATE ON dual_control_requests, sponsor_sub_accounts, liquidity_alert_config TO ipn_clearing;
GRANT SELECT, INSERT ON participant_status_events, sub_account_movements, transfer_returns, fee_schedule, fee_entries,
                        fee_invoices, fee_invoice_lines, rtgs_statement_lines, rtgs_matches TO ipn_clearing;
GRANT UPDATE (status, updated_at) ON participants TO ipn_clearing;
GRANT SELECT ON ledger_chain, ledger_checkpoints TO ipn_sealer;
GRANT INSERT ON ledger_checkpoints TO ipn_sealer;

COMMIT;
