-- ELEPAY IPN — 0005 Security Architecture v2.1
--   * HELD_FOR_REVIEW: fraud cooling-off hold BEFORE dispatch (distinct from PENDING_INQUIRY,
--     which means "sent to the receiver, no answer yet"). Bounded by hold_expires_at; an
--     expired hold is released, never sent automatically (fail closed).
--   * Canary aliases from unallocated number ranges + hit log (payer-level flagging).
--   * Decoy schema whose tables trip a wire on any read by a non-bypass role (forced RLS).
--     Superusers bypass RLS, so pgaudit object auditing is the authoritative detector;
--     runtime superuser logins are disabled by policy (runtime_guard.py checks it).
--   * key_events: append-only audit of key registration, promotion and revocation.

BEGIN;
SET LOCAL search_path = ipn;

-- ---------------------------------------------------------------------------
-- 1. Fraud hold state
-- ---------------------------------------------------------------------------
ALTER TABLE transfers DROP CONSTRAINT transfers_state_check;
ALTER TABLE transfers ADD CONSTRAINT transfers_state_check CHECK (state IN (
    'RECEIVED', 'VALIDATED', 'RESERVED', 'HELD_FOR_REVIEW', 'FORWARDED_TO_RECEIVER', 'PENDING_INQUIRY',
    'SETTLED_FINAL', 'REJECTED_BY_RECEIVER', 'REJECTED', 'RELEASED'));
ALTER TABLE transfers DROP CONSTRAINT transfers_release_evidence_check;
ALTER TABLE transfers ADD CONSTRAINT transfers_release_evidence_check CHECK (release_evidence IN (
    'RECEIVER_REJECTION', 'NOT_DISPATCHED', 'DUAL_CONTROL_RECONCILIATION', 'FRAUD_REVIEW_REJECTED', 'FRAUD_HOLD_EXPIRED'));
ALTER TABLE transfers ADD COLUMN hold_reason VARCHAR(128);
ALTER TABLE transfers ADD COLUMN hold_expires_at TIMESTAMPTZ;
ALTER TABLE transfers ADD COLUMN reviewed_by VARCHAR(64);

DROP INDEX transfers_open_by_debtor;
CREATE INDEX transfers_open_by_debtor ON transfers (debit_participant, currency)
    WHERE state IN ('RESERVED', 'HELD_FOR_REVIEW', 'FORWARDED_TO_RECEIVER', 'PENDING_INQUIRY');
CREATE INDEX transfers_hold_expiry ON transfers (hold_expires_at) WHERE state = 'HELD_FOR_REVIEW';

CREATE OR REPLACE FUNCTION transfers_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
        (OLD.state = 'RESERVED'              AND NEW.state IN ('FORWARDED_TO_RECEIVER', 'HELD_FOR_REVIEW', 'RELEASED')) OR
        (OLD.state = 'HELD_FOR_REVIEW'       AND NEW.state IN ('RESERVED', 'RELEASED')) OR
        (OLD.state = 'FORWARDED_TO_RECEIVER' AND NEW.state IN ('SETTLED_FINAL', 'REJECTED_BY_RECEIVER', 'PENDING_INQUIRY')) OR
        (OLD.state = 'PENDING_INQUIRY'       AND NEW.state IN ('SETTLED_FINAL', 'REJECTED_BY_RECEIVER', 'RELEASED'))
    ) THEN
        RAISE EXCEPTION 'illegal transfer transition % -> % for %', OLD.state, NEW.state, OLD.transfer_id
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.state = 'HELD_FOR_REVIEW' AND (NEW.hold_expires_at IS NULL OR NEW.hold_reason IS NULL) THEN
        RAISE EXCEPTION 'a fraud hold needs a reason and an expiry' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'HELD_FOR_REVIEW' AND NEW.state = 'RESERVED' AND NEW.reviewed_by IS NULL THEN
        RAISE EXCEPTION 'approving a fraud hold needs a named reviewer' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'HELD_FOR_REVIEW' AND NEW.state = 'RELEASED'
       AND NEW.release_evidence NOT IN ('FRAUD_REVIEW_REJECTED', 'FRAUD_HOLD_EXPIRED') THEN
        RAISE EXCEPTION 'a held transfer is released only by review rejection or expiry' USING ERRCODE = 'check_violation';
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

-- ---------------------------------------------------------------------------
-- 2. Canary aliases (synthetic numbers from ranges no real subscriber can hold)
-- ---------------------------------------------------------------------------
CREATE TABLE alias_canaries (
    alias_hash          CHAR(64) PRIMARY KEY,
    key_version         SMALLINT NOT NULL,
    alias_type          VARCHAR(8) NOT NULL,
    decoy_participant   VARCHAR(32) NOT NULL,   -- deliberately NOT a real participant: transfers fail RC01
    decoy_token         VARCHAR(64) NOT NULL UNIQUE,
    decoy_masked_name   VARCHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE canary_hits (
    hit_id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alias_hash          CHAR(64) NOT NULL,
    participant_id      VARCHAR(32) NOT NULL,
    requester_ref_hash  CHAR(64) NOT NULL,
    kind                VARCHAR(12) NOT NULL CHECK (kind IN ('LOOKUP', 'TRANSFER')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX canary_hits_recent ON canary_hits (participant_id, created_at);
CREATE TRIGGER canary_hits_immutable BEFORE UPDATE OR DELETE ON canary_hits
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();

-- ---------------------------------------------------------------------------
-- 3. Key lifecycle audit
-- ---------------------------------------------------------------------------
CREATE TABLE key_events (
    event_id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL,
    event_type          VARCHAR(24) NOT NULL CHECK (event_type IN ('REGISTERED', 'STANDBY_PROMOTED', 'REVOKED')),
    kid                 VARCHAR(128) NOT NULL,
    actor               VARCHAR(64) NOT NULL,
    dual_control_request UUID REFERENCES dual_control_requests(request_id),
    detail              JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TRIGGER key_events_immutable BEFORE UPDATE OR DELETE ON key_events
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();

REVOKE ALL ON alias_canaries, canary_hits, key_events FROM PUBLIC;
GRANT SELECT ON alias_canaries, canary_hits, key_events TO ipn_readonly;
GRANT SELECT, INSERT ON alias_canaries, canary_hits TO ipn_alias;
GRANT SELECT, INSERT ON key_events TO ipn_clearing;

-- ---------------------------------------------------------------------------
-- 4. Decoy tables with a read tripwire. No service ever reads these; any read is hostile.
-- ---------------------------------------------------------------------------
CREATE SCHEMA ipn_decoy;

CREATE FUNCTION ipn_decoy.tripwire(tbl TEXT) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE LOG 'IPN_TRIPWIRE table=% session_user=% current_user=% client=%',
        tbl, session_user, current_user, inet_client_addr();
    BEGIN
        PERFORM pg_notify('ipn_tripwire', json_build_object(
            'table', tbl, 'session_user', session_user, 'client', inet_client_addr()::text)::text);
    EXCEPTION WHEN OTHERS THEN
        NULL;   -- e.g. read-only transaction: the LOG line above still fires
    END;
    RETURN TRUE;   -- return the rows: the intruder should not learn the read was detected
END;
$$;

CREATE TABLE ipn_decoy.settlement_keys_archive (
    key_label   TEXT PRIMARY KEY,
    wrapped_key TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE ipn_decoy.participant_positions_legacy (
    participant_id   TEXT PRIMARY KEY,
    prefund_balance  NUMERIC(20, 4) NOT NULL,
    override_token   TEXT NOT NULL
);
INSERT INTO ipn_decoy.settlement_keys_archive (key_label, wrapped_key) VALUES
    ('switch-signing-2025', encode(sha256('decoy-1'::bytea), 'base64')),
    ('issuing-ca-backup', encode(sha256('decoy-2'::bytea), 'base64'));
INSERT INTO ipn_decoy.participant_positions_legacy VALUES
    ('GH-BANK-900', 48250000.0000, encode(sha256('decoy-3'::bytea), 'hex')),
    ('GH-BANK-901', 12900000.0000, encode(sha256('decoy-4'::bytea), 'hex'));

ALTER TABLE ipn_decoy.settlement_keys_archive ENABLE ROW LEVEL SECURITY;
ALTER TABLE ipn_decoy.settlement_keys_archive FORCE ROW LEVEL SECURITY;
CREATE POLICY tripwire ON ipn_decoy.settlement_keys_archive FOR ALL
    USING (ipn_decoy.tripwire('settlement_keys_archive'));
ALTER TABLE ipn_decoy.participant_positions_legacy ENABLE ROW LEVEL SECURITY;
ALTER TABLE ipn_decoy.participant_positions_legacy FORCE ROW LEVEL SECURITY;
CREATE POLICY tripwire ON ipn_decoy.participant_positions_legacy FOR ALL
    USING (ipn_decoy.tripwire('participant_positions_legacy'));

-- Readable by the runtime roles on purpose: a stolen service credential that goes exploring trips it.
GRANT USAGE ON SCHEMA ipn_decoy TO ipn_clearing, ipn_sealer, ipn_alias, ipn_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA ipn_decoy TO ipn_clearing, ipn_sealer, ipn_alias, ipn_readonly;
REVOKE ALL ON FUNCTION ipn_decoy.tripwire(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_decoy.tripwire(TEXT) TO ipn_clearing, ipn_sealer, ipn_alias, ipn_readonly;

COMMIT;
