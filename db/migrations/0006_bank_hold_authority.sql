-- ELEPAY IPN — 0006 bank authority over fraud holds
--
-- The sending participant has the final say on holds on its own outbound payments:
--   * it sets its own default hold time (hold_policies), within scheme bounds;
--   * it can extend or shorten a live hold, place a hold itself, approve or reject;
--   * its decision overrides the switch's default.
-- The only outer limit is SCHEME_MAX (72 h, rulebook to confirm) from when the hold started,
-- so no payer's money can be frozen indefinitely. Every action is in hold_actions.

BEGIN;
SET LOCAL search_path = ipn;

ALTER TABLE transfers ADD COLUMN hold_started_at TIMESTAMPTZ;
ALTER TABLE transfers ADD COLUMN hold_placed_by VARCHAR(32);     -- 'SWITCH' or a participant id

CREATE TABLE hold_policies (
    policy_id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant_id      VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    default_hold_s      INTEGER NOT NULL CHECK (default_hold_s BETWEEN 60 AND 259200),
    max_hold_s          INTEGER NOT NULL CHECK (max_hold_s BETWEEN 60 AND 259200),
    set_by              VARCHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT hold_default_within_max CHECK (default_hold_s <= max_hold_s)
);
CREATE INDEX hold_policies_latest ON hold_policies (participant_id, policy_id DESC);

CREATE TABLE hold_actions (
    action_id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    transfer_id         UUID NOT NULL REFERENCES transfers(transfer_id),
    authority           VARCHAR(32) NOT NULL,                 -- 'SWITCH' or the acting participant
    actor               VARCHAR(64) NOT NULL,
    action              VARCHAR(12) NOT NULL CHECK (action IN ('PLACE', 'EXTEND', 'SHORTEN', 'APPROVE', 'REJECT', 'EXPIRE')),
    old_expires_at      TIMESTAMPTZ,
    new_expires_at      TIMESTAMPTZ,
    reason              VARCHAR(128),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX hold_actions_transfer ON hold_actions (transfer_id, action_id);

CREATE TRIGGER hold_policies_immutable BEFORE UPDATE OR DELETE ON hold_policies
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();
CREATE TRIGGER hold_actions_immutable BEFORE UPDATE OR DELETE ON hold_actions
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();
REVOKE ALL ON hold_policies, hold_actions FROM PUBLIC;
GRANT SELECT ON hold_policies, hold_actions TO ipn_readonly;
GRANT SELECT, INSERT ON hold_policies, hold_actions TO ipn_clearing;

-- Allow a live hold's expiry to move (HELD_FOR_REVIEW -> HELD_FOR_REVIEW), never past
-- 72 h from when the hold started; every other same-state update is still refused.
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
        IF OLD.state = 'HELD_FOR_REVIEW'
           AND NEW.hold_expires_at IS DISTINCT FROM OLD.hold_expires_at
           AND NEW.hold_expires_at > now()
           AND NEW.hold_expires_at <= OLD.hold_started_at + interval '72 hours'
           AND NEW.hold_started_at IS NOT DISTINCT FROM OLD.hold_started_at THEN
            NEW.updated_at := NOW();
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'transfer % no-op or disallowed update in state %', OLD.transfer_id, OLD.state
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

    IF NEW.state = 'HELD_FOR_REVIEW' AND (NEW.hold_expires_at IS NULL OR NEW.hold_reason IS NULL
                                          OR NEW.hold_started_at IS NULL
                                          OR NEW.hold_expires_at > NEW.hold_started_at + interval '72 hours') THEN
        RAISE EXCEPTION 'a fraud hold needs a reason, a start, and an expiry within 72 hours'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'HELD_FOR_REVIEW' AND NEW.state = 'RESERVED' AND NEW.reviewed_by IS NULL THEN
        RAISE EXCEPTION 'approving a fraud hold needs a named reviewer' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'HELD_FOR_REVIEW' AND NEW.state = 'RELEASED'
       AND NEW.release_evidence NOT IN ('FRAUD_REVIEW_REJECTED', 'FRAUD_HOLD_EXPIRED') THEN
        RAISE EXCEPTION 'a held transfer is released only by review rejection or expiry' USING ERRCODE = 'check_violation';
    END IF;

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

COMMIT;
