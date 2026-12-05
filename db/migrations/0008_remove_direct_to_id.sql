-- ELEPAY IPN — 0008 remove Direct-to-ID routing (decision of 2026-12-05)
--
-- Ghana Card payments now go only through Claim-by-ID: funds are reserved at the switch and
-- the holder pulls them into their own bank or MoMo account after a live biometric check.
-- The switch no longer stores where a person wants to be paid, and never routes a payment
-- to an account on its own.
--
-- verify-match keeps working from id_verified_names: the masked name a bank or EMI registered
-- after a biometric check, with no account or route attached.

BEGIN;
SET LOCAL search_path = ipn;

CREATE TABLE id_verified_names (
    ghana_card_hash     CHAR(64) PRIMARY KEY CHECK (ghana_card_hash ~ '^[0-9a-f]{64}$'),
    key_version         SMALLINT NOT NULL,
    masked_name         VARCHAR(64) NOT NULL,
    registered_by       VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    nia_verification_ref VARCHAR(128) NOT NULL,
    verified_at         TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO id_verified_names (ghana_card_hash, key_version, masked_name, registered_by, nia_verification_ref, verified_at)
SELECT ghana_card_hash, key_version, masked_name, participant_id, nia_verification_ref, verified_at
FROM id_routes WHERE priority = 1;

DROP TABLE id_payments;
DROP TABLE id_routes;

-- New activity and attestations can no longer be Direct-to-ID or route binding. Existing
-- rows are append-only history and stay as they are (NOT VALID skips re-checking them).
ALTER TABLE id_activity DROP CONSTRAINT id_activity_kind_check;
ALTER TABLE id_activity ADD CONSTRAINT id_activity_kind_check
    CHECK (kind IN ('CLAIM_CREATED', 'CLAIM_REDEEMED')) NOT VALID;
ALTER TABLE id_attestations DROP CONSTRAINT id_attestations_purpose_check;
ALTER TABLE id_attestations ADD CONSTRAINT id_attestations_purpose_check
    CHECK (purpose IN ('CLAIM_REDEEM', 'LIST_CLAIMS', 'VERIFY_MATCH', 'NAME_REGISTER', 'HOLD_OVERRIDE')) NOT VALID;

REVOKE ALL ON id_verified_names FROM PUBLIC;
GRANT SELECT ON id_verified_names TO ipn_readonly;
GRANT SELECT, INSERT, UPDATE ON id_verified_names TO ipn_clearing;

COMMIT;
