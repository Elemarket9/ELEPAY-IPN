package com.elepay.ipn.kernel;

import java.time.Duration;

/**
 * Fixed limits of the participant wire contract. These are deliberately not configurable: banks build their
 * clients against them, so changing one is a coordinated protocol change (new profile version, bank notice,
 * certification), not an operations setting. Every use in the code refers to these names.
 */
public final class ProtocolLimits {
    private ProtocolLimits() {}

    /** Largest signed message body, and largest ISO 20022 document, in bytes. */
    public static final int MAX_MESSAGE_BYTES = 65536;
    /** Largest body of a non-ISO participant command (status, events, directory, review…), in bytes. */
    public static final int MAX_COMMAND_BYTES = 1024;
    /** Largest body of a claim evidence submission (lookup, redemption or credit receipt with its embedded
     * hybrid signatures), in bytes. Still bounded by {@link #MAX_MESSAGE_BYTES}. */
    public static final int MAX_CLAIM_EVIDENCE_BYTES = 16384;
    /** Fields in each claim evidence submission body ('|'-separated printable ASCII). */
    public static final int CLAIM_LOOKUP_FIELDS = 16, CLAIM_REDEEM_FIELDS = 17,
        CLAIM_INTERBANK_CREDIT_FIELDS = 15, CLAIM_LOCAL_CREDIT_FIELDS = 13,
        CLAIM_LOCAL_NONCREDIT_FIELDS = 17, CLAIM_FX_EXECUTION_FIELDS = 27;
    /** Largest clock difference accepted between a signer's timestamp and the verifier's clock. */
    public static final Duration MAX_SIGNATURE_SKEW = Duration.ofSeconds(30);
    /** ML-DSA-65 signature length in bytes (FIPS 204). */
    public static final int ML_DSA_65_SIGNATURE_BYTES = 3309;
    /** DER ECDSA P-256 signature length bounds in bytes. */
    public static final int ECDSA_MIN_SIGNATURE_BYTES = 8, ECDSA_MAX_SIGNATURE_BYTES = 72;
    /** Largest encoded settlement proof a bank-side verifier accepts, in bytes. */
    public static final int MAX_SETTLEMENT_PROOF_BYTES = 1_048_576;
    /** Highest journal shard number that can appear in a ledger entry, settlement proof or finality evidence (V048). */
    public static final int MAX_JOURNAL_SHARD = 63;
    /** Largest encoded scheme-authority key attestation, in characters (also enforced by the database, V039). */
    public static final int MAX_ATTESTATION_CHARS = 16384;
    /** Largest dispute evidence reference note, in characters (also enforced by the database, V105). */
    public static final int MAX_DISPUTE_NOTE_CHARS = 512;
}
