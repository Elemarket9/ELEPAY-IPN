-- ELEPAY IPN — 0009 ISO 20022 message log
-- Every message in and out, keyed by (sender, AppHdr/BizMsgIdr). A resend of the same bytes is
-- a duplicate (answered from state, never reprocessed); the same id with different bytes is
-- refused. Raw messages are not stored here, only their SHA-256 (the archive holds them).

BEGIN;
SET LOCAL search_path = ipn;

CREATE TABLE iso_messages (
    message_id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    direction           VARCHAR(3) NOT NULL CHECK (direction IN ('IN', 'OUT')),
    sender              VARCHAR(32) NOT NULL,
    receiver            VARCHAR(32) NOT NULL,
    biz_msg_idr         VARCHAR(35) NOT NULL,
    msg_def             VARCHAR(20) NOT NULL,
    uetr                UUID,
    payload_sha256      CHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT iso_messages_once UNIQUE (direction, sender, biz_msg_idr)
);
CREATE INDEX iso_messages_by_uetr ON iso_messages (uetr, msg_def);

-- Original pacs.008 Documents of payments held for fraud review, so an approved payment can
-- be sent on unchanged. Deleted once the payment is dispatched or released.
CREATE TABLE iso_held_documents (
    transfer_id         UUID PRIMARY KEY REFERENCES transfers(transfer_id),
    document            BYTEA NOT NULL,
    hdr_fr              VARCHAR(32) NOT NULL,
    hdr_to              VARCHAR(32) NOT NULL,
    hdr_biz_msg_idr     VARCHAR(35) NOT NULL,
    hdr_msg_def         VARCHAR(20) NOT NULL,
    hdr_cre_dt          TIMESTAMPTZ NOT NULL,
    receiver            VARCHAR(32) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
REVOKE ALL ON iso_held_documents FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON iso_held_documents TO ipn_clearing;

CREATE TRIGGER iso_messages_immutable BEFORE UPDATE OR DELETE ON iso_messages
    FOR EACH ROW EXECUTE FUNCTION ipn_forbid_mutation();
REVOKE ALL ON iso_messages FROM PUBLIC;
GRANT SELECT ON iso_messages TO ipn_readonly;
GRANT SELECT, INSERT ON iso_messages TO ipn_clearing;

COMMIT;
