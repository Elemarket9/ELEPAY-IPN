-- ISO message identity and processing receipts are append-only.
CREATE TABLE iso_transfer_reference (
 uetr uuid PRIMARY KEY REFERENCES transfers(id),
 sender text NOT NULL REFERENCES participants(id),
 original_message_id text NOT NULL,
 end_to_end_id text NOT NULL,
 transaction_id text NOT NULL,
 UNIQUE(sender,original_message_id),
 UNIQUE(sender,transaction_id)
);
CREATE TABLE iso_message_receipts (
 participant text NOT NULL REFERENCES participants(id),
 message_id text NOT NULL,
 operation text NOT NULL,
 body_hash text NOT NULL CHECK (body_hash ~ '^[0-9a-f]{64}$'),
 uetr uuid,
 status text CHECK (status IN ('PDNG','ACSC','RJCT')),
 error_code text,
 CHECK ((status IS NOT NULL) <> (error_code IS NOT NULL)),
 PRIMARY KEY(participant,message_id)
);
CREATE TABLE iso_processing_results (
 participant text NOT NULL,
 request_id uuid NOT NULL,
 uetr uuid,
 status text CHECK (status IN ('PDNG','ACSC','RJCT')),
 error_code text,
 CHECK ((status IS NOT NULL) <> (error_code IS NOT NULL)),
 processed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE TRIGGER iso_ref_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_transfer_reference
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER iso_receipt_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_message_receipts
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER iso_result_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_processing_results
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION read_iso_inbox(p_actor text,p_request uuid)
RETURNS TABLE(operation text,body bytea,signed_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT a.operation,i.body,a.signed_at FROM public.ingress_inbox i
 JOIN public.authenticated_requests a USING(participant,request_id)
 WHERE i.participant=p_actor AND i.request_id=p_request
$$;
REVOKE ALL ON FUNCTION read_iso_inbox(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION read_iso_inbox(text,uuid) TO ipn_app;
GRANT SELECT,INSERT ON iso_transfer_reference,iso_message_receipts,iso_processing_results TO ipn_app;

-- Persist the reason from the authorized receiver in the same transaction as rejection.
CREATE TABLE iso_rejection_reasons (
 uetr uuid PRIMARY KEY REFERENCES iso_transfer_reference(uetr),
 reason text NOT NULL CHECK (reason IN ('AC01','AC04','AC06','AG01','AM04','MS03'))
);
CREATE TRIGGER iso_reason_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_rejection_reasons
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
GRANT SELECT,INSERT ON iso_rejection_reasons TO ipn_app;
