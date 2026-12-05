-- Owner-provisioned synthetic participant profile; disabled unless explicitly enrolled.
CREATE TABLE iso8583_dev_profiles (
 participant text PRIMARY KEY REFERENCES participants(id),
 bitmap text NOT NULL CHECK(bitmap IN ('BINARY','HEX_ASCII')),
 terminal text NOT NULL UNIQUE CHECK(terminal ~ '^[A-Z0-9]{8}$')
);
CREATE TABLE iso8583_transfer_refs (
 transfer uuid PRIMARY KEY REFERENCES transfers(id),
 sender text NOT NULL REFERENCES participants(id),
 receiver text NOT NULL REFERENCES participants(id),
 stan text NOT NULL CHECK(stan ~ '^[0-9]{6}$'),
 rrn text NOT NULL CHECK(rrn ~ '^[A-Z0-9]{12}$'),
 terminal text NOT NULL CHECK(terminal ~ '^[A-Z0-9]{8}$'),
 body_hash text NOT NULL CHECK(body_hash ~ '^[0-9a-f]{64}$'),
 UNIQUE(sender,rrn),
 CHECK(sender<>receiver)
);
CREATE TABLE iso8583_results (
 participant text NOT NULL,
 request_id uuid NOT NULL,
 transfer uuid REFERENCES iso8583_transfer_refs(transfer),
 response bytea CHECK(octet_length(response) BETWEEN 1 AND 4096),
 error_code text,
 processed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id),
 CHECK ((response IS NOT NULL)<>(error_code IS NOT NULL))
);
CREATE TRIGGER iso8583_refs_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso8583_transfer_refs
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER iso8583_results_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso8583_results
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION guard_iso8583_ref() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM public.transfers t JOIN public.iso8583_dev_profiles p ON p.participant=t.sender
   JOIN public.iso8583_dev_profiles q ON q.participant=t.receiver
   WHERE t.id=NEW.transfer AND t.sender=NEW.sender AND t.receiver=NEW.receiver
   AND t.payload_hash=NEW.body_hash AND t.state='AWAITING' AND p.terminal=NEW.terminal)
 OR EXISTS (SELECT 1 FROM public.iso_transfer_reference WHERE uetr=NEW.transfer)
 OR EXISTS (SELECT 1 FROM public.iso_rtp_requests WHERE uetr=NEW.transfer)
 THEN RAISE EXCEPTION 'invalid 8583 reference' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER iso8583_ref_guard BEFORE INSERT ON iso8583_transfer_refs
 FOR EACH ROW EXECUTE FUNCTION guard_iso8583_ref();
REVOKE ALL ON FUNCTION guard_iso8583_ref() FROM PUBLIC;
GRANT SELECT ON iso8583_dev_profiles TO ipn_app;
GRANT SELECT,INSERT ON iso8583_transfer_refs,iso8583_results TO ipn_app;
