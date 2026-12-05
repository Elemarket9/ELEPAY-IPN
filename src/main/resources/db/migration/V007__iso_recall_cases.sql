-- Non-financial, append-only case intake. Never changes transfer state or balances.
CREATE TABLE iso_recall_cases (
 original_uetr uuid PRIMARY KEY REFERENCES iso_transfer_reference(uetr),
 requester text NOT NULL REFERENCES participants(id),
 recipient text NOT NULL REFERENCES participants(id),
 assignment_id text NOT NULL CHECK (assignment_id ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,34}$'),
 cancellation_id text NOT NULL CHECK (cancellation_id ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,34}$'),
 reason text NOT NULL CHECK (reason IN ('DUPL','FRAD','TECH','CUST')),
 kind text NOT NULL CHECK (kind IN ('CANCELLATION','RECALL')),
 original_state text NOT NULL CHECK (original_state IN ('AWAITING','PENDING_INQUIRY','SETTLED_FINAL')),
 body_hash text NOT NULL CHECK (body_hash ~ '^[0-9a-f]{64}$'),
 opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(requester,assignment_id), UNIQUE(requester,cancellation_id),
 CHECK(requester<>recipient),
 CHECK ((kind='RECALL')=(original_state='SETTLED_FINAL'))
);
CREATE INDEX iso_recall_recipient ON iso_recall_cases(recipient,original_uetr);
CREATE TRIGGER iso_recall_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_recall_cases
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION enforce_iso_recall() RETURNS trigger LANGUAGE plpgsql
 SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE original_row public.transfers%ROWTYPE;
BEGIN
 SELECT * INTO STRICT original_row FROM public.transfers WHERE id=NEW.original_uetr FOR UPDATE;
 IF original_row.sender<>NEW.requester OR original_row.receiver<>NEW.recipient
    OR original_row.state<>NEW.original_state OR original_row.state='REJECTED'
 THEN RAISE EXCEPTION 'invalid recall assignment or classification' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION enforce_iso_recall() FROM PUBLIC;
CREATE TRIGGER iso_recall_guard BEFORE INSERT ON iso_recall_cases
 FOR EACH ROW EXECUTE FUNCTION enforce_iso_recall();
GRANT SELECT,INSERT ON iso_recall_cases TO ipn_app;
