-- Each return is a distinct reverse transfer using the same prefunded ledger.
CREATE TABLE iso_payment_returns (
 reverse_transfer uuid PRIMARY KEY REFERENCES transfers(id),
 original_uetr uuid NOT NULL REFERENCES iso_transfer_reference(uetr),
 return_id text NOT NULL UNIQUE CHECK (return_id ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,34}$'),
 message_id text NOT NULL,
 reason text NOT NULL CHECK (reason IN ('AC01','AC04','FOCR','MS03')),
 CHECK(reverse_transfer<>original_uetr)
);
CREATE INDEX iso_returns_original ON iso_payment_returns(original_uetr);
CREATE TRIGGER iso_return_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_payment_returns
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Runtime cannot bypass direction, original finality, or the cumulative pending/final cap.
CREATE FUNCTION enforce_iso_return() RETURNS trigger LANGUAGE plpgsql
 SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 original_row public.transfers%ROWTYPE;
 reverse_row public.transfers%ROWTYPE;
 used numeric;
BEGIN
 SELECT * INTO STRICT original_row FROM public.transfers WHERE id=NEW.original_uetr FOR UPDATE;
 SELECT * INTO STRICT reverse_row FROM public.transfers WHERE id=NEW.reverse_transfer;
 IF original_row.state<>'SETTLED_FINAL' OR reverse_row.state<>'AWAITING'
    OR reverse_row.sender<>original_row.receiver OR reverse_row.receiver<>original_row.sender
    OR EXISTS(SELECT 1 FROM public.iso_transfer_reference WHERE uetr=NEW.reverse_transfer)
 THEN RAISE EXCEPTION 'invalid return direction or state' USING ERRCODE='23514'; END IF;
 SELECT coalesce(sum(t.amount),0) INTO used FROM public.iso_payment_returns r
 JOIN public.transfers t ON t.id=r.reverse_transfer
 WHERE r.original_uetr=NEW.original_uetr AND t.state<>'REJECTED';
 IF used+reverse_row.amount>original_row.amount THEN
    RAISE EXCEPTION 'cumulative return cap' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION enforce_iso_return() FROM PUBLIC;
CREATE TRIGGER iso_return_guard BEFORE INSERT ON iso_payment_returns
 FOR EACH ROW EXECUTE FUNCTION enforce_iso_return();
GRANT SELECT,INSERT ON iso_payment_returns TO ipn_app;
ALTER TABLE iso_rejection_reasons DROP CONSTRAINT iso_rejection_reasons_uetr_fkey;
ALTER TABLE iso_rejection_reasons ADD CONSTRAINT iso_rejection_reasons_transfer_fkey FOREIGN KEY(uetr) REFERENCES transfers(id);
