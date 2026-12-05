-- Compensating, separately funded reverse transfers in the synthetic development scheme.
CREATE TABLE iso8583_reversals (
 reverse_transfer uuid PRIMARY KEY REFERENCES iso8583_transfer_refs(transfer),
 original_transfer uuid NOT NULL REFERENCES iso8583_transfer_refs(transfer),
 CHECK(reverse_transfer<>original_transfer)
);
CREATE INDEX iso8583_reversals_original ON iso8583_reversals(original_transfer);
CREATE TRIGGER iso8583_reversal_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso8583_reversals
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION guard_iso8583_reversal() RETURNS trigger LANGUAGE plpgsql
 SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE
 o public.transfers%ROWTYPE;
 v public.transfers%ROWTYPE;
 used numeric;
BEGIN
 SELECT * INTO STRICT o FROM public.transfers WHERE id=NEW.original_transfer FOR UPDATE;
 SELECT * INTO STRICT v FROM public.transfers WHERE id=NEW.reverse_transfer;
 IF o.state<>'SETTLED_FINAL' OR v.state<>'AWAITING' OR v.sender<>o.receiver OR v.receiver<>o.sender
 OR EXISTS(SELECT 1 FROM public.iso8583_reversals WHERE reverse_transfer=o.id)
 OR EXISTS(SELECT 1 FROM public.iso8583_reversals WHERE original_transfer=v.id)
 THEN RAISE EXCEPTION 'invalid reversal direction or state' USING ERRCODE='23514'; END IF;
 SELECT coalesce(sum(t.amount),0) INTO used FROM public.iso8583_reversals r
 JOIN public.transfers t ON t.id=r.reverse_transfer
 WHERE r.original_transfer=o.id AND t.state<>'REJECTED';
 IF used+v.amount>o.amount THEN
 RAISE EXCEPTION 'cumulative reversal cap' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END;
$guard$;
REVOKE ALL ON FUNCTION guard_iso8583_reversal() FROM PUBLIC;
CREATE TRIGGER iso8583_reversal_guard BEFORE INSERT ON iso8583_reversals
 FOR EACH ROW EXECUTE FUNCTION guard_iso8583_reversal();
GRANT SELECT,INSERT ON iso8583_reversals TO ipn_app;
