-- New provisioned positions record their actual opening timestamp. Existing positions
-- have unknown opening time: fail closed on genesis reports until reviewed migration.
ALTER TABLE positions ADD COLUMN opened_at timestamptz;
ALTER TABLE positions ALTER COLUMN opened_at SET DEFAULT clock_timestamp();
CREATE FUNCTION protect_position_opening_time() RETURNS trigger LANGUAGE plpgsql AS $guard$
BEGIN
 IF NEW.opened_at IS DISTINCT FROM OLD.opened_at THEN
   RAISE EXCEPTION 'position opening time is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER position_opening_time_immutable BEFORE UPDATE ON positions
 FOR EACH ROW EXECUTE FUNCTION protect_position_opening_time();
CREATE INDEX journal_debit_seq ON journal(debit,seq);
CREATE INDEX journal_credit_seq ON journal(credit,seq);
CREATE INDEX participant_booked_events ON participant_event(recipient,sequence) WHERE kind='TRANSFER_SETTLED';
