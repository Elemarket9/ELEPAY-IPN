-- Gross admitted amounts per Ghana business day; a failed transaction or
-- duplicate insert consumes no quota. Rejection does not refund quota.
ALTER TABLE participants ADD COLUMN daily_limit numeric(20,4) NOT NULL DEFAULT 100000.0000 CHECK (daily_limit > 0);
ALTER TABLE transfers ADD COLUMN payload_hash text;
UPDATE transfers SET payload_hash=encode(sha256(convert_to(
 sender || chr(10) || receiver || chr(10) || id::text || chr(10) || amount::text,'UTF8')),'hex');
ALTER TABLE transfers ALTER COLUMN payload_hash SET NOT NULL;
ALTER TABLE transfers ADD CONSTRAINT transfer_payload_hash_format CHECK (payload_hash ~ '^[0-9a-f]{64}$');
ALTER TABLE transfers ADD COLUMN admission_day date GENERATED ALWAYS AS
 ((created_at AT TIME ZONE 'Africa/Accra')::date) STORED;
CREATE TABLE participant_daily_usage (
 participant text NOT NULL REFERENCES participants(id), business_day date NOT NULL,
 admitted numeric(24,4) NOT NULL CHECK (admitted > 0), PRIMARY KEY (participant,business_day)
);
INSERT INTO participant_daily_usage SELECT sender,admission_day,sum(amount) FROM transfers GROUP BY sender,admission_day;
CREATE FUNCTION enforce_admission_quota() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE cap numeric;
BEGIN
 SELECT daily_limit INTO STRICT cap FROM public.participants WHERE id=NEW.sender FOR SHARE;
 IF NEW.amount > cap THEN RAISE EXCEPTION 'daily admission limit exceeded' USING ERRCODE='P1001'; END IF;
 INSERT INTO public.participant_daily_usage AS u(participant,business_day,admitted)
 VALUES(NEW.sender,NEW.admission_day,NEW.amount)
 ON CONFLICT (participant,business_day) DO UPDATE SET admitted=u.admitted+EXCLUDED.admitted
 WHERE u.admitted <= cap-EXCLUDED.admitted;
 IF NOT FOUND THEN RAISE EXCEPTION 'daily admission limit exceeded' USING ERRCODE='P1001'; END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION enforce_admission_quota() FROM PUBLIC;
CREATE TRIGGER admission_quota AFTER INSERT ON transfers FOR EACH ROW EXECUTE FUNCTION enforce_admission_quota();
CREATE FUNCTION protect_transfer_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.id,NEW.sender,NEW.receiver,NEW.amount,NEW.payload_hash,NEW.created_at)
 IS DISTINCT FROM (OLD.id,OLD.sender,OLD.receiver,OLD.amount,OLD.payload_hash,OLD.created_at) THEN
 RAISE EXCEPTION 'transfer identity is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER transfer_identity_immutable BEFORE UPDATE ON transfers FOR EACH ROW EXECUTE FUNCTION protect_transfer_identity();
CREATE TRIGGER transfer_no_delete BEFORE DELETE OR TRUNCATE ON transfers FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
GRANT INSERT (payload_hash) ON transfers TO ipn_app;
GRANT SELECT ON participant_daily_usage TO ipn_app;
