CREATE TABLE iso8583_mac_keys (
 participant text NOT NULL REFERENCES participants(id),
 key_id text NOT NULL CHECK(key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 handle text NOT NULL UNIQUE CHECK(handle ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 valid_from timestamptz NOT NULL,
 valid_until timestamptz NOT NULL,
 revoked_at timestamptz,
 provisioned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(participant,key_id),
 CHECK(valid_from<valid_until),
 CHECK(revoked_at IS NULL OR revoked_at>=provisioned_at)
);
CREATE FUNCTION guard_iso8583_mac_key() RETURNS trigger LANGUAGE plpgsql AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
   IF NEW.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'initial key must not be revoked' USING ERRCODE='23514'; END IF;
   NEW.provisioned_at=clock_timestamp();
   RETURN NEW;
 END IF;
 IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR
    (NEW.participant,NEW.key_id,NEW.handle,NEW.valid_from,NEW.valid_until,NEW.provisioned_at)
    IS DISTINCT FROM (OLD.participant,OLD.key_id,OLD.handle,OLD.valid_from,OLD.valid_until,OLD.provisioned_at)
 THEN RAISE EXCEPTION 'MAC key identity immutable; revoke only' USING ERRCODE='23514'; END IF;
 NEW.revoked_at=clock_timestamp();
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER iso8583_mac_key_guard BEFORE INSERT OR UPDATE ON iso8583_mac_keys
 FOR EACH ROW EXECUTE FUNCTION guard_iso8583_mac_key();
CREATE TRIGGER iso8583_mac_key_no_delete BEFORE DELETE OR TRUNCATE ON iso8583_mac_keys
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION locked_iso8583_mac_key(actor text,kid text,signed_time timestamptz)
 RETURNS TABLE(handle text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE
 checked timestamptz;
 k public.iso8583_mac_keys%ROWTYPE;
BEGIN
 PERFORM 1 FROM public.participants p WHERE p.id=actor AND p.status='ACTIVE' FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT m.* INTO k FROM public.iso8583_mac_keys m WHERE m.participant=actor AND m.key_id=kid FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 checked=clock_timestamp();
 IF k.revoked_at IS NULL AND k.valid_from<=checked AND checked<k.valid_until
 AND k.valid_from<=signed_time AND signed_time<k.valid_until THEN
   RETURN QUERY SELECT k.handle;
 END IF;
END;
$guard$;
REVOKE ALL ON FUNCTION locked_iso8583_mac_key(text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION locked_iso8583_mac_key(text,text,timestamptz) TO ipn_app;
REVOKE ALL ON iso8583_mac_keys FROM PUBLIC,ipn_app;
