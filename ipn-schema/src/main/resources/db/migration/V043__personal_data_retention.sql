-- Personal data retention for name enquiries (Data Protection Act 843: keep personal data no longer than needed;
-- ISO/IEC 27001 A.8.10 information deletion).
--
-- A name enquiry needs the account name and number only until the payment it supports is made: the binding
-- window (name_confirmation_window_seconds) and the harvest window are at most one day. After
-- name_enquiry_retention_seconds the erase job removes:
--   * the account name from native_cop_answers,
--   * the account number from native_cop_queries,
--   * the signed request and answer bodies ("INSTITUTION|ACCOUNT", "lookup|FOUND|base64 name") from ingress_inbox.
-- What stays, for audit: who asked whom, when, the outcome (FOUND / NOT_FOUND), the signatures' SHA-256 message
-- digest and the security events. Payment instructions are financial records and are not touched here.
--
-- These tables stay append-only for everyone else: only the erase function may change a row, and only by
-- clearing those personal fields to the fixed erased form.

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('name_enquiry_retention_seconds',2592000,'seconds',172800,315360000,'How long a looked-up account name and number are kept. After this the erase job removes them; who asked whom, when and the outcome stay for audit. At least two days, so binding and harvest checks keep working.'),
 ('personal_data_erase_batch',500,'count',1,100000,'Name enquiries erased per call of the erase job. The operator command repeats until nothing is left.');

ALTER TABLE native_cop_queries ADD COLUMN erased_at timestamptz;
ALTER TABLE native_cop_queries ALTER COLUMN account DROP NOT NULL;
ALTER TABLE native_cop_queries DROP CONSTRAINT native_cop_queries_account_check;
ALTER TABLE native_cop_queries ADD CONSTRAINT native_cop_queries_account_check CHECK
 ((erased_at IS NULL AND account ~ '^[A-Za-z0-9][A-Za-z0-9./-]{0,33}$') OR (erased_at IS NOT NULL AND account IS NULL));
ALTER TABLE native_cop_answers ADD COLUMN erased_at timestamptz;
ALTER TABLE native_cop_answers DROP CONSTRAINT native_cop_answers_check;
ALTER TABLE native_cop_answers ADD CONSTRAINT native_cop_answers_check CHECK
 ((outcome='FOUND' AND erased_at IS NULL AND name IS NOT NULL AND char_length(name) BETWEEN 1 AND 140)
  OR (outcome='FOUND' AND erased_at IS NOT NULL AND name IS NULL)
  OR (outcome='NOT_FOUND' AND name IS NULL));
CREATE INDEX native_cop_erase_due ON native_cop_queries(created_at) WHERE erased_at IS NULL;

CREATE TABLE personal_data_erasures(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 erased_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 cutoff timestamptz NOT NULL,
 lookups integer NOT NULL CHECK(lookups>=0),
 erased_by name NOT NULL DEFAULT session_user
);
CREATE TRIGGER personal_data_erasures_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON personal_data_erasures
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON personal_data_erasures FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON personal_data_erasures TO ipn_app,ipn_recovery_reader;

-- Row guard: an UPDATE is allowed only inside the erase function, and only to erase.
CREATE FUNCTION personal_data_erase_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF coalesce(current_setting('ipn.personal_data_erase',true),'')<>'on' THEN
   RAISE EXCEPTION 'append-only table' USING ERRCODE='55000';
 END IF;
 IF TG_TABLE_NAME='native_cop_queries' THEN
   IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.account IS NOT NULL
      OR (NEW.lookup_id,NEW.requester,NEW.recipient,NEW.request_id,NEW.created_at,NEW.expires_at)
         IS DISTINCT FROM (OLD.lookup_id,OLD.requester,OLD.recipient,OLD.request_id,OLD.created_at,OLD.expires_at)
   THEN RAISE EXCEPTION 'erase may only clear the account number' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='native_cop_answers' THEN
   IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.name IS NOT NULL
      OR (NEW.lookup_id,NEW.responder,NEW.request_id,NEW.outcome,NEW.answered_at)
         IS DISTINCT FROM (OLD.lookup_id,OLD.responder,OLD.request_id,OLD.outcome,OLD.answered_at)
   THEN RAISE EXCEPTION 'erase may only clear the account name' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='ingress_inbox' THEN
   IF NEW.body IS DISTINCT FROM convert_to('ERASED','UTF8')
      OR (NEW.participant,NEW.request_id,NEW.pq_signature,NEW.ec_signature)
         IS DISTINCT FROM (OLD.participant,OLD.request_id,OLD.pq_signature,OLD.ec_signature)
      OR NOT EXISTS(SELECT 1 FROM public.authenticated_requests a WHERE a.participant=OLD.participant
                    AND a.request_id=OLD.request_id AND a.operation IN ('ipn.cop.request','ipn.cop.answer'))
   THEN RAISE EXCEPTION 'erase may only clear a name enquiry body' USING ERRCODE='55000'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION personal_data_erase_guard() FROM PUBLIC;

DROP TRIGGER no_ingress_mutation ON ingress_inbox;
CREATE TRIGGER no_ingress_mutation BEFORE DELETE OR TRUNCATE ON ingress_inbox FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER ingress_erase_only BEFORE UPDATE ON ingress_inbox FOR EACH ROW EXECUTE FUNCTION personal_data_erase_guard();
DROP TRIGGER native_cop_query_immutable ON native_cop_queries;
CREATE TRIGGER native_cop_query_immutable BEFORE DELETE OR TRUNCATE ON native_cop_queries FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER native_cop_query_erase_only BEFORE UPDATE ON native_cop_queries FOR EACH ROW EXECUTE FUNCTION personal_data_erase_guard();
DROP TRIGGER native_cop_answer_immutable ON native_cop_answers;
CREATE TRIGGER native_cop_answer_immutable BEFORE DELETE OR TRUNCATE ON native_cop_answers FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER native_cop_answer_erase_only BEFORE UPDATE ON native_cop_answers FOR EACH ROW EXECUTE FUNCTION personal_data_erase_guard();

-- Erases up to personal_data_erase_batch expired name enquiries (plus stray enquiry bodies); returns how many rows it
-- changed, 0 when nothing is due. The cutoff comes from the
-- setting, never from the caller, so the job cannot be used to erase recent lookups.
CREATE FUNCTION ipn_erase_expired_personal_data() RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cutoff timestamptz:=clock_timestamp()-public.ipn_setting('name_enquiry_retention_seconds')*interval '1 second';
 ids uuid[]; n integer; orphans integer;
BEGIN
 PERFORM set_config('ipn.personal_data_erase','on',true);
 SELECT array_agg(lookup_id) INTO ids FROM (
   SELECT q.lookup_id FROM public.native_cop_queries q
   WHERE q.erased_at IS NULL AND q.created_at<cutoff
   ORDER BY q.created_at LIMIT public.ipn_setting('personal_data_erase_batch')::integer FOR UPDATE SKIP LOCKED) d;
 n:=coalesce(cardinality(ids),0);
 IF n>0 THEN
   UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8')
    FROM public.native_cop_queries q WHERE q.lookup_id=ANY(ids) AND i.participant=q.requester AND i.request_id=q.request_id;
   UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8')
    FROM public.native_cop_answers a WHERE a.lookup_id=ANY(ids) AND i.participant=a.responder AND i.request_id=a.request_id
    AND i.body IS DISTINCT FROM convert_to('ERASED','UTF8');
   UPDATE public.native_cop_answers SET name=NULL,erased_at=clock_timestamp() WHERE lookup_id=ANY(ids);
   UPDATE public.native_cop_queries SET account=NULL,erased_at=clock_timestamp() WHERE lookup_id=ANY(ids);
   INSERT INTO public.personal_data_erasures(cutoff,lookups) VALUES(cutoff,n);
 END IF;
 -- Name enquiry bodies with no lookup behind them (denied requests, refused or conflicting answers) go too.
 WITH due AS (
   SELECT i.participant,i.request_id FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
   WHERE a.operation IN ('ipn.cop.request','ipn.cop.answer') AND a.accepted_at<cutoff
     AND i.body IS DISTINCT FROM convert_to('ERASED','UTF8')
   LIMIT public.ipn_setting('personal_data_erase_batch')::integer)
 UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8') FROM due
  WHERE i.participant=due.participant AND i.request_id=due.request_id;
 GET DIAGNOSTICS orphans=ROW_COUNT;
 IF orphans>0 THEN INSERT INTO public.personal_data_erasures(cutoff,lookups) VALUES(cutoff,0); END IF;
 n:=n+orphans;
 PERFORM set_config('ipn.personal_data_erase','off',true);
 RETURN n;
END $$;
REVOKE ALL ON FUNCTION ipn_erase_expired_personal_data() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_erase_expired_personal_data() TO ipn_app;
