-- A debit whose signed instruction is older than the mandate window is still refused, but with its own
-- code. Before: an authority or dispatch backlog over 120 seconds made every valid payment queued during
-- it fail as "not authorized", which reads as a forged or unsigned instruction. Now banks see
-- instruction_expired and can resubmit; a genuine mismatch still raises P3402.
CREATE OR REPLACE FUNCTION require_debit_mandate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m public.debit_mandates;
BEGIN
 IF TG_OP='UPDATE' THEN
   IF NEW.source_request IS DISTINCT FROM OLD.source_request THEN
     RAISE EXCEPTION 'transfer mandate is immutable' USING ERRCODE='23514';
   END IF;
   RETURN NEW;
 END IF;
 IF NEW.source_request IS NOT NULL THEN
   SELECT * INTO m FROM public.debit_mandates WHERE participant=NEW.sender AND request_id=NEW.source_request;
 END IF;
 IF m.participant IS NULL OR m.receiver<>NEW.receiver OR m.amount<>NEW.amount
    OR (m.transfer_id IS NOT NULL AND m.transfer_id<>NEW.id) THEN
   RAISE EXCEPTION 'debit is not authorized by the sending participant' USING ERRCODE='P3402';
 END IF;
 IF clock_timestamp() > m.created_at + interval '120 seconds' THEN
   RAISE EXCEPTION 'signed debit instruction expired; resubmit' USING ERRCODE='P3409';
 END IF;
 RETURN NEW;
END;
$f$;
REVOKE ALL ON FUNCTION require_debit_mandate() FROM PUBLIC;
