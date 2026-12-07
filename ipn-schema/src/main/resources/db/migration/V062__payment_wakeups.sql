-- V062 event-driven payment wake-ups.
--
-- Payment messages used to wait for polls: the independent authority every AUTHORITY_POLL_MS, then the bank's
-- clearing worker every CLEARING_POLL_MS (only name enquiries woke it, V042). Now:
--  * admitting a financial message notifies the authority's private channel;
--  * admitting a status inquiry (pacs.028, which needs no authority verdict) notifies the bank's clearing channel;
--  * recording any authority verdict notifies that bank's clearing channel.
-- Notifications are only hints delivered at commit: workers still claim work from the tables with the same checks
-- and keep polling as a fallback, so a lost notification costs latency, never correctness. Payloads are empty and
-- channel names are random and private (only the authority role can learn its own; clearing channels as in V042).

CREATE TABLE ipn_authority_channel(
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 channel text NOT NULL UNIQUE CHECK (channel ~ '^ipn_[0-9a-f]{32}$')
);
INSERT INTO ipn_authority_channel(channel) VALUES ('ipn_'||replace(gen_random_uuid()::text,'-',''));
REVOKE ALL ON ipn_authority_channel FROM PUBLIC;
GRANT SELECT ON ipn_authority_channel TO ipn_recovery_reader;   -- offline checkpoint covers every table

CREATE FUNCTION authority_notify_channel() RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 RETURN (SELECT channel FROM public.ipn_authority_channel WHERE singleton);
END $$;
REVOKE ALL ON FUNCTION authority_notify_channel() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION authority_notify_channel() TO ipn_authority;

CREATE FUNCTION wake_on_admission() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.operation IN ('pacs.008','pacs.004','pacs.002','ipn.customer.review','ipn.transfer','ipn.decision') THEN
   PERFORM pg_notify((SELECT channel FROM public.ipn_authority_channel WHERE singleton),'');
 ELSIF NEW.operation='pacs.028' THEN
   PERFORM pg_notify(public.native_notify_channel('CLEARING',NEW.participant),'');
 END IF;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION wake_on_admission() FROM PUBLIC;
CREATE TRIGGER wake_on_admission AFTER INSERT ON authenticated_requests FOR EACH ROW EXECUTE FUNCTION wake_on_admission();

CREATE FUNCTION wake_on_authority_verdict() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM pg_notify(public.native_notify_channel('CLEARING',NEW.participant),'');
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION wake_on_authority_verdict() FROM PUBLIC;
CREATE TRIGGER wake_on_authority_verdict AFTER INSERT ON financial_authorizations FOR EACH ROW EXECUTE FUNCTION wake_on_authority_verdict();
