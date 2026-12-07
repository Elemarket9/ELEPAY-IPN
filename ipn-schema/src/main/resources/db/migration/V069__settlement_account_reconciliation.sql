-- V069: reconcile IPN liquidity with the settlement account at the RTGS (PFMI Principle 9), and record indirect
-- participants (PFMI Principle 19).
--
-- Before: every participant balance was backed by settlement-agent-signed funding (V044), but nothing checked that
-- the money those instructions describe is actually in the scheme's settlement account. Now the settlement agent
-- signs a statement of that account's balance at a moment; IPN stores it and the outside witness checks it:
--   account balance at as_of = every signed FUND minus every signed DEFUND the agent signed up to as_of.
-- A mismatch or a statement not signed under the scheme authority's attestation raises a witness alarm. The
-- statement's format is the placeholder until Bank of Ghana's RTGS interface is specified; only the adapter that
-- fetches statements will change, not the check.
--
-- Indirect participants: a register of institutions that reach IPN through a direct participant (sponsor), so their
-- number and sponsors are known. Payments still settle only between direct participants; nothing here moves money.

CREATE TABLE settlement_account_statements(
 statement_id uuid PRIMARY KEY,
 account text NOT NULL CHECK(account ~ '^[A-Za-z0-9_.-]{1,64}$'),
 balance numeric(20,4) NOT NULL CHECK(balance>=0),
 as_of timestamptz NOT NULL,
 encoded text NOT NULL CHECK(length(encoded) BETWEEN 100 AND 40000),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 recorded_by name NOT NULL DEFAULT session_user
);
CREATE TRIGGER settlement_account_statements_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON settlement_account_statements
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON settlement_account_statements FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON settlement_account_statements TO ipn_recovery_reader;   -- offline checkpoint covers every table

-- Stores a statement line exactly as the agent's tool produced it. Owner only, like ipn_apply_funding; the
-- signatures are checked by the witness, which trusts only the pinned scheme authority.
CREATE FUNCTION ipn_record_settlement_statement(line text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE parts text[]; f text[]; sid uuid;
BEGIN
 parts:=string_to_array(line,'|');
 IF cardinality(parts)<>6 THEN RAISE EXCEPTION 'settlement statement must have 6 fields' USING ERRCODE='22023'; END IF;
 f:=string_to_array(convert_from(decode(parts[1],'base64'),'UTF8'),E'\n');
 IF cardinality(f)<>7 OR f[1] IS DISTINCT FROM (CASE WHEN public.ipn_network_id() IS NULL THEN 'ELEPAY-IPN-SETTLEMENT-STATEMENT-V1'
      ELSE 'ELEPAY-IPN-SETTLEMENT-STATEMENT-PRODUCTION-V2:'||public.ipn_network_id() END)
 OR f[4]!~'^[0-9]{1,16}(\.[0-9]{1,4})?$'
 THEN RAISE EXCEPTION 'not a settlement statement' USING ERRCODE='22023'; END IF;
 sid:=f[2]::uuid;
 INSERT INTO public.settlement_account_statements(statement_id,account,balance,as_of,encoded)
 VALUES(sid,f[3],f[4]::numeric,f[5]::timestamptz,line);
 RETURN sid;
END $$;
REVOKE ALL ON FUNCTION ipn_record_settlement_statement(text) FROM PUBLIC;

CREATE FUNCTION witness_settlement_statements()
RETURNS TABLE(statement_id uuid,balance numeric,as_of timestamptz,encoded text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT s.statement_id,s.balance,s.as_of,s.encoded FROM public.settlement_account_statements s
  ORDER BY s.as_of DESC,s.statement_id LIMIT 31;
END $$;
REVOKE ALL ON FUNCTION witness_settlement_statements() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witness_settlement_statements() TO ipn_witness;

ALTER TABLE witness_alarms DROP CONSTRAINT witness_alarms_kind_check;
ALTER TABLE witness_alarms ADD CONSTRAINT witness_alarms_kind_check CHECK(kind IN ('UNBACKED_OPENING','BALANCE_MISMATCH','HOLDS_MISMATCH',
 'UNSIGNED_SETTLEMENT','BROKEN_CHAIN','INVALID_FUNDING','HISTORY_REWRITTEN','CLEARED','INVALID_STATEMENT','SETTLEMENT_ACCOUNT_MISMATCH'));

-- Indirect participants (PFMI 19). Owner-maintained register; identifiers only, no personal data.
CREATE TABLE indirect_participants(
 indirect_id text PRIMARY KEY CHECK(indirect_id ~ '^[A-Z0-9][A-Z0-9-]{1,30}$'),
 sponsor text NOT NULL REFERENCES participants(id),
 since date NOT NULL,
 until date,
 CHECK(until IS NULL OR until>=since)
);
REVOKE ALL ON indirect_participants FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON indirect_participants TO ipn_recovery_reader;   -- offline checkpoint covers every table

-- An institution is either direct or indirect, and its sponsor must itself be a direct participant in good standing.
CREATE FUNCTION indirect_participant_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.participants WHERE id=NEW.indirect_id)
 THEN RAISE EXCEPTION 'a direct participant cannot also be indirect' USING ERRCODE='23514'; END IF;
 IF NEW.until IS NULL AND EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=NEW.sponsor)
 THEN RAISE EXCEPTION 'sponsor is in default or has exited' USING ERRCODE='P3404'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION indirect_participant_guard() FROM PUBLIC;
CREATE TRIGGER indirect_participant_guard BEFORE INSERT OR UPDATE ON indirect_participants
 FOR EACH ROW EXECUTE FUNCTION indirect_participant_guard();

-- Operators see how many institutions each sponsor carries; the rulebook decides what limits apply.
CREATE FUNCTION tiered_participation_report()
RETURNS TABLE(sponsor text,active_indirect bigint,ended_indirect bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT (public.ipn_exclusive_service_role('ipn_maker') OR public.ipn_exclusive_service_role('ipn_checker')
      OR public.ipn_exclusive_service_role('ipn_emergency'))
 THEN RAISE EXCEPTION 'operator authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT i.sponsor,count(*) FILTER (WHERE i.until IS NULL OR i.until>=current_date),
   count(*) FILTER (WHERE i.until<current_date)
 FROM public.indirect_participants i GROUP BY i.sponsor ORDER BY i.sponsor;
END $$;
REVOKE ALL ON FUNCTION tiered_participation_report() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tiered_participation_report() TO ipn_maker,ipn_checker,ipn_emergency;
