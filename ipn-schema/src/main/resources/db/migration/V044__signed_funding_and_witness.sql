-- Signed funding and the outside witness (assessment findings F2 and F6).
--
-- F2: the database owner could create liquidity by raising a participant's opening balance; reconciliation only
-- checks positions against opening + journal, so the extra money looked legitimate, and receivers' settlement
-- proofs still verified. Now:
--   * a participant's opening balance changes only through ipn_apply_funding(), which stores the settlement
--     agent's signed FundingInstruction with it (a trigger refuses any other change);
--   * the witness (a separate process and login, run by a party other than the IPN operator) recomputes every
--     balance from signed funding instructions and bank-signed settlement proofs alone, verifying each against
--     the pinned scheme authority. Any balance those signatures do not explain raises an alarm and, by default,
--     pauses that participant. An owner who disables the trigger is still caught by the witness.
-- F6: the witness runs continuously and keeps its own hash-chained log outside the database, so a rewrite of
-- history after it has seen it is also detected.

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('witness_auto_pause',1,'count',0,1,'1: when the witness finds a balance its signatures do not explain, that participant is paused at once (money stays where it is; resume needs maker and checker). 0: alarm only.');

CREATE TABLE funding_instructions(
 instruction_id uuid PRIMARY KEY,
 participant text NOT NULL REFERENCES participants(id),
 direction text NOT NULL CHECK(direction IN ('FUND','DEFUND')),
 amount numeric(20,4) NOT NULL CHECK(amount>0),
 encoded text NOT NULL CHECK(length(encoded) BETWEEN 100 AND 40000),
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 applied_by name NOT NULL DEFAULT session_user
);
CREATE TRIGGER funding_instructions_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON funding_instructions
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON funding_instructions FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON funding_instructions TO ipn_app,ipn_recovery_reader;

CREATE FUNCTION positions_opening_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.opening IS DISTINCT FROM OLD.opening AND coalesce(current_setting('ipn.signed_funding',true),'')<>'on' THEN
   RAISE EXCEPTION 'opening balances change only through a signed funding instruction (ipn_apply_funding)' USING ERRCODE='55000';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION positions_opening_guard() FROM PUBLIC;
CREATE TRIGGER positions_opening_signed BEFORE UPDATE ON positions FOR EACH ROW EXECUTE FUNCTION positions_opening_guard();

-- Owner-only. Records the instruction exactly as signed and applies it. SQL cannot check ML-DSA signatures, so a
-- forged line would be accepted here; the witness verifies every stored instruction and alarms on a bad one.
CREATE FUNCTION ipn_apply_funding(line text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE parts text[]; f text[]; iid uuid; who text; dir text; amt numeric;
BEGIN
 parts:=string_to_array(line,'|');
 IF cardinality(parts)<>6 THEN RAISE EXCEPTION 'funding instruction must have 6 fields' USING ERRCODE='22023'; END IF;
 f:=string_to_array(convert_from(decode(parts[1],'base64'),'UTF8'),E'\n');
 IF cardinality(f)<>7 OR f[1]<>'ELEPAY-IPN-FUNDING-V1' OR f[4] NOT IN ('FUND','DEFUND') OR f[5]!~'^[0-9]{1,16}(\.[0-9]{1,4})?$'
 THEN RAISE EXCEPTION 'not a funding instruction' USING ERRCODE='22023'; END IF;
 iid:=f[2]::uuid; who:=f[3]; dir:=f[4]; amt:=f[5]::numeric;
 IF amt<=0 OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=who) THEN RAISE EXCEPTION 'invalid funding target' USING ERRCODE='22023'; END IF;
 PERFORM set_config('ipn.signed_funding','on',true);
 INSERT INTO public.funding_instructions(instruction_id,participant,direction,amount,encoded) VALUES(iid,who,dir,amt,line);
 IF dir='FUND' THEN
   INSERT INTO public.positions AS p(participant,opening,available) VALUES(who,amt,amt)
   ON CONFLICT(participant) DO UPDATE SET opening=p.opening+amt,available=p.available+amt;
 ELSE
   UPDATE public.positions SET opening=opening-amt,available=available-amt WHERE participant=who AND available>=amt;
   IF NOT FOUND THEN RAISE EXCEPTION 'defund exceeds available liquidity' USING ERRCODE='P3403'; END IF;
 END IF;
 PERFORM set_config('ipn.signed_funding','off',true);
 RETURN iid;
END $$;
REVOKE ALL ON FUNCTION ipn_apply_funding(text) FROM PUBLIC;

-- The witness login: a member of ipn_witness, bounded connections, no table privileges. Reads only through
-- these functions; its one write is raising an alarm.
CREATE ROLE ipn_witness NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_witness;
CREATE FUNCTION witness_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
   AND r.rolconnlimit BETWEEN 1 AND 8 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
   AND pg_has_role(session_user,'ipn_witness','MEMBER')
   AND NOT pg_has_role(session_user,'ipn_app','MEMBER') AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
$$;

CREATE FUNCTION witness_fundings()
RETURNS TABLE(instruction_id uuid,participant text,direction text,amount numeric,encoded text,applied_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT f.instruction_id,f.participant,f.direction,f.amount,f.encoded,f.applied_at
  FROM public.funding_instructions f ORDER BY f.applied_at,f.instruction_id;
END $$;

CREATE FUNCTION witness_positions()
RETURNS TABLE(participant text,opening numeric,available numeric,reserved numeric,holds numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT p.participant,p.opening,p.available,p.reserved,
  coalesce((SELECT sum(t.amount) FROM public.transfers t WHERE t.sender=p.participant AND t.state IN ('AWAITING','PENDING_INQUIRY')),0)
  FROM public.positions p ORDER BY p.participant;
END $$;

CREATE FUNCTION witness_chain_head() RETURNS TABLE(seq bigint,hash bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT h.seq,h.hash FROM public.chain_head h WHERE h.singleton;
END $$;

-- Journal entries after a sequence, each with the signed material of its settlement proof (NULL where the
-- entry has none: that is exactly what a forged entry looks like).
CREATE FUNCTION witness_journal(after_seq bigint,max_rows integer)
RETURNS TABLE(seq bigint,prev_hash bytea,entry_hash bytea,transfer uuid,debit text,credit text,amount numeric,
 i_key_id text,i_operation text,i_request uuid,i_signed text,i_body bytea,i_pq bytea,i_ec bytea,i_ml_dsa bytea,i_ecdsa bytea,i_attestation text,
 a_key_id text,a_operation text,a_request uuid,a_signed text,a_body bytea,a_pq bytea,a_ec bytea,a_ml_dsa bytea,a_ecdsa bytea,a_attestation text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 IF after_seq IS NULL OR after_seq<0 OR max_rows IS NULL OR max_rows NOT BETWEEN 1 AND 10000 THEN
   RAISE EXCEPTION 'invalid witness cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY
 SELECT j.seq,j.prev_hash,j.entry_hash,j.transfer,j.debit,j.credit,j.amount,
  m.ik,m.iop,m.ireq,m.isig,m.ibody,m.ipq,m.iec,m.iml,m.iecd,m.iatt,
  m.ak,m.aop,m.areq,m.asig,m.abody,m.apq,m.aec,m.aml,m.aecd,m.aatt
 FROM public.journal j
 LEFT JOIN LATERAL (
   SELECT ia.key_id ik,ia.operation iop,ia.request_id ireq,ia.signed_at_exact isig,ii.body ibody,ii.pq_signature ipq,ii.ec_signature iec,
          ikk.ml_dsa iml,ikk.ecdsa iecd,iat.attestation iatt,
          aa.key_id ak,aa.operation aop,aa.request_id areq,aa.signed_at_exact asig,ai.body abody,ai.pq_signature apq,ai.ec_signature aec,
          akk.ml_dsa aml,akk.ecdsa aecd,aat.attestation aatt
   FROM public.transfers t
   JOIN public.authenticated_requests ia ON ia.participant=t.sender AND ia.request_id=t.source_request
   JOIN public.ingress_inbox ii ON ii.participant=ia.participant AND ii.request_id=ia.request_id
   JOIN public.participant_signing_keys ikk ON ikk.participant=ia.participant AND ikk.key_id=ia.key_id
   LEFT JOIN public.participant_key_attestations iat ON iat.participant=ia.participant AND iat.key_id=ia.key_id
   JOIN LATERAL (SELECT f.request_id FROM public.financial_authorizations f WHERE f.participant=t.receiver AND f.kind='ACCEPT'
                 AND f.terms->>'transfer'=t.id::text ORDER BY f.created_at,f.request_id LIMIT 1) acc ON true
   JOIN public.authenticated_requests aa ON aa.participant=t.receiver AND aa.request_id=acc.request_id
   JOIN public.ingress_inbox ai ON ai.participant=aa.participant AND ai.request_id=aa.request_id
   JOIN public.participant_signing_keys akk ON akk.participant=aa.participant AND akk.key_id=aa.key_id
   LEFT JOIN public.participant_key_attestations aat ON aat.participant=aa.participant AND aat.key_id=aa.key_id
   WHERE t.id=j.transfer) m ON true
 WHERE j.seq>after_seq ORDER BY j.seq LIMIT max_rows;
END $f$;

CREATE TABLE witness_alarms(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 participant text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('UNBACKED_OPENING','BALANCE_MISMATCH','HOLDS_MISMATCH','UNSIGNED_SETTLEMENT',
   'BROKEN_CHAIN','INVALID_FUNDING','HISTORY_REWRITTEN','CLEARED')),
 detail text NOT NULL CHECK(length(detail) BETWEEN 1 AND 500),
 action text NOT NULL CHECK(action IN ('ALERT','SCOPED_PAUSE','ALREADY_PAUSED')),
 raised_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 raised_by name NOT NULL DEFAULT session_user
);
CREATE TRIGGER witness_alarms_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON witness_alarms
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON witness_alarms FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON witness_alarms TO ipn_app,ipn_recovery_reader;

-- Records an alarm and, with witness_auto_pause=1, pauses that participant exactly as the security monitor
-- does (reservations stay; resume needs maker and checker). '*' (the whole ledger) is never auto-paused.
CREATE FUNCTION witness_raise(target text,alarm text,why text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE result text:='ALERT'; paused_now boolean;
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 IF alarm<>'CLEARED' AND public.ipn_setting('witness_auto_pause')=1 AND EXISTS(SELECT 1 FROM public.participants WHERE id=target) THEN
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   PERFORM pg_advisory_xact_lock(140015,hashtext(target));
   SELECT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope=target AND paused) INTO paused_now;
   IF paused_now THEN result:='ALREADY_PAUSED';
   ELSE
     INSERT INTO public.governance_controls AS g VALUES(target,true,1)
       ON CONFLICT(scope) DO UPDATE SET paused=true,revision=g.revision+1;
     INSERT INTO public.governance_audit(action,actor,target,reason)
       VALUES('AUTO_SCOPED_PAUSE',session_user,target,left('Witness: '||alarm||': '||why,500));
     result:='SCOPED_PAUSE';
   END IF;
 END IF;
 INSERT INTO public.witness_alarms(participant,kind,detail,action) VALUES(target,alarm,left(why,500),result);
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION witness_authorized(),witness_fundings(),witness_positions(),witness_chain_head(),
 witness_journal(bigint,integer),witness_raise(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witness_authorized(),witness_fundings(),witness_positions(),witness_chain_head(),
 witness_journal(bigint,integer),witness_raise(text,text,text) TO ipn_witness;
