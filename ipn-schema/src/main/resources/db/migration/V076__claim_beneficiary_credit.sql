-- A bank's customer-ledger credit acknowledgement is independent of interbank settlement.
-- No grants to mutate balances, transfers, journal or finality.
CREATE TABLE claim_credit_keys(
 receiver text NOT NULL,
 key_id text NOT NULL,
 disabled_at timestamptz,
 PRIMARY KEY(receiver,key_id),
 FOREIGN KEY(receiver,key_id) REFERENCES participant_signing_keys(participant,key_id)
);
CREATE FUNCTION claim_credit_key_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF (NEW.receiver,NEW.key_id) IS DISTINCT FROM (OLD.receiver,OLD.key_id)
 OR (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS DISTINCT FROM OLD.disabled_at)
 THEN RAISE EXCEPTION 'credit key identity immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_credit_key_identity() FROM PUBLIC;
CREATE TRIGGER claim_credit_key_identity BEFORE UPDATE ON claim_credit_keys FOR EACH ROW EXECUTE FUNCTION claim_credit_key_identity();
CREATE TRIGGER claim_credit_keys_no_delete BEFORE DELETE OR TRUNCATE ON claim_credit_keys FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE TABLE id_claim_credit_receipts(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_conversions(claim_id),
 attempt_id uuid NOT NULL UNIQUE REFERENCES id_claim_conversions(attempt_id),
 receiver text NOT NULL,
 key_id text NOT NULL,
 reference uuid NOT NULL UNIQUE,
 posting_reference uuid NOT NULL,
 intent_digest text NOT NULL CHECK(intent_digest ~ '^[0-9a-f]{64}$'),
 account_digest text NOT NULL CHECK(account_digest ~ '^[0-9a-f]{64}$'),
 amount numeric(20,4) NOT NULL CHECK(amount>0),
 payment_digest text NOT NULL CHECK(payment_digest ~ '^[0-9a-f]{64}$'),
 journal_hash text NOT NULL CHECK(journal_hash ~ '^[0-9a-f]{64}$'),
 credited_at timestamptz NOT NULL,
 credited_at_exact text NOT NULL,
 signed_at timestamptz NOT NULL,
 signed_at_exact text NOT NULL,
 pq_signature bytea NOT NULL CHECK(octet_length(pq_signature)=3309),
 ec_signature bytea NOT NULL CHECK(octet_length(ec_signature) BETWEEN 8 AND 72),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(receiver,key_id) REFERENCES claim_credit_keys(receiver,key_id),
 UNIQUE(receiver,posting_reference),
 CHECK(credited_at<=signed_at AND signed_at<=recorded_at)
);
CREATE TRIGGER claim_credit_receipts_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_credit_receipts
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON claim_credit_keys,id_claim_credit_receipts FROM PUBLIC,ipn_app,ipn_gateway,ipn_authority,ipn_claim_intake;
GRANT SELECT ON claim_credit_keys,id_claim_credit_receipts TO ipn_recovery_reader;

CREATE FUNCTION claim_credit_context(cid uuid,aid uuid,actor text,kid text)
RETURNS TABLE(intent_digest text,account_digest text,amount numeric,payment_digest text,journal_hash text,
 settled_at timestamptz,ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,attestation text,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 -- Reporting an already posted credit is not a new financial movement. Permit it during a scoped pause
 -- but not on a recovering primary; it cannot create or release a hold.
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 stamp:=clock_timestamp();
 RETURN QUERY SELECT a.intent_digest,a.account_digest,t.amount,t.payload_hash,encode(j.entry_hash,'hex'),
 t.decided_at,k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,att.attestation,stamp
 FROM public.id_claim_conversions x
 JOIN public.id_claim_redemption_authorizations a ON a.attempt_id=x.attempt_id AND a.claim_id=x.claim_id
 JOIN public.id_claim_holds h ON h.claim_id=x.claim_id
 JOIN public.transfers t ON t.id=x.attempt_id AND t.source_request=x.source_request AND t.sender=h.sponsor AND t.amount=h.amount
 JOIN public.journal j ON j.transfer=t.id AND j.debit=t.sender AND j.credit=t.receiver AND j.amount=t.amount
 JOIN public.claim_credit_keys ck ON ck.receiver=actor AND ck.key_id=kid
 JOIN public.participant_signing_keys k ON k.participant=ck.receiver AND k.key_id=ck.key_id
 JOIN public.participant_key_attestations att ON att.participant=k.participant AND att.key_id=k.key_id
 WHERE x.claim_id=cid AND x.attempt_id=aid AND a.receiver=actor AND t.receiver=actor AND t.state='SETTLED_FINAL'
 AND t.decided_at>=x.converted_at AND ck.disabled_at IS NULL AND k.revoked_at IS NULL
 AND stamp>=k.valid_from AND stamp<k.valid_until
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=cid)
 FOR SHARE OF ck,k,att;
END $$;
REVOKE ALL ON FUNCTION claim_credit_context(uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_credit_context(uuid,uuid,text,text) TO ipn_authority;

CREATE FUNCTION claim_credit_record(cid uuid,aid uuid,actor text,kid text,rid uuid,posting uuid,
 digest text,account_hash text,amt numeric,payment_hash text,journal_entry_hash text,credit_stamp text,sign_stamp text,pq bytea,ec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; ct timestamptz; st timestamptz; prior public.id_claim_credit_receipts%ROWTYPE;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_credit_context(cid,aid,actor,kid);
 IF NOT FOUND OR (ctx.intent_digest,ctx.account_digest,ctx.amount,ctx.payment_digest,ctx.journal_hash)
 IS DISTINCT FROM (digest,account_hash,amt,payment_hash,journal_entry_hash)
 THEN RAISE EXCEPTION 'settled claim credit terms mismatch' USING ERRCODE='P3501'; END IF;
 IF credit_stamp IS NULL OR sign_stamp IS NULL OR credit_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR sign_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid credit timestamps' USING ERRCODE='22023'; END IF;
 ct:=credit_stamp::timestamptz; st:=sign_stamp::timestamptz;
 IF ct<ctx.settled_at OR ct>st OR st>ctx.checked_at OR st<ctx.checked_at-interval '30 seconds'
 OR st<ctx.valid_from OR st>=ctx.valid_until
 THEN RAISE EXCEPTION 'credit evidence invalid or stale' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.id_claim_credit_receipts WHERE claim_id=cid;
 IF FOUND THEN
  -- Freshly signed retries of the same customer posting are safe. A different posting or credit time is not.
  IF (prior.attempt_id,prior.receiver,prior.posting_reference,prior.intent_digest,prior.account_digest,prior.amount,
      prior.payment_digest,prior.journal_hash,prior.credited_at_exact)
  IS DISTINCT FROM (aid,actor,posting,digest,account_hash,amt,payment_hash,journal_entry_hash,credit_stamp)
  THEN RAISE EXCEPTION 'conflicting customer credit receipt' USING ERRCODE='23505'; END IF;
  RETURN prior.reference;
 END IF;
 -- Cross-claim posting uniqueness at the receiving institution. Reference reuse across any accepted receipt is denied.
 INSERT INTO public.id_claim_credit_receipts(claim_id,attempt_id,receiver,key_id,reference,posting_reference,intent_digest,account_digest,
 amount,payment_digest,journal_hash,credited_at,credited_at_exact,signed_at,signed_at_exact,pq_signature,ec_signature)
 VALUES(cid,aid,actor,kid,rid,posting,digest,account_hash,amt,payment_hash,journal_entry_hash,ct,credit_stamp,st,sign_stamp,pq,ec);
 RETURN rid;
END $$;
REVOKE ALL ON FUNCTION claim_credit_record(uuid,uuid,text,text,uuid,uuid,text,text,numeric,text,text,text,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_credit_record(uuid,uuid,text,text,uuid,uuid,text,text,numeric,text,text,text,text,bytea,bytea) TO ipn_authority;
