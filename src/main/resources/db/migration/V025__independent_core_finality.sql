-- Independent core-ledger settlement attestation, never external RTGS finality.
CREATE ROLE ipn_finality NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_finality;
CREATE TABLE core_finality_keys(
 key_id text PRIMARY KEY CHECK(key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 login name NOT NULL,
 ml_dsa bytea NOT NULL CHECK(octet_length(ml_dsa) BETWEEN 1900 AND 2200),
 ecdsa bytea NOT NULL CHECK(octet_length(ecdsa) BETWEEN 80 AND 160),
 valid_from timestamptz NOT NULL,valid_until timestamptz NOT NULL,revoked_at timestamptz,
 CHECK(valid_until>valid_from AND valid_until<=valid_from+interval '90 days')
);
CREATE UNIQUE INDEX finality_unique_pq ON core_finality_keys(sha256(ml_dsa));
CREATE UNIQUE INDEX finality_unique_ec ON core_finality_keys(sha256(ecdsa));
CREATE TRIGGER finality_key_immutable BEFORE UPDATE ON core_finality_keys
 FOR EACH ROW EXECUTE FUNCTION immutable_credential();
CREATE TRIGGER finality_key_no_delete BEFORE DELETE OR TRUNCATE ON core_finality_keys
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE OR REPLACE FUNCTION guard_response_key_material() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE lock_id bigint;
BEGIN
 FOR lock_id IN SELECT DISTINCT hashtextextended(encode(d,'hex'),230023) FROM
   unnest(ARRAY[sha256(NEW.ml_dsa),sha256(NEW.ecdsa)]) AS x(d) ORDER BY 1 LOOP
   PERFORM pg_advisory_xact_lock(lock_id);
 END LOOP;
 IF TG_TABLE_NAME<>'core_finality_keys' AND EXISTS(SELECT 1 FROM public.core_finality_keys k
       WHERE sha256(k.ml_dsa)=sha256(NEW.ml_dsa) OR sha256(k.ecdsa)=sha256(NEW.ecdsa))
 THEN RAISE EXCEPTION 'core finality key reuse' USING ERRCODE='23505'; END IF;
 IF TG_TABLE_NAME='core_finality_keys' THEN
   IF EXISTS(SELECT 1 FROM public.participant_signing_keys k
       WHERE sha256(k.ml_dsa)=sha256(NEW.ml_dsa) OR sha256(k.ecdsa)=sha256(NEW.ecdsa))
   OR EXISTS(SELECT 1 FROM public.gateway_response_keys k
       WHERE sha256(k.ml_dsa)=sha256(NEW.ml_dsa) OR sha256(k.ecdsa)=sha256(NEW.ecdsa))
   THEN RAISE EXCEPTION 'non-core key reuse' USING ERRCODE='23505'; END IF;
 ELSIF TG_TABLE_NAME='gateway_response_keys' THEN
   IF NOT EXISTS(SELECT 1 FROM public.gateway_principals g WHERE g.login=NEW.login
     AND g.participant=NEW.participant AND g.disabled_at IS NULL)
   THEN RAISE EXCEPTION 'response key binding mismatch' USING ERRCODE='23514'; END IF;
   IF EXISTS(SELECT 1 FROM public.participant_signing_keys k
       WHERE sha256(k.ml_dsa)=sha256(NEW.ml_dsa) OR sha256(k.ecdsa)=sha256(NEW.ecdsa))
   THEN RAISE EXCEPTION 'ingress key reuse' USING ERRCODE='23505'; END IF;
 ELSE
   IF EXISTS(SELECT 1 FROM public.gateway_response_keys k
       WHERE sha256(k.ml_dsa)=sha256(NEW.ml_dsa) OR sha256(k.ecdsa)=sha256(NEW.ecdsa))
   THEN RAISE EXCEPTION 'response key reuse' USING ERRCODE='23505'; END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER finality_key_material BEFORE INSERT ON core_finality_keys
 FOR EACH ROW EXECUTE FUNCTION guard_response_key_material();
CREATE TABLE core_finality_proofs(
 transfer uuid NOT NULL REFERENCES transfers(id),key_id text NOT NULL REFERENCES core_finality_keys(key_id),
 evidence bytea NOT NULL CHECK(octet_length(evidence) BETWEEN 1 AND 2048),
 pq_signature bytea NOT NULL CHECK(octet_length(pq_signature)=3309),
 ec_signature bytea NOT NULL CHECK(octet_length(ec_signature) BETWEEN 8 AND 72),
 published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(transfer,key_id)
);
CREATE TRIGGER finality_proof_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON core_finality_proofs
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON core_finality_keys,core_finality_proofs FROM PUBLIC,ipn_gateway,ipn_app,ipn_finality;
CREATE FUNCTION finality_bound_key(kid text)
RETURNS TABLE(ml_dsa bytea,ecdsa bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT k.ml_dsa,k.ecdsa FROM public.core_finality_keys k JOIN pg_catalog.pg_roles r ON r.rolname=k.login
 WHERE k.key_id=kid AND k.login=session_user AND r.rolcanlogin AND r.rolconnlimit BETWEEN 1 AND 8
 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
 AND pg_has_role(session_user,'ipn_finality','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
 AND k.revoked_at IS NULL AND clock_timestamp()>=k.valid_from AND clock_timestamp()<k.valid_until
 FOR SHARE OF k
$$;
-- Unambiguous LF-separated ASCII fields with fixed formats; all source values are constrained.
CREATE FUNCTION finality_evidence(tid uuid,kid text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT convert_to(concat_ws(chr(10),'ELEPAY-IPN-CORE-LEDGER-FINALITY-DEVELOPMENT-V1',kid,t.id::text,
 t.sender,t.receiver,t.amount::text,'GHS','SETTLED_FINAL',j.seq::text,encode(j.prev_hash,'hex'),
 encode(j.entry_hash,'hex'),t.payload_hash,
 to_char(t.decided_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')),'UTF8')
 FROM public.transfers t JOIN public.journal j ON j.transfer=t.id
 WHERE t.id=tid AND t.state='SETTLED_FINAL' AND j.debit=t.sender AND j.credit=t.receiver AND j.amount=t.amount
$$;
CREATE FUNCTION finality_candidate(kid text)
RETURNS TABLE(transfer uuid,evidence bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.finality_bound_key(kid)) THEN
 RAISE EXCEPTION 'finality signer unavailable' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT j.transfer,public.finality_evidence(j.transfer,kid)
 FROM public.journal j JOIN public.transfers t ON t.id=j.transfer
 WHERE t.state='SETTLED_FINAL' AND j.debit=t.sender AND j.credit=t.receiver AND j.amount=t.amount
 AND NOT EXISTS(SELECT 1 FROM public.core_finality_proofs p WHERE p.transfer=j.transfer AND p.key_id=kid)
 ORDER BY j.seq LIMIT 1;
END $$;
CREATE FUNCTION finality_publish(kid text,tid uuid,body bytea,pq bytea,ec bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.finality_bound_key(kid)) THEN
 RAISE EXCEPTION 'finality signer unavailable' USING ERRCODE='42501'; END IF;
 IF body IS NULL OR public.finality_evidence(tid,kid) IS DISTINCT FROM body THEN
 RAISE EXCEPTION 'finality evidence mismatch' USING ERRCODE='23514'; END IF;
 INSERT INTO public.core_finality_proofs(transfer,key_id,evidence,pq_signature,ec_signature)
 VALUES(tid,kid,body,pq,ec) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END $$;
CREATE FUNCTION gateway_finality(actor text,tid uuid)
RETURNS TABLE(key_id text,evidence bytea,pq_signature bytea,ec_signature bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT p.key_id,p.evidence,p.pq_signature,p.ec_signature
 FROM public.core_finality_proofs p JOIN public.core_finality_keys k USING(key_id)
 JOIN public.transfers t ON t.id=p.transfer
 WHERE p.transfer=tid AND actor IN(t.sender,t.receiver) AND t.state='SETTLED_FINAL'
 AND k.revoked_at IS NULL AND clock_timestamp()>=k.valid_from AND clock_timestamp()<k.valid_until
 ORDER BY p.published_at DESC,p.key_id LIMIT 1;
END $$;
CREATE FUNCTION gov_revoke_finality_key(kid text,why text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE changed boolean;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_emergency','MEMBER') THEN
 RAISE EXCEPTION 'emergency authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500 OR length(why)>500
 OR NOT EXISTS(SELECT 1 FROM public.core_finality_keys k WHERE k.key_id=kid)
 THEN RAISE EXCEPTION 'invalid key incident' USING ERRCODE='22023'; END IF;
 UPDATE public.core_finality_keys SET revoked_at=clock_timestamp() WHERE key_id=kid AND revoked_at IS NULL;
 changed:=FOUND;
 INSERT INTO public.governance_audit(action,actor,target,reason)
 VALUES('REVOKE_FINALITY_KEY',session_user,kid,why);
 RETURN changed;
END $$;
REVOKE ALL ON FUNCTION finality_bound_key(text),finality_evidence(uuid,text),finality_candidate(text),
 finality_publish(text,uuid,bytea,bytea,bytea),gateway_finality(text,uuid),gov_revoke_finality_key(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION finality_bound_key(text),finality_candidate(text),finality_publish(text,uuid,bytea,bytea,bytea) TO ipn_finality;
GRANT EXECUTE ON FUNCTION gateway_finality(text,uuid) TO ipn_gateway,ipn_app;
GRANT EXECUTE ON FUNCTION gov_revoke_finality_key(text,text) TO ipn_emergency;
ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality'));
