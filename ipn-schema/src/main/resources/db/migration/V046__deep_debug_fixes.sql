-- Fixes from the December 2026 deep debug.
--
-- D1 Poison messages. A message whose processing failed for a lasting reason (for example a revoked
--    authorization) was claimed again every dispatch lease, forever, and the bank never got a final answer.
--    The clearing worker now records processing_failed once the lease has been taken dispatch_max_attempts times.
-- D2 Returns. A settled pacs.004 return had no findable acceptance: the receiver's ACSP references the return's
--    message and return IDs, not IPN's internal transfer ID. Settlement proofs were missing for returns, and the
--    witness flagged (and by default paused) the receiving bank on every legitimate return.
--    settlement_acceptance() finds the acceptance for both credits and returns.
-- D3 Identity namespaces. One scheme authority attests bank keys, identity provider keys (IVSP-...) and the
--    settlement agent key (SETTLEMENT-AGENT); only the identity string separates those roles. A participant
--    registered under one of those names would make its bank key count as a provider or funding key.

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('dispatch_max_attempts',20,'count',1,1000,'Times the clearing worker takes a message before giving it a final processing_failed result. Each failed attempt rolls back, so nothing stays reserved.');

CREATE FUNCTION native_dispatch_exhausted(actor text,req uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT coalesce((SELECT l.attempts>=public.ipn_setting('dispatch_max_attempts') FROM public.native_dispatch_leases l
   WHERE l.participant=actor AND l.request_id=req),false)
$$;
REVOKE ALL ON FUNCTION native_dispatch_exhausted(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_dispatch_exhausted(text,uuid) TO ipn_app;

ALTER TABLE participants ADD CONSTRAINT participants_reserved_identity
 CHECK (id !~ '^IVSP-' AND id <> 'SETTLEMENT-AGENT');

-- The receiver's signed acceptance behind a settled transfer: for a credit it names the transfer; for a return it
-- names the return's message ID and return ID.
CREATE FUNCTION settlement_acceptance(tid uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT coalesce(
  (SELECT f.request_id FROM public.transfers t JOIN public.financial_authorizations f ON f.participant=t.receiver
    WHERE t.id=tid AND f.kind='ACCEPT' AND f.terms->>'transfer'=t.id::text ORDER BY f.created_at,f.request_id LIMIT 1),
  (SELECT f.request_id FROM public.transfers t JOIN public.iso_payment_returns r ON r.reverse_transfer=t.id
    JOIN public.financial_authorizations f ON f.participant=t.receiver
    WHERE t.id=tid AND f.kind='ACCEPT' AND f.terms->>'originalVersion'='pacs.004.001.09'
      AND f.terms->>'message'=r.message_id AND f.terms->>'transaction'=r.return_id
    ORDER BY f.created_at,f.request_id LIMIT 1))
$$;
REVOKE ALL ON FUNCTION settlement_acceptance(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION settlement_proof_material(actor text,tid uuid)
RETURNS TABLE(sender text,receiver text,amount numeric,journal_seq bigint,journal_prev bytea,journal_hash bytea,
 i_key_id text,i_operation text,i_request uuid,i_signed text,i_body bytea,i_pq bytea,i_ec bytea,i_ml_dsa bytea,i_ecdsa bytea,i_attestation text,
 a_key_id text,a_operation text,a_request uuid,a_signed text,a_body bytea,a_pq bytea,a_ec bytea,a_ml_dsa bytea,a_ecdsa bytea,a_attestation text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY
 WITH t AS (SELECT x.* FROM public.transfers x WHERE x.id=tid AND x.state='SETTLED_FINAL' AND actor IN (x.sender,x.receiver)),
 acc AS (SELECT public.settlement_acceptance(t.id) AS request_id FROM t)
 SELECT t.sender,t.receiver,t.amount,j.seq,j.prev_hash,j.entry_hash,
  ia.key_id,ia.operation,ia.request_id,ia.signed_at_exact,ii.body,ii.pq_signature,ii.ec_signature,ik.ml_dsa,ik.ecdsa,iat.attestation,
  aa.key_id,aa.operation,aa.request_id,aa.signed_at_exact,ai.body,ai.pq_signature,ai.ec_signature,ak.ml_dsa,ak.ecdsa,aat.attestation
 FROM t
 JOIN public.journal j ON j.transfer=t.id
 JOIN public.authenticated_requests ia ON ia.participant=t.sender AND ia.request_id=t.source_request
 JOIN public.ingress_inbox ii ON ii.participant=ia.participant AND ii.request_id=ia.request_id
 JOIN public.participant_signing_keys ik ON ik.participant=ia.participant AND ik.key_id=ia.key_id
 LEFT JOIN public.participant_key_attestations iat ON iat.participant=ia.participant AND iat.key_id=ia.key_id
 JOIN acc ON acc.request_id IS NOT NULL
 JOIN public.authenticated_requests aa ON aa.participant=t.receiver AND aa.request_id=acc.request_id
 JOIN public.ingress_inbox ai ON ai.participant=aa.participant AND ai.request_id=aa.request_id
 JOIN public.participant_signing_keys ak ON ak.participant=aa.participant AND ak.key_id=aa.key_id
 LEFT JOIN public.participant_key_attestations aat ON aat.participant=aa.participant AND aat.key_id=aa.key_id;
END $f$;

CREATE OR REPLACE FUNCTION witness_journal(after_seq bigint,max_rows integer)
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
   JOIN LATERAL (SELECT public.settlement_acceptance(t.id) AS request_id) acc ON acc.request_id IS NOT NULL
   JOIN public.authenticated_requests aa ON aa.participant=t.receiver AND aa.request_id=acc.request_id
   JOIN public.ingress_inbox ai ON ai.participant=aa.participant AND ai.request_id=aa.request_id
   JOIN public.participant_signing_keys akk ON akk.participant=aa.participant AND akk.key_id=aa.key_id
   LEFT JOIN public.participant_key_attestations aat ON aat.participant=aa.participant AND aat.key_id=aa.key_id
   WHERE t.id=j.transfer) m ON true
 WHERE j.seq>after_seq ORDER BY j.seq LIMIT max_rows;
END $f$;
