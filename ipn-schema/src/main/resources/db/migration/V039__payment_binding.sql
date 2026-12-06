-- Cryptographic payment binding.
--
-- Goal: nobody, including an IPN administrator or anyone who takes over IPN's database, can redirect a payment
-- in a way any bank will accept. The database cannot stop its own owner from editing rows, so the guarantee is
-- carried by signatures IPN never holds: the sender bank's signed instruction names the receiver, the receiver
-- bank's signed acceptance refers to that instruction, and both banks' keys are attested by a scheme authority
-- outside IPN's control. Banks verify settlement proofs with their own copy of the scheme authority's public
-- keys (ipn-proof, SettlementVerifier) and credit customers only for proofs that verify.

-- Scheme-authority attestations of participant signing keys. IPN stores them; it cannot create valid ones.
CREATE TABLE participant_key_attestations(
 participant text NOT NULL,
 key_id text NOT NULL,
 attestation text NOT NULL CHECK (length(attestation) BETWEEN 100 AND 16384),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (participant,key_id),
 FOREIGN KEY (participant,key_id) REFERENCES participant_signing_keys(participant,key_id)
);
CREATE TRIGGER participant_key_attestations_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON participant_key_attestations
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON participant_key_attestations FROM PUBLIC;
GRANT SELECT ON participant_key_attestations TO ipn_recovery_reader;

-- Participants fetch proofs through their gateway.
ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof'));

-- The raw material of one settled credit's proof: the sender's admitted instruction, the receiver's admitted
-- acceptance, both keys and attestations, and the journal entry. Only the payment's own sender or receiver.
-- The bank re-verifies everything itself, so nothing returned here needs to be trusted.
CREATE FUNCTION settlement_proof_material(actor text,tid uuid)
RETURNS TABLE(sender text,receiver text,amount numeric,journal_seq bigint,journal_prev bytea,journal_hash bytea,
 i_key_id text,i_operation text,i_request uuid,i_signed text,i_body bytea,i_pq bytea,i_ec bytea,i_ml_dsa bytea,i_ecdsa bytea,i_attestation text,
 a_key_id text,a_operation text,a_request uuid,a_signed text,a_body bytea,a_pq bytea,a_ec bytea,a_ml_dsa bytea,a_ecdsa bytea,a_attestation text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY
 WITH t AS (SELECT x.* FROM public.transfers x WHERE x.id=tid AND x.state='SETTLED_FINAL' AND actor IN (x.sender,x.receiver)),
 acc AS (SELECT f.request_id FROM public.financial_authorizations f JOIN t ON f.participant=t.receiver
         WHERE f.kind='ACCEPT' AND f.terms->>'transfer'=t.id::text ORDER BY f.created_at,f.request_id LIMIT 1)
 SELECT t.sender,t.receiver,t.amount,j.seq,j.prev_hash,j.entry_hash,
  ia.key_id,ia.operation,ia.request_id,ia.signed_at_exact,ii.body,ii.pq_signature,ii.ec_signature,ik.ml_dsa,ik.ecdsa,iat.attestation,
  aa.key_id,aa.operation,aa.request_id,aa.signed_at_exact,ai.body,ai.pq_signature,ai.ec_signature,ak.ml_dsa,ak.ecdsa,aat.attestation
 FROM t
 JOIN public.journal j ON j.transfer=t.id
 JOIN public.authenticated_requests ia ON ia.participant=t.sender AND ia.request_id=t.source_request
 JOIN public.ingress_inbox ii ON ii.participant=ia.participant AND ii.request_id=ia.request_id
 JOIN public.participant_signing_keys ik ON ik.participant=ia.participant AND ik.key_id=ia.key_id
 LEFT JOIN public.participant_key_attestations iat ON iat.participant=ia.participant AND iat.key_id=ia.key_id
 CROSS JOIN acc
 JOIN public.authenticated_requests aa ON aa.participant=t.receiver AND aa.request_id=acc.request_id
 JOIN public.ingress_inbox ai ON ai.participant=aa.participant AND ai.request_id=aa.request_id
 JOIN public.participant_signing_keys ak ON ak.participant=aa.participant AND ak.key_id=aa.key_id
 LEFT JOIN public.participant_key_attestations aat ON aat.participant=aa.participant AND aat.key_id=aa.key_id;
END $f$;
REVOKE ALL ON FUNCTION settlement_proof_material(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION settlement_proof_material(text,uuid) TO ipn_gateway,ipn_app;
