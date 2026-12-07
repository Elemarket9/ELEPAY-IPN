-- Inspect only the committed shard tails, using the unique (shard,shard_seq) index.
-- This is not a full historical audit; independent witness and reconciliation remain necessary.
CREATE FUNCTION worker_journal_ready() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT (public.ipn_exclusive_service_role('ipn_app') OR public.ipn_exclusive_service_role('ipn_authority')
      OR public.ipn_exclusive_service_role('ipn_finality'))
 THEN RAISE EXCEPTION 'exclusive worker role required' USING ERRCODE='42501'; END IF;
 RETURN (SELECT count(*)=64 FROM public.journal_heads)
 AND EXISTS(SELECT 1 FROM public.chain_head WHERE singleton AND seq IS NOT NULL AND octet_length(hash)=32)
 AND NOT EXISTS(
   SELECT 1 FROM public.journal_heads h
   LEFT JOIN LATERAL (SELECT j.* FROM public.journal j WHERE j.shard=h.shard ORDER BY j.shard_seq DESC LIMIT 1) t ON true
   WHERE h.seq IS DISTINCT FROM coalesce(t.shard_seq,0)
      OR h.hash IS DISTINCT FROM coalesce(t.entry_hash,decode(repeat('00',32),'hex'))
      OR (t.seq IS NOT NULL AND t.entry_hash IS DISTINCT FROM public.ipn_journal_hash(t.shard,t.prev_hash,t.shard_seq,t.transfer,t.debit,t.credit,t.amount))
 );
END $$;
REVOKE ALL ON FUNCTION worker_journal_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION worker_journal_ready() TO ipn_app,ipn_authority,ipn_finality;

-- Serialize re-verification of the same request and skip immutable committed authority evidence.
CREATE FUNCTION authority_committed(actor text,req uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('authority:'||actor||':'||req::text,0));
 RETURN EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=actor AND f.request_id=req);
END $$;
REVOKE ALL ON FUNCTION authority_committed(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION authority_committed(text,uuid) TO ipn_authority;

CREATE OR REPLACE FUNCTION finality_candidate(kid text)
RETURNS TABLE(transfer uuid,evidence bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.finality_bound_key(kid)) THEN
 RAISE EXCEPTION 'finality signer unavailable' USING ERRCODE='42501'; END IF;
 -- One publication lane per key, released by commit or backend death.
 PERFORM pg_advisory_xact_lock(hashtextextended(kid,250025));
 RETURN QUERY SELECT j.transfer,public.finality_evidence(j.transfer,kid)
 FROM public.journal j JOIN public.transfers t ON t.id=j.transfer
 WHERE t.state='SETTLED_FINAL' AND j.debit=t.sender AND j.credit=t.receiver AND j.amount=t.amount
 AND NOT EXISTS(SELECT 1 FROM public.core_finality_proofs p WHERE p.transfer=j.transfer AND p.key_id=kid)
 ORDER BY j.seq LIMIT 1;
END $$;

CREATE OR REPLACE FUNCTION finality_publish(kid text,tid uuid,body bytea,pq bytea,ec bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.finality_bound_key(kid)) THEN
 RAISE EXCEPTION 'finality signer unavailable' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(kid,250025));
 PERFORM public.gov_read_committed();
 IF body IS NULL OR public.finality_evidence(tid,kid) IS DISTINCT FROM body THEN
 RAISE EXCEPTION 'finality evidence mismatch' USING ERRCODE='23514'; END IF;
 INSERT INTO public.core_finality_proofs(transfer,key_id,evidence,pq_signature,ec_signature)
 VALUES(tid,kid,body,pq,ec) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END $$;
