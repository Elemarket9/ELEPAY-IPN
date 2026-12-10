-- Forward-only migration: enforce claim_platform_max_batch_items dynamically in claim_platform_batch_submit
-- instead of the hardcoded 100-item / 65536-byte bounds in V082, and widen table CHECK constraints to
-- match the ipn_settings hard ceiling (1..1000).

ALTER TABLE public.claim_platform_batches
 DROP CONSTRAINT claim_platform_batches_item_count_check,
 ADD CONSTRAINT claim_platform_batches_item_count_check CHECK(item_count BETWEEN 1 AND 1000);

ALTER TABLE public.claim_platform_batch_items
 DROP CONSTRAINT claim_platform_batch_items_ordinal_check,
 ADD CONSTRAINT claim_platform_batch_items_ordinal_check CHECK(ordinal BETWEEN 1 AND 1000);

CREATE OR REPLACE FUNCTION public.claim_platform_batch_submit(cert text,bid uuid,manifest jsonb)
RETURNS TABLE(ordinal integer,platform_reference uuid,claim_id uuid,amount numeric,expires_at timestamptz,state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope record; item record; prior public.claim_platform_batches%ROWTYPE;
 digest text;n integer;max_items integer;cid uuid;ref uuid;quote uuid;result uuid;
BEGIN
 SELECT * INTO scope FROM public.claim_platform_auth(cert);
 IF NOT FOUND THEN RAISE EXCEPTION 'platform scope rejected' USING ERRCODE='42501'; END IF;
 IF bid IS NULL OR manifest IS NULL OR jsonb_typeof(manifest)<>'array' THEN RAISE EXCEPTION 'invalid batch' USING ERRCODE='22023'; END IF;
 n:=jsonb_array_length(manifest);
 max_items:=public.ipn_setting('claim_platform_max_batch_items')::integer;
 IF n NOT BETWEEN 1 AND max_items OR octet_length(manifest::text)>greatest(65536,max_items*656) THEN RAISE EXCEPTION 'batch exceeds protocol bounds' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(manifest) j WHERE jsonb_typeof(j)<>'object')
 THEN RAISE EXCEPTION 'invalid batch item' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(manifest) j WHERE NOT(j ?& ARRAY['claim','reference','keyVersion','tag','amount','purpose','expiry','digest','quote'])
 OR (SELECT count(*) FROM jsonb_object_keys(j))<>9
 OR jsonb_typeof(j->'amount') IS DISTINCT FROM 'string' OR j->>'amount' !~ '^[0-9]{1,16}\.[0-9]{4}$'
 OR jsonb_typeof(j->'keyVersion') IS DISTINCT FROM 'number'
 OR j->>'keyVersion' !~ '^[1-9][0-9]{0,9}$'
 OR coalesce(j->>'tag','') !~ '^[0-9a-f]{64}$' OR coalesce(j->>'digest','') !~ '^[0-9a-f]{64}$'
 OR coalesce(j->>'expiry','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR j->>'claim' IS NULL OR j->>'reference' IS NULL OR j->>'purpose' IS NULL)
 THEN RAISE EXCEPTION 'invalid protected batch manifest' USING ERRCODE='22023'; END IF;
 IF (SELECT count(DISTINCT (j->>'claim')::uuid) FROM jsonb_array_elements(manifest) j)<>n
 OR (SELECT count(DISTINCT (j->>'reference')::uuid) FROM jsonb_array_elements(manifest) j)<>n
 OR (SELECT count(DISTINCT (j->>'quote')::uuid) FROM jsonb_array_elements(manifest) j WHERE j->>'quote' IS NOT NULL)
 <> (SELECT count(*) FROM jsonb_array_elements(manifest) j WHERE j->>'quote' IS NOT NULL)
 THEN RAISE EXCEPTION 'duplicate batch item' USING ERRCODE='23505'; END IF;
 digest:=encode(sha256(convert_to(manifest::text,'UTF8')),'hex');
 PERFORM pg_advisory_xact_lock(hashtextextended('platform-batch:'||scope.platform||':'||scope.sponsor||':'||bid::text,820082));
 SELECT * INTO prior FROM public.claim_platform_batches b WHERE b.platform=scope.platform AND b.sponsor=scope.sponsor AND b.batch_id=bid;
 IF FOUND THEN
  IF prior.manifest_digest<>digest OR prior.item_count<>n THEN RAISE EXCEPTION 'batch idempotency conflict' USING ERRCODE='23505'; END IF;
  RETURN QUERY SELECT * FROM public.claim_platform_batch_status(cert,bid);
  RETURN;
 END IF;
 INSERT INTO public.claim_platform_batches(platform,sponsor,batch_id,manifest_digest,item_count)
 VALUES(scope.platform,scope.sponsor,bid,digest,n);
 -- Deterministic reference lock order; preserve original manifest ordinal for response.
 FOR item IN SELECT j.value AS v,j.ord::integer AS ord FROM jsonb_array_elements(manifest) WITH ORDINALITY j(value,ord)
 ORDER BY (j.value->>'reference')::uuid LOOP
  cid:=(item.v->>'claim')::uuid;ref:=(item.v->>'reference')::uuid;quote:=(item.v->>'quote')::uuid;
  IF quote IS NULL THEN
   result:=public.claim_intake_submit(cid,scope.platform,ref,scope.sponsor,(item.v->>'keyVersion')::integer,
    item.v->>'tag',(item.v->>'amount')::numeric,item.v->>'purpose',(item.v->>'expiry')::timestamptz,item.v->>'digest');
  ELSE
   result:=public.claim_fx_bind(quote,cid,scope.platform,ref,scope.sponsor,(item.v->>'keyVersion')::integer,
    item.v->>'tag',(item.v->>'amount')::numeric,item.v->>'purpose',(item.v->>'expiry')::timestamptz,item.v->>'digest');
  END IF;
  IF result IS DISTINCT FROM cid THEN RAISE EXCEPTION 'batch claim mismatch' USING ERRCODE='P3402'; END IF;
  INSERT INTO public.claim_platform_batch_items VALUES(scope.platform,scope.sponsor,bid,item.ord,ref,cid);
 END LOOP;
 RETURN QUERY SELECT * FROM public.claim_platform_batch_status(cert,bid);
END $$;
REVOKE ALL ON FUNCTION public.claim_platform_batch_submit(text,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_platform_batch_submit(text,uuid,jsonb) TO ipn_claim_intake;
