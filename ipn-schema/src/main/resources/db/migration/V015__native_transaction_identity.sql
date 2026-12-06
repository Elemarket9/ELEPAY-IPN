-- Native ISO 20022 transaction identity registry.

-- 1. Identity registry. Every external identifier resolves to exactly one internal transfer.
-- Participant-scoped namespaces always begin with the asserting participant, so one member
-- can never occupy, probe or resolve another member's identifier space.
CREATE TABLE transaction_identities (
 namespace text NOT NULL CHECK (namespace IN (
   'ISO20022_UETR','ISO20022_MSGID','ISO20022_TXID','ISO20022_RTRID','ISO20022_CXLID')),
 scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 160),
 value text NOT NULL CHECK (length(value) BETWEEN 1 AND 64 AND value ~ '^[\x21-\x7e]+$'),
 transfer uuid NOT NULL REFERENCES transfers(id),
 owner text NOT NULL REFERENCES participants(id),
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (namespace,scope,value),
 CHECK ((namespace='ISO20022_UETR')=(scope='*')),
 CHECK (namespace='ISO20022_UETR' OR scope=owner)
);
CREATE INDEX transaction_identities_transfer ON transaction_identities(transfer);
-- Non-unique attributes (ISO 20022 EndToEndId is not unique on its own).
CREATE TABLE transaction_identity_attributes (
 transfer uuid NOT NULL REFERENCES transfers(id),
 namespace text NOT NULL CHECK (namespace IN ('ISO20022_E2E')),
 owner text NOT NULL REFERENCES participants(id),
 value text NOT NULL CHECK (length(value) BETWEEN 1 AND 64 AND value ~ '^[\x21-\x7e]+$'),
 PRIMARY KEY (transfer,namespace,owner)
);
CREATE TRIGGER identity_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON transaction_identities
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER identity_attr_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON transaction_identity_attributes
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON transaction_identities,transaction_identity_attributes FROM PUBLIC,ipn_app;

-- Claim inside the caller's financial transaction. A concurrent claimant of the same key
-- blocks on the uncommitted unique entry, then observes the committed winner.
-- Returns the transfer authoritatively bound to the key; callers fail closed on mismatch.
CREATE FUNCTION claim_transaction_identity(p_owner text,p_transfer uuid,p_namespace text,p_scope text,p_value text)
 RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE bound uuid;
BEGIN
 IF NOT EXISTS (SELECT 1 FROM public.transfers t WHERE t.id=p_transfer AND p_owner IN (t.sender,t.receiver)) THEN
   RAISE EXCEPTION 'identity owner is not a transfer party' USING ERRCODE='P1501';
 END IF;
 INSERT INTO public.transaction_identities(namespace,scope,value,transfer,owner)
 VALUES (p_namespace,p_scope,p_value,p_transfer,p_owner) ON CONFLICT DO NOTHING;
 SELECT i.transfer INTO bound FROM public.transaction_identities i
  WHERE i.namespace=p_namespace AND i.scope=p_scope AND i.value=p_value;
 RETURN bound;
END;
$f$;
CREATE FUNCTION record_transaction_attribute(p_owner text,p_transfer uuid,p_namespace text,p_value text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM public.transfers t WHERE t.id=p_transfer AND p_owner IN (t.sender,t.receiver)) THEN
   RAISE EXCEPTION 'identity owner is not a transfer party' USING ERRCODE='P1501';
 END IF;
 INSERT INTO public.transaction_identity_attributes(transfer,namespace,owner,value)
 VALUES (p_transfer,p_namespace,p_owner,p_value) ON CONFLICT (transfer,namespace,owner) DO NOTHING;
 IF NOT EXISTS (SELECT 1 FROM public.transaction_identity_attributes a WHERE a.transfer=p_transfer
   AND a.namespace=p_namespace AND a.owner=p_owner AND a.value=p_value) THEN
   RAISE EXCEPTION 'identity attribute conflict' USING ERRCODE='P1502';
 END IF;
END;
$f$;
-- Resolution is visible only to the two parties of the bound transfer.
CREATE FUNCTION resolve_transaction_identity(p_viewer text,p_namespace text,p_scope text,p_value text)
 RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT i.transfer FROM public.transaction_identities i JOIN public.transfers t ON t.id=i.transfer
 WHERE i.namespace=p_namespace AND i.scope=p_scope AND i.value=p_value AND p_viewer IN (t.sender,t.receiver)
$f$;
CREATE FUNCTION list_transaction_identities(p_viewer text,p_transfer uuid)
 RETURNS TABLE(namespace text,scope text,value text,owner text) LANGUAGE sql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $f$
 SELECT i.namespace,i.scope,i.value,i.owner FROM public.transaction_identities i JOIN public.transfers t ON t.id=i.transfer
 WHERE i.transfer=p_transfer AND p_viewer IN (t.sender,t.receiver)
 UNION ALL
 SELECT a.namespace,a.owner,a.value,a.owner FROM public.transaction_identity_attributes a JOIN public.transfers t ON t.id=a.transfer
 WHERE a.transfer=p_transfer AND p_viewer IN (t.sender,t.receiver)
 ORDER BY 1,2,3
$f$;
REVOKE ALL ON FUNCTION claim_transaction_identity(text,uuid,text,text,text),record_transaction_attribute(text,uuid,text,text),
 resolve_transaction_identity(text,text,text,text),list_transaction_identities(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_transaction_identity(text,uuid,text,text,text),record_transaction_attribute(text,uuid,text,text),
 resolve_transaction_identity(text,text,text,text),list_transaction_identities(text,uuid) TO ipn_app;

-- Backfill committed ISO 20022 references (append-only sources, so exact and conflict-free).
INSERT INTO transaction_identities(namespace,scope,value,transfer,owner)
 SELECT 'ISO20022_UETR','*',r.uetr::text,r.uetr,r.sender FROM iso_transfer_reference r
 UNION ALL SELECT 'ISO20022_MSGID',r.sender,r.original_message_id,r.uetr,r.sender FROM iso_transfer_reference r
 UNION ALL SELECT 'ISO20022_TXID',r.sender,r.transaction_id,r.uetr,r.sender FROM iso_transfer_reference r
 UNION ALL SELECT 'ISO20022_RTRID',t.sender,p.return_id,p.reverse_transfer,t.sender
   FROM iso_payment_returns p JOIN transfers t ON t.id=p.reverse_transfer;
INSERT INTO transaction_identity_attributes(transfer,namespace,owner,value)
 SELECT r.uetr,'ISO20022_E2E',r.sender,r.end_to_end_id FROM iso_transfer_reference r;
