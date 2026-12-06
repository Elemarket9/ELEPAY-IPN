-- Cross-protocol identity correlation and contract-driven ISO 8583 <-> ISO 20022 translation.
-- Bank-specific field mappings are owner-provisioned data, never compiled into the switch.

-- 1. Identity registry. Every external identifier resolves to exactly one internal transfer.
-- Participant-scoped namespaces always begin with the asserting participant, so one member
-- can never occupy, probe or resolve another member's identifier space.
CREATE TABLE transaction_identities (
 namespace text NOT NULL CHECK (namespace IN (
   'ISO20022_UETR','ISO20022_MSGID','ISO20022_TXID','ISO20022_RTRID','ISO20022_CXLID',
   'ISO8583_STAN','ISO8583_RRN','ISO8583_LIFECYCLE')),
 scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 160),
 value text NOT NULL CHECK (length(value) BETWEEN 1 AND 64 AND value ~ '^[\x21-\x7e]+$'),
 transfer uuid NOT NULL REFERENCES transfers(id),
 owner text NOT NULL REFERENCES participants(id),
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (namespace,scope,value),
 CHECK ((namespace='ISO20022_UETR')=(scope='*')),
 CHECK (namespace='ISO20022_UETR' OR scope=owner OR scope LIKE owner||'|%')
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
-- Legacy synthetic ISO 8583 references (iso8583_transfer_refs) are test-only conventions without an
-- acquiring institution or transmission time; they are deliberately NOT promoted into this registry.

-- 2. Owner-provisioned bilateral interoperability contracts. Immutable; new versions use new IDs.
CREATE TABLE interop_contracts (
 id text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
 edition text NOT NULL CHECK (edition IN ('ISO8583_1987','ISO8583_1993','ISO8583_2003','ISO8583_2023')),
 bitmap text NOT NULL CHECK (bitmap IN ('BINARY','HEX_ASCII')),
 max_bytes integer NOT NULL CHECK (max_bytes BETWEEN 36 AND 8192),
 local_zone text NOT NULL CHECK (length(local_zone) BETWEEN 1 AND 64),
 clock_skew_seconds integer NOT NULL CHECK (clock_skew_seconds BETWEEN 1 AND 900),
 switch_institution text CHECK (switch_institution ~ '^[0-9]{1,11}$'),
 stan_width integer CHECK (stan_width IN (6,12)),
 specification text NOT NULL CHECK (length(specification) BETWEEN 1 AND 500),
 provisioned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK ((switch_institution IS NULL)=(stan_width IS NULL))
);
CREATE TABLE interop_contract_revocations (
 contract text PRIMARY KEY REFERENCES interop_contracts(id),
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500)
);
CREATE TABLE interop_field_definitions (
 contract text NOT NULL REFERENCES interop_contracts(id),
 de integer NOT NULL CHECK (de BETWEEN 2 AND 128 AND de<>65),
 kind text NOT NULL CHECK (kind IN ('NUMERIC','PRINTABLE_ASCII','BINARY')),
 length_type text NOT NULL CHECK (length_type IN ('FIXED','LLVAR','LLLVAR','LLLLVAR')),
 size integer NOT NULL CHECK (size BETWEEN 1 AND 9999),
 source_reference text NOT NULL CHECK (length(source_reference) BETWEEN 1 AND 300),
 PRIMARY KEY (contract,de)
);
CREATE TABLE interop_field_bindings (
 contract text NOT NULL,
 de integer NOT NULL,
 slice_offset integer NOT NULL DEFAULT 0 CHECK (slice_offset>=0),
 slice_length integer CHECK (slice_length>0),
 element text NOT NULL CHECK (element ~ '^[A-Z_]{2,40}$'),
 transform text NOT NULL CHECK (transform ~ '^[A-Z0-9_]{2,40}$'),
 essential boolean NOT NULL,
 source_reference text NOT NULL CHECK (length(source_reference) BETWEEN 1 AND 300),
 PRIMARY KEY (contract,de,slice_offset),
 FOREIGN KEY (contract,de) REFERENCES interop_field_definitions(contract,de)
);
CREATE TABLE interop_message_mappings (
 contract text NOT NULL REFERENCES interop_contracts(id),
 mti text NOT NULL CHECK (mti ~ '^[0-9]{3,4}$'),
 processing_code text NOT NULL DEFAULT '*' CHECK (processing_code='*' OR processing_code ~ '^[A-Z0-9]{6}$'),
 kind text NOT NULL CHECK (kind IN ('FINANCIAL_REQUEST','FINANCIAL_RESPONSE','STATUS_REPORT','INQUIRY','RETURN','REVERSAL')),
 iso_message text NOT NULL CHECK (iso_message IN ('pacs.008.001.08','pacs.002.001.10','pacs.028.001.03','pacs.004.001.09','camt.056.001.08')),
 required_fields integer[] NOT NULL,
 outbound boolean NOT NULL,
 source_reference text NOT NULL CHECK (length(source_reference) BETWEEN 1 AND 300),
 PRIMARY KEY (contract,mti,processing_code)
);
-- Several inbound MTIs (e.g. repeats) may map to one message; exactly one is used when rendering.
CREATE UNIQUE INDEX interop_message_outbound ON interop_message_mappings(contract,kind,iso_message) WHERE outbound;
-- ACTION: wire response/action code <-> ISO 20022 status (+reason). REASON: wire reason <-> ISO reason code.
CREATE TABLE interop_code_mappings (
 contract text NOT NULL REFERENCES interop_contracts(id),
 domain text NOT NULL CHECK (domain IN ('ACTION','REASON')),
 wire_code text NOT NULL CHECK (wire_code ~ '^[A-Z0-9]{2,4}$'),
 iso_status text NOT NULL DEFAULT '*' CHECK (iso_status='*' OR iso_status ~ '^[A-Z]{4}$'),
 iso_reason text NOT NULL DEFAULT '*' CHECK (iso_reason='*' OR iso_reason ~ '^[A-Z0-9]{4}$'),
 source_reference text NOT NULL CHECK (length(source_reference) BETWEEN 1 AND 300),
 PRIMARY KEY (contract,domain,wire_code),
 UNIQUE (contract,domain,iso_status,iso_reason),
 CHECK ((domain='ACTION' AND iso_status<>'*') OR (domain='REASON' AND iso_status='*' AND iso_reason<>'*'))
);
CREATE TABLE interop_institutions (
 contract text NOT NULL REFERENCES interop_contracts(id),
 institution_code text NOT NULL CHECK (institution_code ~ '^[0-9]{1,11}$'),
 participant text NOT NULL REFERENCES participants(id),
 PRIMARY KEY (contract,institution_code),
 UNIQUE (contract,participant)
);
CREATE TABLE interop_currencies (
 contract text NOT NULL REFERENCES interop_contracts(id),
 alpha text NOT NULL CHECK (alpha ~ '^[A-Z]{3}$'),
 numeric_code text NOT NULL CHECK (numeric_code ~ '^[0-9]{3}$'),
 exponent integer NOT NULL CHECK (exponent BETWEEN 0 AND 4),
 PRIMARY KEY (contract,alpha),
 UNIQUE (contract,numeric_code)
);
CREATE TABLE interop_participant_contracts (
 participant text PRIMARY KEY REFERENCES participants(id),
 contract text NOT NULL REFERENCES interop_contracts(id)
);
DO $d$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['interop_contracts','interop_contract_revocations','interop_field_definitions',
   'interop_field_bindings','interop_message_mappings','interop_code_mappings','interop_institutions',
   'interop_currencies','interop_participant_contracts'] LOOP
   EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE OR TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation()',
     t||'_immutable',t);
   EXECUTE format('REVOKE ALL ON %I FROM PUBLIC',t);
   EXECUTE format('GRANT SELECT ON %I TO ipn_app',t);
 END LOOP;
END $d$;

-- Switch-assigned STAN: one monotonic counter per (contract, counterparty). No rollover:
-- exhaustion fails closed until the bilateral rollover and uniqueness-window rule is provisioned.
CREATE TABLE interop_stan_counters (
 contract text NOT NULL REFERENCES interop_contracts(id),
 counterparty text NOT NULL REFERENCES participants(id),
 last_value bigint NOT NULL CHECK (last_value>0),
 PRIMARY KEY (contract,counterparty)
);
CREATE FUNCTION next_interop_stan(p_contract text,p_counterparty text) RETURNS bigint
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE w integer; v bigint;
BEGIN
 SELECT c.stan_width INTO w FROM public.interop_contracts c
  JOIN public.interop_participant_contracts p ON p.contract=c.id AND p.participant=p_counterparty
  WHERE c.id=p_contract AND NOT EXISTS (SELECT 1 FROM public.interop_contract_revocations r WHERE r.contract=c.id);
 IF w IS NULL THEN RAISE EXCEPTION 'switch STAN assignment not provisioned' USING ERRCODE='P1503'; END IF;
 INSERT INTO public.interop_stan_counters AS s(contract,counterparty,last_value) VALUES (p_contract,p_counterparty,1)
 ON CONFLICT (contract,counterparty) DO UPDATE SET last_value=s.last_value+1 RETURNING last_value INTO v;
 IF v>=power(10::numeric,w) THEN RAISE EXCEPTION 'STAN space exhausted' USING ERRCODE='P1504'; END IF;
 RETURN v;
END;
$f$;
REVOKE ALL ON interop_stan_counters FROM PUBLIC,ipn_app;
REVOKE ALL ON FUNCTION next_interop_stan(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION next_interop_stan(text,text) TO ipn_app;

-- 3. Immutable translation evidence: exact source bytes, exact target bytes, the contract used,
-- and every source element that the destination protocol could not carry.
CREATE TABLE interop_translations (
 id uuid PRIMARY KEY,
 participant text NOT NULL REFERENCES participants(id),
 contract text NOT NULL REFERENCES interop_contracts(id),
 contract_digest text NOT NULL CHECK (contract_digest ~ '^[0-9a-f]{64}$'),
 direction text NOT NULL CHECK (direction IN ('ISO8583_TO_ISO20022','ISO20022_TO_ISO8583')),
 kind text NOT NULL,
 source_bytes bytea NOT NULL CHECK (octet_length(source_bytes) BETWEEN 1 AND 65536),
 source_digest text NOT NULL CHECK (source_digest ~ '^[0-9a-f]{64}$'),
 target_bytes bytea NOT NULL CHECK (octet_length(target_bytes) BETWEEN 1 AND 65536),
 target_digest text NOT NULL CHECK (target_digest ~ '^[0-9a-f]{64}$'),
 canonical text NOT NULL,
 preserved text NOT NULL,
 transfer uuid REFERENCES transfers(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE (participant,direction,source_digest),
 CHECK (encode(sha256(source_bytes),'hex')=source_digest),
 CHECK (encode(sha256(target_bytes),'hex')=target_digest)
);
CREATE INDEX interop_translations_transfer ON interop_translations(transfer);
CREATE TABLE interop_8583_results (
 participant text NOT NULL,
 request_id uuid NOT NULL,
 translation uuid REFERENCES interop_translations(id),
 transfer uuid REFERENCES transfers(id),
 status text CHECK (status IN ('PDNG','ACSC','RJCT')),
 error_code text,
 processed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (participant,request_id),
 FOREIGN KEY (participant,request_id) REFERENCES ingress_inbox(participant,request_id),
 CHECK ((status IS NOT NULL)<>(error_code IS NOT NULL))
);
CREATE TRIGGER interop_translation_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON interop_translations
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER interop_result_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON interop_8583_results
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON interop_translations,interop_8583_results FROM PUBLIC;
GRANT SELECT,INSERT ON interop_translations,interop_8583_results TO ipn_app;
