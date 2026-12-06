-- Request-to-pay is a non-financial instruction. All financial movement remains in transfers/journal.
CREATE TABLE iso_rtp_requests (
 uetr uuid PRIMARY KEY,
 payer text NOT NULL REFERENCES participants(id),
 creditor text NOT NULL REFERENCES participants(id),
 message_id text NOT NULL,
 payment_info_id text NOT NULL,
 end_to_end_id text NOT NULL,
 amount numeric(20,4) NOT NULL CHECK(amount>0 AND amount=round(amount,2)),
 party_digest text NOT NULL CHECK(party_digest ~ '^[0-9a-f]{64}$'),
 execution_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 body_hash text NOT NULL CHECK(body_hash ~ '^[0-9a-f]{64}$'),
 CHECK(payer<>creditor AND execution_at<expires_at AND expires_at<=execution_at+interval '24 hours'),
 UNIQUE(creditor,message_id),UNIQUE(creditor,payment_info_id)
);
CREATE TABLE iso_rtp_decisions (
 uetr uuid PRIMARY KEY REFERENCES iso_rtp_requests(uetr),
 payer text NOT NULL REFERENCES participants(id),
 message_id text NOT NULL,
 outcome text NOT NULL CHECK(outcome IN ('ACCP','RJCT')),
 reason text,
 decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 body_hash text NOT NULL CHECK(body_hash ~ '^[0-9a-f]{64}$'),
 CHECK ((outcome='RJCT' AND reason IS NOT NULL AND reason IN ('MS03','AG01','AC04')) OR (outcome='ACCP' AND reason IS NULL)),
 UNIQUE(payer,message_id)
);
CREATE TABLE iso_rtp_payment_links (
 uetr uuid PRIMARY KEY REFERENCES iso_rtp_requests(uetr),
 transfer uuid NOT NULL UNIQUE REFERENCES iso_transfer_reference(uetr),
 party_digest text NOT NULL CHECK(party_digest ~ '^[0-9a-f]{64}$'),
 linked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(uetr=transfer)
);
CREATE INDEX iso_rtp_payer ON iso_rtp_requests(payer,expires_at);
CREATE INDEX iso_rtp_creditor ON iso_rtp_requests(creditor,expires_at);
CREATE TRIGGER rtp_request_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_rtp_requests
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER rtp_decision_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_rtp_decisions
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER rtp_link_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_rtp_payment_links
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION guard_rtp_request() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('uetr:'||NEW.uetr::text,0));
 IF NEW.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM public.transfers WHERE id=NEW.uetr)
 THEN RAISE EXCEPTION 'expired or conflicting request' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER rtp_request_guard BEFORE INSERT ON iso_rtp_requests FOR EACH ROW EXECUTE FUNCTION guard_rtp_request();
CREATE FUNCTION guard_rtp_decision() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('uetr:'||NEW.uetr::text,0));
 IF NOT EXISTS(SELECT 1 FROM public.iso_rtp_requests r WHERE r.uetr=NEW.uetr AND r.payer=NEW.payer AND r.expires_at>clock_timestamp())
 THEN RAISE EXCEPTION 'invalid or expired payer decision' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER rtp_decision_guard BEFORE INSERT ON iso_rtp_decisions FOR EACH ROW EXECUTE FUNCTION guard_rtp_decision();
CREATE FUNCTION guard_rtp_link() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('uetr:'||NEW.uetr::text,0));
 IF NOT EXISTS(SELECT 1 FROM public.iso_rtp_requests r JOIN public.iso_rtp_decisions d USING(uetr)
   JOIN public.transfers t ON t.id=NEW.transfer JOIN public.iso_transfer_reference f ON f.uetr=t.id
   WHERE r.uetr=NEW.uetr AND d.outcome='ACCP' AND d.payer=r.payer
   AND r.payer=t.sender AND r.creditor=t.receiver AND r.amount=t.amount
   AND r.end_to_end_id=f.end_to_end_id AND r.party_digest=NEW.party_digest
   AND r.execution_at<=t.created_at AND t.created_at<r.expires_at AND t.state='AWAITING')
 THEN RAISE EXCEPTION 'invalid request payment link' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER rtp_link_guard BEFORE INSERT ON iso_rtp_payment_links FOR EACH ROW EXECUTE FUNCTION guard_rtp_link();
-- Serialize all ledger admissions against RTP creation; direct internal reserve cannot
-- leave an RTP UETR without its authorized link at commit.
CREATE FUNCTION guard_rtp_transfer_admission() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('uetr:'||NEW.id::text,0));
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER rtp_transfer_admission BEFORE INSERT ON transfers FOR EACH ROW EXECUTE FUNCTION guard_rtp_transfer_admission();
CREATE FUNCTION require_rtp_link() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
 IF EXISTS(SELECT 1 FROM public.iso_rtp_requests WHERE uetr=NEW.id)
 AND NOT EXISTS(SELECT 1 FROM public.iso_rtp_payment_links WHERE transfer=NEW.id)
 THEN RAISE EXCEPTION 'request payment missing authorized link' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END;
$guard$;
CREATE CONSTRAINT TRIGGER rtp_link_required AFTER INSERT ON transfers DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION require_rtp_link();
REVOKE ALL ON FUNCTION guard_rtp_request(),guard_rtp_decision(),guard_rtp_link(),guard_rtp_transfer_admission(),require_rtp_link() FROM PUBLIC;
GRANT SELECT,INSERT ON iso_rtp_requests,iso_rtp_decisions,iso_rtp_payment_links TO ipn_app;
