-- Resolution is case evidence only, never a payment command.
CREATE TABLE iso_recall_resolutions (
 original_uetr uuid NOT NULL REFERENCES iso_recall_cases(original_uetr),
 responder text NOT NULL REFERENCES participants(id),
 message_id text NOT NULL,
 outcome text NOT NULL CHECK(outcome IN ('PDCR','RJCR','CNCL')),
 reason text,
 body_hash text NOT NULL CHECK(body_hash ~ '^[0-9a-f]{64}$'),
 sequence bigint GENERATED ALWAYS AS IDENTITY,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(responder,message_id),
 UNIQUE(sequence),
 CHECK ((outcome='RJCR' AND reason IS NOT NULL AND reason='AGNT') OR (outcome<>'RJCR' AND reason IS NULL))
);
CREATE UNIQUE INDEX iso_one_final_resolution ON iso_recall_resolutions(original_uetr) WHERE outcome<>'PDCR';
CREATE INDEX iso_resolution_history ON iso_recall_resolutions(original_uetr,sequence DESC);
CREATE TABLE iso_recall_return_links (
 reverse_transfer uuid PRIMARY KEY REFERENCES iso_payment_returns(reverse_transfer),
 original_uetr uuid NOT NULL REFERENCES iso_recall_cases(original_uetr)
);
CREATE INDEX iso_recall_return_original ON iso_recall_return_links(original_uetr);
CREATE TRIGGER iso_resolution_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_recall_resolutions
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER iso_recall_return_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON iso_recall_return_links
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION enforce_recall_return_link() RETURNS trigger LANGUAGE plpgsql
 SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
 PERFORM 1 FROM public.transfers WHERE id=NEW.original_uetr FOR UPDATE;
 IF NOT EXISTS (SELECT 1 FROM public.iso_payment_returns r JOIN public.iso_recall_cases c ON c.original_uetr=r.original_uetr
 JOIN public.transfers t ON t.id=r.reverse_transfer WHERE r.reverse_transfer=NEW.reverse_transfer
 AND r.original_uetr=NEW.original_uetr AND r.reason='FOCR' AND t.sender=c.recipient AND t.receiver=c.requester
 AND t.state='AWAITING' AND t.created_at>=c.opened_at)
 OR EXISTS(SELECT 1 FROM public.iso_recall_resolutions WHERE original_uetr=NEW.original_uetr AND outcome<>'PDCR')
 THEN RAISE EXCEPTION 'invalid case return link' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END;
$guard$;
REVOKE ALL ON FUNCTION enforce_recall_return_link() FROM PUBLIC;
CREATE TRIGGER iso_recall_return_guard BEFORE INSERT ON iso_recall_return_links
 FOR EACH ROW EXECUTE FUNCTION enforce_recall_return_link();
CREATE FUNCTION enforce_recall_resolution() RETURNS trigger LANGUAGE plpgsql
 SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE original_row public.transfers%ROWTYPE;
DECLARE returned numeric;
BEGIN
 SELECT * INTO STRICT original_row FROM public.transfers WHERE id=NEW.original_uetr FOR UPDATE;
 IF NOT EXISTS (SELECT 1 FROM public.iso_recall_cases WHERE original_uetr=NEW.original_uetr AND recipient=NEW.responder)
 OR EXISTS(SELECT 1 FROM public.iso_recall_resolutions WHERE original_uetr=NEW.original_uetr AND outcome<>'PDCR')
 THEN RAISE EXCEPTION 'invalid or closed case resolution' USING ERRCODE='23514'; END IF;
 IF NEW.outcome='CNCL' AND original_row.state<>'REJECTED' THEN
   SELECT coalesce(sum(t.amount),0) INTO returned FROM public.iso_recall_return_links l
   JOIN public.transfers t ON t.id=l.reverse_transfer WHERE l.original_uetr=NEW.original_uetr AND t.state='SETTLED_FINAL';
   IF original_row.state<>'SETTLED_FINAL' OR returned<>original_row.amount
   THEN RAISE EXCEPTION 'missing settled cancellation evidence' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END;
$guard$;
REVOKE ALL ON FUNCTION enforce_recall_resolution() FROM PUBLIC;
CREATE TRIGGER iso_resolution_guard BEFORE INSERT ON iso_recall_resolutions
 FOR EACH ROW EXECUTE FUNCTION enforce_recall_resolution();
GRANT SELECT,INSERT ON iso_recall_resolutions,iso_recall_return_links TO ipn_app;
