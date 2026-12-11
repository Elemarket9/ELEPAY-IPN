-- V105: Interbank dispute & recall lifecycle management (SLA deadlines, hash-bound evidence
-- exchange, escalation, expanded ISO 20022 RJCR reason codes, and participant gateway read/write APIs).
-- Never mutates finalized ledger entries; authorized returns continue through V006/V094 pacs.004.

INSERT INTO public.ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('dispute_sla_seconds',86400,'seconds',60,2592000,
  'Default SLA response deadline in seconds for non-fraud interbank recall/dispute cases (V105).'),
 ('dispute_fraud_sla_seconds',14400,'seconds',60,604800,
  'Accelerated SLA response deadline in seconds for fraud (FRAD) recall/dispute cases (V105).'),
 ('dispute_evidence_retention_seconds',157680000,'seconds',2592000,315360000,
  'Retention period in seconds for dispute evidence reference notes before erasure (V105, Act 843).'),
 ('dispute_overdue_sweep_batch',100,'count',1,1000,
  'Maximum overdue interbank recall/dispute cases escalated per sweep pass (V105).'),
 ('dispute_max_evidence_items',50,'count',1,1000,
  'Maximum hash-bound evidence items permitted per interbank dispute case (V105).')
ON CONFLICT (key) DO NOTHING;

-- Expand ISO 20022 camt.029 RJCR rejection reason codes beyond AGNT while keeping CNCL/PDCR rules intact.
ALTER TABLE public.iso_recall_resolutions DROP CONSTRAINT iso_recall_resolutions_check;
ALTER TABLE public.iso_recall_resolutions ADD CONSTRAINT iso_recall_resolutions_check CHECK (
  (outcome='RJCR' AND reason IN ('AGNT','CUST','LEGL','ARDT','NOAS','AM04','AC04'))
  OR (outcome<>'RJCR' AND reason IS NULL)
);

CREATE TABLE public.dispute_case_deadlines(
 original_uetr uuid PRIMARY KEY REFERENCES public.iso_recall_cases(original_uetr),
 response_deadline_at timestamptz NOT NULL,
 escalated_at timestamptz,
 escalated_by text,
 escalation_reason text CHECK(escalation_reason IS NULL OR escalation_reason IN ('SLA_BREACHED','FRAUD_ESCALATION','EVIDENCE_DISPUTED','OPERATOR_REVIEW')),
 CHECK((escalated_at IS NULL)=(escalation_reason IS NULL))
);
CREATE INDEX dispute_case_deadlines_open ON public.dispute_case_deadlines(response_deadline_at) WHERE escalated_at IS NULL;
CREATE TRIGGER dispute_case_deadlines_no_delete BEFORE DELETE OR TRUNCATE ON public.dispute_case_deadlines
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

CREATE FUNCTION public.dispute_case_deadlines_guard_update() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.original_uetr <> OLD.original_uetr OR NEW.response_deadline_at <> OLD.response_deadline_at THEN
   RAISE EXCEPTION 'dispute deadline core fields are immutable' USING ERRCODE='P0001';
 END IF;
 IF OLD.escalated_at IS NOT NULL AND (
      NEW.escalated_at IS DISTINCT FROM OLD.escalated_at
      OR NEW.escalated_by IS DISTINCT FROM OLD.escalated_by
      OR NEW.escalation_reason IS DISTINCT FROM OLD.escalation_reason) THEN
   RAISE EXCEPTION 'dispute escalation is immutable once recorded' USING ERRCODE='P0001';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.dispute_case_deadlines_guard_update() FROM PUBLIC;
CREATE TRIGGER dispute_case_deadlines_immutable_update BEFORE UPDATE ON public.dispute_case_deadlines
 FOR EACH ROW EXECUTE FUNCTION public.dispute_case_deadlines_guard_update();

-- Backfill any pre-existing recall cases.
INSERT INTO public.dispute_case_deadlines(original_uetr,response_deadline_at)
SELECT c.original_uetr,
       c.opened_at + (CASE WHEN c.reason='FRAD' THEN public.ipn_setting('dispute_fraud_sla_seconds')
                           ELSE public.ipn_setting('dispute_sla_seconds') END * interval '1 second')
FROM public.iso_recall_cases c
ON CONFLICT (original_uetr) DO NOTHING;

CREATE FUNCTION public.dispute_assign_deadline() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE sla_sec numeric;
BEGIN
 sla_sec := CASE WHEN NEW.reason='FRAD' THEN public.ipn_setting('dispute_fraud_sla_seconds')
                 ELSE public.ipn_setting('dispute_sla_seconds') END;
 INSERT INTO public.dispute_case_deadlines(original_uetr,response_deadline_at)
 VALUES(NEW.original_uetr, NEW.opened_at + (sla_sec * interval '1 second'))
 ON CONFLICT (original_uetr) DO NOTHING;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.dispute_assign_deadline() FROM PUBLIC;
CREATE TRIGGER dispute_assign_deadline AFTER INSERT ON public.iso_recall_cases
 FOR EACH ROW EXECUTE FUNCTION public.dispute_assign_deadline();

CREATE TABLE public.dispute_evidence(
 original_uetr uuid NOT NULL REFERENCES public.iso_recall_cases(original_uetr),
 sequence bigint NOT NULL CHECK(sequence>0),
 submitted_by text NOT NULL REFERENCES public.participants(id),
 evidence_type text NOT NULL CHECK(evidence_type IN ('POLICE_REPORT','CUSTOMER_AFFIDAVIT','BENEFICIARY_STATEMENT','TRANSACTION_LOG','FRAUD_ANALYSIS','RETURN_RECEIPT')),
 content_sha256 text NOT NULL CHECK(content_sha256 ~ '^[0-9a-f]{64}$'),
 reference_note text CHECK(reference_note IS NULL OR length(reference_note)<=512),
 submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 erased_at timestamptz,
 PRIMARY KEY(original_uetr,sequence)
);
CREATE INDEX dispute_evidence_submitted ON public.dispute_evidence(submitted_at) WHERE erased_at IS NULL AND reference_note IS NOT NULL;
CREATE TRIGGER dispute_evidence_no_delete BEFORE DELETE OR TRUNCATE ON public.dispute_evidence
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

CREATE FUNCTION public.dispute_evidence_guard_update() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.original_uetr <> OLD.original_uetr OR NEW.sequence <> OLD.sequence
    OR NEW.submitted_by <> OLD.submitted_by OR NEW.evidence_type <> OLD.evidence_type
    OR NEW.content_sha256 <> OLD.content_sha256 OR NEW.submitted_at <> OLD.submitted_at
    OR OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.reference_note IS NOT NULL THEN
   RAISE EXCEPTION 'dispute evidence is immutable except one-time note erasure' USING ERRCODE='P0001';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.dispute_evidence_guard_update() FROM PUBLIC;
CREATE TRIGGER dispute_evidence_immutable_update BEFORE UPDATE ON public.dispute_evidence
 FOR EACH ROW EXECUTE FUNCTION public.dispute_evidence_guard_update();

REVOKE ALL ON public.dispute_case_deadlines,public.dispute_evidence FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON public.dispute_case_deadlines,public.dispute_evidence TO ipn_recovery_reader;

-- Scheduled SLA breach sweeper: marks overdue unresolved recall cases as escalated without moving funds.
CREATE FUNCTION public.dispute_escalate_overdue(p_limit integer) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 lim integer := least(greatest(coalesce(p_limit, public.ipn_setting('dispute_overdue_sweep_batch')::integer), 1), 1000);
 rec record;
 moved integer := 0;
BEGIN
 PERFORM public.ipn_exclusive_service_role('ipn_app');
 PERFORM public.gov_read_committed();
 FOR rec IN
   SELECT d.original_uetr
   FROM public.dispute_case_deadlines d
   WHERE d.escalated_at IS NULL
     AND d.response_deadline_at <= clock_timestamp()
     AND NOT EXISTS(SELECT 1 FROM public.iso_recall_resolutions r WHERE r.original_uetr=d.original_uetr AND r.outcome<>'PDCR')
   ORDER BY d.response_deadline_at, d.original_uetr
   LIMIT lim
   FOR UPDATE OF d SKIP LOCKED
 LOOP
   PERFORM public.lock_ipn_transfer(rec.original_uetr);
   IF NOT EXISTS(SELECT 1 FROM public.iso_recall_resolutions r WHERE r.original_uetr=rec.original_uetr AND r.outcome<>'PDCR') THEN
     UPDATE public.dispute_case_deadlines d
       SET escalated_at=clock_timestamp(), escalated_by='SYSTEM_SLA', escalation_reason='SLA_BREACHED'
       WHERE d.original_uetr=rec.original_uetr AND d.escalated_at IS NULL;
     IF FOUND THEN moved := moved + 1; END IF;
   END IF;
 END LOOP;
 RETURN moved;
END $$;
REVOKE ALL ON FUNCTION public.dispute_escalate_overdue(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.dispute_escalate_overdue(integer) TO ipn_app;

-- Party-scoped gateway read: single recall/dispute case with SLA, escalation, returned amount, and evidence count.
CREATE FUNCTION public.gateway_dispute_get(actor text, p_uetr uuid)
RETURNS TABLE(
 original_uetr uuid,requester text,recipient text,assignment_id text,cancellation_id text,
 reason text,kind text,original_state text,opened_at timestamptz,current_state text,
 case_outcome text,resolution_reason text,response_deadline_at timestamptz,
 escalated_at timestamptz,escalation_reason text,returned_amount numeric(20,4),evidence_count bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF p_uetr IS NULL THEN RAISE EXCEPTION 'invalid dispute uetr' USING ERRCODE='22023'; END IF;
 RETURN QUERY
 SELECT c.original_uetr,c.requester,c.recipient,c.assignment_id,c.cancellation_id,
        c.reason,c.kind,c.original_state,c.opened_at,t.state,
        coalesce(s.outcome,'OPEN'),s.reason,d.response_deadline_at,
        d.escalated_at,d.escalation_reason,
        coalesce((SELECT sum(v.amount) FROM public.iso_recall_return_links l JOIN public.transfers v ON v.id=l.reverse_transfer
                  WHERE l.original_uetr=c.original_uetr AND v.state='SETTLED_FINAL'),0::numeric(20,4)),
        (SELECT count(*) FROM public.dispute_evidence e WHERE e.original_uetr=c.original_uetr)
 FROM public.iso_recall_cases c
 JOIN public.transfers t ON t.id=c.original_uetr
 JOIN public.dispute_case_deadlines d ON d.original_uetr=c.original_uetr
 LEFT JOIN LATERAL (SELECT r.outcome,r.reason FROM public.iso_recall_resolutions r
                    WHERE r.original_uetr=c.original_uetr ORDER BY r.sequence DESC LIMIT 1) s ON true
 WHERE c.original_uetr=p_uetr AND (c.requester=actor OR c.recipient=actor);
END $$;
REVOKE ALL ON FUNCTION public.gateway_dispute_get(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_dispute_get(text,uuid) TO ipn_gateway,ipn_app;

-- Party-scoped gateway list: recall/dispute cases where actor is requester or recipient, ordered by opened_at.
CREATE FUNCTION public.gateway_dispute_list(actor text, after_opened timestamptz)
RETURNS TABLE(
 original_uetr uuid,requester text,recipient text,reason text,kind text,
 opened_at timestamptz,case_outcome text,response_deadline_at timestamptz,
 escalated_at timestamptz,escalation_reason text,evidence_count bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY
 SELECT c.original_uetr,c.requester,c.recipient,c.reason,c.kind,
        c.opened_at,coalesce(s.outcome,'OPEN'),d.response_deadline_at,
        d.escalated_at,d.escalation_reason,
        (SELECT count(*) FROM public.dispute_evidence e WHERE e.original_uetr=c.original_uetr)
 FROM public.iso_recall_cases c
 JOIN public.dispute_case_deadlines d ON d.original_uetr=c.original_uetr
 LEFT JOIN LATERAL (SELECT r.outcome FROM public.iso_recall_resolutions r
                    WHERE r.original_uetr=c.original_uetr ORDER BY r.sequence DESC LIMIT 1) s ON true
 WHERE (c.requester=actor OR c.recipient=actor)
   AND (after_opened IS NULL OR c.opened_at > after_opened)
 ORDER BY c.opened_at, c.original_uetr
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;
REVOKE ALL ON FUNCTION public.gateway_dispute_list(text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_dispute_list(text,timestamptz) TO ipn_gateway,ipn_app;

-- Hash-bound evidence submission by requester or recipient only.
CREATE FUNCTION public.gateway_dispute_evidence_submit(
 actor text, p_uetr uuid, p_type text, p_sha256 text, p_note text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE next_seq bigint; v_cap bigint;
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 PERFORM public.lock_ipn_transfer(p_uetr);
 PERFORM 1 FROM public.iso_recall_cases c
   WHERE c.original_uetr=p_uetr AND (c.requester=actor OR c.recipient=actor) FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'dispute not found' USING ERRCODE='P0002'; END IF;
 IF EXISTS(SELECT 1 FROM public.iso_recall_resolutions r WHERE r.original_uetr=p_uetr AND r.outcome<>'PDCR') THEN
   RAISE EXCEPTION 'dispute already resolved' USING ERRCODE='23514';
 END IF;
 PERFORM 1 FROM public.dispute_case_deadlines WHERE original_uetr=p_uetr FOR UPDATE;
 v_cap := public.ipn_setting('dispute_max_evidence_items')::bigint;
 SELECT coalesce(max(sequence),0)+1 INTO next_seq FROM public.dispute_evidence WHERE original_uetr=p_uetr;
 IF next_seq > v_cap THEN
   RAISE EXCEPTION 'dispute evidence limit reached' USING ERRCODE='P0001';
 END IF;
 INSERT INTO public.dispute_evidence(original_uetr,sequence,submitted_by,evidence_type,content_sha256,reference_note)
 VALUES(p_uetr,next_seq,actor,p_type,p_sha256,p_note);
 RETURN next_seq;
END $$;
REVOKE ALL ON FUNCTION public.gateway_dispute_evidence_submit(text,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_dispute_evidence_submit(text,uuid,text,text,text) TO ipn_gateway,ipn_app;

CREATE FUNCTION public.gateway_dispute_evidence_list(actor text, p_uetr uuid)
RETURNS TABLE(sequence bigint,submitted_by text,evidence_type text,content_sha256 text,reference_note text,submitted_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF NOT EXISTS(SELECT 1 FROM public.iso_recall_cases c WHERE c.original_uetr=p_uetr AND (c.requester=actor OR c.recipient=actor)) THEN
   RAISE EXCEPTION 'dispute not found' USING ERRCODE='P0002';
 END IF;
 RETURN QUERY
 SELECT e.sequence,e.submitted_by,e.evidence_type,e.content_sha256,e.reference_note,e.submitted_at
 FROM public.dispute_evidence e
 WHERE e.original_uetr=p_uetr
 ORDER BY e.sequence
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;
REVOKE ALL ON FUNCTION public.gateway_dispute_evidence_list(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_dispute_evidence_list(text,uuid) TO ipn_gateway,ipn_app;

-- Party-initiated escalation of an unresolved dispute case.
CREATE FUNCTION public.gateway_dispute_escalate(actor text, p_uetr uuid, p_reason text)
RETURNS TABLE(escalated_at timestamptz, escalation_reason text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
#variable_conflict use_column
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 IF p_reason NOT IN ('SLA_BREACHED','FRAUD_ESCALATION','EVIDENCE_DISPUTED','OPERATOR_REVIEW') THEN
   RAISE EXCEPTION 'invalid escalation reason' USING ERRCODE='22023';
 END IF;
 PERFORM public.lock_ipn_transfer(p_uetr);
 IF NOT EXISTS(SELECT 1 FROM public.iso_recall_cases c WHERE c.original_uetr=p_uetr AND (c.requester=actor OR c.recipient=actor)) THEN
   RAISE EXCEPTION 'dispute not found' USING ERRCODE='P0002';
 END IF;
 IF EXISTS(SELECT 1 FROM public.iso_recall_resolutions r WHERE r.original_uetr=p_uetr AND r.outcome<>'PDCR') THEN
   RAISE EXCEPTION 'dispute already resolved' USING ERRCODE='23514';
 END IF;
 RETURN QUERY
 UPDATE public.dispute_case_deadlines d
   SET escalated_at=coalesce(d.escalated_at, clock_timestamp()),
       escalated_by=coalesce(d.escalated_by, actor),
       escalation_reason=coalesce(d.escalation_reason, p_reason)
   WHERE d.original_uetr=p_uetr
   RETURNING d.escalated_at, d.escalation_reason;
END $$;
REVOKE ALL ON FUNCTION public.gateway_dispute_escalate(text,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_dispute_escalate(text,uuid,text) TO ipn_gateway,ipn_app;

-- Expose dispute operations in the wire contract allowlist and production inbox guard.
ALTER TABLE public.authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE public.authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof',
 'ipn.liquidity.alerts','ipn.liquidity.forecast',
 'ipn.disputes.list','ipn.disputes.get','ipn.disputes.evidence.submit','ipn.disputes.evidence.list','ipn.disputes.escalate',
 'ipn.claim.local.dispatch','ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status'));

CREATE OR REPLACE FUNCTION public.production_inbox_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.ipn_network_id() IS NOT NULL THEN
   PERFORM public.gov_read_committed();
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
   THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
   IF NEW.operation NOT IN (
    'pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014',
    'ipn.status','ipn.events','ipn.delivery',
    'ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer',
    'ipn.cop.status','ipn.liquidity','ipn.finality','ipn.settlement.proof',
    'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.liquidity.alerts',
    'ipn.liquidity.forecast',
    'ipn.disputes.list','ipn.disputes.get','ipn.disputes.evidence.submit','ipn.disputes.evidence.list','ipn.disputes.escalate',
    'ipn.claim.local.dispatch','ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.production_inbox_guard() FROM PUBLIC;
