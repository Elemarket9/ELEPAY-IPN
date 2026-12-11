-- V107: Sponsored Institutional Participation (PFMI Principle 19 — serial payment model).
--
-- Direct sponsors remain the sole settlement, signing, and funding parties (GrpHdr/InstgAgt,
-- GrpHdr/InstdAgt, BAH Fr/To, SttlmMtd=CLRG). Indirect customer-account-servicing institutions
-- appear in CdtTrfTxInf/DbtrAgt and CdtTrfTxInf/CdtrAgt without holding IPN settlement balances
-- or independent financial signing authority.
--
-- Enforces:
--   1. Versioned sponsorship registry & immutable audit history
--   2. Atomic per-indirect and aggregate sponsor exposure limits (governed via ipn_settings)
--   3. Immutable per-transfer routing attribution (survives sponsorship termination/migration)
--   4. Scoped suspension of an individual indirect institution without suspending its sponsor
--   5. Explicit refusal of same-sponsor interbank settlement (settled on-us by sponsor)

INSERT INTO public.ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('indirect_default_per_transfer_ghs',10000,'GHS',1,100000000,
  'Default per-transfer limit for newly registered indirect institutions (V107).'),
 ('indirect_default_daily_limit_ghs',1000000,'GHS',1,1000000000,
  'Default daily limit for newly registered indirect institutions (V107).'),
 ('sponsor_default_aggregate_exposure_ghs',5000000,'GHS',1,1000000000,
  'Default aggregate daily indirect-participant exposure cap per direct sponsor when no custom policy is set (V107).')
ON CONFLICT (key) DO NOTHING;

INSERT INTO public.ipn_text_settings(key,value,pattern,description) VALUES
 ('settlement_timezone','Africa/Accra','^[A-Za-z0-9_/+.-]{1,64}$',
  'IANA settlement business-day time zone used for daily indirect-participant and sponsor exposure caps (V107).')
ON CONFLICT (key) DO NOTHING;

ALTER TABLE public.indirect_participants
  ADD COLUMN status text NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','SUSPENDED','ENDED')),
  ADD COLUMN display_name text,
  ADD COLUMN institution_type text NOT NULL DEFAULT 'FINTECH' CHECK(institution_type IN ('BANK','EMI','FINTECH','MFI','PSP','RURAL_BANK')),
  ADD COLUMN per_transfer_limit numeric(20,4) NOT NULL DEFAULT 10000 CHECK(per_transfer_limit > 0),
  ADD COLUMN daily_limit numeric(20,4) NOT NULL DEFAULT 1000000 CHECK(daily_limit > 0),
  ADD COLUMN version bigint NOT NULL DEFAULT 1 CHECK(version >= 1);

CREATE TABLE public.sponsor_exposure_policies(
 sponsor text PRIMARY KEY REFERENCES public.participants(id),
 max_aggregate_daily_exposure numeric(20,4) NOT NULL CHECK(max_aggregate_daily_exposure > 0),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE public.indirect_sponsorship_history(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 indirect_id text NOT NULL,
 sponsor text NOT NULL REFERENCES public.participants(id),
 version bigint NOT NULL CHECK(version >= 1),
 action text NOT NULL CHECK(action IN ('REGISTERED','LIMITS_UPDATED','SUSPENDED','RESUMED','MIGRATED','ENDED')),
 per_transfer_limit numeric(20,4) NOT NULL CHECK(per_transfer_limit > 0),
 daily_limit numeric(20,4) NOT NULL CHECK(daily_limit > 0),
 recorded_by text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX indirect_history_lookup ON public.indirect_sponsorship_history(indirect_id, version DESC);
CREATE TRIGGER indirect_history_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON public.indirect_sponsorship_history
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

CREATE TABLE public.indirect_daily_usage(
 indirect_id text NOT NULL REFERENCES public.indirect_participants(indirect_id),
 business_day date NOT NULL,
 admitted numeric(24,4) NOT NULL DEFAULT 0 CHECK(admitted >= 0),
 PRIMARY KEY(indirect_id, business_day)
);

CREATE TABLE public.sponsor_indirect_daily_usage(
 sponsor text NOT NULL REFERENCES public.participants(id),
 business_day date NOT NULL,
 admitted numeric(24,4) NOT NULL DEFAULT 0 CHECK(admitted >= 0),
 PRIMARY KEY(sponsor, business_day)
);

CREATE TABLE public.transfer_sponsored_routing(
 transfer uuid PRIMARY KEY REFERENCES public.transfers(id),
 sending_sponsor text NOT NULL REFERENCES public.participants(id),
 receiving_sponsor text NOT NULL REFERENCES public.participants(id),
 debtor_agent text NOT NULL,
 creditor_agent text NOT NULL,
 debtor_sponsorship_version bigint,
 creditor_sponsorship_version bigint,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(sending_sponsor <> receiving_sponsor),
 CHECK(debtor_agent <> creditor_agent)
);
CREATE INDEX transfer_sponsored_debtor ON public.transfer_sponsored_routing(debtor_agent, recorded_at DESC);
CREATE INDEX transfer_sponsored_creditor ON public.transfer_sponsored_routing(creditor_agent, recorded_at DESC);
CREATE TRIGGER transfer_sponsored_routing_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON public.transfer_sponsored_routing
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

REVOKE ALL ON public.sponsor_exposure_policies,public.indirect_sponsorship_history,
  public.indirect_daily_usage,public.sponsor_indirect_daily_usage,public.transfer_sponsored_routing
  FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON public.sponsor_exposure_policies,public.indirect_sponsorship_history,
  public.indirect_daily_usage,public.sponsor_indirect_daily_usage,public.transfer_sponsored_routing
  TO ipn_recovery_reader;

-- Atomic validation & exposure reservation for sponsored payments (called inside the clearing reserve transaction).
-- Direct sponsors still own all balances, debit mandates, and financial authorizations.
CREATE FUNCTION public.sponsored_validate_and_record(
 p_transfer uuid,
 p_sending_sponsor text,
 p_receiving_sponsor text,
 p_debtor_agent text,
 p_creditor_agent text,
 p_amount numeric
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 v_day date := (clock_timestamp() AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date;
 v_debtor_row public.indirect_participants%ROWTYPE;
 v_creditor_row public.indirect_participants%ROWTYPE;
 v_debtor_ver bigint := NULL;
 v_creditor_ver bigint := NULL;
 v_sponsor_cap numeric(20,4);
 v_used numeric(24,4);
 v_sponsor_used numeric(24,4);
BEGIN
 IF p_sending_sponsor = p_receiving_sponsor THEN
   RAISE EXCEPTION 'same-sponsor transfers must settle internally outside IPN' USING ERRCODE='P3701';
 END IF;
 IF p_debtor_agent = p_creditor_agent THEN
   RAISE EXCEPTION 'debtor and creditor agents must differ' USING ERRCODE='22023';
 END IF;

 -- Validate originating indirect institution if distinct from sending direct sponsor.
 IF p_debtor_agent <> p_sending_sponsor THEN
   SELECT * INTO v_debtor_row FROM public.indirect_participants
     WHERE indirect_id=p_debtor_agent FOR SHARE;
   IF NOT FOUND OR v_debtor_row.sponsor <> p_sending_sponsor THEN
     RAISE EXCEPTION 'originating indirect institution not sponsored by sender' USING ERRCODE='P3702';
   END IF;
   IF v_debtor_row.status <> 'ACTIVE' OR (v_debtor_row.until IS NOT NULL AND v_debtor_row.until < v_day) THEN
     RAISE EXCEPTION 'originating indirect institution suspended or ended' USING ERRCODE='P3703';
   END IF;
   IF p_amount > v_debtor_row.per_transfer_limit THEN
     RAISE EXCEPTION 'indirect per-transfer limit exceeded' USING ERRCODE='P3704';
   END IF;
   v_debtor_ver := v_debtor_row.version;

   INSERT INTO public.indirect_daily_usage(indirect_id, business_day, admitted)
     VALUES(p_debtor_agent, v_day, 0) ON CONFLICT DO NOTHING;
   SELECT admitted INTO STRICT v_used FROM public.indirect_daily_usage
     WHERE indirect_id=p_debtor_agent AND business_day=v_day FOR UPDATE;
   IF v_used + p_amount > v_debtor_row.daily_limit THEN
     RAISE EXCEPTION 'indirect daily limit exceeded' USING ERRCODE='P3705';
   END IF;
   UPDATE public.indirect_daily_usage SET admitted = v_used + p_amount
     WHERE indirect_id=p_debtor_agent AND business_day=v_day;

   SELECT coalesce(p.max_aggregate_daily_exposure, public.ipn_setting('sponsor_default_aggregate_exposure_ghs'))
     INTO v_sponsor_cap
     FROM (SELECT 1) x LEFT JOIN public.sponsor_exposure_policies p ON p.sponsor = p_sending_sponsor;
   INSERT INTO public.sponsor_indirect_daily_usage(sponsor, business_day, admitted)
     VALUES(p_sending_sponsor, v_day, 0) ON CONFLICT DO NOTHING;
   SELECT admitted INTO STRICT v_sponsor_used FROM public.sponsor_indirect_daily_usage
     WHERE sponsor=p_sending_sponsor AND business_day=v_day FOR UPDATE;
   IF v_sponsor_used + p_amount > v_sponsor_cap THEN
     RAISE EXCEPTION 'sponsor aggregate indirect exposure cap exceeded' USING ERRCODE='P3706';
   END IF;
   UPDATE public.sponsor_indirect_daily_usage SET admitted = v_sponsor_used + p_amount
     WHERE sponsor=p_sending_sponsor AND business_day=v_day;
 END IF;

 -- Validate beneficiary indirect institution if distinct from receiving direct sponsor.
 IF p_creditor_agent <> p_receiving_sponsor THEN
   SELECT * INTO v_creditor_row FROM public.indirect_participants
     WHERE indirect_id=p_creditor_agent FOR SHARE;
   IF NOT FOUND OR v_creditor_row.sponsor <> p_receiving_sponsor THEN
     RAISE EXCEPTION 'beneficiary indirect institution not sponsored by receiver' USING ERRCODE='P3702';
   END IF;
   IF v_creditor_row.status <> 'ACTIVE' OR (v_creditor_row.until IS NOT NULL AND v_creditor_row.until < v_day) THEN
     RAISE EXCEPTION 'beneficiary indirect institution suspended or ended' USING ERRCODE='P3703';
   END IF;
   v_creditor_ver := v_creditor_row.version;
 END IF;

 INSERT INTO public.transfer_sponsored_routing(
   transfer, sending_sponsor, receiving_sponsor, debtor_agent, creditor_agent,
   debtor_sponsorship_version, creditor_sponsorship_version)
 VALUES(p_transfer, p_sending_sponsor, p_receiving_sponsor, p_debtor_agent, p_creditor_agent,
   v_debtor_ver, v_creditor_ver);
END $$;
REVOKE ALL ON FUNCTION public.sponsored_validate_and_record(uuid,text,text,text,text,numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sponsored_validate_and_record(uuid,text,text,text,text,numeric) TO ipn_app;

-- Sponsor-scoped gateway operations: list, suspend, resume, and tune sub-limits for own indirects.
CREATE FUNCTION public.gateway_sponsor_indirect_list(actor text)
RETURNS TABLE(
 indirect_id text,status text,display_name text,institution_type text,
 per_transfer_limit numeric(20,4),daily_limit numeric(20,4),version bigint,since date,until date,today_admitted numeric(24,4)
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_day date := (clock_timestamp() AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date;
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY
 SELECT i.indirect_id,i.status,i.display_name,i.institution_type,
        i.per_transfer_limit,i.daily_limit,i.version,i.since,i.until,
        coalesce(u.admitted,0::numeric(24,4))
 FROM public.indirect_participants i
 LEFT JOIN public.indirect_daily_usage u ON u.indirect_id=i.indirect_id AND u.business_day=v_day
 WHERE i.sponsor=actor
 ORDER BY i.indirect_id;
END $$;
REVOKE ALL ON FUNCTION public.gateway_sponsor_indirect_list(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_sponsor_indirect_list(text) TO ipn_gateway,ipn_app;

CREATE FUNCTION public.gateway_sponsor_set_indirect_status(actor text, p_indirect text, p_status text) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE row_rec public.indirect_participants%ROWTYPE; v_ver bigint;
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF p_status NOT IN ('ACTIVE','SUSPENDED') THEN RAISE EXCEPTION 'invalid status' USING ERRCODE='22023'; END IF;
 SELECT * INTO row_rec FROM public.indirect_participants WHERE indirect_id=p_indirect AND sponsor=actor FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'indirect institution not found' USING ERRCODE='P0002'; END IF;
 IF row_rec.status='ENDED' OR (row_rec.until IS NOT NULL AND row_rec.until < current_date) THEN
   RAISE EXCEPTION 'sponsorship ended' USING ERRCODE='23514';
 END IF;
 v_ver := row_rec.version + 1;
 UPDATE public.indirect_participants SET status=p_status, version=v_ver WHERE indirect_id=p_indirect;
 INSERT INTO public.indirect_sponsorship_history(indirect_id,sponsor,version,action,per_transfer_limit,daily_limit,recorded_by)
 VALUES(p_indirect,actor,v_ver,CASE WHEN p_status='SUSPENDED' THEN 'SUSPENDED' ELSE 'RESUMED' END,
        row_rec.per_transfer_limit,row_rec.daily_limit,actor);
 RETURN v_ver;
END $$;
REVOKE ALL ON FUNCTION public.gateway_sponsor_set_indirect_status(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_sponsor_set_indirect_status(text,text,text) TO ipn_gateway,ipn_app;

CREATE FUNCTION public.gateway_sponsor_set_indirect_limits(
 actor text, p_indirect text, p_per_transfer numeric, p_daily numeric
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE row_rec public.indirect_participants%ROWTYPE; v_ver bigint;
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF p_per_transfer IS NULL OR p_per_transfer <= 0 OR p_daily IS NULL OR p_daily <= 0 OR p_per_transfer > p_daily THEN
   RAISE EXCEPTION 'invalid indirect limits' USING ERRCODE='22023';
 END IF;
 SELECT * INTO row_rec FROM public.indirect_participants WHERE indirect_id=p_indirect AND sponsor=actor FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'indirect institution not found' USING ERRCODE='P0002'; END IF;
 v_ver := row_rec.version + 1;
 UPDATE public.indirect_participants SET per_transfer_limit=p_per_transfer, daily_limit=p_daily, version=v_ver
   WHERE indirect_id=p_indirect;
 INSERT INTO public.indirect_sponsorship_history(indirect_id,sponsor,version,action,per_transfer_limit,daily_limit,recorded_by)
 VALUES(p_indirect,actor,v_ver,'LIMITS_UPDATED',p_per_transfer,p_daily,actor);
 RETURN v_ver;
END $$;
REVOKE ALL ON FUNCTION public.gateway_sponsor_set_indirect_limits(text,text,numeric,numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_sponsor_set_indirect_limits(text,text,numeric,numeric) TO ipn_gateway,ipn_app;

-- Expose sponsor indirect management operations in wire contract allowlist and production inbox guard.
ALTER TABLE public.authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE public.authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof',
 'ipn.liquidity.alerts','ipn.liquidity.forecast',
 'ipn.disputes.list','ipn.disputes.get','ipn.disputes.evidence.submit','ipn.disputes.evidence.list','ipn.disputes.escalate',
 'ipn.fraud.mark.submit','ipn.fraud.mark.retract','ipn.fraud.mark.dispute','ipn.fraud.mark.query',
 'ipn.sponsor.indirect.list','ipn.sponsor.indirect.suspend','ipn.sponsor.indirect.resume','ipn.sponsor.indirect.limits',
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
    'ipn.fraud.mark.submit','ipn.fraud.mark.retract','ipn.fraud.mark.dispute','ipn.fraud.mark.query',
    'ipn.sponsor.indirect.list','ipn.sponsor.indirect.suspend','ipn.sponsor.indirect.resume','ipn.sponsor.indirect.limits',
    'ipn.claim.local.dispatch','ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.production_inbox_guard() FROM PUBLIC;
