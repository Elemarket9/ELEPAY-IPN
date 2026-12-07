-- V068: scheme fee accrual and disclosure statistics (PFMI Principles 15 and 23).
--
-- Before: the switch recorded no fees, so it had no revenue path, and there was no single source for the volume and
-- value figures a systemically important payment system must publish. Now:
--   - every settled payment accrues a scheme fee to the sending bank, from two governed settings (a fixed amount and
--     a rate in basis points). Both default to 0, so nothing accrues until the rulebook sets the tariff.
--   - operators read a daily statement per bank and daily network statistics.
--
-- Fees are a billing record, never a balance movement: nothing here touches positions, the journal or the
-- funds-authority path. Collection happens outside the switch (for example by the settlement agent), so the witness
-- and the reconciliation are unaffected.

ALTER TABLE ipn_settings DROP CONSTRAINT ipn_settings_unit_check;
ALTER TABLE ipn_settings ADD CONSTRAINT ipn_settings_unit_check CHECK (unit IN ('seconds','count','GHS','percent','basis_points'));
INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('scheme_fee_fixed_ghs',0,'GHS',0,100,
  'Fixed scheme fee accrued to the sending bank for each settled payment. 0 until the rulebook sets the tariff. A billing record only; balances are not debited.'),
 ('scheme_fee_basis_points',0,'basis_points',0,100,
  'Scheme fee rate on each settled payment''s amount, in hundredths of a percent, added to the fixed fee. 0 until the rulebook sets the tariff.'),
 ('scheme_fee_cap_ghs',0,'GHS',0,10000,
  'Upper limit on the fee for one payment; 0 means no cap.');

CREATE TABLE scheme_fee_accruals(
 transfer uuid PRIMARY KEY REFERENCES transfers(id),
 participant text NOT NULL REFERENCES participants(id),
 amount numeric(20,4) NOT NULL CHECK(amount>0),
 fixed_ghs numeric NOT NULL,
 basis_points numeric NOT NULL,
 cap_ghs numeric NOT NULL,
 accrued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX scheme_fee_accruals_statement ON scheme_fee_accruals(participant,accrued_at);
CREATE TRIGGER scheme_fee_accruals_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON scheme_fee_accruals
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON scheme_fee_accruals FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON scheme_fee_accruals TO ipn_recovery_reader;   -- offline checkpoint covers every table

-- Runs in the settling transaction, after the state change. The tariff in force at settlement is stored with it.
CREATE FUNCTION scheme_fee_accrue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE fixed numeric:=public.ipn_setting('scheme_fee_fixed_ghs'); bps numeric:=public.ipn_setting('scheme_fee_basis_points');
        cap numeric:=public.ipn_setting('scheme_fee_cap_ghs'); fee numeric;
BEGIN
 IF fixed=0 AND bps=0 THEN RETURN NULL; END IF;
 fee:=round(fixed+NEW.amount*bps/10000,4);
 IF cap>0 THEN fee:=least(fee,cap); END IF;
 IF fee>0 THEN
   INSERT INTO public.scheme_fee_accruals(transfer,participant,amount,fixed_ghs,basis_points,cap_ghs)
   VALUES(NEW.id,NEW.sender,fee,fixed,bps,cap) ON CONFLICT(transfer) DO NOTHING;
 END IF;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION scheme_fee_accrue() FROM PUBLIC;
CREATE TRIGGER scheme_fee_accrue AFTER UPDATE OF state ON transfers
 FOR EACH ROW WHEN (NEW.state='SETTLED_FINAL' AND OLD.state IS DISTINCT FROM 'SETTLED_FINAL')
 EXECUTE FUNCTION scheme_fee_accrue();

CREATE FUNCTION scheme_operator_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT public.ipn_exclusive_service_role('ipn_maker') OR public.ipn_exclusive_service_role('ipn_checker')
     OR public.ipn_exclusive_service_role('ipn_emergency')
$$;
REVOKE ALL ON FUNCTION scheme_operator_authorized() FROM PUBLIC;

-- Fees accrued per bank per Africa/Accra day, for invoicing.
CREATE FUNCTION scheme_fee_statement(from_day date,to_day date)
RETURNS TABLE(participant text,day date,payments bigint,fees numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.scheme_operator_authorized() THEN RAISE EXCEPTION 'operator authority required' USING ERRCODE='42501'; END IF;
 IF from_day IS NULL OR to_day IS NULL OR to_day<from_day OR to_day-from_day>366
 THEN RAISE EXCEPTION 'invalid period' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT f.participant,(f.accrued_at AT TIME ZONE 'Africa/Accra')::date,count(*),sum(f.amount)
 FROM public.scheme_fee_accruals f
 WHERE f.accrued_at>=(from_day::timestamp AT TIME ZONE 'Africa/Accra') AND f.accrued_at<((to_day+1)::timestamp AT TIME ZONE 'Africa/Accra')
 GROUP BY 1,2 ORDER BY 2,1;
END $$;
REVOKE ALL ON FUNCTION scheme_fee_statement(date,date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION scheme_fee_statement(date,date) TO ipn_maker,ipn_checker,ipn_emergency;

-- Network figures for public disclosure: one row per Africa/Accra day. No participant names, no customer data.
CREATE FUNCTION scheme_daily_statistics(from_day date,to_day date)
RETURNS TABLE(day date,submitted bigint,settled bigint,rejected bigint,in_flight bigint,settled_value numeric,
              median_settle_ms numeric,p95_settle_ms numeric,participants_active bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.scheme_operator_authorized() THEN RAISE EXCEPTION 'operator authority required' USING ERRCODE='42501'; END IF;
 IF from_day IS NULL OR to_day IS NULL OR to_day<from_day OR to_day-from_day>366
 THEN RAISE EXCEPTION 'invalid period' USING ERRCODE='22023'; END IF;
 RETURN QUERY
 SELECT (t.created_at AT TIME ZONE 'Africa/Accra')::date,count(*),
  count(*) FILTER (WHERE t.state='SETTLED_FINAL'),count(*) FILTER (WHERE t.state='REJECTED'),
  count(*) FILTER (WHERE t.state IN ('AWAITING','PENDING_INQUIRY')),
  coalesce(sum(t.amount) FILTER (WHERE t.state='SETTLED_FINAL'),0),
  round((percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM t.decided_at-t.created_at)*1000)
         FILTER (WHERE t.state='SETTLED_FINAL'))::numeric,1),
  round((percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM t.decided_at-t.created_at)*1000)
         FILTER (WHERE t.state='SETTLED_FINAL'))::numeric,1),
  count(DISTINCT t.sender)
 FROM public.transfers t
 WHERE t.created_at>=(from_day::timestamp AT TIME ZONE 'Africa/Accra') AND t.created_at<((to_day+1)::timestamp AT TIME ZONE 'Africa/Accra')
 GROUP BY 1 ORDER BY 1;
END $$;
REVOKE ALL ON FUNCTION scheme_daily_statistics(date,date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION scheme_daily_statistics(date,date) TO ipn_maker,ipn_checker,ipn_emergency;

-- Day ranges over transfers: created_at only grows, so a BRIN index stays tiny and costs almost nothing per insert.
CREATE INDEX transfers_created_brin ON transfers USING brin(created_at);
