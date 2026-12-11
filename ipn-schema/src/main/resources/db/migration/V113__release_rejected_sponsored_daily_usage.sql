-- V113: Release indirect_daily_usage and sponsor_indirect_daily_usage when a sponsored
-- transfer transitions to REJECTED so declined/expired payments cannot exhaust daily limits.

CREATE FUNCTION public.release_rejected_sponsored_usage() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
  v_route public.transfer_sponsored_routing%ROWTYPE;
  v_day date;
BEGIN
  SELECT * INTO v_route FROM public.transfer_sponsored_routing WHERE transfer = NEW.id;
  IF NOT FOUND OR v_route.debtor_agent = v_route.sending_sponsor THEN
    RETURN NEW;
  END IF;
  -- Release against the exact settlement business day on which admission charged the limit.
  v_day := (v_route.recorded_at AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date;
  -- Lock in the same order as sponsored_validate_and_record (indirect_daily_usage -> sponsor_indirect_daily_usage).
  UPDATE public.indirect_daily_usage
    SET admitted = greatest(admitted - NEW.amount, 0)
    WHERE indirect_id = v_route.debtor_agent AND business_day = v_day;
  UPDATE public.sponsor_indirect_daily_usage
    SET admitted = greatest(admitted - NEW.amount, 0)
    WHERE sponsor = v_route.sending_sponsor AND business_day = v_day;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.release_rejected_sponsored_usage() FROM PUBLIC;

CREATE TRIGGER transfers_release_rejected_sponsored_usage
  AFTER UPDATE OF state ON public.transfers
  FOR EACH ROW
  WHEN (NEW.state = 'REJECTED' AND OLD.state <> 'REJECTED')
  EXECUTE FUNCTION public.release_rejected_sponsored_usage();
