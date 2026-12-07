-- V050: no reserve waits for a stripe while holding another (fix for V047/V048 position_take).
CREATE OR REPLACE FUNCTION position_take(p text,tid uuid,amount numeric) RETURNS smallint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n integer; home smallint; s smallint; total numeric;
BEGIN
 SELECT position_stripes INTO STRICT n FROM public.participants WHERE id=p;
 home:=((hashtextextended(tid::text,47) % n)+n) % n;
 -- Each quick path runs in its own subtransaction, rolled back unless it takes the funds, because a failed path
 -- can keep row locks: a locking read keeps the lock on a row it then skips (its recheck failed after another
 -- reserve drained it), and a waiting UPDATE whose recheck fails keeps the row it waited for. Path 1 never waits
 -- (SKIP LOCKED), so rolling it back before path 2 waits means no reserve ever waits while holding a stripe;
 -- V048 put both paths in one subtransaction, so a stray lock from path 1 was still held during path 2's wait
 -- and two reserves could each hold the stripe the other was waiting for (found by CI under 64 threads).
 BEGIN
   UPDATE public.position_stripes x SET available=x.available-amount,reserved=x.reserved+amount
   WHERE x.participant=p AND x.stripe=(SELECT y.stripe FROM public.position_stripes y
     WHERE y.participant=p AND y.available>=amount ORDER BY (y.stripe-home+n) % n LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED)
   RETURNING x.stripe INTO s;
   IF s IS NULL THEN RAISE EXCEPTION 'no free stripe' USING ERRCODE='P3499'; END IF;
   RETURN s;
 EXCEPTION WHEN SQLSTATE 'P3499' THEN NULL;
 END;
 BEGIN
   UPDATE public.position_stripes x SET available=x.available-amount,reserved=x.reserved+amount
   WHERE x.participant=p AND x.stripe=home AND x.available>=amount RETURNING x.stripe INTO s;
   IF s IS NULL THEN RAISE EXCEPTION 'stripe short' USING ERRCODE='P3499'; END IF;
   RETURN s;
 EXCEPTION WHEN SQLSTATE 'P3499' THEN NULL;
 END;
 PERFORM 1 FROM public.position_stripes WHERE participant=p ORDER BY stripe FOR NO KEY UPDATE;
 SELECT sum(available) INTO total FROM public.position_stripes WHERE participant=p;
 IF total IS NULL OR total<amount THEN RAISE EXCEPTION 'insufficient prefund' USING ERRCODE='P3403'; END IF;
 PERFORM public.position_spread(p,home,amount,0);
 UPDATE public.position_stripes SET available=available-amount,reserved=reserved+amount WHERE participant=p AND stripe=home;
 RETURN home;
END $$;
