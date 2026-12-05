CREATE TABLE participants (
 id text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$'),
 status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','THROTTLED','QUARANTINED','SUSPENDED')),
 merchant_verified boolean NOT NULL DEFAULT false,
 per_transfer numeric(20,4) NOT NULL DEFAULT 10000 CHECK (per_transfer > 0)
);
CREATE TABLE positions (
 participant text PRIMARY KEY REFERENCES participants(id),
 opening numeric(20,4) NOT NULL CHECK (opening >= 0),
 available numeric(20,4) NOT NULL CHECK (available >= 0),
 reserved numeric(20,4) NOT NULL DEFAULT 0 CHECK (reserved >= 0)
);
CREATE TABLE transfers (
 id uuid PRIMARY KEY, sender text NOT NULL REFERENCES positions(participant),
 receiver text NOT NULL REFERENCES positions(participant), amount numeric(20,4) NOT NULL CHECK (amount > 0),
 payment_request uuid UNIQUE,
 state text NOT NULL DEFAULT 'AWAITING' CHECK (state IN ('AWAITING','PENDING_INQUIRY','SETTLED_FINAL','REJECTED')),
 deadline timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '3 seconds'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), decided_at timestamptz,
 CHECK (sender <> receiver),
 CHECK ((decided_at IS NOT NULL) = (state IN ('SETTLED_FINAL','REJECTED')))
);
CREATE INDEX transfers_inbox ON transfers(receiver, created_at) WHERE state IN ('AWAITING','PENDING_INQUIRY');
CREATE INDEX transfers_expiry ON transfers(deadline) WHERE state = 'AWAITING';
CREATE TABLE journal (
 seq bigint PRIMARY KEY CHECK (seq > 0), transfer uuid NOT NULL UNIQUE REFERENCES transfers(id),
 debit text NOT NULL REFERENCES positions(participant), credit text NOT NULL REFERENCES positions(participant),
 amount numeric(20,4) NOT NULL CHECK (amount > 0), prev_hash bytea NOT NULL CHECK (length(prev_hash) = 32),
 entry_hash bytea NOT NULL UNIQUE CHECK (length(entry_hash) = 32), CHECK (debit <> credit)
);
CREATE TABLE chain_head (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton), seq bigint NOT NULL CHECK (seq >= 0),
 hash bytea NOT NULL CHECK (length(hash) = 32)
);
INSERT INTO chain_head(seq,hash) VALUES (0,decode(repeat('00',32),'hex'));
CREATE FUNCTION deny_journal_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'journal postings are append-only'; END; $$;
CREATE TRIGGER journal_no_mutation BEFORE UPDATE OR DELETE OR TRUNCATE ON journal
FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE UPDATE, DELETE, TRUNCATE ON journal FROM PUBLIC;
CREATE TABLE ingress_nonces (
 participant text NOT NULL REFERENCES participants(id), nonce text NOT NULL, expires_at timestamptz NOT NULL,
 PRIMARY KEY(participant,nonce)
);
CREATE INDEX ingress_nonces_expiry ON ingress_nonces(expires_at);
CREATE TABLE ingress_windows (
 participant text PRIMARY KEY REFERENCES participants(id),
 bucket bigint NOT NULL, requests integer NOT NULL CHECK (requests > 0)
);
-- Allow the runtime to hold a shared lock on participant status during admission without
-- granting it UPDATE privileges on registry or risk limits.
CREATE FUNCTION lock_ipn_participants(a text,b text)
RETURNS TABLE(id text,status text,per_transfer numeric) LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
 SELECT p.id,p.status,p.per_transfer FROM public.participants p
 WHERE p.id IN (a,b) ORDER BY p.id FOR SHARE
$$;
REVOKE ALL ON FUNCTION lock_ipn_participants(text,text) FROM PUBLIC;

-- Durable participant streams. A transactional sequence per recipient prevents
-- gaps on rollback and prevents later events becoming visible ahead of earlier ones.
CREATE TABLE participant_event_cursor (
 recipient text PRIMARY KEY REFERENCES participants(id),
 last_sequence bigint NOT NULL CHECK (last_sequence > 0)
);

CREATE TABLE participant_event (
 recipient text NOT NULL REFERENCES participants(id),
 sequence bigint NOT NULL CHECK (sequence > 0),
 transfer uuid NOT NULL REFERENCES transfers(id),
 kind text NOT NULL CHECK (kind IN ('TRANSFER_RESERVED','INQUIRY_REQUIRED','TRANSFER_SETTLED','TRANSFER_REJECTED')),
 sender text NOT NULL REFERENCES participants(id),
 receiver text NOT NULL REFERENCES participants(id),
 amount numeric(20,4) NOT NULL CHECK (amount > 0),
 emitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (recipient, sequence),
 UNIQUE (recipient, transfer, kind),
 CHECK (recipient IN (sender,receiver))
);

CREATE FUNCTION record_participant_transfer_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  party text;
  event_kind text;
  event_sequence bigint;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.state <> 'AWAITING' THEN
      RAISE EXCEPTION 'new transfer must first await receiver' USING ERRCODE = 'check_violation';
    END IF;
  ELSE
    IF OLD.state = NEW.state THEN RETURN NEW; END IF;
    IF NOT (
      (OLD.state = 'AWAITING' AND NEW.state IN ('PENDING_INQUIRY','SETTLED_FINAL','REJECTED'))
      OR (OLD.state = 'PENDING_INQUIRY' AND NEW.state IN ('SETTLED_FINAL','REJECTED'))
    ) THEN
      RAISE EXCEPTION 'invalid transfer transition' USING ERRCODE = 'check_violation';
    END IF;
  END IF;

  IF NEW.state = 'SETTLED_FINAL' AND NOT EXISTS (
     SELECT 1 FROM public.journal j WHERE j.transfer=NEW.id AND j.debit=NEW.sender
            AND j.credit=NEW.receiver AND j.amount=NEW.amount
  ) THEN
    RAISE EXCEPTION 'settlement is missing a matching journal entry' USING ERRCODE = 'check_violation';
  END IF;

  event_kind := CASE NEW.state
    WHEN 'AWAITING' THEN 'TRANSFER_RESERVED'
    WHEN 'PENDING_INQUIRY' THEN 'INQUIRY_REQUIRED'
    WHEN 'SETTLED_FINAL' THEN 'TRANSFER_SETTLED'
    WHEN 'REJECTED' THEN 'TRANSFER_REJECTED' END;

  FOR party IN SELECT identity FROM unnest(ARRAY[NEW.sender,NEW.receiver]) AS p(identity) ORDER BY identity LOOP
    INSERT INTO public.participant_event_cursor AS c(recipient,last_sequence)
    VALUES (party,1)
    ON CONFLICT (recipient) DO UPDATE SET last_sequence=c.last_sequence+1
    RETURNING last_sequence INTO event_sequence;

    INSERT INTO public.participant_event(recipient,sequence,transfer,kind,sender,receiver,amount)
    VALUES (party,event_sequence,NEW.id,event_kind,NEW.sender,NEW.receiver,NEW.amount);
  END LOOP;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION record_participant_transfer_event() FROM PUBLIC;
CREATE TRIGGER transfer_outbox
 AFTER INSERT OR UPDATE OF state ON transfers
 FOR EACH ROW EXECUTE FUNCTION record_participant_transfer_event();
CREATE TRIGGER event_no_mutation BEFORE UPDATE OR DELETE OR TRUNCATE ON participant_event
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION lock_participant_event_cursors(parties text[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM 1 FROM public.participant_event_cursor c
  WHERE c.recipient = ANY(parties) ORDER BY c.recipient FOR UPDATE;
END;
$$;
REVOKE ALL ON FUNCTION lock_participant_event_cursors(text[]) FROM PUBLIC;
