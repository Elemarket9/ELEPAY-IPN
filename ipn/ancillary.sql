-- Additive PostgreSQL schema for the development directory and Request to Pay.
-- Apply after the switch establishes participants(id). Schema privileges must
-- be set by deployment; do not let a participant connect as an SQL role.
CREATE TABLE ipn_alias (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    kind text NOT NULL CHECK (kind IN ('phone', 'email', 'handle')),
    owner_participant text NOT NULL REFERENCES participants(id),
    owner_account text NOT NULL,
    masked_name text NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE ipn_attestation_nonce (
    nonce uuid PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
CREATE INDEX ipn_attestation_nonce_expiry ON ipn_attestation_nonce(expires_at);

CREATE TABLE ipn_alias_lookup (
    requester_participant text NOT NULL REFERENCES participants(id),
    time_bucket bigint NOT NULL,
    requests integer NOT NULL CHECK (requests > 0),
    PRIMARY KEY (requester_participant, time_bucket)
);
CREATE INDEX ipn_alias_lookup_bucket ON ipn_alias_lookup(time_bucket);

CREATE TABLE ipn_alias_route (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    alias_digest bytea NOT NULL REFERENCES ipn_alias(digest),
    alias_revision bigint NOT NULL,
    requester_participant text NOT NULL REFERENCES participants(id),
    requester_account text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX ipn_alias_route_expiry ON ipn_alias_route(expires_at);

CREATE TABLE ipn_alias_port (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    alias_digest bytea NOT NULL REFERENCES ipn_alias(digest),
    alias_revision bigint NOT NULL,
    source_participant text NOT NULL REFERENCES participants(id),
    source_account text NOT NULL,
    destination_participant text NOT NULL REFERENCES participants(id),
    destination_account text NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);
CREATE INDEX ipn_alias_port_expiry ON ipn_alias_port(expires_at);

CREATE TABLE ipn_verified_merchant (
    participant text NOT NULL REFERENCES participants(id),
    account text NOT NULL,
    approved_at timestamptz NOT NULL,
    revoked_at timestamptz CHECK (revoked_at IS NULL OR revoked_at >= approved_at),
    PRIMARY KEY (participant, account)
);

CREATE TABLE ipn_payment_request (
    reference uuid PRIMARY KEY,
    merchant_participant text NOT NULL,
    merchant_account text NOT NULL,
    payer_participant text NOT NULL REFERENCES participants(id),
    payer_account text NOT NULL,
    idempotency_key text NOT NULL,
    amount numeric(20,4) NOT NULL CHECK (amount > 0),
    currency text NOT NULL CHECK (currency = 'GHS'),
    state text NOT NULL CHECK (state IN ('PENDING', 'ACCEPTED', 'DECLINED', 'EXPIRED')),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decided_at timestamptz,
    UNIQUE (merchant_participant, merchant_account, idempotency_key),
    FOREIGN KEY (merchant_participant, merchant_account)
        REFERENCES ipn_verified_merchant(participant, account),
    CHECK ((state = 'PENDING') = (decided_at IS NULL))
);

CREATE TABLE ipn_risk_window (
    participant text NOT NULL REFERENCES participants(id),
    minute_bucket bigint NOT NULL,
    failed_signature_count integer NOT NULL CHECK (failed_signature_count > 0),
    PRIMARY KEY (participant, minute_bucket)
);
CREATE INDEX ipn_risk_window_bucket ON ipn_risk_window(minute_bucket);

CREATE TABLE ipn_risk_event (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant text NOT NULL REFERENCES participants(id),
    event text NOT NULL CHECK (event IN ('SIGNATURE_FAILURE_QUARANTINE')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- App may keep KYB authorization locked during a decision without being able
-- to self-enrol any merchant. Provisioning is an owner/governance task.
CREATE FUNCTION lock_ipn_verified_merchant(p_participant text,p_account text)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
 SELECT EXISTS (
    SELECT 1 FROM public.ipn_verified_merchant
    WHERE participant=p_participant AND account=p_account AND revoked_at IS NULL
    FOR SHARE
 )
$$;
REVOKE ALL ON FUNCTION lock_ipn_verified_merchant(text,text) FROM PUBLIC;

-- A narrowly scoped one-way mutation, called only for invalid signatures
-- attributed to an already authenticated mTLS participant by the gateway.
-- Do not grant it to participant DB users or any SQL-facing interface.
CREATE FUNCTION ipn_record_bad_signature(p_participant text,p_limit integer)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    current_status text;
    current_bucket bigint;
    failures integer;
BEGIN
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 100000 THEN
        RAISE EXCEPTION 'Invalid risk limit';
    END IF;
    SELECT status INTO current_status FROM public.participants WHERE id=p_participant FOR UPDATE;
    IF NOT FOUND OR current_status <> 'ACTIVE' THEN
        RETURN false;
    END IF;
    current_bucket := floor(extract(epoch FROM clock_timestamp()) / 60);
    INSERT INTO public.ipn_risk_window(participant,minute_bucket,failed_signature_count)
    VALUES (p_participant,current_bucket,1)
    ON CONFLICT (participant,minute_bucket) DO UPDATE
    SET failed_signature_count=public.ipn_risk_window.failed_signature_count+1
    RETURNING failed_signature_count INTO failures;
    IF failures <= p_limit THEN
        RETURN false;
    END IF;
    UPDATE public.participants SET status='QUARANTINED' WHERE id=p_participant AND status='ACTIVE';
    INSERT INTO public.ipn_risk_event(participant,event) VALUES (p_participant,'SIGNATURE_FAILURE_QUARANTINE');
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION ipn_record_bad_signature(text,integer) FROM PUBLIC;
