import os
from datetime import datetime, timedelta, timezone

import pytest

from services.alias_directory import AliasDirectory, AliasError, AliasTaken, InvalidAlias, RateLimited, mask_name, normalize
from services.participant_gateway.resilience import ParticipantRateLimiter

KEYS = {1: os.urandom(32)}


def fresh():
    return datetime.now(timezone.utc) - timedelta(seconds=5)


@pytest.fixture
def ad(pool):
    return AliasDirectory(pool, hmac_keys=KEYS, current_key=1, resolution_period=timedelta(days=7))


def reg(ad, **kw):
    base = dict(participant_id="GH-BANK-001", alias_type="PHONE", alias="0244123456", account_token="acc-1",
                full_name="Kofi Boateng", owner_ref="GHA-123456789-0", otp_verified_at=fresh())
    return ad.register(**{**base, **kw})


@pytest.mark.parametrize("raw", ["0244123456", "+233244123456", "233244123456", "00233 24 412 3456", "(024) 412-3456"])
def test_phone_forms_normalise_identically(raw):
    assert normalize("PHONE", raw) == "+233244123456"


@pytest.mark.parametrize("raw", ["024412345", "0144123456", "+2330244123456", "12345", "+0123456789", "024412345a"])
def test_bad_phones_rejected(raw):
    with pytest.raises(InvalidAlias):
        normalize("PHONE", raw)


def test_email_and_handle_rules():
    assert normalize("EMAIL", " Kofi.B+pay@Example.COM ") == "kofi.b+pay@example.com"
    for bad in ("a@@b.com", "no-at", "a..b@x.com", ".a@x.com", "a@-x.com"):
        with pytest.raises(InvalidAlias):
            normalize("EMAIL", bad)
    assert normalize("HANDLE", "@KofiShop") == "@kofishop"
    for bad in ("@ab", "@elepay", "@e.l.e.p.a.y", "@kofi..shop", "@kоfi", "@_kofi", "@kofi_"):   # 'о' is Cyrillic
        with pytest.raises(InvalidAlias):
            normalize("HANDLE", bad)


def test_masking():
    assert mask_name("Kofi Boateng") == "KOFI B."
    assert mask_name("  ama   serwaa  mensah ") == "AMA M."
    assert mask_name("Kwame") == "KWAME"


def test_register_and_lookup(ad, sql):
    reg(ad)
    r = ad.lookup(participant_id="GH-BANK-002", requester_ref="cust-9", alias_type="PHONE", alias="+233 24 412 3456")
    assert (r.token, r.participant_id, r.masked_name, r.risk_flag) == ("acc-1", "GH-BANK-001", "KOFI B.", False)
    assert ad.lookup(participant_id="GH-BANK-002", requester_ref="cust-9", alias_type="PHONE", alias="0244000000") is None
    # nothing reversible is stored
    stored = sql.execute("SELECT alias_hash, masked_name FROM alias_entries").fetchall()
    assert all("244123456" not in v for row in stored for v in row) and stored[0][1] == "KOFI B."


def test_registration_rules(ad):
    with pytest.raises(AliasError):
        reg(ad, otp_verified_at=None)
    with pytest.raises(AliasError):
        reg(ad, otp_verified_at=datetime.now(timezone.utc) - timedelta(minutes=16))
    with pytest.raises(AliasError):
        reg(ad, alias_type="HANDLE", alias="@kofishop")                    # personal account
    reg(ad, alias_type="HANDLE", alias="@kofishop", account_type="MERCHANT", kyb_verified=True, account_token="m-1",
        otp_verified_at=None)
    reg(ad)
    with pytest.raises(AliasTaken):
        reg(ad, participant_id="GH-BANK-002", account_token="other")      # held elsewhere -> claim
    for i in range(4):
        reg(ad, alias=f"02441234{60 + i}")
    with pytest.raises(AliasError, match="at most 5"):
        reg(ad, alias="0244123470")


def test_same_owner_same_participant_can_repoint(ad):
    reg(ad)
    reg(ad, account_token="acc-2")
    r = ad.lookup(participant_id="GH-BANK-002", requester_ref="c", alias_type="PHONE", alias="0244123456")
    assert r.token == "acc-2"


def test_anti_harvesting_limits(pool):
    ad = AliasDirectory(pool, hmac_keys=KEYS, current_key=1, per_requester_daily=5,
                        limiter=ParticipantRateLimiter({"alias_lookup": (0.001, 8)}))
    for i in range(5):
        ad.lookup(participant_id="GH-BANK-002", requester_ref="scraper", alias_type="PHONE", alias=f"02440000{10 + i}")
    with pytest.raises(RateLimited, match="daily"):
        ad.lookup(participant_id="GH-BANK-002", requester_ref="scraper", alias_type="PHONE", alias="0244000020")
    for i in range(2):
        ad.lookup(participant_id="GH-BANK-002", requester_ref=f"other{i}", alias_type="PHONE", alias="0244000030")
    with pytest.raises(RateLimited, match="participant"):
        ad.lookup(participant_id="GH-BANK-002", requester_ref="other9", alias_type="PHONE", alias="0244000030")
    ad.lookup(participant_id="GH-BANK-003", requester_ref="x", alias_type="PHONE", alias="0244000030")  # others fine


def test_fraud_mark_sets_risk_flag_and_propagates(ad, sql):
    reg(ad)
    ad.mark_fraud(marked_by="GH-BANK-003", participant_id="GH-BANK-001", account_token="acc-1", reason_code="SCAM")
    assert ad.lookup(participant_id="GH-BANK-002", requester_ref="c", alias_type="PHONE", alias="0244123456").risk_flag
    n = sql.execute("SELECT count(DISTINCT destination) FROM outbox WHERE event_type='FRAUD_MARK'").fetchone()[0]
    assert n >= 4


def test_portability_confirmed(ad):
    reg(ad)
    c = ad.open_claim(claimer_participant="GH-BANK-002", alias_type="PHONE", alias="0244123456",
                      account_token="b2-acc", full_name="Kofi Boateng", owner_ref="gha-123456789-0",
                      otp_verified_at=fresh())
    assert c["claim_type"] == "PORTABILITY"
    with pytest.raises(AliasError, match="open claim"):
        ad.open_claim(claimer_participant="GH-BANK-003", alias_type="PHONE", alias="0244123456",
                      account_token="x", full_name="Someone Else", owner_ref="OTHER", otp_verified_at=fresh())
    with pytest.raises(AliasError):
        ad.donor_confirm(c["claim_id"], "GH-BANK-003")
    ad.donor_confirm(c["claim_id"], "GH-BANK-001")
    r = ad.lookup(participant_id="GH-BANK-003", requester_ref="c", alias_type="PHONE", alias="0244123456")
    assert (r.participant_id, r.token) == ("GH-BANK-002", "b2-acc")


def test_unconfirmed_portability_cancels_but_unanswered_ownership_completes(pool):
    ad = AliasDirectory(pool, hmac_keys=KEYS, current_key=1, resolution_period=timedelta(0))
    reg(ad)
    reg(ad, alias="0244999999", account_token="acc-9", owner_ref="OLD-OWNER")
    port = ad.open_claim(claimer_participant="GH-BANK-002", alias_type="PHONE", alias="0244123456",
                         account_token="b2", full_name="Kofi Boateng", owner_ref="GHA-123456789-0",
                         otp_verified_at=fresh())
    own = ad.open_claim(claimer_participant="GH-BANK-003", alias_type="PHONE", alias="0244999999",
                        account_token="b3", full_name="Esi Owusu", owner_ref="NEW-OWNER", otp_verified_at=fresh())
    assert (port["claim_type"], own["claim_type"]) == ("PORTABILITY", "OWNERSHIP")
    assert ad.process_deadlines() == {"completed": 1, "cancelled": 1}
    look = lambda a: ad.lookup(participant_id="GH-BANK-002", requester_ref="c", alias_type="PHONE", alias=a)
    assert look("0244123456").participant_id == "GH-BANK-001"
    assert (look("0244999999").participant_id, look("0244999999").masked_name) == ("GH-BANK-003", "ESI O.")


def test_holder_keeps_alias_only_with_fresh_otp(ad):
    reg(ad)
    c = ad.open_claim(claimer_participant="GH-BANK-002", alias_type="PHONE", alias="0244123456", account_token="x",
                      full_name="Yaw Mensah", owner_ref="SOMEONE-ELSE", otp_verified_at=fresh())
    with pytest.raises(AliasError):
        ad.donor_keep(c["claim_id"], "GH-BANK-001", otp_verified_at=None)
    ad.donor_keep(c["claim_id"], "GH-BANK-001", otp_verified_at=fresh())
    assert ad.lookup(participant_id="GH-BANK-002", requester_ref="c", alias_type="PHONE",
                     alias="0244123456").participant_id == "GH-BANK-001"


def test_key_rotation_keeps_old_aliases_resolvable(pool):
    old = AliasDirectory(pool, hmac_keys={1: KEYS[1]}, current_key=1)
    reg(old)
    new = AliasDirectory(pool, hmac_keys={1: KEYS[1], 2: os.urandom(32)}, current_key=2)
    assert new.lookup(participant_id="GH-BANK-002", requester_ref="c", alias_type="PHONE",
                      alias="0244123456").token == "acc-1"


def test_owner_still_recognised_after_key_rotation(pool):
    k1 = os.urandom(32)
    reg(AliasDirectory(pool, hmac_keys={1: k1}, current_key=1))
    new = AliasDirectory(pool, hmac_keys={1: k1, 2: os.urandom(32)}, current_key=2)
    reg(new, account_token="acc-2")                                   # same owner may re-point
    c = new.open_claim(claimer_participant="GH-BANK-002", alias_type="PHONE", alias="0244123456",
                       account_token="b2", full_name="Kofi Boateng", owner_ref="GHA-123456789-0",
                       otp_verified_at=fresh())
    assert c["claim_type"] == "PORTABILITY"
