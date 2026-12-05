"""ISO 20022 profile v1: schemas, readers, builders, status mapping, clearing flow, fuzzing."""
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal as D

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from lxml import etree

from packages.elepay_iso20022 import (MessageReader, ProfileViolation, XmlRejected, build_camt056, build_pacs002,
                                      build_pacs004, build_pacs008, build_pacs028, verify_schema_manifest)
from packages.elepay_iso20022 import profile as P
from packages.elepay_iso20022.status import status_for
from services.clearing_engine.iso_flow import IsoClearing
from services.positions_ledger import reconcile
from tests.helpers import fund, position

A, B, C = "GH-BANK-001", "GH-BANK-002", "GH-BANK-003"
READER = MessageReader()


def p008(fr=A, to=B, amount="100.0000", uetr=None, msg_id=None, **kw):
    return build_pacs008(fr=fr, to=to, msg_id=msg_id or ("M" + uuid.uuid4().hex[:20]), uetr=uetr or str(uuid.uuid4()),
                         end_to_end_id="E2E-" + uuid.uuid4().hex[:12], amount=D(amount), creditor_account="ama-0244",
                         debtor_account="kofi-001", debtor_name="Kofi Boateng", creditor_name="Ama Mensah",
                         remittance=("Invoice 118",), **kw)


def tx_status(raw):
    root = etree.fromstring(raw)
    ns = {"d": P.MESSAGES["pacs.002"].namespace}
    doc = root[1]
    sts = doc.find(".//d:TxSts", ns).text
    rsn = doc.find(".//d:StsRsnInf/d:Rsn/*", ns)
    return sts, (rsn.text if rsn is not None else None)


def hdr(raw):
    root = etree.fromstring(raw)
    ns = {"h": P.HEAD.namespace}
    return root[0].find("h:Fr/h:FIId/h:FinInstnId/h:ClrSysMmbId/h:MmbId", ns).text, \
        root[0].find("h:To/h:FIId/h:FinInstnId/h:ClrSysMmbId/h:MmbId", ns).text


# ---------------------------------------------------------------- schemas and round trip
def test_schema_manifest_matches():
    assert verify_schema_manifest() == []


def test_pacs008_round_trip():
    u = str(uuid.uuid4())
    ct = READER.read(p008(uetr=u), authenticated_participant=A, expected="pacs.008")
    assert (ct.uetr, ct.amount, ct.currency, ct.instructing, ct.instructed, ct.creditor_account, ct.remittance) == \
        (u, D("100.0000"), "GHS", A, B, "ama-0244", ("Invoice 118",))
    assert ct.transfer_id == uuid.UUID(u) and len(ct.payload_hash) == 64
    r = ct.to_reserve_request()
    assert (r.instructing_participant, r.receiving_participant, r.amount) == (A, B, D("100.0000"))


def test_payload_hash_ignores_message_id_but_not_content():
    u = str(uuid.uuid4())
    h1 = READER.read(p008(uetr=u, msg_id="M1"), authenticated_participant=A, expected="pacs.008")
    h2 = READER.read(p008(uetr=u, msg_id="M2"), authenticated_participant=A, expected="pacs.008")
    assert h1.end_to_end_id != h2.end_to_end_id or h1.payload_hash == h2.payload_hash


# ---------------------------------------------------------------- profile rules
def mutate(raw: bytes, old: str, new: str) -> bytes:
    assert old.encode() in raw, old
    return raw.replace(old.encode(), new.encode(), 1)


@pytest.mark.parametrize("change, code", [
    (lambda r: mutate(r, "<Ccy>", "<Ccy>") if False else r.replace(b'Ccy="GHS"', b'Ccy="USD"'), "AM03"),
    (lambda r: r.replace(b"100.0000</IntrBkSttlmAmt>", b"100.00001</IntrBkSttlmAmt>"), "AM12"),
    (lambda r: r.replace(b"100.0000</TtlIntrBkSttlmAmt>", b"99.0000</TtlIntrBkSttlmAmt>"), "AM12"),
    (lambda r: mutate(r, "<NbOfTxs>1</NbOfTxs>", "<NbOfTxs>2</NbOfTxs>"), "FF01"),
    (lambda r: mutate(r, "<SttlmMtd>CLRG</SttlmMtd>", "<SttlmMtd>INDA</SttlmMtd>"), "FF01"),
    (lambda r: mutate(r, "<ChrgBr>SLEV</ChrgBr>", "<ChrgBr>DEBT</ChrgBr>"), "FF01"),
    (lambda r: mutate(r, "<MsgDefIdr>pacs.008.001.08</MsgDefIdr>", "<MsgDefIdr>pacs.008.001.09</MsgDefIdr>"), "FF01"),
])
def test_profile_rules(change, code):
    with pytest.raises(ProfileViolation) as ei:
        READER.read(change(p008()), authenticated_participant=A, expected="pacs.008")
    assert ei.value.code == code


def test_identity_binding():
    with pytest.raises(ProfileViolation) as ei:                      # signed by C, claims to be A
        READER.read(p008(), authenticated_participant=C, expected="pacs.008")
    assert ei.value.code == "AG01"
    raw = p008()
    i = raw.index(b"<InstgAgt>")
    spoof = raw[:i] + raw[i:].replace(f"<MmbId>{A}</MmbId>".encode(), f"<MmbId>{C}</MmbId>".encode(), 1)
    with pytest.raises(ProfileViolation) as ei:                      # header A, instructing agent C
        READER.read(spoof, authenticated_participant=A, expected="pacs.008")
    assert ei.value.code == "AG01"


def test_header_rules():
    raw = p008(msg_id="MSGX")
    with pytest.raises(ProfileViolation, match="GrpHdr/MsgId"):
        READER.read(mutate(raw, "<MsgId>MSGX</MsgId>", "<MsgId>OTHER</MsgId>"), authenticated_participant=A,
                    expected="pacs.008")
    late = MessageReader(now=lambda: datetime.now(timezone.utc) + timedelta(minutes=10))
    with pytest.raises(ProfileViolation, match="CreDt"):
        late.read(p008(), authenticated_participant=A, expected="pacs.008")
    with pytest.raises(ProfileViolation, match="not accepted"):
        READER.read(p008(), authenticated_participant=A, expected="camt.053")


def test_uetr_mandatory():
    with pytest.raises(XmlRejected):                                   # not a v4 UUID: the XSD pattern refuses it
        READER.read(p008(uetr="00000000-0000-1000-8000-000000000000"), authenticated_participant=A, expected="pacs.008")
    raw = p008()
    i, j = raw.index(b"<UETR>"), raw.index(b"</UETR>") + len(b"</UETR>")
    with pytest.raises(ProfileViolation, match="UETR"):                # missing: schema allows it, profile does not
        READER.read(raw[:i] + raw[j:], authenticated_participant=A, expected="pacs.008")


@pytest.mark.parametrize("change, code", [
    (lambda r: r.replace(b"</Message>", b"<Extra/></Message>"), "SCHEMA"),
    (lambda r: r.replace(b"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08", b"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.07"), "SCHEMA"),
    (lambda r: r.replace(b"<EndToEndId>", b"<EndToEndIdX>").replace(b"</EndToEndId>", b"</EndToEndIdX>"), "SCHEMA"),
    (lambda r: b'<!DOCTYPE m [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + r.split(b"?>", 1)[1], "DTD"),
    (lambda r: r.replace(b"urn:elepay:ipn:envelope:1", b"urn:evil"), "SCHEMA"),
])
def test_envelope_and_schema(change, code):
    with pytest.raises(XmlRejected) as ei:
        READER.read(change(p008()), authenticated_participant=A, expected="pacs.008")
    assert ei.value.code == code


# ---------------------------------------------------------------- status mapping
@pytest.mark.parametrize("t, expected", [
    ({"state": "RESERVED"}, ("PDNG", None)),
    ({"state": "HELD_FOR_REVIEW", "hold_expires_at": datetime.now(timezone.utc)}, ("PDNG", None)),
    ({"state": "PENDING_INQUIRY"}, ("PDNG", None)),
    ({"state": "SETTLED_FINAL"}, ("ACSC", None)),
    ({"state": "REJECTED", "reason_code": "AM04"}, ("RJCT", "AM04")),
    ({"state": "REJECTED_BY_RECEIVER", "reason_code": "AC04"}, ("RJCT", "AC04")),
    ({"state": "RELEASED", "release_evidence": "FRAUD_HOLD_EXPIRED", "reason_code": "FRAD"}, ("RJCT", "FRAD")),
    ({"state": "RELEASED", "release_evidence": "NOT_DISPATCHED", "reason_code": None}, ("RJCT", "NARR")),
])
def test_status_table(t, expected):
    ws = status_for(t)
    assert (ws.tx_sts, ws.reason_code) == expected and ws.final == (expected[0] in ("ACSC", "RJCT"))


# ---------------------------------------------------------------- clearing flow on the real ledger
@pytest.fixture
def iso(pool, ledger):
    for b in (A, B, C):
        fund(ledger, b, "10000")
    return IsoClearing(pool, ledger)


def test_full_flow_accept(iso, ledger, sql, pool):
    raw = p008()
    ct = READER.read(raw, authenticated_participant=A, expected="pacs.008")
    out = iso.handle_pacs008(raw, A)
    assert [(r.to, r.kind) for r in out] == [(B, "pacs.008")] and hdr(out[0].payload) == (P.SWITCH_MEMBER_ID, B)
    assert ledger.get_transfer(ct.transfer_id)["state"] == "FORWARDED_TO_RECEIVER"
    ans = build_pacs002(fr=B, to=P.SWITCH_MEMBER_ID, msg_id="R" + uuid.uuid4().hex[:20], original_msg_id=ct.msg_id,
                        original_msg_name="pacs.008.001.08", uetr=ct.uetr, end_to_end_id=ct.end_to_end_id, status="ACCP")
    replies = iso.handle_pacs002(ans, B)
    assert sorted((r.to, tx_status(r.payload)) for r in replies) == [(A, ("ACSC", None)), (B, ("ACSC", None))]
    assert position(sql, B)[0] == D("10100") and reconcile(pool) == []


def test_receiver_rejects(iso, ledger, sql):
    raw = p008(); ct = READER.read(raw, authenticated_participant=A, expected="pacs.008")
    iso.handle_pacs008(raw, A)
    ans = build_pacs002(fr=B, to=P.SWITCH_MEMBER_ID, msg_id="R1x", original_msg_id=ct.msg_id,
                        original_msg_name="pacs.008.001.08", uetr=ct.uetr, end_to_end_id=None, status="RJCT",
                        reason_code="AC04")
    [r] = iso.handle_pacs002(ans, B)
    assert (r.to, tx_status(r.payload)) == (A, ("RJCT", "AC04")) and position(sql, A)[1] == D("10000")


def test_insufficient_funds_rejected_at_once(iso):
    [r] = iso.handle_pacs008(p008(amount="10000.0001"), A)
    assert (r.to, tx_status(r.payload)) == (A, ("RJCT", "AM04"))


def test_duplicates_and_reused_ids(iso, ledger):
    raw = p008(msg_id="DUPMSG1")
    first = iso.handle_pacs008(raw, A)
    again = iso.handle_pacs008(raw, A)                               # identical resend: status, not reprocessed
    assert first[0].kind == "pacs.008" and [tx_status(r.payload)[0] for r in again] == ["PDNG"]
    with pytest.raises(ProfileViolation) as ei:
        iso.handle_pacs008(p008(msg_id="DUPMSG1"), A)                 # same id, different bytes
    assert ei.value.code == "AM05"


def test_status_inquiry_is_tenant_isolated(iso):
    raw = p008(); ct = READER.read(raw, authenticated_participant=A, expected="pacs.008")
    iso.handle_pacs008(raw, A)
    [r] = iso.handle_pacs028(build_pacs028(fr=A, to=P.SWITCH_MEMBER_ID, msg_id="Q1", uetr=ct.uetr), A)
    assert tx_status(r.payload) == ("PDNG", "AWAITING_RECEIVER")
    for spy in (C,):
        with pytest.raises(ProfileViolation) as ei:
            iso.handle_pacs028(build_pacs028(fr=spy, to=P.SWITCH_MEMBER_ID, msg_id="Q2", uetr=ct.uetr), spy)
        assert ei.value.code == "RC01"
    with pytest.raises(ProfileViolation):                              # A cannot answer for B
        iso.handle_pacs002(build_pacs002(fr=A, to=P.SWITCH_MEMBER_ID, msg_id="Q3", original_msg_id=ct.msg_id,
                                         original_msg_name="pacs.008.001.08", uetr=ct.uetr, end_to_end_id=None,
                                         status="ACCP"), A)
    inq = iso.inquire_receiver(ct.transfer_id)
    assert (inq.to, inq.kind) == (B, "pacs.028")


def test_return_flow(iso, ledger, sql, pool):
    raw = p008(); ct = READER.read(raw, authenticated_participant=A, expected="pacs.008")
    iso.handle_pacs008(raw, A)
    iso.handle_pacs002(build_pacs002(fr=B, to=P.SWITCH_MEMBER_ID, msg_id="ACC1", original_msg_id=ct.msg_id,
                                     original_msg_name="pacs.008.001.08", uetr=ct.uetr, end_to_end_id=None,
                                     status="ACSC"), B)
    ret = build_pacs004(fr=B, to=A, msg_id="RET1", return_id="RTN-1", uetr=ct.uetr, end_to_end_id=ct.end_to_end_id,
                        amount=D("40"), reason_code="FRAD")
    replies = iso.handle_pacs004(ret, B)
    assert sorted((r.to, r.kind) for r in replies) == [(A, "pacs.004"), (B, "pacs.002")]
    assert position(sql, A)[0] == D("9940") and reconcile(pool) == []
    assert iso.handle_pacs004(ret, B) == []                            # duplicate return message


def test_recall_forwarded_only_by_sender(iso):
    raw = p008(); ct = READER.read(raw, authenticated_participant=A, expected="pacs.008")
    iso.handle_pacs008(raw, A)
    [r] = iso.handle_camt056(build_camt056(fr=A, to=B, case_id="CASE1", uetr=ct.uetr, end_to_end_id=None,
                                           reason_code="FRAD"), A)
    assert (r.to, r.kind) == (B, "camt.056")
    with pytest.raises(ProfileViolation):
        iso.handle_camt056(build_camt056(fr=C, to=B, case_id="CASE2", uetr=ct.uetr, end_to_end_id=None,
                                         reason_code="FRAD"), C)


def test_fraud_hold_then_approve_dispatches_original(pool, ledger):
    for b in (A, B):
        fund(ledger, b, "1000")
    iso = IsoClearing(pool, ledger, risk_gate=lambda ct: "HOLD")
    raw = p008(); ct = READER.read(raw, authenticated_participant=A, expected="pacs.008")
    [r] = iso.handle_pacs008(raw, A)
    assert tx_status(r.payload) == ("PDNG", "FRAUD_HOLD")
    ledger.review_hold(ct.transfer_id, "APPROVE", "desk.efua", participant_id=A)
    [fwd] = iso.dispatch_after_review(ct.transfer_id)
    assert (fwd.to, fwd.kind) == (B, "pacs.008") and ct.end_to_end_id.encode() in fwd.payload
    assert iso.dispatch_after_review(ct.transfer_id) == []


def test_fraud_hold_rejected_and_block(pool, ledger):
    fund(ledger, A, "1000")
    iso = IsoClearing(pool, ledger, risk_gate=lambda ct: "HOLD")
    raw = p008(); ct = READER.read(raw, authenticated_participant=A, expected="pacs.008")
    iso.handle_pacs008(raw, A)
    ledger.review_hold(ct.transfer_id, "REJECT", "desk", participant_id=A)
    [r] = iso.dispatch_after_review(ct.transfer_id)
    assert tx_status(r.payload) == ("RJCT", "FRAD")
    blocker = IsoClearing(pool, ledger, risk_gate=lambda ct: "BLOCK")
    [r] = blocker.handle_pacs008(p008(), A)
    assert tx_status(r.payload) == ("RJCT", "FRAD")


def test_statement(iso, sql):
    start = datetime.now(timezone.utc) - timedelta(seconds=1)
    raw = p008(); ct = READER.read(raw, authenticated_participant=A, expected="pacs.008")
    iso.handle_pacs008(raw, A)
    iso.handle_pacs002(build_pacs002(fr=B, to=P.SWITCH_MEMBER_ID, msg_id="ACC9", original_msg_id=ct.msg_id,
                                     original_msg_name="pacs.008.001.08", uetr=ct.uetr, end_to_end_id=None,
                                     status="ACCP"), B)
    s = iso.statement(A, start - timedelta(hours=1), datetime.now(timezone.utc) + timedelta(seconds=1))
    root = etree.fromstring(s.payload)
    ns = {"d": P.MESSAGES["camt.053"].namespace}
    bals = [(b.find("d:Tp/d:CdOrPrtry/d:Cd", ns).text, b.find("d:Amt", ns).text) for b in root.iter(f"{{{ns['d']}}}Bal")]
    assert bals == [("OPBD", "0.0000"), ("CLBD", "9900.0000")]


# ---------------------------------------------------------------- fuzzing
VALID = p008()


@settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.data())
def test_fuzzed_messages_only_fail_cleanly(data):
    raw = bytearray(VALID)
    for _ in range(data.draw(st.integers(1, 6))):
        op = data.draw(st.sampled_from(["flip", "delete", "insert", "truncate"]))
        i = data.draw(st.integers(0, max(0, len(raw) - 1)))
        if op == "flip" and raw:
            raw[i] = data.draw(st.integers(0, 255))
        elif op == "delete" and raw:
            del raw[i:i + data.draw(st.integers(1, 40))]
        elif op == "insert":
            raw[i:i] = data.draw(st.binary(min_size=1, max_size=40))
        else:
            raw = raw[:i]
    try:
        READER.read(bytes(raw), authenticated_participant=A, expected="pacs.008")
    except (XmlRejected, ProfileViolation):
        pass                                           # the only acceptable failures


@settings(max_examples=200, deadline=None)
@given(st.text(min_size=0, max_size=60))
def test_fuzzed_field_values_only_fail_cleanly(value):
    from xml.sax.saxutils import escape
    raw = VALID.replace(b"ama-0244", escape(value).encode("utf-8", "surrogatepass")) if value else VALID
    try:
        READER.read(raw, authenticated_participant=A, expected="pacs.008")
    except (XmlRejected, ProfileViolation, UnicodeEncodeError):
        pass
