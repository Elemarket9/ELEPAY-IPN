"""Read and write the IPN profile v1 messages.

Reading (participant -> switch): hardened parse -> IPN envelope -> AppHdr and Document each
validated against their pinned XSD -> header bound to the authenticated participant -> per
message business rules -> a typed model. Any failure raises XmlRejected (format) or
ProfileViolation (rules), each with an ISO 20022 reason code usable in a pacs.002 rejection.

Writing (switch -> participant): builders produce envelopes that are validated against the
same XSDs before they are returned, so the switch can never emit an invalid message.
"""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Callable, Optional

from lxml import etree
from lxml.builder import ElementMaker

from . import profile as P
from .secure import DEFAULT_MAX_BYTES, XmlRejected, secure_parse


class ProfileViolation(ValueError):
    """Valid XML and schema, but breaks the IPN profile. `code` is an ISO ExternalStatusReason."""

    def __init__(self, code: str, field_name: str, detail: str = ""):
        super().__init__(f"{code} {field_name}: {detail}" if detail else f"{code} {field_name}")
        self.code, self.field = code, field_name


# ---------------------------------------------------------------- models
@dataclass(frozen=True)
class Header:
    fr: str
    to: str
    biz_msg_idr: str
    msg_def: str
    cre_dt: datetime


@dataclass(frozen=True)
class CreditTransfer:
    header: Header
    msg_id: str
    uetr: str
    end_to_end_id: str
    tx_id: Optional[str]
    amount: Decimal
    currency: str
    instructing: str
    instructed: str
    debtor_name: Optional[str]
    debtor_account: Optional[str]
    creditor_name: Optional[str]
    creditor_account: str
    remittance: tuple[str, ...]
    payload_hash: str
    document: etree._Element = field(compare=False, repr=False)

    @property
    def transfer_id(self) -> uuid.UUID:
        return uuid.UUID(self.uetr)

    def to_reserve_request(self):
        from services.positions_ledger import ReserveRequest
        return ReserveRequest(transfer_id=self.transfer_id, end_to_end_id=self.end_to_end_id,
                              instructing_participant=self.instructing, receiving_participant=self.instructed,
                              amount=self.amount, payload_hash=self.payload_hash, currency=self.currency)


@dataclass(frozen=True)
class StatusReport:
    header: Header
    original_msg_id: str
    original_uetr: str
    original_end_to_end_id: Optional[str]
    status: str                    # ACCP | ACSP | ACSC | RJCT | PDNG
    reason_code: Optional[str]


@dataclass(frozen=True)
class StatusRequest:
    header: Header
    original_uetr: Optional[str]
    original_end_to_end_id: Optional[str]


@dataclass(frozen=True)
class PaymentReturn:
    header: Header
    return_id: str
    original_uetr: str
    original_end_to_end_id: Optional[str]
    amount: Decimal
    currency: str
    reason_code: str
    document: etree._Element = field(compare=False, repr=False)


@dataclass(frozen=True)
class CancellationRequest:
    header: Header
    case_id: str
    original_uetr: str
    original_end_to_end_id: Optional[str]
    reason_code: str
    document: etree._Element = field(compare=False, repr=False)


# ---------------------------------------------------------------- helpers
def _ns(kind: str) -> dict:
    t = P.MESSAGES[kind] if kind != "head" else P.HEAD
    return {"d": t.namespace}


def _text(el, path: str, ns: dict) -> Optional[str]:
    found = el.find(path, ns)
    return found.text.strip() if found is not None and found.text is not None else None


def _req(el, path: str, ns: dict, code: str = "FF01") -> str:
    v = _text(el, path, ns)
    if not v:
        raise ProfileViolation(code, path, "required by the IPN profile")
    return v


def _member(el, path: str, ns: dict, field_name: str) -> str:
    agent = el.find(path, ns)
    if agent is None:
        raise ProfileViolation("RC01", field_name, "agent missing")
    sysid = _text(agent, "d:FinInstnId/d:ClrSysMmbId/d:ClrSysId/d:Prtry", ns)
    mmb = _text(agent, "d:FinInstnId/d:ClrSysMmbId/d:MmbId", ns)
    if sysid != P.CLEARING_SYSTEM or not mmb or not P.MEMBER_ID.match(mmb):
        raise ProfileViolation("RC01", field_name, f"member id under clearing system {P.CLEARING_SYSTEM} required")
    return mmb


def _amount(el, path: str, ns: dict, field_name: str) -> tuple[Decimal, str]:
    node = el.find(path, ns)
    if node is None:
        raise ProfileViolation("AM12", field_name, "amount missing")
    try:
        value = Decimal(node.text.strip())
    except (InvalidOperation, AttributeError):
        raise ProfileViolation("AM12", field_name, "not a decimal") from None
    ccy = node.get("Ccy")
    if ccy != P.CURRENCY:
        raise ProfileViolation("AM03", field_name, f"only {P.CURRENCY} is accepted")
    if not P.amount_ok(value):
        raise ProfileViolation("AM12", field_name, "positive, at most 4 decimal places")
    return value.quantize(Decimal("0.0001")), ccy


def _uetr(value: Optional[str], field_name: str) -> str:
    if not value or not P.UETR.match(value):
        raise ProfileViolation("FF01", field_name, "a lowercase UUIDv4 UETR is mandatory")
    return value


def _ts(value: str, field_name: str) -> datetime:
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ProfileViolation("FF01", field_name, "bad timestamp") from None
    if t.tzinfo is None:
        raise ProfileViolation("FF01", field_name, "timestamps must carry a UTC offset")
    return t.astimezone(timezone.utc)


def _validate(element: etree._Element, xsd: str) -> None:
    sch = P.schema(xsd)
    doc = etree.ElementTree(copy.deepcopy(element))
    if not sch.validate(doc):
        err = sch.error_log.last_error
        raise XmlRejected("SCHEMA", f"{xsd} line {err.line}: {err.type_name}" if err else xsd)


def business_hash(fields: dict) -> str:
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


# ---------------------------------------------------------------- reader
class MessageReader:
    def __init__(self, *, now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 max_bytes: int = DEFAULT_MAX_BYTES):
        self._now, self._max = now, max_bytes

    def read(self, raw: bytes, *, authenticated_participant: str, expected: str):
        mt = P.MESSAGES[expected]
        if not mt.inbound:
            raise ProfileViolation("FF01", "MsgDefIdr", f"{mt.name} is not accepted from participants")
        root = secure_parse(raw, self._max)
        if root.tag != f"{{{P.ENVELOPE_NS}}}Message":
            raise XmlRejected("SCHEMA", "not an IPN envelope")
        if (root.text or "").strip() or any((c.tail or "").strip() for c in root):
            raise XmlRejected("SCHEMA", "unexpected text in envelope")
        parts = [c for c in root if isinstance(c.tag, str)]
        if len(parts) != 2 or len(root) != 2:
            raise XmlRejected("SCHEMA", "envelope must hold exactly AppHdr then Document")
        hdr_el, doc_el = parts
        if hdr_el.tag != f"{{{P.HEAD.namespace}}}AppHdr" or doc_el.tag != f"{{{mt.namespace}}}Document":
            raise XmlRejected("SCHEMA", f"expected head.001.001.02 AppHdr and {mt.name} Document")
        _validate(hdr_el, P.HEAD.xsd)
        _validate(doc_el, mt.xsd)
        header = self._header(hdr_el, authenticated_participant, mt)
        body = doc_el.find(f"d:{mt.root}", _ns(expected))
        return getattr(self, "_" + expected.replace(".", ""))(header, body, doc_el)

    def _header(self, el, participant: str, mt: P.MessageType) -> Header:
        ns = _ns("head")
        fr = _member(el, "d:Fr/d:FIId", ns, "AppHdr/Fr")
        to = _member(el, "d:To/d:FIId", ns, "AppHdr/To")
        if fr != participant:
            raise ProfileViolation("AG01", "AppHdr/Fr", "sender does not match the authenticated participant")
        if to != P.SWITCH_MEMBER_ID:
            raise ProfileViolation("RC01", "AppHdr/To", f"messages are addressed to {P.SWITCH_MEMBER_ID}")
        msg_def = _req(el, "d:MsgDefIdr", ns)
        if msg_def != mt.name:
            raise ProfileViolation("FF01", "AppHdr/MsgDefIdr", f"expected {mt.name}")
        biz = _req(el, "d:BizMsgIdr", ns)
        if not P.MAX35.match(biz):
            raise ProfileViolation("FF01", "AppHdr/BizMsgIdr", "printable, 1-35 characters")
        cre = _ts(_req(el, "d:CreDt", ns), "AppHdr/CreDt")
        if abs((self._now() - cre).total_seconds()) > P.MAX_CLOCK_SKEW_S:
            raise ProfileViolation("FF01", "AppHdr/CreDt", "message creation time outside the allowed window")
        return Header(fr, to, biz, msg_def, cre)

    # -- pacs.008
    def _pacs008(self, h: Header, body, doc) -> CreditTransfer:
        ns = _ns("pacs.008")
        msg_id = _req(body, "d:GrpHdr/d:MsgId", ns)
        if msg_id != h.biz_msg_idr:
            raise ProfileViolation("FF01", "GrpHdr/MsgId", "must equal AppHdr/BizMsgIdr")
        if _text(body, "d:GrpHdr/d:NbOfTxs", ns) != "1" or len(body.findall("d:CdtTrfTxInf", ns)) != 1:
            raise ProfileViolation("FF01", "GrpHdr/NbOfTxs", "instant payments carry exactly one transaction")
        if _text(body, "d:GrpHdr/d:SttlmInf/d:SttlmMtd", ns) != P.SETTLEMENT_METHOD:
            raise ProfileViolation("FF01", "GrpHdr/SttlmInf/SttlmMtd", f"must be {P.SETTLEMENT_METHOD}")
        tx = body.find("d:CdtTrfTxInf", ns)
        amount, ccy = _amount(tx, "d:IntrBkSttlmAmt", ns, "CdtTrfTxInf/IntrBkSttlmAmt")
        if body.find("d:GrpHdr/d:TtlIntrBkSttlmAmt", ns) is not None:
            total, _ = _amount(body, "d:GrpHdr/d:TtlIntrBkSttlmAmt", ns, "GrpHdr/TtlIntrBkSttlmAmt")
            if total != amount:
                raise ProfileViolation("AM12", "GrpHdr/TtlIntrBkSttlmAmt", "must equal the transaction amount")
        if _text(tx, "d:ChrgBr", ns) != P.CHARGE_BEARER:
            raise ProfileViolation("FF01", "CdtTrfTxInf/ChrgBr", f"must be {P.CHARGE_BEARER}")
        uetr = _uetr(_text(tx, "d:PmtId/d:UETR", ns), "CdtTrfTxInf/PmtId/UETR")
        e2e = _req(tx, "d:PmtId/d:EndToEndId", ns)
        # Agents may sit on the transaction or on the group header; the transaction wins.
        def agent(name: str) -> str:
            scope = tx if tx.find(f"d:{name}", ns) is not None else body.find("d:GrpHdr", ns)
            return _member(scope, f"d:{name}", ns, name)
        instructing, instructed = agent("InstgAgt"), agent("InstdAgt")
        if instructing != h.fr:
            raise ProfileViolation("AG01", "InstgAgt", "instructing agent must be the authenticated sender")
        if _member(tx, "d:DbtrAgt", ns, "DbtrAgt") != instructing:
            raise ProfileViolation("RC01", "DbtrAgt", "debtor agent must be the instructing participant")
        if _member(tx, "d:CdtrAgt", ns, "CdtrAgt") != instructed:
            raise ProfileViolation("RC01", "CdtrAgt", "creditor agent must be the instructed participant")
        if instructed in (instructing, P.SWITCH_MEMBER_ID):
            raise ProfileViolation("RC01", "InstdAgt", "instructed agent must be another participant")
        creditor_account = _req(tx, "d:CdtrAcct/d:Id/d:Othr/d:Id", ns, "AC01")
        debtor_account = _text(tx, "d:DbtrAcct/d:Id/d:Othr/d:Id", ns)
        remittance = tuple(e.text.strip() for e in tx.findall("d:RmtInf/d:Ustrd", ns) if e.text)
        fields = {"uetr": uetr, "e2e": e2e, "amount": str(amount), "ccy": ccy, "from": instructing,
                  "to": instructed, "dbtr_acct": debtor_account, "cdtr_acct": creditor_account,
                  "rmt": list(remittance)}
        return CreditTransfer(h, msg_id, uetr, e2e, _text(tx, "d:PmtId/d:TxId", ns), amount, ccy, instructing,
                              instructed, _text(tx, "d:Dbtr/d:Nm", ns), debtor_account, _text(tx, "d:Cdtr/d:Nm", ns),
                              creditor_account, remittance, business_hash(fields), doc)

    # -- pacs.002 (receiver's answer)
    def _pacs002(self, h: Header, body, doc) -> StatusReport:
        ns = _ns("pacs.002")
        txs = body.findall("d:TxInfAndSts", ns)
        if len(txs) != 1:
            raise ProfileViolation("FF01", "TxInfAndSts", "exactly one transaction status")
        tx = txs[0]
        status = _req(tx, "d:TxSts", ns)
        if status not in ("ACCP", "ACSP", "ACSC", "RJCT", "PDNG"):
            raise ProfileViolation("FF01", "TxSts", "unsupported status")
        reason = _text(tx, "d:StsRsnInf/d:Rsn/d:Cd", ns)
        if status == "RJCT" and not reason:
            raise ProfileViolation("FF01", "StsRsnInf/Rsn/Cd", "a rejection needs an ISO reason code")
        orig_msg = _text(tx, "d:OrgnlGrpInf/d:OrgnlMsgId", ns) or _req(body, "d:OrgnlGrpInfAndSts/d:OrgnlMsgId", ns)
        return StatusReport(h, orig_msg, _uetr(_text(tx, "d:OrgnlUETR", ns), "OrgnlUETR"),
                            _text(tx, "d:OrgnlEndToEndId", ns), status, reason)

    # -- pacs.028 (status inquiry)
    def _pacs028(self, h: Header, body, doc) -> StatusRequest:
        ns = _ns("pacs.028")
        txs = body.findall("d:TxInf", ns)
        if len(txs) != 1:
            raise ProfileViolation("FF01", "TxInf", "exactly one transaction per inquiry")
        uetr = _text(txs[0], "d:OrgnlUETR", ns)
        e2e = _text(txs[0], "d:OrgnlEndToEndId", ns)
        if not uetr and not e2e:
            raise ProfileViolation("FF01", "TxInf", "OrgnlUETR or OrgnlEndToEndId required")
        return StatusRequest(h, _uetr(uetr, "OrgnlUETR") if uetr else None, e2e)

    # -- pacs.004 (return)
    def _pacs004(self, h: Header, body, doc) -> PaymentReturn:
        ns = _ns("pacs.004")
        if _text(body, "d:GrpHdr/d:NbOfTxs", ns) != "1" or len(body.findall("d:TxInf", ns)) != 1:
            raise ProfileViolation("FF01", "GrpHdr/NbOfTxs", "exactly one return")
        if _text(body, "d:GrpHdr/d:SttlmInf/d:SttlmMtd", ns) != P.SETTLEMENT_METHOD:
            raise ProfileViolation("FF01", "GrpHdr/SttlmInf/SttlmMtd", f"must be {P.SETTLEMENT_METHOD}")
        tx = body.find("d:TxInf", ns)
        amount, ccy = _amount(tx, "d:RtrdIntrBkSttlmAmt", ns, "TxInf/RtrdIntrBkSttlmAmt")
        return PaymentReturn(h, _req(tx, "d:RtrId", ns), _uetr(_text(tx, "d:OrgnlUETR", ns), "OrgnlUETR"),
                             _text(tx, "d:OrgnlEndToEndId", ns), amount, ccy,
                             _req(tx, "d:RtrRsnInf/d:Rsn/d:Cd", ns), doc)

    # -- camt.056 (recall / cancellation request)
    def _camt056(self, h: Header, body, doc) -> CancellationRequest:
        ns = _ns("camt.056")
        if _member(body, "d:Assgnmt/d:Assgnr/d:Agt", ns, "Assgnmt/Assgnr") != h.fr:
            raise ProfileViolation("AG01", "Assgnmt/Assgnr", "assigner must be the authenticated sender")
        txs = body.findall("d:Undrlyg/d:TxInf", ns)
        if len(txs) != 1:
            raise ProfileViolation("FF01", "Undrlyg/TxInf", "exactly one transaction per recall")
        tx = txs[0]
        return CancellationRequest(h, _req(body, "d:Assgnmt/d:Id", ns), _uetr(_text(tx, "d:OrgnlUETR", ns), "OrgnlUETR"),
                                   _text(tx, "d:OrgnlEndToEndId", ns), _req(tx, "d:CxlRsnInf/d:Rsn/d:Cd", ns), doc)


# ---------------------------------------------------------------- builders
def _iso_ts(t: Optional[datetime] = None) -> str:
    return (t or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _amt(v: Decimal) -> str:
    return format(Decimal(v).quantize(Decimal("0.0001")), "f")


def _agent(E, member: str):
    return E.FinInstnId(E.ClrSysMmbId(E.ClrSysId(E.Prtry(P.CLEARING_SYSTEM)), E.MmbId(member)))


def app_hdr(*, fr: str, to: str, biz_msg_idr: str, msg_def: str, related: Optional[Header] = None,
            cre_dt: Optional[datetime] = None) -> etree._Element:
    E = ElementMaker(namespace=P.HEAD.namespace, nsmap={None: P.HEAD.namespace})
    parts = [E.Fr(E.FIId(_agent(E, fr))), E.To(E.FIId(_agent(E, to))), E.BizMsgIdr(biz_msg_idr),
             E.MsgDefIdr(msg_def), E.BizSvc(P.PROFILE_ID), E.CreDt(_iso_ts(cre_dt))]
    if related is not None:
        parts.append(E.Rltd(E.Fr(E.FIId(_agent(E, related.fr))), E.To(E.FIId(_agent(E, related.to))),
                            E.BizMsgIdr(related.biz_msg_idr), E.MsgDefIdr(related.msg_def),
                            E.CreDt(_iso_ts(related.cre_dt))))
    return E.AppHdr(*parts)


def envelope(hdr: etree._Element, document: etree._Element, kind: str) -> bytes:
    """Wrap and validate. Never returns a message that fails its schema."""
    _validate(hdr, P.HEAD.xsd)
    _validate(document, P.MESSAGES[kind].xsd)
    root = etree.Element(f"{{{P.ENVELOPE_NS}}}Message", nsmap={None: P.ENVELOPE_NS})
    root.append(copy.deepcopy(hdr))
    root.append(copy.deepcopy(document))
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def _doc(kind: str):
    ns = P.MESSAGES[kind].namespace
    return ElementMaker(namespace=ns, nsmap={None: ns})


def build_pacs008(*, fr: str, to: str, msg_id: str, uetr: str, end_to_end_id: str, amount: Decimal,
                  creditor_account: str, debtor_account: Optional[str] = None, debtor_name: str = "NOT PROVIDED",
                  creditor_name: str = "NOT PROVIDED", remittance: tuple[str, ...] = (),
                  cre_dt: Optional[datetime] = None) -> bytes:
    """Participant-side builder (SDK and tests): fr pays to's customer."""
    E = _doc("pacs.008")
    tx = [E.PmtId(E.EndToEndId(end_to_end_id), E.UETR(uetr)),
          E.IntrBkSttlmAmt(_amt(amount), Ccy=P.CURRENCY), E.ChrgBr(P.CHARGE_BEARER),
          E.InstgAgt(_agent(E, fr)), E.InstdAgt(_agent(E, to)), E.Dbtr(E.Nm(debtor_name[:140]))]
    if debtor_account:
        tx.append(E.DbtrAcct(E.Id(E.Othr(E.Id(debtor_account)))))
    tx += [E.DbtrAgt(_agent(E, fr)), E.CdtrAgt(_agent(E, to)), E.Cdtr(E.Nm(creditor_name[:140])),
           E.CdtrAcct(E.Id(E.Othr(E.Id(creditor_account))))]
    if remittance:
        tx.append(E.RmtInf(*[E.Ustrd(r[:140]) for r in remittance]))
    doc = E.Document(E.FIToFICstmrCdtTrf(
        E.GrpHdr(E.MsgId(msg_id), E.CreDtTm(_iso_ts(cre_dt)), E.NbOfTxs("1"),
                 E.TtlIntrBkSttlmAmt(_amt(amount), Ccy=P.CURRENCY), E.SttlmInf(E.SttlmMtd(P.SETTLEMENT_METHOD))),
        E.CdtTrfTxInf(*tx)))
    return envelope(app_hdr(fr=fr, to=P.SWITCH_MEMBER_ID, biz_msg_idr=msg_id, msg_def=P.MESSAGES["pacs.008"].name,
                            cre_dt=cre_dt), doc, "pacs.008")


def forward(*, kind: str, document: etree._Element, to: str, biz_msg_idr: str, related: Header) -> bytes:
    """Switch -> participant: the original Document unchanged, under a new switch AppHdr that
    references the original header (pacs.008 to the receiver, pacs.004 / camt.056 onward)."""
    return envelope(app_hdr(fr=P.SWITCH_MEMBER_ID, to=to, biz_msg_idr=biz_msg_idr, msg_def=P.MESSAGES[kind].name,
                            related=related), document, kind)


def build_pacs002(*, to: str, msg_id: str, original_msg_id: str, original_msg_name: str, uetr: str,
                  end_to_end_id: Optional[str], status: str, reason_code: Optional[str] = None,
                  proprietary_reason: Optional[str] = None, additional_info: Optional[str] = None,
                  fr: str = P.SWITCH_MEMBER_ID) -> bytes:
    E = _doc("pacs.002")
    tx = [E.OrgnlGrpInf(E.OrgnlMsgId(original_msg_id), E.OrgnlMsgNmId(original_msg_name))]
    if end_to_end_id:
        tx.append(E.OrgnlEndToEndId(end_to_end_id))
    tx += [E.OrgnlUETR(uetr), E.TxSts(status)]
    if reason_code or proprietary_reason or additional_info:
        rsn = []
        if reason_code or proprietary_reason:
            rsn.append(E.Rsn(E.Cd(reason_code)) if reason_code else E.Rsn(E.Prtry(proprietary_reason[:35])))
        if additional_info:
            rsn.append(E.AddtlInf(additional_info[:105]))
        tx.append(E.StsRsnInf(*rsn))
    doc = E.Document(E.FIToFIPmtStsRpt(
        E.GrpHdr(E.MsgId(msg_id), E.CreDtTm(_iso_ts()), E.InstgAgt(_agent(E, fr)), E.InstdAgt(_agent(E, to))),
        E.TxInfAndSts(*tx)))
    return envelope(app_hdr(fr=fr, to=to if fr == P.SWITCH_MEMBER_ID else P.SWITCH_MEMBER_ID, biz_msg_idr=msg_id,
                            msg_def=P.MESSAGES["pacs.002"].name), doc, "pacs.002")


def build_pacs028(*, fr: str, to: str, msg_id: str, uetr: str, end_to_end_id: Optional[str] = None) -> bytes:
    E = _doc("pacs.028")
    tx = []
    if end_to_end_id:
        tx.append(E.OrgnlEndToEndId(end_to_end_id))
    tx.append(E.OrgnlUETR(uetr))
    doc = E.Document(E.FIToFIPmtStsReq(
        E.GrpHdr(E.MsgId(msg_id), E.CreDtTm(_iso_ts()), E.InstgAgt(_agent(E, fr)), E.InstdAgt(_agent(E, to))),
        E.TxInf(*tx)))
    hdr_to = P.SWITCH_MEMBER_ID if fr != P.SWITCH_MEMBER_ID else to
    return envelope(app_hdr(fr=fr, to=hdr_to, biz_msg_idr=msg_id, msg_def=P.MESSAGES["pacs.028"].name), doc, "pacs.028")


def build_pacs004(*, fr: str, to: str, msg_id: str, return_id: str, uetr: str, end_to_end_id: Optional[str],
                  amount: Decimal, reason_code: str) -> bytes:
    E = _doc("pacs.004")
    tx = [E.RtrId(return_id)]
    if end_to_end_id:
        tx.append(E.OrgnlEndToEndId(end_to_end_id))
    tx += [E.OrgnlUETR(uetr), E.RtrdIntrBkSttlmAmt(_amt(amount), Ccy=P.CURRENCY),
           E.InstgAgt(_agent(E, fr)), E.InstdAgt(_agent(E, to)), E.RtrRsnInf(E.Rsn(E.Cd(reason_code)))]
    doc = E.Document(E.PmtRtr(
        E.GrpHdr(E.MsgId(msg_id), E.CreDtTm(_iso_ts()), E.NbOfTxs("1"), E.SttlmInf(E.SttlmMtd(P.SETTLEMENT_METHOD))),
        E.TxInf(*tx)))
    return envelope(app_hdr(fr=fr, to=P.SWITCH_MEMBER_ID, biz_msg_idr=msg_id, msg_def=P.MESSAGES["pacs.004"].name),
                    doc, "pacs.004")


def build_camt056(*, fr: str, to: str, case_id: str, uetr: str, end_to_end_id: Optional[str], reason_code: str) -> bytes:
    E = _doc("camt.056")
    tx = []
    if end_to_end_id:
        tx.append(E.OrgnlEndToEndId(end_to_end_id))
    tx += [E.OrgnlUETR(uetr), E.CxlRsnInf(E.Rsn(E.Cd(reason_code)))]
    doc = E.Document(E.FIToFIPmtCxlReq(
        E.Assgnmt(E.Id(case_id), E.Assgnr(E.Agt(_agent(E, fr))), E.Assgne(E.Agt(_agent(E, to))), E.CreDtTm(_iso_ts())),
        E.Undrlyg(E.TxInf(*tx))))
    return envelope(app_hdr(fr=fr, to=P.SWITCH_MEMBER_ID, biz_msg_idr=case_id, msg_def=P.MESSAGES["camt.056"].name),
                    doc, "camt.056")


def build_camt053(*, to: str, msg_id: str, statement_id: str, account_id: str, opening: Decimal, closing: Decimal,
                  as_of: datetime, entries: list[dict]) -> bytes:
    """Statement of a participant's settlement position. Each entry: amount, credit (bool),
    booked_at (datetime), reference (Max35)."""
    E = _doc("camt.053")
    def bal(code, amount):
        return E.Bal(E.Tp(E.CdOrPrtry(E.Cd(code))), E.Amt(_amt(abs(amount)), Ccy=P.CURRENCY),
                     E.CdtDbtInd("CRDT" if amount >= 0 else "DBIT"), E.Dt(E.DtTm(_iso_ts(as_of))))
    ntry = [E.Ntry(E.NtryRef(e["reference"][:35]), E.Amt(_amt(e["amount"]), Ccy=P.CURRENCY),
                   E.CdtDbtInd("CRDT" if e["credit"] else "DBIT"), E.Sts(E.Cd("BOOK")),
                   E.BookgDt(E.DtTm(_iso_ts(e["booked_at"]))), E.AcctSvcrRef(e["reference"][:35]),
                   E.BkTxCd(E.Prtry(E.Cd(e.get("code", "IPN-SETTLEMENT")[:35]))))
            for e in entries]
    doc = E.Document(E.BkToCstmrStmt(
        E.GrpHdr(E.MsgId(msg_id), E.CreDtTm(_iso_ts())),
        E.Stmt(E.Id(statement_id), E.CreDtTm(_iso_ts()), E.Acct(E.Id(E.Othr(E.Id(account_id))), E.Ccy(P.CURRENCY)),
               bal("OPBD", opening), bal("CLBD", closing), *ntry)))
    return envelope(app_hdr(fr=P.SWITCH_MEMBER_ID, to=to, biz_msg_idr=msg_id, msg_def=P.MESSAGES["camt.053"].name),
                    doc, "camt.053")
