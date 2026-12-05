# ELEPAY IPN — ISO 20022 participant profile v1

`elepay.ipn.iso20022.v1`: what participants send and receive, how it is secured, and how the switch's states appear on the wire.

## Messages

| Message | Version | Direction | Purpose |
| --- | --- | --- | --- |
| pacs.008 | 001.08 | sender → switch → receiver | Instant credit transfer |
| pacs.002 | 001.10 | receiver → switch; switch → both | Receiver's accept or reject; the switch's final status |
| pacs.028 | 001.03 | party → switch; switch → receiver | Status inquiry |
| pacs.004 | 001.09 | receiver → switch → original sender | Return |
| camt.056 | 001.08 | sender → switch → receiver | Recall / cancellation request |
| camt.053 | 001.08 | switch → participant | Settlement position statement |
| head.001 | 001.02 | every message | Business application header |

**Version base.** These are the 2019 versions that bank payment stacks already implement for CBPR+ and HVPS+. International market practice is moving its base versions from 2019 to 2025, so a move to the 2025 base will be profile v2, with a period where both run.

The schemas are pinned in `docs/iso20022-schemas/` with SHA-256 hashes in `MANIFEST.sha256`, checked by a test. They are a copy from an open-source mirror: **before go-live, re-download each one from iso20022.org and confirm the hashes match.**

## Envelope and security

```xml
<Message xmlns="urn:elepay:ipn:envelope:1">
  <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">...</AppHdr>
  <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">...</Document>
</Message>
```

- **Transport and signature:** every request travels over mTLS 1.3 with a hybrid ML-DSA-65 + ECDSA signature over the **raw envelope bytes** (`X-Signature-PQ`). XML Digital Signature is not used, which avoids its canonicalisation and signature-wrapping attacks.
- **Intake:** hardened parse first (size cap, UTF-8 only, no DTD, entities, XInclude or processing instructions). Then `AppHdr` and `Document` are each validated against their pinned XSD. The envelope must hold exactly those two elements.
- **Identity binding:**
    - `AppHdr/Fr` must equal the participant authenticated by mTLS and the signature.
    - `AppHdr/To` must be `ELEPAY-IPN`.
    - The instructing agent must be the sender, the debtor agent the instructing participant, and the creditor agent the instructed participant.
    - Member ids use `ClrSysMmbId` under clearing system `ELEPAYIPN`.
- **Freshness:** `AppHdr/CreDt` within 5 minutes of the switch clock.
- **Duplicates and replay:** every message in and out is logged by (sender, `BizMsgIdr`). An identical resend is answered from current state and never reprocessed; the same id with different bytes is refused (AM05).
- **Tenant isolation:** inquiring about, answering for, or recalling a payment you are not party to gets the same answer as a payment that does not exist (RC01).
- **Outbound:** every message the switch builds is validated against its XSD before it leaves.

## Business rules beyond the schema

| Rule | Reason code if broken |
| --- | --- |
| Currency GHS only | AM03 |
| Amount > 0, at most 4 decimal places (the XSD allows 5) | AM12 |
| Group total equals the transaction amount | AM12 |
| Exactly one transaction per message | FF01 |
| Settlement method CLRG, charge bearer SLEV | FF01 |
| UETR mandatory (lowercase UUIDv4); it is the switch's transfer id | FF01 |
| `GrpHdr/MsgId` equals `AppHdr/BizMsgIdr` | FF01 |
| `AppHdr/MsgDefIdr` equals the message's version | FF01 |
| Sender in the header matches the authenticated participant and the instructing agent | AG01 |
| Agents named under `ELEPAYIPN`; instructed agent is another participant | RC01 |
| Creditor account (`CdtrAcct/Id/Othr/Id`) present | AC01 |
| A rejection carries an ISO reason code | FF01 |

The business payload hash, used for idempotency, covers the UETR, EndToEndId, amount, currency, the two agents, both accounts and the remittance information. A resend under a new `MsgId` with the same content is the same payment; the same EndToEndId with different content is refused.

## Wire contract: switch state → pacs.002

| Internal state | TxSts | Reason |
| --- | --- | --- |
| RESERVED | PDNG | Prtry `RESERVED` |
| HELD_FOR_REVIEW | PDNG | Prtry `FRAUD_HOLD`, plus the hold expiry |
| FORWARDED_TO_RECEIVER, PENDING_INQUIRY | PDNG | Prtry `AWAITING_RECEIVER` |
| SETTLED_FINAL | **ACSC** | — |
| REJECTED, REJECTED_BY_RECEIVER | RJCT | ISO reason code (for example AM04, AC04), else NARR |
| RELEASED | RJCT | FRAD for fraud holds; otherwise the code, or NARR |

**ACSC from the switch is the only final credit signal.** A receiving bank credits its customer only on ACSC, never on its own ACCP. PDNG is never final; the participant keeps asking with pacs.028, and the switch itself sends pacs.028 to a silent receiver.

## Code

- `packages/elepay_iso20022/`:
    - `secure.py`: hardened parse.
    - `profile.py`: registry and rules.
    - `messages.py`: readers and builders.
    - `status.py`: the wire contract.
- `services/clearing_engine/iso_flow.py`: messages to ledger transitions and back. Covers pacs.008, pacs.002, pacs.028, pacs.004, camt.056, camt.053, a switch-initiated pacs.028, and sending a held payment on after approval.
- `db/migrations/0009_iso20022_messages.sql`: message log and held documents.
- `tests/test_iso20022.py`: round trips, every rule, the full flow on the real ledger, and 600 fuzzed messages.

## Still to do

- HTTP endpoints on the participant gateway that call `IsoClearing` after `authenticate()`.
- Archiving raw messages under the retention policy.
- A participant SDK that reads switch-sent messages (where `AppHdr/Fr` is the switch).
- Confirming the profile with participants and BoG, and checking the schema hashes against iso20022.org.
