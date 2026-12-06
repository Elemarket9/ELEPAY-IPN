# ISO 8583 ↔ ISO 20022 interoperability

Development only. `IPN_ENV=development` is still required and live mode stays disabled. This is not a claim of ISO conformance, of certification against any network or of GhIPSS approval.

## Design principle

ISO publishes no normative mapping between ISO 8583 (any edition) and the pacs/camt messages. Every such mapping is a bilateral or scheme contract. So the switch compiles in **no bank layout**. A participant's ISO 8583 interface is an owner-provisioned, immutable **interoperability contract** (V015). It defines:

- edition
- bitmap encoding
- frame cap
- field definitions
- field-to-element bindings, including fixed-field slices
- MTI and processing-code mappings
- action and reason code tables
- institution identifiers
- currencies
- clock skew
- switch institution and STAN width

Every row must cite its source document and clause (`source_reference`). The engine records the SHA-256 digest of the contract it used with every translation. Contracts cannot be changed: revoke one and provision a new ID.

## Components

| File | Role |
|---|---|
| `V015__interop_identity_and_translation.sql` | Identity registry, contract tables, STAN counters, translation evidence, inbound results |
| `TransactionIdentity` | Durable cross-protocol identity claims and party-scoped resolution |
| `InteropContract` | Contract validation, edition rules, deterministic digest, read-only loader |
| `InteropCanonical` | Protocol-neutral semantic record with exact canonical values and preserved evidence |
| `Iso8583Translator` | Wire ↔ canonical under one contract |
| `Iso20022Translator` | Canonical ↔ pacs.008/002/028/004, camt.056; XSD-validated both ways |
| `InteropTranslationService` | Authenticated bridge onto the existing clearing engine; outbound rendering; current-state query |
| `IsoClearingProcessor.handle` | Shared receipt/idempotency path for native and translated ISO 20022 |

## Message coverage (kinds; MTIs come only from the contract)

| Kind | ISO 20022 | Notes |
|---|---|---|
| Financial request | pacs.008.001.08 | Debtor/creditor names, accounts and one unstructured remittance line are essential and must be bound |
| Financial response | pacs.002.001.10 | Receiver decision. Original is found through the registry (switch-assigned STAN, RRN or lifecycle) |
| Status report | pacs.002.001.10 | Switch-originated only; inbound is refused |
| Inquiry | pacs.028.001.03 | Original data (e.g. DE90 slices) resolved through the registry |
| Return | pacs.004.001.09 | Full or partial. Cumulative cap and the immutable original are enforced by the existing ledger |
| Reversal | camt.056.001.08 or pacs.004.001.09 | The contract chooses. camt.056 cannot carry a partial reversal, so a partial reversal is refused |

## Exactness rules (enforced, tested)

- **Unmapped data elements.** Every present data element, and every position of a composite field, must be bound. An unbound one rejects the message. Opaque elements must be declared `PRESERVE`; they are retained in hex as evidence and never transmitted.
- **Amounts.** Integer minor units ↔ exact decimal using the contract's currency exponent (2023: the Annex C 16-position amount). No rounding. Overflow and excess precision are refused.
- **Text.** Printable ASCII only on the wire. Text is never truncated, padded or substituted. A non-ASCII name, an oversize value or a short value for a fixed field is refused if essential, otherwise recorded in evidence and omitted.
- **Time.**
  - DE7 has no year. The year comes only from the authenticated signing instant and must be unique within the contract skew.
  - Responses and original-data timestamps use an explicit bounded window of 30 days.
  - Local 14-digit timestamps use the contract zone. DST-ambiguous values are refused.
  - An outbound DE7 is the switch transmission time. The ISO 20022 CreDtTm is kept in evidence.
- **Codes.** Action and reason codes are mapped 1:1 in both directions from the contract. An unmapped code is refused.
- **Settlement terms.** Any ISO 20022 element outside the strict allowlist is refused rather than ignored: settlement terms other than CLRG/SLEV, a settlement date inconsistent with CreDtTm, structured or multi-line remittance, group returns.
- **Loss.** After building the destination message, any canonical value that was not carried is either refused (if essential) or written verbatim to `interop_translations.preserved`. Every non-request message must carry at least one original reference.
- **Evidence.** Exact source bytes, exact target bytes, both digests (checked by constraints), the contract digest, the canonical record and the preserved values are stored append-only.

## Edition handling

- **1987/1993/2003:** four-position MTI whose first digit must be 0, 1 or 2 respectively. Field definitions come entirely from the contract, because the repository holds none of these standards.
- **2023:** three-position MTI that must be allocated in Annex D table D.18. Annex C definitions already implemented (`Iso8583Edition2023`) cannot be redefined. Each message also passes the existing 2023 structural validation (action-code subset, reversal function and reason, lifecycle, amounts). `AMOUNT_2023` is permitted only in this edition.

## Cross-protocol idempotency

- **Registry keys.** `transaction_identities` keys are UETR (global), MsgId, TxId, RtrId and CxlId (scoped by the instructing participant), and STAN, RRN and lifecycle ID. STAN is scoped by participant, institution and the full transmission instant: Annex F treats it as exchange-level. EndToEndId is a non-unique attribute.
- **Scope ownership.** A scope must begin with the asserting participant, enforced by a constraint. Claims and resolution go through SECURITY DEFINER functions that require the participant to be a party to the transfer. A foreign identifier is indistinguishable from an absent one.
- **Atomic claims.** Claims run in the same transaction as the reservation, the receipt and the evidence. Concurrent claimants serialize on the unique index. A key bound to another transfer causes a rollback with `identity_conflict`.
- **Deterministic IDs.** Generated MsgId, TxId, RtrId, CxlId and UETR are derived from the exchange identity: participant, institution, DE7 instant and STAN, else lifecycle, else RRN. A message without an exchange identity is refused.
  - A retry of the same exchange (new request ID, repeat MTI, concurrent storm) replays the stored receipt only if every essential value is identical.
  - Any difference yields `iso_message_id_conflict`. It is never a second reservation, posting, settlement, reversal or refund, and it never takes a fraud path.
  - The derived UETR is a SHA-256 output with the RFC 4122 version-4 and variant bits set.
- **History vs current state.** The historical response (`interop_8583_results`, `iso_message_receipts`) never changes. Current authoritative state comes from `InteropTranslationService.current`.

## Failure semantics verified on PostgreSQL

| Situation | Behaviour |
|---|---|
| Malformed, unmapped, expired or tampered input | Durable error result, no financial row |
| HSM/provider outage | `SQLTransientException`, no result row, retry succeeds |
| Global emergency pause | P1401, no result row (retryable), succeeds after resume |
| Participant suspension | `participant_unavailable` |
| Revoked MAC key | `iso8583_mac_key_unavailable` |
| Receiver timeout | Hold retained (`PENDING_INQUIRY`); never auto-reversed; a late authoritative accept settles once |
| Backend terminated mid-transaction (after the transfer insert) | Full rollback; retry reserves exactly once |
| End of run | Zero drift, zero duplicate postings, per-participant journal reconciliation, reservations equal open transfers, party-scoped identities, ISO 20022 references equal the translated messages |

## Genuine blockers (not guessed)

1. **No approved participant contract.** No approved GhIPSS (or bank) participant interface specification or test pack. The only contracts are synthetic fixtures in `src/test` and are labelled as such. Obtain them from https://ghipss.net/contact-us/.
2. **Missing standards.** The ISO 8583 main standards are not in the repository: *ISO 8583-1:1987*, *ISO 8583:1993*, *ISO 8583-1:2003*, and the main body of *ISO 8583:2023* (https://www.iso.org/standard/79451.html; only Annexes B–F and the code tables were supplied, see `ISO8583_2023_SOURCES.md`). Edition-specific field layouts for 1987/1993/2003 cannot be provided without them.
3. **Outbound RRN assignment.** Rollover rules for RRN and STAN are bilateral. STAN is assigned per contract and counterparty with no rollover and fails closed when exhausted. Outbound RRN is never generated.
4. **Reason codes outside the allowlist.** An account-name mismatch (e.g. ExternalStatusReason `BE01`) cannot be expressed because the profile's RJCT allowlist does not include it. That needs a scheme decision on the external code set. Source: ISO 20022 External Code Sets (iso20022.org).
5. **Return of a return.** A response to a reverse (return) transfer arriving over ISO 8583 is not mapped: returns have no `iso_transfer_reference` entry.
6. **No transport or wire envelope.** No transport, outbound MAC or signed outbound envelope. The MAC frame is the existing private development envelope, not DE64/DE128.
7. **Physical HSM.** No physical HSM validation.
8. **Performance (section 7).** Not yet measured; no figures are claimed.
