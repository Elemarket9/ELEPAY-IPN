# ISO 20022 repository-backed development profile

Source archives supplied by project owner:
- 20260904_ISO20022_2013_eRepository.zip SHA-256 fb1504abc9df0d445880faedeb0aad208047820a61bd1754bb571c1419ae1c88
- ISO20022_2013_ecore_metamodel.zip SHA-256 ec6ce7a0615c9767676af4ea1033c4c21ae3b257e0aa6e88a50bb69febe6717c

The selected registered message models are pacs.008.001.08, pacs.002.001.10, pacs.028.001.03, pacs.004.001.09, camt.056.001.08, camt.053.001.08, camt.052.001.08, head.001.001.02, pain.013.001.07 and pain.014.001.07. The archives contain metamodel and message definitions, not the published XSD bytes. All ten selected XSDs are pinned and validated offline. Seven existing files matched the owner-supplied ISO archive packages byte-for-byte, and three new files were added with exact uploaded hashes. See [schema provenance](ISO_SCHEMA_PROVENANCE.md). Direct automated download is still blocked; Ghana scheme approval is not established.

## Repository constraint traceability

pacs.008 model _x0JYcXL4EeidQ_AAdEzxQA:
- InstructedAgentRule / InstructingAgentRule: group agents mandatory; duplicate transaction agents rejected.
- TotalInterbankSettlementAmountRule / TotalInterbankSettlementAmountAndSumRule: GHS-only, group amount equals transaction amount.
- GroupHeaderInterbankSettlementDateRule / TransactionInterbankSettlementDateRule: exactly one date level; same Accra date as creation.
- PaymentTypeInformationRule: both unsupported and rejected by this restricted profile.
- NumberOfTransactionsAndCreditTransfersRule: exactly one transaction and declared count 1.
- SupplementaryDataRule: supplementary data unsupported and rejected.
- ActiveCurrencyAndAmount.CurrencyAmount: ISO 4217 minor units; GHS amount must be exactly representable with two fractional digits. Internal ledger scale remains four.

pacs.002 model _x0JYx3L4EeidQ_AAdEzxQA:
- GroupStatusAcceptedRule / GroupStatusPendingRule / GroupStatusRejectedRule / GroupStatusReceivedRule: group-level statuses unsupported; transaction-specific status required.
- OriginalGroupInformationAbsenceRule / OriginalGroupInformationSinglePresenceRule / OriginalGroupInformationMultiplePresenceRule: group-level original references unsupported; original group reference mandatory per transaction.
- SupplementaryDataRule: supplementary data rejected.

pacs.028 model _x0JY4XL4EeidQ_AAdEzxQA:
- OriginalGroupInformationAbsenceRule / OriginalGroupInformationSinglePresenceRule / OriginalGroupInformationMultiplePresenceRule: transaction-level reference mandatory; group-only inquiries unsupported.
- SupplementaryDataRule: supplementary data rejected.

## Scheme decisions and boundaries

This is a deliberately narrow, development-only direct-member profile. Single transaction, CLRG, SLEV, registered internal member IDs, sender-bound group agents, UETR UUIDv4, mandatory account IDs, explicit original message/end-to-end/transaction IDs. ACTC, ACCP and PDNG do not settle. ACSP is treated as definitive receiver authorization only under this internal development convention; it is not general ISO semantics and requires a formally agreed scheme contract before use. ACSC is never accepted from a participant as a settlement command. RJCT is receiver-only and reason-required. Inquiry never moves funds. Stored processing receipts are historical, not refreshed status; fresh inquiry uses a fresh business message ID. The internal processor reads the durable authenticated inbox, validates and atomically commits financial changes, references and results. A schema-validated internal pacs.002 report builder derives status only from committed receipts and persists the authorized rejection reason. No automatic dispatcher, signed outbound transport, BAH binding, return/recall/report/RTP lifecycles or ISO 8583 interoperability is delivered in this increment. Schema-only validation is not equivalent to supporting a business operation. All unsupported operations fail closed.

Tests use real PostgreSQL and generated signatures with synthetic certificate fingerprints; TLS itself is independently tested by IngressChecks. No live mode. The remaining model-level and component-level constraints need explicit mapping and independent vectors before claiming conformance.

The selected-model manifest (`docs/iso20022-model-inventory.psv`) records all ten XMI identities and 48 message-level constraint names extracted from the uploaded electronic repository. This is a traceability inventory, not a claim that all 48 rules or nested component constraints are executable.

## V006 — payment returns
pacs.004.001.09 supports a single direct-member full or partial return of a settled original credit. The original receiver must initiate, the original sender must be the destination, and the original identifiers, currency and amount must match. Group-level returns, charges, FX, intermediary chains and supplementary data are rejected. Uses the repository agent, group return, sum, settlement method and settlement date constraints through a restricted profile. RtrId is globally unique within this development scheme. The reverse transfer has a private internal UUID, never represented as a new ISO UETR. For pacs.002/pacs.028 referring to a return, use original message name pacs.004.001.09, original message ID and OrgnlTxId=RtrId, without OrgnlUETR or OrgnlEndToEndId. This reference convention and ACSP receiver authority are development scheme decisions requiring participant agreement. The return reserves its own prefunds; the original sender must accept it under the existing two-party clearing state machine. Pending and settled returns count toward the cumulative cap; rejected returns release capacity. The original remains final. An immutable linked reverse transfer, journal, event stream and processing receipt reconcile independently. No automatic account-level customer refund, cancellation, fees or live processing.

## V007 — cancellation and recall request intake
camt.056.001.08 is a non-financial single-transaction assignment. Only the original sender may request cancellation/recall and only the original receiver may be the assignee. The assignment ID, cancellation ID, all original references and GHS amount are bound to the authenticated message. Group cancellation, reopened cases, supplementary data, party-based assignments and unapproved reason codes are rejected. DUPL, FRAD, TECH and CUST are a development allowlist. Classification holds the original row lock: AWAITING/PENDING_INQUIRY => CANCELLATION; SETTLED_FINAL => RECALL; REJECTED => deny. One immutable case per original credit is a conservative development constraint; no automatic expiry or reopening. Case and receipt are atomic. PDNG in a camt.056 receipt acknowledges case admission only; the pacs.002 report builder refuses to render it. Internal case retrieval scopes to the two participants and returns current payment state separately from original classification. No case resolution is inferred from a payment rejection, settlement or return. Only the existing receiver-authorized pacs.002 decision can release a pending reservation; final payments can only be returned via separate pacs.004 reverse transfers. camt.029 ResolutionOfInvestigation, receiver case-response authority, explicit case-return linkage, closure/reopen, durable recipient delivery and external scheme rules remain open. Retrieval is a snapshot, not an ordered event cursor.
