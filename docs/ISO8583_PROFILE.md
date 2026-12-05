# ISO 8583 — codec increment, development only

Reference: ISO catalogue https://www.iso.org/standard/79451.html (ISO 8583:2023); public jPOS packing tutorials https://developer.jpos.org/docs/tutorial/iso-packager/ and https://developer.jpos.org/docs/tutorial/iso-packager/bitmap/ explain common encoding variants. These are background references, not a licensed copy of the ISO standard or a Ghana participant interface specification.

The Java codec independently implements a configurable subset: four ASCII MTI digits, one 64-bit primary bitmap plus optional 64-bit secondary bitmap, either raw binary or canonical uppercase hex ASCII. Fields 1 and 65 are bitmap indicators, not data fields. No tertiary bitmap. Fixed-size, ASCII-digit LLVAR/LLLVAR byte lengths; numeric ASCII, printable ASCII or opaque binary values. No implicit padding or rounding. Strict field allowlists, maximum field and frame lengths, full consumption, no zero-length values, canonical output. Unsupported encodings (BCD, EBCDIC, TPDU, packed MTI, alternate length semantics) are not autodetected. No secret-bearing data is included in diagnostics. The general codec is not a PCI security boundary; callers must explicitly restrict allowed fields and protect all raw bytes.

Synthetic development profile (not an approved network layout):

| DE | Format | Meaning in this profile |
|---|---|---|
| 3 | n6 | Processing code |
| 4 | n12 | Transaction amount |
| 7 | n10 | Transmission timestamp |
| 11 | n6 | STAN |
| 37 | an12 | Retrieval reference |
| 39 | an2 | Response code |
| 41 | an8 | Terminal reference |
| 49 | n3 | Currency |
| 70 | n3 | Network management code |
| 90 | n42 | Original data elements |

No PAN, track, PIN block, security-code or cardholder data fields are accepted by the synthetic profile. The only operation is an internal pure 0800/0810 echo (DE7,11,70=301, adds DE39=00), guarded by development environment; no actual network endpoint or participant authentication is wired. All other echo inputs fail. Financial MTIs may be decoded as structural messages but are not executed; reversals, MAC, HSM, routing, durable duplicate control, settlement authority, terminal identity, network timeouts and participant profile certification remain required. Do not send real payment data. No new ledger or balance store.

Tests: independent literal primary/secondary vectors, binary/hex, LLVAR/LLLVAR, field 128, all truncation boundaries of one message, malformed lengths, unknown fields, trailing bytes, tertiary bitmap, defensive copying, diagnostic redaction, fixed-seed malformed-input and generated round-trip probes. Java 25 CI runs these alongside all ISO 20022 and ledger tests.

## V011 — authenticated synthetic interbank routing
Explicit owner-enrolled participant bitmap and terminal profiles, runtime read-only. The existing hybrid-authenticated inbox binds actor, signed operation, UUID, timestamp and exact bytes. Internal worker consumes committed inbox only; no socket listener or automatic dispatch. Synthetic profile uses 0200/0210 reserve, 0220/0230 receiver decision and 0600/0610 inquiry; these operation meanings are private test conventions, not normative ISO mappings. Required DE3=400000, DE4 exact twelve GHS minor-unit digits, DE7 equals signed UTC MMddHHmmss, DE11 six digit STAN, DE37 twelve uppercase alphanumeric RRN, DE41 enrolled terminal, DE48 LLVAR counterparty member ID, DE49=936, DE62 fixed canonical UUIDv4. Decision adds DE39=00 accept or 05 reject. Responses return 09 pending, 00 final, 05 rejected; business and malformed errors are durable internal errors, not certified wire responses. Reserve requires both members enrolled and existing ledger admission limits; immutable original reference is bound to exact body hash, sender, receiver, STAN, RRN and terminal. One permanent RRN per sender in this development profile (no rollover). Exact business retransmission returns historical admission response, fresh inquiry returns current state. Only receiver may decide; both parties can inquire with exact references. Cross-protocol transfer/RTP collisions fail closed. Receipt and monetary changes commit atomically, with independently reconciled references. No PAN, PIN, track data, cardholder account or card authorization processing. No reversal, MAC, external signed response, bank endpoint, reliable message delivery or approved network profile. Existing raw inbox is trusted internal; caller identity is not an HTTP input.

Official reference acquisition: https://x9.org/iso-8583-mas/ provides edition mappings and supporting Annex B/C/D/E/F and code tables. https://www.iso.org/standard/79451.html is the paid 2023 main standard. https://ghipss.net/contact-us/ is the official route to request the applicable Ghana participant specification and test pack. The synthetic layout must not be represented as compliant with any edition merely because it uses ISO-style fields.

## 2023 structural profile
See [supplied-source register and scope](ISO8583_2023_SOURCES.md). Three-position MTI, explicit separate codec configuration, 16-digit GHS amounts, 12-digit STAN, 22-position lifecycle identifier, four-position action code and LLLLVAR support. Annex-derived matching and reversal prechecks are pure and not routed to the ledger. Legacy development financial routes retain their old format.

## V012 — synthetic compensating reversals
Separate operation iso8583.dev.reverse with synthetic 0420/0430 pending admission, original UUID in private DE63 and original STAN+RRN in private DE61; new UUID and RRN in usual fields. Only the original receiver may initiate a reverse transfer to the original sender, after original final settlement. This is a private prefunded return mechanism, not the Annex E acquirer-to-issuer advice or a card chargeback. Same receiver-decision path on the new transfer; original journal never mutated. Original row serialization, DB guard and immutable links cap pending plus final reversal amounts; rejected reversals release capacity. Exact authenticated body replays admission; original references and direction checked. No reversal of a reversal, no partial release of pending original reservation, no standard wire response semantics. 2023 code validation remains separate and cannot invoke these synthetic financial operations.
