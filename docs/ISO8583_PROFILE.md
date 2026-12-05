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
