# Interoperability verification and release blockers

Audit base: cda11a5d489c5fee1f65f3434307ccae0fbbfd60. No new synthetic production route or invented bank mapping.

- No bidirectional translator. Legacy 0200 may represent a different financial operation from pacs.008; 0400 is not automatically equivalent to pacs.004. Distinguish authorization reversal from compensating final return.
- DE37 12-position RRN and six-digit legacy STAN do not identify the same thing as UETR, MsgId or EndToEndId. Existing legacy route lacks DE32. No acquiring institution mapping or cross-protocol alias correlation. Annex F defines exchange matching separately from life-cycle matching. EndToEndId alone is not necessarily unique.
- Exact conversion refuses fractional minor units and overflow; 12-digit minor-unit maximum for GHS is 9,999,999,999.99. The ledger has four internal decimals; conversion never rounds.
- UTC DE7 rendering from full timestamp; missing year/offset/subsecond information cannot be reconstructed without retained original metadata. No implicit timezone.
- Strict text encoding rejects oversize and unrepresentable values. No silent truncation, substitution or invented remittance field. Full lossless translation requires an agreed field mapping and durable source payload reference.
- Immutable historical receipt is distinct from current inquiry state. Exact MsgId/body replay remains pending after finality, while inquiry returns settled. Same UUID is rejected across protocols; different UUIDs cannot be correlated without a contract. Tests exercise both directions and actual insufficient prefund.
- All eleven pinned XSDs tested for malformed structure, encoding, XXE and size. Bitmap/length complete consumption tests retained. Legacy DE39=30 and 2023 Annex E 644 are edition-specific. No approved external error envelope; no fabricated FF01 or response correlation.
- Deterministic integration tests use signed input and actual PostgreSQL. No amount-based production override, Ghana Card backdoor, identity mismatch simulation in live logic, or automatic reversal on ambiguous timeout. Existing expiry retains hold until authoritative outcome. No externally accessible bank testnet.

Required bilateral contract: edition, framing, institution IDs, data elements, code mappings, identifier rollover and retry rules, remittance carriage, timestamp and currency rules, MAC coverage, finality, reversal and malformed-response policies, certification vectors. Public annexes do not supply these participant-specific rules. PR #28 merged separately: governance controls and synthetic legacy router confined to test sources. This PR adds regression checks against the same fixtures, not a new runtime adapter.
