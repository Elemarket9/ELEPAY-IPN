# Ghana Card identity layer

L.I. 2523 (in force 9 June 2026; enforced from 3 November 2026) makes biometric verification against the NIA's Identity Verification System Platform (IVSP) the way to confirm a Ghana Card holder. The PIN replaces the physical card, but it never replaces the biometric: verification is the PIN plus a live fingerprint or face match.

The IPN uses the Ghana Card as an identity key for four use cases. **Direct-to-ID routing was removed on 2026-12-05** (migration `0008`): the switch never decides which account a person is paid into. Every Ghana Card payment is a claim that the holder pulls into their own account. The IPN **never stores a raw PIN** and **never calls NIA on the payment path**.

## Use cases and where they are built

| Use case | What happens | Code |
| --- | --- | --- |
| Claim-by-ID | The sender (bank, EMI, or IMTO through its sponsor) reserves funds **at the switch** for a Ghana Card. The holder opens their bank or MoMo app, passes a live biometric check, sees their claims, and pulls the funds into their own account | `IdentityService.create_claim / list_claims / redeem / cancel_claim / expire_claims` |
| One identity across all wallets | Every claim created and redeemed is recorded against `ghana_card_hash`. Velocity, wallet count and fraud marks are tracked per person, not per SIM or account | `id_activity`, `id_risk_profile` view, `mark_identity` |
| Biometric step-up | Redeeming, listing claims, registering a verified name and verify-match each require a fresh, signed, single-use participant attestation of an NIA biometric match | `services/identity/attestation.py` |
| G2P / BoG disbursement | One claim per Ghana Card PIN; citizens claim into any bank or MoMo account; no account numbers collected | `IdentityService.disburse` |

## Rules enforced

1. **Claims pay out only into the claimant's own bank account or MoMo wallet.**
    - Only a participant with `institution_type` BANK or EMI can list or redeem claims, or register a verified name.
    - IMTOs, agents, bridges and overlays cannot pay out.
    - The attestation must name the target account and confirm the verified person holds it (`account_holder_verified`).
2. **Claim funds are reserved in the sender's prefunded position.** Open claims count in `reserved_balance` and daily limits, and reconciliation checks them. Default lifetime is 7 days, maximum 30; an expired or cancelled claim returns the funds.
3. **No routing.** The switch stores no payout accounts or routes for a Ghana Card and never sends a payment to an account on its own; only the holder chooses the account, at claim time.
4. **verify-match answers MATCH, NO_MATCH or NO_RECORD only, never a name.** It checks the masked name a bank or EMI registered after a biometric check (`id_verified_names`, no account attached). It is answered only for a payer the requesting bank has just verified biometrically, with per-bank and per-payer daily caps.
5. **Claim codes:** 16 Crockford base32 characters (80 bits), shown once, stored only as an HMAC. Redemption locks for 30 minutes after 5 failed attempts. The biometric path needs no code.
6. **Separate identity key:** `ghana_card_hash = HMAC-SHA256(identity_key_vN, "ghana-card" ‖ PIN)`, using a dedicated HSM key, not the alias key, because the PIN space is only about 10⁹. Old key versions are kept for lookup after rotation.
7. **Attestations:**
    - Hybrid-signed (ML-DSA-65 + ECDSA) by the participant.
    - Bound to the card (`subject = SHA-256(jti ‖ PIN)`), the claim (`bound_ref`) and the account.
    - The biometric must be no more than 5 minutes old; each attestation is used once (`id_attestations.jti` is unique).
    - Stored for a later spot audit against NIA (`audit_status`).
8. **On-us claims:** if the sender and the redeeming institution settle through the same account, the reservation is released and the bank credits its customer internally, with no switch transfer.
9. **Identity marks:** they expire within one year, need a case reference, and can be cleared on appeal by two people (`request_mark_clearance` / `execute_mark_clearance`).
10. **No personal data in claim metadata:** Ghana Card numbers and phone numbers are refused.

## Before go-live
- **Legal:** a lawful basis under Act 843 for a cross-institution identity index, registration with the Data Protection Commission, a data protection impact assessment, and a BoG mandate for the industry blacklist and its appeal process.
- **NIA:** IPN onboarding to the IVSP for spot audits of attestations, plus agreement on the attestation format and reference fields.
- **Rulebook:** claim lifetimes, who bears liability when a bank attests wrongly, and the fee for claims (a claim is charged on settlement like any transfer; on-us claims carry no switch fee).
- **Wiring:** the four HTTP endpoints (`/v1/id/verify-match`, `/v1/id/claims`, `/v1/id/claims/{id}/redeem`, `/v1/id/claims/{id}/cancel`), plus `GET /v1/id/claims` for biometric listing, on the participant gateway.
