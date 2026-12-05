# Development wire contract

Routes use https, direct mutual TLS and no forwarded identity. Body up to 65,536 bytes.
Example per-participant development credentials can be generated with `python -m ipn.demo_credentials local-keys`. Use a unique 16–64 character URL-safe nonce for each request and send a current UTC timestamp as `YYYY-MM-DDTHH:mm:ssZ`. Sign the bytes returned by `ipn.gateway.signing_input(method, path, nonce, timestamp, body)` using the participant's Ed25519 signing key. Send the unpadded base64url signature in `X-IPN-Signature` and include `X-IPN-Timestamp` and `X-IPN-Nonce`. Retries must use a new **envelope nonce** but the same **transfer UUID and business request**.

| Route (POST unless noted) | Content | Who |
|---|---|---|
| /v1/iso20022/pacs008 | Development XML: EndToEndId UUID, ReceiverId, Amount, optional RequestReference UUID | Authenticated sender |
| /v1/iso20022/pacs002 | Development XML: EndToEndId UUID + Status ACCP or RJCT | Intended receiver |
| /v1/iso20022/pacs028 | Development XML: EndToEndId UUID | Transfer sender or receiver |
| /v1/events | JSON: optional after (sequence, default 0), limit (1–100) | Participant’s own ordered stream |
| GET /v1/inbox | No body; pending inbound transfers | Intended receiver |
| GET /health | No body; authenticated liveness check | Registered participants |
| /v1/alias/register | JSON: kind, alias, attestation | Attested owner |
| /v1/alias/lookup | JSON: kind, alias | Active participant |
| /v1/alias/port/start | JSON: kind, alias, destination | Current owner |
| /v1/alias/port/claim | JSON: kind, alias, token, attestation | Named destination with fresh proof |
| /v1/rtp/create | JSON: payer, amount (string), idempotency_key | Operator-verified merchant |
| /v1/rtp/status | JSON: reference | Payer or merchant |
| /v1/rtp/decide | JSON: reference, accept (boolean) | Payer |

Use `application/xml` and the namespace `urn:elepay:ipn:development:1` for XML. Roots are `pacs008`, `pacs002`, and `pacs028` respectively. XML is an internal development format, not a drop-in ISO 20022 participant integration. Optional JSON endpoints require both directory and verifier keys and use only the development account bound to the certificate's participant ID. The switch never trusts an account claim supplied by the caller.

RTP acceptance is payment intent, not settlement. An optional request reference on the payer's transfer binds exactly one unexpired accepted request to the correct merchant and amount. Inquiry returns durable state; transport success alone does not mean settlement.

Persist the last successfully processed event sequence on the consuming side and resume with it as `after`. A recipient sees only its own ordered sequence. Delivery is pull-based; processing should be idempotent. `TRANSFER_RESERVED` and `INQUIRY_REQUIRED` are not finality. Only `TRANSFER_SETTLED` is the durable final confirmation.
