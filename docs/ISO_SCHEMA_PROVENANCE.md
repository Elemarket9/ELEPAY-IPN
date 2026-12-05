# ISO 20022 published schema provenance — 2026-12-05

The project owner supplied the five requested ISO archive packages after automated requests to the official server received HTTP 403. All ten selected XSDs were extracted and independently SHA-256 hashed. The seven previously pinned schemas matched their uploaded counterparts byte for byte; no replacements were necessary. The three additional schemas were retrieved as identical Git blobs by restoring the original CRLF line endings of matching LF copies and checking the resulting Git blob SHA-1 against the uploaded bytes. Java checks SHA-256 on startup for every pinned file. Independent XMLSchema compilation of all ten uploaded files passed.

Archive SHA-256 values:
- archive_payments_clearing_and_settlement_9_9b41eab473.zip: 5d433a6c8986136180e39923182f21c3c08a4040c085585f560b4b3679797cee
- archive_banktocustomer_cash_management_8_ef63c5924c.zip: 9290fd2a3ebc9acac25016fbb208f3270fafa8c21f7a80269590c20ebec6ca77
- archive_exceptions__investigations_9_467f1f8017.zip: 0a1ea499b3580e564b82191ebee5021f03ec1d0fda196c5ad9f9a1dcc033a0ab
- archive_business_application_header_2_e4aa1e3877.zip: f4ca4ee2e015e181b941c788e6c6c72316aa76948635101f05dd858d569d0825
- archive_creditor_payment_activation_request_7_4372140e2e (2).zip: cb6548375820aac86fc5669d9e8cb0aaca8b147b5bbcb86721b038ab59ce5c6c

The duplicate cash-management archive was identical. The packages include message definition documentation and the BAH usage guideline; retain originals as source evidence. No document content is redistributed in this commit. SHA256SUMS records the ten selected files. These are archived versions selected for development, not a statement of Ghana scheme approval. Upload provenance is owner-supplied, not a successful direct server download or cryptographic publisher signature. Only three business operations are implemented; the other seven are schema validation only. No production mode is enabled.

## Additional schema
camt.029.001.09.xsd is included in the supplied Exceptions and Investigations V09 archive. SHA-256: 8bb500a648f2e6e1c17fbe4b24620b37de35fc9ef20cbcbdce084bd4db276d57; Git blob: 232f24669107fb654b58d93c98b72b5f82450b56. The imported bytes match the supplied archive's blob identity, and Java verifies SHA-256 before use. The selected inventory now contains eleven schemas.
