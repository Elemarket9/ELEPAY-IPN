# Official ISO 20022 source acquisition

The endpoints in official-endpoints.txt were obtained by following the official catalogue XSD links. They identify archived versions selected for the development profile, not a claim that Ghana participants have approved these versions.

Sources:
- https://www.iso20022.org/catalogue-messages/iso-20022-messages-archive?search=pacs.008
- https://www.iso20022.org/catalogue-messages/iso-20022-messages-archive?search=camt.053.001.08
- https://www.iso20022.org/catalogue-messages/iso-20022-messages-archive?page=1&search=camt
- https://www.iso20022.org/catalogue-messages/iso-20022-messages-archive?search=business+application+header
- https://www.iso20022.org/catalogue-messages/iso-20022-messages-archive?search=pain
- Complete clearing V09: https://www.iso20022.org/message-set/181/download

Run bash scripts/verify-iso-official.sh with a new empty output directory. The acquisition job uses HTTPS, requires an ISO-owned final URL, rejects unexpected namespaces, logs actual SHA-256 hashes, and compares the seven previously pinned development hashes. A mismatch or download failure fails the job; no automatic replacement or fallback mirror. Three additional schemas are discovery-only (UNPINNED) and require independent approval and hash pinning before use. Successful acquisition is not conformance certification or evidence of Ghana scheme adoption. Normal application startup must not depend on network schema downloads.

The files and checksums from the official endpoint are retained as workflow artifacts when available. Review the results before importing any changed schema bytes.
