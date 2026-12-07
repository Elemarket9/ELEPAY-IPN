# Settlement boundaries

The clearing service consumes an authenticated identity from an upstream participant gateway. Since this increment contains no gateway, do not expose JDBC or map user-controlled participant identifiers directly to these methods. Participant-facing clients must not access the runtime DB role. The database owner is an administrative trust boundary and must be kept separate from the application role and identities.

Reserve, final acceptance, rejection, and inquiry use one isolated PostgreSQL cluster in the verified build. Lock order is deterministic for positions and recipient event counters; terminal operations first lock the transfer, and batched expiry prelocks all affected event counters in database order. The journal uses one global chain head. That serializes journal ordering and may constrain throughput; no load or failover guarantee has been measured.

Participants consume only their events and resume after their last processed sequence; eventual network clients must deduplicate deliveries. Acceptance from a receiver is not proof of settlement. Only the switch's recorded final state and committed settlement event are authoritative. Inquiry and recovery stay fail-closed when the outcome is ambiguous.

## Admission controls (V002)
The UUID, parties, amount and SHA-256 business payload digest are bound on admission. The digest overload is for trusted ingress; the internal overload hashes canonical fields. Authentication and wire canonicalization are separate requirements. Transfer identity is immutable.

Daily usage is gross admitted outbound amount per Africa/Accra date. The database owns the atomic quota update; failure and duplicate inserts consume no additional quota. Rejections do not restore quota, a conservative policy pending rulebook confirmation. The runtime cannot modify the usage book. Independent reconciliation rebuilds usage from transfers. The default cap is development configuration, not a live scheme limit.

## Settlement account reconciliation (V069)
Participant liquidity in IPN is a claim on the scheme's settlement account at the RTGS. The settlement agent signs a statement of that account's balance at a moment (`SettlementAgentTool statement DIR KEY_ID ATTESTATION_FILE ACCOUNT BALANCE AS_OF`). The owner records it with `SELECT ipn_record_settlement_statement(line)`. The witness then checks that the balance equals every FUND minus every DEFUND the agent signed up to that moment. Record a statement at least daily. The statement format is a placeholder until Bank of Ghana's RTGS interface is specified; only the step that fetches the statement should change.
