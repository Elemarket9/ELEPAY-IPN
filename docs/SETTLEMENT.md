# Settlement boundaries

The clearing service consumes an authenticated identity from an upstream participant gateway. Since this increment contains no gateway, do not expose JDBC or map user-controlled participant identifiers directly to these methods. Participant-facing clients must not access the runtime DB role. The database owner is an administrative trust boundary and must be kept separate from the application role and identities.

Reserve, final acceptance, rejection, and inquiry use one isolated PostgreSQL cluster in the verified build. Lock order is deterministic for positions and recipient event counters; terminal operations first lock the transfer, and batched expiry prelocks all affected event counters in database order. The journal uses one global chain head. That serializes journal ordering and may constrain throughput; no load or failover guarantee has been measured.

Participants consume only their events and resume after their last processed sequence; eventual network clients must deduplicate deliveries. Acceptance from a receiver is not proof of settlement. Only the switch's recorded final state and committed settlement event are authoritative. Inquiry and recovery stay fail-closed when the outcome is ambiguous.
