-- Run as the owner of a disposable IPN database, not from the runtime role.
-- Roles ipn_app (clearing runtime) and ipn_gateway (signature-verifying gateway) must already exist.
BEGIN;
INSERT INTO participants(id) VALUES ('BANK-A'),('BANK-B'),('BANK-C');
INSERT INTO positions(participant,opening,available) SELECT id,1000,1000 FROM participants;
GRANT USAGE ON SCHEMA public TO ipn_app;
GRANT EXECUTE ON FUNCTION lock_ipn_participants(text,text), lock_participant_event_cursors(text[]) TO ipn_app;
-- Read-only: every money movement goes through ipn_reserve / ipn_decide / ipn_mark_overdue (V016).
GRANT SELECT ON participants,positions,transfers,journal,chain_head,participant_event,participant_event_cursor TO ipn_app;
COMMIT;
