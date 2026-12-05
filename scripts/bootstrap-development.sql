-- Run as the owner of a disposable IPN database, not from the runtime role.
BEGIN;
INSERT INTO participants(id) VALUES ('BANK-A'),('BANK-B'),('BANK-C');
INSERT INTO positions(participant,opening,available) SELECT id,1000,1000 FROM participants;
GRANT USAGE ON SCHEMA public TO ipn_app;
GRANT EXECUTE ON FUNCTION lock_ipn_participants(text,text), lock_participant_event_cursors(text[]) TO ipn_app;
GRANT SELECT ON participants,positions,transfers,journal,chain_head,participant_event,participant_event_cursor TO ipn_app;
GRANT INSERT (id,sender,receiver,amount) ON transfers TO ipn_app;
GRANT INSERT ON journal TO ipn_app;
GRANT UPDATE (state,decided_at) ON transfers TO ipn_app;
GRANT UPDATE (available,reserved) ON positions TO ipn_app;
GRANT UPDATE (seq,hash) ON chain_head TO ipn_app;
COMMIT;
