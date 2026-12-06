-- Run as the owner of a disposable IPN database, not from the runtime role.
BEGIN;
INSERT INTO participants(id) VALUES ('BANK-A'),('BANK-B'),('BANK-C');
INSERT INTO positions(participant,opening,available) SELECT id,1000,1000 FROM participants;
GRANT USAGE ON SCHEMA public TO ipn_app;
GRANT EXECUTE ON FUNCTION lock_ipn_participants(text,text), lock_participant_event_cursors(text[]) TO ipn_app;
-- Read-only: every money movement goes through ipn_reserve / ipn_decide / ipn_mark_overdue (V034).
GRANT SELECT ON participants,positions,position_stripes,transfers,journal,chain_head,journal_heads,participant_event,participant_event_cursor TO ipn_app;
COMMIT;
-- Directory names for the disposable banks. Name confirmation is switched off here only because the older
-- fixtures pay accounts they never looked up; IngressChecks and the live system check switch it back on.
BEGIN;
UPDATE participants SET display_name=CASE id WHEN 'BANK-A' THEN 'Synthetic Bank A' WHEN 'BANK-B' THEN 'Synthetic Bank B' ELSE 'Synthetic Wallet C' END,
 institution_type=CASE id WHEN 'BANK-C' THEN 'MOBILE_MONEY' ELSE 'BANK' END WHERE id IN ('BANK-A','BANK-B','BANK-C');
UPDATE ipn_settings SET value=0 WHERE key='name_confirmation_required';
COMMIT;
