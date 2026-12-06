-- One participant identifier rule everywhere. V001 allowed lowercase letters and underscores, which the Java
-- side has always rejected, so such a participant could be registered but never addressed. This matches
-- com.elepay.ipn.kernel.ParticipantProtocol.ID and fails loudly if a non-conforming identifier exists.
ALTER TABLE participants DROP CONSTRAINT participants_id_check;
ALTER TABLE participants ADD CONSTRAINT participants_id_check CHECK (id ~ '^[A-Z0-9][A-Z0-9-]{0,31}$');
