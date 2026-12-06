-- Durable ingress inbox. The exact accepted body and both signatures commit with
-- the replay claim; an acknowledgement is admission only, never settlement.
CREATE TABLE ingress_inbox (
 participant text NOT NULL, request_id uuid NOT NULL,
 body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 65536),
 pq_signature bytea NOT NULL CHECK (octet_length(pq_signature)=3309),
 ec_signature bytea NOT NULL CHECK (octet_length(ec_signature) BETWEEN 8 AND 72),
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES authenticated_requests(participant,request_id)
);
CREATE TRIGGER no_ingress_mutation BEFORE UPDATE OR DELETE OR TRUNCATE ON ingress_inbox
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
GRANT INSERT ON ingress_inbox TO ipn_app;
