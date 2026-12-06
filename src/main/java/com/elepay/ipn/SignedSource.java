package com.elepay.ipn;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Clearing-side check of the participant's authority for a debit (V034). The gateway verified the
 * signature on admission and recorded the mandate; the clearing runtime re-verifies the participant's own
 * hybrid signature on the stored message (VerifiedInbox), so a compromised gateway that forges an admission
 * or a mandate is refused here. The database separately refuses any debit that does not match the
 * mandate, so a compromised clearing runtime is refused there. Both must be compromised at once.
 */
final class SignedSource {
    private SignedSource() {}

    static void verify(Connection c,String sender,UUID request,String receiver,UUID transfer,BigDecimal amount)
            throws SQLException {
        VerifiedInbox.Entry entry;
        try {
            entry = VerifiedInbox.read(c,sender,request);
        } catch (ClearingException e) {
            throw new ClearingException("debit_not_authorized");
        }
        if (!entry.valid()) throw new ClearingException("debit_not_authorized");
        // The canonical instruction is read here too, not taken from the gateway's mandate. ISO 20022
        // messages are parsed from the same verified body by the clearing processor itself.
        if (DebitMandates.TRANSFER_OPERATION.equals(entry.message().operation())) {
            var terms = DebitMandates.parseTransfer(entry.message().body());
            if (terms == null || !terms.sender().equals(sender) || !terms.receiver().equals(receiver)
                    || !terms.id().equals(transfer) || terms.amount().compareTo(amount) != 0)
                throw new ClearingException("debit_not_authorized");
        }
    }
}
