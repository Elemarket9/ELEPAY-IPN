package com.elepay.ipn.clearing;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.clearing.IsoClearingProcessor.Result;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

import static com.elepay.ipn.clearing.ClearingSql.*;

/** Credit transfer (pacs.008): reserve the sender's funds for the receiver. */
final class CreditFlow {
    private CreditFlow(){}
    /** Returns null when the message is not of this flow's family. */
    static Result apply(Connection c,String actor,UUID sourceRequest,IsoProfile.Message message,String hash,JdbcClearingStore ledger,
                        com.elepay.ipn.kernel.VerifiedInbox.Entry accepted)throws SQLException{
        if(message instanceof IsoProfile.Credit credit){
            Rtp request=rtp(c,credit.uetr());
            if(request!=null){
                if(!actor.equals(request.payer())||!credit.receiver().equals(request.creditor()))
                    throw new ClearingException("rtp_not_found");
                if(request.expired())throw new ClearingException("rtp_expired");
                if(!request.executable())throw new ClearingException("rtp_not_due");
                if(!"ACCP".equals(request.decision()))throw new ClearingException("rtp_not_accepted");
                if(!request.end().equals(credit.endToEnd())||request.amount().compareTo(credit.amount())!=0||
                        !request.digest().equals(credit.partyDigest()))throw new ClearingException("rtp_payment_mismatch");
            }
            // Reserve and persist original ISO references in the very same transaction.
            // A collision with a non-ISO transfer must not be adopted as an ISO payment.
            lock(c,"transaction:"+actor+":"+credit.transactionId());
            Ref known=reference(c,credit.uetr());
            if(known!=null)throw new ClearingException("iso_uetr_conflict");
            if(one(c,"SELECT id FROM transfers WHERE id=?",r->r.getObject(1,UUID.class),credit.uetr())!=null)
                throw new ClearingException("iso_uetr_conflict");
            if(one(c,"SELECT uetr FROM iso_transfer_reference WHERE sender=? AND transaction_id=?",
                    r->r.getObject(1,UUID.class),actor,credit.transactionId())!=null)
                throw new ClearingException("iso_transaction_id_conflict");
            var transfer=ledger.reserve(actor,credit.receiver(),credit.uetr(),credit.amount().toPlainString(),hash,sourceRequest,accepted);
            update(c,"INSERT INTO iso_transfer_reference(uetr,sender,original_message_id,end_to_end_id,transaction_id) VALUES(?,?,?,?,?)",
                    credit.uetr(),actor,credit.messageId(),credit.endToEnd(),credit.transactionId());
            TransactionIdentity.claim(c,actor,credit.uetr(),java.util.List.of(TransactionIdentity.Key.uetr(credit.uetr()),
                TransactionIdentity.Key.messageId(actor,credit.messageId()),TransactionIdentity.Key.transactionId(actor,credit.transactionId())));
            TransactionIdentity.endToEnd(c,actor,credit.uetr(),credit.endToEnd());
            if(request!=null)update(c,"INSERT INTO iso_rtp_payment_links(uetr,transfer,party_digest) VALUES(?,?,?)",credit.uetr(),credit.uetr(),credit.partyDigest());
            return state(transfer);
        }
        return null;
    }
}
