package com.elepay.ipn.clearing;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.clearing.IsoClearingProcessor.Result;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

import static com.elepay.ipn.clearing.ClearingSql.*;

/** Payment return (pacs.004): debit the original receiver back to the original sender, capped by the original amount. */
final class ReturnFlow {
    private ReturnFlow(){}
    /** Returns null when the message is not of this flow's family. */
    static Result apply(Connection c,String actor,UUID sourceRequest,IsoProfile.Message message,String hash,JdbcClearingStore ledger,
                        com.elepay.ipn.kernel.VerifiedInbox.Entry accepted)throws SQLException{
        if(message instanceof IsoProfile.PaymentReturn ret){
            lock(c,"return:"+ret.returnId());
            var originalPayment=ledger.inquiry(actor,ret.uetr());
            if(!actor.equals(originalPayment.receiver())||!ret.receiver().equals(originalPayment.sender()))
                throw new ClearingException("transfer_not_found");
            if(originalPayment.state()!=JdbcClearingStore.State.SETTLED_FINAL)
                throw new ClearingException("return_original_not_final");
            Ref ref=reference(c,ret.uetr());
            if(ref==null||!ref.message().equals(ret.original().messageId())||
                    !ref.endToEnd().equals(ret.original().endToEnd())||!ref.transaction().equals(ret.original().transactionId())||
                    originalPayment.amount().compareTo(ret.originalAmount())!=0)
                throw new ClearingException("iso_reference_mismatch");
            if(one(c,"SELECT reverse_transfer FROM iso_payment_returns WHERE return_id=?",r->r.getObject(1,UUID.class),ret.returnId())!=null)
                throw new ClearingException("return_id_conflict");
            // Serialize cap checks with the DB trigger before taking position locks.
            one(c,"SELECT lock_ipn_transfer(?)",r->r.getObject(1,UUID.class),ret.uetr());
            var used=one(c,"SELECT coalesce(sum(t.amount),0) FROM iso_payment_returns r JOIN transfers t ON t.id=r.reverse_transfer WHERE r.original_uetr=? AND t.state<>'REJECTED'",
                    r->r.getBigDecimal(1),ret.uetr());
            if(used.add(ret.amount()).compareTo(originalPayment.amount())>0)
                throw new ClearingException("return_limit");
            boolean linked="FOCR".equals(ret.reason());
            if(linked && one(c,"SELECT original_uetr FROM iso_recall_cases WHERE original_uetr=? AND recipient=? AND NOT EXISTS(SELECT 1 FROM iso_recall_resolutions WHERE original_uetr=? AND outcome<>'PDCR')",
                    r->r.getObject(1,UUID.class),ret.uetr(),actor,ret.uetr())==null)
                throw new ClearingException("recall_not_open");
            UUID reverse=UUID.randomUUID();
            var reserved=ledger.reserve(actor,ret.receiver(),reverse,ret.amount().toPlainString(),hash,sourceRequest,accepted);
            update(c,"INSERT INTO iso_payment_returns(reverse_transfer,original_uetr,return_id,message_id,reason) VALUES(?,?,?,?,?)",
                    reverse,ret.uetr(),ret.returnId(),ret.messageId(),ret.reason());
            TransactionIdentity.claim(c,actor,reverse,java.util.List.of(TransactionIdentity.Key.returnId(actor,ret.returnId())));
            if(linked)update(c,"INSERT INTO iso_recall_return_links(reverse_transfer,original_uetr) VALUES(?,?)",reverse,ret.uetr());
            return state(reserved);
        }
        return null;
    }
}
