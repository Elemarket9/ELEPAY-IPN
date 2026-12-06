package com.elepay.ipn.clearing;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.clearing.IsoClearingProcessor.Result;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

import static com.elepay.ipn.clearing.ClearingSql.*;

/** Status (pacs.002 receiver decision) and inquiry (pacs.028) against an existing credit or return. */
final class StatusFlow {
    private StatusFlow(){}
    static Result apply(Connection c,String actor,IsoProfile.Message message,JdbcClearingStore ledger)throws SQLException{
        IsoProfile.Original original=message instanceof IsoProfile.Status s?s.original():((IsoProfile.Inquiry)message).original();
        UUID transferId=original.uetr();
        if(IsoProfile.RETURN.equals(original.version())){
            transferId=one(c,"SELECT reverse_transfer FROM iso_payment_returns WHERE return_id=? AND message_id=?",
                    r->r.getObject(1,UUID.class),original.transactionId(),original.messageId());
            if(transferId==null)throw new ClearingException("transfer_not_found");
        }
        var transfer=ledger.inquiry(actor,transferId);
        if(message instanceof IsoProfile.Status&&!actor.equals(transfer.receiver()))
            throw new ClearingException("transfer_not_found");
        if(IsoProfile.CREDIT.equals(original.version())){
            Ref ref=reference(c,transferId);
            if(ref==null||!ref.message().equals(original.messageId())||!ref.endToEnd().equals(original.endToEnd())||
                    !ref.transaction().equals(original.transactionId()))throw new ClearingException("iso_reference_mismatch");
        }
        if(message instanceof IsoProfile.Status status){
            if(status.code().equals("ACSP"))transfer=ledger.decide(actor,transferId,JdbcClearingStore.Decision.ACCEPT);
            else if(status.code().equals("RJCT")){
                String previous=one(c,"SELECT reason FROM iso_rejection_reasons WHERE uetr=?",r->r.getString(1),transferId);
                if(previous!=null&&!previous.equals(status.reason()))throw new ClearingException("iso_rejection_reason_conflict");
                transfer=ledger.decide(actor,transferId,JdbcClearingStore.Decision.REJECT);
                if(previous==null)update(c,"INSERT INTO iso_rejection_reasons(uetr,reason) VALUES(?,?)",transferId,status.reason());
            }
        }
        return state(transfer);
    }
}
