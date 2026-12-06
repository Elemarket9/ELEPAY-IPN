package com.elepay.ipn.clearing;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.clearing.IsoClearingProcessor.Result;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

import static com.elepay.ipn.clearing.ClearingSql.*;

/** Recall cases: camt.056 cancellation request and camt.029 resolution. Non-financial. */
final class RecallFlow {
    private RecallFlow(){}
    /** Returns null when the message is not of this flow's family. */
    static Result apply(Connection c,String actor,UUID sourceRequest,IsoProfile.Message message,String hash,JdbcClearingStore ledger)throws SQLException{
        if(message instanceof IsoProfile.Resolution resolution){
            assertCaseOpen(c,actor,resolution.requester());
            var payment=ledger.inquiry(actor,resolution.uetr());
            if(!actor.equals(payment.receiver())||!resolution.requester().equals(payment.sender()))
                throw new ClearingException("recall_not_found");
            one(c,"SELECT lock_ipn_transfer(?)",r->r.getObject(1,UUID.class),resolution.uetr());
            payment=ledger.inquiry(actor,resolution.uetr());
            Ref ref=reference(c,resolution.uetr());
            if(ref==null||!ref.message().equals(resolution.original().messageId())||
                    !ref.endToEnd().equals(resolution.original().endToEnd())||
                    !ref.transaction().equals(resolution.original().transactionId())||
                    payment.amount().compareTo(resolution.originalAmount())!=0)
                throw new ClearingException("iso_reference_mismatch");
            if(one(c,"SELECT original_uetr FROM iso_recall_cases WHERE original_uetr=? AND requester=? AND recipient=? AND cancellation_id=?",
                    r->r.getObject(1,UUID.class),resolution.uetr(),resolution.requester(),actor,resolution.cancellationId())==null)
                throw new ClearingException("recall_not_found");
            if(one(c,"SELECT outcome FROM iso_recall_resolutions WHERE original_uetr=? AND outcome<>'PDCR'",
                    r->r.getString(1),resolution.uetr())!=null)
                throw new ClearingException("recall_already_resolved");
            if("CNCL".equals(resolution.outcome())&&payment.state()!=JdbcClearingStore.State.REJECTED){
                var returned=one(c,"SELECT coalesce(sum(t.amount),0) FROM iso_recall_return_links l JOIN transfers t ON t.id=l.reverse_transfer WHERE l.original_uetr=? AND t.state='SETTLED_FINAL'",
                        r->r.getBigDecimal(1),resolution.uetr());
                if(payment.state()!=JdbcClearingStore.State.SETTLED_FINAL||returned.compareTo(payment.amount())!=0)
                    throw new ClearingException("recall_financial_evidence_missing");
            }
            update(c,"INSERT INTO iso_recall_resolutions(original_uetr,responder,message_id,outcome,reason,body_hash) VALUES(?,?,?,?,?,?)",
                    resolution.uetr(),actor,resolution.messageId(),resolution.outcome(),resolution.reason(),hash);
            // Internal receipt only. The case outcome is retrieved from the case history.
            return new Result(resolution.uetr(),"PDNG",null);
        }
        if(message instanceof IsoProfile.Cancellation request){
            assertCaseOpen(c,actor,request.receiver());
            var payment=ledger.inquiry(actor,request.uetr());
            if(!actor.equals(payment.sender())||!request.receiver().equals(payment.receiver()))
                throw new ClearingException("transfer_not_found");
            one(c,"SELECT lock_ipn_transfer(?)",r->r.getObject(1,UUID.class),request.uetr());
            payment=ledger.inquiry(actor,request.uetr());
            Ref ref=reference(c,request.uetr());
            if(ref==null||!ref.message().equals(request.original().messageId())||
                    !ref.endToEnd().equals(request.original().endToEnd())||
                    !ref.transaction().equals(request.original().transactionId())||
                    payment.amount().compareTo(request.originalAmount())!=0)
                throw new ClearingException("iso_reference_mismatch");
            if(payment.state()==JdbcClearingStore.State.REJECTED)throw new ClearingException("recall_original_rejected");
            lock(c,"cancellation:"+actor+":"+request.cancellationId());
            if(one(c,"SELECT original_uetr FROM iso_recall_cases WHERE requester=? AND cancellation_id=?",
                    r->r.getObject(1,UUID.class),actor,request.cancellationId())!=null)
                throw new ClearingException("recall_id_conflict");
            if(one(c,"SELECT original_uetr FROM iso_recall_cases WHERE original_uetr=?",
                    r->r.getObject(1,UUID.class),request.uetr())!=null)
                throw new ClearingException("recall_case_exists");
            TransactionIdentity.claim(c,actor,request.uetr(),java.util.List.of(TransactionIdentity.Key.cancellationId(actor,request.cancellationId())));
            String kind=payment.state()==JdbcClearingStore.State.SETTLED_FINAL?"RECALL":"CANCELLATION";
            update(c,"INSERT INTO iso_recall_cases(original_uetr,requester,recipient,assignment_id,cancellation_id,reason,kind,original_state,body_hash) VALUES(?,?,?,?,?,?,?,?,?)",
                    request.uetr(),actor,request.receiver(),request.messageId(),request.cancellationId(),request.reason(),kind,payment.state().name(),hash);
            // Case admission only, not a pacs.002 payment status.
            return new Result(request.uetr(),"PDNG",null);
        }
        return null;
    }
}
