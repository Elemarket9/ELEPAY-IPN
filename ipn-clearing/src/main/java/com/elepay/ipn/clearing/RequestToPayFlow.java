package com.elepay.ipn.clearing;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.clearing.IsoClearingProcessor.Result;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.UUID;

import static com.elepay.ipn.clearing.ClearingSql.*;

/** Request to Pay: pain.013 request and pain.014 payer decision. */
final class RequestToPayFlow {
    private RequestToPayFlow(){}
    /** Returns null when the message is not of this flow's family. */
    static Result apply(Connection c,String actor,UUID sourceRequest,IsoProfile.Message message,String hash,JdbcClearingStore ledger)throws SQLException{
        if(message instanceof IsoProfile.RequestToPay r){
            assertCaseOpen(c,actor,r.payer());
            if(one(c,"SELECT id FROM transfers WHERE id=?",x->x.getObject(1,UUID.class),r.uetr())!=null||rtp(c,r.uetr())!=null)
                throw new ClearingException("rtp_uetr_conflict");
            lock(c,"rtp-info:"+actor+":"+r.paymentInfoId());
            if(one(c,"SELECT uetr FROM iso_rtp_requests WHERE creditor=? AND payment_info_id=?",x->x.getObject(1,UUID.class),actor,r.paymentInfoId())!=null)
                throw new ClearingException("rtp_payment_info_conflict");
            if(!Boolean.TRUE.equals(one(c,"SELECT ?::timestamptz>clock_timestamp()",x->x.getBoolean(1),OffsetDateTime.ofInstant(r.expiry(),java.time.ZoneOffset.UTC))))
                throw new ClearingException("rtp_expired");
            if(!Boolean.TRUE.equals(one(c,"SELECT count(*)=2 FROM lock_ipn_participants(?,?) WHERE status='ACTIVE'",x->x.getBoolean(1),r.payer(),actor)))
                throw new ClearingException("participant_unavailable");
            update(c,"INSERT INTO iso_rtp_requests(uetr,payer,creditor,message_id,payment_info_id,end_to_end_id,amount,party_digest,execution_at,expires_at,body_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                r.uetr(),r.payer(),actor,r.messageId(),r.paymentInfoId(),r.endToEnd(),r.amount(),r.partyDigest(),
                OffsetDateTime.ofInstant(r.execution(),java.time.ZoneOffset.UTC),OffsetDateTime.ofInstant(r.expiry(),java.time.ZoneOffset.UTC),hash);
            return new Result(r.uetr(),"PDNG",null);
        }
        if(message instanceof IsoProfile.RequestDecision d){
            assertCaseOpen(c,actor,d.creditor());
            Rtp r=rtp(c,d.uetr());
            if(r==null||!actor.equals(r.payer())||!d.creditor().equals(r.creditor()))throw new ClearingException("rtp_not_found");
            if(!r.msg().equals(d.originalMessage())||!r.info().equals(d.paymentInfoId())||!r.end().equals(d.endToEnd()))
                throw new ClearingException("iso_reference_mismatch");
            if(r.expired())throw new ClearingException("rtp_expired");
            if(r.decision()!=null)throw new ClearingException("rtp_already_decided");
            if(!"PDNG".equals(d.code()))update(c,"INSERT INTO iso_rtp_decisions(uetr,payer,message_id,outcome,reason,body_hash) VALUES(?,?,?,?,?,?)",
                d.uetr(),actor,d.messageId(),d.code(),d.reason(),hash);
            // Receipt acknowledges only case processing, never payment settlement.
            return new Result(d.uetr(),"PDNG",null);
        }
        return null;
    }
}
