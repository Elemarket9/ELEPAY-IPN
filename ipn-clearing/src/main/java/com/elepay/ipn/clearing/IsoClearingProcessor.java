package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.SecurityEvents;
import com.elepay.ipn.kernel.VerifiedInbox;
import com.elepay.ipn.ledger.JdbcClearingStore;

import java.io.IOException;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;

/** Explicit internal inbox processing. No externally callable API or polling daemon. */
public final class IsoClearingProcessor {
    private static final Pattern MEMBER=ParticipantProtocol.ID;
    private final DataSource source;
    private final IsoEnvelope envelope;
    public record Result(UUID uetr,String status,String error) {}
    private record Inbox(String operation,byte[] body,OffsetDateTime signedAt) {}
    private record Receipt(String operation,String hash,Result result) {}
    private record Rtp(String payer,String creditor,String msg,String info,String end,java.math.BigDecimal amount,
                       String digest,boolean expired,boolean executable,String decision) {}
    private record Ref(String message,String endToEnd,String transaction) {}

    public IsoClearingProcessor(DataSource source,IsoProfile profile){
        this.source=Objects.requireNonNull(source);this.envelope=new IsoEnvelope(profile);
    }

    public Result process(String actor,UUID requestId)throws SQLException,IOException,ParserConfigurationException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        if(actor==null||!MEMBER.matcher(actor).matches()||requestId==null)throw new ClearingException("invalid_request");
        try(Connection c=source.getConnection()){
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(false);
            try{
                try(var s=c.createStatement()){s.execute("SET LOCAL lock_timeout='3s'");s.execute("SET LOCAL statement_timeout='5s'");}
                lock(c,"request:"+actor+":"+requestId);
                Result existing=one(c,"SELECT uetr,status,error_code FROM iso_processing_results WHERE participant=? AND request_id=?",IsoClearingProcessor::result,actor,requestId);
                if(existing!=null){c.commit();return existing;}
                VerifiedInbox.Entry accepted=VerifiedInbox.read(c,actor,requestId);
                if(!accepted.valid()){
                    SecurityEvents.record(c,actor,requestId,accepted.securitySignal());
                    Result refused=new Result(null,null,"admission_credential_invalid");
                    insertResult(c,actor,requestId,refused);c.commit();return refused;
                }
                Inbox inbox=new Inbox(accepted.message().operation(),accepted.message().body(),
                    OffsetDateTime.ofInstant(accepted.message().timestamp(),java.time.ZoneOffset.UTC));
                Result answer;
                IsoProfile.Message message=null;
                try{message=envelope.verify(inbox.operation(),actor,inbox.signedAt().toInstant(),inbox.body());}
                catch(ClearingException e){ /* malformed requests never reach the ledger */
                    SecurityEvents.record(c,actor,requestId,"MESSAGE_REJECTED");
                    answer=new Result(null,null,e.code());insertResult(c,actor,requestId,answer);c.commit();return answer;
                }
                answer=handle(c,actor,requestId,inbox.operation(),message,inbox.body());
                if("iso_message_id_conflict".equals(answer.error()))SecurityEvents.record(c,actor,requestId,"IDENTITY_CONFLICT");
                insertResult(c,actor,requestId,answer);
                c.commit();return answer;
            }catch(SQLException|IOException|ParserConfigurationException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }


    /** Receipt-bound processing inside the caller's transaction. Shared by the native ISO 20022 inbox processing path. */
    Result handle(Connection c,String actor,UUID sourceRequest,String operation,IsoProfile.Message message,byte[] body)throws SQLException{
        Result answer;
        String hash=IsoProfile.digest(body);
        lock(c,"message:"+actor+":"+message.messageId());
        Receipt receipt=one(c,"SELECT operation,body_hash,uetr,status,error_code FROM iso_message_receipts WHERE participant=? AND message_id=?",
            r->new Receipt(r.getString("operation"),r.getString("body_hash"),result(r)),actor,message.messageId());
        if(receipt!=null){
            answer=receipt.operation().equals(operation)&&receipt.hash().equals(hash)?
                receipt.result():new Result(null,null,"iso_message_id_conflict");
        }else{
            if(message.uetr()!=null)lock(c,"uetr:"+message.uetr());
            else {
                var original=message instanceof IsoProfile.Status s?s.original():((IsoProfile.Inquiry)message).original();
                lock(c,"return:"+original.transactionId());
            }
            var savepoint=c.setSavepoint();
            try{
                answer=apply(c,actor,sourceRequest,message,hash);
            }catch(ClearingException e){
                c.rollback(savepoint);
                answer=new Result(null,null,e.code());
            }
            c.releaseSavepoint(savepoint);
            update(c,"INSERT INTO iso_message_receipts(participant,message_id,operation,body_hash,uetr,status,error_code) VALUES(?,?,?,?,?,?,?)",
                actor,message.messageId(),operation,hash,answer.uetr(),answer.status(),answer.error());
        }
        return answer;
    }

    private Result apply(Connection c,String actor,UUID sourceRequest,IsoProfile.Message message,String hash)throws SQLException{
        JdbcClearingStore ledger=new JdbcClearingStore(source).boundTo(c);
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
            var transfer=ledger.reserve(actor,credit.receiver(),credit.uetr(),credit.amount().toPlainString(),hash,sourceRequest);
            update(c,"INSERT INTO iso_transfer_reference(uetr,sender,original_message_id,end_to_end_id,transaction_id) VALUES(?,?,?,?,?)",
                    credit.uetr(),actor,credit.messageId(),credit.endToEnd(),credit.transactionId());
            TransactionIdentity.claim(c,actor,credit.uetr(),java.util.List.of(TransactionIdentity.Key.uetr(credit.uetr()),
                TransactionIdentity.Key.messageId(actor,credit.messageId()),TransactionIdentity.Key.transactionId(actor,credit.transactionId())));
            TransactionIdentity.endToEnd(c,actor,credit.uetr(),credit.endToEnd());
            if(request!=null)update(c,"INSERT INTO iso_rtp_payment_links(uetr,transfer,party_digest) VALUES(?,?,?)",credit.uetr(),credit.uetr(),credit.partyDigest());
            return state(transfer);
        }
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
            var reserved=ledger.reserve(actor,ret.receiver(),reverse,ret.amount().toPlainString(),hash,sourceRequest);
            update(c,"INSERT INTO iso_payment_returns(reverse_transfer,original_uetr,return_id,message_id,reason) VALUES(?,?,?,?,?)",
                    reverse,ret.uetr(),ret.returnId(),ret.messageId(),ret.reason());
            TransactionIdentity.claim(c,actor,reverse,java.util.List.of(TransactionIdentity.Key.returnId(actor,ret.returnId())));
            if(linked)update(c,"INSERT INTO iso_recall_return_links(reverse_transfer,original_uetr) VALUES(?,?)",reverse,ret.uetr());
            return state(reserved);
        }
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
    private static void assertCaseOpen(Connection c,String a,String b)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_assert_open(?,?),native_assert_participants_active(?,?)")){
            p.setString(1,a);p.setString(2,b);p.setString(3,a);p.setString(4,b);p.execute();
        }
    }
    private static Rtp rtp(Connection c,UUID uetr)throws SQLException{
        return one(c,"""
            SELECT r.payer,r.creditor,r.message_id,r.payment_info_id,r.end_to_end_id,r.amount,r.party_digest,
                   r.expires_at<=clock_timestamp(),r.execution_at<=clock_timestamp(),d.outcome
            FROM iso_rtp_requests r LEFT JOIN iso_rtp_decisions d USING(uetr) WHERE r.uetr=?
            """,x->new Rtp(x.getString(1),x.getString(2),x.getString(3),x.getString(4),x.getString(5),x.getBigDecimal(6),
                          x.getString(7),x.getBoolean(8),x.getBoolean(9),x.getString(10)),uetr);
    }
    private static Result state(JdbcClearingStore.Transfer t){
        return new Result(t.id(),switch(t.state()){case SETTLED_FINAL->"ACSC";case REJECTED->"RJCT";default->"PDNG";},null);
    }
    private static Ref reference(Connection c,UUID uetr)throws SQLException{
        return one(c,"SELECT original_message_id,end_to_end_id,transaction_id FROM iso_transfer_reference WHERE uetr=?",
            r->new Ref(r.getString(1),r.getString(2),r.getString(3)),uetr);
    }
    private static Result result(ResultSet r)throws SQLException{return new Result(r.getObject("uetr",UUID.class),r.getString("status"),r.getString("error_code"));}
    private static void insertResult(Connection c,String actor,UUID id,Result r)throws SQLException{
        update(c,"INSERT INTO iso_processing_results(participant,request_id,uetr,status,error_code) VALUES(?,?,?,?,?)",
            actor,id,r.uetr(),r.status(),r.error());
    }
    private static void lock(Connection c,String key)throws SQLException{
        try(var p=c.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){p.setString(1,key);p.execute();}
    }
    private static void update(Connection c,String sql,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){bind(p,args);if(p.executeUpdate()!=1)throw new SQLException("unexpected ISO write count");}
    }
    private static <T>T one(Connection c,String sql,Read<T> read,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){bind(p,args);try(var r=p.executeQuery()){
            if(!r.next())return null;T value=read.get(r);if(r.next())throw new SQLException("unexpected ISO row count");return value;}}
    }
    private static void bind(java.sql.PreparedStatement p,Object... args)throws SQLException{for(int i=0;i<args.length;i++)p.setObject(i+1,args[i]);}
    @FunctionalInterface private interface Read<T>{T get(ResultSet r)throws SQLException;}
}
