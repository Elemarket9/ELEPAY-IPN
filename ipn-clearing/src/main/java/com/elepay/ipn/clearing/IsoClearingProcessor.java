package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.SecurityEvents;
import com.elepay.ipn.kernel.VerifiedInbox;
import com.elepay.ipn.ledger.JdbcClearingStore;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;

import static com.elepay.ipn.clearing.ClearingSql.*;

/** Explicit internal inbox processing. No externally callable API or polling daemon. */
public final class IsoClearingProcessor {
    private static final Pattern MEMBER=ParticipantProtocol.ID;
    private final DataSource source;
    private final IsoEnvelope envelope;
    public record Result(UUID uetr,String status,String error) {}
    private record Inbox(String operation,byte[] body,OffsetDateTime signedAt) {}
    private record Receipt(String operation,String hash,Result result) {}

    public IsoClearingProcessor(DataSource source,IsoProfile profile){
        this.source=Objects.requireNonNull(source);this.envelope=new IsoEnvelope(profile);
    }

    public Result process(String actor,UUID requestId)throws SQLException,IOException,ParserConfigurationException{
        long started=System.nanoTime();
        try{
            return processInternal(actor,requestId,started);
        }catch(SQLException|IOException|ParserConfigurationException|RuntimeException|Error failure){
            // No committed receipt is asserted on an exception; dispatch may retry this attempt.
            com.elepay.ipn.kernel.AuditLog.event("clearing.attempt",actor,requestId,null,
                com.elepay.ipn.kernel.AuditLog.failureCode(failure),started,"process");
            throw failure;
        }
    }

    private Result processInternal(String actor,UUID requestId,long started)throws SQLException,IOException,ParserConfigurationException{
        Settings.requireOperationalMode();
        if(actor==null||!MEMBER.matcher(actor).matches()||requestId==null)throw new ClearingException("invalid_request");
        try(Connection c=source.getConnection()){
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);
                lock(c,"request:"+actor+":"+requestId);
                Result existing=one(c,"SELECT uetr,status,error_code FROM iso_processing_results WHERE participant=? AND request_id=?",ClearingSql::result,actor,requestId);
                if(existing!=null){c.commit();audit(actor,requestId,existing,started,"replay");return existing;}
                VerifiedInbox.Entry accepted=VerifiedInbox.read(c,actor,requestId);
                if(!accepted.valid()){
                    SecurityEvents.record(c,actor,requestId,accepted.securitySignal());
                    Result refused=new Result(null,null,"admission_credential_invalid");
                    insertResult(c,actor,requestId,refused);c.commit();audit(actor,requestId,refused,started,"unverified");return refused;
                }
                Inbox inbox=new Inbox(accepted.message().operation(),accepted.message().body(),
                    OffsetDateTime.ofInstant(accepted.message().timestamp(),java.time.ZoneOffset.UTC));
                Result answer;
                IsoProfile.Message message=null;
                try{message=envelope.verify(inbox.operation(),actor,inbox.signedAt().toInstant(),inbox.body());}
                catch(ClearingException e){ /* malformed requests never reach the ledger */
                    SecurityEvents.record(c,actor,requestId,"MESSAGE_REJECTED");
                    answer=new Result(null,null,e.code());insertResult(c,actor,requestId,answer);c.commit();audit(actor,requestId,answer,started,inbox.operation());return answer;
                }
                answer=handle(c,actor,requestId,inbox.operation(),message,inbox.body(),accepted);
                if("iso_message_id_conflict".equals(answer.error()))SecurityEvents.record(c,actor,requestId,"IDENTITY_CONFLICT");
                insertResult(c,actor,requestId,answer);
                c.commit();audit(actor,requestId,answer,started,inbox.operation());return answer;
            }catch(SQLException|IOException|ParserConfigurationException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }

    private static void audit(String actor,UUID request,Result result,long started,String operation){
        com.elepay.ipn.kernel.AuditLog.event("clearing.message",actor,request,result.uetr(),
            result.error()!=null?result.error():result.status()!=null?result.status():"COMPLETE",started,operation);
    }

    /** Receipt-bound processing inside the caller's transaction. Shared by the native ISO 20022 inbox processing path. */
    Result handle(Connection c,String actor,UUID sourceRequest,String operation,IsoProfile.Message message,byte[] body)throws SQLException{
        return handle(c,actor,sourceRequest,operation,message,body,null);
    }

    Result handle(Connection c,String actor,UUID sourceRequest,String operation,IsoProfile.Message message,byte[] body,VerifiedInbox.Entry accepted)throws SQLException{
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
                answer=apply(c,actor,sourceRequest,message,hash,accepted);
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

    private Result apply(Connection c,String actor,UUID sourceRequest,IsoProfile.Message message,String hash,VerifiedInbox.Entry accepted)throws SQLException{
        JdbcClearingStore ledger=new JdbcClearingStore(source).boundTo(c);
        Result r;
        if((r=RequestToPayFlow.apply(c,actor,sourceRequest,message,hash,ledger))!=null)return r;
        if((r=CreditFlow.apply(c,actor,sourceRequest,message,hash,ledger,accepted))!=null)return r;
        if((r=RecallFlow.apply(c,actor,sourceRequest,message,hash,ledger))!=null)return r;
        if((r=ReturnFlow.apply(c,actor,sourceRequest,message,hash,ledger,accepted))!=null)return r;
        return StatusFlow.apply(c,actor,message,ledger);
    }
}
