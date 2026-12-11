package com.elepay.ipn.clearing;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ParticipantProtocol;

import java.io.IOException;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;

/** Durable at-least-once native dispatch. The existing atomic processor owns financial idempotency. */
public final class NativeDispatch {
    private final DataSource source;
    private final IsoClearingProcessor processor;
    public NativeDispatch(DataSource source,IsoProfile profile){
        this.source=Objects.requireNonNull(source);
        this.processor=new IsoClearingProcessor(source,profile);
    }
    /** One bounded claim. A crash or transient failure leaves a lease that expires in PostgreSQL. */
    public boolean runOnce(String actor)throws SQLException,IOException,ParserConfigurationException{
        return runBatch(actor,1)>0;
    }

    /** Claim up to maxCount pending requests in one commit and process each in its own transaction. */
    public int runBatch(String actor,int maxCount)throws SQLException,IOException,ParserConfigurationException{
        com.elepay.ipn.kernel.Settings.requireOperationalMode();
        ParticipantProtocol.validateActor(actor);
        var claimed=new java.util.ArrayList<UUID>();
        if(maxCount<=1){
            try(var c=source.getConnection();var p=c.prepareStatement("SELECT claim_native_dispatch(?)")){
                p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
                try(var r=p.executeQuery()){if(r.next()){UUID id=r.getObject(1,UUID.class);if(id!=null)claimed.add(id);}}
            }
        }else{
            try(var c=source.getConnection();var p=c.prepareStatement("SELECT claim_native_dispatch_batch(?,?)")){
                p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setInt(2,maxCount);
                try(var r=p.executeQuery()){while(r.next()){UUID id=r.getObject(1,UUID.class);if(id!=null)claimed.add(id);}}
            }
        }
        if(claimed.isEmpty())return 0;
        int handled=0;
        Exception deferred=null;
        for(UUID request:claimed){
            long started=System.nanoTime();
            try{
                processor.process(actor,request);
                handled++;
            }
            catch(SQLException|IOException|ParserConfigurationException|RuntimeException failure){
                // A message that keeps failing would otherwise be retried every lease forever and the bank would never get
                // an answer. After dispatch_max_attempts it gets a final processing_failed result; nothing was reserved,
                // because every failed attempt rolled back.
                // An infrastructure failure is not a financial decision. Production retains the leased
                // request for recovery even after the warning threshold, rather than inventing a final receipt.
                boolean isExhausted=false;
                try{isExhausted=exhausted(actor,request);}
                catch(SQLException secondary){failure.addSuppressed(secondary);throw failure;}
                if(com.elepay.ipn.kernel.RuntimeMode.isProduction()){
                    if(isExhausted)System.err.println("Production dispatch requires operator investigation: "+actor+" request "+request);
                    if(deferred==null)deferred=failure; else deferred.addSuppressed(failure);
                    continue;
                }
                if(!isExhausted){
                    if(deferred==null)deferred=failure; else deferred.addSuppressed(failure);
                    continue;
                }
                try(var c=source.getConnection();var p=c.prepareStatement(
                        "INSERT INTO iso_processing_results(participant,request_id,uetr,status,error_code) VALUES(?,?,NULL,NULL,'processing_failed') ON CONFLICT DO NOTHING")){
                    p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,request);p.executeUpdate();
                }
                com.elepay.ipn.kernel.AuditLog.event("clearing.message",actor,request,null,"processing_failed",started,
                    "dispatch");
                System.err.println("Dispatch gave up on "+actor+" request "+request+" after the maximum attempts: "
                    +(failure instanceof SQLException s?s.getSQLState():failure.getClass().getSimpleName()));
                handled++;
            }
        }
        if(deferred!=null){
            if(deferred instanceof SQLException s)throw s;
            if(deferred instanceof IOException io)throw io;
            if(deferred instanceof ParserConfigurationException pc)throw pc;
            throw (RuntimeException)deferred;
        }
        return handled;
    }
    private boolean exhausted(String actor,UUID request)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement(
                "SELECT native_dispatch_exhausted(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,request);
            try(var r=p.executeQuery()){return r.next()&&r.getBoolean(1);}
        }
    }
}
