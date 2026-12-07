package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.SecurityEvents;
import com.elepay.ipn.kernel.VerifiedInbox;

import java.sql.SQLException;
import java.util.UUID;
import javax.sql.DataSource;

/** Non-financial mutation worker independently verifies both immutable signatures. */
public final class VerifiedCopDispatch {
    private final DataSource source;
    public VerifiedCopDispatch(DataSource source){this.source=source;}
    public boolean runOnce(String actor)throws SQLException{
        com.elepay.ipn.kernel.Settings.requireOperationalMode();
        UUID id;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT claim_verified_cop(?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
            try(var r=p.executeQuery()){r.next();id=r.getObject(1,UUID.class);}
        }
        if(id==null)return false;
        long started=System.nanoTime();
        try(var c=source.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);
                try(var p=c.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){
                    p.setString(1,"cop:"+actor+":"+id);p.execute();
                }
                try(var p=c.prepareStatement("SELECT 1 FROM verified_cop_receipts WHERE participant=? AND request_id=?")){
                    p.setString(1,actor);p.setObject(2,id);
                    try(var r=p.executeQuery()){if(r.next()){c.commit();com.elepay.ipn.kernel.AuditLog.event("clearing.cop",actor,id,null,"ALREADY_COMPLETE",started,"cop");return true;}}
                }
                var entry=VerifiedInbox.read(c,actor,id);
                boolean accepted=false;
                if(!entry.valid())SecurityEvents.record(c,actor,id,entry.securitySignal());
                if(entry.valid()){
                    var save=c.setSavepoint();
                    try{
                        ParticipantProtocol.validateBody(entry.message().operation(),entry.message().body());
                        try(var p=c.prepareStatement("SELECT apply_verified_cop(?,?)")){
                            p.setString(1,actor);p.setObject(2,id);p.execute();
                        }
                        accepted=true;
                    }catch(IllegalArgumentException e){c.rollback(save);}
                    catch(SQLException e){if(!"P1702".equals(e.getSQLState()))throw e;c.rollback(save);}
                    c.releaseSavepoint(save);
                }
                if(entry.valid()&&!accepted)SecurityEvents.record(c,actor,id,"MESSAGE_REJECTED");
                try(var p=c.prepareStatement("INSERT INTO verified_cop_receipts VALUES(?,?,?)")){
                    p.setString(1,actor);p.setObject(2,id);p.setString(3,accepted?"ACCEPTED":"DENIED");p.executeUpdate();
                }
                c.commit();
                if(accepted)com.elepay.ipn.kernel.Database.wakeAfterCommit(c,"SELECT clearing_wake_cop(?,?)",actor,id);
                com.elepay.ipn.kernel.AuditLog.event("clearing.cop",actor,id,null,accepted?"ACCEPTED":"DENIED",started,"cop");
                return true;
            }catch(SQLException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }
}
