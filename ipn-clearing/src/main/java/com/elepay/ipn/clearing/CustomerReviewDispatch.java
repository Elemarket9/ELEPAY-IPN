package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.SecurityEvents;
import com.elepay.ipn.kernel.VerifiedInbox;

import java.sql.SQLException;
import java.util.UUID;
import javax.sql.DataSource;

/** Bank review worker independently verifies dedicated review-key signatures. */
public final class CustomerReviewDispatch {
    private final DataSource source;
    public CustomerReviewDispatch(DataSource source){this.source=source;}
    public boolean runOnce(String actor)throws SQLException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        UUID id;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT claim_customer_review(?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
            try(var r=p.executeQuery()){r.next();id=r.getObject(1,UUID.class);}
        }
        if(id==null)return false;
        try(var c=source.getConnection()){
            c.setAutoCommit(false);
            try{
                try(var s=c.createStatement()){s.execute("SET LOCAL lock_timeout='"+Settings.get(Settings.Key.DB_LOCK_TIMEOUT_MS)+"ms'");s.execute("SET LOCAL statement_timeout='"+Settings.get(Settings.Key.DB_STATEMENT_TIMEOUT_MS)+"ms'");}
                try(var p=c.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){
                    p.setString(1,"customer-review:"+actor+":"+id);p.execute();
                }
                try(var p=c.prepareStatement("SELECT 1 FROM customer_review_receipts WHERE participant=? AND request_id=?")){
                    p.setString(1,actor);p.setObject(2,id);
                    try(var r=p.executeQuery()){if(r.next()){c.commit();return true;}}
                }
                var entry=VerifiedInbox.read(c,actor,id);
                boolean accepted=false;
                if(!entry.valid())SecurityEvents.record(c,actor,id,entry.securitySignal());
                if(entry.valid()){
                    var save=c.setSavepoint();
                    try{
                        ParticipantProtocol.validateBody(entry.message().operation(),entry.message().body());
                        try(var p=c.prepareStatement("SELECT apply_customer_review(?,?)")){
                            p.setString(1,actor);p.setObject(2,id);p.execute();
                        }
                        accepted=true;
                    }catch(IllegalArgumentException e){c.rollback(save);}
                    catch(SQLException e){if(!"P3103".equals(e.getSQLState()))throw e;c.rollback(save);}
                    c.releaseSavepoint(save);
                }
                if(entry.valid()&&!accepted)SecurityEvents.record(c,actor,id,"MESSAGE_REJECTED");
                try(var p=c.prepareStatement("INSERT INTO customer_review_receipts VALUES(?,?,?)")){
                    p.setString(1,actor);p.setObject(2,id);p.setString(3,accepted?"ACCEPTED":"DENIED");p.executeUpdate();
                }
                c.commit();return true;
            }catch(SQLException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }
}
