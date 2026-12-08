package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import java.sql.*;
import java.time.ZoneOffset;
import java.util.UUID;
import javax.sql.DataSource;

/** Durable intake only. The sole result is a pending-funding receipt; no balance or funded status. */
public final class ClaimIntake {
    private final DataSource db;
    private final SigningDomain domain;
    public record Receipt(UUID id,String state){}
    public ClaimIntake(DataSource db,SigningDomain domain){
        this.db=java.util.Objects.requireNonNull(db);this.domain=java.util.Objects.requireNonNull(domain);
    }
    public Receipt submit(ClaimIntent intent)throws Exception{
        return submit(intent,null);
    }
    public Receipt submitForeign(ClaimIntent intent,UUID quote)throws Exception{
        return submit(intent,java.util.Objects.requireNonNull(quote));
    }
    private Receipt submit(ClaimIntent intent,UUID quote)throws Exception{
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                try(var p=c.prepareStatement(quote==null?"SELECT public.claim_intake_submit(?,?,?,?,?,?,?,?,?,?)":"SELECT public.claim_fx_bind(?,?,?,?,?,?,?,?,?,?,?)")){
                    int i=1;if(quote!=null)p.setObject(i++,quote);
                    p.setObject(i++,intent.id());p.setString(i++,intent.platform());p.setObject(i++,intent.platformReference());
                    p.setString(i++,intent.sponsor());p.setInt(i++,intent.subject().version());p.setString(i++,intent.subject().digest());
                    p.setBigDecimal(i++,intent.amount());p.setString(i++,intent.purpose().name());p.setObject(i++,intent.expiresAt().atOffset(ZoneOffset.UTC));
                    p.setString(i,intent.digest(domain));p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var r=p.executeQuery()){
                        if(!r.next()||!intent.id().equals(r.getObject(1,UUID.class)))throw new SQLException("claim receipt mismatch");
                    }
                }
                c.commit();return new Receipt(intent.id(),"PENDING_FUNDING");
            }catch(Exception e){try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;}
        }
    }
}
