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
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                try(var p=c.prepareStatement("SELECT public.claim_intake_submit(?,?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,intent.id());p.setString(2,intent.platform());p.setObject(3,intent.platformReference());
                    p.setString(4,intent.sponsor());p.setInt(5,intent.subject().version());p.setString(6,intent.subject().digest());
                    p.setBigDecimal(7,intent.amount());p.setString(8,intent.purpose().name());p.setObject(9,intent.expiresAt().atOffset(ZoneOffset.UTC));
                    p.setString(10,intent.digest(domain));p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var r=p.executeQuery()){
                        if(!r.next()||!intent.id().equals(r.getObject(1,UUID.class)))throw new SQLException("claim receipt mismatch");
                    }
                }
                c.commit();return new Receipt(intent.id(),"PENDING_FUNDING");
            }catch(Exception e){try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;}
        }
    }
}
