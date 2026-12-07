package com.elepay.ipn.ledger;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import javax.sql.DataSource;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Narrow clearing-only entry points. A reserve consumes a verified funding instruction, never caller-supplied money terms. */
public final class ClaimReservations {
    private final DataSource db;
    public ClaimReservations(DataSource db){this.db=Objects.requireNonNull(db);}
    public enum State { RESERVED, EXPIRED, CONVERTED, LOCAL_PENDING, LOCAL_COMPLETED }
    public State reserve(UUID claim)throws SQLException{return run("SELECT public.ipn_claim_reserve(?)",claim);}
    public State expire(UUID claim)throws SQLException{return run("SELECT public.ipn_claim_expire(?)",claim);}
    public State finishLocal(UUID claim)throws SQLException{return run("SELECT public.ipn_claim_local_finish(?)",claim);}
    /** Commits the non-reversible local dispatch fence before any bank-side posting may begin. */
    public java.time.Instant beginLocal(UUID attempt)throws SQLException{
        Objects.requireNonNull(attempt);
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);
                java.time.Instant at;
                try(var p=c.prepareStatement("SELECT public.ipn_claim_local_begin(?)")){
                    p.setObject(1,attempt);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new SQLException("local dispatch receipt missing");
                        at=row.getObject(1,java.time.OffsetDateTime.class).toInstant();
                    }
                }
                c.commit();return at;
            }catch(SQLException|RuntimeException e){try{c.rollback();}catch(SQLException failure){e.addSuppressed(failure);}throw e;}
        }
    }
    private State run(String sql,UUID claim)throws SQLException{
        Objects.requireNonNull(claim);
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);
                State result;
                try(var p=c.prepareStatement(sql)){
                    p.setObject(1,claim);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var r=p.executeQuery()){if(!r.next())throw new SQLException("claim reservation missing");result=State.valueOf(r.getString(1));}
                }
                c.commit();return result;
            }catch(SQLException|RuntimeException e){try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;}
        }
    }
}
