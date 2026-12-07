package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import java.math.BigDecimal;
import java.security.GeneralSecurityException;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Platform-specific intake and status only. The certificate comes from the verified TLS peer, never a header. */
public final class PlatformClaims{
    private final DataSource db;private final SigningDomain domain;private final ClaimIdentity identity;
    public record Instruction(UUID claim,UUID reference,String ghanaCard,BigDecimal netGhs,ClaimIntent.Purpose purpose,Instant expires,UUID quote){
        public Instruction{
            Objects.requireNonNull(claim);Objects.requireNonNull(reference);Objects.requireNonNull(purpose);Objects.requireNonNull(expires);
            ghanaCard=ClaimIdentity.normalize(ghanaCard);netGhs=Money.parse(Objects.requireNonNull(netGhs).toPlainString());
        }
        @Override public String toString(){return "Instruction[redacted]";}
    }
    public record Status(UUID claim,BigDecimal amount,Instant expires,String state){}
    private record Scope(String platform,String sponsor,boolean domestic,boolean foreign){}
    public PlatformClaims(DataSource db,SigningDomain domain,ClaimIdentity identity){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.identity=Objects.requireNonNull(identity);
    }
    public void check(String certificate)throws Exception{transaction(c->{scope(c,certificate);return null;});}
    public Status submit(String certificate,Instruction r)throws Exception{
        return transaction(c->{
            var s=scope(c,certificate);
            if(r.quote()==null?!s.domestic():!s.foreign())throw new GeneralSecurityException("payout type unavailable");
            var intent=new ClaimIntent(r.claim(),s.platform(),r.reference(),s.sponsor(),identity.tag(r.ghanaCard()),r.netGhs(),r.purpose(),r.expires());
            try(var p=c.prepareStatement(r.quote()==null?"SELECT public.claim_intake_submit(?,?,?,?,?,?,?,?,?,?)":"SELECT public.claim_fx_bind(?,?,?,?,?,?,?,?,?,?,?)")){
                int i=1;if(r.quote()!=null)p.setObject(i++,r.quote());
                p.setObject(i++,intent.id());p.setString(i++,intent.platform());p.setObject(i++,intent.platformReference());p.setString(i++,intent.sponsor());
                p.setInt(i++,intent.subject().version());p.setString(i++,intent.subject().digest());p.setBigDecimal(i++,intent.amount());
                p.setString(i++,intent.purpose().name());p.setObject(i++,intent.expiresAt().atOffset(ZoneOffset.UTC));p.setString(i,intent.digest(domain));
                p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var row=p.executeQuery()){if(!row.next()||!intent.id().equals(row.getObject(1,UUID.class)))throw new SQLException("claim intake mismatch");}
            }
            return read(c,certificate,r.reference()).orElseThrow(()->new SQLException("committed claim unavailable"));
        });
    }
    public Optional<Status> status(String certificate,UUID reference)throws Exception{
        Objects.requireNonNull(reference);return transaction(c->{scope(c,certificate);return read(c,certificate,reference);});
    }
    private static Scope scope(Connection c,String cert)throws Exception{
        if(cert==null||!cert.matches("[0-9a-f]{64}"))throw new GeneralSecurityException("invalid peer");
        try(var p=c.prepareStatement("SELECT * FROM public.claim_platform_auth(?)")){
            p.setString(1,cert);p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var row=p.executeQuery()){
                if(!row.next())throw new GeneralSecurityException("platform unavailable");
                return new Scope(row.getString(1),row.getString(2),row.getBoolean(3),row.getBoolean(4));
            }
        }
    }
    private static Optional<Status> read(Connection c,String cert,UUID reference)throws SQLException{
        try(var p=c.prepareStatement("SELECT * FROM public.claim_platform_status(?,?)")){
            p.setString(1,cert);p.setObject(2,reference);p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var row=p.executeQuery()){
                if(!row.next())return Optional.empty();
                var result=new Status(row.getObject(1,UUID.class),row.getBigDecimal(2),row.getObject(3,OffsetDateTime.class).toInstant(),row.getString(4));
                return Optional.of(result);
            }
        }
    }
    @FunctionalInterface private interface Operation<T>{T run(Connection c)throws Exception;}
    private <T>T transaction(Operation<T> op)throws Exception{
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);T result=op.run(c);c.commit();return result;}
            catch(Exception e){try{c.rollback();}catch(SQLException failure){e.addSuppressed(failure);}throw e;}
        }
    }
}
