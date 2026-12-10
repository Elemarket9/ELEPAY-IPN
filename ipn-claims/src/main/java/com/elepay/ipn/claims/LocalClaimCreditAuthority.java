package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Evidence only. Financial release remains exclusive to clearing. */
public final class LocalClaimCreditAuthority{
    private final DataSource db;
    private final SigningDomain domain;
    private final TrustAnchor anchor;
    @FunctionalInterface public interface InTransaction { void record(Connection c,UUID evidence)throws SQLException; }
    public LocalClaimCreditAuthority(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.anchor=Objects.requireNonNull(anchor);
    }
    public UUID confirm(LocalClaimCredit r,byte[] pq,byte[] ec)throws Exception{return confirm(r,pq,ec,null);}
    public UUID confirm(LocalClaimCredit r,byte[] pq,byte[] ec,InTransaction onCommit)throws Exception{
        Objects.requireNonNull(r);
        if(!domain.equals(SigningDomain.current())||pq==null||pq.length!=ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES||
            ec==null||ec.length<ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES||ec.length>ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES)
            throw new GeneralSecurityException("invalid local evidence");
        byte[] ps=pq.clone(),es=ec.clone();
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                try(var p=c.prepareStatement("SELECT * FROM public.claim_local_credit_context(?,?,?,?)")){
                    p.setObject(1,r.claim());p.setObject(2,r.attempt());p.setString(3,r.receiver());p.setString(4,r.keyId());
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new GeneralSecurityException("local dispatch or credit key unavailable");
                        var keys=new HybridVerifier.Keys(r.receiver(),r.keyId(),KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(row.getBytes("ml_dsa"))),
                            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(row.getBytes("ecdsa"))),instant(row,"valid_from"),instant(row,"valid_until"),false);
                        if(!r.verify(row.getString("intent_digest"),row.getString("account_digest"),row.getBigDecimal("amount"),instant(row,"dispatched_at"),
                            keys,KeyAttestation.decode(row.getString("attestation"),domain),anchor,domain,instant(row,"checked_at"),ps,es))
                            throw new GeneralSecurityException("local credit evidence rejected");
                    }
                }
                UUID evidence;
                try(var p=c.prepareStatement("SELECT public.claim_local_credit_record(?,?,?,?,?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,r.claim());p.setObject(2,r.attempt());p.setString(3,r.receiver());p.setString(4,r.keyId());
                    p.setObject(5,r.reference());p.setObject(6,r.postingReference());p.setString(7,r.intentDigest());p.setString(8,r.accountDigest());
                    p.setBigDecimal(9,r.amount());p.setString(10,r.creditedAt().toString());p.setString(11,r.signedAt().toString());p.setBytes(12,ps);p.setBytes(13,es);
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){if(!row.next()||(evidence=row.getObject(1,UUID.class))==null)throw new SQLException("local receipt missing");}
                }
                if(onCommit!=null)onCommit.record(c,evidence);
                c.commit();return evidence;
            }catch(Exception e){try{c.rollback();}catch(SQLException failure){e.addSuppressed(failure);}throw e;}
        }
    }
    private static Instant instant(ResultSet r,String field)throws SQLException{return r.getObject(field,OffsetDateTime.class).toInstant();}
}
