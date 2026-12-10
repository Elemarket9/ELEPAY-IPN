package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Independently checks receiving-institution credit evidence. No ability to credit, settle, refund or reserve funds. */
public final class ClaimCreditAuthority {
    private final DataSource db;
    private final SigningDomain domain;
    private final TrustAnchor anchor;
    public record Receipt(UUID claim,UUID attempt,UUID evidence,String state){}
    @FunctionalInterface public interface InTransaction { void record(Connection c,Receipt receipt)throws SQLException; }
    public ClaimCreditAuthority(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.anchor=Objects.requireNonNull(anchor);
    }
    public Receipt confirm(ClaimCreditReceipt receipt,byte[] pq,byte[] ec)throws Exception{return confirm(receipt,pq,ec,null);}
    public Receipt confirm(ClaimCreditReceipt receipt,byte[] pq,byte[] ec,InTransaction onCommit)throws Exception{
        Objects.requireNonNull(receipt);
        if(!domain.equals(SigningDomain.current())||pq==null||pq.length!=ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES||
            ec==null||ec.length<ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES||ec.length>ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES)
            throw new GeneralSecurityException("invalid credit evidence");
        byte[] pqs=pq.clone(),ecs=ec.clone();
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                try(var p=c.prepareStatement("SELECT * FROM public.claim_credit_context(?,?,?,?)")){
                    p.setObject(1,receipt.claim());p.setObject(2,receipt.attempt());p.setString(3,receipt.receiver());p.setString(4,receipt.keyId());
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new GeneralSecurityException("settled claim or credit key unavailable");
                        var context=new ClaimCreditReceipt.Context(row.getString("intent_digest"),row.getString("account_digest"),row.getBigDecimal("amount"),
                            row.getString("payment_digest"),row.getString("journal_hash"),instant(row,"settled_at"));
                        var keys=new HybridVerifier.Keys(receipt.receiver(),receipt.keyId(),
                            KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(row.getBytes("ml_dsa"))),
                            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(row.getBytes("ecdsa"))),
                            instant(row,"valid_from"),instant(row,"valid_until"),false);
                        if(!receipt.verify(context,keys,KeyAttestation.decode(row.getString("attestation"),domain),anchor,domain,instant(row,"checked_at"),pqs,ecs))
                            throw new GeneralSecurityException("customer credit evidence rejected");
                    }
                }
                UUID evidence;
                try(var p=c.prepareStatement("SELECT public.claim_credit_record(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,receipt.claim());p.setObject(2,receipt.attempt());p.setString(3,receipt.receiver());p.setString(4,receipt.keyId());
                    p.setObject(5,receipt.reference());p.setObject(6,receipt.postingReference());p.setString(7,receipt.intentDigest());p.setString(8,receipt.accountDigest());
                    p.setBigDecimal(9,receipt.amount());p.setString(10,receipt.paymentDigest());p.setString(11,receipt.journalHash());
                    p.setString(12,receipt.creditedAt().toString());p.setString(13,receipt.signedAt().toString());p.setBytes(14,pqs);p.setBytes(15,ecs);
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next()||(evidence=row.getObject(1,UUID.class))==null)throw new SQLException("missing credit evidence reference");
                    }
                }
                var out=new Receipt(receipt.claim(),receipt.attempt(),evidence,"BENEFICIARY_CREDIT_ATTESTED");
                if(onCommit!=null)onCommit.record(c,out);
                c.commit();return out;
            }catch(Exception e){try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;}
        }
    }
    private static Instant instant(ResultSet row,String field)throws SQLException{return row.getObject(field,OffsetDateTime.class).toInstant();}
}
