package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Independent evidence admission, never a money release. */
public final class LocalNoncreditAuthority{
    private final DataSource db;private final SigningDomain domain;private final TrustAnchor anchor;
    @FunctionalInterface public interface InTransaction { void record(Connection c,UUID closure)throws SQLException; }
    public LocalNoncreditAuthority(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.anchor=Objects.requireNonNull(anchor);
    }
    public UUID confirm(LocalNoncreditEvidence e,byte[] cpq,byte[] cec,byte[] rpq,byte[] rec)throws Exception{
        return confirm(e,cpq,cec,rpq,rec,null);
    }
    public UUID confirm(LocalNoncreditEvidence e,byte[] cpq,byte[] cec,byte[] rpq,byte[] rec,InTransaction onCommit)throws Exception{
        Objects.requireNonNull(e);
        if(!domain.equals(SigningDomain.current())||!size(cpq,cec)||!size(rpq,rec))throw new GeneralSecurityException("invalid noncredit signatures");
        byte[] a=cpq.clone(),b=cec.clone(),x=rpq.clone(),y=rec.clone();
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                try(var p=c.prepareStatement("SELECT * FROM public.claim_local_noncredit_context(?,?,?,?,?)")){
                    p.setObject(1,e.claim());p.setObject(2,e.attempt());p.setString(3,e.receiver());p.setString(4,e.controlKey());p.setString(5,e.reconcileKey());
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var r=p.executeQuery()){
                        if(!r.next()||!e.verify(r.getString("intent_digest"),r.getString("account_digest"),r.getBigDecimal("amount"),instant(r,"dispatched_at"),
                            keys(r,"control",e.receiver(),e.controlKey()),KeyAttestation.decode(r.getString("control_attestation"),domain),
                            keys(r,"reconcile",e.receiver(),e.reconcileKey()),KeyAttestation.decode(r.getString("reconcile_attestation"),domain),
                            anchor,domain,instant(r,"checked_at"),a,b,x,y))throw new GeneralSecurityException("noncredit evidence rejected");
                    }
                }
                try(var p=c.prepareStatement("SELECT public.claim_local_noncredit_record(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,e.claim());p.setObject(2,e.attempt());p.setString(3,e.receiver());p.setString(4,e.controlKey());p.setString(5,e.reconcileKey());
                    p.setObject(6,e.closure());p.setObject(7,e.controlReference());p.setObject(8,e.reconcileReference());p.setString(9,e.intentDigest());
                    p.setString(10,e.accountDigest());p.setBigDecimal(11,e.amount());p.setString(12,e.closedAt().toString());p.setString(13,e.signedAt().toString());
                    p.setBytes(14,a);p.setBytes(15,b);p.setBytes(16,x);p.setBytes(17,y);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var r=p.executeQuery()){if(!r.next()||!e.closure().equals(r.getObject(1,UUID.class)))throw new SQLException("noncredit receipt mismatch");}
                }
                if(onCommit!=null)onCommit.record(c,e.closure());
                c.commit();return e.closure();
            }catch(Exception failure){try{c.rollback();}catch(SQLException rollback){failure.addSuppressed(rollback);}throw failure;}
        }
    }
    private static boolean size(byte[] p,byte[] e){return p!=null&&p.length==ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES&&e!=null&&e.length>=ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES&&e.length<=ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES;}
    private static HybridVerifier.Keys keys(ResultSet r,String prefix,String actor,String kid)throws Exception{
        return new HybridVerifier.Keys(actor,kid,KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes(prefix+"_pq"))),
            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes(prefix+"_ec"))),instant(r,prefix+"_from"),instant(r,prefix+"_until"),false);
    }
    private static Instant instant(ResultSet r,String field)throws SQLException{return r.getObject(field,OffsetDateTime.class).toInstant();}
}
