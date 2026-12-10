package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Verifies two independent receipts; does not increase liquidity or reserve funds. */
public final class FxExecutionAuthority{
    private final DataSource db;private final SigningDomain domain;private final TrustAnchor anchor;
    public FxExecutionAuthority(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.anchor=Objects.requireNonNull(anchor);
    }
    public UUID confirm(FxExecutionEvidence e,byte[] ppq,byte[] pec,byte[] spq,byte[] sec)throws Exception{
        Objects.requireNonNull(e);
        if(!domain.equals(SigningDomain.current())||!size(ppq,pec)||!size(spq,sec))throw new GeneralSecurityException("invalid FX execution proof");
        ppq=ppq.clone();pec=pec.clone();spq=spq.clone();sec=sec.clone();
        var r=e.request();
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                try(var p=c.prepareStatement("SELECT * FROM public.claim_fx_execution_context(?,?,?,?)")){
                    p.setObject(1,r.claim());p.setObject(2,r.quote());p.setString(3,e.partnerKey());p.setString(4,e.sponsorKey());
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new GeneralSecurityException("bound FX quote unavailable");
                        if(!r.platform().equals(row.getString("platform"))||!r.platformReference().equals(row.getObject("platform_reference",UUID.class))||
                            !r.sponsor().equals(row.getString("sponsor"))||!r.currency().equals(row.getString("currency"))||
                            r.sourceAmount().compareTo(row.getBigDecimal("source_amount"))!=0||!e.partner().equals(row.getString("partner"))||
                            !e.partnerReference().equals(row.getObject("partner_reference",UUID.class))||e.rate().compareTo(row.getBigDecimal("rate"))!=0||
                            e.price().gross().compareTo(row.getBigDecimal("gross_ghs"))!=0||e.price().markupBps()!=row.getInt("markup_bps")||
                            e.price().markup().compareTo(row.getBigDecimal("markup_ghs"))!=0||e.price().net().compareTo(row.getBigDecimal("net_ghs"))!=0||
                            !e.intentDigest().equals(row.getString("intent_digest"))||e.executedAt().isBefore(instant(row,"bound_at"))||
                            !e.executedAt().isBefore(instant(row,"quote_expiry"))||
                            !e.verify(keys(row,"partner",e.partner(),e.partnerKey()),KeyAttestation.decode(row.getString("partner_attestation"),domain),
                                keys(row,"sponsor",r.sponsor(),e.sponsorKey()),KeyAttestation.decode(row.getString("sponsor_attestation"),domain),
                                anchor,domain,instant(row,"checked_at"),ppq,pec,spq,sec))
                            throw new GeneralSecurityException("FX execution evidence rejected");
                    }
                }
                try(var p=c.prepareStatement("SELECT public.claim_fx_execution_record(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,r.claim());p.setObject(2,r.quote());p.setString(3,e.partnerKey());p.setString(4,e.sponsorKey());
                    p.setObject(5,e.executionReference());p.setObject(6,e.allocationReference());p.setObject(7,e.partnerProof());p.setObject(8,e.sponsorProof());
                    p.setString(9,e.intentDigest());p.setString(10,e.executedAt().toString());p.setString(11,e.allocatedAt().toString());
                    p.setString(12,e.signedAt().toString());p.setBytes(13,ppq);p.setBytes(14,pec);p.setBytes(15,spq);p.setBytes(16,sec);
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){if(!row.next()||!r.claim().equals(row.getObject(1,UUID.class)))throw new SQLException("FX execution receipt mismatch");}
                }
                c.commit();return r.claim();
            }catch(Exception failure){try{c.rollback();}catch(SQLException rollback){failure.addSuppressed(rollback);}throw failure;}
        }
    }
    private static boolean size(byte[] p,byte[] e){return p!=null&&p.length==ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES&&e!=null&&e.length>=ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES&&e.length<=ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES;}
    private static HybridVerifier.Keys keys(ResultSet r,String prefix,String actor,String key)throws Exception{
        return new HybridVerifier.Keys(actor,key,KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes(prefix+"_pq"))),
            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes(prefix+"_ec"))),instant(r,prefix+"_from"),instant(r,prefix+"_until"),false);
    }
    private static Instant instant(ResultSet r,String f)throws SQLException{return r.getObject(f,OffsetDateTime.class).toInstant();}
}
