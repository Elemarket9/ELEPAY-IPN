package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Execute on the independent financial authority host, never the platform intake host. */
public final class ClaimFundingAuthority {
    private final DataSource db;
    private final SigningDomain domain;
    private final TrustAnchor anchor;
    public record Receipt(UUID claim,String state){}
    public ClaimFundingAuthority(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.anchor=Objects.requireNonNull(anchor);
    }
    public Receipt authorize(ClaimFundingAuthorization.Request r)throws Exception{
        if(!SigningDomain.current().equals(domain))throw new GeneralSecurityException("authority signing domain mismatch");
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                try(var p=c.prepareStatement("SELECT * FROM public.claim_funding_context(?,?,?,?)")){
                    p.setObject(1,r.claim());p.setString(2,r.sponsor());p.setString(3,r.keyId());p.setString(4,r.certificateFingerprint());
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new GeneralSecurityException("claim or sponsor credentials unavailable");
                        var intent=new ClaimIntent(r.claim(),row.getString("platform"),row.getObject("platform_reference",UUID.class),
                            row.getString("sponsor"),new ClaimIdentity.Tag(row.getInt("identity_key_version"),row.getString("identity_tag")),
                            row.getBigDecimal("amount"),ClaimIntent.Purpose.valueOf(row.getString("purpose")),instant(row,"expires_at"));
                        var keys=new HybridVerifier.Keys(r.sponsor(),r.keyId(),
                            KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(row.getBytes("ml_dsa"))),
                            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(row.getBytes("ecdsa"))),
                            instant(row,"valid_from"),instant(row,"valid_until"),false);
                        if(!intent.digest(domain).equals(row.getString("intent_digest"))||
                            !ClaimFundingAuthorization.verify(intent,r,keys,KeyAttestation.decode(row.getString("attestation"),domain),anchor,domain,instant(row,"checked_at")))
                            throw new GeneralSecurityException("invalid sponsor authorization");
                    }
                }
                try(var p=c.prepareStatement("SELECT public.claim_funding_record(?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,r.claim());p.setString(2,r.sponsor());p.setObject(3,r.request());p.setString(4,r.keyId());
                    p.setString(5,r.certificateFingerprint());p.setString(6,r.issued().toString());p.setString(7,r.intentDigest());
                    p.setBytes(8,r.pq());p.setBytes(9,r.ec());p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next()||!r.claim().equals(row.getObject(1,UUID.class)))throw new SQLException("funding receipt mismatch");
                    }
                }
                c.commit();return new Receipt(r.claim(),"AUTHORIZED_NOT_RESERVED");
            }catch(Exception e){try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;}
        }
    }
    private static Instant instant(ResultSet row,String field)throws SQLException{return row.getObject(field,OffsetDateTime.class).toInstant();}
}
