package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Independently verifies both ownership attestations against provisioned keys, then atomically registers a
 * single-use authorization. This class cannot consume a hold, submit a transfer or credit an account. */
public final class ClaimRedemptionAuthority {
    private final DataSource db;
    private final SigningDomain domain;
    private final TrustAnchor anchor;
    public record Request(RedemptionEvidence.Attempt attempt,String provider,String providerKey,String receiverKey,
                          RedemptionEvidence.Signed identity,RedemptionEvidence.Signed ownership){
        public Request{
            Objects.requireNonNull(attempt);Objects.requireNonNull(identity);Objects.requireNonNull(ownership);
            ParticipantProtocol.validateActor(provider);
            if(!provider.startsWith("IVSP-")||!validKey(providerKey)||!validKey(receiverKey)||
                identity.issued().getNano()%1000!=0||ownership.issued().getNano()%1000!=0)
                throw new IllegalArgumentException("redemption authority");
        }
        private static boolean validKey(String s){return s!=null&&s.matches("[A-Za-z0-9_-]{1,64}");}
    }
    public record Receipt(UUID claim,UUID attempt,Instant usableUntil,String state){}
    @FunctionalInterface public interface InTransaction { void record(Connection c,Receipt receipt)throws SQLException; }
    public ClaimRedemptionAuthority(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.anchor=Objects.requireNonNull(anchor);
    }
    public Receipt authorize(Request request)throws Exception{return authorize(request,null);}
    public Receipt authorize(Request request,InTransaction onCommit)throws Exception{
        if(!SigningDomain.current().equals(domain))throw new GeneralSecurityException("redemption signing domain mismatch");
        var a=request.attempt();var i=request.identity();var o=request.ownership();
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                try(var p=c.prepareStatement("SELECT * FROM public.claim_redemption_context(?,?,?,?,?)")){
                    p.setObject(1,a.claim());p.setString(2,a.receiver());p.setString(3,request.receiverKey());
                    p.setString(4,request.provider());p.setString(5,request.providerKey());p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new GeneralSecurityException("claim redemption unavailable");
                        var claim=new ClaimIntent(a.claim(),row.getString("platform"),row.getObject("platform_reference",UUID.class),row.getString("sponsor"),
                            new ClaimIdentity.Tag(row.getInt("identity_key_version"),row.getString("identity_tag")),row.getBigDecimal("amount"),
                            ClaimIntent.Purpose.valueOf(row.getString("purpose")),instant(row,"expires_at"));
                        Instant now=instant(row,"checked_at");
                        var identity=credential(row,"provider",request.provider(),request.providerKey(),i.issued(),now,RedemptionEvidence.Role.IDENTITY_PROVIDER);
                        var institution=credential(row,"receiver",a.receiver(),request.receiverKey(),o.issued(),now,RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION);
                        if(!claim.digest(domain).equals(row.getString("intent_digest"))||
                            !RedemptionEvidence.verify(claim,a,identity,i,institution,o,domain,now,Duration.ofSeconds(row.getInt("max_age_seconds"))))
                            throw new GeneralSecurityException("claim ownership evidence rejected");
                    }
                }
                Instant until;
                try(var p=c.prepareStatement("SELECT public.claim_redemption_record(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,a.id());p.setObject(2,a.claim());p.setString(3,a.receiver());p.setString(4,request.receiverKey());
                    p.setString(5,request.provider());p.setString(6,request.providerKey());p.setString(7,a.accountDigest());p.setString(8,a.claimDigest());
                    p.setObject(9,i.reference());p.setObject(10,o.reference());p.setString(11,i.issued().toString());p.setString(12,o.issued().toString());
                    p.setBytes(13,i.pq());p.setBytes(14,i.ec());p.setBytes(15,o.pq());p.setBytes(16,o.ec());p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new SQLException("redemption receipt missing");
                        until=row.getObject(1,OffsetDateTime.class).toInstant();
                    }
                }
                var receipt=new Receipt(a.claim(),a.id(),until,"AUTHORIZED_NOT_PAID");
                if(onCommit!=null)onCommit.record(c,receipt);
                c.commit();return receipt;
            }catch(Exception e){try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;}
        }
    }
    private RedemptionEvidence.Authority credential(ResultSet row,String prefix,String actor,String id,Instant signed,Instant now,
            RedemptionEvidence.Role role)throws Exception{
        var pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(row.getBytes(prefix+"_pq")));
        var ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(row.getBytes(prefix+"_ec")));
        var attestation=KeyAttestation.decode(row.getString(prefix+"_attestation"),domain);
        if(!attestation.signedBy(anchor,domain)||!attestation.covers(actor,id,pq,ec,signed)||!attestation.covers(actor,id,pq,ec,now))
            throw new GeneralSecurityException("untrusted ownership authority");
        return new RedemptionEvidence.Authority(role,new HybridVerifier.Keys(actor,id,pq,ec,instant(row,prefix+"_from"),instant(row,prefix+"_until"),false));
    }
    private static Instant instant(ResultSet row,String field)throws SQLException{return row.getObject(field,OffsetDateTime.class).toInstant();}
}
