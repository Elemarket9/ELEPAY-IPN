package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.math.BigDecimal;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/** Authority-side lookup. The authenticated institution must be supplied by the trusted transport, never the client body.
 * The result may be returned only to that institution for the verified customer's session. */
public final class ClaimDiscovery{
    private final DataSource db;
    private final SigningDomain domain;
    private final TrustAnchor anchor;
    /** intentDigest is what the identity provider and institution sign for a redemption attempt of this claim. */
    public record Summary(UUID claim,String platform,BigDecimal amount,ClaimIntent.Purpose purpose,Instant expiresAt,String intentDigest){}
    public record Page(UUID request,List<Summary> claims,UUID nextAfter){
        public Page{claims=List.copyOf(claims);}
    }
    public ClaimDiscovery(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.anchor=Objects.requireNonNull(anchor);
    }
    /** Runs inside the discovery transaction, before commit: whatever it records commits atomically with the
     * consumption of the one-use proof references, or not at all. */
    @FunctionalInterface public interface BeforeCommit{void accept(Connection c,Page page)throws SQLException;}
    public Page discover(String authenticatedInstitution,ClaimDiscoveryProof r,byte[] ipq,byte[] iec,byte[] bpq,byte[] bec)throws Exception{
        return discover(authenticatedInstitution,r,ipq,iec,bpq,bec,null);
    }
    public Page discover(String authenticatedInstitution,ClaimDiscoveryProof r,byte[] ipq,byte[] iec,byte[] bpq,byte[] bec,BeforeCommit before)throws Exception{
        Objects.requireNonNull(r);
        if(!domain.equals(SigningDomain.current())||!r.institution().equals(authenticatedInstitution)||!signature(ipq,iec)||!signature(bpq,bec))
            throw new GeneralSecurityException("discovery authentication rejected");
        byte[] ips=ipq.clone(),ies=iec.clone(),bps=bpq.clone(),bes=bec.clone();
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                int limit;
                try(var p=c.prepareStatement("SELECT * FROM public.claim_discovery_context(?,?,?,?)")){
                    p.setString(1,r.institution());p.setString(2,r.institutionKey());p.setString(3,r.provider());p.setString(4,r.providerKey());
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new GeneralSecurityException("discovery credentials unavailable");
                        var iv=keys(row,"provider",r.provider(),r.providerKey());var bank=keys(row,"bank",r.institution(),r.institutionKey());
                        if(!r.verify(authenticatedInstitution,iv,KeyAttestation.decode(row.getString("provider_attestation"),domain),bank,
                            KeyAttestation.decode(row.getString("bank_attestation"),domain),anchor,domain,instant(row,"checked_at"),
                            Duration.ofSeconds(row.getInt("max_age_seconds")),ips,ies,bps,bes))
                            throw new GeneralSecurityException("discovery proof rejected");
                        limit=row.getInt("page_limit");
                    }
                }
                var summaries=new ArrayList<Summary>();
                try(var p=c.prepareStatement("SELECT * FROM public.claim_discovery_read(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,r.request());p.setString(2,r.institution());p.setString(3,r.institutionKey());p.setString(4,r.provider());p.setString(5,r.providerKey());
                    p.setInt(6,r.subject().version());p.setString(7,r.subject().digest());
                    if(r.afterClaim()==null)p.setNull(8,Types.OTHER);else p.setObject(8,r.afterClaim());
                    if(r.onlyClaim()==null)p.setNull(9,Types.OTHER);else p.setObject(9,r.onlyClaim());
                    p.setString(10,r.biometricAt().toString());p.setString(11,r.issued().toString());p.setObject(12,r.identityReference());p.setObject(13,r.bankReference());
                    p.setBytes(14,ips);p.setBytes(15,ies);p.setBytes(16,bps);p.setBytes(17,bes);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        int hardLimit=Math.max(limit+1,Settings.getInt(Settings.Key.EVENT_PAGE_LIMIT)+1);
                        while(row.next()){
                            if(summaries.size()>=hardLimit)throw new SQLException("discovery page exceeds hard limit");
                            summaries.add(new Summary(row.getObject("claim_id",UUID.class),row.getString("platform"),row.getBigDecimal("amount"),
                                ClaimIntent.Purpose.valueOf(row.getString("purpose")),instant(row,"expires_at"),row.getString("intent_digest")));
                        }
                    }
                }
                UUID next=null;
                if(summaries.size()>limit){summaries.subList(limit,summaries.size()).clear();next=summaries.getLast().claim();}
                var page=new Page(r.request(),summaries,next);
                if(before!=null)before.accept(c,page);
                c.commit();return page;
            }catch(Exception e){try{c.rollback();}catch(SQLException failure){e.addSuppressed(failure);}throw e;}
        }
    }
    private static boolean signature(byte[] pq,byte[] ec){
        return pq!=null&&pq.length==ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES&&ec!=null&&ec.length>=ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES&&ec.length<=ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES;
    }
    private static HybridVerifier.Keys keys(ResultSet row,String prefix,String actor,String kid)throws Exception{
        return new HybridVerifier.Keys(actor,kid,KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(row.getBytes(prefix+"_pq"))),
            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(row.getBytes(prefix+"_ec"))),instant(row,prefix+"_from"),instant(row,prefix+"_until"),false);
    }
    private static Instant instant(ResultSet r,String field)throws SQLException{return r.getObject(field,OffsetDateTime.class).toInstant();}
}
