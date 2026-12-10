package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.Objects;
import javax.sql.DataSource;

/** Independent pricing authority; obtains fresh partner offers before opening a database transaction. */
public final class ClaimFxAuthority{
    private final DataSource db;private final SigningDomain domain;private final TrustAnchor anchor;
    public ClaimFxAuthority(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.anchor=Objects.requireNonNull(anchor);
    }
    public ClaimFxQuote.Quote quote(ClaimFxQuote.Request request,ClaimFxQuote.Partner partner)throws Exception{
        if(!domain.equals(SigningDomain.current()))throw new GeneralSecurityException("FX signing domain mismatch");
        Objects.requireNonNull(request);var offer=Objects.requireNonNull(partner.fetch(request));
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                ClaimFxQuote.Price price;Instant expires;
                try(var p=c.prepareStatement("SELECT * FROM public.claim_fx_context(?,?,?,?)")){
                    p.setString(1,offer.partner());p.setString(2,offer.keyId());p.setString(3,request.sponsor());p.setString(4,request.currency());
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next())throw new GeneralSecurityException("FX route unavailable");
                        Instant now=instant(row,"checked_at");
                        var keys=new HybridVerifier.Keys(offer.partner(),offer.keyId(),
                            KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(row.getBytes("ml_dsa"))),
                            KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(row.getBytes("ecdsa"))),
                            instant(row,"valid_from"),instant(row,"valid_until"),false);
                        var att=KeyAttestation.decode(row.getString("attestation"),domain);
                        expires=offer.expires();Instant ttl=offer.issued().plusSeconds(row.getInt("ttl_seconds"));
                        if(ttl.isBefore(expires))expires=ttl;if(keys.validUntil().isBefore(expires))expires=keys.validUntil();
                        if(offer.issued().isAfter(now)||!now.isBefore(expires)||request.sourceAmount().stripTrailingZeros().scale()>row.getInt("source_scale")||
                            !att.signedBy(anchor,domain)||!att.covers(keys.participant(),keys.keyId(),keys.mlDsa(),keys.ecdsa(),offer.issued())||
                            !att.covers(keys.participant(),keys.keyId(),keys.mlDsa(),keys.ecdsa(),now)||
                            !new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC),domain).verify(offer.partner(),keys,
                                ClaimFxQuote.message(request,offer.partner(),offer.keyId(),offer.partnerReference(),offer.rate(),offer.issued(),offer.expires(),domain),
                                offer.pq(),offer.ec()))throw new GeneralSecurityException("FX offer rejected");
                        price=ClaimFxQuote.Price.calculate(request.sourceAmount(),offer.rate(),row.getInt("markup_bps"));
                    }
                }
                try(var p=c.prepareStatement("SELECT * FROM public.claim_fx_record(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")){
                    p.setObject(1,request.quote());p.setObject(2,request.claim());p.setString(3,request.platform());p.setObject(4,request.platformReference());
                    p.setString(5,request.sponsor());p.setString(6,request.currency());p.setBigDecimal(7,request.sourceAmount());
                    p.setString(8,offer.partner());p.setString(9,offer.keyId());p.setObject(10,offer.partnerReference());p.setBigDecimal(11,offer.rate());
                    p.setString(12,offer.issued().toString());p.setString(13,offer.expires().toString());p.setBytes(14,offer.pq());p.setBytes(15,offer.ec());
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var row=p.executeQuery()){
                        if(!row.next()||price.gross().compareTo(row.getBigDecimal("gross"))!=0||price.markup().compareTo(row.getBigDecimal("markup"))!=0||
                            price.net().compareTo(row.getBigDecimal("net"))!=0||price.markupBps()!=row.getInt("bps")||!expires.equals(instant(row,"expiry")))
                            throw new GeneralSecurityException("FX quote computation mismatch");
                    }
                }
                c.commit();return new ClaimFxQuote.Quote(request,offer,price,expires);
            }catch(Exception e){try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;}
        }
    }
    private static Instant instant(ResultSet r,String field)throws SQLException{return r.getObject(field,OffsetDateTime.class).toInstant();}
}
