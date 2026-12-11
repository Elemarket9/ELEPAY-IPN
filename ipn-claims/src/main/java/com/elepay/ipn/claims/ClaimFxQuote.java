package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import java.math.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/** Partner quotes are domestic settlement currency per unit of source currency. No customer identifier is sent to an FX provider. */
public final class ClaimFxQuote{
    private ClaimFxQuote(){}
    public record Request(UUID quote,UUID claim,String platform,UUID platformReference,String sponsor,String currency,BigDecimal sourceAmount){
        public Request{
            Objects.requireNonNull(quote);Objects.requireNonNull(claim);Objects.requireNonNull(platformReference);
            ParticipantProtocol.validateActor(platform);ParticipantProtocol.validateActor(sponsor);
            if(currency==null||!currency.matches("[A-Z]{3}")||currency.equals(Settings.settlementCurrency()))throw new IllegalArgumentException("source currency");
            sourceAmount=decimal(sourceAmount,4);
        }
        public byte[] statement(SigningDomain d){
            return String.join("\n",d.statement("CLAIM-FX-REQUEST"),quote.toString(),claim.toString(),platform,platformReference.toString(),
                sponsor,currency,Settings.settlementCurrency(),sourceAmount.toPlainString()).getBytes(StandardCharsets.US_ASCII);
        }
    }
    public record Offer(String partner,String keyId,UUID partnerReference,BigDecimal rate,Instant issued,Instant expires,byte[] pq,byte[] ec){
        public Offer{
            ParticipantProtocol.validateActor(partner);Objects.requireNonNull(partnerReference);Objects.requireNonNull(issued);Objects.requireNonNull(expires);
            if(!partner.startsWith("FXP-")||keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}")||
                !issued.isBefore(expires)||issued.getNano()%1000!=0||expires.getNano()%1000!=0||
                pq==null||pq.length!=ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES||ec==null||
                ec.length<ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES||ec.length>ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES)
                throw new IllegalArgumentException("FX offer");
            rate=decimal(rate,8);pq=pq.clone();ec=ec.clone();
        }
        @Override public byte[] pq(){return pq.clone();}
        @Override public byte[] ec(){return ec.clone();}
    }
    public static HybridVerifier.Message message(Request r,String partner,String keyId,UUID partnerReference,BigDecimal rate,
            Instant issued,Instant expires,SigningDomain domain){
        String body=String.join("\n",domain.statement("CLAIM-FX-OFFER"),new String(r.statement(domain),StandardCharsets.US_ASCII),
            partner,keyId,partnerReference.toString(),decimal(rate,8).toPlainString(),issued.toString(),expires.toString());
        return new HybridVerifier.Message(partner,keyId,"ipn.claim.fx.offer",r.quote(),issued,body.getBytes(StandardCharsets.US_ASCII));
    }
    public record Price(BigDecimal gross,BigDecimal markup,BigDecimal net,int markupBps){
        public static Price calculate(BigDecimal source,BigDecimal rate,int bps){
            if(bps<0||bps>10000)throw new IllegalArgumentException("FX markup");
            int scale=Settings.currencyMinorUnits();
            var gross=decimal(source,4).multiply(decimal(rate,8)).setScale(scale,RoundingMode.HALF_EVEN);
            var markup=gross.multiply(BigDecimal.valueOf(bps)).movePointLeft(4).setScale(scale,RoundingMode.HALF_EVEN);
            var net=gross.subtract(markup);
            if(net.signum()<=0||gross.precision()-gross.scale()>16)throw new IllegalArgumentException("converted amount");
            return new Price(gross,markup,net,bps);
        }
    }
    private static BigDecimal decimal(BigDecimal v,int scale){
        Objects.requireNonNull(v);
        if(v.signum()<=0||v.precision()-v.scale()>16||v.stripTrailingZeros().scale()>scale)throw new IllegalArgumentException("FX decimal");
        return v.setScale(scale,RoundingMode.UNNECESSARY);
    }
    @FunctionalInterface public interface Partner{
        /** Always obtain a new signed executable offer for this exact request; no cached rates. */
        Offer fetch(Request request)throws Exception;
    }
    public record Quote(Request request,Offer offer,Price price,Instant expiresAt){}
}
