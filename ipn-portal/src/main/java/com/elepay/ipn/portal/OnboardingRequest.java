package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.time.*;
import java.util.*;

/** Portable, public-only proof of possession. Never an admission request or permission to move money. */
public final class OnboardingRequest {
    private OnboardingRequest(){}
    public record Challenge(UUID id,String participant,String keyId,String ticket,Instant expires){
        public Challenge{
            Objects.requireNonNull(id);Objects.requireNonNull(expires);
            ParticipantProtocol.validateActor(participant);
            if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}")||ticket==null||!ticket.matches("[A-Za-z0-9._-]{1,128}"))
                throw new IllegalArgumentException("challenge identity");
        }
        public String encode(SigningDomain domain){
            return String.join("\n",domain.statement("ONBOARDING-CHALLENGE"),id.toString(),participant,keyId,ticket,expires.toString())+"\n";
        }
        public static Challenge decode(String value,SigningDomain domain){
            String[] p=value.split("\n",-1);
            if(p.length!=7||!p[6].isEmpty()||!domain.statement("ONBOARDING-CHALLENGE").equals(p[0]))
                throw new IllegalArgumentException("challenge domain");
            var c=new Challenge(UUID.fromString(p[1]),p[2],p[3],p[4],Instant.parse(p[5]));
            if(!c.encode(domain).equals(value))throw new IllegalArgumentException("noncanonical challenge");
            return c;
        }
    }
    public record Verified(Challenge challenge,PublicKey pq,PublicKey ec,String certificateFingerprint,
                           Instant validFrom,Instant validUntil,String digest){}
    private static final Base64.Encoder ENCODER=Base64.getEncoder();
    private static final Base64.Decoder DECODER=Base64.getDecoder();
    private static String b64(byte[] bytes){return ENCODER.encodeToString(bytes);}
    private static String hash(byte[] bytes)throws GeneralSecurityException{
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
    public static byte[] statement(Challenge c,SigningDomain domain,PublicKey pq,PublicKey ec,String cert,Instant from,Instant until,Instant issued){
        if(cert==null||!cert.matches("[0-9a-f]{64}")||!from.isBefore(until)||
            until.isAfter(from.plus(Duration.ofDays(Settings.get(Settings.Key.ONBOARDING_KEY_MAX_VALIDITY_DAYS))))||issued.isBefore(from)||!issued.isBefore(until)||!issued.isBefore(c.expires()))
            throw new IllegalArgumentException("requested validity or certificate fingerprint");
        return String.join("\n",domain.statement("ONBOARDING-PROOF"),b64(c.encode(domain).getBytes(StandardCharsets.US_ASCII)),
            b64(pq.getEncoded()),b64(ec.getEncoded()),cert,from.toString(),until.toString(),issued.toString()).getBytes(StandardCharsets.US_ASCII);
    }
    public static byte[] signingInput(Challenge c,SigningDomain domain,byte[] statement,Instant issued){
        return HybridVerifier.signingInput(new HybridVerifier.Message(c.participant(),c.keyId(),"ipn.onboarding.proof",c.id(),issued,statement),domain);
    }
    public static String encode(byte[] statement,byte[] pqSignature,byte[] ecSignature){
        return b64(statement)+"\n"+b64(pqSignature)+"\n"+b64(ecSignature)+"\n";
    }
    public static Verified verify(String request,Challenge expected,SigningDomain domain,Instant now)throws Exception{
        if(request.length()>32768||!now.isBefore(expected.expires()))throw new GeneralSecurityException("request expired or oversized");
        String[] envelope=request.split("\n",-1);
        if(envelope.length!=4||!envelope[3].isEmpty())throw new IllegalArgumentException("request envelope");
        byte[] body=DECODER.decode(envelope[0]),pqSig=DECODER.decode(envelope[1]),ecSig=DECODER.decode(envelope[2]);
        if(!encode(body,pqSig,ecSig).equals(request))throw new IllegalArgumentException("noncanonical request");
        String[] p=new String(body,StandardCharsets.US_ASCII).split("\n",-1);
        if(p.length!=8||!domain.statement("ONBOARDING-PROOF").equals(p[0])||
            !expected.encode(domain).equals(new String(DECODER.decode(p[1]),StandardCharsets.US_ASCII)))
            throw new GeneralSecurityException("challenge mismatch");
        var pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(DECODER.decode(p[2])));
        var ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(DECODER.decode(p[3])));
        Instant from=Instant.parse(p[5]),until=Instant.parse(p[6]),issued=Instant.parse(p[7]);
        if(issued.isAfter(now)||now.isBefore(from)||!now.isBefore(until)||
            !Arrays.equals(body,statement(expected,domain,pq,ec,p[4],from,until,issued)))
            throw new GeneralSecurityException("request validity or canonical encoding");
        var keys=new HybridVerifier.Keys(expected.participant(),expected.keyId(),pq,ec,from,until,false);
        var msg=new HybridVerifier.Message(expected.participant(),expected.keyId(),"ipn.onboarding.proof",expected.id(),issued,body);
        // Offline proof is bound to the independently issued, expiring challenge, not the live gateway's replay window.
        if(!new HybridVerifier(Clock.fixed(issued,ZoneOffset.UTC),domain).verify(expected.participant(),keys,msg,pqSig,ecSig))
            throw new GeneralSecurityException("proof of possession failed");
        return new Verified(expected,pq,ec,p[4],from,until,hash(request.getBytes(StandardCharsets.US_ASCII)));
    }
}
