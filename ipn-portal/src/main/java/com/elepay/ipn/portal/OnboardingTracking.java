package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.time.*;
import java.util.*;

/** Separate observations: a scheme attestation is not a registry or routability assertion. */
public final class OnboardingTracking {
    private OnboardingTracking(){}
    public record Pin(TrustAnchor anchor,Instant from,Instant until){}
    public static Pin trust(Path file,Instant now)throws Exception{
        SecretFiles.requirePrivate(file);
        var p=new Properties();
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){
            byte[] b=in.readNBytes(16385);if(b.length>16384)throw new IllegalArgumentException("trust file too large");
            p.load(new java.io.ByteArrayInputStream(b));
        }
        if(!"false".equals(p.getProperty("revoked")))throw new GeneralSecurityException("trust revoked or unavailable");
        Instant from=Instant.parse(p.getProperty("valid.from")),until=Instant.parse(p.getProperty("valid.until"));
        if(now.isBefore(from)||!now.isBefore(until))throw new GeneralSecurityException("trust expired");
        String key=p.getProperty("key.id");if(key==null||!key.matches("[A-Za-z0-9._-]{1,64}"))throw new IllegalArgumentException("trust key");
        var pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(p.getProperty("pq.spki"))));
        var ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(p.getProperty("ec.spki"))));
        return new Pin(new TrustAnchor(key,pq,ec),from,until);
    }
    private static void mount(Path directory)throws Exception{
        if(!Files.isDirectory(directory,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(directory).isReadOnly())
            throw new GeneralSecurityException("tracking mount must be read-only");
    }
    private static String uuid(String s){
        if(!UUID.fromString(s).toString().equals(s))throw new IllegalArgumentException("canonical UUID required");return s;
    }
    public static String attestation(Path directory,String scope,String ref,OnboardingRequest.Verified proof,Pin pin,Instant now)throws Exception{
        mount(directory);uuid(ref);
        String text=OnboardingHandoff.read(directory.resolve(ref+".attestation"),ProtocolLimits.MAX_ATTESTATION_CHARS+1);
        if(!text.endsWith("\n"))throw new IllegalArgumentException("noncanonical attestation file");
        return describeAttestation(scope,ref,proof,KeyAttestation.decode(text.substring(0,text.length()-1)),pin,now);
    }
    public static String describeAttestation(String scope,String ref,OnboardingRequest.Verified proof,KeyAttestation a,Pin pin,Instant now)throws Exception{
        uuid(scope);uuid(ref);
        if(!ref.equals(proof.challenge().ticket())||now.isBefore(pin.from)||!now.isBefore(pin.until)||
            !a.signedBy(pin.anchor)||!a.participant().equals(proof.challenge().participant())||
            !a.keyId().equals(proof.challenge().keyId())||!a.validFrom().equals(proof.validFrom())||!a.validUntil().equals(proof.validUntil())||
            !MessageDigest.isEqual(a.mlDsaSha256(),KeyAttestation.sha256(proof.pq()))||
            !MessageDigest.isEqual(a.ecdsaSha256(),KeyAttestation.sha256(proof.ec())))
            throw new GeneralSecurityException("attestation does not match reviewed credential");
        String state=now.isBefore(a.validFrom())?"NOT_YET_VALID":now.isBefore(a.validUntil())?"VALID_INTERVAL":"EXPIRED";
        return "{\"schema\":\"ipn-portal-attestation-status-v1\",\"scope\":\""+scope+"\",\"reference\":\""+ref+
            "\",\"participant\":\""+a.participant()+"\",\"keyId\":\""+a.keyId()+"\",\"authorityKeyId\":\""+a.authorityKeyId()+
            "\",\"proofDigest\":\""+proof.digest()+"\",\"validFrom\":\""+a.validFrom()+"\",\"validUntil\":\""+a.validUntil()+
            "\",\"intervalState\":\""+state+"\",\"asOf\":\""+now+"\"}";
    }
    public static String lifecycle(Path directory,String scope,String ref,String participant,Pin pin,Instant now,Duration age,SigningDomain domain)throws Exception{
        mount(directory);uuid(ref);uuid(scope);
        var observation=EvidencePublication.verified(directory.resolve(ref+".lifecycle"),"participant-lifecycle",pin.anchor.keyId(),
            pin.anchor.mlDsa(),pin.anchor.ecdsa(),now,age,pin.from,pin.until,domain);
        return describeLifecycle(scope,ref,participant,observation);
    }
    public static String describeLifecycle(String scope,String ref,String participant,EvidencePublication.Verified observation)throws GeneralSecurityException{
        uuid(scope);uuid(ref);
        byte[] payload=observation.payload();
        for(byte b:payload)if(b<0||b==0)throw new GeneralSecurityException("non-ASCII lifecycle observation");
        String[] p=new String(payload,StandardCharsets.US_ASCII).split("\n",-1);
        if(p.length!=4||!p[3].isEmpty()||!ref.equals(p[0])||!participant.equals(p[1])||
            !participant.matches("[A-Za-z0-9_-]{1,64}")||!p[2].matches("[A-Z][A-Z0-9_]{0,63}"))
            throw new GeneralSecurityException("lifecycle observation scope");
        return "{\"schema\":\"ipn-portal-lifecycle-status-v1\",\"scope\":\""+scope+"\",\"reference\":\""+ref+
            "\",\"participant\":\""+participant+"\",\"registryState\":\""+p[2]+"\",\"asOf\":\""+observation.observed()+"\"}";
    }
}
