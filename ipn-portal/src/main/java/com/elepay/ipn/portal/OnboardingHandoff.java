package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.SecretFiles;
import com.elepay.ipn.kernel.SigningDomain;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.UUID;

/** Re-verifies original public artifacts on an independently controlled read-only mount.
 * Neither a signature service nor an attestation authorization source. */
public final class OnboardingHandoff {
    private OnboardingHandoff(){}
    public static OnboardingRequest.Verified verify(Path cases,Path artifacts,String reference,SigningDomain domain,Instant now)throws Exception{
        if(!UUID.fromString(reference).toString().equals(reference))throw new IllegalArgumentException("canonical case reference required");
        if(!Files.isDirectory(artifacts,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(artifacts).isReadOnly())
            throw new IOException("independently controlled read-only artifact mount required");
        return verifyArtifacts(cases,reference,read(artifacts.resolve(reference+".challenge"),4096),
            read(artifacts.resolve(reference+".request"),32768),domain,now);
    }
    public static OnboardingRequest.Verified verifyArtifacts(Path cases,String reference,String challengeText,String request,SigningDomain domain,Instant now)throws Exception{
        String participant=OnboardingCases.participant(cases,reference);
        var challenge=OnboardingRequest.Challenge.decode(challengeText,domain);
        if(!reference.equals(challenge.ticket())||!participant.equals(challenge.participant()))
            throw new GeneralSecurityException("challenge not bound to case and institution");
        return OnboardingRequest.verify(request,challenge,domain,now);
    }
    static String read(Path path,int limit)throws IOException{
        SecretFiles.requirePrivate(path);
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){
            byte[] bytes=in.readNBytes(limit+1);
            if(bytes.length>limit)throw new IOException("oversized artifact");
            for(byte b:bytes)if(b<0||b==0)throw new IOException("non-ASCII artifact");
            return new String(bytes,StandardCharsets.US_ASCII);
        }
    }
    public static String describe(String scope,String reference,OnboardingRequest.Verified proof,Instant now,boolean reviewed){
        if(!UUID.fromString(scope).toString().equals(scope)||!reference.equals(proof.challenge().ticket())||
            !proof.challenge().participant().matches("[A-Za-z0-9_-]{1,64}"))throw new IllegalArgumentException("invalid handoff scope");
        return "{\"schema\":\"ipn-portal-handoff-v1\",\"scope\":\""+scope+"\",\"reference\":\""+reference+
            "\",\"state\":\""+(reviewed?"REVIEW_MATCHED":"PROOF_VERIFIED")+"\",\"proofDigest\":\""+proof.digest()+
            "\",\"participant\":\""+proof.challenge().participant()+"\",\"keyId\":\""+proof.challenge().keyId()+
            "\",\"challengeId\":\""+proof.challenge().id()+"\",\"challengeExpires\":\""+proof.challenge().expires()+
            "\",\"validUntil\":\""+proof.validUntil()+"\",\"asOf\":\""+now+"\"}";
    }
}
