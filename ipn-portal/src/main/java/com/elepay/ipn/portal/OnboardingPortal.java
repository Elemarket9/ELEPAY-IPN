package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.SecretFiles;
import com.elepay.ipn.kernel.SigningDomain;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.UUID;

/** Registrar-only, read-only verification against an independently provisioned challenge.
 * No key import, signing, case approval, persistence, registry access or activation. */
public final class OnboardingPortal {
    private OnboardingPortal(){}
    public static final int MAX_BODY=36+1+32768;
    public static String verify(Path directory,byte[] body,String scope,SigningDomain domain,Instant now)throws Exception{
        if(body.length>MAX_BODY||body.length<=37||body[36]!='\n')throw new IllegalArgumentException("invalid proof upload");
        for(byte b:body)if(b<0||b==0)throw new IllegalArgumentException("ASCII proof required");
        String id=new String(body,0,36,StandardCharsets.US_ASCII);
        if(!UUID.fromString(id).toString().equals(id)||!UUID.fromString(scope).toString().equals(scope))
            throw new IllegalArgumentException("canonical identifier required");
        if(!Files.isDirectory(directory,LinkOption.NOFOLLOW_LINKS))throw new GeneralSecurityException("challenge directory unavailable");
        Path file=directory.resolve(id+".challenge");
        if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS))throw new GeneralSecurityException("challenge unavailable");
        SecretFiles.requirePrivate(file);
        String challengeText;
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){
            byte[] bytes=in.readNBytes(4097);
            if(bytes.length>4096)throw new GeneralSecurityException("challenge oversized");
            challengeText=new String(bytes,StandardCharsets.US_ASCII);
        }
        var expected=OnboardingRequest.Challenge.decode(challengeText,domain);
        if(!expected.id().toString().equals(id))throw new GeneralSecurityException("challenge ID mismatch");
        var result=OnboardingRequest.verify(new String(body,37,body.length-37,StandardCharsets.US_ASCII),expected,domain,now);
        // Every interpolated string is a validated UUID, identifier, digest or canonical Instant.
        // Avoid rendering participant identifier unless it meets the explicit JSON-safe alphabet.
        if(!expected.participant().matches("[A-Za-z0-9._-]{1,128}"))throw new GeneralSecurityException("unsupported participant identifier");
        return "{\"schema\":\"ipn-portal-onboarding-v1\",\"scope\":\""+scope+"\",\"challengeId\":\""+id+
            "\",\"asOf\":\""+now+"\",\"outcome\":\"PROOF_VERIFIED\",\"participant\":\""+expected.participant()+
            "\",\"keyId\":\""+expected.keyId()+"\",\"ticket\":\""+expected.ticket()+"\",\"digest\":\""+result.digest()+
            "\",\"certificateFingerprint\":\""+result.certificateFingerprint()+"\",\"validFrom\":\""+result.validFrom()+
            "\",\"validUntil\":\""+result.validUntil()+"\"}";
    }
}
