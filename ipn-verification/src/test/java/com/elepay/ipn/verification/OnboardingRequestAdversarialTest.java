package com.elepay.ipn.verification;

import com.elepay.ipn.proof.OnboardingRequest;
import com.elepay.ipn.kernel.SigningDomain;
import org.junit.jupiter.api.Test;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

final class OnboardingRequestAdversarialTest {
    @Test void exactChallengeDomainKeysAndExpiry()throws Exception{
        var domain=SigningDomain.production("onboard-test");
        Instant now=Instant.parse("2026-01-01T00:00:00Z");
        var challenge=new OnboardingRequest.Challenge(UUID.randomUUID(),"BANK-A","key-1","ticket-1",now.plusSeconds(3600));
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));var ec=g.generateKeyPair();
        var body=OnboardingRequest.statement(challenge,domain,pq.getPublic(),ec.getPublic(),"a".repeat(64),now.minusSeconds(1),now.plusSeconds(3600),now);
        var input=OnboardingRequest.signingInput(challenge,domain,body,now);
        String request=OnboardingRequest.encode(body,sign("ML-DSA-65",pq,input),sign("SHA256withECDSA",ec,input));
        var verified=OnboardingRequest.verify(request,challenge,domain,now.plusSeconds(60));
        assertEquals("BANK-A",verified.challenge().participant());assertEquals("a".repeat(64),verified.certificateFingerprint());
        assertThrows(GeneralSecurityException.class,()->OnboardingRequest.verify(request,challenge,domain,challenge.expires()));
        assertThrows(GeneralSecurityException.class,()->OnboardingRequest.verify(request,new OnboardingRequest.Challenge(challenge.id(),"BANK-B","key-1","ticket-1",challenge.expires()),domain,now));
        assertThrows(GeneralSecurityException.class,()->OnboardingRequest.verify(request,challenge,SigningDomain.production("other-network"),now));
        String tampered=OnboardingRequest.encode(body,sign("ML-DSA-65",pq,input),new byte[64]);
        assertThrows(GeneralSecurityException.class,()->OnboardingRequest.verify(tampered,challenge,domain,now));
    }
    private static byte[] sign(String alg,KeyPair key,byte[] input)throws Exception{
        var s=Signature.getInstance(alg);s.initSign(key.getPrivate());s.update(input);return s.sign();
    }
}
