package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.EvidencePublication;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.proof.*;
import com.elepay.ipn.portal.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

final class OnboardingTrackingTest {
    @TempDir Path directory;
    @Test void attestationBindsExactReviewedKeysAndInterval()throws Exception{
        var domain=SigningDomain.current();
        Instant now=Instant.parse("2026-01-01T00:00:00Z");
        String ref=UUID.randomUUID().toString(),scope=UUID.randomUUID().toString();
        var challenge=new OnboardingRequest.Challenge(UUID.randomUUID(),"BANK-A","key-1",ref,now.plusSeconds(3600));
        var pq=pq();var ec=ec();var authorityPq=pq();var authorityEc=ec();
        var body=OnboardingRequest.statement(challenge,domain,pq.getPublic(),ec.getPublic(),"a".repeat(64),now.minusSeconds(1),now.plusSeconds(7200),now);
        var input=OnboardingRequest.signingInput(challenge,domain,body,now);
        var proof=OnboardingRequest.verify(OnboardingRequest.encode(body,sign("ML-DSA-65",pq,input),sign("SHA256withECDSA",ec,input)),challenge,domain,now);
        var pin=new OnboardingTracking.Pin(new TrustAnchor("scheme",authorityPq.getPublic(),authorityEc.getPublic()),now.minusSeconds(1),now.plusSeconds(14400));
        var att=KeyAttestation.issue("BANK-A","key-1",pq.getPublic(),ec.getPublic(),proof.validFrom(),proof.validUntil(),"scheme",authorityPq.getPrivate(),authorityEc.getPrivate());
        assertTrue(OnboardingTracking.describeAttestation(scope,ref,proof,att,pin,now).contains("VALID_INTERVAL"));
        assertTrue(OnboardingTracking.describeAttestation(scope,ref,proof,att,pin,proof.validUntil()).contains("EXPIRED"));
        assertThrows(GeneralSecurityException.class,()->OnboardingTracking.describeAttestation(scope,UUID.randomUUID().toString(),proof,att,pin,now));
        var wrong=KeyAttestation.issue("BANK-A","key-1",pq().getPublic(),ec.getPublic(),proof.validFrom(),proof.validUntil(),"scheme",authorityPq.getPrivate(),authorityEc.getPrivate());
        assertThrows(GeneralSecurityException.class,()->OnboardingTracking.describeAttestation(scope,ref,proof,wrong,pin,now));
        var wrongInterval=KeyAttestation.issue("BANK-A","key-1",pq.getPublic(),ec.getPublic(),proof.validFrom(),proof.validUntil().plusSeconds(1),"scheme",authorityPq.getPrivate(),authorityEc.getPrivate());
        assertThrows(GeneralSecurityException.class,()->OnboardingTracking.describeAttestation(scope,ref,proof,wrongInterval,pin,now));
    }
    @Test void lifecycleEvidenceRejectsWrongCaseParticipantDomainAndStaleness()throws Exception{
        var domain=SigningDomain.production("onboarding-observation-test");
        Instant now=Instant.parse("2026-01-01T00:00:00Z");
        String ref=UUID.randomUUID().toString(),scope=UUID.randomUUID().toString();
        var pq=pq();var ec=ec();var b=Base64.getEncoder();
        String message=String.join("\n",domain.statement("OBSERVATION-PARTICIPANT-LIFECYCLE"),"disclosure",now.toString(),b.encodeToString((ref+"\nBANK-A\nACTIVE\n").getBytes(StandardCharsets.US_ASCII)));
        byte[] signed=message.getBytes(StandardCharsets.US_ASCII);
        Path file=directory.resolve(ref+".lifecycle");
        Files.writeString(file,message+"\n"+b.encodeToString(sign("ML-DSA-65",pq,signed))+"\n"+b.encodeToString(sign("SHA256withECDSA",ec,signed))+"\n");
        var age=Duration.ofSeconds(60);Instant from=now.minusSeconds(1),until=now.plusSeconds(3600);
        var observed=EvidencePublication.verified(file,"participant-lifecycle","disclosure",pq.getPublic(),ec.getPublic(),now,age,from,until,domain);
        assertTrue(OnboardingTracking.describeLifecycle(scope,ref,"BANK-A",observed).contains("\"registryState\":\"ACTIVE\""));
        assertThrows(GeneralSecurityException.class,()->OnboardingTracking.describeLifecycle(scope,ref,"BANK-B",observed));
        assertThrows(GeneralSecurityException.class,()->OnboardingTracking.describeLifecycle(scope,UUID.randomUUID().toString(),"BANK-A",observed));
        assertThrows(GeneralSecurityException.class,()->EvidencePublication.verified(file,"participant-lifecycle","disclosure",pq.getPublic(),ec.getPublic(),now.plus(age),age,from,until,domain));
        assertThrows(GeneralSecurityException.class,()->EvidencePublication.verified(file,"incidents","disclosure",pq.getPublic(),ec.getPublic(),now,age,from,until,domain));
        assertThrows(GeneralSecurityException.class,()->EvidencePublication.verified(file,"participant-lifecycle","disclosure",pq.getPublic(),ec.getPublic(),now,age,from,until,SigningDomain.production("wrong-network")));
        assertThrows(GeneralSecurityException.class,()->EvidencePublication.verified(file,"participant-lifecycle","disclosure",pq().getPublic(),ec.getPublic(),now,age,from,until,domain));
    }
    private static KeyPair pq()throws Exception{return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();}
    private static KeyPair ec()throws Exception{var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));return g.generateKeyPair();}
    private static byte[] sign(String algorithm,KeyPair key,byte[] message)throws Exception{var s=Signature.getInstance(algorithm);s.initSign(key.getPrivate());s.update(message);return s.sign();}
}
