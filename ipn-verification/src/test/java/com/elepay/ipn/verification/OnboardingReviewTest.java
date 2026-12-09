package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.SigningDomain;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

final class OnboardingReviewTest {
    @TempDir Path root;
    @Test void exactCaseIndependentCheckerAndTerminalRecords()throws Exception{
        var attr=PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
        Path cases=Files.createDirectory(root.resolve("cases"),attr),reviews=Files.createDirectory(root.resolve("reviews"),attr);
        String ref=UUID.randomUUID().toString(),scope=UUID.randomUUID().toString(),fp="a".repeat(64),other="b".repeat(64);
        Instant now=Instant.parse("2026-01-01T00:00:00Z");
        OnboardingCases.handle(cases,"submit|"+ref+"|BANK-A|BANK|REG/1",scope,now);
        var domain=SigningDomain.production("onboard-test");
        var challenge=new OnboardingRequest.Challenge(UUID.randomUUID(),"BANK-A","key-1",ref,now.plusSeconds(3600));
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));var ec=g.generateKeyPair();
        var body=OnboardingRequest.statement(challenge,domain,pq.getPublic(),ec.getPublic(),fp,now.minusSeconds(1),now.plusSeconds(3600),now);
        var input=OnboardingRequest.signingInput(challenge,domain,body,now);
        String request=OnboardingRequest.encode(body,sign("ML-DSA-65",pq,input),sign("SHA256withECDSA",ec,input));
        var proof=OnboardingHandoff.verifyArtifacts(cases,ref,challenge.encode(domain),request,domain,now);
        OnboardingReview.ProofSource source=id->OnboardingHandoff.verifyArtifacts(cases,id,challenge.encode(domain),request,domain,now);
        assertThrows(Exception.class,()->OnboardingHandoff.verify(cases,root,ref,domain,now)); // writable filesystem refused
        assertThrows(Exception.class,()->OnboardingHandoff.verifyArtifacts(cases,ref,challenge.encode(domain),request,domain,challenge.expires()));
        String otherRef=UUID.randomUUID().toString();
        OnboardingCases.handle(cases,"submit|"+otherRef+"|BANK-A|BANK|REG/2",scope,now);
        assertThrows(GeneralSecurityException.class,()->OnboardingHandoff.verifyArtifacts(cases,otherRef,challenge.encode(domain),request,domain,now));
        assertThrows(Exception.class,()->OnboardingHandoff.verifyArtifacts(cases,ref,challenge.encode(domain),request,SigningDomain.production("wrong-domain"),now));
        String digest=OnboardingCases.digest(cases,ref);
        String proposal="propose|"+ref+"|"+digest+"|"+proof.digest()+"|EVIDENCE/1|RECOMMEND";
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,proposal,scope,"onboarding.verify","registrar",fp,now,source));
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,proposal.replace(proof.digest(),"f".repeat(64)),scope,"onboarding.maker","maker",fp,now,source));
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,"handoff|"+ref,scope,"onboarding.verify","registrar",fp,now,source));
        String first=OnboardingReview.handleVerified(cases,reviews,proposal,scope,"onboarding.maker","maker",fp,now,source);
        assertEquals(first,OnboardingReview.handleVerified(cases,reviews,proposal,scope,"onboarding.maker","maker",fp,now.plusSeconds(1),source));
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,proposal.replace("RECOMMEND","DECLINE"),scope,"onboarding.maker","maker",fp,now,source));
        String marker="\"maker\":{\"digest\":\"";
        int start=first.indexOf(marker)+marker.length();
        String decision="decide|"+ref+"|"+first.substring(start,start+64)+"|CONCUR";
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,decision,scope,"onboarding.checker","MAKER",other,now,source));
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,decision,scope,"onboarding.checker","checker",fp,now,source));
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,"decide|"+ref+"|"+"e".repeat(64)+"|CONCUR",scope,"onboarding.checker","checker",other,now,source));
        String decided=OnboardingReview.handleVerified(cases,reviews,decision,scope,"onboarding.checker","checker",other,now,source);
        assertTrue(decided.contains("CONCUR"));
        assertTrue(OnboardingReview.handleVerified(cases,reviews,"handoff|"+ref,scope,"onboarding.verify","registrar",fp,now,source).contains("REVIEW_MATCHED"));
        assertThrows(Exception.class,()->OnboardingReview.handleVerified(cases,reviews,"handoff|"+ref,scope,"onboarding.verify","registrar",fp,now,id->{throw new GeneralSecurityException("proof unavailable");}));
        assertEquals(decided,OnboardingReview.handleVerified(cases,reviews,"lookup|"+ref,scope,"onboarding.verify","registrar",fp,now,source));
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,decision.replace("CONCUR","RETURN"),scope,"onboarding.checker","checker",other,now,source));
        assertThrows(IllegalArgumentException.class,()->OnboardingReview.handleVerified(cases,reviews,"activate|"+ref,scope,"onboarding.checker","checker",other,now,source));
    }
    private static byte[] sign(String alg,KeyPair key,byte[] input)throws Exception{
        var s=Signature.getInstance(alg);s.initSign(key.getPrivate());s.update(input);return s.sign();
    }
}
