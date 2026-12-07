package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.kernel.*;
import org.junit.jupiter.api.Test;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigDecimal;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

final class ClaimEvidenceAdversarialTest {
    @Test void protectedIdentityAndImmutableTerms()throws Exception{
        var domain=SigningDomain.development();
        var key=new SecretKeySpec(new byte[32],"HmacSHA256");
        var h=new ClaimIdentity(1,key,null,domain);
        assertEquals(h.tag("gha 123456789 0"),h.tag("GHA-123456789-0"));
        assertNotEquals(h.tag("GHA-123456789-0"),h.tag("GHA-123456789-1"));
        assertNotEquals(h.tag("GHA-123456789-0"),new ClaimIdentity(2,key,null,domain).tag("GHA-123456789-0"));
        assertThrows(IllegalArgumentException.class,()->h.tag("not a card"));
        assertThrows(IllegalArgumentException.class,()->new ClaimIdentity(1,key,null,SigningDomain.production("live")));
    }
    @Test void twoFreshIndependentSignaturesCannotBeMovedToAnotherAccountOrClaim()throws Exception{
        var domain=SigningDomain.development();Instant now=Instant.parse("2026-01-01T00:00:00Z");
        var claim=new ClaimIntent(UUID.randomUUID(),"PLATFORM-A",UUID.randomUUID(),"SPONSOR-A",
            new ClaimIdentity.Tag(1,"a".repeat(64)),new BigDecimal("100.00"),ClaimIntent.Purpose.CREATOR_EARNINGS,now.plusSeconds(600));
        var attempt=RedemptionEvidence.Attempt.forClaim(UUID.randomUUID(),claim,"BANK-A","b".repeat(64),domain);
        var iv=keys("IVSP-A",RedemptionEvidence.Role.IDENTITY_PROVIDER,now);
        var bank=keys("BANK-A",RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION,now);
        var i=proof(attempt,iv,domain,now);var b=proof(attempt,bank,domain,now);
        assertTrue(RedemptionEvidence.verify(claim,attempt,iv.authority(),i,bank.authority(),b,domain,now,Duration.ofMinutes(5)));
        var redirected=RedemptionEvidence.Attempt.forClaim(attempt.id(),claim,"BANK-A","c".repeat(64),domain);
        assertFalse(RedemptionEvidence.verify(claim,redirected,iv.authority(),i,bank.authority(),b,domain,now,Duration.ofMinutes(5)));
        var altered=new ClaimIntent(claim.id(),claim.platform(),claim.platformReference(),claim.sponsor(),claim.subject(),
            new BigDecimal("101.00"),claim.purpose(),claim.expiresAt());
        assertFalse(RedemptionEvidence.verify(altered,attempt,iv.authority(),i,bank.authority(),b,domain,now,Duration.ofMinutes(5)));
        assertFalse(RedemptionEvidence.verify(claim,attempt,iv.authority(),i,bank.authority(),b,domain,now.plusSeconds(301),Duration.ofMinutes(5)));
        assertFalse(RedemptionEvidence.verify(claim,attempt,iv.authority(),i,bank.authority(),i,domain,now,Duration.ofMinutes(5)));
    }
    private record Pair(RedemptionEvidence.Authority authority,KeyPair pq,KeyPair ec){}
    private static Pair keys(String actor,RedemptionEvidence.Role role,Instant now)throws Exception{
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var generator=KeyPairGenerator.getInstance("EC");generator.initialize(new ECGenParameterSpec("secp256r1"));var ec=generator.generateKeyPair();
        return new Pair(new RedemptionEvidence.Authority(role,new HybridVerifier.Keys(actor,"key-1",pq.getPublic(),ec.getPublic(),
            now.minusSeconds(60),now.plusSeconds(3600),false)),pq,ec);
    }
    private static RedemptionEvidence.Signed proof(RedemptionEvidence.Attempt a,Pair k,SigningDomain d,Instant now)throws Exception{
        UUID ref=UUID.randomUUID();var msg=RedemptionEvidence.message(a,k.authority(),ref,now,d);
        byte[] input=HybridVerifier.signingInput(msg,d);
        return new RedemptionEvidence.Signed(ref,now,sign("ML-DSA-65",k.pq(),input),sign("SHA256withECDSA",k.ec(),input));
    }
    private static byte[] sign(String algorithm,KeyPair k,byte[] input)throws Exception{
        var s=Signature.getInstance(algorithm);s.initSign(k.getPrivate());s.update(input);return s.sign();
    }
}
