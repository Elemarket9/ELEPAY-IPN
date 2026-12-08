package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.math.BigDecimal;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class ClaimFundingAdversarialTest {
    @Test void sponsorSignatureBindsEveryClaimTermAndPinnedScheme()throws Exception{
        var d=SigningDomain.development();Instant now=Instant.parse("2026-01-01T00:00:00Z");
        var claim=new ClaimIntent(UUID.randomUUID(),"PLATFORM-A",UUID.randomUUID(),"SPONSOR-A",new ClaimIdentity.Tag(1,"a".repeat(64)),
            new BigDecimal("100"),ClaimIntent.Purpose.CREATOR_EARNINGS,now.plusSeconds(600));
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var schemePq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));
        var ec=g.generateKeyPair();var schemeEc=g.generateKeyPair();
        var anchor=new TrustAnchor("scheme-1",schemePq.getPublic(),schemeEc.getPublic());
        var keys=new HybridVerifier.Keys(claim.sponsor(),"key-1",pq.getPublic(),ec.getPublic(),now.minusSeconds(60),now.plusSeconds(3600),false);
        var attestation=KeyAttestation.issue(keys.participant(),keys.keyId(),keys.mlDsa(),keys.ecdsa(),keys.validFrom(),keys.validUntil(),
            anchor.keyId(),schemePq.getPrivate(),schemeEc.getPrivate());
        UUID rid=UUID.randomUUID();String cert="b".repeat(64),digest=claim.digest(d);
        var message=ClaimFundingAuthorization.message(claim.id(),rid,claim.sponsor(),keys.keyId(),cert,now,digest,d);
        byte[] input=HybridVerifier.signingInput(message,d);
        var req=new ClaimFundingAuthorization.Request(claim.id(),rid,claim.sponsor(),keys.keyId(),cert,now,digest,
            sign("ML-DSA-65",pq,input),sign("SHA256withECDSA",ec,input));
        assertTrue(ClaimFundingAuthorization.verify(claim,req,keys,attestation,anchor,d,now));
        byte[] wire=SponsorFundingService.encode(req);
        var parsed=SponsorFundingService.parse(wire,claim.sponsor(),cert);
        assertEquals(req.request(),parsed.request());assertEquals(req.claim(),parsed.claim());
        assertArrayEquals(req.pq(),parsed.pq());assertArrayEquals(req.ec(),parsed.ec());
        assertTrue(ClaimFundingAuthorization.verify(claim,parsed,keys,attestation,anchor,d,now));
        assertFalse(ClaimFundingAuthorization.verify(claim,SponsorFundingService.parse(wire,"SPONSOR-B",cert),keys,attestation,anchor,d,now));
        assertFalse(ClaimFundingAuthorization.verify(claim,SponsorFundingService.parse(wire,claim.sponsor(),"c".repeat(64)),keys,attestation,anchor,d,now));
        assertThrows(IllegalArgumentException.class,()->SponsorFundingService.parse(new byte[SponsorFundingService.MAX_BODY+1],claim.sponsor(),cert));
        String encoded=new String(wire,java.nio.charset.StandardCharsets.US_ASCII);
        for(String invalid:new String[]{encoded+"|SPONSOR-B",encoded+"\n",encoded.replace(req.claim().toString(),"bad-id")}){
            assertThrows(IllegalArgumentException.class,()->SponsorFundingService.parse(invalid.getBytes(java.nio.charset.StandardCharsets.US_ASCII),claim.sponsor(),cert));
        }

        var changed=new ClaimIntent(claim.id(),claim.platform(),claim.platformReference(),claim.sponsor(),claim.subject(),
            new BigDecimal("101"),claim.purpose(),claim.expiresAt());
        assertFalse(ClaimFundingAuthorization.verify(changed,req,keys,attestation,anchor,d,now));
        var wrongCert=new ClaimFundingAuthorization.Request(req.claim(),req.request(),req.sponsor(),req.keyId(),"c".repeat(64),req.issued(),req.intentDigest(),req.pq(),req.ec());
        assertFalse(ClaimFundingAuthorization.verify(claim,wrongCert,keys,attestation,anchor,d,now));
        assertFalse(ClaimFundingAuthorization.verify(claim,req,keys,attestation,anchor,d,now.plusSeconds(31)));
        assertFalse(ClaimFundingAuthorization.verify(claim,req,new HybridVerifier.Keys(keys.participant(),keys.keyId(),keys.mlDsa(),keys.ecdsa(),
            keys.validFrom(),keys.validUntil(),true),attestation,anchor,d,now));
        assertFalse(ClaimFundingAuthorization.verify(claim,req,keys,attestation,new TrustAnchor("scheme-1",pq.getPublic(),ec.getPublic()),d,now));
    }
    @Test void sponsorStatusOnlyAcceptsTwoCanonicalReferences(){
        UUID claim=UUID.randomUUID(),request=UUID.randomUUID();
        String wire=claim+"|"+request;
        assertArrayEquals(new UUID[]{claim,request},SponsorFundingService.parseStatus(wire.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        for(String bad:new String[]{wire+"\n",wire+"|X",claim.toString(),wire.toUpperCase(java.util.Locale.ROOT),wire.replace('|','/')})
            assertThrows(IllegalArgumentException.class,()->SponsorFundingService.parseStatus(bad.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
    }
    private static byte[] sign(String algorithm,KeyPair key,byte[] input)throws Exception{
        var s=Signature.getInstance(algorithm);s.initSign(key.getPrivate());s.update(input);return s.sign();
    }
}
