package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.portal.PublishedStatistics;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

final class PublishedStatisticsAdversarialTest {
    @TempDir Path dir;
    @Test void publicationBindsNetworkTimePeriodAndPayload()throws Exception{
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var gen=KeyPairGenerator.getInstance("EC");gen.initialize(new ECGenParameterSpec("secp256r1"));var ec=gen.generateKeyPair();
        var domain=SigningDomain.production("report-test");
        Instant issued=Instant.parse("2026-01-01T00:00:00Z"),now=issued.plusSeconds(10);
        String scope=UUID.randomUUID().toString(),key="report-key";
        String data=Base64.getEncoder().encodeToString("{}".getBytes(StandardCharsets.UTF_8));
        String signed=String.join("\n",domain.statement("REGULATORY-STATISTICS"),key,issued.toString(),"2025-12-31","2025-12-31",data);
        String envelope=signed+"\n"+sign("ML-DSA-65",pq,signed)+"\n"+sign("SHA256withECDSA",ec,signed)+"\n";
        Path file=dir.resolve("publication");Files.writeString(file,envelope);
        Instant from=issued.minusSeconds(1),until=issued.plusSeconds(100);
        assertTrue(PublishedStatistics.read(file,scope,key,pq.getPublic(),ec.getPublic(),now,Duration.ofSeconds(60),from,until,domain).contains(data));
        assertThrows(GeneralSecurityException.class,()->PublishedStatistics.read(file,scope,key,pq.getPublic(),ec.getPublic(),now,Duration.ofSeconds(5),from,until,domain));
        assertThrows(GeneralSecurityException.class,()->PublishedStatistics.read(file,scope,key,pq.getPublic(),ec.getPublic(),now,Duration.ofSeconds(60),issued.plusSeconds(1),until,domain));
        assertThrows(GeneralSecurityException.class,()->PublishedStatistics.read(file,scope,key,pq.getPublic(),ec.getPublic(),now,Duration.ofSeconds(60),from,until,SigningDomain.production("another-network")));
        Files.writeString(file,envelope.replace("2025-12-31","2025-12-30"));
        assertThrows(GeneralSecurityException.class,()->PublishedStatistics.read(file,scope,key,pq.getPublic(),ec.getPublic(),now,Duration.ofSeconds(60),from,until,domain));
    }
    private static String sign(String algorithm,KeyPair keys,String value)throws Exception{
        var s=Signature.getInstance(algorithm);s.initSign(keys.getPrivate());s.update(value.getBytes(StandardCharsets.US_ASCII));
        return Base64.getEncoder().encodeToString(s.sign());
    }
}
