package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.portal.IntegrationEvidence;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.security.GeneralSecurityException;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

final class IntegrationEvidenceTest {
    @TempDir Path directory;
    private static final SigningDomain DOMAIN=SigningDomain.production("production-observation");
    private static final String BUILD="a".repeat(40);
    private static String xml(String check){
        return "<testsuite name=\"ipn.integration."+check+"\" tests=\"3\" failures=\"1\" errors=\"0\" skipped=\"1\">"+
            "<testcase classname=\"Runner\" name=\"a\"/><testcase classname=\"Runner\" name=\"b\"><failure/></testcase>"+
            "<testcase classname=\"Runner\" name=\"c\"><skipped/></testcase></testsuite>";
    }
    @Test void originalReportCountsAndHashesMustMatch()throws Exception{
        for(String check:IntegrationEvidence.CHECKS)Files.writeString(directory.resolve(check+".xml"),xml(check));
        String run=UUID.randomUUID().toString(),scope=UUID.randomUUID().toString();
        String manifest=IntegrationEvidence.manifest(directory,"BANK-A","isolated-test",BUILD,run,DOMAIN);
        var verified=new EvidencePublication.Verified(Instant.parse("2026-01-01T00:00:00Z"),manifest.getBytes(StandardCharsets.US_ASCII));
        String json=IntegrationEvidence.describe(directory,scope,"BANK-A","isolated-test",BUILD,verified,"review",DOMAIN);
        assertTrue(json.contains("\"failures\":1"));assertTrue(json.contains("\"skipped\":1"));
        assertThrows(GeneralSecurityException.class,()->IntegrationEvidence.describe(directory,scope,"BANK-B","isolated-test",BUILD,verified,"review",DOMAIN));
        assertThrows(GeneralSecurityException.class,()->IntegrationEvidence.describe(directory,scope,"BANK-A","isolated-test","b".repeat(40),verified,"review",DOMAIN));
        assertThrows(IllegalArgumentException.class,()->IntegrationEvidence.manifest(directory,"BANK-A",DOMAIN.networkId(),BUILD,run,DOMAIN));
        Files.writeString(directory.resolve("authentication.xml"),xml("authentication").replace("name=\"a\"","name=\"changed\""));
        assertThrows(GeneralSecurityException.class,()->IntegrationEvidence.describe(directory,scope,"BANK-A","isolated-test",BUILD,verified,"review",DOMAIN));
        Files.delete(directory.resolve("authentication.xml"));
        assertThrows(Exception.class,()->IntegrationEvidence.manifest(directory,"BANK-A","isolated-test",BUILD,run,DOMAIN));
    }
    @Test void malformedAndExternalEntityReportsFailClosed()throws Exception{
        Path file=directory.resolve("authentication.xml");
        Files.writeString(file,xml("authentication").replace("failures=\"1\"","failures=\"0\""));
        assertThrows(Exception.class,()->IntegrationEvidence.inspect(file,"authentication"));
        Files.writeString(file,xml("authentication").replace("name=\"c\"","name=\"a\""));
        assertThrows(Exception.class,()->IntegrationEvidence.inspect(file,"authentication"));
        Files.writeString(file,"<!DOCTYPE testsuite [<!ENTITY ext SYSTEM \"file:///etc/passwd\">]>"+xml("authentication"));
        assertThrows(Exception.class,()->IntegrationEvidence.inspect(file,"authentication"));
        Files.delete(file);Files.createSymbolicLink(file,directory.resolve("nonexistent"));
        assertThrows(Exception.class,()->IntegrationEvidence.inspect(file,"authentication"));
    }
}
