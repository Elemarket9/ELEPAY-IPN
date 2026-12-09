package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import java.util.Properties;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class PortalModeValidationTest {
    private static Properties settings(String... keys){
        var p=new Properties();for(String key:keys)p.setProperty(key,"configured");return p;
    }
    @Test void acceptsEachIsolatedMode(){
        for(String key:new String[]{"connector.origin","operator.connector.origin","publication.file",
            "onboarding.challenge.directory","developer.connector.origin","platform.connector.origin","platform.fx.connector.origin"})
            assertDoesNotThrow(()->PortalService.validatePortalMode(settings(key)));
        assertDoesNotThrow(()->PortalService.validatePortalMode(settings("connector.origin","review.connector.origin","review.connector.timeout.seconds")));
        assertDoesNotThrow(()->PortalService.validatePortalMode(settings("operator.connector.origin","network-telemetry.file","durable-telemetry.file")));
    }
    @Test void rejectsMixedAndIncompleteModes(){
        for(Properties p:new Properties[]{settings(),settings("platform.payout.connector.origin"),settings("platform.batch.connector.origin"),settings("operator.connector.origin","connector.origin"),
            settings("publication.file","review.connector.origin"),settings("platform.connector.origin","developer.connector.origin"),settings("platform.connector.origin","platform.fx.connector.origin"),settings("platform.fx.connector.origin","platform.payout.connector.origin"),settings("platform.payout.connector.origin","platform.batch.connector.origin"),
            settings("connector.origin","durable-telemetry.file"),settings("operator.connector.origin","network-telemetry.trust.file"),
            settings("developer.connector.origin","developer.certification.trust.file"),
            settings("onboarding.challenge.directory","onboarding.review.directory","platform.connector.timeout.seconds")})
            assertThrows(IllegalArgumentException.class,()->PortalService.validatePortalMode(p));
    }
    @Test void validatesFxCommand(){
        String id="12345678-1234-1234-1234-123456789abc";
        String base=id+"|"+id+"|"+id+"|";
        assertEquals(base+"USD|100.0001",PortalService.validateFxRequest(base+"USD|100.0001"));
        for(String invalid:new String[]{"GHS|100","USD|0","USD|1e3","USD|1.00001","USD|1|extra","usd|100"})
            assertThrows(IllegalArgumentException.class,()->PortalService.validateFxRequest(base+invalid));
    }
    @Test void validatesPayoutInstruction(){
        String claim="12345678-1234-1234-1234-123456789abc",ref="12345678-1234-1234-1234-123456789abd";
        String base=claim+"|"+ref+"|GHA-000000000-0|100.0100|REMITTANCE|2035-01-01T00:00:00Z|-";
        var instruction=PortalService.parsePayoutInstruction(base);
        assertEquals(claim,instruction.reference().claimId().toString());
        assertEquals(ref,instruction.reference().platformReference().toString());
        assertEquals("100.0100",instruction.reference().amount().toPlainString());
        assertEquals("Instruction[redacted]",instruction.toString());
        assertNull(instruction.quoteId());
        for(String invalid:new String[]{base.replace("GHA-000000000-0","TEST"),base.replace("100.0100","1e2"),base.replace("REMITTANCE","UNKNOWN"),base.replace("00:00:00Z","00:00:00.000Z"),base+"|extra"})
            assertThrows(IllegalArgumentException.class,()->PortalService.parsePayoutInstruction(invalid));
    }
    @Test void validatesBatchAndNativeReceipt()throws Exception{
        String batch="12345678-1234-1234-1234-123456789abc",claim="12345678-1234-1234-1234-123456789abd",ref="12345678-1234-1234-1234-123456789abe";
        String row=claim+"|"+ref+"|GHA-000000000-0|100.01|REMITTANCE|2035-01-01T00:00:00Z|-";
        var parsed=PortalService.parseBatchInstruction(batch+"\n"+row);
        assertEquals(1,parsed.items().size());
        assertEquals("BatchInstruction[redacted]",parsed.toString());
        assertThrows(IllegalArgumentException.class,()->PortalService.parseBatchInstruction(batch+"\n"+row+"\n"+row));
        var expected=parsed.items().stream().map(PlatformPayoutClient.Instruction::reference).toList();
        String body="{\"batchId\":\""+batch+"\",\"items\":[{\"ordinal\":1,\"reference\":\""+ref+"\",\"payout\":{\"claimId\":\""+claim+"\",\"amount\":\"100.0100\",\"currency\":\"GHS\",\"expiresAt\":\"2035-01-01T00:00:00Z\",\"status\":\"PENDING_FUNDING\"}}]}";
        var receipt=PlatformPayoutClient.parseBatchReceipt(body.getBytes(java.nio.charset.StandardCharsets.US_ASCII),parsed.batch(),expected);
        assertEquals(PlatformPayoutClient.Status.PENDING_FUNDING,receipt.items().getFirst().status());
        for(String bad:new String[]{body.replace("100.0100","100.0200"),body.replace("\"ordinal\":1","\"ordinal\":2"),body.replace(ref,claim)})
            assertThrows(java.io.IOException.class,()->PlatformPayoutClient.parseBatchReceipt(bad.getBytes(java.nio.charset.StandardCharsets.US_ASCII),parsed.batch(),expected));
    }
}
