package com.elepay.ipn.proof;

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
        for(Properties p:new Properties[]{settings(),settings("operator.connector.origin","connector.origin"),
            settings("publication.file","review.connector.origin"),settings("platform.connector.origin","developer.connector.origin"),settings("platform.connector.origin","platform.fx.connector.origin"),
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
}
