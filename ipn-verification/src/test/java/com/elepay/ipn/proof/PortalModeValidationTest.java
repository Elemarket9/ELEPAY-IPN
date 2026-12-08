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
            "onboarding.challenge.directory","developer.connector.origin","platform.connector.origin"})
            assertDoesNotThrow(()->PortalService.validatePortalMode(settings(key)));
        assertDoesNotThrow(()->PortalService.validatePortalMode(settings("connector.origin","review.connector.origin","review.connector.timeout.seconds")));
        assertDoesNotThrow(()->PortalService.validatePortalMode(settings("operator.connector.origin","network-telemetry.file","durable-telemetry.file")));
    }
    @Test void rejectsMixedAndIncompleteModes(){
        for(Properties p:new Properties[]{settings(),settings("operator.connector.origin","connector.origin"),
            settings("publication.file","review.connector.origin"),settings("platform.connector.origin","developer.connector.origin"),
            settings("connector.origin","durable-telemetry.file"),settings("operator.connector.origin","network-telemetry.trust.file"),
            settings("developer.connector.origin","developer.certification.trust.file"),
            settings("onboarding.challenge.directory","onboarding.review.directory","platform.connector.timeout.seconds")})
            assertThrows(IllegalArgumentException.class,()->PortalService.validatePortalMode(p));
    }
}
