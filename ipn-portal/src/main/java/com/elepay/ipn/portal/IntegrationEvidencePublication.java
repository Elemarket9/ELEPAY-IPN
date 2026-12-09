package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.*;
import java.nio.file.*;
import java.time.Instant;

/** Independent evidence custodian. Signs reconstructed reports, not self-declared certification or payment instructions. */
public final class IntegrationEvidencePublication {
    private IntegrationEvidencePublication(){}
    public static void main(String[] args)throws Exception{
        RuntimeMode.require(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        for(String key:System.getenv().keySet())if(key.endsWith("_DB_URL")||key.endsWith("_DB_PASSWORD")||
            key.endsWith("_DB_PASSWORD_FILE")||key.equals("IPN_OWNER_URL")||key.equals("IPN_OWNER_PASSWORD"))
            throw new IllegalStateException("database credentials forbidden in integration evidence publisher");
        if(args.length!=6)throw new IllegalArgumentException("REPORTS_DIR PARTICIPANT TEST_NETWORK BUILD_SHA RUN_UUID PRIVATE_SIGNER_CONFIG");
        Path reports=Path.of(args[0]);IntegrationEvidence.requireReadOnly(reports);
        var domain=SigningDomain.current();
        String manifest=IntegrationEvidence.manifest(reports,args[1],args[2],args[3],args[4],domain);
        var writer=EvidencePublication.writer("integration-test-evidence",Path.of(args[5]));
        if(!writer.output().getFileName().toString().equals("integration.evidence"))
            throw new IllegalArgumentException("integration.evidence output required");
        writer.publish(manifest,Instant.now());
        System.out.println("Signed test-report evidence published; not certification or production admission.");
    }
}
