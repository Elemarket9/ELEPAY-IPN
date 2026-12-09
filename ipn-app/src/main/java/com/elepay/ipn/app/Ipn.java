package com.elepay.ipn.app;

import com.elepay.ipn.authority.IndependentAuthority;
import com.elepay.ipn.clearing.NativeClearingService;
import com.elepay.ipn.finality.CoreFinalityService;
import com.elepay.ipn.gateway.NativeParticipantService;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.monitoring.FinancialRiskService;
import com.elepay.ipn.monitoring.SecurityAuditExport;
import com.elepay.ipn.monitoring.SecurityMonitorService;
import com.elepay.ipn.operations.Main;
import com.elepay.ipn.operations.RecoveryCheckpoint;
import com.elepay.ipn.proof.SchemeAuthorityTool;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The single IPN deployable. Every process role runs from this one jar ({@code java -jar ipn-app.jar <role> ...}).
 * Roles still run as separate processes with separate database credentials: a modular monolith shares one
 * artifact and one codebase, not one trust boundary.
 */
public final class Ipn {
    private Ipn() {}

    @FunctionalInterface private interface Role { void run(String[] args) throws Exception; }

    private static final Map<String,Role> ROLES = new LinkedHashMap<>();
    static {
        ROLES.put("claim-clearing-production", com.elepay.ipn.clearing.ClaimRecoveryWorker::main);
        ROLES.put("platform-webhook-production", com.elepay.ipn.claims.ClaimWebhookWorker::main);
        ROLES.put("platform-fx-production", com.elepay.ipn.claims.PlatformFxWorker::main);
        ROLES.put("platform-claims-production", com.elepay.ipn.claims.PlatformClaimService::main);
        ROLES.put("platform-status-production", com.elepay.ipn.claims.PlatformClaimService::readOnlyMain);
        ROLES.put("claim-gateway-production", com.elepay.ipn.claims.ClaimGatewayWorker::main);
        ROLES.put("sponsor-funding-production", com.elepay.ipn.claims.SponsorFundingService::main);
        ROLES.put("gateway", NativeParticipantService::main);          // one per participant, its own gateway login
        ROLES.put("gateway-production", com.elepay.ipn.gateway.ProductionGatewayService::main); // IPN_ENV=production only; real interface, hardware signer
        ROLES.put("clearing-production", com.elepay.ipn.clearing.ProductionClearingService::main);
        ROLES.put("clearing", NativeClearingService::main);            // clearing runtime (ipn_app)
        ROLES.put("authority-production", IndependentAuthority::productionMain);
        ROLES.put("authority", IndependentAuthority::main);            // independent financial authority
        ROLES.put("finality-production", CoreFinalityService::productionMain);
        ROLES.put("finality", CoreFinalityService::main);              // independent core finality evidence
        ROLES.put("governance-production", com.elepay.ipn.operations.ProductionGovernance::main);
        ROLES.put("portal-production", com.elepay.ipn.portal.PortalService::main);
        ROLES.put("governance-connector-production", com.elepay.ipn.operations.GovernanceConnector::main);
        ROLES.put("regulatory-publication-production", com.elepay.ipn.operations.RegulatoryPublication::main);
        ROLES.put("incident-publication-production", com.elepay.ipn.monitoring.IncidentPublication::main);
        ROLES.put("participant-lifecycle-publication-production", com.elepay.ipn.operations.ParticipantLifecyclePublication::main);
        ROLES.put("integration-evidence-publication-production", com.elepay.ipn.portal.IntegrationEvidencePublication::main);
        ROLES.put("network-telemetry-publication-production", com.elepay.ipn.monitoring.NetworkTelemetryPublication::main);
        ROLES.put("durable-telemetry-publication-production", com.elepay.ipn.monitoring.DurableTelemetryPublication::main);
        ROLES.put("security-monitor-production", SecurityMonitorService::productionMain);
        ROLES.put("risk-production", FinancialRiskService::productionMain);
        ROLES.put("audit-export-production", SecurityAuditExport::productionMain);
        ROLES.put("security-monitor", SecurityMonitorService::main);
        ROLES.put("audit-export", SecurityAuditExport::main);
        ROLES.put("risk", FinancialRiskService::main);
        ROLES.put("operator", Main::main);                             // audit | sweep-overdue
        ROLES.put("operator-production", Main::productionMain);        // IPN_ENV=production audit | sweep-overdue | erase-personal-data
        ROLES.put("release-preflight-production", com.elepay.ipn.operations.ReleaseAcceptance::main);
        ROLES.put("recovery-checkpoint-production", RecoveryCheckpoint::productionMain);
        ROLES.put("recovery-checkpoint", RecoveryCheckpoint::main);
        ROLES.put("scheme-authority", SchemeAuthorityTool::main);
        ROLES.put("revocation-production", com.elepay.ipn.proof.ProductionRevocationTool::main);
        ROLES.put("onboarding-production", com.elepay.ipn.portal.ProductionOnboarding::main);
        ROLES.put("settlement-agent-production", com.elepay.ipn.proof.ProductionSettlementAgent::main);
        ROLES.put("settlement-agent", com.elepay.ipn.proof.SettlementAgentTool::main);   // settlement account holder only: keygen | fund
        ROLES.put("identity-provider", com.elepay.ipn.proof.IdentityProviderTool::main); // development IVSP stand-in: keygen | verify
        ROLES.put("iso8583-translate", com.elepay.ipn.iso.iso8583.Iso8583Tool::main);   // stateless ISO 8583 <-> ISO 20022 translator
        ROLES.put("witness", com.elepay.ipn.witness.WitnessService::main);             // outside witness, not run by the IPN operator       // key custodian only: keygen | attest
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || !ROLES.containsKey(args[0])) {
            System.err.println("Usage: ipn <role> [args]\nRoles: " + String.join(", ", ROLES.keySet()));
            System.exit(2);
        }
        Settings.validate(); // a bad IPN_* value stops the process here, before any role starts
        ROLES.get(args[0]).run(Arrays.copyOfRange(args, 1, args.length));
    }
}
