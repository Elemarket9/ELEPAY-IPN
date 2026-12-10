package com.elepay.ipn.operations;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.SigningDomain;
import java.util.UUID;

/** Human-operated commands only. Database session identity supplies authorization, never the CLI. */
public final class ProductionGovernance {
    private ProductionGovernance(){}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        Settings.validate();
        if(args.length==0)throw new IllegalArgumentException("Usage: pause|disable-gateway|revoke-ingress|revoke-response SCOPE REASON; propose-resume UUID SCOPE REASON; propose-default|propose-exit UUID PARTICIPANT REASON; propose-fee UUID FEE-KEY VALUE REASON; lifecycle-status; fee-schedule; fee-statement|daily-statistics FROM-DATE TO-DATE; review UUID; approve UUID DIGEST; recovery-begin REASON; recovery-status; recovery-propose EPOCH DIGEST; recovery-approve EPOCH DIGEST");
        String command=args[0];
        int count=switch(command){
            case "pause","disable-gateway","revoke-ingress","revoke-response","approve","recovery-propose","recovery-approve"->3;
            case "recovery-status","lifecycle-status","fee-schedule"->1;
            case "recovery-begin"->2;
            case "propose-resume","propose-default","propose-exit"->4;
            case "propose-fee"->5;
            case "fee-statement","daily-statistics"->3;
            case "review"->2;
            default->throw new IllegalArgumentException("unknown governance command");
        };
        if(args.length!=count)throw new IllegalArgumentException("invalid governance arguments");
        try(var c=Database.dataSource("IPN_GOVERNANCE_DB").getConnection()){
            c.setTransactionIsolation(java.sql.Connection.TRANSACTION_READ_COMMITTED);c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);
                Object result=switch(command){
                    case "recovery-begin"->Governance.beginRecovery(c,args[1]);
                    case "recovery-status"->Governance.recoveryStatus(c);
                    case "recovery-propose","recovery-approve"->{
                        long epoch=Long.parseLong(args[1]);if(epoch<1||!args[2].matches("[0-9a-f]{64}"))throw new IllegalArgumentException("epoch and external evidence digest required");
                        if(command.equals("recovery-propose"))Governance.proposeRecovery(c,epoch,args[2]);else Governance.approveRecovery(c,epoch,args[2]);yield "recorded";}
                    case "pause"->Governance.pause(c,args[1],args[2]);
                    case "disable-gateway"->Governance.disableGateway(c,args[1],args[2]);
                    case "revoke-ingress"->Governance.revokeParticipantCredentials(c,args[1],args[2]);
                    case "revoke-response"->Governance.revokeResponseKeys(c,args[1],args[2]);
                    case "propose-resume"->Governance.resume(c,UUID.fromString(args[1]),args[2],args[3]);
                    case "propose-default"->Governance.declareDefault(c,UUID.fromString(args[1]),args[2],args[3]);
                    case "propose-exit"->Governance.exit(c,UUID.fromString(args[1]),args[2],args[3]);
                    case "propose-fee"->Governance.proposeFee(c,UUID.fromString(args[1]),args[2],new java.math.BigDecimal(args[3]),args[4]);
                    case "lifecycle-status"->Governance.lifecycle(c);
                    case "fee-schedule"->Governance.feeSchedule(c);
                    case "fee-statement"->Governance.feeStatement(c,java.time.LocalDate.parse(args[1]),java.time.LocalDate.parse(args[2]));
                    case "daily-statistics"->Governance.dailyStatistics(c,java.time.LocalDate.parse(args[1]),java.time.LocalDate.parse(args[2]));
                    case "review"->Governance.review(c,UUID.fromString(args[1]));
                    case "approve"->{if(!args[2].matches("[0-9a-f]{64}"))throw new IllegalArgumentException("reviewed digest required");
                        Governance.approve(c,UUID.fromString(args[1]),args[2]);yield "approved";}
                    default->throw new IllegalArgumentException("unknown command");
                };
                c.commit();
                System.out.println(result);
            }catch(Exception|Error failure){try{c.rollback();}catch(java.sql.SQLException rollback){failure.addSuppressed(rollback);}throw failure;}
        }
    }
}
