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
        if(args.length==0)throw new IllegalArgumentException("Usage: pause|disable-gateway|revoke-ingress|revoke-response SCOPE REASON; propose-resume UUID SCOPE REASON; review UUID; approve UUID DIGEST");
        String command=args[0];
        int count=switch(command){
            case "pause","disable-gateway","revoke-ingress","revoke-response","approve"->3;
            case "propose-resume"->4;
            case "review"->2;
            default->throw new IllegalArgumentException("unknown governance command");
        };
        if(args.length!=count)throw new IllegalArgumentException("invalid governance arguments");
        try(var c=Database.dataSource("IPN_GOVERNANCE_DB").getConnection()){
            c.setTransactionIsolation(java.sql.Connection.TRANSACTION_READ_COMMITTED);c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);
                Object result=switch(command){
                    case "pause"->Governance.pause(c,args[1],args[2]);
                    case "disable-gateway"->Governance.disableGateway(c,args[1],args[2]);
                    case "revoke-ingress"->Governance.revokeParticipantCredentials(c,args[1],args[2]);
                    case "revoke-response"->Governance.revokeResponseKeys(c,args[1],args[2]);
                    case "propose-resume"->Governance.resume(c,UUID.fromString(args[1]),args[2],args[3]);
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
