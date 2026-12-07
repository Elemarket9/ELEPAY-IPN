package com.elepay.ipn.kernel;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;

/** Explicit trust context. Historical development bytes remain unchanged; production has no default network. */
public record SigningDomain(String networkId) {
    public SigningDomain {
        if(networkId!=null&&!validNetworkId(networkId))throw new IllegalArgumentException("invalid IPN_NETWORK_ID");
    }
    public static boolean validNetworkId(String value){
        return value!=null&&value.matches("[a-z0-9][a-z0-9-]{0,62}");
    }
    public static SigningDomain development(){return new SigningDomain(null);}
    public static SigningDomain production(String networkId){
        return new SigningDomain(Objects.requireNonNull(networkId,"IPN_NETWORK_ID required"));
    }
    public static SigningDomain current(){
        return RuntimeMode.isProduction()?production(System.getenv("IPN_NETWORK_ID")):development();
    }
    public boolean isProduction(){return networkId!=null;}
    public String ingress(){return isProduction()?"ELEPAY-IPN-INGRESS-PRODUCTION-V2:"+networkId:"ELEPAY-IPN-INGRESS-V1";}
    public String response(){return isProduction()?"ELEPAY-IPN-RESPONSE-PRODUCTION-V2:"+networkId:"ELEPAY-IPN-RESPONSE-DEVELOPMENT-V1";}
    /** External signed statements retain their legacy format only in a development context. */
    public String statement(String purpose){
        return "ELEPAY-IPN-"+purpose+(isProduction()?"-PRODUCTION-V2:"+networkId:"-V1");
    }
    public String finality(int version){
        if(version!=1&&version!=2)throw new IllegalArgumentException("finality version");
        return "ELEPAY-IPN-CORE-LEDGER-FINALITY-"+(isProduction()?"PRODUCTION-V"+version+":"+networkId:"DEVELOPMENT-V"+version);
    }
    /** A process cannot sign or admit against a database provisioned for a different network. */
    public void requireDatabase(Connection c)throws SQLException{
        try(var p=c.prepareStatement("SELECT public.ipn_network_id(),pg_is_in_recovery()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                if(!r.next()||!Objects.equals(networkId,r.getString(1)))
                    throw new SQLException("IPN network identity mismatch","28000");
                if(isProduction()&&r.getBoolean(2))throw new SQLException("production requires a primary database","25006");
            }
        }
    }
}
