package com.elepay.ipn;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/** Durable cross-protocol identity correlation. All operations run inside the caller's
 * financial transaction, so identities, reservations and receipts commit or roll back together. */
public final class TransactionIdentity {
    private static final Pattern MEMBER=Pattern.compile("[A-Z0-9][A-Z0-9-]{0,31}");
    private static final Pattern VALUE=Pattern.compile("[\\x21-\\x7e]{1,64}");
    private static final Pattern INSTITUTION=Pattern.compile("[0-9]{1,11}");
    private TransactionIdentity(){}

    public enum Namespace { ISO20022_UETR, ISO20022_MSGID, ISO20022_TXID, ISO20022_RTRID, ISO20022_CXLID,
        ISO8583_STAN, ISO8583_RRN, ISO8583_LIFECYCLE }

    /** A unique key. Scope always begins with the asserting participant, except the global UETR. */
    public record Key(Namespace namespace,String scope,String value){
        public Key{
            Objects.requireNonNull(namespace);
            if(scope==null||scope.isEmpty()||scope.length()>160||value==null||!VALUE.matcher(value).matches())
                throw new ClearingException("identity_invalid");
            if((namespace==Namespace.ISO20022_UETR)!=scope.equals("*"))throw new ClearingException("identity_invalid");
        }
        public static Key uetr(UUID uetr){return new Key(Namespace.ISO20022_UETR,"*",Objects.requireNonNull(uetr).toString());}
        public static Key messageId(String instructing,String msgId){return scoped(Namespace.ISO20022_MSGID,instructing,msgId);}
        public static Key transactionId(String instructing,String txId){return scoped(Namespace.ISO20022_TXID,instructing,txId);}
        public static Key returnId(String instructing,String rtrId){return scoped(Namespace.ISO20022_RTRID,instructing,rtrId);}
        public static Key cancellationId(String instructing,String cxlId){return scoped(Namespace.ISO20022_CXLID,instructing,cxlId);}
        /** Annex F: STAN identifies one exchange, scoped by acquirer and the full transmission instant. */
        public static Key stan(String participant,String acquirer,java.time.Instant transmitted,String stan){
            institution(acquirer);
            if(transmitted==null||stan==null||!stan.matches("[0-9]{1,12}"))throw new ClearingException("identity_invalid");
            return new Key(Namespace.ISO8583_STAN,member(participant)+"|"+acquirer+"|"+transmitted,stan);
        }
        /** RRN is permanent per acquirer here. Bilateral rollover windows are not assumed. */
        public static Key rrn(String participant,String acquirer,String rrn){
            institution(acquirer);return new Key(Namespace.ISO8583_RRN,member(participant)+"|"+acquirer,rrn);
        }
        public static Key lifecycle(String participant,String acquirer,String lifecycle){
            institution(acquirer);return new Key(Namespace.ISO8583_LIFECYCLE,member(participant)+"|"+acquirer,lifecycle);
        }
        private static Key scoped(Namespace ns,String instructing,String value){return new Key(ns,member(instructing),value);}
    }
    public record Listed(String namespace,String scope,String value,String owner){}

    /** Bind every key to the transfer or fail with identity_conflict. Never adopts a different transfer. */
    public static void claim(Connection c,String owner,UUID transfer,List<Key> keys)throws SQLException{
        member(owner);Objects.requireNonNull(transfer);
        for(Key k:List.copyOf(keys)){
            UUID bound;
            try(var p=c.prepareStatement("SELECT claim_transaction_identity(?,?,?,?,?)")){
                p.setString(1,owner);p.setObject(2,transfer);p.setString(3,k.namespace().name());p.setString(4,k.scope());p.setString(5,k.value());
                try(var r=p.executeQuery()){r.next();bound=r.getObject(1,UUID.class);}
            }catch(SQLException e){
                if("P1501".equals(e.getSQLState()))throw new ClearingException("identity_owner_invalid");
                throw e;
            }
            if(!transfer.equals(bound))throw new ClearingException("identity_conflict");
        }
    }
    public static void endToEnd(Connection c,String owner,UUID transfer,String endToEnd)throws SQLException{
        member(owner);
        if(endToEnd==null||!VALUE.matcher(endToEnd).matches())throw new ClearingException("identity_invalid");
        try(var p=c.prepareStatement("SELECT record_transaction_attribute(?,?,'ISO20022_E2E',?)")){
            p.setString(1,owner);p.setObject(2,transfer);p.setString(3,endToEnd);p.execute();
        }catch(SQLException e){
            if("P1502".equals(e.getSQLState()))throw new ClearingException("identity_conflict");
            if("P1501".equals(e.getSQLState()))throw new ClearingException("identity_owner_invalid");
            throw e;
        }
    }
    /** Resolves only for a party to the bound transfer; foreign identifiers are indistinguishable from absent. */
    public static UUID resolve(Connection c,String viewer,Key key)throws SQLException{
        member(viewer);
        try(var p=c.prepareStatement("SELECT resolve_transaction_identity(?,?,?,?)")){
            p.setString(1,viewer);p.setString(2,key.namespace().name());p.setString(3,key.scope());p.setString(4,key.value());
            try(var r=p.executeQuery()){r.next();return r.getObject(1,UUID.class);}
        }
    }
    /** First key that resolves; all resolving keys must agree, otherwise the request is ambiguous. */
    public static UUID resolveAll(Connection c,String viewer,List<Key> keys)throws SQLException{
        UUID found=null;
        for(Key k:keys){
            UUID t=resolve(c,viewer,k);
            if(t==null)continue;
            if(found!=null&&!found.equals(t))throw new ClearingException("identity_ambiguous");
            found=t;
        }
        return found;
    }
    public static List<Listed> list(Connection c,String viewer,UUID transfer)throws SQLException{
        member(viewer);
        var out=new ArrayList<Listed>();
        try(var p=c.prepareStatement("SELECT * FROM list_transaction_identities(?,?)")){
            p.setString(1,viewer);p.setObject(2,transfer);
            try(var r=p.executeQuery()){while(r.next())out.add(new Listed(r.getString(1),r.getString(2),r.getString(3),r.getString(4)));}
        }
        return List.copyOf(out);
    }
    private static String member(String id){
        if(id==null||!MEMBER.matcher(id).matches())throw new ClearingException("identity_invalid");return id;
    }
    private static void institution(String id){
        if(id==null||!INSTITUTION.matcher(id).matches())throw new ClearingException("identity_invalid");
    }
}
