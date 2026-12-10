package com.elepay.ipn.operations;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.UUID;

/** Dedicated administrative sessions; caller owns transaction commit and rollback. */
public final class Governance {
    private Governance(){}
    public record Proposal(UUID id,String digest){}
    public record Review(UUID id,String maker,String action,String target,String keyId,String handle,
                         OffsetDateTime validFrom,OffsetDateTime validUntil,Long revision,String reason,
                         OffsetDateTime expires,String digest){}
    public static long pause(Connection c,String scope,String reason)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_pause(?,?)")){
            p.setString(1,scope);p.setString(2,reason);
            try(var r=p.executeQuery()){if(!r.next())throw new SQLException("pause missing result");return r.getLong(1);}
        }
    }
    /** Irreversible credential revocation; emergency authority only. Commit monetary pause separately first. */
    public static int revokeParticipantCredentials(Connection c,String scope,String reason)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_revoke_participant_credentials(?,?)")){
            p.setString(1,scope);p.setString(2,reason);
            try(var r=p.executeQuery()){if(!r.next())throw new SQLException("revocation missing result");return r.getInt(1);}
        }
    }
    /** Permanently disable the participant's current gateway login binding. */
    public static int disableGateway(Connection c,String actor,String reason)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_disable_gateway(?,?)")){
            p.setString(1,actor);p.setString(2,reason);
            try(var r=p.executeQuery()){if(!r.next())throw new SQLException("disable missing result");return r.getInt(1);}
        }
    }
    public static int revokeResponseKeys(Connection c,String actor,String reason)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_revoke_response_keys(?,?)")){
            p.setString(1,actor);p.setString(2,reason);
            try(var r=p.executeQuery()){if(!r.next())throw new SQLException("response revocation missing result");return r.getInt(1);}
        }
    }
    public static Proposal resume(Connection c,UUID id,String scope,String reason)throws SQLException{
        return propose(c,id,"RESUME",scope,null,null,null,null,reason);
    }
    /**
     * Maker proposal to declare a suspended participant in default (V065). The emergency role must have paused it
     * first; approval binds to that exact pause. Afterwards no new payment can involve it and it cannot be funded.
     */
    public static Proposal declareDefault(Connection c,UUID id,String participant,String reason)throws SQLException{
        return propose(c,id,"DEFAULT",participant,null,null,null,null,reason);
    }
    /**
     * Maker proposal to remove a defaulted participant (V065). Approval is refused while any payment to or from it
     * is in flight or any balance remains; return the balance first with a settlement-agent-signed DEFUND.
     */
    public static Proposal exit(Connection c,UUID id,String participant,String reason)throws SQLException{
        return propose(c,id,"EXIT",participant,null,null,null,null,reason);
    }
    public record Lifecycle(String participant,String state,OffsetDateTime defaultedAt,OffsetDateTime exitedAt,
                            long inFlight,java.math.BigDecimal balance){}
    public static java.util.List<Lifecycle> lifecycle(Connection c)throws SQLException{
        try(var p=c.prepareStatement("SELECT * FROM participant_lifecycle_status()");var r=p.executeQuery()){
            var out=new java.util.ArrayList<Lifecycle>();
            while(r.next())out.add(new Lifecycle(r.getString(1),r.getString(2),r.getObject(3,OffsetDateTime.class),
                r.getObject(4,OffsetDateTime.class),r.getLong(5),r.getBigDecimal(6)));
            return out;
        }
    }
    /**
     * Maker proposal to update a governed scheme fee tariff setting (V102). Bounds are enforced dynamically
     * against public.ipn_settings at proposal and approval time.
     */
    public static Proposal proposeFee(Connection c,UUID id,String settingKey,java.math.BigDecimal value,String reason)throws SQLException{
        if(settingKey==null||value==null)throw new IllegalArgumentException("setting key and value required");
        return propose(c,id,"SET_FEE",settingKey,value.stripTrailingZeros().toPlainString(),null,null,null,reason);
    }
    /** Active scheme fee tariff and database-enforced bounds (V102). Operator roles only. */
    public static java.util.List<java.util.Map<String,Object>> feeSchedule(Connection c)throws SQLException{
        try(var p=c.prepareStatement("SELECT * FROM scheme_fee_schedule()");var r=p.executeQuery()){
            var out=new java.util.ArrayList<java.util.Map<String,Object>>();var meta=r.getMetaData();
            while(r.next()){var row=new java.util.LinkedHashMap<String,Object>();
                for(int i=1;i<=meta.getColumnCount();i++)row.put(meta.getColumnLabel(i),r.getObject(i));out.add(row);}
            return out;
        }
    }
    /** Fees accrued per bank per day (V068), for invoicing outside the switch. Operator roles only. */
    public static java.util.List<java.util.Map<String,Object>> feeStatement(Connection c,java.time.LocalDate from,java.time.LocalDate to)throws SQLException{
        return rows(c,"SELECT * FROM scheme_fee_statement(?,?)",from,to);
    }
    /** Network volume, value and settlement time per day (V068), for public disclosure. Operator roles only. */
    public static java.util.List<java.util.Map<String,Object>> dailyStatistics(Connection c,java.time.LocalDate from,java.time.LocalDate to)throws SQLException{
        return rows(c,"SELECT * FROM scheme_daily_statistics(?,?)",from,to);
    }
    private static java.util.List<java.util.Map<String,Object>> rows(Connection c,String sql,java.time.LocalDate from,java.time.LocalDate to)throws SQLException{
        try(var p=c.prepareStatement(sql)){
            p.setObject(1,from);p.setObject(2,to);
            try(var r=p.executeQuery()){
                var out=new java.util.ArrayList<java.util.Map<String,Object>>();var meta=r.getMetaData();
                while(r.next()){var row=new java.util.LinkedHashMap<String,Object>();
                    for(int i=1;i<=meta.getColumnCount();i++)row.put(meta.getColumnLabel(i),r.getObject(i));out.add(row);}
                return out;
            }
        }
    }
    private static Proposal propose(Connection c,UUID id,String action,String target,String keyId,String handle,
                                     OffsetDateTime from,OffsetDateTime until,String reason)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_propose(?,?,?,?,?,?,? ,?)")){
            p.setObject(1,id);p.setString(2,action);p.setString(3,target);p.setString(4,keyId);p.setString(5,handle);
            p.setObject(6,from);p.setObject(7,until);p.setString(8,reason);
            try(var r=p.executeQuery()){if(!r.next())throw new SQLException("proposal missing result");return new Proposal(id,r.getString(1));}
        }
    }
    public static Review review(Connection c,UUID id)throws SQLException{
        try(var p=c.prepareStatement("SELECT * FROM gov_review(?)")){
            p.setObject(1,id);
            try(var r=p.executeQuery()){
                if(!r.next())throw new SQLException("proposal not found","02000");
                return new Review(id,r.getString("maker"),r.getString("action"),r.getString("target"),
                    r.getString("key_id"),r.getString("handle"),r.getObject("valid_from",OffsetDateTime.class),
                    r.getObject("valid_until",OffsetDateTime.class),r.getObject("expected_revision",Long.class),
                    r.getString("reason"),r.getObject("expires_at",OffsetDateTime.class),r.getString("digest"));
            }
        }
    }
    public static void approve(Connection c,UUID id,String reviewedDigest)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_approve(?,?)")){
            p.setObject(1,id);p.setString(2,reviewedDigest);p.execute();
        }
    }
    public record RecoveryStatus(long epoch,boolean recovering,boolean paused,long revision,long journalSequence,String journalHash){}
    public static RecoveryStatus recoveryStatus(Connection c)throws SQLException{
        try(var p=c.prepareStatement("SELECT * FROM recovery_status()");var r=p.executeQuery()){
            if(!r.next())throw new SQLException("missing recovery state","P3001");
            return new RecoveryStatus(r.getLong(1),r.getBoolean(2),r.getBoolean(3),r.getLong(4),r.getLong(5),r.getString(6));
        }
    }
    public static long beginRecovery(Connection c,String reason)throws SQLException{
        try(var p=c.prepareStatement("SELECT recovery_begin(?)")){
            p.setString(1,reason);try(var r=p.executeQuery()){if(!r.next())throw new SQLException("missing recovery epoch");return r.getLong(1);}
        }
    }
    public static void proposeRecovery(Connection c,long epoch,String digest)throws SQLException{
        try(var p=c.prepareStatement("SELECT recovery_propose(?,?)")){p.setLong(1,epoch);p.setString(2,digest);p.execute();}
    }
    public static void approveRecovery(Connection c,long epoch,String digest)throws SQLException{
        try(var p=c.prepareStatement("SELECT recovery_approve(?,?)")){p.setLong(1,epoch);p.setString(2,digest);p.execute();}
    }
}
