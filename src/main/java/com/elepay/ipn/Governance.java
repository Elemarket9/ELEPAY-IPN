package com.elepay.ipn;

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
    public static Proposal resume(Connection c,UUID id,String scope,String reason)throws SQLException{
        return propose(c,id,"RESUME",scope,null,null,null,null,reason);
    }
    public static Proposal provisionMac(Connection c,UUID id,String participant,String keyId,String handle,
                                        OffsetDateTime from,OffsetDateTime until,String reason)throws SQLException{
        return propose(c,id,"MAC_PROVISION",participant,keyId,handle,from,until,reason);
    }
    public static Proposal revokeMac(Connection c,UUID id,String participant,String keyId,String handle,String reason)throws SQLException{
        return propose(c,id,"MAC_REVOKE",participant,keyId,handle,null,null,reason);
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
}
