package com.elepay.ipn.clearing;

import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.clearing.IsoClearingProcessor.Result;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

/** Shared SQL helpers and lookups for the clearing flows. Package-private. */
final class ClearingSql {
    private ClearingSql(){}
    record Rtp(String payer,String creditor,String msg,String info,String end,java.math.BigDecimal amount,
                       String digest,boolean expired,boolean executable,String decision) {}
    record Ref(String message,String endToEnd,String transaction) {}
    static void assertCaseOpen(Connection c,String a,String b)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_assert_open(?,?),native_assert_participants_active(?,?)")){
            p.setString(1,a);p.setString(2,b);p.setString(3,a);p.setString(4,b);p.execute();
        }
    }
    static Rtp rtp(Connection c,UUID uetr)throws SQLException{
        return one(c,"""
            SELECT r.payer,r.creditor,r.message_id,r.payment_info_id,r.end_to_end_id,r.amount,r.party_digest,
                   r.expires_at<=clock_timestamp(),r.execution_at<=clock_timestamp(),d.outcome
            FROM iso_rtp_requests r LEFT JOIN iso_rtp_decisions d USING(uetr) WHERE r.uetr=?
            """,x->new Rtp(x.getString(1),x.getString(2),x.getString(3),x.getString(4),x.getString(5),x.getBigDecimal(6),
                          x.getString(7),x.getBoolean(8),x.getBoolean(9),x.getString(10)),uetr);
    }
    static Result state(JdbcClearingStore.Transfer t){
        return new Result(t.id(),switch(t.state()){case SETTLED_FINAL->"ACSC";case REJECTED->"RJCT";default->"PDNG";},null);
    }
    static Ref reference(Connection c,UUID uetr)throws SQLException{
        return one(c,"SELECT original_message_id,end_to_end_id,transaction_id FROM iso_transfer_reference WHERE uetr=?",
            r->new Ref(r.getString(1),r.getString(2),r.getString(3)),uetr);
    }
    static Result result(ResultSet r)throws SQLException{return new Result(r.getObject("uetr",UUID.class),r.getString("status"),r.getString("error_code"));}
    static void insertResult(Connection c,String actor,UUID id,Result r)throws SQLException{
        update(c,"INSERT INTO iso_processing_results(participant,request_id,uetr,status,error_code) VALUES(?,?,?,?,?)",
            actor,id,r.uetr(),r.status(),r.error());
    }
    static void lock(Connection c,String key)throws SQLException{
        try(var p=c.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){p.setString(1,key);p.execute();}
    }
    static void update(Connection c,String sql,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){bind(p,args);if(p.executeUpdate()!=1)throw new SQLException("unexpected ISO write count");}
    }
    static <T>T one(Connection c,String sql,Read<T> read,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){bind(p,args);try(var r=p.executeQuery()){
            if(!r.next())return null;T value=read.get(r);if(r.next())throw new SQLException("unexpected ISO row count");return value;}}
    }
    static void bind(java.sql.PreparedStatement p,Object... args)throws SQLException{for(int i=0;i<args.length;i++)p.setObject(i+1,args[i]);}
    @FunctionalInterface interface Read<T>{T get(ResultSet r)throws SQLException;}
}
