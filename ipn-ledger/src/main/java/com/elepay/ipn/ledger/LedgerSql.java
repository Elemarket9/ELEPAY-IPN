package com.elepay.ipn.ledger;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/** Small JDBC helpers shared inside the ledger module. */
final class LedgerSql {
    private LedgerSql(){}
    static <T> T one(Connection c,String sql,Mapper<T> mapper,Object... args) throws SQLException {
        var rows = query(c,sql,mapper,args);
        if (rows.size()>1) throw new SQLException("Unexpected multiple rows");
        return rows.isEmpty() ? null : rows.getFirst();
    }

    static <T> List<T> query(Connection c,String sql,Mapper<T> mapper,Object... args) throws SQLException {
        try(var p=c.prepareStatement(sql)) {
            for(int i=0;i<args.length;i++) p.setObject(i+1,args[i]);
            try(var r=p.executeQuery()) {
                var result=new ArrayList<T>();
                while(r.next()) result.add(mapper.map(r));
                return result;
            }
        }
    }

    static int update(Connection c,String sql,Object... args) throws SQLException {
        try(var p=c.prepareStatement(sql)) {
            for(int i=0;i<args.length;i++) p.setObject(i+1,args[i]);
            return p.executeUpdate();
        }
    }

    @FunctionalInterface interface Mapper<T> { T map(ResultSet result) throws SQLException; }
}
