package com.elepay.ipn.kernel;

import java.sql.Connection;
import java.sql.SQLException;
import javax.sql.DataSource;

/** Startup and readiness: no cursor rewind; only committed database receipts are authoritative. */
public final class WorkerRecovery {
    private WorkerRecovery(){}
    public static void check(DataSource db)throws SQLException{
        try(var c=db.getConnection()){check(c);}
    }
    public static void check(Connection c)throws SQLException{
        SigningDomain.current().requireDatabase(c);
        try(var p=c.prepareStatement("SELECT public.worker_journal_ready()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                if(!r.next()||!r.getBoolean(1))throw new SQLException("journal head integrity check failed","P3001");
            }
        }
    }
}
