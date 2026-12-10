package com.elepay.ipn.operations;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HexFormat;
import javax.sql.DataSource;

/** Offline logical checkpoint over one repeatable-read snapshot, with independent ledger reconciliation. */
public final class RecoveryCheckpoint {
    private RecoveryCheckpoint(){}
    public record Anchor(String digest,long journalSequence,String journalHash,long tables,long rows){}
    public static Anchor capture(DataSource db)throws SQLException,GeneralSecurityException{
        try(var c=db.getConnection()){
            c.setReadOnly(true);c.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);c.setAutoCommit(false);
            Settings.applyTransactionTimeouts(c,Settings.Key.DB_LOCK_TIMEOUT_MS,Settings.Key.RECOVERY_STATEMENT_TIMEOUT_MS);
            try(var s=c.createStatement()){
                s.execute("SET LOCAL timezone='UTC'");s.execute("SET LOCAL datestyle='ISO, YMD'");
                s.execute("SET LOCAL bytea_output='hex'");s.execute("SET LOCAL extra_float_digits=3");
            }
            try(var p=c.prepareStatement("""
                SELECT rolcanlogin
                  AND pg_has_role(session_user,'ipn_recovery_reader','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_finality','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_security_monitor','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_security_auditor','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_risk_worker','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_risk_reader','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_authority','MEMBER')
                  AND NOT pg_has_role(session_user,'ipn_witness','MEMBER')
                  AND NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
                  AND NOT has_schema_privilege(session_user,'public','CREATE')
                  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
                    WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f')
                    AND (has_table_privilege(session_user,t.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
                      OR has_any_column_privilege(session_user,t.oid,'INSERT,UPDATE,REFERENCES')))
                FROM pg_catalog.pg_roles WHERE rolname=session_user
                """);var r=p.executeQuery()){
                if(!r.next()||!r.getBoolean(1))throw new GeneralSecurityException("offline recovery reader required");
            }
            try(var p=c.prepareStatement("SELECT recovery_reader_authorized()");var r=p.executeQuery()){
                if(!r.next()||!r.getBoolean(1))throw new GeneralSecurityException("exclusive recovery reader required");
            }
            com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
            if(com.elepay.ipn.kernel.RuntimeMode.isProduction()){
                try(var p=c.prepareStatement("SELECT recovering,paused FROM recovery_status()");var r=p.executeQuery()){
                    if(!r.next()||!r.getBoolean(1)||!r.getBoolean(2))
                        throw new GeneralSecurityException("production checkpoint requires the recovery fence and global pause");
                }
            }
            if(!new JdbcClearingStore(db).boundTo(c).reconcile())throw new GeneralSecurityException("ledger reconciliation failed");
            var digest=MessageDigest.getInstance("SHA-256");put(digest,"ELEPAY-IPN-LOGICAL-CHECKPOINT-V1");
            var tables=new ArrayList<String>();
            try(var p=c.prepareStatement("""
                SELECT t.relname FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
                WHERE n.nspname='public' AND t.relkind IN ('r','p') AND NOT t.relispartition
                ORDER BY t.relname COLLATE "C"
                """);var r=p.executeQuery()){
                while(r.next())tables.add(r.getString(1));
            }
            long rows=0;
            for(String table:tables){
                if(!table.matches("[a-z][a-z0-9_]{0,62}"))throw new GeneralSecurityException("unexpected table identifier");
                put(digest,"TABLE");put(digest,table);
                // Column signatures also cover empty tables; schema objects/roles are not fully covered.
                try(var p=c.prepareStatement("""
                    SELECT a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attgenerated,a.attidentity
                    FROM pg_catalog.pg_attribute a WHERE a.attrelid=to_regclass(?) AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum
                    """)){
                    p.setString(1,"public."+table);try(var r=p.executeQuery()){
                        while(r.next()){put(digest,"COLUMN");for(int i=1;i<=5;i++)put(digest,r.getString(i));}
                    }
                }
                try(var p=c.prepareStatement("SELECT to_jsonb(t)::text AS row_data FROM public."+table+" t ORDER BY to_jsonb(t)::text COLLATE \"C\"")){
                    p.setFetchSize(Settings.getInt(Settings.Key.RECONCILIATION_FETCH_SIZE));try(var r=p.executeQuery()){while(r.next()){put(digest,"ROW");put(digest,r.getString(1));rows++;}}
                }
                put(digest,"END");
            }
            long seq;String hash;
            try(var p=c.prepareStatement("SELECT seq,encode(hash,'hex') FROM chain_head WHERE singleton");var r=p.executeQuery()){
                if(!r.next())throw new GeneralSecurityException("missing journal head");seq=r.getLong(1);hash=r.getString(2);
            }
            c.commit();return new Anchor(HexFormat.of().formatHex(digest.digest()),seq,hash,tables.size(),rows);
        }
    }
    private static void put(MessageDigest d,String v){
        byte[] bytes=v.getBytes(StandardCharsets.UTF_8);d.update(ByteBuffer.allocate(4).putInt(bytes.length).array());d.update(bytes);
    }
    public static void main(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        run(args);
    }
    public static void productionMain(String[] args)throws Exception{
        Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.PRODUCTION);
        com.elepay.ipn.kernel.RuntimeMode.requireProductionReady(System.getenv());
        Settings.validate();
        run(args);
    }
    private static void run(String[] args)throws Exception{
        if(args.length>1||(args.length==1&&!args[0].matches("[0-9a-f]{64}")))throw new IllegalArgumentException("Usage: [expected digest]");
        var a=capture(Database.dataSource("IPN_RECOVERY_DB"));
        if(args.length==1&&!a.digest().equals(args[0]))throw new GeneralSecurityException("external checkpoint mismatch");
        System.out.println(a.digest());
    }
}
