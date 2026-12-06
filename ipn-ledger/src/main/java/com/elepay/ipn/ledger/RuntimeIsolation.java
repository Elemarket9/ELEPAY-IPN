package com.elepay.ipn.ledger;

import java.sql.SQLException;
import org.postgresql.ds.PGSimpleDataSource;

/** Refuses to run the clearing runtime on anything but the isolated IPN database and the restricted app role. */
public final class RuntimeIsolation {
    private RuntimeIsolation() {}

    public static void check(PGSimpleDataSource db) throws SQLException {
        try (var c=db.getConnection(); var statement=c.createStatement();
             var r=statement.executeQuery("""
                SELECT current_database() ~ '^elepay_ipn_[a-z0-9_]+$'
                  AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolbypassrls
                  AND NOT has_table_privilege(current_user,'public.journal','UPDATE')
                  AND NOT has_table_privilege(current_user,'public.journal','DELETE')
                  AND NOT has_table_privilege(current_user,'public.participant_event','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.positions','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.transfers','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.transfers','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.journal','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.chain_head','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.debit_mandates','INSERT')
                  AND NOT pg_has_role(current_user,'ipn_gateway','MEMBER')
                  AND NOT pg_has_role(current_user,'ipn_authority','MEMBER')
                  AND NOT has_function_privilege(current_user,'public.authority_record(text,uuid,text,jsonb)','EXECUTE')
                FROM pg_roles WHERE rolname=current_user
                """)) {
            if (!r.next() || !r.getBoolean(1)) throw new IllegalStateException("Use the isolated IPN DB and restricted app role.");
        }
    }

}
