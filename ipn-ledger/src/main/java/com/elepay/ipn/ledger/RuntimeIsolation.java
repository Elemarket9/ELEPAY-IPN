package com.elepay.ipn.ledger;

import java.sql.SQLException;
import javax.sql.DataSource;

/** Refuses to run the clearing runtime on anything but the isolated IPN database and the restricted app role. */
public final class RuntimeIsolation {
    private RuntimeIsolation() {}

    public static void check(DataSource db) throws SQLException {
        try (var c=db.getConnection(); var statement=c.createStatement();
             var r=checked(statement).executeQuery("""
                SELECT session_user=current_user
                  AND pg_has_role(session_user,'ipn_app','MEMBER')
                  AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolbypassrls AND NOT rolreplication
                  AND NOT has_schema_privilege(session_user,'public','CREATE')
                  AND NOT EXISTS(SELECT 1 FROM pg_roles other_role
                    WHERE other_role.rolname IN ('ipn_finality','ipn_emergency','ipn_maker','ipn_checker',
                      'ipn_security_monitor','ipn_security_auditor','ipn_risk_worker','ipn_risk_reader','ipn_recovery_reader','ipn_witness','ipn_claim_intake','ipn_claim_webhook')
                      AND pg_has_role(session_user,other_role.oid,'MEMBER'))
                  AND NOT EXISTS(
                    SELECT 1 FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace
                    WHERE n.nspname='public' AND t.relname IN
                      ('positions','position_stripes','position_accounts','transfers','journal','journal_heads','participant_event',
                       'debit_mandates','financial_authorizations','ipn_network_identity','ipn_settings',
                       'core_finality_keys','core_finality_proofs','gateway_principals','gateway_response_keys',
                       'participant_signing_keys','participant_certificates','recovery_state','governance_controls',
                       'governance_proposals','governance_audit','customer_payment_observations',
                       'customer_review_requirements','customer_review_decisions','participants','participant_event_cursor',
                       'authenticated_requests','ingress_inbox','native_dispatch_leases','funding_instructions',
                       'witness_alarms','recovery_reviews','recovery_approvals','id_claim_intents','id_claim_funding_authorizations','id_claim_holds','id_claim_expirations','claim_payout_keys','claim_ivsp_keys','id_claim_redemption_authorizations','id_claim_redemption_references','id_claim_conversions','claim_credit_keys','id_claim_credit_receipts','id_claim_local_dispatch','id_claim_local_receipts','id_claim_local_releases','claim_discovery_keys','id_claim_discovery_audit','id_claim_discovery_references','claim_fx_keys','claim_fx_routes','claim_fx_quotes','claim_fx_bindings','claim_fx_execution_receipts','claim_fx_execution_proofs','claim_platform_principals','claim_platform_batches','claim_platform_batch_items','claim_platform_fx_requests','claim_webhook_principals','claim_webhook_events','claim_webhook_delivery','id_claim_funding_renewals','claim_effective_funding','claim_local_noncredit_keys','id_claim_local_noncredit','id_claim_local_noncredit_refs')
                    AND (has_table_privilege(current_user,t.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
                      OR has_any_column_privilege(current_user,t.oid,'INSERT,UPDATE')))
                  AND NOT has_table_privilege(current_user,'public.journal','UPDATE')
                  AND NOT has_table_privilege(current_user,'public.journal','DELETE')
                  AND NOT has_table_privilege(current_user,'public.participant_event','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.positions','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.transfers','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.transfers','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.journal','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.journal_heads','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.debit_mandates','INSERT')
                  AND NOT pg_has_role(current_user,'ipn_gateway','MEMBER')
                  AND NOT pg_has_role(current_user,'ipn_authority','MEMBER')
                  AND NOT has_function_privilege(current_user,'public.authority_record(text,uuid,text,jsonb)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_funding_record(uuid,text,uuid,text,text,text,text,bytea,bytea)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_redemption_record(uuid,uuid,text,text,text,text,text,text,uuid,uuid,text,text,bytea,bytea,bytea,bytea)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_credit_record(uuid,uuid,text,text,uuid,uuid,text,text,numeric,text,text,text,text,bytea,bytea)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_local_credit_record(uuid,uuid,text,text,uuid,uuid,text,text,numeric,text,text,bytea,bytea)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_discovery_read(uuid,text,text,text,text,integer,text,uuid,uuid,text,text,uuid,uuid,bytea,bytea,bytea,bytea)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_gateway_pending(integer)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_gateway_record(text,uuid,text,text,text)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_fx_record(uuid,uuid,text,uuid,text,text,numeric,text,text,uuid,numeric,text,text,bytea,bytea)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_fx_bind(uuid,uuid,text,uuid,text,integer,text,numeric,text,timestamptz,text)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_fx_execution_record(uuid,uuid,text,text,uuid,uuid,uuid,uuid,text,text,text,text,bytea,bytea,bytea,bytea)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_platform_status(text,uuid)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_platform_batch_submit(text,uuid,jsonb)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_platform_batch_status(text,uuid)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_platform_fx_submit(text,uuid,uuid,uuid,text,numeric)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_platform_fx_pending(text,integer)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_webhook_lease(integer)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_webhook_finish(uuid,uuid,boolean,integer)','EXECUTE')
                  AND NOT has_function_privilege(current_user,'public.claim_local_noncredit_record(uuid,uuid,text,text,text,uuid,uuid,uuid,text,text,numeric,text,text,bytea,bytea,bytea,bytea)','EXECUTE')
                FROM pg_roles WHERE rolname=current_user
                """)) {
            if (!r.next() || !r.getBoolean(1)) throw new IllegalStateException("Use the isolated IPN DB and restricted app role.");
            com.elepay.ipn.kernel.WorkerRecovery.check(c);
        }
    }
    private static java.sql.Statement checked(java.sql.Statement statement)throws SQLException{
        statement.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());
        return statement;
    }
}
