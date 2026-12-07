package com.elepay.ipn.operations;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.ledger.RuntimeIsolation;

import java.sql.SQLException;

/** Operator CLI only. No bank-facing listener or live payment route is present. */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws SQLException {
        if (args.length != 1 || !(args[0].equals("audit") || args[0].equals("sweep-overdue") || args[0].equals("erase-personal-data"))) {
            System.err.println("Usage: audit | sweep-overdue | erase-personal-data");
            System.exit(2);
        }
        try { com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT); }
        catch (IllegalStateException refused) { System.err.println(refused.getMessage()); System.exit(2); }
        var db = Database.dataSource("IPN_DB");
        RuntimeIsolation.check(db);
        var ledger = new JdbcClearingStore(db);
        if (args[0].equals("audit")) {
            boolean clean = ledger.reconcile();
            System.out.println(clean ? "PASS: journal, positions and event streams reconcile" : "FAIL: reconciliation");
            if (!clean) System.exit(1);
        } else if (args[0].equals("erase-personal-data")) {
            // Run on a schedule (for example daily). Erases name enquiries older than name_enquiry_retention_seconds.
            long total = 0; int batch;
            do {
                try (var c = db.getConnection(); var p = c.prepareStatement("SELECT ipn_erase_expired_personal_data()")) {
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try (var r = p.executeQuery()) { r.next(); batch = r.getInt(1); }
                }
                total += batch;
            } while (batch > 0);
            System.out.println("Erased expired name enquiry data: " + total + " rows");
        } else {
            var result = ledger.sweepOverdueBySender(Settings.getInt(Settings.Key.OVERDUE_SWEEP_BATCH), Settings.getInt(Settings.Key.OVERDUE_SWEEP_PASSES));
            System.out.println("Moved to pending inquiry: " + result.moved() + (result.failed().isEmpty() ? "" : "; deferred for " + result.failed()));
            if (!result.failed().isEmpty()) System.exit(1);
        }
    }

}
