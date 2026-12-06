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
        if (args.length != 1 || !(args[0].equals("audit") || args[0].equals("sweep-overdue"))) {
            System.err.println("Usage: audit | sweep-overdue");
            System.exit(2);
        }
        if (!"development".equals(System.getenv("IPN_ENV"))) {
            System.err.println("This increment requires IPN_ENV=development; live use is disabled.");
            System.exit(2);
        }
        var db = Database.dataSource("IPN_DB");
        RuntimeIsolation.check(db);
        var ledger = new JdbcClearingStore(db);
        if (args[0].equals("audit")) {
            boolean clean = ledger.reconcile();
            System.out.println(clean ? "PASS: journal, positions and event streams reconcile" : "FAIL: reconciliation");
            if (!clean) System.exit(1);
        } else {
            System.out.println("Moved to pending inquiry: "+ledger.markOverdue(Settings.getInt(Settings.Key.OVERDUE_SWEEP_BATCH)));
        }
    }

}
