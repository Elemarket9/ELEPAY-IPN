package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import java.util.UUID;

/**
 * Child process for {@link CrashAdversarialTest}: performs one clearing step and then dies without any shutdown.
 * Modes: "reserve SENDER RECEIVER ID AMOUNT" halts right after the reservation commits; "decide RECEIVER ID" runs
 * the decision on a connection named for the test, so the parent can kill it mid-transaction.
 */
final class CrashingReserver {
    private CrashingReserver() {}
    public static void main(String[] args) throws Exception {
        var db = Database.dataSource("IPN_DB");
        db.setApplicationName("adv-crash-" + args[args[0].equals("reserve") ? 3 : 2]);
        var store = new JdbcClearingStore(db);
        if (args[0].equals("reserve")) {
            store.reserve(args[1], args[2], UUID.fromString(args[3]), args[4]);
            Runtime.getRuntime().halt(137);                 // killed between reserve and decide: no cleanup runs
        }
        store.decide(args[1], UUID.fromString(args[2]), JdbcClearingStore.Decision.ACCEPT);
        Runtime.getRuntime().halt(0);
    }
}
