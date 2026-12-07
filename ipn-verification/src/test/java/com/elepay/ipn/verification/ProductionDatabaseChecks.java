package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.RuntimeMode;

/** Separate production JVM; creates a data source without ever opening a database connection. */
public final class ProductionDatabaseChecks {
    private ProductionDatabaseChecks(){}
    public static void main(String[] args){
        if(!RuntimeMode.isProduction())throw new AssertionError("requires production mode");
        var db=Database.dataSource("IPN_STARTUP_DB");
        if(!"primary".equals(db.getTargetServerType())||!"verify-full".equals(db.getSslMode())||!"test_login".equals(db.getUser())
            ||!"disposable-mounted-test-password".equals(db.getPassword()))
            throw new AssertionError("production database configuration mismatch");
    }
}
