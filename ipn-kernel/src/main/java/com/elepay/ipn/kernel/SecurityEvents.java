package com.elepay.ipn.kernel;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/** Only independently observed core evidence; no payloads or gateway-supplied reason strings. */
public final class SecurityEvents {
    private SecurityEvents(){}
    public static void record(Connection c,String actor,UUID request,String signal)throws SQLException{
        try(var p=c.prepareStatement("SELECT security_record(?,?,?)")){
            p.setString(1,actor);p.setObject(2,request);p.setString(3,signal);p.execute();
        }
    }
}
