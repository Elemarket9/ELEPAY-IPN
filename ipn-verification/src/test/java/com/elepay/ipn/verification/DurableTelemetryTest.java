package com.elepay.ipn.verification;

import com.elepay.ipn.monitoring.DurableTelemetryPublication;
import org.junit.jupiter.api.Test;
import java.sql.*;
import java.time.Instant;
import static org.junit.jupiter.api.Assertions.*;

final class DurableTelemetryTest {
    @Test void publicationDoesNotInventSettlementOrHideCappedCounts(){
        var now=Instant.parse("2026-01-01T00:00:00Z");
        var a=new DurableTelemetryPublication.Sample(now,100,0,null,0,null,0,null,0,null);
        var b=new DurableTelemetryPublication.Sample(now.plusSeconds(10),125,11,100L,0,null,1,25L,2,50L);
        String json=DurableTelemetryPublication.describe(a,b,10);
        assertTrue(json.contains("\"postingsAfter\":\"125\""));
        assertTrue(json.contains("\"count\":\"11\",\"truncated\":true"));
        assertThrows(IllegalArgumentException.class,()->DurableTelemetryPublication.describe(b,a,10));
    }
    @Test void restrictedAggregateRoleCannotReadFinancialTablesOrMixAuthority()throws Exception{
        String url=System.getenv("IPN_OWNER_URL"),owner=System.getenv("IPN_OWNER_USER");
        assertNotNull(url);assertNotNull(owner);
        String login="test_telemetry_"+java.util.UUID.randomUUID().toString().replace("-","");
        try(var admin=DriverManager.getConnection(url,owner,"");var s=admin.createStatement()){
            s.execute("CREATE ROLE "+login+" LOGIN CONNECTION LIMIT 1 NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS");
            s.execute("GRANT ipn_telemetry_reader TO "+login);
            try{
                try(var c=DriverManager.getConnection(url,login,"");var q=c.createStatement()){
                    try(var r=q.executeQuery("SELECT * FROM durable_financial_telemetry(10)")){assertTrue(r.next());assertNotNull(r.getObject(2));}
                    assertThrows(SQLException.class,()->q.executeQuery("SELECT * FROM transfers"));
                    assertThrows(SQLException.class,()->q.executeQuery("SELECT * FROM durable_financial_telemetry(0)"));
                    s.execute("GRANT ipn_maker TO "+login);
                    assertThrows(SQLException.class,()->q.executeQuery("SELECT * FROM durable_financial_telemetry(10)"));
                }
            }finally{s.execute("DROP ROLE "+login);}
        }
    }
}
