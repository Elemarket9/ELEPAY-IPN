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
        var owner=com.elepay.ipn.kernel.Database.dataSource("IPN_OWNER");
        String login="test_telemetry_reader_check";
        String password="disposable-telemetry-test-password";
        try(var admin=owner.getConnection();var s=admin.createStatement()){
            s.execute("DROP ROLE IF EXISTS test_telemetry_reader_check");
            s.execute("CREATE ROLE test_telemetry_reader_check LOGIN CONNECTION LIMIT 1 NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-telemetry-test-password'");
            s.execute("GRANT ipn_telemetry_reader TO test_telemetry_reader_check");
            try{
                try(var c=DriverManager.getConnection(owner.getURL(),login,password);var q=c.createStatement()){
                    try(var r=q.executeQuery("SELECT * FROM durable_financial_telemetry(10)")){assertTrue(r.next());assertNotNull(r.getObject(2));}
                    assertEquals("42501",assertThrows(SQLException.class,()->q.executeQuery("SELECT * FROM transfers")).getSQLState());
                    assertEquals("22023",assertThrows(SQLException.class,()->q.executeQuery("SELECT * FROM durable_financial_telemetry(0)")).getSQLState());
                    s.execute("GRANT ipn_maker TO test_telemetry_reader_check");
                    assertEquals("42501",assertThrows(SQLException.class,()->q.executeQuery("SELECT * FROM durable_financial_telemetry(10)")).getSQLState());
                }
            }finally{s.execute("DROP ROLE IF EXISTS test_telemetry_reader_check");}
        }
    }
}
