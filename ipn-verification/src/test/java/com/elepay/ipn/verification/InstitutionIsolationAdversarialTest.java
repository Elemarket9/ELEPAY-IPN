package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.*;
import com.elepay.ipn.gateway.GatewayIsolation;
import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.ledger.JdbcClearingStore.State;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

/** The affected institution must lose access without interrupting other institutions. */
class InstitutionIsolationAdversarialTest extends AdversarialFixture {
    @BeforeEach void banks()throws Exception{
        participant("ADV-I1","500");participant("ADV-I2","500");participant("ADV-I3","500");
    }

    @Test void newRoleMembershipInvalidatesAnAlreadyConnectedGateway()throws Exception{
        var a=mandates.gatewayLogin("ADV-I1");
        var b=mandates.gatewayLogin("ADV-I2");
        String login=a.getUser();
        GatewayIsolation.check(a,"ADV-I1");
        GatewayIsolation.check(b,"ADV-I2");
        try(var existing=a.getConnection()){
            for(String role:new String[]{"ipn_witness","ipn_authority","ipn_finality","ipn_risk_reader"}){
                exec(owner,"GRANT "+role+" TO "+login);
                try{
                    try(var s=existing.createStatement();var r=s.executeQuery("SELECT gateway_bound_actor()")){
                        assertTrue(r.next());assertNull(r.getString(1));
                    }
                    try(var statement=existing.prepareStatement("SELECT * FROM gateway_liquidity(?)")){
                        statement.setString(1,"ADV-I1");
                        assertEquals("42501",assertThrows(java.sql.SQLException.class,statement::executeQuery).getSQLState());
                    }
                    assertThrows(IllegalStateException.class,()->GatewayIsolation.check(a,"ADV-I1"));
                    refused(a,"42501","SELECT * FROM gateway_liquidity('ADV-I1')");
                    GatewayIsolation.check(b,"ADV-I2");
                }finally{exec(owner,"REVOKE "+role+" FROM "+login);}
                GatewayIsolation.check(a,"ADV-I1");
            }
        }
    }

    @Test void scopedIncidentLeavesOtherInstitutionsOperational()throws Exception{
        // Dedicated names: the disabled binding is irreversible.
        participant("ADV-IX","500");
        var affected=mandates.gatewayLogin("ADV-IX");
        var healthy=mandates.gatewayLogin("ADV-I2");
        exec(owner,"CREATE ROLE test_adv_incident LOGIN IN ROLE ipn_emergency PASSWORD 'disposable-incident-test-only'");
        var emergency=new PGSimpleDataSource();emergency.setURL(owner.getURL());
        emergency.setUser("test_adv_incident");emergency.setPassword("disposable-incident-test-only");
        try(var existing=affected.getConnection()){
            try(var c=emergency.getConnection();var p=c.prepareStatement("SELECT gov_pause(?,?)")){
                p.setString(1,"ADV-IX");p.setString(2,"test scoped incident");p.execute();
            }
            try(var c=emergency.getConnection();var p=c.prepareStatement("SELECT gov_disable_gateway(?,?)")){
                p.setString(1,"ADV-IX");p.setString(2,"test credential compromise");p.execute();
            }
            try(var s=existing.createStatement();var r=s.executeQuery("SELECT gateway_bound_actor()")){
                assertTrue(r.next());assertNull(r.getString(1));
            }
            refused(affected,"42501","SELECT * FROM gateway_liquidity('ADV-IX')");
            GatewayIsolation.check(healthy,"ADV-I2");
            var id=UUID.randomUUID();
            assertEquals(State.AWAITING,mandates.reserve(store,"ADV-I2","ADV-I3",id,"5.00").state());
            assertEquals(State.SETTLED_FINAL,mandates.decide(store,"ADV-I3",id,Decision.ACCEPT).state());
            assertTrue(store.reconcile());
        }
    }
}
