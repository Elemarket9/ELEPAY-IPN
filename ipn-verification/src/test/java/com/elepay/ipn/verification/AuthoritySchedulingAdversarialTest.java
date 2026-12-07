package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.*;
import com.elepay.ipn.gateway.DebitMandates;
import java.time.Instant;
import java.util.ArrayList;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

/** A hot institution cannot occupy every position in a batch ahead of a quiet institution. */
class AuthoritySchedulingAdversarialTest extends AdversarialFixture {
    @BeforeEach void banks()throws Exception{
        participant("ADV-Q1","500");participant("ADV-Q2","500");
    }

    @Test void authorityInterleavesParticipantsAndRespectsBatchLimit()throws Exception{
        var hot=new ArrayList<UUID>();
        for(int i=0;i<4;i++)hot.add(admit("ADV-Q1"));
        UUID quiet=admit("ADV-Q2");
        var all=new ArrayList<UUID>(hot);all.add(quiet);
        // Verify with the existing independent role, not the schema owner.
        mandates.verify("ADV-Q1",hot.getFirst());
        var authority=new PGSimpleDataSource();authority.setURL(owner.getURL());
        authority.setUser("test_independent_authority");authority.setPassword("disposable-authority-password");
        int original=scalar(owner,"SELECT value FROM ipn_settings WHERE key='authority_batch_size'").intValueExact();
        try{
            exec(owner,"UPDATE ipn_settings SET value=1000 WHERE key='authority_batch_size'");
            var ordered=new ArrayList<UUID>();
            try(var c=authority.getConnection();var p=c.prepareStatement("SELECT request_id FROM authority_pending()");var r=p.executeQuery()){
                int count=0;while(r.next()){count++;UUID id=r.getObject(1,UUID.class);if(all.contains(id))ordered.add(id);}
                assertTrue(count<=1000);
            }
            assertEquals(4,ordered.size());
            assertFalse(ordered.contains(hot.getFirst()),"already verified request must not be scheduled again");
            assertTrue(ordered.indexOf(quiet)<ordered.indexOf(hot.get(2)),"quiet bank must precede the second remaining hot request");
            for(UUID id:ordered)exec(owner,"UPDATE authority_queue SET claimed_until=NULL WHERE request_id='"+id+"'");
            exec(owner,"UPDATE ipn_settings SET value=2 WHERE key='authority_batch_size'");
            var expected=new ArrayList<UUID>();
            try(var c=owner.getConnection();var p=c.prepareStatement("""
                SELECT request_id FROM (
                  SELECT q.*,row_number() OVER(PARTITION BY q.participant ORDER BY accepted_at,request_id) AS fair_rank
                  FROM authority_queue q JOIN participants p ON p.id=q.participant AND p.status='ACTIVE'
                  WHERE q.claimed_until IS NULL OR q.claimed_until<statement_timestamp()
                ) eligible ORDER BY fair_rank,accepted_at,participant,request_id LIMIT 2
                """);var r=p.executeQuery()){
                while(r.next())expected.add(r.getObject(1,UUID.class));
            }
            var capped=new ArrayList<UUID>();
            try(var c=authority.getConnection();var p=c.prepareStatement("SELECT request_id FROM authority_pending()");var r=p.executeQuery()){
                while(r.next())capped.add(r.getObject(1,UUID.class));
            }
            assertEquals(expected,capped,"bounded rank preserves the original global fair order");
        }finally{
            exec(owner,"UPDATE ipn_settings SET value="+original+" WHERE key='authority_batch_size'");
            for(UUID id:hot)mandates.verify("ADV-Q1",id);
            mandates.verify("ADV-Q2",quiet);
        }
    }

    private UUID admit(String actor)throws Exception{
        var key=mandates.signer(actor);UUID id=UUID.randomUUID();
        // Authenticated but deliberately invalid status payload; no funds can move.
        var signed=TestMandates.sign(key,"pacs.002",id,Instant.now(),("test-"+id).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertTrue(mandates.gateway(actor,DebitMandates.none()).authenticateTrustedFingerprint(
            actor,key.cert(),signed.message(),signed.pq(),signed.ec()));
        return id;
    }
}
