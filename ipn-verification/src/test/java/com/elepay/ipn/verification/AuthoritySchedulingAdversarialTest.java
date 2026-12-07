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
            exec(owner,"UPDATE ipn_settings SET value=2 WHERE key='authority_batch_size'");
            assertTrue(scalar(authority,"SELECT count(*) FROM authority_pending()").intValueExact()<=2);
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
