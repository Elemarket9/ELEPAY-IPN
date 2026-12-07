package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.kernel.SigningDomain;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import java.math.BigDecimal;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.concurrent.Executors;
import static org.junit.jupiter.api.Assertions.*;

final class ClaimIntakeAdversarialTest extends AdversarialFixture {
    @Test void pendingIntentIsImmutableIdempotentAndCannotMoveFunds()throws Exception{
        participant("CLAIM-SPONSOR","1000");
        exec(owner,"CREATE ROLE test_claim_intake LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8 IN ROLE ipn_claim_intake PASSWORD 'disposable-claim-intake-password'");
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser("test_claim_intake");db.setPassword("disposable-claim-intake-password");
        var intake=new ClaimIntake(db,SigningDomain.development());
        var claim=new ClaimIntent(UUID.randomUUID(),"PLATFORM-A",UUID.randomUUID(),"CLAIM-SPONSOR",
            new ClaimIdentity.Tag(1,"a".repeat(64)),new BigDecimal("100.00"),ClaimIntent.Purpose.CREATOR_EARNINGS,
            Instant.now().plusSeconds(3600).truncatedTo(ChronoUnit.MICROS));
        try(var threads=Executors.newFixedThreadPool(2)){
            var a=threads.submit(()->intake.submit(claim));var b=threads.submit(()->intake.submit(claim));
            assertEquals("PENDING_FUNDING",a.get().state());assertEquals(a.get(),b.get());
        }
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_intents WHERE claim_id='"+claim.id()+"'").intValueExact());
        var changed=new ClaimIntent(claim.id(),claim.platform(),claim.platformReference(),claim.sponsor(),claim.subject(),
            new BigDecimal("101"),claim.purpose(),claim.expiresAt());
        assertEquals("23505",assertThrows(SQLException.class,()->intake.submit(changed)).getSQLState());
        refused(db,"42501","SELECT * FROM id_claim_intents");
        refused(db,"42501","UPDATE id_claim_intents SET amount=1");
        refused(db,"42501","SELECT ipn_reserve('CLAIM-SPONSOR','CLAIM-SPONSOR',gen_random_uuid(),1,'test',gen_random_uuid())");
        refused(db,"42501","SELECT ipn_decide('CLAIM-SPONSOR',gen_random_uuid(),true)");
        refused(owner,"P0001","UPDATE id_claim_intents SET amount=1 WHERE claim_id='"+claim.id()+"'");
        exec(owner,"GRANT ipn_gateway TO test_claim_intake");
        try{assertEquals("42501",assertThrows(SQLException.class,()->intake.submit(claim)).getSQLState());}
        finally{exec(owner,"REVOKE ipn_gateway FROM test_claim_intake");}
        assertEquals(0,total("CLAIM-SPONSOR").compareTo(new BigDecimal("1000")));
        assertEquals(0,reserved("CLAIM-SPONSOR").signum());
        assertTrue(store.reconcile());
    }
}
