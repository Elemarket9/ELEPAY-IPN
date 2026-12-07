package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.kernel.*;
import java.math.BigDecimal;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import static org.junit.jupiter.api.Assertions.*;

final class ClaimWebhookAdversarialTest extends AdversarialFixture{
    private static final String BANK="WEBHOOK-SPONSOR",PLATFORM="WEBHOOK-PLATFORM",OTHER="WEBHOOK-OTHER",KEY="webhook-key";
    private final SigningDomain domain=SigningDomain.development();
    @Test void committedEventsAreSignedScopedAndRetriedWithoutMoneyPrivileges()throws Exception{
        participant(BANK,"1000");
        exec(owner,"CREATE ROLE test_webhook_intake LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_claim_intake PASSWORD 'disposable-webhook-intake-password'");
        var intake=new ClaimIntake(login("test_webhook_intake","disposable-webhook-intake-password"),domain);
        var claim=intent();intake.submit(claim);intake.submit(claim);
        assertEquals(1,scalar(owner,"SELECT count(*) FROM claim_webhook_events WHERE claim_id='"+claim.id()+"'").intValueExact());
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var gen=KeyPairGenerator.getInstance("EC");gen.initialize(new ECGenParameterSpec("secp256r1"));var ec=gen.generateKeyPair();
        var from=Instant.now().minusSeconds(60);var until=Instant.now().plusSeconds(3600);
        var db=workerLogin("test_webhook_delivery","disposable-webhook-delivery-password",PLATFORM,pq,ec,from,until);
        var otherDb=workerLogin("test_webhook_other","disposable-webhook-other-password",OTHER,pq,ec,from,until);
        var signer=ResponseSigningBackend.software(pq.getPrivate(),ec.getPrivate());
        var worker=new ClaimWebhookWorker(db,domain,signer,PLATFORM,BANK,KEY,10,1,2);
        var other=new ClaimWebhookWorker(otherDb,domain,signer,OTHER,BANK,KEY,10,1,2);
        assertEquals(ClaimWebhookWorker.Result.EMPTY,other.runOnce((e,p)->{fail("cross-tenant event");return true;}));
        var seen=new ArrayList<UUID>();
        assertEquals(ClaimWebhookWorker.Result.RETRY,worker.runOnce((e,p)->{
            assertEquals(claim.id(),e.claim());assertEquals(ClaimWebhook.Kind.CLAIM_CREATED,e.kind());
            assertTrue(e.verify(PLATFORM,BANK,KEY,pq.getPublic(),ec.getPublic(),from,until,Instant.now(),p,domain));
            var changed=new ClaimWebhook(e.event(),e.platform(),e.sponsor(),e.claim(),e.reference(),new BigDecimal("999"),e.kind(),e.occurred());
            assertFalse(changed.verify(PLATFORM,BANK,KEY,pq.getPublic(),ec.getPublic(),from,until,Instant.now(),p,domain));
            assertFalse(e.verify(OTHER,BANK,KEY,pq.getPublic(),ec.getPublic(),from,until,Instant.now(),p,domain));
            assertFalse(new String(e.body(),java.nio.charset.StandardCharsets.US_ASCII).contains("identity"));
            seen.add(e.event());return false;
        }));
        assertEquals(1,seen.size());
        // Simulate elapsed backoff in the disposable fixture, not a production override.
        exec(owner,"UPDATE claim_webhook_delivery SET next_at=clock_timestamp()-interval '1 second' WHERE event_id='"+seen.getFirst()+"'");
        var restarted=new ClaimWebhookWorker(db,domain,signer,PLATFORM,BANK,KEY,10,1,2);
        assertEquals(ClaimWebhookWorker.Result.ACKNOWLEDGED,restarted.runOnce((e,p)->{
            assertEquals(seen.getFirst(),e.event());return true;
        }));
        assertEquals(ClaimWebhookWorker.Result.EMPTY,worker.runOnce((e,p)->{fail("acknowledged event replay");return true;}));
        assertEquals(2,scalar(owner,"SELECT attempts FROM claim_webhook_delivery WHERE event_id='"+seen.getFirst()+"'").intValueExact());
        var second=intent();intake.submit(second);
        UUID event,token;
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT event_id,lease_token FROM claim_webhook_lease(10)");var row=p.executeQuery()){
            assertTrue(row.next());event=row.getObject(1,UUID.class);token=row.getObject(2,UUID.class);
        }
        assertEquals(ClaimWebhookWorker.Result.EMPTY,worker.runOnce((e,p)->{fail("live lease duplicated");return true;}));
        // Crash after lease commit, before acknowledgement; simulate elapsed lease.
        exec(owner,"UPDATE claim_webhook_delivery SET lease_until=clock_timestamp()-interval '1 second',next_at=clock_timestamp()-interval '1 second' WHERE event_id='"+event+"'");
        try(var threads=Executors.newFixedThreadPool(2)){
            var a=threads.submit(()->worker.runOnce((e,p)->{assertEquals(event,e.event());return true;}));
            var b=threads.submit(()->restarted.runOnce((e,p)->{assertEquals(event,e.event());return true;}));
            var outcomes=List.of(a.get(),b.get());assertTrue(outcomes.contains(ClaimWebhookWorker.Result.ACKNOWLEDGED));
            assertTrue(outcomes.contains(ClaimWebhookWorker.Result.EMPTY));
        }
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT claim_webhook_finish(?,?,true,1)")){
            p.setObject(1,event);p.setObject(2,token);try(var row=p.executeQuery()){assertTrue(row.next());assertFalse(row.getBoolean(1));}
        }
        refused(db,"42501","SELECT * FROM id_claim_intents");
        refused(db,"42501","SELECT * FROM claim_webhook_events");
        refused(db,"42501","SELECT ipn_claim_reserve('"+claim.id()+"')");
        refused(runtime,"42501","SELECT * FROM claim_webhook_lease(10)");
        exec(owner,"UPDATE claim_webhook_principals SET disabled_at=clock_timestamp() WHERE login='test_webhook_delivery'");
        assertThrows(java.sql.SQLException.class,()->worker.runOnce((e,p)->true));
        assertEquals(0,reserved(BANK).signum());assertEquals(0,total(BANK).compareTo(new BigDecimal("1000")));assertTrue(store.reconcile());
    }
    private ClaimIntent intent(){
        return new ClaimIntent(UUID.randomUUID(),PLATFORM,UUID.randomUUID(),BANK,new ClaimIdentity.Tag(1,"e".repeat(64)),
            new BigDecimal("10"),ClaimIntent.Purpose.CREATOR_EARNINGS,Instant.now().plusSeconds(600).truncatedTo(ChronoUnit.MICROS));
    }
    private PGSimpleDataSource workerLogin(String user,String password,String platform,KeyPair pq,KeyPair ec,Instant from,Instant until)throws Exception{
        exec(owner,"CREATE ROLE "+user+" LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_claim_webhook PASSWORD '"+password+"'");
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_webhook_principals(login,platform,sponsor,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?::name,?,?,?,?,?,?,?)")){
            p.setString(1,user);p.setString(2,platform);p.setString(3,BANK);p.setString(4,KEY);p.setBytes(5,pq.getPublic().getEncoded());p.setBytes(6,ec.getPublic().getEncoded());
            p.setObject(7,from.atOffset(ZoneOffset.UTC));p.setObject(8,until.atOffset(ZoneOffset.UTC));p.executeUpdate();
        }
        return login(user,password);
    }
    private PGSimpleDataSource login(String user,String password){
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);return db;
    }
}
