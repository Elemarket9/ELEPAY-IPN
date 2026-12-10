package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.kernel.SigningDomain;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigDecimal;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.concurrent.Executors;
import static org.junit.jupiter.api.Assertions.*;

final class PlatformClaimAdversarialTest extends AdversarialFixture{
    private static final String A="PLATFORM-A",B="PLATFORM-B",BANK="PLATFORM-SPONSOR";
    private static final String CERT_A="a".repeat(64),CERT_B="b".repeat(64);
    private final SigningDomain domain=SigningDomain.development();
    @Test void scopedIntakeAndStatusAreEnforcedBelowTransport()throws Exception{
        participant(BANK,"1000");
        var aDb=login("test_platform_a","disposable-platform-a-password",A,CERT_A,true,false);
        var bDb=login("test_platform_b","disposable-platform-b-password",B,CERT_B,false,true);
        var id=new ClaimIdentity(1,new SecretKeySpec(new byte[32],"HmacSHA256"),null,domain);
        var a=new PlatformClaims(aDb,domain,id);var b=new PlatformClaims(bDb,domain,id);
        Instant expiry=Instant.now().plusSeconds(600).truncatedTo(ChronoUnit.MICROS);
        UUID claim=UUID.randomUUID(),ref=UUID.randomUUID();
        var r=new PlatformClaims.Instruction(claim,ref,"GHA-123456789-0",new BigDecimal("100"),ClaimIntent.Purpose.CREATOR_EARNINGS,expiry,null);
        assertThrows(GeneralSecurityException.class,()->a.submit(CERT_B,r));
        assertThrows(GeneralSecurityException.class,()->b.submit(CERT_B,r));
        assertThrows(GeneralSecurityException.class,()->b.status(CERT_A,ref));
        assertTrue(b.status(CERT_B,ref).isEmpty());
        try(var workers=Executors.newFixedThreadPool(2)){
            var first=workers.submit(()->a.submit(CERT_A,r));var second=workers.submit(()->a.submit(CERT_A,r));
            assertEquals("PENDING_FUNDING",first.get().state());assertEquals(first.get(),second.get());
        }
        var status=a.status(CERT_A,ref).orElseThrow();assertEquals(claim,status.claim());
        assertEquals(0,status.amount().compareTo(new BigDecimal("100")));
        assertTrue(b.status(CERT_B,ref).isEmpty());
        var altered=new PlatformClaims.Instruction(claim,ref,"GHA-123456789-1",r.netGhs(),r.purpose(),expiry,null);
        assertEquals("23505",assertThrows(SQLException.class,()->a.submit(CERT_A,altered)).getSQLState());
        var foreign=new PlatformClaims.Instruction(UUID.randomUUID(),UUID.randomUUID(),r.ghanaCard(),r.netGhs(),r.purpose(),expiry,UUID.randomUUID());
        assertThrows(GeneralSecurityException.class,()->a.submit(CERT_A,foreign));
        var crossTenant=new ClaimIntent(UUID.randomUUID(),B,UUID.randomUUID(),BANK,id.tag(r.ghanaCard()),r.netGhs(),r.purpose(),expiry);
        assertEquals("42501",assertThrows(SQLException.class,()->new ClaimIntake(aDb,domain).submit(crossTenant)).getSQLState());
        assertEquals("42501",assertThrows(SQLException.class,()->new ClaimIntake(bDb,domain).submit(crossTenant)).getSQLState());
        refused(aDb,"42501","SELECT * FROM id_claim_intents");
        refused(aDb,"42501","SELECT * FROM claim_platform_principals");
        refused(aDb,"42501","SELECT claim_intake_submit_internal(gen_random_uuid(),'PLATFORM-B',gen_random_uuid(),'"+BANK+"',1,'"+CERT_A+"',1,'CREATOR_EARNINGS',now()+interval '1 hour','"+CERT_A+"')");
        refused(aDb,"42501","SELECT ipn_claim_reserve('"+claim+"')");
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_intents WHERE claim_id='"+claim+"' AND identity_tag='"+id.tag(r.ghanaCard()).digest()+"'").intValueExact());
        assertEquals(0,reserved(BANK).signum());
        assertEquals(0,total(BANK).compareTo(new BigDecimal("1000")));
        verifyBatch(a,b,aDb,r);
        String readCert=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
            .digest(UUID.randomUUID().toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        var readDb=login("test_platform_read","disposable-platform-read-password",A,readCert,true,false,"ipn_claim_platform_reader");
        var monitor=PlatformClaims.monitoring(readDb,domain);
        assertEquals(claim,monitor.status(readCert,ref).orElseThrow().claim());
        assertThrows(GeneralSecurityException.class,()->monitor.status(CERT_A,ref));
        assertThrows(GeneralSecurityException.class,()->monitor.submit(readCert,r));
        assertThrows(GeneralSecurityException.class,()->monitor.submitBatch(readCert,UUID.randomUUID(),java.util.List.of(r)));
        assertThrows(GeneralSecurityException.class,()->monitor.requestFx(readCert,UUID.randomUUID(),claim,ref,"USD",BigDecimal.ONE));
        assertThrows(SQLException.class,()->PlatformClaims.monitoring(aDb,domain).check(CERT_A));
        assertThrows(SQLException.class,()->new PlatformClaims(readDb,domain,id).check(readCert));
        refused(readDb,"42501","SELECT * FROM id_claim_intents");
        refused(readDb,"42501","SELECT * FROM claim_platform_batch_submit('"+readCert+"',gen_random_uuid(),'[]'::jsonb)");
        refused(readDb,"42501","SELECT * FROM claim_platform_fx_submit('"+readCert+"',gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'USD',1)");
        refused(readDb,"42501","SELECT ipn_claim_reserve('"+claim+"')");
        exec(owner,"GRANT ipn_claim_intake TO test_platform_read");
        assertThrows(SQLException.class,()->monitor.status(readCert,ref));
        assertThrows(SQLException.class,()->new PlatformClaims(readDb,domain,id).check(readCert));
        exec(owner,"REVOKE ipn_claim_intake FROM test_platform_read");
        exec(owner,"UPDATE claim_platform_principals SET disabled_at=clock_timestamp() WHERE login='test_platform_read'");
        assertThrows(GeneralSecurityException.class,()->monitor.status(readCert,ref));
        exec(owner,"UPDATE claim_platform_principals SET disabled_at=clock_timestamp() WHERE login='test_platform_a'");
        assertThrows(GeneralSecurityException.class,()->a.status(CERT_A,ref));
        assertThrows(GeneralSecurityException.class,()->a.submit(CERT_A,r));
        assertTrue(store.reconcile());
    }
    private void verifyBatch(PlatformClaims a,PlatformClaims b,PGSimpleDataSource aDb,PlatformClaims.Instruction existing)throws Exception{
        var next=new PlatformClaims.Instruction(UUID.randomUUID(),UUID.randomUUID(),existing.ghanaCard(),
            new BigDecimal("30"),existing.purpose(),existing.expires(),null);
        var items=java.util.List.of(existing,next);UUID batch=UUID.randomUUID();
        assertTrue(a.batchStatus(CERT_A,batch).isEmpty());
        try(var workers=Executors.newFixedThreadPool(2)){
            var first=workers.submit(()->a.submitBatch(CERT_A,batch,items));var second=workers.submit(()->a.submitBatch(CERT_A,batch,items));
            assertEquals(first.get(),second.get());assertEquals(2,first.get().items().size());
        }
        var result=a.batchStatus(CERT_A,batch).orElseThrow();
        assertEquals(existing.reference(),result.items().getFirst().reference());
        assertEquals(next.claim(),result.items().getLast().status().claim());
        assertEquals("PENDING_FUNDING",result.items().getLast().status().state());
        assertTrue(b.batchStatus(CERT_B,batch).isEmpty());
        assertThrows(GeneralSecurityException.class,()->a.batchStatus(CERT_B,batch));
        assertEquals("23505",assertThrows(SQLException.class,()->a.submitBatch(CERT_A,batch,java.util.List.of(next,existing))).getSQLState());
        assertThrows(IllegalArgumentException.class,()->a.submitBatch(CERT_A,UUID.randomUUID(),java.util.List.of(next,next)));
        var valid=new PlatformClaims.Instruction(UUID.randomUUID(),new UUID(0,1),existing.ghanaCard(),new BigDecimal("1"),
            existing.purpose(),existing.expires(),null);
        var expired=new PlatformClaims.Instruction(UUID.randomUUID(),new UUID(-1,-1),existing.ghanaCard(),new BigDecimal("1"),
            existing.purpose(),Instant.now().minusSeconds(60).truncatedTo(ChronoUnit.MICROS),null);
        UUID rejected=UUID.randomUUID();
        assertEquals("23514",assertThrows(SQLException.class,()->a.submitBatch(CERT_A,rejected,java.util.List.of(valid,expired))).getSQLState());
        assertTrue(a.batchStatus(CERT_A,rejected).isEmpty());
        assertTrue(a.status(CERT_A,valid.reference()).isEmpty());
        assertEquals(0,scalar(owner,"SELECT count(*) FROM claim_platform_batches WHERE batch_id='"+rejected+"'").signum());
        assertEquals(2,scalar(owner,"SELECT count(*) FROM claim_platform_batch_items WHERE batch_id='"+batch+"'").intValueExact());
        refused(aDb,"42501","SELECT * FROM claim_platform_batch_items");
        refused(aDb,"42501","UPDATE claim_platform_batches SET item_count=1");
        assertEquals(0,reserved(BANK).signum());assertEquals(0,total(BANK).compareTo(new BigDecimal("1000")));
    }
    @Test void exactWireFormatDoesNotIncludeTenantOrSponsor(){
        for(String path:java.util.List.of("/v1/payouts","/v1/payouts/batches","/v1/fx/quotes")){
            assertTrue(PlatformClaimService.allowedPath(path,false));assertFalse(PlatformClaimService.allowedPath(path,true));
        }
        for(String path:java.util.List.of("/v1/payouts/status","/v1/payouts/batches/status","/v1/fx/quotes/status","/v1/webhooks/status"))
            assertTrue(PlatformClaimService.allowedPath(path,true));
        String claim=UUID.randomUUID().toString(),ref=UUID.randomUUID().toString();
        String wire=claim+"\n"+ref+"\nGHA-123456789-0\n100.00\nCREATOR_EARNINGS\n2099-01-01T00:00:00Z\n-";
        var r=PlatformClaimService.parse(wire);assertEquals(UUID.fromString(claim),r.claim());
        assertEquals(UUID.fromString(ref),r.reference());assertNull(r.quote());
        assertFalse(r.toString().contains("GHA-"));
        assertThrows(IllegalArgumentException.class,()->PlatformClaimService.parse(wire+"\n"));
        assertThrows(IllegalArgumentException.class,()->PlatformClaimService.parse(wire.replace("100.00","1e2")));
        assertThrows(IllegalArgumentException.class,()->PlatformClaimService.parse(wire.replace("GHA-123456789-0","bad")));
        String batch=UUID.randomUUID().toString();
        String line=wire.replace('\n','|');
        var parsed=PlatformClaimService.parseBatch(batch+"\n"+line);
        assertEquals(UUID.fromString(batch),parsed.id());assertEquals(r,parsed.items().getFirst());
        assertThrows(IllegalArgumentException.class,()->PlatformClaimService.parseBatch(batch+"\n"+line+"\n"));
        assertThrows(IllegalArgumentException.class,()->PlatformClaimService.parseBatch(batch+"\n"+(line+"\n").repeat(100)+line));

    }
    @Test void batchSubmitRespectsDynamicSettingBounds()throws Exception{
        participant(BANK,"1000");
        String dynCert=(UUID.randomUUID().toString()+UUID.randomUUID().toString()).replace("-","");
        var dynDb=login("test_platform_dyn","disposable-platform-dyn-password","PLATFORM-DYN",dynCert,true,false);
        var id=new ClaimIdentity(1,new SecretKeySpec(new byte[32],"HmacSHA256"),null,domain);
        Instant expiry=Instant.now().plusSeconds(600).truncatedTo(ChronoUnit.MICROS);
        int original=scalar(owner,"SELECT value FROM ipn_settings WHERE key='claim_platform_max_batch_items'").intValueExact();
        try{
            exec(owner,"UPDATE ipn_settings SET value=150 WHERE key='claim_platform_max_batch_items'");
            String bigManifest=buildBatchManifest(id,"PLATFORM-DYN",BANK,expiry,105);
            UUID bigBatch=UUID.randomUUID();
            int count=0;
            try(var c=dynDb.getConnection();var p=c.prepareStatement("SELECT * FROM public.claim_platform_batch_submit(?,?,?::jsonb)")){
                p.setString(1,dynCert);p.setObject(2,bigBatch);p.setString(3,bigManifest);
                try(var r=p.executeQuery()){while(r.next())count++;}
            }
            assertEquals(105,count);
            exec(owner,"UPDATE ipn_settings SET value=2 WHERE key='claim_platform_max_batch_items'");
            String overSmallManifest=buildBatchManifest(id,"PLATFORM-DYN",BANK,expiry,3);
            UUID rejectedBatch=UUID.randomUUID();
            SQLException ex=assertThrows(SQLException.class,()->{
                try(var c=dynDb.getConnection();var p=c.prepareStatement("SELECT * FROM public.claim_platform_batch_submit(?,?,?::jsonb)")){
                    p.setString(1,dynCert);p.setObject(2,rejectedBatch);p.setString(3,overSmallManifest);
                    p.executeQuery();
                }
            });
            assertEquals("22023",ex.getSQLState());
        }finally{
            exec(owner,"UPDATE ipn_settings SET value="+original+" WHERE key='claim_platform_max_batch_items'");
        }
    }
    private String buildBatchManifest(ClaimIdentity id,String platform,String sponsor,Instant expiry,int count)throws Exception{
        var manifest=new java.util.StringJoiner(",","[","]");
        var amount=new BigDecimal("1.0000");
        for(int k=0;k<count;k++){
            UUID cid=UUID.randomUUID(),ref=UUID.randomUUID();
            var intent=new ClaimIntent(cid,platform,ref,sponsor,id.tag("GHA-123456789-0"),amount,ClaimIntent.Purpose.CREATOR_EARNINGS,expiry);
            manifest.add("{\"claim\":\""+intent.id()+"\",\"reference\":\""+intent.platformReference()+"\",\"keyVersion\":"+intent.subject().version()+
                ",\"tag\":\""+intent.subject().digest()+"\",\"amount\":\""+intent.amount().toPlainString()+"\",\"purpose\":\""+intent.purpose().name()+
                "\",\"expiry\":\""+intent.expiresAt()+"\",\"digest\":\""+intent.digest(domain)+"\",\"quote\":null}");
        }
        return manifest.toString();
    }
    private PGSimpleDataSource login(String user,String password,String platform,String cert,boolean domestic,boolean foreign)throws Exception{

        return login(user,password,platform,cert,domestic,foreign,"ipn_claim_intake");
    }
    private PGSimpleDataSource login(String user,String password,String platform,String cert,boolean domestic,boolean foreign,String role)throws Exception{
        exec(owner,"CREATE ROLE "+user+" LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE "+role+" PASSWORD '"+password+"'");
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_platform_principals(login,platform,sponsor,certificate,allow_domestic,allow_foreign,valid_from,valid_until) VALUES(?::name,?,?,?,?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            p.setString(1,user);p.setString(2,platform);p.setString(3,BANK);p.setString(4,cert);p.setBoolean(5,domestic);p.setBoolean(6,foreign);p.executeUpdate();
        }
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);return db;
    }
}
