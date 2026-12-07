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
        exec(owner,"UPDATE claim_platform_principals SET disabled_at=clock_timestamp() WHERE login='test_platform_a'");
        assertThrows(GeneralSecurityException.class,()->a.status(CERT_A,ref));
        assertThrows(GeneralSecurityException.class,()->a.submit(CERT_A,r));
        assertTrue(store.reconcile());
    }
    @Test void exactWireFormatDoesNotIncludeTenantOrSponsor(){
        String claim=UUID.randomUUID().toString(),ref=UUID.randomUUID().toString();
        String wire=claim+"\n"+ref+"\nGHA-123456789-0\n100.00\nCREATOR_EARNINGS\n2099-01-01T00:00:00Z\n-";
        var r=PlatformClaimService.parse(wire);assertEquals(UUID.fromString(claim),r.claim());
        assertEquals(UUID.fromString(ref),r.reference());assertNull(r.quote());
        assertFalse(r.toString().contains("GHA-"));
        assertThrows(IllegalArgumentException.class,()->PlatformClaimService.parse(wire+"\n"));
        assertThrows(IllegalArgumentException.class,()->PlatformClaimService.parse(wire.replace("100.00","1e2")));
        assertThrows(IllegalArgumentException.class,()->PlatformClaimService.parse(wire.replace("GHA-123456789-0","bad")));
    }
    private PGSimpleDataSource login(String user,String password,String platform,String cert,boolean domestic,boolean foreign)throws Exception{
        exec(owner,"CREATE ROLE "+user+" LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_claim_intake PASSWORD '"+password+"'");
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_platform_principals(login,platform,sponsor,certificate,allow_domestic,allow_foreign,valid_from,valid_until) VALUES(?::name,?,?,?,?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            p.setString(1,user);p.setString(2,platform);p.setString(3,BANK);p.setString(4,cert);p.setBoolean(5,domestic);p.setBoolean(6,foreign);p.executeUpdate();
        }
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);return db;
    }
}
