package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.math.BigDecimal;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import static org.junit.jupiter.api.Assertions.*;

final class ClaimFxAdversarialTest extends AdversarialFixture{
    private static final String BANK="FX-SPONSOR",PARTNER="FXP-TEST";
    private final SigningDomain domain=SigningDomain.development();
    @Test void priceUsesExactHalfEvenCents(){
        var price=ClaimFxQuote.Price.calculate(new BigDecimal("1000"),new BigDecimal("12"),50);
        assertEquals(new BigDecimal("12000.00"),price.gross());
        assertEquals(new BigDecimal("60.00"),price.markup());
        assertEquals(new BigDecimal("11940.00"),price.net());
        assertEquals(new BigDecimal("1.00"),ClaimFxQuote.Price.calculate(new BigDecimal("1"),new BigDecimal("1.005"),0).gross());
        assertEquals(new BigDecimal("1.02"),ClaimFxQuote.Price.calculate(new BigDecimal("1"),new BigDecimal("1.015"),0).gross());
    }
    @Test void freshSignedQuoteBindsOnceWithoutCreatingLiquidity()throws Exception{
        participant(BANK,"1000");
        exec(owner,"CREATE ROLE test_fx_intake LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_claim_intake PASSWORD 'disposable-fx-intake-password'");
        exec(owner,"CREATE ROLE test_fx_authority LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_authority PASSWORD 'disposable-fx-authority-password'");
        var intakeDb=login("test_fx_intake","disposable-fx-intake-password");
        var authDb=login("test_fx_authority","disposable-fx-authority-password");
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var schemePq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var gen=KeyPairGenerator.getInstance("EC");gen.initialize(new ECGenParameterSpec("secp256r1"));
        var ec=gen.generateKeyPair();var schemeEc=gen.generateKeyPair();
        var anchor=new TrustAnchor("fx-scheme",schemePq.getPublic(),schemeEc.getPublic());
        var signer=new TestMandates.Signer(PARTNER,"fx-key","0".repeat(64),pq,ec);
        Instant from=Instant.now().minusSeconds(60),until=Instant.now().plusSeconds(3600);
        var att=KeyAttestation.issue(PARTNER,signer.keyId(),pq.getPublic(),ec.getPublic(),from,until,anchor.keyId(),schemePq.getPrivate(),schemeEc.getPrivate());
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_fx_keys(partner,key_id,ml_dsa,ecdsa,valid_from,valid_until,attestation) VALUES(?,?,?,?,?,?,?)")){
            p.setString(1,PARTNER);p.setString(2,signer.keyId());p.setBytes(3,pq.getPublic().getEncoded());p.setBytes(4,ec.getPublic().getEncoded());
            p.setObject(5,from.atOffset(ZoneOffset.UTC));p.setObject(6,until.atOffset(ZoneOffset.UTC));p.setString(7,att.encode());p.executeUpdate();
        }
        exec(owner,"INSERT INTO claim_fx_routes(partner,sponsor,currency,source_scale,enabled) VALUES('"+PARTNER+"','"+BANK+"','USD',2,true)");
        var auth=new ClaimFxAuthority(authDb,domain,anchor);var intake=new ClaimIntake(intakeDb,domain);
        var req=request("100");
        var count=new AtomicInteger();
        ClaimFxQuote.Partner partner=r->{count.incrementAndGet();return offer(r,signer,Instant.now().truncatedTo(ChronoUnit.MICROS));};
        var quote=auth.quote(req,partner);
        assertEquals(1,count.get());
        assertEquals(new BigDecimal("1194.00"),quote.price().net());
        var claim=intent(req,quote.price().net());
        assertEquals("P3501",assertThrows(SQLException.class,()->intake.submit(claim)).getSQLState());
        assertEquals("P3501",assertThrows(SQLException.class,()->intake.submitForeign(intent(req,new BigDecimal("1195")),req.quote())).getSQLState());
        assertEquals(0,scalar(owner,"SELECT count(*) FROM id_claim_intents WHERE claim_id='"+req.claim()+"'").signum());
        try(var threads=Executors.newFixedThreadPool(2)){
            var a=threads.submit(()->intake.submitForeign(claim,req.quote()));var b=threads.submit(()->intake.submitForeign(claim,req.quote()));
            assertEquals("PENDING_FUNDING",a.get().state());assertEquals(a.get(),b.get());
        }
        assertEquals(1,scalar(owner,"SELECT count(*) FROM claim_fx_bindings WHERE quote_id='"+req.quote()+"'").intValueExact());
        var second=request("101");
        var q2=auth.quote(second,partner);
        assertEquals(2,count.get());
        assertNotEquals(quote.offer().partnerReference(),q2.offer().partnerReference());
        assertEquals("P3501",assertThrows(SQLException.class,()->intake.submitForeign(intent(second,q2.price().net()),req.quote())).getSQLState());
        assertThrows(GeneralSecurityException.class,()->auth.quote(request("100.001"),partner));
        assertThrows(GeneralSecurityException.class,()->auth.quote(request("100"),r->offer(r,signer,Instant.now().minusSeconds(31).truncatedTo(ChronoUnit.MICROS))));
        assertThrows(GeneralSecurityException.class,()->auth.quote(request("100"),r->quote.offer()));
        refused(runtime,"42501","SELECT * FROM claim_fx_quotes");
        refused(intakeDb,"42501","SELECT * FROM claim_fx_quotes");
        assertEquals(0,reserved(BANK).signum());
        assertEquals(0,total(BANK).compareTo(new BigDecimal("1000")));
        assertTrue(store.reconcile());
    }
    private ClaimFxQuote.Request request(String amount){
        return new ClaimFxQuote.Request(UUID.randomUUID(),UUID.randomUUID(),"PLATFORM-FX",UUID.randomUUID(),BANK,"USD",new BigDecimal(amount));
    }
    private ClaimIntent intent(ClaimFxQuote.Request r,BigDecimal amount){
        return new ClaimIntent(r.claim(),r.platform(),r.platformReference(),r.sponsor(),new ClaimIdentity.Tag(1,"a".repeat(64)),amount,
            ClaimIntent.Purpose.CREATOR_EARNINGS,Instant.parse("2099-01-01T00:00:00Z"));
    }
    private ClaimFxQuote.Offer offer(ClaimFxQuote.Request r,TestMandates.Signer k,Instant at)throws Exception{
        UUID ref=UUID.randomUUID();var rate=new BigDecimal("12");var expires=at.plusSeconds(120);
        var m=ClaimFxQuote.message(r,PARTNER,k.keyId(),ref,rate,at,expires,domain);
        var sig=TestMandates.sign(k,m.operation(),m.requestId(),m.timestamp(),m.body());
        return new ClaimFxQuote.Offer(PARTNER,k.keyId(),ref,rate,at,expires,sig.pq(),sig.ec());
    }
    private PGSimpleDataSource login(String user,String password){
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);return db;
    }
}
