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
        participant(BANK,"2000");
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
        assertEquals(0,total(BANK).compareTo(new BigDecimal("2000")));
        assertTrue(store.reconcile());
        verifyExecution(claim,quote,signer,anchor,schemePq,schemeEc,authDb);
        verifyPlatformRequests(authDb,anchor,signer);
    }
    private void verifyExecution(ClaimIntent claim,ClaimFxQuote.Quote quote,TestMandates.Signer partner,TrustAnchor anchor,
            KeyPair schemePq,KeyPair schemeEc,PGSimpleDataSource authDb)throws Exception{
        var sponsor=mandates.signer(BANK);
        var att=KeyAttestation.issue(BANK,sponsor.keyId(),sponsor.pq().getPublic(),sponsor.ec().getPublic(),
            Instant.now().minusSeconds(60),Instant.now().plusSeconds(3600),anchor.keyId(),schemePq.getPrivate(),schemeEc.getPrivate());
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES(?,?,?)")){
            p.setString(1,BANK);p.setString(2,sponsor.keyId());p.setString(3,att.encode());p.executeUpdate();
        }
        var funds=new ClaimFundingAuthority(authDb,domain,anchor);
        var money=new com.elepay.ipn.ledger.ClaimReservations(runtime);
        assertEquals("P3501",assertThrows(SQLException.class,()->funds.authorize(funding(claim,sponsor))).getSQLState());
        assertEquals("P3501",assertThrows(SQLException.class,()->money.reserve(claim.id())).getSQLState());
        assertEquals(0,reserved(BANK).signum());
        Instant at=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var evidence=new FxExecutionEvidence(quote.request(),PARTNER,quote.offer().partnerReference(),quote.offer().rate(),
            quote.price(),claim.digest(domain),partner.keyId(),sponsor.keyId(),UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),at,at,at);
        var ip=signExecution(evidence,partner,FxExecutionEvidence.Role.PARTNER);
        var sp=signExecution(evidence,sponsor,FxExecutionEvidence.Role.SPONSOR);
        var authority=new FxExecutionAuthority(authDb,domain,anchor);
        var changed=new FxExecutionEvidence(evidence.request(),evidence.partner(),evidence.partnerReference(),evidence.rate(),
            evidence.price(),evidence.intentDigest(),evidence.partnerKey(),evidence.sponsorKey(),UUID.randomUUID(),evidence.allocationReference(),
            evidence.partnerProof(),evidence.sponsorProof(),at,at,at);
        assertThrows(GeneralSecurityException.class,()->authority.confirm(changed,ip.pq(),ip.ec(),sp.pq(),sp.ec()));
        assertThrows(GeneralSecurityException.class,()->authority.confirm(evidence,ip.pq(),ip.ec(),ip.pq(),ip.ec()));
        try(var workers=Executors.newFixedThreadPool(2)){
            var a=workers.submit(()->authority.confirm(evidence,ip.pq(),ip.ec(),sp.pq(),sp.ec()));
            var b=workers.submit(()->authority.confirm(evidence,ip.pq(),ip.ec(),sp.pq(),sp.ec()));
            assertEquals(claim.id(),a.get());assertEquals(a.get(),b.get());
        }
        var ci=signExecution(changed,partner,FxExecutionEvidence.Role.PARTNER);
        var cs=signExecution(changed,sponsor,FxExecutionEvidence.Role.SPONSOR);
        assertEquals("23505",assertThrows(SQLException.class,()->authority.confirm(changed,ci.pq(),ci.ec(),cs.pq(),cs.ec())).getSQLState());
        assertEquals(1,scalar(owner,"SELECT count(*) FROM claim_fx_execution_receipts WHERE claim_id='"+claim.id()+"'").intValueExact());
        assertEquals(0,reserved(BANK).signum());
        assertEquals(0,total(BANK).compareTo(new BigDecimal("2000")));
        funds.authorize(funding(claim,sponsor));
        assertEquals(com.elepay.ipn.ledger.ClaimReservations.State.RESERVED,money.reserve(claim.id()));
        assertEquals(0,reserved(BANK).compareTo(claim.amount()));
        assertEquals(0,total(BANK).compareTo(new BigDecimal("2000")));
        assertTrue(store.reconcile());
        try(var c=authDb.getConnection();var p=c.prepareStatement("SELECT state FROM claim_fx_reconciliation(?,NULL,10)")){
            p.setString(1,BANK);try(var row=p.executeQuery()){assertTrue(row.next());assertEquals("RESERVATION_RECORDED",row.getString(1));assertFalse(row.next());}
        }
        refused(runtime,"42501","SELECT * FROM claim_fx_execution_receipts");
    }
    private void verifyPlatformRequests(PGSimpleDataSource authDb,TrustAnchor anchor,TestMandates.Signer partner)throws Exception{
        String cert="a".repeat(64),otherCert="b".repeat(64);
        var db=platformLogin("test_fx_platform","disposable-fx-platform-password","PLATFORM-API-FX",cert);
        var otherDb=platformLogin("test_fx_platform_other","disposable-fx-platform-other-password","PLATFORM-API-OTHER",otherCert);
        var identity=new ClaimIdentity(1,new javax.crypto.spec.SecretKeySpec(new byte[32],"HmacSHA256"),null,domain);
        var api=new PlatformClaims(db,domain,identity);var other=new PlatformClaims(otherDb,domain,identity);
        UUID qid=UUID.randomUUID(),cid=UUID.randomUUID(),ref=UUID.randomUUID();
        BigDecimal source=new BigDecimal("20");
        assertThrows(GeneralSecurityException.class,()->api.requestFx(otherCert,qid,cid,ref,"USD",source));
        var pending=api.requestFx(cert,qid,cid,ref,"USD",source);
        assertEquals("PENDING_QUOTE",pending.state());assertNull(pending.net());
        assertEquals(pending,api.requestFx(cert,qid,cid,ref,"USD",source));
        assertTrue(other.fxStatus(otherCert,qid).isEmpty());
        assertEquals("23505",assertThrows(SQLException.class,()->api.requestFx(cert,qid,cid,ref,"USD",new BigDecimal("21"))).getSQLState());
        assertEquals("23505",assertThrows(SQLException.class,()->other.requestFx(otherCert,qid,cid,ref,"USD",source)).getSQLState());
        var intent=new ClaimIntent(cid,"PLATFORM-API-FX",ref,BANK,identity.tag("GHA-123456789-0"),
            new BigDecimal("238.8"),ClaimIntent.Purpose.CREATOR_EARNINGS,Instant.now().plusSeconds(600).truncatedTo(ChronoUnit.MICROS));
        assertEquals("P3501",assertThrows(SQLException.class,()->new ClaimIntake(db,domain).submit(intent)).getSQLState());
        var worker=new PlatformFxWorker(authDb,domain,anchor);var calls=new AtomicInteger();
        ClaimFxQuote.Partner adapter=r->{calls.incrementAndGet();return offer(r,partner,Instant.now().truncatedTo(ChronoUnit.MICROS));};
        var pass=worker.runOnce(PARTNER,adapter,10);
        assertEquals(1,pass.recorded());assertEquals(1,calls.get());
        var priced=api.fxStatus(cert,qid).orElseThrow();
        assertEquals("QUOTED",priced.state());assertEquals(new BigDecimal("238.80"),priced.net());
        assertEquals(0,worker.runOnce(PARTNER,adapter,10).examined());assertEquals(1,calls.get());
        assertEquals(priced,api.requestFx(cert,qid,cid,ref,"USD",source));
        var receipt=api.submit(cert,new PlatformClaims.Instruction(cid,ref,"GHA-123456789-0",priced.net(),intent.purpose(),intent.expiresAt(),qid));
        assertEquals("AWAITING_FX_EXECUTION",receipt.state());
        assertEquals("BOUND",api.fxStatus(cert,qid).orElseThrow().state());
        refused(db,"42501","SELECT * FROM claim_platform_fx_requests");
        refused(db,"42501","SELECT * FROM claim_platform_fx_pending('"+PARTNER+"',10)");
        assertEquals(0,total(BANK).compareTo(new BigDecimal("2000")));
        assertTrue(store.reconcile());
    }
    private PGSimpleDataSource platformLogin(String user,String password,String actor,String cert)throws Exception{
        exec(owner,"CREATE ROLE "+user+" LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_claim_intake PASSWORD '"+password+"'");
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_platform_principals(login,platform,sponsor,certificate,allow_domestic,allow_foreign,valid_from,valid_until) VALUES(?::name,?,?,?,?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            p.setString(1,user);p.setString(2,actor);p.setString(3,BANK);p.setString(4,cert);p.setBoolean(5,true);p.setBoolean(6,true);p.executeUpdate();
        }
        return login(user,password);
    }
    private ClaimFundingAuthorization.Request funding(ClaimIntent claim,TestMandates.Signer sponsor)throws Exception{
        UUID id=UUID.randomUUID();Instant now=Instant.now().truncatedTo(ChronoUnit.MICROS);String digest=claim.digest(domain);
        var m=ClaimFundingAuthorization.message(claim.id(),id,BANK,sponsor.keyId(),sponsor.cert(),now,digest,domain);
        var sig=TestMandates.sign(sponsor,m.operation(),id,now,m.body());
        return new ClaimFundingAuthorization.Request(claim.id(),id,BANK,sponsor.keyId(),sponsor.cert(),now,digest,sig.pq(),sig.ec());
    }
    private TestMandates.Signed signExecution(FxExecutionEvidence e,TestMandates.Signer k,FxExecutionEvidence.Role role)throws Exception{
        var m=e.message(role,domain);return TestMandates.sign(k,m.operation(),m.requestId(),m.timestamp(),m.body());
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
