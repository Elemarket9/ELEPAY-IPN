package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.kernel.*;
import com.elepay.ipn.ledger.ClaimReservations;
import com.elepay.ipn.proof.*;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import java.math.BigDecimal;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.concurrent.Executors;
import static org.junit.jupiter.api.Assertions.*;

final class ClaimReservationAdversarialTest extends AdversarialFixture {
    private static final String BANK="HOLD-SPONSOR";
    private final SigningDomain domain=SigningDomain.development();
    @Test void actualMoneyHoldSharesLiquidityAndQuotaAndExpiresExactlyOnce()throws Exception{
        participant(BANK,"1000");
        participant("HOLD-RECEIVER","1000");
        exec(owner,"UPDATE participants SET daily_limit=150 WHERE id='"+BANK+"'");
        exec(owner,"SELECT ipn_set_position_stripes('"+BANK+"',4)");
        exec(owner,"CREATE ROLE test_hold_intake LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_claim_intake PASSWORD 'disposable-hold-intake-password'");
        exec(owner,"CREATE ROLE test_hold_authority LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_authority PASSWORD 'disposable-hold-authority-password'");
        var intakeDb=login("test_hold_intake","disposable-hold-intake-password");
        var authorityDb=login("test_hold_authority","disposable-hold-authority-password");
        var intake=new ClaimIntake(intakeDb,domain);
        var signer=mandates.signer(BANK);
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var gen=KeyPairGenerator.getInstance("EC");gen.initialize(new ECGenParameterSpec("secp256r1"));var ec=gen.generateKeyPair();
        var anchor=new TrustAnchor("hold-scheme",pq.getPublic(),ec.getPublic());
        var att=KeyAttestation.issue(BANK,signer.keyId(),signer.pq().getPublic(),signer.ec().getPublic(),
            Instant.now().minusSeconds(120),Instant.now().plusSeconds(3600),anchor.keyId(),pq.getPrivate(),ec.getPrivate());
        try(var c=owner.getConnection();var st=c.prepareStatement("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES(?,?,?)")){
            st.setString(1,BANK);st.setString(2,signer.keyId());st.setString(3,att.encode());st.executeUpdate();
        }
        var authority=new ClaimFundingAuthority(authorityDb,domain,anchor);
        var money=new ClaimReservations(runtime);
        var claim=intent("100",Instant.now().plusSeconds(12));
        intake.submit(claim);
        assertEquals("P3501",assertThrows(SQLException.class,()->money.reserve(claim.id())).getSQLState());
        assertEquals("AUTHORIZED_NOT_RESERVED",authority.authorize(request(claim,signer)).state());
        assertEquals(0,reserved(BANK).signum());
        refused(intakeDb,"42501","SELECT ipn_claim_reserve('"+claim.id()+"')");
        refused(authorityDb,"42501","SELECT ipn_claim_reserve('"+claim.id()+"')");
        try(var workers=Executors.newFixedThreadPool(2)){
            var a=workers.submit(()->money.reserve(claim.id()));
            var b=workers.submit(()->money.reserve(claim.id()));
            assertEquals(ClaimReservations.State.RESERVED,a.get());assertEquals(a.get(),b.get());
        }
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("100")));
        assertEquals(0,total(BANK).compareTo(new BigDecimal("1000")));
        assertEquals(0,scalar(owner,"SELECT sum(admitted) FROM participant_daily_usage WHERE participant='"+BANK+"'").compareTo(new BigDecimal("100")));
        assertEquals("P3407",assertThrows(SQLException.class,()->money.expire(claim.id())).getSQLState());
        var tooMuch=intent("51",Instant.now().plusSeconds(600));
        intake.submit(tooMuch);authority.authorize(request(tooMuch,signer));
        assertEquals("P1001",assertThrows(SQLException.class,()->money.reserve(tooMuch.id())).getSQLState());
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("100")));
        assertEquals(0,scalar(owner,"SELECT count(*) FROM id_claim_holds WHERE claim_id='"+tooMuch.id()+"'").signum());
        assertTrue(store.reconcile());
        long ms=Duration.between(Instant.now(),claim.expiresAt()).toMillis();
        if(ms>=0)Thread.sleep(ms+20);
        try(var workers=Executors.newFixedThreadPool(2)){
            var a=workers.submit(()->money.expire(claim.id()));
            var b=workers.submit(()->money.expire(claim.id()));
            assertEquals(ClaimReservations.State.EXPIRED,a.get());assertEquals(a.get(),b.get());
        }
        assertEquals(ClaimReservations.State.EXPIRED,money.reserve(claim.id()));
        assertEquals(0,reserved(BANK).signum());
        assertEquals(0,total(BANK).compareTo(new BigDecimal("1000")));
        assertEquals(0,scalar(owner,"SELECT sum(admitted) FROM participant_daily_usage WHERE participant='"+BANK+"'").compareTo(new BigDecimal("100")));
        assertTrue(store.reconcile());
    }
    private ClaimIntent intent(String amount,Instant expiry){
        return new ClaimIntent(UUID.randomUUID(),"PLATFORM-A",UUID.randomUUID(),BANK,new ClaimIdentity.Tag(1,"a".repeat(64)),
            new BigDecimal(amount),ClaimIntent.Purpose.CREATOR_EARNINGS,expiry.truncatedTo(ChronoUnit.MICROS));
    }
    private ClaimFundingAuthorization.Request request(ClaimIntent i,TestMandates.Signer k)throws Exception{
        UUID rid=UUID.randomUUID();Instant at=Instant.now().truncatedTo(ChronoUnit.MICROS);
        String digest=i.digest(domain);
        var m=ClaimFundingAuthorization.message(i.id(),rid,BANK,k.keyId(),k.cert(),at,digest,domain);
        var signed=TestMandates.sign(k,m.operation(),rid,at,m.body());
        return new ClaimFundingAuthorization.Request(i.id(),rid,BANK,k.keyId(),k.cert(),at,digest,signed.pq(),signed.ec());
    }
    private PGSimpleDataSource login(String user,String password){
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);return db;
    }
}
