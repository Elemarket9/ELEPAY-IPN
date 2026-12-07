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
        var claim=intent("100",Instant.now().plusSeconds(20));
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
        verifyRedemption(claim,authorityDb,anchor,pq,ec);
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("100")));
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
    private void verifyRedemption(ClaimIntent claim,PGSimpleDataSource authorityDb,TrustAnchor anchor,KeyPair schemePq,KeyPair schemeEc)throws Exception{
        var bank=mandates.signer("HOLD-RECEIVER");
        var ivPq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var generator=KeyPairGenerator.getInstance("EC");generator.initialize(new ECGenParameterSpec("secp256r1"));var ivEc=generator.generateKeyPair();
        Instant from=Instant.now().minusSeconds(60),until=Instant.now().plusSeconds(3600);
        var iv=new TestMandates.Signer("IVSP-HOLD","ivsp-hold","0".repeat(64),ivPq,ivEc);
        var bankAtt=KeyAttestation.issue(bank.participant(),bank.keyId(),bank.pq().getPublic(),bank.ec().getPublic(),from,until,anchor.keyId(),schemePq.getPrivate(),schemeEc.getPrivate());
        var ivAtt=KeyAttestation.issue(iv.participant(),iv.keyId(),ivPq.getPublic(),ivEc.getPublic(),from,until,anchor.keyId(),schemePq.getPrivate(),schemeEc.getPrivate());
        try(var c=owner.getConnection()){
            try(var p=c.prepareStatement("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES(?,?,?)")){
                p.setString(1,bank.participant());p.setString(2,bank.keyId());p.setString(3,bankAtt.encode());p.executeUpdate();
            }
            try(var p=c.prepareStatement("INSERT INTO claim_ivsp_keys(provider,key_id,ml_dsa,ecdsa,valid_from,valid_until,attestation) VALUES(?,?,?,?,?,?,?)")){
                p.setString(1,iv.participant());p.setString(2,iv.keyId());p.setBytes(3,ivPq.getPublic().getEncoded());p.setBytes(4,ivEc.getPublic().getEncoded());
                p.setObject(5,from.atOffset(ZoneOffset.UTC));p.setObject(6,until.atOffset(ZoneOffset.UTC));p.setString(7,ivAtt.encode());p.executeUpdate();
            }
        }
        var authority=new ClaimRedemptionAuthority(authorityDb,domain,anchor);
        var a=RedemptionEvidence.Attempt.forClaim(UUID.randomUUID(),claim,bank.participant(),"b".repeat(64),domain);
        var i=ownershipProof(a,iv,RedemptionEvidence.Role.IDENTITY_PROVIDER,from,until);
        var o=ownershipProof(a,bank,RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION,from,until);
        var req=new ClaimRedemptionAuthority.Request(a,iv.participant(),iv.keyId(),bank.keyId(),i,o);
        // Having a participant signing key is not the same as being authorized to verify ownership.
        assertThrows(GeneralSecurityException.class,()->authority.authorize(req));
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_payout_keys(receiver,key_id,institution_type) VALUES(?,?,'BANK')")){
            p.setString(1,bank.participant());p.setString(2,bank.keyId());p.executeUpdate();
        }
        var redirected=RedemptionEvidence.Attempt.forClaim(a.id(),claim,bank.participant(),"c".repeat(64),domain);
        assertThrows(GeneralSecurityException.class,()->authority.authorize(new ClaimRedemptionAuthority.Request(redirected,iv.participant(),iv.keyId(),bank.keyId(),i,o)));
        try(var threads=Executors.newFixedThreadPool(2)){
            var first=threads.submit(()->authority.authorize(req));var second=threads.submit(()->authority.authorize(req));
            assertEquals("AUTHORIZED_NOT_PAID",first.get().state());assertEquals(first.get(),second.get());
        }
        var competing=RedemptionEvidence.Attempt.forClaim(UUID.randomUUID(),claim,bank.participant(),"c".repeat(64),domain);
        var other=new ClaimRedemptionAuthority.Request(competing,iv.participant(),iv.keyId(),bank.keyId(),
            ownershipProof(competing,iv,RedemptionEvidence.Role.IDENTITY_PROVIDER,from,until),
            ownershipProof(competing,bank,RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION,from,until));
        assertEquals("P3407",assertThrows(SQLException.class,()->authority.authorize(other)).getSQLState());
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_redemption_authorizations WHERE claim_id='"+claim.id()+"'").intValueExact());
        assertEquals(2,scalar(owner,"SELECT count(*) FROM id_claim_redemption_references WHERE attempt_id='"+a.id()+"'").intValueExact());
        refused(runtime,"42501","SELECT * FROM id_claim_redemption_authorizations");
        refused(runtime,"42501","SELECT * FROM claim_redemption_context('"+claim.id()+"','"+bank.participant()+"','"+bank.keyId()+"','"+iv.participant()+"','"+iv.keyId()+"')");
        assertEquals(0,total(bank.participant()).compareTo(new BigDecimal("1000")));
        exec(owner,"UPDATE claim_payout_keys SET disabled_at=clock_timestamp() WHERE receiver='"+bank.participant()+"'");
        assertThrows(GeneralSecurityException.class,()->authority.authorize(req));
    }
    private RedemptionEvidence.Signed ownershipProof(RedemptionEvidence.Attempt a,TestMandates.Signer k,RedemptionEvidence.Role role,Instant from,Instant until)throws Exception{
        UUID reference=UUID.randomUUID();Instant issued=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var keys=new HybridVerifier.Keys(k.participant(),k.keyId(),k.pq().getPublic(),k.ec().getPublic(),from,until,false);
        var msg=RedemptionEvidence.message(a,new RedemptionEvidence.Authority(role,keys),reference,issued,domain);
        var sig=TestMandates.sign(k,msg.operation(),reference,issued,msg.body());
        return new RedemptionEvidence.Signed(reference,issued,sig.pq(),sig.ec());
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
