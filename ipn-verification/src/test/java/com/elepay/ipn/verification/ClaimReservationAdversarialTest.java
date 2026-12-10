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
        // camt.052 and camt.053 must account for open prefunded claim holds in reserved balance.
        var isoProfile=new com.elepay.ipn.iso.IsoProfile();
        var reports=new com.elepay.ipn.iso.IsoAccountReports(runtime,isoProfile,50);
        var intraday=reports.report(BANK,0);
        assertEquals(0,intraday.closing().compareTo(new BigDecimal("1000.00")));
        assertEquals(0,intraday.available().compareTo(new BigDecimal("900.00")));
        isoProfile.validate(com.elepay.ipn.iso.IsoAccountReports.REPORT,intraday.xml());
        assertTrue(new String(intraday.xml(),java.nio.charset.StandardCharsets.UTF_8).contains("reserved "+Settings.settlementCurrency()+" 100.00"));
        var statement=reports.statement(BANK,0,intraday.through());
        assertEquals(0,statement.closing().compareTo(new BigDecimal("1000.00")));
        assertNull(statement.available());
        isoProfile.validate(com.elepay.ipn.iso.IsoAccountReports.STATEMENT,statement.xml());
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
            var a=workers.submit(()->new com.elepay.ipn.clearing.ClaimRecoveryWorker(runtime,BANK,32).runOnce());
            var b=workers.submit(()->money.expire(claim.id()));
            a.get();assertEquals(ClaimReservations.State.EXPIRED,b.get());
        }
        assertEquals(ClaimReservations.State.EXPIRED,money.reserve(claim.id()));
        refused(authorityDb,"42501","SELECT * FROM claim_worker_candidates('"+BANK+"','RESERVE',NULL,10)");
        assertEquals(0,reserved(BANK).signum());
        assertEquals(0,total(BANK).compareTo(new BigDecimal("1000")));
        assertEquals(0,scalar(owner,"SELECT sum(admitted) FROM participant_daily_usage WHERE participant='"+BANK+"'").compareTo(new BigDecimal("100")));
        assertTrue(store.reconcile());
        var redeem=intent("40",Instant.now().plusSeconds(600));
        intake.submit(redeem);
        var initial=requestAt(redeem,signer,Instant.now().minusSeconds(28).truncatedTo(ChronoUnit.MICROS));
        authority.authorize(initial);
        assertEquals("23505",assertThrows(SQLException.class,()->authority.authorize(request(redeem,signer))).getSQLState());
        long wait=Duration.between(Instant.now(),initial.issued().plusSeconds(30)).toMillis();
        if(wait>=0)Thread.sleep(wait+30);
        assertEquals("P3503",assertThrows(SQLException.class,()->money.reserve(redeem.id())).getSQLState());
        var renewal=request(redeem,signer);
        try(var threads=Executors.newFixedThreadPool(2)){
            var first=threads.submit(()->authority.authorize(renewal));var second=threads.submit(()->authority.authorize(renewal));
            assertEquals(first.get(),second.get());
        }
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_funding_renewals WHERE claim_id='"+redeem.id()+"'").intValueExact());
        assertEquals(0,reserved(BANK).signum());
        refused(runtime,"42501","SELECT * FROM id_claim_funding_renewals");
        var recovery=new com.elepay.ipn.clearing.ClaimRecoveryWorker(runtime,BANK,32);
        assertTrue(recovery.runOnce().completed()>=1);
        assertEquals(ClaimReservations.State.RESERVED,money.reserve(redeem.id()));
        assertEquals("23505",assertThrows(SQLException.class,()->authority.authorize(request(redeem,signer))).getSQLState());
        assertTrue(store.reconcile());
        assertEquals(0,new com.elepay.ipn.clearing.ClaimRecoveryWorker(runtime,BANK,32).backlog().expiredUnreleased());
        verifyRedemption(redeem,authorityDb,anchor,pq,ec,signer,money);
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("5")));
        assertEquals(0,total(BANK).compareTo(new BigDecimal("960")));
        assertEquals(0,total("HOLD-RECEIVER").compareTo(new BigDecimal("1040")));
        assertEquals(0,scalar(owner,"SELECT sum(admitted) FROM participant_daily_usage WHERE participant='"+BANK+"'").compareTo(new BigDecimal("150")));
        assertTrue(store.reconcile());
    }
    private void verifyRedemption(ClaimIntent claim,PGSimpleDataSource authorityDb,TrustAnchor anchor,KeyPair schemePq,KeyPair schemeEc,TestMandates.Signer sponsor,ClaimReservations money)throws Exception{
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
        String token=ClaimAccount.newToken();
        var a=RedemptionEvidence.Attempt.forClaim(UUID.randomUUID(),claim,bank.participant(),ClaimAccount.digest(domain,bank.participant(),"LOCAL:"+token),domain);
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
        // Submit the real native, independently verified sponsor instruction; the reserve must reuse the
        // existing 40 GHS hold even though only 10 GHS of new daily admission quota remains.
        var processor=new com.elepay.ipn.clearing.IsoClearingProcessor(runtime,new com.elepay.ipn.iso.IsoProfile());
        Instant at=Instant.now();String msg=shortId(),end=shortId(),tx=shortId();
        String payment=credit(a.id(),msg,end,tx,at,sponsor.participant(),bank.participant(),token,"40.00");
        UUID debit=admit(sponsor,"pacs.008",bank.participant(),msg,at,payment);
        var pending=processor.process(sponsor.participant(),debit);
        assertEquals("PDNG",pending.status(),String.valueOf(pending.error()));
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("40")));
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_conversions WHERE claim_id='"+claim.id()+"'").intValueExact());
        assertEquals(ClaimReservations.State.CONVERTED,money.expire(claim.id()));
        assertEquals(ClaimReservations.State.CONVERTED,money.reserve(claim.id()));
        assertThrows(GeneralSecurityException.class,()->authority.authorize(other));
        assertTrue(store.reconcile());
        String reply=shortId();Instant decisionTime=Instant.now();
        String status=status(a.id(),msg,end,tx,reply,decisionTime,bank.participant());
        UUID acceptance=admit(bank,"pacs.002","IPN",reply,decisionTime,status);
        var settled=processor.process(bank.participant(),acceptance);
        assertEquals("ACSC",settled.status(),String.valueOf(settled.error()));
        assertEquals(1,scalar(owner,"SELECT count(*) FROM journal WHERE transfer='"+a.id()+"'").intValueExact());
        assertEquals("ACSC",processor.process(bank.participant(),acceptance).status());
        assertEquals(ClaimReservations.State.CONVERTED,money.expire(claim.id()));
        verifyCredit(claim,a,bank,authorityDb,anchor);
        verifyLocal(authorityDb,anchor,sponsor,iv,from,until,money);
        verifyNoncredit(authorityDb,anchor,schemePq,schemeEc,sponsor,iv,from,until,money);
        exec(owner,"UPDATE claim_payout_keys SET disabled_at=clock_timestamp() WHERE receiver='"+bank.participant()+"'");
        assertThrows(GeneralSecurityException.class,()->authority.authorize(req));
    }
    private void verifyLocal(PGSimpleDataSource authorityDb,TrustAnchor anchor,TestMandates.Signer sponsor,
            TestMandates.Signer iv,Instant from,Instant until,ClaimReservations money)throws Exception{
        var intake=new ClaimIntake(login("test_hold_intake","disposable-hold-intake-password"),domain);
        var funding=new ClaimFundingAuthority(authorityDb,domain,anchor);
        var authority=new ClaimRedemptionAuthority(authorityDb,domain,anchor);
        var local=intent("5",Instant.now().plusSeconds(600));
        intake.submit(local);funding.authorize(request(local,sponsor));
        assertEquals(ClaimReservations.State.RESERVED,money.reserve(local.id()));
        try(var c=owner.getConnection()){
            try(var p=c.prepareStatement("INSERT INTO claim_payout_keys(receiver,key_id,institution_type) VALUES(?,?,'BANK')")){
                p.setString(1,sponsor.participant());p.setString(2,sponsor.keyId());p.executeUpdate();
            }
            try(var p=c.prepareStatement("INSERT INTO claim_credit_keys(receiver,key_id) VALUES(?,?)")){
                p.setString(1,sponsor.participant());p.setString(2,sponsor.keyId());p.executeUpdate();
            }
        }
        verifyDiscovery(local,authorityDb,anchor,sponsor,iv,true);
        var a=RedemptionEvidence.Attempt.forClaim(UUID.randomUUID(),local,sponsor.participant(),
            ClaimAccount.digest(domain,sponsor.participant(),"LOCAL:"+ClaimAccount.newToken()),domain);
        var req=new ClaimRedemptionAuthority.Request(a,iv.participant(),iv.keyId(),sponsor.keyId(),
            ownershipProof(a,iv,RedemptionEvidence.Role.IDENTITY_PROVIDER,from,until),
            ownershipProof(a,sponsor,RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION,from,until));
        assertEquals("P3501",assertThrows(SQLException.class,()->money.beginLocal(a.id())).getSQLState());
        authority.authorize(req);
        Instant dispatched;
        try(var workers=Executors.newFixedThreadPool(2)){
            var first=workers.submit(()->money.beginLocal(a.id()));var second=workers.submit(()->money.beginLocal(a.id()));
            dispatched=first.get();assertEquals(dispatched,second.get());
        }
        verifyLocalDispatch(sponsor,a,"POST_ONCE_IF_VERIFIED","LOCAL_PENDING");
        assertEquals(ClaimReservations.State.LOCAL_PENDING,money.expire(local.id()));
        assertEquals(ClaimReservations.State.LOCAL_PENDING,money.reserve(local.id()));
        assertEquals("P3501",assertThrows(SQLException.class,()->money.finishLocal(local.id())).getSQLState());
        assertThrows(GeneralSecurityException.class,()->authority.authorize(req));
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("5")));
        var unknown=new com.elepay.ipn.clearing.ClaimRecoveryWorker(runtime,BANK,32);
        assertEquals(1,unknown.backlog().unknownLocalCredit());
        unknown.runOnce();
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("5")));
        assertTrue(store.reconcile());
        Instant signed=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var receipt=new LocalClaimCredit(local.id(),a.id(),sponsor.participant(),sponsor.keyId(),UUID.randomUUID(),UUID.randomUUID(),
            local.digest(domain),a.accountDigest(),local.amount(),signed,signed);
        var proof=TestMandates.sign(sponsor,receipt.message(domain).operation(),receipt.reference(),signed,receipt.message(domain).body());
        var credit=new LocalClaimCreditAuthority(authorityDb,domain,anchor);
        var moved=new LocalClaimCredit(local.id(),a.id(),sponsor.participant(),sponsor.keyId(),receipt.reference(),receipt.postingReference(),
            local.digest(domain),"f".repeat(64),local.amount(),signed,signed);
        assertThrows(GeneralSecurityException.class,()->credit.confirm(moved,proof.pq(),proof.ec()));
        assertEquals(receipt.reference(),credit.confirm(receipt,proof.pq(),proof.ec()));
        assertEquals(receipt.reference(),credit.confirm(receipt,proof.pq(),proof.ec()));
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("5")));
        refused(authorityDb,"42501","SELECT ipn_claim_local_finish('"+local.id()+"')");
        try(var workers=Executors.newFixedThreadPool(2)){
            var first=workers.submit(()->new com.elepay.ipn.clearing.ClaimRecoveryWorker(runtime,BANK,32).runOnce());
            var second=workers.submit(()->money.finishLocal(local.id()));
            first.get();assertEquals(ClaimReservations.State.LOCAL_COMPLETED,second.get());
        }
        verifyLocalDispatch(sponsor,a,"INQUIRY_ONLY","LOCAL_COMPLETED");
        assertEquals(dispatched,money.beginLocal(a.id()));
        assertEquals(ClaimReservations.State.LOCAL_COMPLETED,money.expire(local.id()));
        assertEquals(0,reserved(BANK).signum());
        assertEquals(0,total(BANK).compareTo(new BigDecimal("960")));
        assertEquals(0,scalar(owner,"SELECT count(*) FROM transfers WHERE id='"+a.id()+"'").signum());
        assertEquals(0,scalar(owner,"SELECT count(*) FROM journal WHERE transfer='"+a.id()+"'").signum());
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_local_releases WHERE claim_id='"+local.id()+"'").intValueExact());
        assertEquals(0,new com.elepay.ipn.clearing.ClaimRecoveryWorker(runtime,BANK,32).backlog().unknownLocalCredit());
        verifyDiscovery(local,authorityDb,anchor,sponsor,iv,false);
        assertTrue(store.reconcile());
    }
    private void verifyNoncredit(PGSimpleDataSource db,TrustAnchor anchor,KeyPair schemePq,KeyPair schemeEc,
            TestMandates.Signer sponsor,TestMandates.Signer iv,Instant from,Instant until,ClaimReservations money)throws Exception{
        var claim=intent("5",Instant.now().plusSeconds(600));
        var intake=new ClaimIntake(login("test_hold_intake","disposable-hold-intake-password"),domain);
        intake.submit(claim);new ClaimFundingAuthority(db,domain,anchor).authorize(request(claim,sponsor));
        assertEquals(ClaimReservations.State.RESERVED,money.reserve(claim.id()));
        var a=RedemptionEvidence.Attempt.forClaim(UUID.randomUUID(),claim,BANK,
            ClaimAccount.digest(domain,BANK,"LOCAL:"+ClaimAccount.newToken()),domain);
        var authority=new ClaimRedemptionAuthority(db,domain,anchor);
        authority.authorize(new ClaimRedemptionAuthority.Request(a,iv.participant(),iv.keyId(),sponsor.keyId(),
            ownershipProof(a,iv,RedemptionEvidence.Role.IDENTITY_PROVIDER,from,until),
            ownershipProof(a,sponsor,RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION,from,until)));
        money.beginLocal(a.id());
        var before=new com.elepay.ipn.clearing.ClaimRecoveryWorker(runtime,BANK,32).backlog();
        claimStatus(a,"PROCESSING");
        var gen=KeyPairGenerator.getInstance("EC");gen.initialize(new ECGenParameterSpec("secp256r1"));
        var checker=new TestMandates.Signer(BANK,"noncredit-checker",sponsor.cert(),KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),gen.generateKeyPair());
        var att=KeyAttestation.issue(BANK,checker.keyId(),checker.pq().getPublic(),checker.ec().getPublic(),from,until,
            anchor.keyId(),schemePq.getPrivate(),schemeEc.getPrivate());
        try(var c=owner.getConnection()){
            try(var p=c.prepareStatement("INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,?,?,?,?,?)")){
                p.setString(1,BANK);p.setString(2,checker.keyId());p.setBytes(3,checker.pq().getPublic().getEncoded());p.setBytes(4,checker.ec().getPublic().getEncoded());
                p.setObject(5,from.atOffset(ZoneOffset.UTC));p.setObject(6,until.atOffset(ZoneOffset.UTC));p.executeUpdate();
            }
            try(var p=c.prepareStatement("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES(?,?,?)")){
                p.setString(1,BANK);p.setString(2,checker.keyId());p.setString(3,att.encode());p.executeUpdate();
            }
        }
        Instant at=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var e=new LocalNoncreditEvidence(claim.id(),a.id(),BANK,sponsor.keyId(),checker.keyId(),UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),
            claim.digest(domain),a.accountDigest(),claim.amount(),at,at);
        var cm=e.message(LocalNoncreditEvidence.Role.POSTING_CONTROL,domain);
        var rm=e.message(LocalNoncreditEvidence.Role.INDEPENDENT_RECONCILIATION,domain);
        var cp=TestMandates.sign(sponsor,cm.operation(),cm.requestId(),cm.timestamp(),cm.body());
        var rp=TestMandates.sign(checker,rm.operation(),rm.requestId(),rm.timestamp(),rm.body());
        var nc=new LocalNoncreditAuthority(db,domain,anchor);
        assertThrows(GeneralSecurityException.class,()->nc.confirm(e,cp.pq(),cp.ec(),rp.pq(),rp.ec()));
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_local_noncredit_keys(receiver,key_id,purpose) VALUES(?,?,'POSTING_CONTROL'),(?,?,'INDEPENDENT_RECONCILIATION')")){
            p.setString(1,BANK);p.setString(2,sponsor.keyId());p.setString(3,BANK);p.setString(4,checker.keyId());p.executeUpdate();
        }
        assertThrows(GeneralSecurityException.class,()->nc.confirm(e,cp.pq(),cp.ec(),cp.pq(),cp.ec()));
        var altered=new LocalNoncreditEvidence(e.claim(),e.attempt(),e.receiver(),e.controlKey(),e.reconcileKey(),e.closure(),e.controlReference(),e.reconcileReference(),
            e.intentDigest(),"f".repeat(64),e.amount(),e.closedAt(),e.signedAt());
        assertThrows(GeneralSecurityException.class,()->nc.confirm(altered,cp.pq(),cp.ec(),rp.pq(),rp.ec()));
        try(var workers=Executors.newFixedThreadPool(2)){
            var first=workers.submit(()->nc.confirm(e,cp.pq(),cp.ec(),rp.pq(),rp.ec()));
            var second=workers.submit(()->nc.confirm(e,cp.pq(),cp.ec(),rp.pq(),rp.ec()));
            assertEquals(e.closure(),first.get());assertEquals(first.get(),second.get());
        }
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_local_noncredit WHERE claim_id='"+claim.id()+"'").intValueExact());
        // A definitive closure leaves the unknown-outcome count and is reported as money still held after non-credit.
        var after=new com.elepay.ipn.clearing.ClaimRecoveryWorker(runtime,BANK,32).backlog();
        assertEquals(before.unknownLocalCredit()-1,after.unknownLocalCredit());
        assertEquals(before.noncreditHeld()+1,after.noncreditHeld());
        assertEquals(1,scalar(owner,"SELECT count(*) FROM claim_webhook_events WHERE claim_id='"+claim.id()+"' AND kind='LOCAL_NONCREDIT_ATTESTED'").intValueExact());
        verifyLocalDispatch(sponsor,a,"INQUIRY_ONLY","LOCAL_NONCREDIT_ATTESTED");
        Instant now=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var credit=new LocalClaimCredit(claim.id(),a.id(),BANK,sponsor.keyId(),UUID.randomUUID(),UUID.randomUUID(),claim.digest(domain),a.accountDigest(),claim.amount(),now,now);
        var m=credit.message(domain);var proof=TestMandates.sign(sponsor,m.operation(),m.requestId(),m.timestamp(),m.body());
        assertThrows(GeneralSecurityException.class,()->new LocalClaimCreditAuthority(db,domain,anchor).confirm(credit,proof.pq(),proof.ec()));
        // Partner status (V090): a definitive closure is NOT_CREDITED, never PROCESSING forever and never PAID.
        claimStatus(a,"NOT_CREDITED");
        assertEquals(ClaimReservations.State.LOCAL_PENDING,money.expire(claim.id()));
        assertEquals("P3501",assertThrows(SQLException.class,()->money.finishLocal(claim.id())).getSQLState());
        refused(runtime,"42501","SELECT * FROM id_claim_local_noncredit");
        assertEquals(0,reserved(BANK).compareTo(new BigDecimal("5")));assertTrue(store.reconcile());
    }
    private void claimStatus(RedemptionEvidence.Attempt a,String state)throws Exception{
        var m=new HybridVerifier.Message(BANK,"unused","ipn.claim.status",UUID.randomUUID(),Instant.now(),
            a.id().toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        var reply=new com.elepay.ipn.gateway.NativeParticipantApi(mandates.gatewayLogin(BANK)).respond(m);
        assertEquals(200,reply.status(),reply.json());
        assertTrue(reply.json().contains("\"route\":\"LOCAL\"")&&reply.json().contains("\"state\":\""+state+"\""),reply.json());
        assertTrue(reply.json().contains("\"paidAt\":null"),reply.json());
    }
    private void verifyLocalDispatch(TestMandates.Signer sponsor,RedemptionEvidence.Attempt a,String action,String state)throws Exception{
        byte[] body=a.id().toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        var signed=TestMandates.sign(sponsor,"ipn.claim.local.dispatch",UUID.randomUUID(),Instant.now(),body);
        ParticipantProtocol.validateBody(signed.message().operation(),body);
        assertTrue(mandates.gateway(sponsor.participant(),com.elepay.ipn.gateway.DebitMandates.standard())
            .authenticateTrustedFingerprint(sponsor.participant(),sponsor.cert(),signed.message(),signed.pq(),signed.ec()));
        var api=new com.elepay.ipn.gateway.NativeParticipantApi(mandates.gatewayLogin(sponsor.participant()));
        var reply=api.respond(signed.message());
        assertEquals(200,reply.status());assertTrue(reply.json().contains("\"action\":\""+action+"\""));
        assertTrue(reply.json().contains("\"state\":\""+state+"\""));assertTrue(reply.json().contains(a.accountDigest()));
        assertFalse(reply.json().contains("identityTag"));
        var other=new com.elepay.ipn.gateway.NativeParticipantApi(mandates.gatewayLogin("HOLD-RECEIVER"));
        var otherMessage=new HybridVerifier.Message("HOLD-RECEIVER","unused","ipn.claim.local.dispatch",UUID.randomUUID(),Instant.now(),body);
        assertEquals(404,other.respond(otherMessage).status());
        refused(runtime,"42501","SELECT * FROM gateway_claim_local_dispatch('"+sponsor.participant()+"','"+a.id()+"')");
    }
    private void verifyDiscovery(ClaimIntent local,PGSimpleDataSource authorityDb,TrustAnchor anchor,
            TestMandates.Signer bank,TestMandates.Signer iv,boolean available)throws Exception{
        var discovery=new ClaimDiscovery(authorityDb,domain,anchor);
        Instant now=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var r=new ClaimDiscoveryProof(UUID.randomUUID(),bank.participant(),bank.keyId(),iv.participant(),iv.keyId(),
            local.subject(),null,null,now,now,UUID.randomUUID(),UUID.randomUUID());
        var ip=discoverySign(r,iv,ClaimDiscoveryProof.Role.IDENTITY_PROVIDER);
        var bp=discoverySign(r,bank,ClaimDiscoveryProof.Role.REQUESTING_INSTITUTION);
        assertThrows(GeneralSecurityException.class,()->discovery.discover("HOLD-RECEIVER",r,ip.pq(),ip.ec(),bp.pq(),bp.ec()));
        if(available){
            // Ordinary participant and payout permissions alone cannot discover claims.
            assertThrows(GeneralSecurityException.class,()->discovery.discover(bank.participant(),r,ip.pq(),ip.ec(),bp.pq(),bp.ec()));
            try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_discovery_keys(participant,key_id) VALUES(?,?)")){
                p.setString(1,bank.participant());p.setString(2,bank.keyId());p.executeUpdate();
            }
        }
        var changed=new ClaimDiscoveryProof(r.request(),r.institution(),r.institutionKey(),r.provider(),r.providerKey(),
            new ClaimIdentity.Tag(1,"f".repeat(64)),r.afterClaim(),r.onlyClaim(),r.biometricAt(),r.issued(),r.identityReference(),r.bankReference());
        assertThrows(GeneralSecurityException.class,()->discovery.discover(bank.participant(),changed,ip.pq(),ip.ec(),bp.pq(),bp.ec()));
        var page=discovery.discover(bank.participant(),r,ip.pq(),ip.ec(),bp.pq(),bp.ec());
        assertEquals(available?1:0,page.claims().size());
        if(available){
            assertEquals(local.id(),page.claims().getFirst().claim());
            assertEquals(0,local.amount().compareTo(page.claims().getFirst().amount()));
        }
        assertNull(page.nextAfter());
        assertEquals("23505",assertThrows(SQLException.class,()->discovery.discover(bank.participant(),r,ip.pq(),ip.ec(),bp.pq(),bp.ec())).getSQLState());
        var absent=new ClaimDiscoveryProof(UUID.randomUUID(),bank.participant(),bank.keyId(),iv.participant(),iv.keyId(),
            new ClaimIdentity.Tag(1,"f".repeat(64)),null,null,now,now,UUID.randomUUID(),UUID.randomUUID());
        var absentI=discoverySign(absent,iv,ClaimDiscoveryProof.Role.IDENTITY_PROVIDER);
        var absentB=discoverySign(absent,bank,ClaimDiscoveryProof.Role.REQUESTING_INSTITUTION);
        assertTrue(discovery.discover(bank.participant(),absent,absentI.pq(),absentI.ec(),absentB.pq(),absentB.ec()).claims().isEmpty());
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_discovery_audit WHERE request_id='"+absent.request()+"'").intValueExact());
        var stale=new ClaimDiscoveryProof(UUID.randomUUID(),bank.participant(),bank.keyId(),iv.participant(),iv.keyId(),
            local.subject(),null,null,now.minusSeconds(301),now,UUID.randomUUID(),UUID.randomUUID());
        var staleI=discoverySign(stale,iv,ClaimDiscoveryProof.Role.IDENTITY_PROVIDER);
        var staleB=discoverySign(stale,bank,ClaimDiscoveryProof.Role.REQUESTING_INSTITUTION);
        assertThrows(GeneralSecurityException.class,()->discovery.discover(bank.participant(),stale,staleI.pq(),staleI.ec(),staleB.pq(),staleB.ec()));
        refused(runtime,"42501","SELECT * FROM id_claim_discovery_audit");
        refused(runtime,"42501","SELECT * FROM claim_discovery_context('"+bank.participant()+"','"+bank.keyId()+"','"+iv.participant()+"','"+iv.keyId()+"')");
    }
    private TestMandates.Signed discoverySign(ClaimDiscoveryProof r,TestMandates.Signer signer,ClaimDiscoveryProof.Role role)throws Exception{
        var message=r.message(role,domain);
        return TestMandates.sign(signer,message.operation(),message.requestId(),message.timestamp(),message.body());
    }
    private void verifyCredit(ClaimIntent claim,RedemptionEvidence.Attempt a,TestMandates.Signer bank,PGSimpleDataSource authorityDb,TrustAnchor anchor)throws Exception{
        String paymentHash,journalHash;Instant credited;
        try(var c=owner.getConnection();var p=c.prepareStatement("SELECT t.payload_hash,encode(j.entry_hash,'hex'),t.decided_at FROM transfers t JOIN journal j ON j.transfer=t.id WHERE t.id=?")){
            p.setObject(1,a.id());try(var row=p.executeQuery()){
                assertTrue(row.next());paymentHash=row.getString(1);journalHash=row.getString(2);
                credited=row.getObject(3,OffsetDateTime.class).toInstant().plus(1,ChronoUnit.MICROS);
            }
        }
        Instant signed=Instant.now().truncatedTo(ChronoUnit.MICROS);
        UUID posting=UUID.randomUUID();
        var receipt=new ClaimCreditReceipt(claim.id(),a.id(),bank.participant(),bank.keyId(),UUID.randomUUID(),posting,
            claim.digest(domain),a.accountDigest(),claim.amount(),paymentHash,journalHash,credited,signed);
        var proof=TestMandates.sign(bank,receipt.message(domain).operation(),receipt.reference(),signed,receipt.message(domain).body());
        var credit=new ClaimCreditAuthority(authorityDb,domain,anchor);
        assertThrows(GeneralSecurityException.class,()->credit.confirm(receipt,proof.pq(),proof.ec()));
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_credit_keys(receiver,key_id) VALUES(?,?)")){
            p.setString(1,bank.participant());p.setString(2,bank.keyId());p.executeUpdate();
        }
        var changed=new ClaimCreditReceipt(claim.id(),a.id(),bank.participant(),bank.keyId(),receipt.reference(),posting,
            claim.digest(domain),"d".repeat(64),claim.amount(),paymentHash,journalHash,credited,signed);
        assertThrows(GeneralSecurityException.class,()->credit.confirm(changed,proof.pq(),proof.ec()));
        var result=credit.confirm(receipt,proof.pq(),proof.ec());
        assertEquals("BENEFICIARY_CREDIT_ATTESTED",result.state());
        assertEquals(result,credit.confirm(receipt,proof.pq(),proof.ec()));
        Instant retryTime=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var retry=new ClaimCreditReceipt(claim.id(),a.id(),bank.participant(),bank.keyId(),UUID.randomUUID(),posting,
            claim.digest(domain),a.accountDigest(),claim.amount(),paymentHash,journalHash,credited,retryTime);
        var retryProof=TestMandates.sign(bank,retry.message(domain).operation(),retry.reference(),retryTime,retry.message(domain).body());
        assertEquals(result,credit.confirm(retry,retryProof.pq(),retryProof.ec()));
        var conflict=new ClaimCreditReceipt(claim.id(),a.id(),bank.participant(),bank.keyId(),UUID.randomUUID(),UUID.randomUUID(),
            claim.digest(domain),a.accountDigest(),claim.amount(),paymentHash,journalHash,credited,retryTime);
        var conflictingProof=TestMandates.sign(bank,conflict.message(domain).operation(),conflict.reference(),retryTime,conflict.message(domain).body());
        assertEquals("23505",assertThrows(SQLException.class,()->credit.confirm(conflict,conflictingProof.pq(),conflictingProof.ec())).getSQLState());
        assertEquals(1,scalar(owner,"SELECT count(*) FROM id_claim_credit_receipts WHERE claim_id='"+claim.id()+"'").intValueExact());
        refused(runtime,"42501","SELECT * FROM id_claim_credit_receipts");
        refused(runtime,"42501","UPDATE id_claim_credit_receipts SET amount=1");
        assertEquals(0,total(bank.participant()).compareTo(new BigDecimal("1040")));
    }
    private UUID admit(TestMandates.Signer signer,String op,String target,String msg,Instant at,String xml)throws Exception{
        var profile=new com.elepay.ipn.iso.IsoProfile();
        byte[] body=com.elepay.ipn.iso.IsoEnvelope.pack(com.elepay.ipn.iso.IsoEnvelope.header(signer.participant(),target,com.elepay.ipn.iso.IsoProfile.versionFor(op),msg,at),
            xml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        UUID req=UUID.randomUUID();var signed=TestMandates.sign(signer,op,req,Instant.now(),body);
        assertTrue(mandates.gateway(signer.participant(),com.elepay.ipn.gateway.DebitMandates.iso20022(profile))
            .authenticateTrustedFingerprint(signer.participant(),signer.cert(),signed.message(),signed.pq(),signed.ec()));
        mandates.verify(signer.participant(),req);return req;
    }
    private static String shortId(){return UUID.randomUUID().toString().replace("-","");}
    private static String agent(String name,String member){
        return "<"+name+"><FinInstnId><ClrSysMmbId><MmbId>"+member+"</MmbId></ClrSysMmbId></FinInstnId></"+name+">";
    }
    private static String doc(String version,String root,String contents){
        return "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:"+version+"\"><"+root+">"+contents+"</"+root+"></Document>";
    }
    private static String credit(UUID id,String msg,String end,String tx,Instant at,String sender,String receiver,String token,String amount){
        String day=at.atZone(ZoneId.of("Africa/Accra")).toLocalDate().toString();
        String g="<GrpHdr><MsgId>"+msg+"</MsgId><CreDtTm>"+at+"</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+
            "</CtrlSum><TtlIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</TtlIntrBkSttlmAmt><IntrBkSttlmDt>"+day+"</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"+
            agent("InstgAgt",sender)+agent("InstdAgt",receiver)+"</GrpHdr>";
        String t="<CdtTrfTxInf><PmtId><EndToEndId>"+end+"</EndToEndId><TxId>"+tx+"</TxId><UETR>"+id+
            "</UETR></PmtId><IntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Test Sponsor</Nm></Dbtr><DbtrAcct><Id><Othr><Id>TEST1</Id></Othr></Id></DbtrAcct>"+
            agent("DbtrAgt",sender)+agent("CdtrAgt",receiver)+"<Cdtr><Nm>Test Recipient</Nm></Cdtr><CdtrAcct><Id><Othr><Id>"+token+"</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>";
        return doc(com.elepay.ipn.iso.IsoProfile.CREDIT,"FIToFICstmrCdtTrf",g+t+
            "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\"><Channel>DIGITAL</Channel><PayeeAddedAt>UNKNOWN</PayeeAddedAt></CustomerSecurity></Envlp></SplmtryData>");
    }
    private static String status(UUID id,String msg,String end,String tx,String reply,Instant at,String receiver){
        String h="<GrpHdr><MsgId>"+reply+"</MsgId><CreDtTm>"+at+"</CreDtTm>"+agent("InstgAgt",receiver)+agent("InstdAgt","IPN")+"</GrpHdr>";
        String original="<OrgnlGrpInf><OrgnlMsgId>"+msg+"</OrgnlMsgId><OrgnlMsgNmId>"+com.elepay.ipn.iso.IsoProfile.CREDIT+
            "</OrgnlMsgNmId></OrgnlGrpInf><OrgnlEndToEndId>"+end+"</OrgnlEndToEndId><OrgnlTxId>"+tx+"</OrgnlTxId><OrgnlUETR>"+id+"</OrgnlUETR>";
        return doc(com.elepay.ipn.iso.IsoProfile.STATUS,"FIToFIPmtStsRpt",h+"<TxInfAndSts>"+original+"<TxSts>ACSP</TxSts></TxInfAndSts>");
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
        return requestAt(i,k,Instant.now().truncatedTo(ChronoUnit.MICROS));
    }
    private ClaimFundingAuthorization.Request requestAt(ClaimIntent i,TestMandates.Signer k,Instant at)throws Exception{
        UUID rid=UUID.randomUUID();
        String digest=i.digest(domain);
        var m=ClaimFundingAuthorization.message(i.id(),rid,BANK,k.keyId(),k.cert(),at,digest,domain);
        var signed=TestMandates.sign(k,m.operation(),rid,at,m.body());
        return new ClaimFundingAuthorization.Request(i.id(),rid,BANK,k.keyId(),k.cert(),at,digest,signed.pq(),signed.ec());
    }
    private PGSimpleDataSource login(String user,String password){
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);return db;
    }
}
