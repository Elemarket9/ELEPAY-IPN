package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.gateway.NativeParticipantApi;
import com.elepay.ipn.kernel.*;
import com.elepay.ipn.ledger.ClaimReservations;
import com.elepay.ipn.proof.*;
import com.elepay.ipn.portal.PortalReads;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The four partner steps over the real participant gateway (V089): find a claim by reference for a verified person,
 * redeem it into an owned account, follow it, and confirm the customer credit. The bank / mobile money issuer runs
 * its own NIA identity check under a separate institution-operated identity credential.
 */
final class ClaimGatewayAdversarialTest extends AdversarialFixture {
    private static final String SPONSOR="GW-SPONSOR",MOMO="GW-MOMO",OTHER="GW-OTHER";
    private final SigningDomain domain=SigningDomain.development();

    @Test void partnerFindsRedeemsFollowsAndConfirmsAClaimThroughTheGateway()throws Exception{
        participant(SPONSOR,"1000");participant(MOMO,"1000");participant(OTHER,"1000");
        exec(owner,"CREATE ROLE test_gw_intake LOGIN NOSUPERUSER CONNECTION LIMIT 4 IN ROLE ipn_claim_intake PASSWORD 'disposable-gw-intake-password'");
        exec(owner,"CREATE ROLE test_gw_authority LOGIN NOSUPERUSER CONNECTION LIMIT 6 IN ROLE ipn_authority PASSWORD 'disposable-gw-authority-password'");
        var intakeDb=login("test_gw_intake","disposable-gw-intake-password");
        var authorityDb=login("test_gw_authority","disposable-gw-authority-password");
        var schemePq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();var schemeEc=ec();
        var anchor=new TrustAnchor("gw-scheme",schemePq.getPublic(),schemeEc.getPublic());
        Instant from=Instant.now().minusSeconds(120),until=Instant.now().plusSeconds(3600);
        var sponsor=mandates.signer(SPONSOR);var momo=mandates.signer(MOMO);var other=mandates.signer(OTHER);
        for(var s:new TestMandates.Signer[]{sponsor,momo,other}){
            var att=KeyAttestation.issue(s.participant(),s.keyId(),s.pq().getPublic(),s.ec().getPublic(),from,until,anchor.keyId(),schemePq.getPrivate(),schemeEc.getPrivate());
            try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES(?,?,?)")){
                p.setString(1,s.participant());p.setString(2,s.keyId());p.setString(3,att.encode());p.executeUpdate();
            }
        }
        for(var s:new TestMandates.Signer[]{momo,other}){
            exec(owner,"INSERT INTO claim_payout_keys(receiver,key_id,institution_type) VALUES('"+s.participant()+"','"+s.keyId()+"','EMI')");
            exec(owner,"INSERT INTO claim_discovery_keys(participant,key_id) VALUES('"+s.participant()+"','"+s.keyId()+"')");
        }
        exec(owner,"INSERT INTO claim_credit_keys(receiver,key_id) VALUES('"+MOMO+"','"+momo.keyId()+"')");
        // MTN-style: the mobile money issuer is itself onboarded to NIA verification and operates a separate
        // identity credential. It is never its payment key.
        var idPq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();var idEc=ec();
        var identity=new TestMandates.Signer("IVSP-GW-MOMO","momo-nia","0".repeat(64),idPq,idEc);
        var idAtt=KeyAttestation.issue(identity.participant(),identity.keyId(),idPq.getPublic(),idEc.getPublic(),from,until,anchor.keyId(),schemePq.getPrivate(),schemeEc.getPrivate());
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO claim_ivsp_keys(provider,key_id,ml_dsa,ecdsa,valid_from,valid_until,attestation,operated_by) VALUES(?,?,?,?,?,?,?,?)")){
            p.setString(1,identity.participant());p.setString(2,identity.keyId());p.setBytes(3,idPq.getPublic().getEncoded());p.setBytes(4,idEc.getPublic().getEncoded());
            p.setObject(5,from.atOffset(ZoneOffset.UTC));p.setObject(6,until.atOffset(ZoneOffset.UTC));p.setString(7,idAtt.encode());p.setString(8,MOMO);p.executeUpdate();
        }
        refused(owner,"23514","UPDATE claim_ivsp_keys SET operated_by='"+OTHER+"' WHERE provider='"+identity.participant()+"'");

        var intake=new ClaimIntake(intakeDb,domain);var funding=new ClaimFundingAuthority(authorityDb,domain,anchor);var money=new ClaimReservations(runtime);
        String card="GHA-000000001-0";
        var tagger=new ClaimIdentity(1,javax.crypto.KeyGenerator.getInstance("HmacSHA256").generateKey(),null,domain);
        var tag=tagger.tag(card);
        var claim=intent("60",tag);var second=intent("15",tag);
        String platformCert=java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(UUID.randomUUID().toString().getBytes(StandardCharsets.US_ASCII)));
        exec(owner,"INSERT INTO claim_platform_principals(login,platform,sponsor,certificate,allow_domestic,allow_foreign,valid_from,valid_until) VALUES"
            +"('test_gw_intake','PLATFORM-GW','GW-SPONSOR','"+platformCert+"',true,false,now()-interval '1 hour',now()+interval '1 hour')");
        var platform=new PlatformClaims(intakeDb,domain,tagger);
        var submitted=platform.submit(platformCert,new PlatformClaims.Instruction(claim.id(),claim.platformReference(),card,
            claim.amount(),claim.purpose(),claim.expiresAt(),null));
        assertEquals("PENDING_FUNDING",submitted.state());
        assertEquals(claim.id(),submitted.claim());
        intake.submit(second);
        var sponsorReads=new SponsorFundingReads(authorityDb,domain);
        UUID originalFunding=null;
        for(var i:new ClaimIntent[]{claim,second}){
            var req=funding(i,sponsor);
            if(i.id().equals(claim.id()))originalFunding=req.request();
            var pending=sponsorReads.status(SPONSOR,sponsor.cert(),i.id(),req.request()).orElseThrow();
            assertEquals("PENDING_FUNDING",pending.state());assertFalse(pending.requestRecorded());
            assertEquals(i.digest(domain),pending.intentDigest());assertEquals(i.platformReference(),pending.platformReference());
            assertFalse(pending.json().contains(tag.digest()));
            assertTrue(sponsorReads.status(OTHER,other.cert(),i.id(),req.request()).isEmpty());
            assertTrue(sponsorReads.status(SPONSOR,other.cert(),i.id(),req.request()).isEmpty());
            funding.authorize(req);
            var authorized=sponsorReads.status(SPONSOR,sponsor.cert(),i.id(),req.request()).orElseThrow();
            assertEquals("AUTHORIZED_NOT_RESERVED",authorized.state());assertTrue(authorized.requestRecorded());
            assertEquals(req.request(),authorized.effectiveRequest());assertNull(authorized.reservedAt());
            assertEquals(ClaimReservations.State.RESERVED,money.reserve(i.id()));
            var reserved=sponsorReads.status(SPONSOR,sponsor.cert(),i.id(),req.request()).orElseThrow();
            assertEquals("RESERVED",reserved.state());assertNotNull(reserved.reservedAt());
            var unmatched=sponsorReads.status(SPONSOR,sponsor.cert(),i.id(),UUID.randomUUID()).orElseThrow();
            assertFalse(unmatched.requestRecorded());assertEquals("RESERVED",unmatched.state());
        }
        refused(runtime,"42501","SELECT * FROM claim_sponsor_funding_status('"+SPONSOR+"','"+sponsor.cert()+"','"+claim.id()+"','"+originalFunding+"')");
        refused(intakeDb,"42501","SELECT * FROM claim_sponsor_funding_status('"+SPONSOR+"','"+sponsor.cert()+"','"+claim.id()+"','"+originalFunding+"')");
        var worker=new ClaimGatewayWorker(authorityDb,domain,anchor);worker.checkReady();

        // Step 1-2: find the payment by its claim reference, for the biometrically verified person only.
        UUID lookup=submit(momo,"ipn.claim.lookup",lookupBody(momo,identity,tag,claim.id()));
        assertEquals(202,read(MOMO,"ipn.claim.result",lookup).status());
        assertEquals(1,worker.backlog());
        var pass=worker.runOnce(10);assertEquals(1,pass.completed(),pass.toString());
        var found=read(MOMO,"ipn.claim.result",lookup);
        assertEquals(200,found.status());assertTrue(found.json().contains("\"outcome\":\"COMPLETED\""),found.json());
        assertTrue(found.json().contains(claim.id().toString()));assertTrue(found.json().contains(claim.digest(domain)));
        assertFalse(found.json().contains(second.id().toString()),"a reference lookup returns only that claim");
        assertFalse(found.json().contains(tag.digest()),"no identity tag in a partner response");
        // Feed the actual gateway result through the production presentation adapter. Native result remains unchanged.
        var portalReads=new PortalReads((operation,body)->{
            assertEquals(ParticipantClient.Operation.CLAIM_RESULT,operation);
            assertEquals(lookup.toString(),new String(body,StandardCharsets.US_ASCII));
            return new ParticipantClient.VerifiedResponse(found.status(),found.json().getBytes(StandardCharsets.US_ASCII));
        },Clock.systemUTC());
        String safe=portalReads.inquiry(PortalReads.Inquiry.CLAIM_RESULT,UUID.randomUUID().toString(),lookup.toString());
        assertTrue(safe.contains(claim.id().toString()));
        assertTrue(safe.contains("\"amount\":\"60.0000\""));
        assertFalse(safe.contains(claim.digest(domain)));
        assertFalse(safe.contains("intentDigest"));assertFalse(safe.contains("nativeBodyBase64"));assertFalse(safe.contains(card));

        assertEquals(404,read(OTHER,"ipn.claim.result",lookup).status());
        // Another institution cannot borrow the issuer's own identity credential.
        UUID borrowed=submit(other,"ipn.claim.lookup",lookupBody(other,identity,tag,null));
        worker.runOnce(10);assertRejected(OTHER,borrowed,"evidence_rejected");
        // A wrong person (different tag) learns nothing from a known reference.
        UUID stranger=submit(momo,"ipn.claim.lookup",lookupBody(momo,identity,new ClaimIdentity.Tag(1,"c".repeat(64)),claim.id()));
        worker.runOnce(10);
        assertTrue(read(MOMO,"ipn.claim.result",stranger).json().contains("\"claims\":[]"));

        // Step 3: confirm the payout destination; ownership and identity are both bound to this attempt.
        String token=ClaimAccount.newToken();
        var attempt=RedemptionEvidence.Attempt.forClaim(UUID.randomUUID(),claim,MOMO,ClaimAccount.digest(domain,MOMO,"LOCAL:"+token),domain);
        UUID forged=submit(momo,"ipn.claim.redeem",redeemBody(attempt,identity,other,momo.keyId(),from,until));
        UUID garbled=submit(momo,"ipn.claim.redeem",redeemBody(attempt,identity,momo,momo.keyId(),from,until).replaceFirst("^[^|]+","not-a-uuid"));
        worker.runOnce(10);
        assertRejected(MOMO,forged,"evidence_rejected");assertRejected(MOMO,garbled,"malformed");
        assertEquals(404,read(MOMO,"ipn.claim.status",attempt.id()).status());
        UUID redeem=submit(momo,"ipn.claim.redeem",redeemBody(attempt,identity,momo,momo.keyId(),from,until));
        worker.runOnce(10);
        var authorized=read(MOMO,"ipn.claim.result",redeem);
        assertTrue(authorized.json().contains("\"state\":\"AUTHORIZED_NOT_PAID\""),authorized.json());
        assertStatus(MOMO,attempt.id(),"AUTHORIZED");assertStatus(SPONSOR,attempt.id(),"AUTHORIZED");
        var expected=new ClaimPartnerClient.AttemptReference(claim.id(),attempt.id(),MOMO,claim.amount());
        assertFalse(sdkStatus(MOMO,expected).orElseThrow().beneficiaryCreditConfirmed());
        assertTrue(sdkStatus(OTHER,expected).isEmpty());
        var wrong=new ClaimPartnerClient.AttemptReference(claim.id(),attempt.id(),MOMO,new BigDecimal("61"));
        assertThrows(java.io.IOException.class,()->sdkStatus(MOMO,wrong));
        var wrongClaim=new ClaimPartnerClient.AttemptReference(second.id(),attempt.id(),MOMO,claim.amount());
        assertThrows(java.io.IOException.class,()->sdkStatus(MOMO,wrongClaim));
        assertEquals(404,read(OTHER,"ipn.claim.status",attempt.id()).status());

        // Step 4: the sponsor's ordinary signed payment converts the hold; Paid only after the credit receipt.
        var processor=new com.elepay.ipn.clearing.IsoClearingProcessor(runtime,new com.elepay.ipn.iso.IsoProfile());
        Instant at=Instant.now();String msg=shortId(),end=shortId(),tx=shortId();
        UUID debit=admit(sponsor,"pacs.008",MOMO,msg,at,creditXml(attempt.id(),msg,end,tx,at,SPONSOR,MOMO,token,"60.00"));
        assertEquals("PDNG",processor.process(SPONSOR,debit).status());
        assertStatus(MOMO,attempt.id(),"PROCESSING");
        String reply=shortId();Instant decided=Instant.now();
        UUID accept=admit(momo,"pacs.002","IPN",reply,decided,statusXml(attempt.id(),msg,end,tx,reply,decided,MOMO));
        assertEquals("ACSC",processor.process(MOMO,accept).status());
        assertStatus(MOMO,attempt.id(),"PROCESSING");
        assertEquals("INTERBANK_SETTLED",platform.status(platformCert,claim.platformReference()).orElseThrow().state());
        assertFalse(sdkStatus(MOMO,expected).orElseThrow().beneficiaryCreditConfirmed());
        String paymentHash,journalHash;Instant credited;
        try(var c=owner.getConnection();var p=c.prepareStatement("SELECT t.payload_hash,encode(j.entry_hash,'hex'),t.decided_at FROM transfers t JOIN journal j ON j.transfer=t.id WHERE t.id=?")){
            p.setObject(1,attempt.id());
            try(var row=p.executeQuery()){assertTrue(row.next());paymentHash=row.getString(1);journalHash=row.getString(2);
                credited=row.getObject(3,OffsetDateTime.class).toInstant().plus(1,ChronoUnit.MICROS);}
        }
        Instant signed=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var receipt=new ClaimCreditReceipt(claim.id(),attempt.id(),MOMO,momo.keyId(),UUID.randomUUID(),UUID.randomUUID(),
            claim.digest(domain),attempt.accountDigest(),claim.amount(),paymentHash,journalHash,credited,signed);
        var proof=TestMandates.sign(momo,receipt.message(domain).operation(),receipt.reference(),signed,receipt.message(domain).body());
        String creditBody=new String(ClaimPartnerBodies.credit(receipt,
            new RedemptionEvidence.Signed(receipt.reference(),signed,proof.pq(),proof.ec())),StandardCharsets.US_ASCII);
        UUID wrongAmount=submit(momo,"ipn.claim.credit.submit",creditBody.replace("|"+receipt.amount().toPlainString()+"|","|61|"));
        worker.runOnce(10);assertRejected(MOMO,wrongAmount,"evidence_rejected");
        assertStatus(MOMO,attempt.id(),"PROCESSING");
        UUID confirm=submit(momo,"ipn.claim.credit.submit",creditBody);
        worker.runOnce(10);
        assertTrue(read(MOMO,"ipn.claim.result",confirm).json().contains("BENEFICIARY_CREDIT_ATTESTED"));
        var paid=assertStatus(MOMO,attempt.id(),"PAID");assertTrue(paid.contains("\"paidAt\":\""+credited));
        assertStatus(SPONSOR,attempt.id(),"PAID");
        assertTrue(sdkStatus(MOMO,expected).orElseThrow().beneficiaryCreditConfirmed());
        assertEquals(credited,sdkStatus(SPONSOR,expected).orElseThrow().paidAt());
        assertEquals("BENEFICIARY_CREDIT_ATTESTED",platform.status(platformCert,claim.platformReference()).orElseThrow().state());
        assertEquals(0,total(MOMO).compareTo(new BigDecimal("1060")));
        assertEquals(0,total(SPONSOR).compareTo(new BigDecimal("940")));
        assertTrue(store.reconcile());

        // The scheme can stop accepting institution-run identity checks at once.
        exec(owner,"UPDATE ipn_settings SET value=0 WHERE key='claim_institution_identity_verification'");
        try{
            UUID refused=submit(momo,"ipn.claim.lookup",lookupBody(momo,identity,tag,second.id()));
            worker.runOnce(10);assertRejected(MOMO,refused,"evidence_rejected");
        }finally{exec(owner,"UPDATE ipn_settings SET value=1 WHERE key='claim_institution_identity_verification'");}

        // Privilege boundaries: neither the clearing runtime nor a gateway login can verify or record outcomes.
        refused(runtime,"42501","SELECT * FROM claim_gateway_pending(10)");
        refused(runtime,"42501","SELECT * FROM claim_gateway_results");
        refused(mandates.gatewayLogin(MOMO),"42501","SELECT claim_gateway_record('"+MOMO+"','"+lookup+"','COMPLETED',NULL,'{}')");
        refused(mandates.gatewayLogin(MOMO),"42501","SELECT * FROM gateway_claim_status('"+SPONSOR+"','"+attempt.id()+"')");
        refused(authorityDb,"42501","SELECT ipn_claim_reserve('"+second.id()+"')");
        refused(owner,"P0001","UPDATE claim_gateway_results SET outcome='REJECTED'");
        assertEquals(0,worker.backlog());
        // Lookup results commit with the proof consumption: exactly one outcome per lookup, never a consumed proof without one.
        assertEquals(0,scalar(owner,"SELECT count(*) FROM id_claim_discovery_audit d WHERE d.institution IN ('"+MOMO+"','"+OTHER+"') AND NOT EXISTS("
            +"SELECT 1 FROM claim_gateway_results r JOIN ingress_inbox i USING(participant,request_id) WHERE r.operation='ipn.claim.lookup' AND r.outcome='COMPLETED' "
            +"AND position(d.request_id::text IN convert_from(i.body,'UTF8'))=1)").intValueExact());

        // Failures that are not the partner's fault are retried, never turned into a permanent rejection.
        for(String state:new String[]{"P3001","P1401","42501","40001","40P01","57014","55P03","08006",null})
            assertNull(ClaimGatewayWorker.refusal(state),String.valueOf(state));
        assertEquals("conflict",ClaimGatewayWorker.refusal("23505"));assertEquals("evidence_expired",ClaimGatewayWorker.refusal("P3503"));
        assertEquals("claim_busy",ClaimGatewayWorker.refusal("P3407"));assertEquals("unavailable",ClaimGatewayWorker.refusal("P3501"));

        retention(momo,lookup);
    }
    /** Lookup and redemption bodies carry the protected identity tag: erased after retention once processed (V043 rule). */
    private void retention(TestMandates.Signer momo,UUID recent)throws Exception{
        UUID old=UUID.randomUUID(),waiting=UUID.randomUUID(),oldCredit=UUID.randomUUID();
        String row="WITH t AS (SELECT date_trunc('second',clock_timestamp())-interval '3 days' AS at) "
            +"INSERT INTO authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_at_exact,verified_at,accepted_at) "
            +"SELECT '"+MOMO+"','%s','"+momo.keyId()+"','"+momo.cert()+"','%s',decode(repeat('00',32),'hex'),t.at,to_char(t.at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),t.at,t.at FROM t";
        String body="INSERT INTO ingress_inbox VALUES('"+MOMO+"','%s',convert_to('%s','UTF8'),decode(repeat('00',3309),'hex'),decode(repeat('00',8),'hex'))";
        for(var r:new String[][]{{old.toString(),"ipn.claim.lookup"},{waiting.toString(),"ipn.claim.redeem"},{oldCredit.toString(),"ipn.claim.credit.submit"}}){
            exec(owner,String.format(row,r[0],r[1]));exec(owner,String.format(body,r[0],"x|"+"b".repeat(64)+"|y"));
        }
        // old and oldCredit were processed; waiting is still queued for the claim gateway authority.
        exec(owner,"DELETE FROM claim_gateway_queue WHERE request_id IN ('"+old+"','"+oldCredit+"')");
        refused(owner,"55000","UPDATE ingress_inbox SET body=convert_to('ERASED','UTF8') WHERE request_id='"+recent+"'");
        exec(owner,"UPDATE ipn_settings SET value=86400 WHERE key='claim_submission_retention_seconds'");
        try{
            try(var c=runtime.getConnection();var p=c.prepareStatement("SELECT ipn_erase_expired_personal_data()");var r=p.executeQuery()){r.next();assertTrue(r.getInt(1)>=1);}
            assertEquals(1,scalar(owner,"SELECT count(*) FROM ingress_inbox WHERE request_id='"+old+"' AND body=convert_to('ERASED','UTF8')").intValueExact(),"expired processed lookup erased");
            assertEquals(0,scalar(owner,"SELECT count(*) FROM ingress_inbox WHERE request_id='"+waiting+"' AND body=convert_to('ERASED','UTF8')").intValueExact(),"queued submission kept until processed");
            assertEquals(0,scalar(owner,"SELECT count(*) FROM ingress_inbox WHERE request_id='"+recent+"' AND body=convert_to('ERASED','UTF8')").intValueExact(),"recent lookup kept");
            assertEquals(0,scalar(owner,"SELECT count(*) FROM ingress_inbox WHERE request_id='"+oldCredit+"' AND body=convert_to('ERASED','UTF8')").intValueExact(),"credit receipts carry no identity tag and are kept");
            assertEquals(1,scalar(owner,"SELECT count(*) FROM authenticated_requests WHERE request_id='"+old+"'").intValueExact(),"request trail kept");
            refused(owner,"55000","UPDATE ingress_inbox SET body=convert_to('ERASED','UTF8') WHERE request_id='"+waiting+"'");
        }finally{
            exec(owner,"UPDATE ipn_settings SET value=2592000 WHERE key='claim_submission_retention_seconds'");
            exec(owner,"DELETE FROM claim_gateway_queue WHERE request_id='"+waiting+"'");
        }
    }

    private String lookupBody(TestMandates.Signer bank,TestMandates.Signer identity,ClaimIdentity.Tag tag,UUID only)throws Exception{
        Instant now=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var r=new ClaimDiscoveryProof(UUID.randomUUID(),bank.participant(),bank.keyId(),identity.participant(),identity.keyId(),
            tag,null,only,now,now,UUID.randomUUID(),UUID.randomUUID());
        var i=sign(identity,r.message(ClaimDiscoveryProof.Role.IDENTITY_PROVIDER,domain));
        var b=sign(bank,r.message(ClaimDiscoveryProof.Role.REQUESTING_INSTITUTION,domain));
        return new String(ClaimPartnerBodies.lookup(r,
            new RedemptionEvidence.Signed(r.identityReference(),now,i.pq(),i.ec()),
            new RedemptionEvidence.Signed(r.bankReference(),now,b.pq(),b.ec())),StandardCharsets.US_ASCII);
    }
    private String redeemBody(RedemptionEvidence.Attempt a,TestMandates.Signer identity,TestMandates.Signer owner,String receiverKey,Instant from,Instant until)throws Exception{
        var i=evidence(a,identity,RedemptionEvidence.Role.IDENTITY_PROVIDER,from,until);
        var o=evidence(a,owner,RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION,from,until);
        return new String(ClaimPartnerBodies.redeem(a,identity.participant(),identity.keyId(),receiverKey,i,o),StandardCharsets.US_ASCII);
    }
    private RedemptionEvidence.Signed evidence(RedemptionEvidence.Attempt a,TestMandates.Signer k,RedemptionEvidence.Role role,Instant from,Instant until)throws Exception{
        UUID reference=UUID.randomUUID();Instant issued=Instant.now().truncatedTo(ChronoUnit.MICROS);
        var keys=new HybridVerifier.Keys(k.participant(),k.keyId(),k.pq().getPublic(),k.ec().getPublic(),from,until,false);
        var m=RedemptionEvidence.message(a,new RedemptionEvidence.Authority(role,keys),reference,issued,domain);
        var s=TestMandates.sign(k,m.operation(),reference,issued,m.body());
        return new RedemptionEvidence.Signed(reference,issued,s.pq(),s.ec());
    }
    private static TestMandates.Signed sign(TestMandates.Signer s,HybridVerifier.Message m)throws Exception{
        return TestMandates.sign(s,m.operation(),m.requestId(),m.timestamp(),m.body());
    }
    private UUID submit(TestMandates.Signer s,String op,String body)throws Exception{
        byte[] bytes=body.getBytes(StandardCharsets.US_ASCII);
        ParticipantProtocol.validateBody(op,bytes);
        UUID request=UUID.randomUUID();var signed=TestMandates.sign(s,op,request,Instant.now(),bytes);
        assertTrue(mandates.gateway(s.participant(),DebitMandates.standard()).authenticateTrustedFingerprint(s.participant(),s.cert(),signed.message(),signed.pq(),signed.ec()));
        var reply=new NativeParticipantApi(mandates.gatewayLogin(s.participant())).respond(signed.message());
        assertEquals(202,reply.status());assertTrue(reply.json().contains(request.toString()));
        return request;
    }
    private NativeParticipantApi.Reply read(String participant,String op,UUID value)throws Exception{
        var m=new HybridVerifier.Message(participant,"unused",op,UUID.randomUUID(),Instant.now(),value.toString().getBytes(StandardCharsets.US_ASCII));
        return new NativeParticipantApi(mandates.gatewayLogin(participant)).respond(m);
    }
    private void assertRejected(String participant,UUID request,String expected)throws Exception{
        var r=read(participant,"ipn.claim.result",request);
        assertEquals(200,r.status(),r.json());
        assertTrue(r.json().contains("\"outcome\":\"REJECTED\"")&&r.json().contains("\"error\":\""+expected+"\""),r.json());
    }
    // Contract check against the actual native gateway response. Signature verification is exercised separately
    // by ParticipantClient transport tests; this test does not pretend the direct API call is signed transport.
    private java.util.Optional<ClaimPartnerClient.AttemptStatus> sdkStatus(String participant,ClaimPartnerClient.AttemptReference expected)throws Exception{
        var r=read(participant,"ipn.claim.status",expected.attempt());
        return ClaimPartnerClient.parseVerifiedStatus(new ParticipantClient.VerifiedResponse(r.status(),r.json().getBytes(StandardCharsets.US_ASCII)),expected);
    }
    private String assertStatus(String participant,UUID attempt,String state)throws Exception{
        var r=read(participant,"ipn.claim.status",attempt);
        assertEquals(200,r.status(),r.json());assertTrue(r.json().contains("\"state\":\""+state+"\""),r.json());
        assertTrue(r.json().contains("\"route\":\"INTERBANK\""));assertFalse(r.json().contains("LOCAL:C-"));
        return r.json();
    }
    private ClaimIntent intent(String amount,ClaimIdentity.Tag tag){
        return new ClaimIntent(UUID.randomUUID(),"PLATFORM-GW",UUID.randomUUID(),SPONSOR,tag,new BigDecimal(amount),
            ClaimIntent.Purpose.CREATOR_EARNINGS,Instant.now().plusSeconds(900).truncatedTo(ChronoUnit.MICROS));
    }
    private ClaimFundingAuthorization.Request funding(ClaimIntent i,TestMandates.Signer k)throws Exception{
        UUID rid=UUID.randomUUID();Instant at=Instant.now().truncatedTo(ChronoUnit.MICROS);String digest=i.digest(domain);
        var m=ClaimFundingAuthorization.message(i.id(),rid,SPONSOR,k.keyId(),k.cert(),at,digest,domain);
        var s=TestMandates.sign(k,m.operation(),rid,at,m.body());
        return new ClaimFundingAuthorization.Request(i.id(),rid,SPONSOR,k.keyId(),k.cert(),at,digest,s.pq(),s.ec());
    }
    private PGSimpleDataSource login(String user,String password){
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);
        db.setConnectTimeout(5);db.setSocketTimeout(30);return db;
    }
    private static KeyPair ec()throws Exception{
        var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));return g.generateKeyPair();
    }
    private UUID admit(TestMandates.Signer signer,String op,String target,String msg,Instant at,String xml)throws Exception{
        var profile=new com.elepay.ipn.iso.IsoProfile();
        byte[] body=com.elepay.ipn.iso.IsoEnvelope.pack(com.elepay.ipn.iso.IsoEnvelope.header(signer.participant(),target,com.elepay.ipn.iso.IsoProfile.versionFor(op),msg,at),
            xml.getBytes(StandardCharsets.UTF_8));
        UUID req=UUID.randomUUID();var signed=TestMandates.sign(signer,op,req,Instant.now(),body);
        assertTrue(mandates.gateway(signer.participant(),DebitMandates.iso20022(profile))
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
    private static String creditXml(UUID id,String msg,String end,String tx,Instant at,String sender,String receiver,String token,String amount){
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
    private static String statusXml(UUID id,String msg,String end,String tx,String reply,Instant at,String receiver){
        String h="<GrpHdr><MsgId>"+reply+"</MsgId><CreDtTm>"+at+"</CreDtTm>"+agent("InstgAgt",receiver)+agent("InstdAgt","IPN")+"</GrpHdr>";
        String original="<OrgnlGrpInf><OrgnlMsgId>"+msg+"</OrgnlMsgId><OrgnlMsgNmId>"+com.elepay.ipn.iso.IsoProfile.CREDIT+
            "</OrgnlMsgNmId></OrgnlGrpInf><OrgnlEndToEndId>"+end+"</OrgnlEndToEndId><OrgnlTxId>"+tx+"</OrgnlTxId><OrgnlUETR>"+id+"</OrgnlUETR>";
        return doc(com.elepay.ipn.iso.IsoProfile.STATUS,"FIToFIPmtStsRpt",h+"<TxInfAndSts>"+original+"<TxSts>ACSP</TxSts></TxInfAndSts>");
    }
}
