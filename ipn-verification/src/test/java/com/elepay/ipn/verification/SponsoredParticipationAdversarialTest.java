package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** V107: Sponsored institutional participation (PFMI Principle 19 — serial payment model). */
@DisplayName("sponsored institutional participation")
class SponsoredParticipationAdversarialTest extends AdversarialFixture {
    private static final String SPON_A = "SPON-A", SPON_B = "SPON-B";
    private static final String IND_A1 = "IND-A1", IND_A2 = "IND-A2", IND_B1 = "IND-B1";

    @Test @DisplayName("serial pacs.008 mapping, atomic exposure limits, scoped suspension, and immutable routing")
    void serialSponsoredLifecycle() throws Exception {
        // 1. ISO 20022 serial mapping: InstgAgt/InstdAgt are direct sponsors, DbtrAgt/CdtrAgt are indirects.
        var iso = new IsoProfile();
        UUID isoUetr = UUID.randomUUID();
        Instant now = Instant.now();
        var parsed = (IsoProfile.Credit) iso.parse("pacs.008", SPON_A, now,
            pacs008(isoUetr, SPON_A, SPON_B, IND_A1, IND_B1, "150.00", now));
        assertEquals(SPON_A, parsed.sender());
        assertEquals(SPON_B, parsed.receiver());
        assertEquals(IND_A1, parsed.debtorAgent());
        assertEquals(IND_B1, parsed.creditorAgent());

        // Same-sponsor interbank transfer is rejected at ISO profile validation.
        assertThrows(ClearingException.class, () -> iso.parse("pacs.008", SPON_A, now,
            pacs008(UUID.randomUUID(), SPON_A, SPON_A, IND_A1, IND_A2, "10.00", now)));

        // 2. Onboard direct sponsors and indirect institutions with custom sub-limits and aggregate sponsor cap.
        participant(SPON_A, "10000");
        participant(SPON_B, "10000");
        exec(owner, """
            INSERT INTO indirect_participants(indirect_id,sponsor,since,display_name,institution_type,per_transfer_limit,daily_limit)
            VALUES ('IND-A1','SPON-A',current_date,'Fintech A1','FINTECH',200,350),
                   ('IND-A2','SPON-A',current_date,'Rural Bank A2','RURAL_BANK',200,350),
                   ('IND-B1','SPON-B',current_date,'EMI B1','EMI',500,1000)
            ON CONFLICT (indirect_id) DO NOTHING""");
        exec(owner, """
            INSERT INTO sponsor_exposure_policies(sponsor,max_aggregate_daily_exposure)
            VALUES ('SPON-A',400)
            ON CONFLICT (sponsor) DO UPDATE SET max_aggregate_daily_exposure=EXCLUDED.max_aggregate_daily_exposure""");

        // 3. Enforce validation rules & atomic exposure limits via sponsored_validate_and_record().
        UUID tBad = reserveDirectTransfer(SPON_A, SPON_B, "10.00");
        refused(runtime, "P3701", "SELECT sponsored_validate_and_record('" + tBad + "','SPON-A','SPON-A','IND-A1','IND-A2',10)");
        refused(runtime, "P3702", "SELECT sponsored_validate_and_record('" + tBad + "','SPON-A','SPON-B','IND-B1','SPON-B',10)");
        refused(runtime, "P3702", "SELECT sponsored_validate_and_record('" + tBad + "','SPON-A','SPON-B','IND-A1','IND-A2',10)");
        refused(runtime, "P3704", "SELECT sponsored_validate_and_record('" + tBad + "','SPON-A','SPON-B','IND-A1','IND-B1',250)");
        mandates.decide(store, SPON_B, tBad, Decision.ACCEPT);

        // Valid sponsored transfer 1: 150 GHS (IND-A1 -> IND-B1 via SPON-A -> SPON-B).
        UUID t1 = reserveDirectTransfer(SPON_A, SPON_B, "150.00");
        exec(runtime, "SELECT sponsored_validate_and_record('" + t1 + "','SPON-A','SPON-B','IND-A1','IND-B1',150)");
        mandates.decide(store, SPON_B, t1, Decision.ACCEPT);
        assertEquals(1L, scalar(owner, "SELECT debtor_sponsorship_version FROM transfer_sponsored_routing WHERE transfer='" + t1 + "'").longValue());
        assertEquals(1L, scalar(owner, "SELECT creditor_sponsorship_version FROM transfer_sponsored_routing WHERE transfer='" + t1 + "'").longValue());
        refused(owner, "P0001", "UPDATE transfer_sponsored_routing SET debtor_agent='IND-A2' WHERE transfer='" + t1 + "'");
        refused(owner, "P0001", "DELETE FROM transfer_sponsored_routing WHERE transfer='" + t1 + "'");

        // Valid sponsored transfer 2: 150 GHS (IND-A1 daily = 300/350, SPON-A aggregate = 300/400).
        UUID t2 = reserveDirectTransfer(SPON_A, SPON_B, "150.00");
        exec(runtime, "SELECT sponsored_validate_and_record('" + t2 + "','SPON-A','SPON-B','IND-A1','IND-B1',150)");
        mandates.decide(store, SPON_B, t2, Decision.ACCEPT);

        // Daily limit breach for IND-A1 (300 + 100 = 400 > 350 -> P3705).
        UUID t3 = reserveDirectTransfer(SPON_A, SPON_B, "100.00");
        refused(runtime, "P3705", "SELECT sponsored_validate_and_record('" + t3 + "','SPON-A','SPON-B','IND-A1','IND-B1',100)");
        // Aggregate sponsor exposure breach for sibling IND-A2 (300 + 150 = 450 > 400 -> P3706).
        refused(runtime, "P3706", "SELECT sponsored_validate_and_record('" + t3 + "','SPON-A','SPON-B','IND-A2','IND-B1',150)");
        // Sibling IND-A2 within aggregate cap (300 + 50 = 350 <= 400 -> allowed).
        exec(runtime, "SELECT sponsored_validate_and_record('" + t3 + "','SPON-A','SPON-B','IND-A2','IND-B1',50)");
        mandates.decide(store, SPON_B, t3, Decision.ACCEPT);

        // 4. Sponsor gateway APIs: scoped suspension, cross-sponsor isolation, and versioned limit updates.
        var gateA = mandates.gatewayLogin(SPON_A);
        var gateB = mandates.gatewayLogin(SPON_B);
        refused(gateB, "P0002", "SELECT gateway_sponsor_set_indirect_status('SPON-B','IND-A1','SUSPENDED')");
        refused(gateB, "P0002", "SELECT gateway_sponsor_set_indirect_limits('SPON-B','IND-A1',50,100)");

        long vSuspended = scalar(gateA, "SELECT gateway_sponsor_set_indirect_status('SPON-A','IND-A1','SUSPENDED')").longValue();
        assertEquals(2L, vSuspended);

        // Suspended IND-A1 is blocked (P3703), while sibling IND-A2 and direct SPON-A remain operational!
        UUID t4 = reserveDirectTransfer(SPON_A, SPON_B, "25.00");
        refused(runtime, "P3703", "SELECT sponsored_validate_and_record('" + t4 + "','SPON-A','SPON-B','IND-A1','IND-B1',25)");
        exec(runtime, "SELECT sponsored_validate_and_record('" + t4 + "','SPON-A','SPON-B','IND-A2','IND-B1',25)");
        mandates.decide(store, SPON_B, t4, Decision.ACCEPT);

        // Resume IND-A1 and update limits; verify history immutability and gateway list view.
        assertEquals(3L, scalar(gateA, "SELECT gateway_sponsor_set_indirect_status('SPON-A','IND-A1','ACTIVE')").longValue());
        assertEquals(4L, scalar(gateA, "SELECT gateway_sponsor_set_indirect_limits('SPON-A','IND-A1',500,1000)").longValue());
        refused(owner, "P0001", "DELETE FROM indirect_sponsorship_history WHERE indirect_id='IND-A1'");
        assertEquals(3L, scalar(owner, "SELECT count(*) FROM indirect_sponsorship_history WHERE indirect_id='IND-A1'").longValue());

        try (var c = gateA.getConnection();
             var p = c.prepareStatement("SELECT count(*) FROM gateway_sponsor_indirect_list('SPON-A')");
             var r = p.executeQuery()) {
            assertTrue(r.next());
            assertEquals(2L, r.getLong(1));
        }

        // 5. Direct-sponsor settlement invariant: only SPON-A and SPON-B hold settlement balances and ledger reconciles.
        assertEquals(0, scalar(owner, "SELECT count(*) FROM position_accounts WHERE participant IN ('IND-A1','IND-A2','IND-B1')").longValue());
        assertEquals(0, new BigDecimal("9565").compareTo(total(SPON_A)));
        assertEquals(0, new BigDecimal("10435").compareTo(total(SPON_B)));
        assertTrue(store.reconcile());
    }

    private UUID reserveDirectTransfer(String sender, String receiver, String amount) throws Exception {
        UUID uetr = UUID.randomUUID();
        mandates.reserve(store, sender, receiver, uetr, amount);
        return uetr;
    }

    private static byte[] pacs008(UUID uetr, String instg, String instd, String dbtrAgt, String cdtrAgt, String amount, Instant now) {
        String msgId = "MSG" + uetr.toString().replace("-", "").substring(0, 16);
        String day = now.atZone(com.elepay.ipn.kernel.Settings.settlementZone()).toLocalDate().toString();
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            + "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08\"><FIToFICstmrCdtTrf>"
            + "<GrpHdr><MsgId>" + msgId + "</MsgId><CreDtTm>" + now + "</CreDtTm><NbOfTxs>1</NbOfTxs>"
            + "<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
            + agent("InstgAgt", instg) + agent("InstdAgt", instd) + "</GrpHdr>"
            + "<CdtTrfTxInf><PmtId><EndToEndId>E2E-" + msgId + "</EndToEndId><TxId>TX-" + msgId + "</TxId><UETR>" + uetr + "</UETR></PmtId>"
            + "<IntrBkSttlmAmt Ccy=\"GHS\">" + amount + "</IntrBkSttlmAmt><IntrBkSttlmDt>" + day + "</IntrBkSttlmDt>"
            + "<ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Ama Mensah</Nm></Dbtr><DbtrAcct><Id><Othr><Id>ACCT1</Id></Othr></Id></DbtrAcct>"
            + agent("DbtrAgt", dbtrAgt) + agent("CdtrAgt", cdtrAgt)
            + "<Cdtr><Nm>Kofi Boateng</Nm></Cdtr><CdtrAcct><Id><Othr><Id>ACCT2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>"
            + "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\">"
            + "<Channel>DIGITAL</Channel><PayeeAddedAt>" + now.minusSeconds(86400) + "</PayeeAddedAt>"
            + "</CustomerSecurity></Envlp></SplmtryData>"
            + "</FIToFICstmrCdtTrf></Document>";
        return xml.getBytes(StandardCharsets.UTF_8);
    }

    private static String agent(String tag, String id) {
        return "<" + tag + "><FinInstnId><ClrSysMmbId><MmbId>" + id + "</MmbId></ClrSysMmbId></FinInstnId></" + tag + ">";
    }
}
