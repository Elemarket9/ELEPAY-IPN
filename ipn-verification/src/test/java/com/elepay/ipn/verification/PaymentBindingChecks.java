package com.elepay.ipn.verification;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.JournalDigest;
import com.elepay.ipn.kernel.TransferInstruction;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.proof.KeyAttestation;
import com.elepay.ipn.proof.SettlementProof;
import com.elepay.ipn.proof.SettlementProofs;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.SettlementVerifier.Role;
import com.elepay.ipn.proof.TrustAnchor;
import java.math.BigDecimal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Cryptographic payment binding, attacked by the IPN administrator: the database owner, who can disable triggers,
 * rewrite any row and register any key. Every attempt to make a payment addressed to PB-B count for anyone else
 * must fail the bank-side verifier, which trusts only the pinned scheme authority.
 */
public final class PaymentBindingChecks {
    private static final String A="PB-A",B="PB-B",X="PB-X";
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Database.dataSource("IPN_DB");
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);
    private final TestMandates banks=new TestMandates(owner);
    private KeyPair authorityPq,authorityEc;private TrustAnchor anchor;private SettlementVerifier verifier;

    public static void main(String[] args)throws Exception{new PaymentBindingChecks().run();}

    private void run()throws Exception{
        authorityPq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();authorityEc=ec();
        anchor=new TrustAnchor("scheme-2026",authorityPq.getPublic(),authorityEc.getPublic());
        verifier=new SettlementVerifier(anchor,new IsoProfile());
        try(var c=owner.getConnection();var s=c.createStatement()){
            s.execute("INSERT INTO participants(id) VALUES ('PB-A'),('PB-B'),('PB-X')");
            s.execute("INSERT INTO positions(participant,opening,available) SELECT id,1000,1000 FROM participants WHERE id LIKE 'PB-%'");
        }
        for(String bank:new String[]{A,B,X})attest(bank);

        UUID id=UUID.randomUUID();
        check(banks.authorize(A,B,id,"3.00"),"A signs 3.00 to B");
        ledger.reserve(A,B,id,"3.00");
        check(banks.decide(ledger,B,id,JdbcClearingStore.Decision.ACCEPT).state()==JdbcClearingStore.State.SETTLED_FINAL,"B accepts; settled");
        byte[] proof=proofFor(B,id);
        check(proof!=null,"receiver can fetch the proof");
        expectValid(verifier.verify(proof,B,Role.RECEIVER),"receiver B");
        expectValid(verifier.verify(proofFor(A,id),A,Role.SENDER),"sender A");
        check(proofFor(X,id)==null,"an unrelated bank gets no proof");
        expectInvalid(verifier.verify(proof,X,Role.RECEIVER),"is not the receiver","PB-X presenting B's proof");
        System.out.println("PASS: settled payment carries a proof that verifies for its receiver and sender only");

        adminRewritesTheLedger(id,proof);
        adminForgesProofs(id,proof);
        adminSwapsKeys(id);
        System.out.println("PASS: payment binding: the IPN administrator cannot make a payment addressed to one bank verify for any other");
    }

    /** Owner disables the transfer triggers and points the settled payment at PB-X. */
    private void adminRewritesTheLedger(UUID id,byte[] genuine)throws Exception{
        try(var c=owner.getConnection();var s=c.createStatement()){
            s.execute("ALTER TABLE transfers DISABLE TRIGGER ALL");
            try{
                s.execute("UPDATE transfers SET receiver='"+X+"' WHERE id='"+id+"'");
                check(proofFor(X,id)==null,"no proof exists for PB-X: there is no PB-X acceptance of an instruction addressed to it");
            }finally{
                s.execute("UPDATE transfers SET receiver='"+B+"' WHERE id='"+id+"'");
                s.execute("ALTER TABLE transfers ENABLE TRIGGER ALL");
            }
        }
        expectValid(verifier.verify(genuine,B,Role.RECEIVER),"B's proof still valid after the rewrite was reverted");
        System.out.println("PASS: admin ledger rewrite to PB-X yields no proof PB-X can present");
    }

    /** Owner edits a genuine proof: new receiver with a recomputed ledger hash, new amount, another payment ID, flipped bytes. */
    private void adminForgesProofs(UUID id,byte[] genuine)throws Exception{
        var p=SettlementProof.decode(genuine);
        expectInvalid(verifier.verify(rebuild(p,p.transfer(),X,p.amount()).encode(),X,Role.RECEIVER),"PB-B","redirected proof presented by PB-X");
        expectInvalid(verifier.verify(rebuild(p,p.transfer(),B,new BigDecimal("900")).encode(),B,Role.RECEIVER),"is for 3.0000","inflated amount");
        expectInvalid(verifier.verify(rebuild(p,UUID.randomUUID(),B,p.amount()).encode(),B,Role.RECEIVER),"another payment","replayed to another payment ID");
        // V048: the ledger hash binds the journal shard, so moving an entry to another shard's chain fails, and the
        // V1 (shard 0) and V2 encodings each decode only to themselves.
        int other=p.journalShard()==5?6:5;
        var moved=new SettlementProof(p.transfer(),p.sender(),p.receiver(),p.amount(),other,p.journalSequence(),p.journalPrevious(),
            p.journalHash(),p.instruction(),p.acceptance());
        expectInvalid(verifier.verify(moved.encode(),B,Role.RECEIVER),"ledger entry","entry moved to another journal shard");
        var asShardZero=new SettlementProof(p.transfer(),p.sender(),p.receiver(),p.amount(),0,p.journalSequence(),p.journalPrevious(),
            p.journalHash(),p.instruction(),p.acceptance());
        check(new String(asShardZero.encode(),java.nio.charset.StandardCharsets.US_ASCII).startsWith("ELEPAY-IPN-SETTLEMENT-PROOF-V1\n"),"shard 0 keeps the V1 encoding");
        check(java.util.Arrays.equals(SettlementProof.decode(asShardZero.encode()).encode(),asShardZero.encode()),"V1 round trip");
        if(p.journalShard()!=0)expectInvalid(verifier.verify(asShardZero.encode(),B,Role.RECEIVER),"ledger entry","shard number stripped");
        byte[] flipped=genuine.clone();int at=new String(genuine,java.nio.charset.StandardCharsets.US_ASCII).indexOf("instruction=")+120;flipped[at]^=1;
        check(!verifier.verify(flipped,B,Role.RECEIVER).valid(),"flipped byte in the signed instruction rejected");
        // Collusion: PB-X signs a genuine acceptance with its own real, scheme-attested key. A's instruction still names PB-B.
        var x=banks.signer(X);
        var xAccept=TestMandates.sign(x,"ipn.decision",UUID.randomUUID(),Instant.now(),(id+"|ACCEPT").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        String xAttestation;
        try(var c=owner.getConnection();var q=c.prepareStatement("SELECT attestation FROM participant_key_attestations WHERE participant=? AND key_id=?")){
            q.setString(1,X);q.setString(2,x.keyId());try(var r=q.executeQuery()){r.next();xAttestation=r.getString(1);}
        }
        var colluding=new SettlementProof.Signed(X,x.keyId(),"ipn.decision",xAccept.message().requestId(),xAccept.message().timestamp().toString(),
            xAccept.message().body(),xAccept.pq(),xAccept.ec(),x.pq().getPublic().getEncoded(),x.ec().getPublic().getEncoded(),xAttestation);
        var redirected=rebuild(p,p.transfer(),X,p.amount());
        expectInvalid(verifier.verify(new SettlementProof(redirected.transfer(),redirected.sender(),X,redirected.amount(),redirected.journalShard(),redirected.journalSequence(),
            redirected.journalPrevious(),redirected.journalHash(),p.instruction(),colluding).encode(),X,Role.RECEIVER),
            "names PB-B as receiver","admin colluding with PB-X, real PB-X acceptance");
        System.out.println("PASS: forged proofs rejected: redirect, inflation, replay, byte tampering and admin + receiver collusion");
    }

    /** Owner registers its own keys for PB-A and PB-X, signs an A->X instruction and an X acceptance, and attests them itself. */
    private void adminSwapsKeys(UUID original)throws Exception{
        KeyPair evilPq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),evilEc=ec();
        KeyPair fakeAuthorityPq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),fakeAuthorityEc=ec();
        UUID forged=UUID.randomUUID();
        var instruction=evilSigned(A,"admin-key",TransferInstruction.OPERATION,TransferInstruction.body(A,X,forged,new BigDecimal("500")),evilPq,evilEc,
            KeyAttestation.issue(A,"admin-key",evilPq.getPublic(),evilEc.getPublic(),Instant.now().minusSeconds(60),Instant.now().plus(Duration.ofDays(1)),
                "scheme-2026",fakeAuthorityPq.getPrivate(),fakeAuthorityEc.getPrivate()).encode());
        var acceptance=evilSigned(X,"admin-key","ipn.decision",(forged+"|ACCEPT").getBytes(java.nio.charset.StandardCharsets.US_ASCII),evilPq,evilEc,
            KeyAttestation.issue(X,"admin-key",evilPq.getPublic(),evilEc.getPublic(),Instant.now().minusSeconds(60),Instant.now().plus(Duration.ofDays(1)),
                "scheme-2026",fakeAuthorityPq.getPrivate(),fakeAuthorityEc.getPrivate()).encode());
        var proof=withLedger(forged,A,X,new BigDecimal("500"),instruction,acceptance);
        expectInvalid(verifier.verify(proof.encode(),X,Role.RECEIVER),"not signed by the pinned scheme authority","admin-attested keys");
        // Reuse PB-A's genuine attestation with the admin's key.
        var genuineA=SettlementProof.decode(proofFor(B,original)).instruction().attestation();
        var reused=evilSigned(A,banks.signer(A).keyId(),TransferInstruction.OPERATION,TransferInstruction.body(A,X,forged,new BigDecimal("500")),evilPq,evilEc,genuineA);
        expectInvalid(verifier.verify(withLedger(forged,A,X,new BigDecimal("500"),reused,acceptance).encode(),X,Role.RECEIVER),"does not cover this key","genuine attestation, swapped key");
        System.out.println("PASS: admin key substitution rejected: self-made attestations and reused attestations both fail");
    }

    private void attest(String bank)throws Exception{
        var s=banks.signer(bank);
        var a=KeyAttestation.issue(bank,s.keyId(),s.pq().getPublic(),s.ec().getPublic(),Instant.now().minus(Duration.ofHours(1)),
            Instant.now().plus(Duration.ofDays(1)),"scheme-2026",authorityPq.getPrivate(),authorityEc.getPrivate());
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES(?,?,?)")){
            p.setString(1,bank);p.setString(2,s.keyId());p.setString(3,a.encode());p.executeUpdate();
        }
    }
    private byte[] proofFor(String actor,UUID id)throws SQLException{
        try(var c=runtime.getConnection()){var p=SettlementProofs.load(c,actor,id);return p==null?null:p.encode();}
    }
    private static SettlementProof rebuild(SettlementProof p,UUID transfer,String receiver,BigDecimal amount){
        byte[] prev=HexFormat.of().parseHex(p.journalPrevious());
        return new SettlementProof(transfer,p.sender(),receiver,amount,p.journalShard(),p.journalSequence(),p.journalPrevious(),
            HexFormat.of().formatHex(JournalDigest.hash(p.journalShard(),prev,p.journalSequence(),transfer,p.sender(),receiver,amount)),p.instruction(),p.acceptance());
    }
    private static SettlementProof withLedger(UUID transfer,String sender,String receiver,BigDecimal amount,SettlementProof.Signed i,SettlementProof.Signed a){
        byte[] prev=new byte[32];
        return new SettlementProof(transfer,sender,receiver,amount,0,1,HexFormat.of().formatHex(prev),
            HexFormat.of().formatHex(JournalDigest.hash(prev,1,transfer,sender,receiver,amount)),i,a);
    }
    private static SettlementProof.Signed evilSigned(String participant,String keyId,String op,byte[] body,KeyPair pq,KeyPair ec,String attestation)throws Exception{
        var s=new TestMandates.Signer(participant,keyId,"0".repeat(64),pq,ec);
        var signed=TestMandates.sign(s,op,UUID.randomUUID(),Instant.now(),body);
        return new SettlementProof.Signed(participant,keyId,op,signed.message().requestId(),signed.message().timestamp().toString(),body,
            signed.pq(),signed.ec(),pq.getPublic().getEncoded(),ec.getPublic().getEncoded(),attestation);
    }
    private static KeyPair ec()throws Exception{var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));return g.generateKeyPair();}
    private static void expectValid(SettlementVerifier.Verdict v,String who){check(v.valid(),who+" should verify: "+v.reason());}
    private static void expectInvalid(SettlementVerifier.Verdict v,String reasonFragment,String what){
        check(!v.valid(),what+" was accepted");
        check(v.reason().contains(reasonFragment),what+": unexpected reason '"+v.reason()+"'");
        System.out.println("  refused ("+what+"): "+v.reason());
    }
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
}
