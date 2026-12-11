package com.elepay.ipn.proof;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.JournalDigest;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.kernel.TransferInstruction;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Objects;
import java.util.UUID;

/**
 * Bank-side verification of a settlement proof. A receiving bank credits its customer only for a proof that
 * verifies with itself as receiver; a sending bank reconciles its debits the same way as sender.
 *
 * Trust comes only from the pinned scheme authority and the banks' own signatures. A proof verifies only if
 * the sender's signed instruction names this exact receiver, amount and payment ID, the receiver's signed
 * acceptance refers to that same instruction and is not dated before it, both keys carry scheme-authority
 * attestations for {@link KeyAttestation.Role#PARTICIPANT} under the expected {@link SigningDomain}, neither
 * key is revoked on the scheme-authority-signed {@link KeyRevocationList}, both signatures fall within the
 * verifier's clock freshness window ({@link Settings.Key#PROOF_MAX_AGE_SECONDS}), and the ledger entry hash
 * binds the same parties and amount.
 *
 * Banks MUST deduplicate customer credits on {@link Verdict#dedupKey()} (derived solely from signed fields),
 * never on {@link Verdict#transfer()} alone — for {@code pacs.004} returns, the transfer UUID is IPN-assigned
 * and not covered by either bank's signature. Note also that the proof's journal hash is verified for internal
 * consistency with the proof fields; independent anchoring to a witness-signed ledger head is a separate check.
 */
public final class SettlementVerifier {
    public enum Role { SENDER, RECEIVER }
    public record Verdict(boolean valid,String reason,UUID transfer,String sender,String receiver,BigDecimal amount,
                          String dedupKey,String debtorAgent,String creditorAgent){
        public Verdict(boolean valid,String reason,UUID transfer,String sender,String receiver,BigDecimal amount,String dedupKey){
            this(valid,reason,transfer,sender,receiver,amount,dedupKey,sender,receiver);
        }
        static Verdict fail(String reason){return new Verdict(false,reason,null,null,null,null,null,null,null);}
    }
    private record Semantics(String error,String dedupKey,String debtorAgent,String creditorAgent){
        Semantics(String error,String dedupKey){this(error,dedupKey,null,null);}
    }

    private final TrustAnchor anchor;
    private final IsoEnvelope envelope;
    private final SigningDomain domain;
    private final Clock clock;
    private final Duration maxProofAge;
    private final KeyRevocationList revocations;

    public SettlementVerifier(TrustAnchor anchor,IsoProfile profile){
        this(anchor,profile,SigningDomain.current(),Clock.systemUTC(),
            Duration.ofSeconds(Settings.get(Settings.Key.PROOF_MAX_AGE_SECONDS)),KeyRevocationList.empty());
    }

    public SettlementVerifier(TrustAnchor anchor,IsoProfile profile,SigningDomain domain,Clock clock,KeyRevocationList revocations){
        this(anchor,profile,domain,clock,Duration.ofSeconds(Settings.get(Settings.Key.PROOF_MAX_AGE_SECONDS)),revocations);
    }

    public SettlementVerifier(TrustAnchor anchor,IsoProfile profile,SigningDomain domain,Clock clock,
                              Duration maxProofAge,KeyRevocationList revocations){
        this.anchor=Objects.requireNonNull(anchor);
        this.envelope=new IsoEnvelope(Objects.requireNonNull(profile));
        this.domain=Objects.requireNonNull(domain);
        if(RuntimeMode.isProduction()&&!domain.isProduction())
            throw new IllegalArgumentException("production verifier requires a production SigningDomain");
        this.clock=Objects.requireNonNull(clock);
        this.maxProofAge=Objects.requireNonNull(maxProofAge);
        if(maxProofAge.isNegative()||maxProofAge.isZero())throw new IllegalArgumentException("maxProofAge must be positive");
        this.revocations=Objects.requireNonNull(revocations);
        if(!revocations.signedBy(anchor,domain))
            throw new IllegalArgumentException("key revocation list is not signed by the pinned scheme authority");
    }

    public Verdict verify(byte[] encodedProof,String me,Role role){
        SettlementProof p;
        try{p=SettlementProof.decode(encodedProof);}catch(RuntimeException e){return Verdict.fail("malformed proof");}
        if(role==Role.RECEIVER&&!p.receiver().equals(me))return Verdict.fail("this bank is not the receiver of the proof");
        if(role==Role.SENDER&&!p.sender().equals(me))return Verdict.fail("this bank is not the sender of the proof");
        String why=signedBy(p.instruction(),p.sender());
        if(why!=null)return Verdict.fail("sender instruction: "+why);
        why=signedBy(p.acceptance(),p.receiver());
        if(why!=null)return Verdict.fail("receiver acceptance: "+why);
        var sem=semantics(p);
        if(sem.error()!=null)return Verdict.fail(sem.error());
        byte[] expected=JournalDigest.hash(p.journalShard(),SettlementProof.hex(p.journalPrevious()),p.journalSequence(),p.transfer(),p.sender(),p.receiver(),p.amount());
        if(!MessageDigest.isEqual(expected,SettlementProof.hex(p.journalHash())))return Verdict.fail("ledger entry does not bind these parties and amount");
        return new Verdict(true,"verified",p.transfer(),p.sender(),p.receiver(),p.amount(),sem.dedupKey(),
            sem.debtorAgent()==null?p.sender():sem.debtorAgent(),sem.creditorAgent()==null?p.receiver():sem.creditorAgent());
    }

    /**
     * Verifies a settlement proof AND anchors its journal entry to an outside-witness-signed shard head.
     *
     * Supply an empty {@code suffix} when the proof's entry is the witness-signed head itself, or the ordered
     * subsequent ledger entries ({@code proof.journalSequence() + 1 .. witnessHead.sequence()}) on the same shard.
     * Trust comes solely from the pinned scheme authority: IPN cannot fabricate ledger inclusion for an unsettled
     * payment or a replayed return without breaking SHA-256 or the witness's attested keys.
     */
    public Verdict verifyAnchored(byte[] encodedProof,String me,Role role,
                                  WitnessHeadAttestation witnessHead,
                                  java.util.List<WitnessHeadAttestation.ChainLink> suffix){
        Verdict base=verify(encodedProof,me,role);
        if(!base.valid())return base;
        if(witnessHead==null)return Verdict.fail("witness head attestation required");
        String headErr=witnessHead.verify(anchor,domain,clock,maxProofAge,revocations);
        if(headErr!=null)return Verdict.fail("witness head: "+headErr);
        SettlementProof p=SettlementProof.decode(encodedProof);
        if(witnessHead.shard()!=p.journalShard())
            return Verdict.fail("witness head is for journal shard "+witnessHead.shard()+", not "+p.journalShard());
        if(p.journalSequence()>witnessHead.sequence())
            return Verdict.fail("settlement proof sequence exceeds witness-signed head");
        byte[] running=SettlementProof.hex(p.journalHash());
        long seq=p.journalSequence();
        if(suffix!=null){
            for(var link:suffix){
                if(link==null||link.sequence()!=seq+1)
                    return Verdict.fail("journal chain suffix is not contiguous at sequence "+(seq+1));
                seq=link.sequence();
                running=JournalDigest.hash(p.journalShard(),running,seq,link.transfer(),link.debit(),link.credit(),link.amount());
            }
        }
        if(seq!=witnessHead.sequence())
            return Verdict.fail("journal chain suffix ends at sequence "+seq+", expected witness head "+witnessHead.sequence());
        if(!MessageDigest.isEqual(running,SettlementProof.hex(witnessHead.headHash())))
            return Verdict.fail("settlement proof does not chain to the witness-signed ledger head");
        return base;
    }

    /** Null when the record is the named participant's own valid, unrevoked, fresh, scheme-attested signature. */
    private String signedBy(SettlementProof.Signed s,String participant){
        if(!s.participant().equals(participant))return "signed by "+s.participant()+", not "+participant;
        try{
            Instant at=Instant.parse(s.signedAt());
            Instant now=clock.instant();
            if(at.isAfter(now.plus(ProtocolLimits.MAX_SIGNATURE_SKEW)))return "signature timestamp is in the future";
            if(at.isBefore(now.minus(maxProofAge)))return "signature is older than maximum proof age";
            PublicKey ml=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(s.mlDsaSpki()));
            PublicKey ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(s.ecdsaSpki()));
            KeyAttestation a=KeyAttestation.decode(s.attestation(),domain);
            if(!a.signedBy(anchor,domain))return "key attestation is not signed by the pinned scheme authority";
            if(!a.covers(KeyAttestation.Role.PARTICIPANT,participant,s.keyId(),ml,ec,at))
                return "key attestation does not cover this key at the signing time";
            if(revocations.isRevoked(participant,s.keyId(),at))return "signing key is revoked";
            var message=new HybridVerifier.Message(participant,s.keyId(),s.operation(),s.requestId(),at,s.body());
            var keys=new HybridVerifier.Keys(participant,s.keyId(),ml,ec,a.validFrom(),a.validUntil(),false);
            if(!new HybridVerifier(Clock.fixed(at,ZoneOffset.UTC),domain).verify(participant,keys,message,s.pqSignature(),s.ecSignature()))
                return "signature does not verify";
            return null;
        }catch(Exception e){return "unreadable signature material";}
    }

    /** Verifies business semantics and returns the signed deduplication key on success. */
    private Semantics semantics(SettlementProof p){
        var i=p.instruction();var a=p.acceptance();
        try{
            Instant iAt=Instant.parse(i.signedAt()),aAt=Instant.parse(a.signedAt());
            if(aAt.isBefore(iAt))return new Semantics("receiver acceptance timestamp precedes sender instruction",null);
            if(TransferInstruction.OPERATION.equals(i.operation())){
                var t=TransferInstruction.parse(i.body());
                if(t==null)return new Semantics("instruction unreadable",null);
                String why=terms(p,t.sender(),t.receiver(),t.id(),t.amount());if(why!=null)return new Semantics(why,null);
                String expected=p.transfer()+"|ACCEPT";
                if(!"ipn.decision".equals(a.operation())||!expected.equals(new String(a.body(),StandardCharsets.US_ASCII)))
                    return new Semantics("acceptance does not accept this instruction",null);
                return new Semantics(null,"ipn.transfer:"+p.sender()+":"+t.id());
            }
            if("pacs.008".equals(i.operation())){
                if(!(envelope.verify(i.operation(),p.sender(),iAt,i.body()) instanceof IsoProfile.Credit c))
                    return new Semantics("instruction is not a credit transfer",null);
                String why=terms(p,c.sender(),c.receiver(),c.uetr(),c.amount());if(why!=null)return new Semantics(why,null);
                if(!"pacs.002".equals(a.operation())||!(envelope.verify(a.operation(),p.receiver(),aAt,a.body()) instanceof IsoProfile.Status s))
                    return new Semantics("acceptance is not a payment status report",null);
                var o=s.original();
                if(!"ACSP".equals(s.code())||!IsoProfile.CREDIT.equals(o.version())||!p.transfer().equals(o.uetr())
                        ||!c.messageId().equals(o.messageId())||!c.endToEnd().equals(o.endToEnd())||!c.transactionId().equals(o.transactionId()))
                    return new Semantics("acceptance does not accept this instruction",null);
                return new Semantics(null,"pacs.008:"+p.sender()+":"+c.uetr()+":"+c.messageId(),c.debtorAgent(),c.creditorAgent());
            }
            if("pacs.004".equals(i.operation())){
                // A return: the returning bank's signed pacs.004 names the receiver and amount; the receiver's signed
                // pacs.002 ACSP accepts exactly that return (its message ID and return ID). IPN chooses the return's
                // transfer ID, so it is not part of either signature; banks MUST deduplicate on the returned dedupKey.
                if(!(envelope.verify(i.operation(),p.sender(),iAt,i.body()) instanceof IsoProfile.PaymentReturn r))
                    return new Semantics("instruction is not a payment return",null);
                if(!r.receiver().equals(p.receiver()))
                    return new Semantics("sender's signed return names "+r.receiver()+" as receiver, not "+p.receiver(),null);
                if(r.amount().compareTo(p.amount())!=0)
                    return new Semantics("sender's signed return is for "+r.amount().toPlainString()+", not "+p.amount().toPlainString(),null);
                if(!"pacs.002".equals(a.operation())||!(envelope.verify(a.operation(),p.receiver(),aAt,a.body()) instanceof IsoProfile.Status s))
                    return new Semantics("acceptance is not a payment status report",null);
                var o=s.original();
                if(!"ACSP".equals(s.code())||!IsoProfile.RETURN.equals(o.version())||!r.messageId().equals(o.messageId())||!r.returnId().equals(o.transactionId()))
                    return new Semantics("acceptance does not accept this return",null);
                return new Semantics(null,"pacs.004:"+p.sender()+":"+r.messageId()+":"+r.returnId());
            }
            return new Semantics("unsupported instruction type "+i.operation(),null);
        }catch(Exception e){return new Semantics("instruction or acceptance unreadable",null);}
    }

    private static String terms(SettlementProof p,String sender,String receiver,UUID id,BigDecimal amount){
        if(!p.sender().equals(sender))return "instruction was issued by "+sender+", not "+p.sender();
        if(!p.receiver().equals(receiver))return "sender's signed instruction names "+receiver+" as receiver, not "+p.receiver();
        if(!p.transfer().equals(id))return "sender's signed instruction is for another payment";
        if(p.amount().compareTo(amount)!=0)return "sender's signed instruction is for "+amount.toPlainString()+", not "+p.amount().toPlainString();
        return null;
    }
}
