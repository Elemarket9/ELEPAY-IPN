package com.elepay.ipn.proof;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.JournalDigest;
import com.elepay.ipn.kernel.TransferInstruction;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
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
 * acceptance refers to that same instruction, both keys carry scheme-authority attestations, and the ledger
 * entry hash binds the same parties and amount. So nobody who controls IPN, its database or its keys can make
 * a payment the sender addressed to bank B verify as a payment to any other bank.
 */
public final class SettlementVerifier {
    public enum Role { SENDER, RECEIVER }
    public record Verdict(boolean valid,String reason,UUID transfer,String sender,String receiver,BigDecimal amount){
        static Verdict fail(String reason){return new Verdict(false,reason,null,null,null,null);}
    }
    private final TrustAnchor anchor;
    private final IsoEnvelope envelope;

    public SettlementVerifier(TrustAnchor anchor,IsoProfile profile){
        this.anchor=Objects.requireNonNull(anchor);this.envelope=new IsoEnvelope(Objects.requireNonNull(profile));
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
        why=semantics(p);
        if(why!=null)return Verdict.fail(why);
        byte[] expected=JournalDigest.hash(p.journalShard(),SettlementProof.hex(p.journalPrevious()),p.journalSequence(),p.transfer(),p.sender(),p.receiver(),p.amount());
        if(!MessageDigest.isEqual(expected,SettlementProof.hex(p.journalHash())))return Verdict.fail("ledger entry does not bind these parties and amount");
        return new Verdict(true,"verified",p.transfer(),p.sender(),p.receiver(),p.amount());
    }

    /** Null when the record is the named participant's own valid, scheme-attested signature. */
    private String signedBy(SettlementProof.Signed s,String participant){
        if(!s.participant().equals(participant))return "signed by "+s.participant()+", not "+participant;
        try{
            Instant at=Instant.parse(s.signedAt());
            PublicKey ml=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(s.mlDsaSpki()));
            PublicKey ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(s.ecdsaSpki()));
            KeyAttestation a=KeyAttestation.decode(s.attestation());
            if(!a.signedBy(anchor))return "key attestation is not signed by the pinned scheme authority";
            if(!a.covers(participant,s.keyId(),ml,ec,at))return "key attestation does not cover this key at the signing time";
            var message=new HybridVerifier.Message(participant,s.keyId(),s.operation(),s.requestId(),at,s.body());
            var keys=new HybridVerifier.Keys(participant,s.keyId(),ml,ec,a.validFrom(),a.validUntil(),false);
            if(!new HybridVerifier(Clock.fixed(at,ZoneOffset.UTC)).verify(participant,keys,message,s.pqSignature(),s.ecSignature()))
                return "signature does not verify";
            return null;
        }catch(Exception e){return "unreadable signature material";}
    }

    /** Null when the instruction names exactly this receiver, amount and ID, and the acceptance accepts exactly it. */
    private String semantics(SettlementProof p){
        var i=p.instruction();var a=p.acceptance();
        try{
            Instant iAt=Instant.parse(i.signedAt()),aAt=Instant.parse(a.signedAt());
            if(TransferInstruction.OPERATION.equals(i.operation())){
                var t=TransferInstruction.parse(i.body());
                if(t==null)return "instruction unreadable";
                String why=terms(p,t.sender(),t.receiver(),t.id(),t.amount());if(why!=null)return why;
                String expected=p.transfer()+"|ACCEPT";
                if(!"ipn.decision".equals(a.operation())||!expected.equals(new String(a.body(),StandardCharsets.US_ASCII)))
                    return "acceptance does not accept this instruction";
                return null;
            }
            if("pacs.008".equals(i.operation())){
                if(!(envelope.verify(i.operation(),p.sender(),iAt,i.body()) instanceof IsoProfile.Credit c))return "instruction is not a credit transfer";
                String why=terms(p,c.sender(),c.receiver(),c.uetr(),c.amount());if(why!=null)return why;
                if(!"pacs.002".equals(a.operation())||!(envelope.verify(a.operation(),p.receiver(),aAt,a.body()) instanceof IsoProfile.Status s))
                    return "acceptance is not a payment status report";
                var o=s.original();
                if(!"ACSP".equals(s.code())||!IsoProfile.CREDIT.equals(o.version())||!p.transfer().equals(o.uetr())
                        ||!c.messageId().equals(o.messageId())||!c.endToEnd().equals(o.endToEnd())||!c.transactionId().equals(o.transactionId()))
                    return "acceptance does not accept this instruction";
                return null;
            }
            if("pacs.004".equals(i.operation())){
                // A return: the returning bank's signed pacs.004 names the receiver and amount; the receiver's signed
                // pacs.002 ACSP accepts exactly that return (its message ID and return ID). IPN chooses the return's
                // transfer ID, so it is not part of either signature; the witness checks each return backs one entry.
                if(!(envelope.verify(i.operation(),p.sender(),iAt,i.body()) instanceof IsoProfile.PaymentReturn r))return "instruction is not a payment return";
                if(!r.receiver().equals(p.receiver()))return "sender's signed return names "+r.receiver()+" as receiver, not "+p.receiver();
                if(r.amount().compareTo(p.amount())!=0)return "sender's signed return is for "+r.amount().toPlainString()+", not "+p.amount().toPlainString();
                if(!"pacs.002".equals(a.operation())||!(envelope.verify(a.operation(),p.receiver(),aAt,a.body()) instanceof IsoProfile.Status s))
                    return "acceptance is not a payment status report";
                var o=s.original();
                if(!"ACSP".equals(s.code())||!IsoProfile.RETURN.equals(o.version())||!r.messageId().equals(o.messageId())||!r.returnId().equals(o.transactionId()))
                    return "acceptance does not accept this return";
                return null;
            }
            return "unsupported instruction type "+i.operation();
        }catch(Exception e){return "instruction or acceptance unreadable";}
    }

    private static String terms(SettlementProof p,String sender,String receiver,UUID id,BigDecimal amount){
        if(!p.sender().equals(sender))return "instruction was issued by "+sender+", not "+p.sender();
        if(!p.receiver().equals(receiver))return "sender's signed instruction names "+receiver+" as receiver, not "+p.receiver();
        if(!p.transfer().equals(id))return "sender's signed instruction is for another payment";
        if(p.amount().compareTo(amount)!=0)return "sender's signed instruction is for "+amount.toPlainString()+", not "+p.amount().toPlainString();
        return null;
    }
}
