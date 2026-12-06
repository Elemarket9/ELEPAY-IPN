package com.elepay.ipn;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.xml.parsers.ParserConfigurationException;

/**
 * Gateway-side derivation of the debit a participant's verified, signed message instructs.
 * The gateway stores the result in debit_mandates; the database accepts a transfer only when it
 * matches a mandate of its sender, once. The clearing runtime cannot create mandates.
 */
public final class DebitMandates {
    /** Internal canonical transfer instruction, used by the direct clearing API. */
    public static final String TRANSFER_OPERATION="ipn.transfer";
    private static final String TRANSFER_HEADER="IPN-TRANSFER-V1";
    private static final Pattern PARTICIPANT=Pattern.compile("[A-Z0-9][A-Z0-9-]{0,31}");
    private DebitMandates(){}

    /** receiver and amount are mandatory; transferId is null when the switch assigns it (payment returns). */
    public record Mandate(String receiver,UUID transferId,BigDecimal amount){
        public Mandate{
            if(receiver==null||!PARTICIPANT.matcher(receiver).matches()||amount==null||amount.signum()<=0)
                throw new IllegalArgumentException("invalid mandate");
            amount=amount.setScale(4);
        }
    }

    /** Returns the debit the message instructs, or null when it instructs none or is not understood.
     * A malformed message is still admitted; the clearing runtime then rejects it with a typed error. */
    @FunctionalInterface public interface Extractor {
        Mandate extract(Connection c,String participant,String operation,UUID requestId,Instant signedAt,byte[] body)
            throws SQLException;
    }

    public static Extractor none(){return (c,p,o,r,t,b)->null;}

    /** Canonical "ipn.transfer" instruction: exactly one debit of the signer. */
    public static Extractor transfers(){
        return (c,participant,operation,request,signedAt,body)->{
            if(!TRANSFER_OPERATION.equals(operation))return null;
            Terms t=parseTransfer(body);
            if(t==null||!t.sender().equals(participant))return null;
            return new Mandate(t.receiver(),t.id(),t.amount());
        };
    }

    /** Hybrid-signed ISO 20022 pacs.008 credit (debits the signer) and pacs.004 return (debits the signer). */
    public static Extractor iso20022(IsoProfile profile){
        var envelope=new IsoEnvelope(Objects.requireNonNull(profile));
        return (c,participant,operation,request,signedAt,body)->{
            try{
                var message=envelope.verify(operation,participant,signedAt,body);
                if(message instanceof IsoProfile.Credit credit && participant.equals(credit.sender()))
                    return new Mandate(credit.receiver(),credit.uetr(),credit.amount());
                if(message instanceof IsoProfile.PaymentReturn ret)
                    return new Mandate(ret.receiver(),null,ret.amount());
                return null;
            }catch(ClearingException|IllegalArgumentException|IOException|ParserConfigurationException e){
                return null;
            }
        };
    }

    /** MAC-verified ISO 8583 frames, translated by the same contract-driven code the clearing runtime uses. */
    public static Extractor iso8583(InteropTranslationService bridge){
        Objects.requireNonNull(bridge);
        return (c,participant,operation,request,signedAt,body)->{
            if(!InteropTranslationService.OPERATION.equals(operation))return null;
            try{
                var message=bridge.debitInstruction(c,participant,request,signedAt,body);
                if(message instanceof IsoProfile.Credit credit && participant.equals(credit.sender()))
                    return new Mandate(credit.receiver(),credit.uetr(),credit.amount());
                if(message instanceof IsoProfile.PaymentReturn ret)
                    return new Mandate(ret.receiver(),null,ret.amount());
                return null;
            }catch(ClearingException|IllegalArgumentException|IOException|ParserConfigurationException e){
                return null;
            }
        };
    }

    /** First extractor that recognises the message wins. */
    public static Extractor of(Extractor... extractors){
        var chain=List.of(extractors);
        return (c,participant,operation,request,signedAt,body)->{
            for(var e:chain){
                var m=e.extract(c,participant,operation,request,signedAt,body);
                if(m!=null)return m;
            }
            return null;
        };
    }

    record Terms(String sender,String receiver,UUID id,BigDecimal amount){}

    /** Canonical body: header, sender, receiver, transfer UUID and fixed-scale amount, LF-separated. */
    public static byte[] transferBody(String sender,String receiver,UUID id,BigDecimal amount){
        if(sender==null||!PARTICIPANT.matcher(sender).matches()||receiver==null||!PARTICIPANT.matcher(receiver).matches()
                ||id==null||amount==null)throw new IllegalArgumentException("invalid transfer instruction");
        String text=String.join("\n",TRANSFER_HEADER,sender,receiver,id.toString(),
            Money.parse(amount.toPlainString()).toPlainString());
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    static Terms parseTransfer(byte[] body){
        if(body==null||body.length>256)return null;
        String[] f=new String(body,StandardCharsets.US_ASCII).split("\n",-1);
        if(f.length!=5||!TRANSFER_HEADER.equals(f[0])||!PARTICIPANT.matcher(f[1]).matches()||
                !PARTICIPANT.matcher(f[2]).matches()||f[1].equals(f[2]))return null;
        try{
            UUID id=UUID.fromString(f[3]);
            if(!id.toString().equals(f[3]))return null;
            BigDecimal amount=Money.parse(f[4]);
            if(!amount.toPlainString().equals(f[4]))return null;
            return new Terms(f[1],f[2],id,amount);
        }catch(IllegalArgumentException e){
            return null;
        }
    }
}
