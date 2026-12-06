package com.elepay.ipn.gateway;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.TransferInstruction;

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
 * The participant's gateway login records it with gateway_mandate (V034); the database accepts a transfer
 * only when it matches an unconsumed mandate of its sender. The clearing runtime cannot record mandates.
 */
public final class DebitMandates {
    private static final Pattern PARTICIPANT=ParticipantProtocol.ID;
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
            if(!TransferInstruction.OPERATION.equals(operation))return null;
            TransferInstruction.Terms t=TransferInstruction.parse(body);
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

    /** The network gateway's extractor: ISO 20022 debits, with the profile loaded once per process. */
    public static Extractor standard(){
        return (c,participant,operation,request,signedAt,body)->{
            if(!"pacs.008".equals(operation)&&!"pacs.004".equals(operation))return null;
            return StandardProfile.EXTRACTOR.extract(c,participant,operation,request,signedAt,body);
        };
    }
    private static final class StandardProfile {
        static final Extractor EXTRACTOR=load();
        private static Extractor load(){
            try{return iso20022(new IsoProfile());}
            catch(Exception e){throw new IllegalStateException("ISO 20022 profile unavailable",e);}
        }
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

}
