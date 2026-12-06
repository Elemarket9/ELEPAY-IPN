package com.elepay.ipn.kernel;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.regex.Pattern;

/** Internal canonical debit instruction ("ipn.transfer") for the direct clearing API. Not accepted from the network. */
public final class TransferInstruction {
    private TransferInstruction(){}
    public static final String OPERATION="ipn.transfer";
    private static final String TRANSFER_HEADER="IPN-TRANSFER-V1";
    private static final Pattern PARTICIPANT=Pattern.compile("[A-Z0-9][A-Z0-9-]{0,31}");

    public record Terms(String sender,String receiver,UUID id,BigDecimal amount){}

    /** Canonical body: header, sender, receiver, transfer UUID and fixed-scale amount, LF-separated. */
    public static byte[] body(String sender,String receiver,UUID id,BigDecimal amount){
        if(sender==null||!PARTICIPANT.matcher(sender).matches()||receiver==null||!PARTICIPANT.matcher(receiver).matches()
                ||id==null||amount==null)throw new IllegalArgumentException("invalid transfer instruction");
        String text=String.join("\n",TRANSFER_HEADER,sender,receiver,id.toString(),
            Money.parse(amount.toPlainString()).toPlainString());
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    public static Terms parse(byte[] body){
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
