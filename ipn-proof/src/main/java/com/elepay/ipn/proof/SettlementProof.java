package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.ParticipantProtocol;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Portable evidence that one payment settled to one receiver. It carries the sender bank's exact signed
 * instruction, the receiver bank's exact signed acceptance, both signing keys with their scheme-authority
 * attestations, and the hash-chained ledger entry. Anyone holding the scheme authority's public keys can check
 * it with {@link SettlementVerifier}; no IPN key or database is involved.
 */
public record SettlementProof(UUID transfer,String sender,String receiver,BigDecimal amount,
                              int journalShard,long journalSequence,String journalPrevious,String journalHash,
                              Signed instruction,Signed acceptance) {
    /** V1: shard 0 (every proof issued before V048, byte for byte). V2: adds the journal shard. */
    static final String DOMAIN="ELEPAY-IPN-SETTLEMENT-PROOF-V1",DOMAIN_V2="ELEPAY-IPN-SETTLEMENT-PROOF-V2";
    private static final Pattern HASH=Pattern.compile("[0-9a-f]{64}");
    private static final Pattern TOKEN=Pattern.compile("[A-Za-z0-9_.-]{1,64}");

    /** One participant-signed message exactly as admitted, with the signer's public keys and attestation. */
    public record Signed(String participant,String keyId,String operation,UUID requestId,String signedAt,byte[] body,
                         byte[] pqSignature,byte[] ecSignature,byte[] mlDsaSpki,byte[] ecdsaSpki,String attestation){
        public Signed{
            if(!ParticipantProtocol.isParticipantId(participant)||keyId==null||!TOKEN.matcher(keyId).matches()
                    ||operation==null||!TOKEN.matcher(operation).matches()||requestId==null||signedAt==null||signedAt.length()>40
                    ||body==null||pqSignature==null||ecSignature==null||mlDsaSpki==null||ecdsaSpki==null||attestation==null)
                throw new IllegalArgumentException("invalid signed record");
        }
        String encode(){
            var b=Base64.getEncoder();
            return String.join("|",participant,keyId,operation,requestId.toString(),signedAt,b.encodeToString(body),
                b.encodeToString(pqSignature),b.encodeToString(ecSignature),b.encodeToString(mlDsaSpki),b.encodeToString(ecdsaSpki),attestation);
        }
        static Signed decode(String line){
            String[] f=line.split("\\|",-1);
            if(f.length!=11)throw new IllegalArgumentException("signed record");
            var d=Base64.getDecoder();UUID id=UUID.fromString(f[3]);
            if(!id.toString().equals(f[3]))throw new IllegalArgumentException("request ID");
            return new Signed(f[0],f[1],f[2],id,f[4],d.decode(f[5]),d.decode(f[6]),d.decode(f[7]),d.decode(f[8]),d.decode(f[9]),f[10]);
        }
    }

    public SettlementProof{
        if(transfer==null||!ParticipantProtocol.isParticipantId(sender)||!ParticipantProtocol.isParticipantId(receiver)||sender.equals(receiver)
                ||amount==null||amount.signum()<=0||journalShard<0||journalShard>com.elepay.ipn.kernel.ProtocolLimits.MAX_JOURNAL_SHARD||journalSequence<1||journalPrevious==null||!HASH.matcher(journalPrevious).matches()
                ||journalHash==null||!HASH.matcher(journalHash).matches()||instruction==null||acceptance==null)
            throw new IllegalArgumentException("invalid settlement proof");
        amount=Money.parse(amount.toPlainString());
    }

    public byte[] encode(){
        List<String> lines=new ArrayList<>(List.of(journalShard==0?DOMAIN:DOMAIN_V2,"transfer="+transfer,"sender="+sender,"receiver="+receiver,
            "amount="+amount.toPlainString()));
        if(journalShard!=0)lines.add("journal_shard="+journalShard);
        lines.addAll(List.of("journal_sequence="+journalSequence,"journal_previous="+journalPrevious,
            "journal_hash="+journalHash,"instruction="+instruction.encode(),"acceptance="+acceptance.encode()));
        return String.join("\n",lines).getBytes(StandardCharsets.US_ASCII);
    }

    public static SettlementProof decode(byte[] encoded){
        if(encoded==null||encoded.length>com.elepay.ipn.kernel.ProtocolLimits.MAX_SETTLEMENT_PROOF_BYTES)throw new IllegalArgumentException("proof size");
        String[] lines=new String(encoded,StandardCharsets.US_ASCII).split("\n",-1);
        boolean v2=lines.length>0&&DOMAIN_V2.equals(lines[0]);
        String[] keys=v2?new String[]{"transfer","sender","receiver","amount","journal_shard","journal_sequence","journal_previous","journal_hash","instruction","acceptance"}
                        :new String[]{"transfer","sender","receiver","amount","journal_sequence","journal_previous","journal_hash","instruction","acceptance"};
        if(lines.length!=keys.length+1||!(v2||DOMAIN.equals(lines[0])))throw new IllegalArgumentException("proof format");
        String[] v=new String[keys.length];
        for(int i=0;i<keys.length;i++){
            if(!lines[i+1].startsWith(keys[i]+"="))throw new IllegalArgumentException("proof field "+keys[i]);
            v[i]=lines[i+1].substring(keys[i].length()+1);
        }
        UUID id=UUID.fromString(v[0]);if(!id.toString().equals(v[0]))throw new IllegalArgumentException("transfer");
        int o=v2?1:0,shard=v2?Integer.parseInt(v[4]):0;
        if(v2&&(shard==0||!v[4].equals(Integer.toString(shard))))throw new IllegalArgumentException("journal shard");
        var proof=new SettlementProof(id,v[1],v[2],Money.parse(v[3]),shard,Long.parseLong(v[4+o]),v[5+o],v[6+o],Signed.decode(v[7+o]),Signed.decode(v[8+o]));
        if(!java.util.Arrays.equals(proof.encode(),encoded))throw new IllegalArgumentException("non-canonical proof");
        return proof;
    }

    static byte[] hex(String h){return HexFormat.of().parseHex(h);}
}
