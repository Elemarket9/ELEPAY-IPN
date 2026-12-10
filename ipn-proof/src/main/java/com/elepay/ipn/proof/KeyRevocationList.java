package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.SigningDomain;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Scheme-authority-signed key revocation list for offline bank-side proof verification.
 *
 * Trust comes solely from the pinned {@link TrustAnchor}; IPN cannot forge or suppress entries.
 * Each entry revokes {@code (participant, keyId)} effective at {@code revokedAt}: any signature
 * bearing a timestamp at or after {@code revokedAt} is rejected. To revoke a compromised key
 * retroactively across its entire lifetime, set {@code revokedAt} to its attestation start or {@link Instant#EPOCH}.
 */
public record KeyRevocationList(List<Entry> entries,Instant issuedAt,String authorityKeyId,
                                byte[] pqSignature,byte[] ecSignature) {
    public record Entry(String participant,String keyId,Instant revokedAt) {
        public Entry {
            if(!ParticipantProtocol.isParticipantId(participant)||keyId==null||!KEY_ID.matcher(keyId).matches()||revokedAt==null)
                throw new IllegalArgumentException("invalid revocation entry");
        }
    }

    private static final Pattern KEY_ID=Pattern.compile("[A-Za-z0-9_.-]{1,64}");
    private static final KeyRevocationList EMPTY=new KeyRevocationList(List.of(),Instant.EPOCH,"none",new byte[0],new byte[0]);

    public KeyRevocationList {
        Objects.requireNonNull(entries);
        entries=List.copyOf(entries);
        if(issuedAt==null||authorityKeyId==null||!KEY_ID.matcher(authorityKeyId).matches()||pqSignature==null||ecSignature==null)
            throw new IllegalArgumentException("invalid key revocation list");
        pqSignature=pqSignature.clone();
        ecSignature=ecSignature.clone();
    }

    /** An empty revocation list requiring no signature (used when no keys have been revoked). */
    public static KeyRevocationList empty(){return EMPTY;}

    public boolean isEmpty(){return entries.isEmpty()&&pqSignature.length==0&&ecSignature.length==0;}

    private static String domain(SigningDomain domain){return domain.statement("KEY-REVOCATION-LIST");}

    public byte[] statement(SigningDomain domain){
        var b=new StringBuilder();
        b.append(domain(domain)).append('\n').append(issuedAt).append('\n').append(authorityKeyId).append('\n').append(entries.size());
        for(var e:entries)b.append('\n').append(e.participant()).append('|').append(e.keyId()).append('|').append(e.revokedAt());
        return b.toString().getBytes(StandardCharsets.US_ASCII);
    }

    /** Scheme authority side: sign a revocation list using a hardware/token-backed signer. */
    public static KeyRevocationList issue(List<Entry> entries,Instant issuedAt,String authorityKeyId,
                                          com.elepay.ipn.kernel.ResponseSigningBackend signer,SigningDomain domain)throws GeneralSecurityException{
        var unsigned=new KeyRevocationList(entries,issuedAt,authorityKeyId,new byte[1],new byte[1]);
        byte[] statement=unsigned.statement(domain);
        return new KeyRevocationList(unsigned.entries,issuedAt,authorityKeyId,signer.signPq(statement),signer.signEc(statement));
    }

    /** Scheme authority side: sign a revocation list under the given trust domain. */
    public static KeyRevocationList issue(List<Entry> entries,Instant issuedAt,String authorityKeyId,
                                          PrivateKey authorityPq,PrivateKey authorityEc,SigningDomain domain)throws GeneralSecurityException{
        var unsigned=new KeyRevocationList(entries,issuedAt,authorityKeyId,new byte[1],new byte[1]);
        byte[] statement=unsigned.statement(domain);
        return new KeyRevocationList(unsigned.entries,issuedAt,authorityKeyId,
            sign("ML-DSA-65",authorityPq,statement),sign("SHA256withECDSA",authorityEc,statement));
    }

    public static KeyRevocationList issue(List<Entry> entries,Instant issuedAt,String authorityKeyId,
                                          PrivateKey authorityPq,PrivateKey authorityEc)throws GeneralSecurityException{
        return issue(entries,issuedAt,authorityKeyId,authorityPq,authorityEc,SigningDomain.current());
    }

    /** True when both scheme-authority signatures verify under the pinned anchor and domain. */
    public boolean signedBy(TrustAnchor anchor,SigningDomain domain){
        if(isEmpty())return true;
        if(!anchor.keyId().equals(authorityKeyId))return false;
        if(!ProofCrypto.validSignatureLengths(pqSignature,ecSignature)||!ProofCrypto.isP256(anchor.ecdsa()))return false;
        try{
            byte[] statement=statement(domain);
            return verify("ML-DSA-65",anchor.mlDsa(),statement,pqSignature)
                &&verify("SHA256withECDSA",anchor.ecdsa(),statement,ecSignature);
        }catch(GeneralSecurityException e){return false;}
    }

    /** True when this key is revoked at or before {@code signedAt}. */
    public boolean isRevoked(String participant,String keyId,Instant signedAt){
        for(var e:entries){
            if(e.participant().equals(participant)&&e.keyId().equals(keyId)&&!signedAt.isBefore(e.revokedAt()))return true;
        }
        return false;
    }

    public String encode(SigningDomain domain){
        if(isEmpty())throw new IllegalStateException("cannot encode unsigned empty revocation list");
        var b=Base64.getEncoder();
        return b.encodeToString(statement(domain))+"."+b.encodeToString(pqSignature)+"."+b.encodeToString(ecSignature);
    }

    public static KeyRevocationList decode(String encoded,SigningDomain domain){
        if(encoded==null||encoded.length()>ProtocolLimits.MAX_MESSAGE_BYTES)throw new IllegalArgumentException("revocation list");
        String[] parts=encoded.split("\\.",-1);
        if(parts.length!=3)throw new IllegalArgumentException("revocation list");
        var d=Base64.getDecoder();
        String[] f=new String(d.decode(parts[0]),StandardCharsets.US_ASCII).split("\n",-1);
        if(f.length<4||!domain(domain).equals(f[0]))throw new IllegalArgumentException("revocation list statement");
        Instant issuedAt=Instant.parse(f[1]);
        String authorityKeyId=f[2];
        int count=Integer.parseInt(f[3]);
        if(count<0||f.length!=4+count)throw new IllegalArgumentException("revocation list count");
        var list=new ArrayList<Entry>(count);
        for(int i=0;i<count;i++){
            String[] row=f[4+i].split("\\|",-1);
            if(row.length!=3)throw new IllegalArgumentException("revocation entry");
            list.add(new Entry(row[0],row[1],Instant.parse(row[2])));
        }
        var crl=new KeyRevocationList(list,issuedAt,authorityKeyId,d.decode(parts[1]),d.decode(parts[2]));
        if(!crl.encode(domain).equals(encoded))throw new IllegalArgumentException("non-canonical revocation list");
        return crl;
    }

    private static byte[] sign(String alg,PrivateKey key,byte[] data)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initSign(key);s.update(data);return s.sign();
    }
    private static boolean verify(String alg,PublicKey key,byte[] data,byte[] sig)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initVerify(key);s.update(data);return s.verify(sig);
    }
}
