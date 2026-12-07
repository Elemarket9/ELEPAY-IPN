package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.SigningDomain;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * A scheme authority's statement that a participant's signing key really belongs to that participant.
 *
 * The scheme authority is held outside IPN's control (testnet: a separate key custodian and ceremony; live: the
 * scheme owner or regulator, on an HSM). Banks pin its public keys ({@link TrustAnchor}). IPN stores attestations
 * but cannot create them, so an IPN administrator who inserts their own key for a bank still cannot produce
 * signatures any bank will accept as that bank's.
 */
public record KeyAttestation(String participant,String keyId,byte[] mlDsaSha256,byte[] ecdsaSha256,
                             Instant validFrom,Instant validUntil,String authorityKeyId,byte[] pqSignature,byte[] ecSignature) {
    private static String domain(){return SigningDomain.current().statement("KEY-ATTESTATION");}
    private static final Pattern KEY_ID=Pattern.compile("[A-Za-z0-9_.-]{1,64}");

    public KeyAttestation{
        if(!ParticipantProtocol.isParticipantId(participant)||keyId==null||!KEY_ID.matcher(keyId).matches()
                ||authorityKeyId==null||!KEY_ID.matcher(authorityKeyId).matches()
                ||mlDsaSha256==null||mlDsaSha256.length!=32||ecdsaSha256==null||ecdsaSha256.length!=32
                ||validFrom==null||validUntil==null||!validFrom.isBefore(validUntil)||pqSignature==null||ecSignature==null)
            throw new IllegalArgumentException("invalid key attestation");
        mlDsaSha256=mlDsaSha256.clone();ecdsaSha256=ecdsaSha256.clone();pqSignature=pqSignature.clone();ecSignature=ecSignature.clone();
    }

    /** The exact bytes the scheme authority signs. */
    public byte[] statement(){
        var hex=HexFormat.of();
        return String.join("\n",domain(),participant,keyId,hex.formatHex(mlDsaSha256),hex.formatHex(ecdsaSha256),
            validFrom.toString(),validUntil.toString(),authorityKeyId).getBytes(StandardCharsets.US_ASCII);
    }

    /** Scheme authority side: attest a key the participant delivered out of band (never one read from IPN's database). */
    public static KeyAttestation issue(String participant,String keyId,PublicKey mlDsa,PublicKey ecdsa,Instant from,Instant until,
                                       String authorityKeyId,PrivateKey authorityPq,PrivateKey authorityEc)throws GeneralSecurityException{
        var unsigned=new KeyAttestation(participant,keyId,sha256(mlDsa),sha256(ecdsa),from,until,authorityKeyId,new byte[1],new byte[1]);
        byte[] statement=unsigned.statement();
        return new KeyAttestation(participant,keyId,unsigned.mlDsaSha256,unsigned.ecdsaSha256,from,until,authorityKeyId,
            sign("ML-DSA-65",authorityPq,statement),sign("SHA256withECDSA",authorityEc,statement));
    }

    /** Both scheme authority signatures are valid under the pinned anchor. */
    public boolean signedBy(TrustAnchor anchor){
        if(!anchor.keyId().equals(authorityKeyId))return false;
        try{
            byte[] statement=statement();
            return verify("ML-DSA-65",anchor.mlDsa(),statement,pqSignature)&&verify("SHA256withECDSA",anchor.ecdsa(),statement,ecSignature);
        }catch(GeneralSecurityException e){return false;}
    }

    /** This attestation covers exactly these public keys for this participant and key ID, at this instant. */
    public boolean covers(String participant,String keyId,PublicKey mlDsa,PublicKey ecdsa,Instant at)throws GeneralSecurityException{
        return this.participant.equals(participant)&&this.keyId.equals(keyId)
            &&MessageDigest.isEqual(mlDsaSha256,sha256(mlDsa))&&MessageDigest.isEqual(ecdsaSha256,sha256(ecdsa))
            &&!at.isBefore(validFrom)&&at.isBefore(validUntil);
    }

    /** Single-line portable form: base64(statement).base64(ML-DSA signature).base64(ECDSA signature). */
    public String encode(){
        var b=Base64.getEncoder();
        return b.encodeToString(statement())+"."+b.encodeToString(pqSignature)+"."+b.encodeToString(ecSignature);
    }

    public static KeyAttestation decode(String encoded){
        if(encoded==null||encoded.length()>com.elepay.ipn.kernel.ProtocolLimits.MAX_ATTESTATION_CHARS)throw new IllegalArgumentException("attestation");
        String[] parts=encoded.split("\\.",-1);
        if(parts.length!=3)throw new IllegalArgumentException("attestation");
        var d=Base64.getDecoder();
        String[] f=new String(d.decode(parts[0]),StandardCharsets.US_ASCII).split("\n",-1);
        if(f.length!=8||!domain().equals(f[0]))throw new IllegalArgumentException("attestation statement");
        var hex=HexFormat.of();
        var a=new KeyAttestation(f[1],f[2],hex.parseHex(f[3]),hex.parseHex(f[4]),Instant.parse(f[5]),Instant.parse(f[6]),f[7],
            d.decode(parts[1]),d.decode(parts[2]));
        if(!a.encode().equals(encoded))throw new IllegalArgumentException("non-canonical attestation");
        return a;
    }

    static byte[] sha256(PublicKey key)throws GeneralSecurityException{return MessageDigest.getInstance("SHA-256").digest(key.getEncoded());}
    private static byte[] sign(String alg,PrivateKey key,byte[] data)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initSign(key);s.update(data);return s.sign();
    }
    private static boolean verify(String alg,PublicKey key,byte[] data,byte[] signature)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initVerify(key);s.update(data);return s.verify(signature);
    }
}
