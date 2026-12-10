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
public record KeyAttestation(Role role,String participant,String keyId,byte[] mlDsaSha256,byte[] ecdsaSha256,
                             Instant validFrom,Instant validUntil,String authorityKeyId,byte[] pqSignature,byte[] ecSignature) {
    /** Distinct key purposes so an attested settlement-agent, identity-provider, or witness key can never verify as a bank. */
    public enum Role { PARTICIPANT, SETTLEMENT_AGENT, IDENTITY_PROVIDER, WITNESS }

    private static String domain(SigningDomain domain){return domain.statement("KEY-ATTESTATION");}
    private static final Pattern KEY_ID=Pattern.compile("[A-Za-z0-9_.-]{1,64}");

    public KeyAttestation{
        if(role==null||!ParticipantProtocol.isParticipantId(participant)||keyId==null||!KEY_ID.matcher(keyId).matches()
                ||authorityKeyId==null||!KEY_ID.matcher(authorityKeyId).matches()
                ||mlDsaSha256==null||mlDsaSha256.length!=32||ecdsaSha256==null||ecdsaSha256.length!=32
                ||validFrom==null||validUntil==null||!validFrom.isBefore(validUntil)||pqSignature==null||ecSignature==null)
            throw new IllegalArgumentException("invalid key attestation");
        mlDsaSha256=mlDsaSha256.clone();ecdsaSha256=ecdsaSha256.clone();pqSignature=pqSignature.clone();ecSignature=ecSignature.clone();
    }

    /** Infers the canonical role for well-known identities when callers use legacy overloads. */
    public static Role inferRole(String participant){
        if(FundingInstruction.AGENT.equals(participant))return Role.SETTLEMENT_AGENT;
        if(WitnessHeadAttestation.WITNESS.equals(participant))return Role.WITNESS;
        if(participant!=null&&participant.startsWith("IVSP-"))return Role.IDENTITY_PROVIDER;
        return Role.PARTICIPANT;
    }

    /** The exact bytes the scheme authority signs under the given trust domain. */
    public byte[] statement(SigningDomain domain){
        var hex=HexFormat.of();
        return String.join("\n",domain(domain),role.name(),participant,keyId,hex.formatHex(mlDsaSha256),hex.formatHex(ecdsaSha256),
            validFrom.toString(),validUntil.toString(),authorityKeyId).getBytes(StandardCharsets.US_ASCII);
    }

    /** The exact bytes the scheme authority signs under the current process domain. */
    public byte[] statement(){return statement(SigningDomain.current());}

    /** Scheme authority side: attest a key for an explicit role under an explicit trust domain. */
    public static KeyAttestation issue(Role role,String participant,String keyId,PublicKey mlDsa,PublicKey ecdsa,Instant from,Instant until,
                                       String authorityKeyId,PrivateKey authorityPq,PrivateKey authorityEc,SigningDomain domain)throws GeneralSecurityException{
        var unsigned=new KeyAttestation(role,participant,keyId,sha256(mlDsa),sha256(ecdsa),from,until,authorityKeyId,new byte[1],new byte[1]);
        byte[] statement=unsigned.statement(domain);
        return new KeyAttestation(role,participant,keyId,unsigned.mlDsaSha256,unsigned.ecdsaSha256,from,until,authorityKeyId,
            sign("ML-DSA-65",authorityPq,statement),sign("SHA256withECDSA",authorityEc,statement));
    }

    /** Scheme authority side: attest a key for an explicit role under the current process domain. */
    public static KeyAttestation issue(Role role,String participant,String keyId,PublicKey mlDsa,PublicKey ecdsa,Instant from,Instant until,
                                       String authorityKeyId,PrivateKey authorityPq,PrivateKey authorityEc)throws GeneralSecurityException{
        return issue(role,participant,keyId,mlDsa,ecdsa,from,until,authorityKeyId,authorityPq,authorityEc,SigningDomain.current());
    }

    /** Scheme authority side: attest a key the participant delivered out of band (never one read from IPN's database). */
    public static KeyAttestation issue(String participant,String keyId,PublicKey mlDsa,PublicKey ecdsa,Instant from,Instant until,
                                       String authorityKeyId,PrivateKey authorityPq,PrivateKey authorityEc)throws GeneralSecurityException{
        return issue(inferRole(participant),participant,keyId,mlDsa,ecdsa,from,until,authorityKeyId,authorityPq,authorityEc,SigningDomain.current());
    }

    /** Both scheme authority signatures are valid under the pinned anchor and explicit trust domain. */
    public boolean signedBy(TrustAnchor anchor,SigningDomain domain){
        if(!anchor.keyId().equals(authorityKeyId))return false;
        if(!ProofCrypto.validSignatureLengths(pqSignature,ecSignature)||!ProofCrypto.isP256(anchor.ecdsa()))return false;
        try{
            byte[] statement=statement(domain);
            return verify("ML-DSA-65",anchor.mlDsa(),statement,pqSignature)&&verify("SHA256withECDSA",anchor.ecdsa(),statement,ecSignature);
        }catch(GeneralSecurityException e){return false;}
    }

    /** Both scheme authority signatures are valid under the pinned anchor. */
    public boolean signedBy(TrustAnchor anchor){return signedBy(anchor,SigningDomain.current());}

    /** This attestation covers exactly these public keys for this role, participant and key ID, at this instant. */
    public boolean covers(Role expectedRole,String participant,String keyId,PublicKey mlDsa,PublicKey ecdsa,Instant at)throws GeneralSecurityException{
        return this.role==expectedRole&&this.participant.equals(participant)&&this.keyId.equals(keyId)
            &&MessageDigest.isEqual(mlDsaSha256,sha256(mlDsa))&&MessageDigest.isEqual(ecdsaSha256,sha256(ecdsa))
            &&!at.isBefore(validFrom)&&at.isBefore(validUntil);
    }

    /** This attestation covers exactly these public keys for this participant and key ID, at this instant. */
    public boolean covers(String participant,String keyId,PublicKey mlDsa,PublicKey ecdsa,Instant at)throws GeneralSecurityException{
        return covers(inferRole(participant),participant,keyId,mlDsa,ecdsa,at);
    }

    /** Single-line portable form under the given domain: base64(statement).base64(ML-DSA signature).base64(ECDSA signature). */
    public String encode(SigningDomain domain){
        var b=Base64.getEncoder();
        return b.encodeToString(statement(domain))+"."+b.encodeToString(pqSignature)+"."+b.encodeToString(ecSignature);
    }

    /** Single-line portable form: base64(statement).base64(ML-DSA signature).base64(ECDSA signature). */
    public String encode(){return encode(SigningDomain.current());}

    public static KeyAttestation decode(String encoded,SigningDomain domain){
        if(encoded==null||encoded.length()>com.elepay.ipn.kernel.ProtocolLimits.MAX_ATTESTATION_CHARS)throw new IllegalArgumentException("attestation");
        String[] parts=encoded.split("\\.",-1);
        if(parts.length!=3)throw new IllegalArgumentException("attestation");
        var d=Base64.getDecoder();
        String[] f=new String(d.decode(parts[0]),StandardCharsets.US_ASCII).split("\n",-1);
        if(f.length!=9||!domain(domain).equals(f[0]))throw new IllegalArgumentException("attestation statement");
        var hex=HexFormat.of();
        var a=new KeyAttestation(Role.valueOf(f[1]),f[2],f[3],hex.parseHex(f[4]),hex.parseHex(f[5]),Instant.parse(f[6]),Instant.parse(f[7]),f[8],
            d.decode(parts[1]),d.decode(parts[2]));
        if(!a.encode(domain).equals(encoded))throw new IllegalArgumentException("non-canonical attestation");
        return a;
    }

    public static KeyAttestation decode(String encoded){return decode(encoded,SigningDomain.current());}

    public static byte[] sha256(PublicKey key)throws GeneralSecurityException{return MessageDigest.getInstance("SHA-256").digest(key.getEncoded());}
    private static byte[] sign(String alg,PrivateKey key,byte[] data)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initSign(key);s.update(data);return s.sign();
    }
    private static boolean verify(String alg,PublicKey key,byte[] data,byte[] signature)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initVerify(key);s.update(data);return s.verify(signature);
    }
}
