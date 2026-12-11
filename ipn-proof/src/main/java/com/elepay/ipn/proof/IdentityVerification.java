package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.kernel.ParticipantProtocol;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * An identity verification provider's signed result for one branch payment: "the person in front of this bank
 * matched this Ghana Card (or non-citizen or refugee card) biometrically, for this payment".
 *
 * Signed by the provider (an NIA-licensed IVSP), never by the bank, under keys the scheme authority attested to
 * the provider's identity ({@code IVSP-...}). It carries no card number, photo or biometric: the person appears
 * only as {@link #subject}, a pseudonym the provider derives per sending bank, so the same card always gives the
 * same subject at that bank and different subjects at different banks. {@link #challenge} binds it to exactly one
 * payment (sender, UETR, amount, receiver and both accounts), so it cannot be reused or moved to another payment.
 */
public record IdentityVerification(UUID reference,String provider,String bank,String document,String result,Instant verifiedAt,
                                   String challenge,String subject,String providerKeyId,byte[] mlDsaSpki,byte[] ecdsaSpki,
                                   String attestation,byte[] pqSignature,byte[] ecSignature){
    private static String domain(SigningDomain domain){return domain.statement("IDENTITY-VERIFICATION");}
    private static String challengeDomain(SigningDomain domain){return domain.statement("IDENTITY-CHALLENGE");}
    public static Set<String> documents(){return Settings.identityDocumentTypes();}
    private static final Pattern HEX64=Pattern.compile("[0-9a-f]{64}"),KEY_ID=Pattern.compile("[A-Za-z0-9_.-]{1,64}");

    public IdentityVerification{
        if(reference==null||provider==null||!provider.startsWith("IVSP-")||!ParticipantProtocol.isParticipantId(provider)
                ||!ParticipantProtocol.isParticipantId(bank)||!Settings.identityDocumentTypes().contains(document)||!"MATCH".equals(result)||verifiedAt==null
                ||challenge==null||!HEX64.matcher(challenge).matches()||subject==null||!HEX64.matcher(subject).matches()
                ||providerKeyId==null||!KEY_ID.matcher(providerKeyId).matches()||mlDsaSpki==null||ecdsaSpki==null||attestation==null
                ||pqSignature==null||ecSignature==null)
            throw new IllegalArgumentException("invalid identity verification");
        mlDsaSpki=mlDsaSpki.clone();ecdsaSpki=ecdsaSpki.clone();pqSignature=pqSignature.clone();ecSignature=ecSignature.clone();
    }

    /** The payment binding the bank sends to the provider before the biometric check, and IPN recomputes. */
    public static String challenge(String sender,UUID uetr,BigDecimal amount,String receiver,String debtorAccount,String creditorAccount,SigningDomain domain){
        String text=String.join("\n",challengeDomain(domain),sender,uetr.toString(),Money.parse(amount.toPlainString()).toPlainString(),receiver,debtorAccount,creditorAccount);
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));}
        catch(GeneralSecurityException e){throw new IllegalStateException(e);}
    }

    /** The payment binding the bank sends to the provider before the biometric check, and IPN recomputes. */
    public static String challenge(String sender,UUID uetr,BigDecimal amount,String receiver,String debtorAccount,String creditorAccount){
        return challenge(sender,uetr,amount,receiver,debtorAccount,creditorAccount,SigningDomain.current());
    }

    /** V111: domain-separated 4-agent challenge binding InstgAgt, InstdAgt, DbtrAgt, and CdtrAgt (required for sponsored branch payments). */
    public static String challengeV2(String instructingAgent,String instructedAgent,String debtorAgent,String creditorAgent,
                                     UUID uetr,BigDecimal amount,String debtorAccount,String creditorAccount,SigningDomain domain){
        ParticipantProtocol.validateActor(instructingAgent);
        ParticipantProtocol.validateActor(instructedAgent);
        ParticipantProtocol.validateActor(debtorAgent);
        ParticipantProtocol.validateActor(creditorAgent);
        String text=String.join("\n",domain.statement("IDENTITY-CHALLENGE-4AGENT"),instructingAgent,instructedAgent,
            debtorAgent,creditorAgent,uetr.toString(),Money.parse(amount.toPlainString()).toPlainString(),debtorAccount,creditorAccount);
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));}
        catch(GeneralSecurityException e){throw new IllegalStateException(e);}
    }

    /** V111: domain-separated 4-agent challenge under the current signing domain. */
    public static String challengeV2(String instructingAgent,String instructedAgent,String debtorAgent,String creditorAgent,
                                     UUID uetr,BigDecimal amount,String debtorAccount,String creditorAccount){
        return challengeV2(instructingAgent,instructedAgent,debtorAgent,creditorAgent,uetr,amount,debtorAccount,creditorAccount,SigningDomain.current());
    }

    public byte[] statement(SigningDomain domain){
        return String.join("\n",domain(domain),reference.toString(),provider,bank,document,result,verifiedAt.toString(),challenge,subject,providerKeyId)
            .getBytes(StandardCharsets.US_ASCII);
    }

    public byte[] statement(){return statement(SigningDomain.current());}

    /** Provider side: sign a match result under an explicit trust domain. */
    public static IdentityVerification issue(UUID reference,String provider,String bank,String document,Instant verifiedAt,String challenge,
                                             String subject,String keyId,PublicKey mlDsa,PublicKey ecdsa,String attestation,
                                             PrivateKey pq,PrivateKey ec,SigningDomain domain)throws GeneralSecurityException{
        var u=new IdentityVerification(reference,provider,bank,document,"MATCH",verifiedAt,challenge,subject,keyId,mlDsa.getEncoded(),ecdsa.getEncoded(),
            attestation,new byte[1],new byte[1]);
        byte[] s=u.statement(domain);
        return new IdentityVerification(reference,provider,bank,document,"MATCH",verifiedAt,challenge,subject,keyId,u.mlDsaSpki,u.ecdsaSpki,attestation,
            sign("ML-DSA-65",pq,s),sign("SHA256withECDSA",ec,s));
    }

    /** Provider side: sign a match result. */
    public static IdentityVerification issue(UUID reference,String provider,String bank,String document,Instant verifiedAt,String challenge,
                                             String subject,String keyId,PublicKey mlDsa,PublicKey ecdsa,String attestation,
                                             PrivateKey pq,PrivateKey ec)throws GeneralSecurityException{
        return issue(reference,provider,bank,document,verifiedAt,challenge,subject,keyId,mlDsa,ecdsa,attestation,pq,ec,SigningDomain.current());
    }

    /** Null when the provider signed it under a key the pinned scheme authority attested to that provider. */
    public String verify(TrustAnchor anchor){return verify(anchor,SigningDomain.current(),KeyRevocationList.empty());}

    /** Null when the provider signed it under an explicit trust domain and IDENTITY_PROVIDER role. */
    public String verify(TrustAnchor anchor,SigningDomain domain){return verify(anchor,domain,KeyRevocationList.empty());}

    /** Null when the provider signed it under an explicit trust domain, IDENTITY_PROVIDER role, and unrevoked key. */
    public String verify(TrustAnchor anchor,SigningDomain domain,KeyRevocationList revocations){
        try{
            if(revocations==null||!revocations.signedBy(anchor,domain))
                return "revocation list is not signed by the pinned scheme authority";
            if(!ProofCrypto.validSignatureLengths(pqSignature,ecSignature))return "signature length is invalid";
            PublicKey ml=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(mlDsaSpki));
            PublicKey ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(ecdsaSpki));
            if(!ProofCrypto.isP256(ec))return "ecdsa key must use P-256";
            var a=KeyAttestation.decode(attestation,domain);
            if(!a.signedBy(anchor,domain))return "provider key is not attested by the pinned scheme authority";
            if(!a.covers(KeyAttestation.Role.IDENTITY_PROVIDER,provider,providerKeyId,ml,ec,verifiedAt))
                return "attestation does not cover this provider key at the verification time";
            if(revocations.isRevoked(provider,providerKeyId,verifiedAt))return "provider signing key is revoked";
            byte[] s=statement(domain);
            if(!check("ML-DSA-65",ml,s,pqSignature)||!check("SHA256withECDSA",ec,s,ecSignature))return "provider signature does not verify";
            return null;
        }catch(Exception e){return "unreadable identity verification";}
    }

    /** One line under the given domain, safe inside XML text: base64(statement)|base64(ML-DSA key)|base64(EC key)|attestation|base64(sig)|base64(sig). */
    public String encode(SigningDomain domain){
        var b=Base64.getEncoder();
        return String.join("|",b.encodeToString(statement(domain)),b.encodeToString(mlDsaSpki),b.encodeToString(ecdsaSpki),attestation,
            b.encodeToString(pqSignature),b.encodeToString(ecSignature));
    }

    /** One line, safe inside XML text: base64(statement)|base64(ML-DSA key)|base64(EC key)|attestation|base64(sig)|base64(sig). */
    public String encode(){return encode(SigningDomain.current());}

    public static IdentityVerification decode(String encoded,SigningDomain domain){
        if(encoded==null||encoded.length()>com.elepay.ipn.kernel.ProtocolLimits.MAX_ATTESTATION_CHARS*2)throw new IllegalArgumentException("identity verification");
        String[] p=encoded.split("\\|",-1);
        if(p.length!=6)throw new IllegalArgumentException("identity verification");
        var d=Base64.getDecoder();
        String[] f=new String(d.decode(p[0]),StandardCharsets.US_ASCII).split("\n",-1);
        if(f.length!=10||!domain(domain).equals(f[0]))throw new IllegalArgumentException("identity verification statement");
        var v=new IdentityVerification(UUID.fromString(f[1]),f[2],f[3],f[4],f[5],Instant.parse(f[6]),f[7],f[8],f[9],d.decode(p[1]),d.decode(p[2]),p[3],d.decode(p[4]),d.decode(p[5]));
        if(!v.encode(domain).equals(encoded))throw new IllegalArgumentException("non-canonical identity verification");
        return v;
    }

    public static IdentityVerification decode(String encoded){return decode(encoded,SigningDomain.current());}

    private static byte[] sign(String alg,PrivateKey key,byte[] data)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initSign(key);s.update(data);return s.sign();
    }
    private static boolean check(String alg,PublicKey key,byte[] data,byte[] sig)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initVerify(key);s.update(data);return s.verify(sig);
    }
}
