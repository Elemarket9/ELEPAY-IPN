package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.SigningDomain;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The outside witness's signed attestation of one verified journal shard head.
 *
 * Trust comes solely from the pinned scheme authority ({@link TrustAnchor}), which attests the witness's
 * keys under {@link KeyAttestation.Role#WITNESS} and fixed identity {@value #WITNESS}. No IPN key or database
 * lookup is involved. Banks pass a {@link WitnessHeadAttestation} (plus optional hash-chain suffix links) to
 * {@link SettlementVerifier#verifyAnchored} to prove that a settlement proof is actually committed in the
 * witness-verified ledger, not merely a pair of bank signatures IPN withheld or replayed.
 */
public record WitnessHeadAttestation(int shard,long sequence,String headHash,Instant signedAt,String witnessKeyId,
                                     byte[] mlDsaSpki,byte[] ecdsaSpki,String attestation,byte[] pqSignature,byte[] ecSignature) {
    /** Fixed identity under which the scheme authority attests outside-witness keys. */
    public static final String WITNESS="OUTSIDE-WITNESS";
    private static final Pattern KEY_ID=Pattern.compile("[A-Za-z0-9_.-]{1,64}");
    private static final Pattern HEX64=Pattern.compile("[0-9a-f]{64}");

    /** One subsequent ledger entry on the same shard linking a proof's journal entry up to a witness-signed head. */
    public record ChainLink(long sequence,UUID transfer,String debit,String credit,BigDecimal amount) {
        public ChainLink {
            if(sequence<=0||transfer==null||!ParticipantProtocol.isParticipantId(debit)
                    ||!ParticipantProtocol.isParticipantId(credit)||debit.equals(credit)||amount==null||amount.signum()<=0)
                throw new IllegalArgumentException("invalid journal chain link");
            amount=Money.parse(amount.toPlainString());
        }
    }

    public WitnessHeadAttestation {
        if(shard<0||shard>ProtocolLimits.MAX_JOURNAL_SHARD||sequence<=0||headHash==null||!HEX64.matcher(headHash).matches()
                ||signedAt==null||witnessKeyId==null||!KEY_ID.matcher(witnessKeyId).matches()
                ||mlDsaSpki==null||ecdsaSpki==null||attestation==null||pqSignature==null||ecSignature==null)
            throw new IllegalArgumentException("invalid witness head attestation");
        mlDsaSpki=mlDsaSpki.clone();ecdsaSpki=ecdsaSpki.clone();pqSignature=pqSignature.clone();ecSignature=ecSignature.clone();
    }

    private static String domain(SigningDomain domain){return domain.statement("WITNESS-HEAD");}

    /** Exact bytes signed by the outside witness under the given trust domain. */
    public byte[] statement(SigningDomain domain){
        return String.join("\n",domain(domain),Integer.toString(shard),Long.toString(sequence),headHash,
            signedAt.toString(),witnessKeyId).getBytes(StandardCharsets.US_ASCII);
    }

    /** Outside witness side: sign a verified shard head using a hardware/token-backed signer. */
    public static WitnessHeadAttestation issue(int shard,long sequence,byte[] headHash,Instant signedAt,String witnessKeyId,
                                               PublicKey mlDsa,PublicKey ecdsa,String attestation,
                                               com.elepay.ipn.kernel.ResponseSigningBackend signer,SigningDomain domain)throws GeneralSecurityException{
        Objects.requireNonNull(headHash);
        String hex=HexFormat.of().formatHex(headHash);
        var unsigned=new WitnessHeadAttestation(shard,sequence,hex,signedAt,witnessKeyId,
            mlDsa.getEncoded(),ecdsa.getEncoded(),attestation,new byte[1],new byte[1]);
        byte[] s=unsigned.statement(domain);
        return new WitnessHeadAttestation(shard,sequence,hex,signedAt,witnessKeyId,unsigned.mlDsaSpki,unsigned.ecdsaSpki,
            attestation,signer.signPq(s),signer.signEc(s));
    }

    /** Outside witness side: sign a verified shard head. */
    public static WitnessHeadAttestation issue(int shard,long sequence,byte[] headHash,Instant signedAt,String witnessKeyId,
                                               PublicKey mlDsa,PublicKey ecdsa,String attestation,
                                               PrivateKey pq,PrivateKey ec,SigningDomain domain)throws GeneralSecurityException{
        Objects.requireNonNull(headHash);
        String hex=HexFormat.of().formatHex(headHash);
        var unsigned=new WitnessHeadAttestation(shard,sequence,hex,signedAt,witnessKeyId,
            mlDsa.getEncoded(),ecdsa.getEncoded(),attestation,new byte[1],new byte[1]);
        byte[] s=unsigned.statement(domain);
        return new WitnessHeadAttestation(shard,sequence,hex,signedAt,witnessKeyId,unsigned.mlDsaSpki,unsigned.ecdsaSpki,
            attestation,sign("ML-DSA-65",pq,s),sign("SHA256withECDSA",ec,s));
    }

    /** Null when both signatures are the outside witness's, under an unrevoked WITNESS key attested by the pinned anchor. */
    public String verify(TrustAnchor anchor,SigningDomain domain,Clock clock,Duration maxAge,KeyRevocationList revocations){
        try{
            Instant now=clock.instant();
            if(signedAt.isAfter(now.plus(ProtocolLimits.MAX_SIGNATURE_SKEW)))return "witness head timestamp is in the future";
            if(signedAt.isBefore(now.minus(maxAge)))return "witness head attestation is older than maximum age";
            if(revocations==null||!revocations.signedBy(anchor,domain))
                return "revocation list is not signed by the pinned scheme authority";
            if(!ProofCrypto.validSignatureLengths(pqSignature,ecSignature))return "signature length is invalid";
            PublicKey ml=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(mlDsaSpki));
            PublicKey ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(ecdsaSpki));
            if(!ProofCrypto.isP256(ec))return "ecdsa key must use P-256";
            var a=KeyAttestation.decode(attestation,domain);
            if(!a.signedBy(anchor,domain))return "witness key is not attested by the pinned scheme authority";
            if(!a.covers(KeyAttestation.Role.WITNESS,WITNESS,witnessKeyId,ml,ec,signedAt))
                return "attestation does not cover this witness key at the signing time";
            if(revocations.isRevoked(WITNESS,witnessKeyId,signedAt))return "witness signing key is revoked";
            byte[] s=statement(domain);
            if(!check("ML-DSA-65",ml,s,pqSignature)||!check("SHA256withECDSA",ec,s,ecSignature))
                return "witness head signature does not verify";
            return null;
        }catch(Exception e){return "unreadable witness head attestation";}
    }

    /** Single-line portable form under the given domain. */
    public String encode(SigningDomain domain){
        var b=Base64.getEncoder();
        return String.join("|",b.encodeToString(statement(domain)),b.encodeToString(mlDsaSpki),b.encodeToString(ecdsaSpki),
            attestation,b.encodeToString(pqSignature),b.encodeToString(ecSignature));
    }

    public static WitnessHeadAttestation decode(String encoded,SigningDomain domain){
        if(encoded==null||encoded.length()>ProtocolLimits.MAX_ATTESTATION_CHARS*2)throw new IllegalArgumentException("witness head");
        String[] p=encoded.split("\\|",-1);
        if(p.length!=6)throw new IllegalArgumentException("witness head");
        var d=Base64.getDecoder();
        String[] f=new String(d.decode(p[0]),StandardCharsets.US_ASCII).split("\n",-1);
        if(f.length!=6||!domain(domain).equals(f[0]))throw new IllegalArgumentException("witness head statement");
        var out=new WitnessHeadAttestation(Integer.parseInt(f[1]),Long.parseLong(f[2]),f[3],Instant.parse(f[4]),f[5],
            d.decode(p[1]),d.decode(p[2]),p[3],d.decode(p[4]),d.decode(p[5]));
        if(!out.encode(domain).equals(encoded))throw new IllegalArgumentException("non-canonical witness head attestation");
        return out;
    }

    private static byte[] sign(String alg,PrivateKey key,byte[] data)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initSign(key);s.update(data);return s.sign();
    }
    private static boolean check(String alg,PublicKey key,byte[] data,byte[] sig)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initVerify(key);s.update(data);return s.verify(sig);
    }
}
