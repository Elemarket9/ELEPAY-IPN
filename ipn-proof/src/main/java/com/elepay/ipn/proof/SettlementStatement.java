package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.SigningDomain;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The settlement agent's signed balance of the scheme's settlement account at the RTGS at one moment (V069).
 *
 * Every GHS of participant liquidity inside IPN must be backed by money in that account: the account balance at
 * {@code asOf} must equal the sum of every signed FUND minus every signed DEFUND the agent signed up to {@code asOf}.
 * The witness checks exactly that, trusting only the pinned scheme authority (the same key attestation as
 * {@link FundingInstruction}); IPN stores the statement but cannot make one.
 */
public record SettlementStatement(UUID id,String account,BigDecimal balance,Instant asOf,Instant signedAt,String agentKeyId,
                                  byte[] mlDsaSpki,byte[] ecdsaSpki,String attestation,byte[] pqSignature,byte[] ecSignature) {
    private static String domain(SigningDomain domain){return domain.statement("SETTLEMENT-STATEMENT");}
    private static final Pattern NAME=Pattern.compile("[A-Za-z0-9_.-]{1,64}");

    public SettlementStatement{
        if(id==null||account==null||!NAME.matcher(account).matches()||balance==null||balance.signum()<0||asOf==null||signedAt==null
                ||signedAt.isBefore(asOf)||agentKeyId==null||!NAME.matcher(agentKeyId).matches()
                ||mlDsaSpki==null||ecdsaSpki==null||attestation==null||pqSignature==null||ecSignature==null)
            throw new IllegalArgumentException("invalid settlement statement");
        balance=Money.parseNonNegative(balance.toPlainString());
        mlDsaSpki=mlDsaSpki.clone();ecdsaSpki=ecdsaSpki.clone();pqSignature=pqSignature.clone();ecSignature=ecSignature.clone();
    }

    /** The exact bytes the settlement agent signs under the given trust domain. */
    public byte[] statement(SigningDomain domain){
        return String.join("\n",domain.statement("SETTLEMENT-STATEMENT"),id.toString(),account,balance.toPlainString(),asOf.toString(),signedAt.toString(),agentKeyId)
            .getBytes(StandardCharsets.US_ASCII);
    }

    /** The exact bytes the settlement agent signs. */
    public byte[] statement(){return statement(SigningDomain.current());}

    /** Settlement agent side (hardware/token-backed signer). */
    public static SettlementStatement issue(UUID id,String account,BigDecimal balance,Instant asOf,String agentKeyId,
                                            PublicKey mlDsa,PublicKey ecdsa,String attestation,
                                            com.elepay.ipn.kernel.ResponseSigningBackend signer,SigningDomain domain)throws GeneralSecurityException{
        Instant now=Instant.now();
        var unsigned=new SettlementStatement(id,account,balance,asOf,now,agentKeyId,mlDsa.getEncoded(),ecdsa.getEncoded(),attestation,new byte[1],new byte[1]);
        byte[] s=unsigned.statement(domain);
        return new SettlementStatement(id,account,unsigned.balance,asOf,now,agentKeyId,unsigned.mlDsaSpki,unsigned.ecdsaSpki,
            attestation,signer.signPq(s),signer.signEc(s));
    }

    /** Settlement agent side. */
    public static SettlementStatement issue(UUID id,String account,BigDecimal balance,Instant asOf,String agentKeyId,
                                            PublicKey mlDsa,PublicKey ecdsa,String attestation,PrivateKey pq,PrivateKey ec,SigningDomain domain)throws GeneralSecurityException{
        Instant now=Instant.now();
        var unsigned=new SettlementStatement(id,account,balance,asOf,now,agentKeyId,mlDsa.getEncoded(),ecdsa.getEncoded(),attestation,new byte[1],new byte[1]);
        byte[] s=unsigned.statement(domain);
        return new SettlementStatement(id,account,unsigned.balance,asOf,now,agentKeyId,unsigned.mlDsaSpki,unsigned.ecdsaSpki,
            attestation,sign("ML-DSA-65",pq,s),sign("SHA256withECDSA",ec,s));
    }

    /** Settlement agent side. */
    public static SettlementStatement issue(UUID id,String account,BigDecimal balance,Instant asOf,String agentKeyId,
                                            PublicKey mlDsa,PublicKey ecdsa,String attestation,PrivateKey pq,PrivateKey ec)throws GeneralSecurityException{
        return issue(id,account,balance,asOf,agentKeyId,mlDsa,ecdsa,attestation,pq,ec,SigningDomain.current());
    }

    /** Null when both signatures are the settlement agent's, under a key the pinned scheme authority attested. */
    public String verify(TrustAnchor anchor){return verify(anchor,SigningDomain.current(),KeyRevocationList.empty());}

    /** Null when both signatures are the settlement agent's under an explicit trust domain and SETTLEMENT_AGENT role. */
    public String verify(TrustAnchor anchor,SigningDomain domain){return verify(anchor,domain,KeyRevocationList.empty());}

    /** Null when both signatures are the settlement agent's under an explicit trust domain, SETTLEMENT_AGENT role, and unrevoked key. */
    public String verify(TrustAnchor anchor,SigningDomain domain,KeyRevocationList revocations){
        try{
            if(revocations==null||!revocations.signedBy(anchor,domain))
                return "revocation list is not signed by the pinned scheme authority";
            if(!ProofCrypto.validSignatureLengths(pqSignature,ecSignature))return "signature length is invalid";
            PublicKey ml=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(mlDsaSpki));
            PublicKey ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(ecdsaSpki));
            if(!ProofCrypto.isP256(ec))return "ecdsa key must use P-256";
            var a=KeyAttestation.decode(attestation,domain);
            if(!a.signedBy(anchor,domain))return "settlement agent key is not attested by the pinned scheme authority";
            if(!a.covers(KeyAttestation.Role.SETTLEMENT_AGENT,FundingInstruction.AGENT,agentKeyId,ml,ec,signedAt))
                return "attestation does not cover this settlement agent key at the signing time";
            if(revocations.isRevoked(FundingInstruction.AGENT,agentKeyId,signedAt))return "settlement agent signing key is revoked";
            byte[] s=statement(domain);
            if(!check("ML-DSA-65",ml,s,pqSignature)||!check("SHA256withECDSA",ec,s,ecSignature))return "signature does not verify";
            return null;
        }catch(Exception e){return "unreadable settlement statement";}
    }

    /** One line under the given domain: base64(statement)|base64(ML-DSA key)|base64(EC key)|attestation|base64(ML-DSA sig)|base64(EC sig). */
    public String encode(SigningDomain domain){
        var b=Base64.getEncoder();
        return String.join("|",b.encodeToString(statement(domain)),b.encodeToString(mlDsaSpki),b.encodeToString(ecdsaSpki),attestation,
            b.encodeToString(pqSignature),b.encodeToString(ecSignature));
    }

    /** One line: base64(statement)|base64(ML-DSA key)|base64(EC key)|attestation|base64(ML-DSA sig)|base64(EC sig). */
    public String encode(){return encode(SigningDomain.current());}

    public static SettlementStatement decode(String encoded,SigningDomain domain){
        if(encoded==null||encoded.length()>com.elepay.ipn.kernel.ProtocolLimits.MAX_ATTESTATION_CHARS*2)throw new IllegalArgumentException("statement");
        String[] p=encoded.split("\\|",-1);
        if(p.length!=6)throw new IllegalArgumentException("statement");
        var d=Base64.getDecoder();
        String[] f=new String(d.decode(p[0]),StandardCharsets.US_ASCII).split("\n",-1);
        if(f.length!=7||!domain(domain).equals(f[0]))throw new IllegalArgumentException("settlement statement");
        var s=new SettlementStatement(UUID.fromString(f[1]),f[2],new BigDecimal(f[3]),Instant.parse(f[4]),Instant.parse(f[5]),f[6],
            d.decode(p[1]),d.decode(p[2]),p[3],d.decode(p[4]),d.decode(p[5]));
        if(!s.encode(domain).equals(encoded))throw new IllegalArgumentException("non-canonical settlement statement");
        return s;
    }

    public static SettlementStatement decode(String encoded){return decode(encoded,SigningDomain.current());}

    private static byte[] sign(String alg,PrivateKey key,byte[] data)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initSign(key);s.update(data);return s.sign();
    }
    private static boolean check(String alg,PublicKey key,byte[] data,byte[] sig)throws GeneralSecurityException{
        var s=Signature.getInstance(alg);s.initVerify(key);s.update(data);return s.verify(sig);
    }
}
