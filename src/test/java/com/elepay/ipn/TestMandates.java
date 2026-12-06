package com.elepay.ipn;

import java.math.BigDecimal;
import java.util.HexFormat;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import javax.sql.DataSource;

/**
 * Test-only participant signer. Provisions one disposable certificate fingerprint and hybrid key pair per
 * participant (as owner), then admits real signed canonical "ipn.transfer" instructions through the
 * gateway role, which records the debit mandate the clearing runtime needs.
 */
final class TestMandates {
    record Signer(String participant,String keyId,String cert,KeyPair pq,KeyPair ec){}
    record Signed(HybridVerifier.Message message,byte[] pq,byte[] ec){}
    private final DataSource admin;
    private final ParticipantAuthenticator gateway;
    private final ConcurrentHashMap<String,Signer> signers=new ConcurrentHashMap<>();
    private static final SecureRandom RANDOM=new SecureRandom();

    TestMandates(DataSource admin,DataSource gateway){
        this.admin=admin;this.gateway=new ParticipantAuthenticator(gateway);
    }

    /** Signs and admits an instruction to debit sender. Returns false when the gateway refuses admission
     * (for example an inactive participant); the clearing runtime then has no mandate to act on. */
    boolean authorize(String sender,String receiver,UUID id,String amount)throws Exception{
        BigDecimal exact;
        try{exact=Money.parse(amount);}catch(ClearingException e){return false;}
        if(sender.equals(receiver))return false;
        var s=signer(sender);
        return admit(s,sign(s,DebitMandates.TRANSFER_OPERATION,UUID.randomUUID(),Instant.now(),
            DebitMandates.transferBody(sender,receiver,id,exact)));
    }

    boolean admit(Signer s,Signed signed)throws SQLException{
        return gateway.authenticateTrustedFingerprint(s.participant(),s.cert(),signed.message(),signed.pq(),signed.ec());
    }

    /** Authorizes, then reserves through the ordinary clearing API. */
    JdbcClearingStore.Transfer reserve(JdbcClearingStore ledger,String sender,String receiver,UUID id,String amount)
            throws Exception{
        authorize(sender,receiver,id,amount);
        return ledger.reserve(sender,receiver,id,amount);
    }

    Signer signer(String participant)throws Exception{
        var existing=signers.get(participant);
        if(existing!=null)return existing;
        synchronized(this){
            existing=signers.get(participant);
            if(existing!=null)return existing;
            var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
            byte[] fp=new byte[32];RANDOM.nextBytes(fp);
            var s=new Signer(participant,"tm-"+UUID.randomUUID().toString().substring(0,8),
                HexFormat.of().formatHex(fp),KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
            try(var c=admin.getConnection()){
                try(var p=c.prepareStatement("""
                    INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until)
                    VALUES (?,?,now()-interval '1 hour',now()+interval '1 day')""")){
                    p.setString(1,s.cert());p.setString(2,participant);p.executeUpdate();
                }
                try(var p=c.prepareStatement("""
                    INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until)
                    VALUES (?,?,?,?,now()-interval '1 hour',now()+interval '1 day')""")){
                    p.setString(1,participant);p.setString(2,s.keyId());
                    p.setBytes(3,s.pq().getPublic().getEncoded());p.setBytes(4,s.ec().getPublic().getEncoded());
                    p.executeUpdate();
                }
            }
            signers.put(participant,s);
            return s;
        }
    }

    static Signed sign(Signer s,String operation,UUID request,Instant at,byte[] body)throws Exception{
        var m=new HybridVerifier.Message(s.participant(),s.keyId(),operation,request,at,body);
        return new Signed(m,sign("ML-DSA-65",s.pq(),m),sign("SHA256withECDSA",s.ec(),m));
    }

    private static byte[] sign(String alg,KeyPair pair,HybridVerifier.Message m)throws Exception{
        var sig=Signature.getInstance(alg);sig.initSign(pair.getPrivate());sig.update(HybridVerifier.signingInput(m));
        return sig.sign();
    }
}
