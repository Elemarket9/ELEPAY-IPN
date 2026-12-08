package com.elepay.ipn.verification;
import com.elepay.ipn.proof.ParticipantClient;
import com.elepay.ipn.kernel.*;
import org.junit.jupiter.api.Test;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

final class ParticipantClientAdversarialTest {
    static byte[] sign(String algorithm,PrivateKey key,byte[] input)throws Exception{
        var s=Signature.getInstance(algorithm);s.initSign(key);s.update(input);return s.sign();
    }
    @Test void rejectsTamperingReplayWrongNetworkAndRevokedKey()throws Exception{
        var pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var gen=KeyPairGenerator.getInstance("EC");gen.initialize(new ECGenParameterSpec("secp256r1"));var ec=gen.generateKeyPair();
        var now=Instant.now();var domain=SigningDomain.production("test-network");
        var m=new HybridVerifier.Message("BANK-A","ingress","ipn.liquidity",UUID.randomUUID(),now,new byte[]{48});
        byte[] body={123,125};String id="response";
        var input=NativeResponseSigner.input(m.participant(),m.requestId(),m.operation(),200,id,now,body,domain);
        var proof=new NativeResponseSigner.Proof(id,now,sign("ML-DSA-65",pq.getPrivate(),input),sign("SHA256withECDSA",ec.getPrivate(),input));
        var key=new ParticipantClient.ResponseKey(id,pq.getPublic(),ec.getPublic(),now.minusSeconds(10),now.plusSeconds(120),false);
        assertDoesNotThrow(()->ParticipantClient.verifyResponse(domain,now,m,200,body,proof,key));
        assertThrows(GeneralSecurityException.class,()->ParticipantClient.verifyResponse(domain,now,m,202,body,proof,key));
        assertThrows(GeneralSecurityException.class,()->ParticipantClient.verifyResponse(domain,now,m,200,new byte[]{1},proof,key));
        assertThrows(GeneralSecurityException.class,()->ParticipantClient.verifyResponse(SigningDomain.production("another-network"),now,m,200,body,proof,key));
        var other=new HybridVerifier.Message("BANK-A","ingress","ipn.liquidity",UUID.randomUUID(),now,new byte[]{48});
        assertThrows(GeneralSecurityException.class,()->ParticipantClient.verifyResponse(domain,now,other,200,body,proof,key));
        assertThrows(GeneralSecurityException.class,()->ParticipantClient.verifyResponse(domain,now.plusSeconds(31),m,200,body,proof,key));
        var revoked=new ParticipantClient.ResponseKey(id,pq.getPublic(),ec.getPublic(),key.from(),key.until(),true);
        assertThrows(GeneralSecurityException.class,()->ParticipantClient.verifyResponse(domain,now,m,200,body,proof,revoked));
    }
}
