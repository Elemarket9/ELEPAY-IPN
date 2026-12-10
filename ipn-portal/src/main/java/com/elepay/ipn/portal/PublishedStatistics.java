package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;

/** Verify a separately signed regulatory publication without access to a database or signer. */
public final class PublishedStatistics {
    private PublishedStatistics(){}
    public static String read(Path file,String scope,String keyId,PublicKey pq,PublicKey ec,Instant now,Duration maxAge,Instant validFrom,Instant validUntil,SigningDomain domain)throws Exception{
        int maxPayload=Settings.getInt(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES);
        int maxEnvelope=Math.toIntExact(Math.max((long)maxPayload*2L,((long)maxPayload*4L+2L)/3L+16384L));
        byte[] data;
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){data=in.readNBytes(maxEnvelope+1);}
        if(data.length>maxEnvelope)throw new IOException("publication too large");
        String[] p=new String(data,StandardCharsets.US_ASCII).split("\n",-1);
        if(p.length!=9||!p[8].isEmpty()||!domain.statement("REGULATORY-STATISTICS").equals(p[0])||
            !keyId.equals(p[1]))throw new GeneralSecurityException("publication domain or key mismatch");
        Instant issued=Instant.parse(p[2]);LocalDate from=LocalDate.parse(p[3]),to=LocalDate.parse(p[4]);
        if(issued.isBefore(validFrom)||!issued.isBefore(validUntil)||now.isBefore(validFrom)||!now.isBefore(validUntil)||
            maxAge.isNegative()||maxAge.isZero()||issued.isAfter(now)||!issued.plus(maxAge).isAfter(now)||to.isBefore(from)||
            java.time.temporal.ChronoUnit.DAYS.between(from,to)>=Settings.get(Settings.Key.STATISTICS_MAX_PERIOD_DAYS))throw new GeneralSecurityException("publication stale or invalid period");
        var decoder=Base64.getDecoder();
        byte[] signed=String.join("\n",Arrays.copyOf(p,6)).getBytes(StandardCharsets.US_ASCII);
        if(!verify("ML-DSA-65",pq,signed,decoder.decode(p[6]))||!verify("SHA256withECDSA",ec,signed,decoder.decode(p[7])))
            throw new GeneralSecurityException("publication signature invalid");
        byte[] payload=decoder.decode(p[5]);if(payload.length==0||payload.length>maxPayload)throw new IOException("publication payload size");
        return "{\"schema\":\"ipn-portal-publication-v1\",\"scope\":\""+UUID.fromString(scope)+
            "\",\"asOf\":\""+issued+"\",\"from\":\""+from+"\",\"to\":\""+to+"\",\"reportBase64\":\""+
            Base64.getEncoder().encodeToString(payload)+"\"}";
    }
    private static boolean verify(String algorithm,PublicKey key,byte[] content,byte[] signature)throws GeneralSecurityException{
        var v=Signature.getInstance(algorithm);v.initVerify(key);v.update(content);return v.verify(signature);
    }
}
