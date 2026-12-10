package com.elepay.ipn.kernel;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.time.*;
import java.util.*;

/** Signed observational evidence, separate from payment instructions. */
public final class EvidencePublication {
    private EvidencePublication(){}
    private static String purpose(SigningDomain domain,String kind){
        if(!Set.of("reconciliation","incidents","participant-lifecycle","integration-test-evidence","network-telemetry","durable-telemetry").contains(kind))throw new IllegalArgumentException("kind");
        return domain.statement("OBSERVATION-"+kind.toUpperCase(Locale.ROOT));
    }
    public record Writer(String kind,String key,Path output,ResponseSigningBackend signer,SigningDomain domain){
        public Writer{
            purpose(domain,kind);
            if(key==null||!key.matches("[A-Za-z0-9._-]{1,64}")||!domain.isProduction()||!signer.tokenBacked())
                throw new IllegalArgumentException("independent hardware disclosure key required");
        }
        public void publish(String payload,Instant observed)throws Exception{
            int maxPayload=Settings.getInt(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES);
            byte[] data=payload.getBytes(StandardCharsets.UTF_8);
            if(data.length==0||data.length>maxPayload)throw new IOException("observation size");
            var b=Base64.getEncoder();
            String message=String.join("\n",purpose(domain,kind),key,observed.toString(),b.encodeToString(data));
            byte[] signed=message.getBytes(StandardCharsets.US_ASCII);
            String envelope=message+"\n"+b.encodeToString(signer.signPq(signed))+"\n"+b.encodeToString(signer.signEc(signed))+"\n";
            Path dest=output.toAbsolutePath(),tmp=Files.createTempFile(dest.getParent(),".observation-",".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            try{
                Files.writeString(tmp,envelope,StandardCharsets.US_ASCII,StandardOpenOption.WRITE,StandardOpenOption.SYNC);
                Files.move(tmp,dest,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
                try(var dir=java.nio.channels.FileChannel.open(dest.getParent(),StandardOpenOption.READ)){dir.force(true);}
            }finally{Files.deleteIfExists(tmp);}
        }
    }
    public static Writer writer(String kind,Path config)throws Exception{
        RuntimeMode.require(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        SecretFiles.requirePrivate(config);var p=new Properties();
        try(var in=Files.newInputStream(config,LinkOption.NOFOLLOW_LINKS)){p.load(in);}
        var signer=ResponseSigningBackend.provider(p.getProperty("signer.provider"),p.getProperty("signer.keystore.type"),
            SecretFiles.readChars(Path.of(p.getProperty("signer.pin.file"))),p.getProperty("signer.pq.alias"),p.getProperty("signer.ec.alias"));
        return new Writer(kind,p.getProperty("publication.key.id"),Path.of(p.getProperty("publication.output")),signer,SigningDomain.current());
    }
    public static String read(Path file,String kind,String scope,String key,PublicKey pq,PublicKey ec,
            Instant now,Duration age,Instant validFrom,Instant validUntil,SigningDomain domain)throws Exception{
        var result=verified(file,kind,key,pq,ec,now,age,validFrom,validUntil,domain);
        UUID id=UUID.fromString(scope);if(!id.toString().equals(scope))throw new IllegalArgumentException("scope");
        return "{\"schema\":\"ipn-portal-observation-v1\",\"scope\":\""+id+"\",\"section\":\""+kind+
            "\",\"asOf\":\""+result.observed()+"\",\"dataBase64\":\""+Base64.getEncoder().encodeToString(result.payload())+"\"}";
    }
    public record Verified(Instant observed,byte[] payload){
        public Verified{payload=payload.clone();}
        @Override public byte[] payload(){return payload.clone();}
    }
    public static Verified verified(Path file,String kind,String key,PublicKey pq,PublicKey ec,
            Instant now,Duration age,Instant validFrom,Instant validUntil,SigningDomain domain)throws Exception{
        int maxPayload=Settings.getInt(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES);
        int maxEnvelope=maxEnvelopeBytes(maxPayload);
        byte[] raw;try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){raw=in.readNBytes(maxEnvelope+1);}
        if(raw.length>maxEnvelope)throw new IOException("observation size");
        String[] p=new String(raw,StandardCharsets.US_ASCII).split("\n",-1);
        if(p.length!=7||!p[6].isEmpty()||!purpose(domain,kind).equals(p[0])||!key.equals(p[1]))
            throw new GeneralSecurityException("observation identity");
        Instant observed=Instant.parse(p[2]);
        if(!observed.toString().equals(p[2])||observed.isAfter(now)||age.isNegative()||age.isZero()||
            !observed.plus(age).isAfter(now)||observed.isBefore(validFrom)||!observed.isBefore(validUntil)||
            now.isBefore(validFrom)||!now.isBefore(validUntil))throw new GeneralSecurityException("observation time");
        var b=Base64.getDecoder();byte[] message=String.join("\n",Arrays.copyOf(p,4)).getBytes(StandardCharsets.US_ASCII);
        if(!verify("ML-DSA-65",pq,message,b.decode(p[4]))||!verify("SHA256withECDSA",ec,message,b.decode(p[5])))
            throw new GeneralSecurityException("observation signature");
        byte[] payload=b.decode(p[3]);if(payload.length==0||payload.length>maxPayload)throw new IOException("observation payload");
        return new Verified(observed,payload);
    }
    private static int maxEnvelopeBytes(int maxPayloadBytes){
        long base64WithOverhead=((long)maxPayloadBytes*4L+2L)/3L+16384L;
        return Math.toIntExact(Math.max((long)maxPayloadBytes*2L,base64WithOverhead));
    }
    private static boolean verify(String algorithm,PublicKey key,byte[] message,byte[] signature)throws GeneralSecurityException{
        var s=Signature.getInstance(algorithm);s.initVerify(key);s.update(message);return s.verify(signature);
    }
}
