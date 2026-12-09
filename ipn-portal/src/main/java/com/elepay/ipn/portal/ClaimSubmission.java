package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.SecretFiles;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.*;
import java.util.*;

/** Staff handoff of an independently prepared evidence request, never an identity verifier. */
final class ClaimSubmission {
    @FunctionalInterface interface Transport {
        ParticipantClient.VerifiedResponse send(ParticipantClient.Operation operation,UUID request,byte[] body)throws Exception;
    }
    private final Transport transport;
    private final String participant;
    private final Path grants,journal;
    private final Clock clock;
    ClaimSubmission(Transport transport,String participant,Path grants,Path journal,Clock clock)throws IOException{
        this.transport=Objects.requireNonNull(transport);this.participant=participant;this.grants=grants;this.journal=journal;this.clock=clock;
        ParticipantProtocol.validateActor(participant);
        if(!Files.isDirectory(grants,LinkOption.NOFOLLOW_LINKS)||!Files.isDirectory(journal,LinkOption.NOFOLLOW_LINKS)||
            grants.toRealPath().equals(journal.toRealPath()))throw new IOException("separate evidence and journal directories required");
    }
    static ParticipantClient.Operation operation(String action){
        return switch(action){
            case "lookup" -> ParticipantClient.Operation.CLAIM_LOOKUP;
            case "redeem" -> ParticipantClient.Operation.CLAIM_REDEEM;
            case "credit" -> ParticipantClient.Operation.CLAIM_CREDIT;
            default -> throw new IllegalArgumentException("unknown claim action");
        };
    }
    String submit(String scope,String staff,String fingerprint,String action,String request)throws Exception{
        canonical(scope);UUID id=canonical(request);
        var op=operation(action);
        if(!staff.matches("[A-Za-z0-9._@-]{1,100}")||!fingerprint.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("invalid staff binding");
        Path marker=journal.resolve(id+".attempt");
        if(Files.exists(marker,LinkOption.NOFOLLOW_LINKS))return result(scope,action,request,"UNKNOWN");
        Path file=grants.resolve(id+".properties");
        // Only an independently administered producer may publish these files; the connector cannot modify them.
        if(!Files.getFileStore(grants).isReadOnly())throw new IOException("read-only evidence mount required");
        SecretFiles.requirePrivate(file);
        Properties p=new Properties(){
            @Override public synchronized Object put(Object key,Object value){
                if(containsKey(key))throw new IllegalArgumentException("duplicate evidence property");
                return super.put(key,value);
            }
        };
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){
            byte[] data=in.readNBytes(ProtocolLimits.MAX_CLAIM_EVIDENCE_BYTES*2+4097);
            try{
                if(data.length>ProtocolLimits.MAX_CLAIM_EVIDENCE_BYTES*2+4096)throw new IOException("evidence grant too large");
                p.load(new ByteArrayInputStream(data));
            }finally{Arrays.fill(data,(byte)0);}
        }
        Instant now=clock.instant();
        String author=p.getProperty("authorized.by","");
        if(!participant.equals(p.getProperty("participant.id"))||!staff.equals(p.getProperty("staff.user"))||
            !fingerprint.equals(p.getProperty("staff.fingerprint"))||!action.equals(p.getProperty("action"))||
            !request.equals(p.getProperty("request.id"))||!author.matches("[A-Za-z0-9._@-]{1,100}")||
            author.equalsIgnoreCase(staff)||!now.isBefore(Instant.parse(p.getProperty("expires.at",""))))
            throw new IllegalArgumentException("evidence grant mismatch or expired");
        byte[] body=Base64.getDecoder().decode(p.getProperty("body.base64",""));p.clear();
        try{
            ParticipantProtocol.validateBody(op.code(),body);
            // A durable marker prevents resubmission after a lost response or crash; not a payment receipt.
            try(var channel=FileChannel.open(marker,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
                ByteBuffer bytes=StandardCharsets.US_ASCII.encode(participant+"|"+staff+"|"+action+"|"+request+"|"+now+"\n");
                while(bytes.hasRemaining())channel.write(bytes);channel.force(true);
            }catch(FileAlreadyExistsException used){return result(scope,action,request,"UNKNOWN");}
            try(var dir=FileChannel.open(journal,StandardOpenOption.READ)){dir.force(true);}
            try{
                var reply=transport.send(op,id,body);
                String expected="{\"processing\":\"QUEUED\",\"requestId\":\""+request+"\"}";
                return result(scope,action,request,reply.status()==202&&Arrays.equals(reply.body(),expected.getBytes(StandardCharsets.UTF_8))?"QUEUED":"UNKNOWN");
            }catch(InterruptedException interrupted){Thread.currentThread().interrupt();return result(scope,action,request,"UNKNOWN");}
            catch(Exception uncertain){return result(scope,action,request,"UNKNOWN");}
        }finally{Arrays.fill(body,(byte)0);}
    }
    private static UUID canonical(String v){UUID id=UUID.fromString(v);if(!id.toString().equals(v))throw new IllegalArgumentException("canonical UUID required");return id;}
    private static String result(String scope,String action,String request,String state){
        return "{\"schema\":\"ipn-portal-claim-submission-v1\",\"scope\":\""+scope+"\",\"action\":\""+action+
            "\",\"requestId\":\""+request+"\",\"state\":\""+state+"\"}";
    }
}
