package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.SecretFiles;
import com.elepay.ipn.kernel.Settings;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.*;
import java.util.*;

/** Only the separately authorized bank review connector may call this.
 * Independent bank staff/identity systems issue the grant, never the browser or portal.
 */
final class ReviewSubmission {
    private final ParticipantClient client;
    private final String participant;
    private final Path grants,journal;
    private final Clock clock;
    ReviewSubmission(ParticipantClient client,String participant,Path grants,Path journal,Clock clock)throws IOException{
        ParticipantProtocol.validateActor(participant);
        this.client=Objects.requireNonNull(client);this.participant=participant;this.grants=grants;this.journal=journal;this.clock=clock;
        if(!Files.isDirectory(grants,LinkOption.NOFOLLOW_LINKS)||!Files.isDirectory(journal,LinkOption.NOFOLLOW_LINKS)||
            grants.toRealPath().equals(journal.toRealPath()))throw new IOException("separate grant and journal directories required");
    }
    String submit(String scope,String reviewer,String fingerprint,String transfer,String decision,String grant)throws Exception{
        UUID id=canonical(grant);canonical(scope);canonical(transfer);
        if(!reviewer.matches("[A-Za-z0-9._@-]{1,100}")||!fingerprint.matches("[0-9a-f]{64}")||
            !Set.of("APPROVE","DENY").contains(decision))throw new IllegalArgumentException("invalid review request");
        Path marker=journal.resolve(id+".attempt");
        // A prior attempt is never retried, even after a crash or a lost response.
        if(Files.exists(marker,LinkOption.NOFOLLOW_LINKS))return result(scope,transfer,grant,"UNKNOWN");
        // Only an independently administered producer may publish these files; the connector cannot modify them.
        if(!Files.getFileStore(grants).isReadOnly())throw new IOException("read-only grant mount required");
        Properties p=grant(grants.resolve(id+".properties"));
        Instant now=clock.instant();
        if(!participant.equals(p.getProperty("participant.id"))||!reviewer.equals(p.getProperty("reviewer.user"))||
            !fingerprint.equals(p.getProperty("reviewer.fingerprint"))||!transfer.equals(p.getProperty("transfer.id"))||
            !decision.equals(p.getProperty("decision"))||!grant.equals(p.getProperty("grant.id"))||
            !now.isBefore(Instant.parse(p.getProperty("expires.at"))))throw new IllegalArgumentException("grant mismatch or expired");
        String author=p.getProperty("authorized.by");
        if(author==null||!author.matches("[A-Za-z0-9._@-]{1,100}")||author.equalsIgnoreCase(reviewer))
            throw new IllegalArgumentException("independent authorizer required");
        String command=transfer+"|"+decision+"|"+grant;
        if("APPROVE".equals(decision)){
            String method=p.getProperty("confirmation.method"),when=p.getProperty("confirmed.at"),digest=p.getProperty("payment.digest");
            Instant confirmed=Instant.parse(when);
            if(confirmed.isAfter(now)||!confirmed.plusSeconds(Settings.get(Settings.Key.REVIEW_CONFIRMATION_MAX_AGE_SECONDS)).isAfter(now))
                throw new IllegalArgumentException("confirmation not fresh");
            command+="|"+method+"|"+when+"|"+digest;
        }
        byte[] body=command.getBytes(StandardCharsets.US_ASCII);
        ParticipantProtocol.validateBody("ipn.customer.review",body);
        // Durable, single-use attempt reservation precedes signing and network submission.
        // A crash after this point requires original request inquiry/manual bank reconciliation.
        try(var channel=FileChannel.open(marker,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            ByteBuffer bytes=StandardCharsets.US_ASCII.encode(participant+"|"+reviewer+"|"+transfer+"|"+decision+"|"+grant+"|"+now+"\n");
            while(bytes.hasRemaining())channel.write(bytes);channel.force(true);
        }catch(FileAlreadyExistsException used){return result(scope,transfer,grant,"UNKNOWN");}
        try(var directory=FileChannel.open(journal,StandardOpenOption.READ)){directory.force(true);}
        try{
            var reply=client.send(client.prepareReview(id,body));
            String expected="{\"processing\":\"QUEUED\",\"requestId\":\""+grant+"\"}";
            if(reply.status()==202&&Arrays.equals(reply.body(),expected.getBytes(StandardCharsets.UTF_8)))
                return result(scope,transfer,grant,"QUEUED");
            return result(scope,transfer,grant,"UNKNOWN");
        }catch(InterruptedException interrupted){Thread.currentThread().interrupt();return result(scope,transfer,grant,"UNKNOWN");}
        catch(Exception uncertain){return result(scope,transfer,grant,"UNKNOWN");}
    }
    private static Properties grant(Path file)throws IOException{
        SecretFiles.requirePrivate(file);var p=new Properties();
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){
            byte[] bytes=in.readNBytes(8193);if(bytes.length>8192)throw new IOException("grant too large");
            p.load(new ByteArrayInputStream(bytes));
        }
        return p;
    }
    private static UUID canonical(String value){UUID id=UUID.fromString(value);if(!id.toString().equals(value))throw new IllegalArgumentException("canonical UUID required");return id;}
    private static String result(String scope,String transfer,String grant,String state){
        return "{\"schema\":\"ipn-portal-review-v1\",\"scope\":\""+scope+"\",\"transferId\":\""+transfer+
            "\",\"requestId\":\""+grant+"\",\"state\":\""+state+"\"}";
    }
}
