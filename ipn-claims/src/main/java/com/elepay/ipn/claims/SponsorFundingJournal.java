package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.SecretFiles;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

/** Institution-owned durable first-submission guard. No automatic funding renewal or marker deletion.
 * Deploy on a local, durable, private filesystem shared by all processes for this sponsor/network.
 * Multi-host deployments require a single fenced writer or an equivalent independently certified journal. */
public final class SponsorFundingJournal {
    private final Path directory;
    private final String sponsor;
    public SponsorFundingJournal(Path directory,String sponsor)throws IOException{
        ParticipantProtocol.validateActor(sponsor);this.sponsor=sponsor;
        if(!Files.isDirectory(directory,LinkOption.NOFOLLOW_LINKS)||
            !Files.getPosixFilePermissions(directory,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rwx------")))
            throw new IOException("private durable journal directory required");
        this.directory=directory.toRealPath(LinkOption.NOFOLLOW_LINKS);
    }
    /** Reserve BOTH identifiers before sending. An incomplete write remains fenced; never clean up on failure.
     * This deliberately also blocks new request UUIDs for the same claim. Renewal requires independent
     * reconciliation outside this first-submission helper; a timeout never permits automatic renewal. */
    public boolean reserveOnce(ClaimFundingAuthorization.Request request)throws IOException{
        Objects.requireNonNull(request);
        if(!sponsor.equals(request.sponsor()))throw new IllegalArgumentException("sponsor mismatch");
        Path requestFile=directory.resolve(sponsor+"-request-"+request.request()+".guard");
        Path claimFile=directory.resolve(sponsor+"-claim-"+request.claim()+".guard");
        byte[] envelope=SponsorFundingService.encode(request);
        byte[] record=(request.certificateFingerprint()+"\n"+Base64.getEncoder().encodeToString(envelope)+"\n").getBytes(StandardCharsets.US_ASCII);
        try{
            if(!create(requestFile,record))return false;
            if(!create(claimFile,record))return false;
            return true;
        }finally{Arrays.fill(envelope,(byte)0);Arrays.fill(record,(byte)0);}
    }
    /** Original signed instruction for independent reconciliation. Never a permission to retransmit it. */
    public Optional<ClaimFundingAuthorization.Request> original(UUID claim)throws IOException{
        Path file=directory.resolve(sponsor+"-claim-"+Objects.requireNonNull(claim)+".guard");
        if(!Files.exists(file,LinkOption.NOFOLLOW_LINKS))return Optional.empty();
        SecretFiles.requirePrivate(file);
        byte[] record;
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){record=in.readNBytes(12001);}
        try{
            if(record.length>12000)throw new IOException("invalid journal record");
            String[] f=new String(record,StandardCharsets.US_ASCII).split("\n",-1);
            if(f.length!=3||!f[2].isEmpty()||!f[0].matches("[0-9a-f]{64}"))throw new IOException("incomplete journal record; manual reconciliation required");
            byte[] body=Base64.getDecoder().decode(f[1]);
            try{
                var r=SponsorFundingService.parse(body,sponsor,f[0]);
                if(!claim.equals(r.claim()))throw new IOException("journal claim mismatch");
                return Optional.of(r);
            }finally{Arrays.fill(body,(byte)0);}
        }catch(RuntimeException invalid){throw new IOException("invalid journal record; manual reconciliation required");}
        finally{Arrays.fill(record,(byte)0);}
    }
    private boolean create(Path file,byte[] record)throws IOException{
        try(var channel=FileChannel.open(file,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            var buffer=ByteBuffer.wrap(record);
            while(buffer.hasRemaining())channel.write(buffer);
            channel.force(true);
        }catch(FileAlreadyExistsException duplicate){return false;}
        try(var dir=FileChannel.open(directory,StandardOpenOption.READ)){dir.force(true);}
        return true;
    }
}
