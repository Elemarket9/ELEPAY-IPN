package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.SecretFiles;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/** Registrar case intake only. A durable submission is not eligibility, approval or activation.
 * No database, signer, registry, or personal document storage. */
public final class OnboardingCases {
    private OnboardingCases(){}
    public static void requireDirectory(Path directory)throws IOException{
        if(!Files.isDirectory(directory,LinkOption.NOFOLLOW_LINKS)||
            !Files.getPosixFilePermissions(directory,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rwx------")))
            throw new IOException("private registrar case directory required");
    }
    private static String id(String value){
        if(!UUID.fromString(value).toString().equals(value))throw new IllegalArgumentException("canonical case reference required");
        return value;
    }
    private record Submission(String reference,String participant,String category,String registration){
        Submission{
            id(reference);
            if(!participant.matches("[A-Za-z0-9_-]{1,64}")||
                !Set.of("BANK","EMI","PSP","OTHER").contains(category)||
                !registration.matches("[A-Za-z0-9._/-]{1,100}"))
                throw new IllegalArgumentException("invalid institutional identifiers");
        }
    }
    private record Case(Submission submission,Instant created){
        String encode(){
            return String.join("\n",submission.reference,submission.participant,submission.category,submission.registration,created.toString())+"\n";
        }
        String json(String scope){
            return "{\"schema\":\"ipn-portal-case-v1\",\"scope\":\""+scope+
                "\",\"reference\":\""+submission.reference+"\",\"participant\":\""+submission.participant+
                "\",\"category\":\""+submission.category+"\",\"registration\":\""+submission.registration+
                "\",\"recordedAt\":\""+created+"\",\"state\":\"INTAKE_RECORDED\"}";
        }
    }
    public static String handle(Path directory,String command,String scope,Instant now)throws IOException{
        requireDirectory(directory);id(scope);
        String[] parts=command.split("\\|",-1);
        if(parts.length==2&&"lookup".equals(parts[0])){
            String ref=id(parts[1]);
            return read(directory.resolve(ref+".case"),ref).json(scope);
        }
        if(parts.length!=5||!"submit".equals(parts[0]))throw new IllegalArgumentException("invalid case operation");
        var submission=new Submission(parts[1],parts[2],parts[3],parts[4]);
        var candidate=new Case(submission,now);
        Path target=directory.resolve(submission.reference+".case");
        // Write and sync before publishing; an atomic hard-link cannot replace an existing case.
        Path temp=Files.createTempFile(directory,".pending-",".tmp",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try{
            try(var channel=FileChannel.open(temp,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS)){
                var bytes=ByteBuffer.wrap(candidate.encode().getBytes(StandardCharsets.US_ASCII));
                while(bytes.hasRemaining())channel.write(bytes);
                channel.force(true);
            }
            try{Files.createLink(target,temp);}
            catch(FileAlreadyExistsException exists){
                var original=read(target,submission.reference);
                if(!original.submission.equals(submission))throw new IllegalArgumentException("case reference conflict");
                candidate=original;
            }
            sync(directory);
            return candidate.json(scope);
        }finally{Files.deleteIfExists(temp);}
    }
    private static void sync(Path directory)throws IOException{
        try(var channel=FileChannel.open(directory,StandardOpenOption.READ)){channel.force(true);}
    }
    public static String participant(Path directory,String reference)throws IOException{
        requireDirectory(directory);id(reference);
        return read(directory.resolve(reference+".case"),reference).submission.participant;
    }
    /** Digest of the canonical durable intake, never a browser-supplied digest. */
    public static String digest(Path directory,String reference)throws IOException{
        requireDirectory(directory);id(reference);
        var record=read(directory.resolve(reference+".case"),reference);
        try{return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
            .digest(record.encode().getBytes(StandardCharsets.US_ASCII)));}
        catch(java.security.NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}
    }
    private static Case read(Path path,String reference)throws IOException{
        SecretFiles.requirePrivate(path);
        String raw;
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){
            byte[] bytes=in.readNBytes(1025);
            if(bytes.length>1024)throw new IOException("case exceeds record limit");
            raw=new String(bytes,StandardCharsets.US_ASCII);
        }
        String[] parts=raw.split("\n",-1);
        if(parts.length!=6||!parts[5].isEmpty()||!reference.equals(parts[0]))throw new IOException("invalid case record");
        var result=new Case(new Submission(parts[0],parts[1],parts[2],parts[3]),Instant.parse(parts[4]));
        if(!result.encode().equals(raw))throw new IOException("noncanonical case record");
        return result;
    }
}
