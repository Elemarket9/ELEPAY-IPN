package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.SecretFiles;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;

/** Independent human review records only; never an admission or HSM grant.
 * Staff evidence references are assertions, not independently validated compliance evidence. */
public final class OnboardingReview {
    private OnboardingReview(){}
    private static String uuid(String s){
        if(!UUID.fromString(s).toString().equals(s))throw new IllegalArgumentException("canonical UUID required");
        return s;
    }
    private static String hex(String s){
        if(!s.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("SHA-256 required");return s;
    }
    private static String hash(String text){
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.US_ASCII)));}
        catch(java.security.NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}
    }
    private record Entry(String ref,String caseDigest,String proofDigest,String evidence,String decision,String user,String fingerprint,String parent,Instant at){
        Entry{
            uuid(ref);hex(caseDigest);hex(proofDigest);hex(fingerprint);hex(parent);
            if(!evidence.matches("[A-Za-z0-9._/-]{1,128}")||!user.matches("[A-Za-z0-9._@-]{1,100}")||
                !Set.of("RECOMMEND","DECLINE","CONCUR","RETURN").contains(decision))throw new IllegalArgumentException("invalid review fields");
        }
        String encode(){return String.join("\n",ref,caseDigest,proofDigest,evidence,decision,user,fingerprint,parent,at.toString())+"\n";}
        String digest(){return hash(encode());}
        boolean same(Entry other){return ref.equals(other.ref)&&caseDigest.equals(other.caseDigest)&&proofDigest.equals(other.proofDigest)&&
            evidence.equals(other.evidence)&&decision.equals(other.decision)&&user.equals(other.user)&&fingerprint.equals(other.fingerprint)&&parent.equals(other.parent);}
    }
    private static final String NO_PARENT="0".repeat(64);
    public static String handle(Path cases,Path reviews,String command,String scope,String role,String user,String fingerprint,Instant now)throws IOException{
        OnboardingCases.requireDirectory(reviews);uuid(scope);hex(fingerprint);
        if(!Set.of("onboarding.verify","onboarding.maker","onboarding.checker").contains(role))throw new IllegalArgumentException("registrar role required");
        String[] p=command.split("\\|",-1);
        if(p.length<2)throw new IllegalArgumentException("review reference required");
        String ref=uuid(p[1]),digest=OnboardingCases.digest(cases,ref);
        Path makerPath=reviews.resolve(ref+".maker"),checkerPath=reviews.resolve(ref+".checker");
        Entry maker=optional(makerPath),checker=optional(checkerPath);
        validate(ref,digest,maker,checker);
        if("propose".equals(p[0])&&p.length==6&&"onboarding.maker".equals(role)){
            if(!digest.equals(p[2])||!Set.of("RECOMMEND","DECLINE").contains(p[5]))throw new IllegalArgumentException("case digest or recommendation mismatch");
            maker=publish(makerPath,new Entry(ref,digest,p[3],p[4],p[5],user,fingerprint,NO_PARENT,now));
        }else if("decide".equals(p[0])&&p.length==4&&"onboarding.checker".equals(role)){
            if(maker==null||!maker.digest().equals(p[2])||!Set.of("CONCUR","RETURN").contains(p[3])||
                maker.user.equalsIgnoreCase(user)||maker.fingerprint.equals(fingerprint)||now.isBefore(maker.at))
                throw new IllegalArgumentException("independent checker and exact proposal required");
            checker=publish(checkerPath,new Entry(ref,digest,maker.proofDigest,maker.evidence,p[3],user,fingerprint,maker.digest(),now));
        }else if(!("lookup".equals(p[0])&&p.length==2))throw new IllegalArgumentException("unauthorized review operation");
        validate(ref,digest,maker,checker);
        return "{\"schema\":\"ipn-portal-compliance-v1\",\"scope\":\""+scope+"\",\"reference\":\""+ref+
            "\",\"caseDigest\":\""+digest+"\",\"maker\":"+json(maker)+",\"checker\":"+json(checker)+"}";
    }
    private static void validate(String ref,String digest,Entry maker,Entry checker)throws IOException{
        if(maker!=null&&(!maker.ref.equals(ref)||!maker.caseDigest.equals(digest)||!maker.parent.equals(NO_PARENT)||
            !Set.of("RECOMMEND","DECLINE").contains(maker.decision)))throw new IOException("inconsistent recommendation");
        if(checker!=null&&(maker==null||!checker.ref.equals(ref)||!checker.caseDigest.equals(digest)||
            !checker.parent.equals(maker.digest())||!checker.proofDigest.equals(maker.proofDigest)||!checker.evidence.equals(maker.evidence)||
            !Set.of("CONCUR","RETURN").contains(checker.decision)||checker.user.equalsIgnoreCase(maker.user)||
            checker.fingerprint.equals(maker.fingerprint)||checker.at.isBefore(maker.at)))throw new IOException("inconsistent independent decision");
    }
    private static String json(Entry e){
        if(e==null)return "null";
        return "{\"digest\":\""+e.digest()+"\",\"proofDigest\":\""+e.proofDigest+"\",\"evidence\":\""+e.evidence+
            "\",\"decision\":\""+e.decision+"\",\"staff\":\""+e.user+"\",\"recordedAt\":\""+e.at+"\"}";
    }
    private static Entry optional(Path file)throws IOException{
        try{return read(file);}catch(NoSuchFileException absent){return null;}
        catch(IOException invalid){if(Files.notExists(file,LinkOption.NOFOLLOW_LINKS))return null;throw invalid;}
    }
    private static Entry read(Path file)throws IOException{
        SecretFiles.requirePrivate(file);
        String raw;
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){
            byte[] b=in.readNBytes(2049);if(b.length>2048)throw new IOException("review too large");raw=new String(b,StandardCharsets.US_ASCII);
        }
        String[] p=raw.split("\n",-1);
        if(p.length!=10||!p[9].isEmpty())throw new IOException("invalid review record");
        var e=new Entry(p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7],Instant.parse(p[8]));
        if(!e.encode().equals(raw))throw new IOException("noncanonical review");return e;
    }
    private static Entry publish(Path file,Entry candidate)throws IOException{
        Path dir=file.getParent(),tmp=Files.createTempFile(dir,".review-",".tmp",PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try{
            try(var ch=FileChannel.open(tmp,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS)){
                var b=ByteBuffer.wrap(candidate.encode().getBytes(StandardCharsets.US_ASCII));while(b.hasRemaining())ch.write(b);ch.force(true);
            }
            try{Files.createLink(file,tmp);}catch(FileAlreadyExistsException conflict){
                var old=read(file);if(!old.same(candidate))throw new IllegalArgumentException("review already recorded");candidate=old;
            }
            try(var ch=FileChannel.open(dir,StandardOpenOption.READ)){ch.force(true);}
            return candidate;
        }finally{Files.deleteIfExists(tmp);}
    }
}
