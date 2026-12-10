package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.*;
import java.util.*;
import java.security.GeneralSecurityException;

/** Offline bank/registrar/custodian workflow. No DB, private-key export, registration or activation authority. */
public final class ProductionOnboarding {
    private ProductionOnboarding(){}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        for(String k:System.getenv().keySet())if(k.endsWith("_DB_URL")||k.endsWith("_DB_USER")||k.endsWith("_DB_PASSWORD")||
            k.endsWith("_DB_PASSWORD_FILE")||k.startsWith("IPN_OWNER_"))
            throw new IllegalStateException("onboarding tools must not receive database credentials");
        if(args.length==0)throw new IllegalArgumentException("challenge | request | verify | attest | review-handoff");
        var domain=SigningDomain.current();Instant now=Instant.now();
        switch(args[0]){
            case "challenge" -> {
                if(args.length!=6)throw new IllegalArgumentException("challenge PARTICIPANT KEY_ID APPROVED_TICKET EXPIRES OUTPUT");
                Instant expires=Instant.parse(args[4]);
                if(!now.isBefore(expires)||expires.isAfter(now.plus(Duration.ofDays(Settings.get(Settings.Key.ONBOARDING_CHALLENGE_TTL_DAYS)))))throw new IllegalArgumentException("challenge expiry");
                var challenge=new OnboardingRequest.Challenge(UUID.randomUUID(),args[1],args[2],args[3],expires);
                writeNew(Path.of(args[5]),challenge.encode(domain));
            }
            case "request" -> {
                if(args.length!=9)throw new IllegalArgumentException("request CHALLENGE PQ_SPKI EC_SPKI CERT_SHA256 VALID_FROM VALID_UNTIL SIGNER_CONFIG OUTPUT");
                var challenge=OnboardingRequest.Challenge.decode(read(Path.of(args[1]),4096),domain);
                var pq=SchemeAuthorityTool.publicKey(Path.of(args[2]),"ML-DSA-65");
                var ec=SchemeAuthorityTool.publicKey(Path.of(args[3]),"EC");
                var body=OnboardingRequest.statement(challenge,domain,pq,ec,args[4],Instant.parse(args[5]),Instant.parse(args[6]),now);
                var input=OnboardingRequest.signingInput(challenge,domain,body,now);
                var signer=signer(properties(Path.of(args[7])));
                String request=OnboardingRequest.encode(body,signer.signPq(input),signer.signEc(input));
                OnboardingRequest.verify(request,challenge,domain,Instant.now());
                writeNew(Path.of(args[8]),request);
            }
            case "review-handoff" -> {
                if(args.length!=5)throw new IllegalArgumentException("review-handoff CASES_DIR REVIEWS_DIR ARTIFACTS_DIR CASE_UUID");
                var proof=OnboardingReview.reviewedProof(Path.of(args[1]),Path.of(args[2]),Path.of(args[3]),args[4],domain,now);
                System.out.println("Matching reviewed request SHA-256: "+proof.digest());
                System.out.println("Case: "+proof.challenge().ticket()+"; participant: "+proof.challenge().participant()+"; key: "+proof.challenge().keyId());
                System.out.println("Correlation only. Independent authorization and TLS validation remain required; no attestation issued.");
            }
            case "verify","attest" -> {
                boolean attest="attest".equals(args[0]);
                if(args.length!=(attest?8:3))throw new IllegalArgumentException("verify CHALLENGE REQUEST | attest CHALLENGE REQUEST APPROVED_DIGEST AUTHORITY_CONFIG AUTHORITY_PQ_SPKI AUTHORITY_EC_SPKI OUTPUT");
                var challenge=OnboardingRequest.Challenge.decode(read(Path.of(args[1]),4096),domain);
                var verified=OnboardingRequest.verify(read(Path.of(args[2]),32768),challenge,domain,now);
                System.out.println("Participant: "+challenge.participant()+"; key: "+challenge.keyId()+"; ticket: "+challenge.ticket());
                System.out.println("Certificate fingerprint (applicant declaration, independently validate): "+verified.certificateFingerprint());
                System.out.println("Validity: "+verified.validFrom()+" to "+verified.validUntil());
                System.out.println("Request SHA-256: "+verified.digest());
                if(!attest)return;
                if(!verified.digest().equals(args[3]))throw new GeneralSecurityException("independently reviewed digest mismatch");
                var props=properties(Path.of(args[4]));String authority=props.getProperty("authority.key.id");
                var anchor=TrustAnchor.load(authority,Path.of(args[5]),Path.of(args[6]));
                var role=KeyAttestation.inferRole(challenge.participant());
                var unsigned=new KeyAttestation(role,challenge.participant(),challenge.keyId(),KeyAttestation.sha256(verified.pq()),KeyAttestation.sha256(verified.ec()),
                    verified.validFrom(),verified.validUntil(),authority,new byte[0],new byte[0]);
                var signer=signer(props);byte[] input=unsigned.statement(domain);
                var signed=new KeyAttestation(role,challenge.participant(),challenge.keyId(),unsigned.mlDsaSha256(),unsigned.ecdsaSha256(),
                    unsigned.validFrom(),unsigned.validUntil(),authority,signer.signPq(input),signer.signEc(input));
                if(!signed.signedBy(anchor,domain)||!signed.covers(role,challenge.participant(),challenge.keyId(),verified.pq(),verified.ec(),Instant.now()))
                    throw new GeneralSecurityException("attestation does not verify against independently pinned authority");
                writeNew(Path.of(args[7]),signed.encode(domain)+"\n");
            }
            default -> throw new IllegalArgumentException("unknown onboarding command");
        }
    }
    private static Properties properties(Path path)throws IOException{
        SecretFiles.requirePrivate(path);var p=new Properties();p.load(new java.io.StringReader(read(path,16384)));return p;
    }
    private static ResponseSigningBackend signer(Properties p)throws Exception{
        var signer=ResponseSigningBackend.provider(p.getProperty("signer.provider"),p.getProperty("signer.keystore.type"),
            SecretFiles.readChars(Path.of(p.getProperty("signer.pin.file"))),p.getProperty("signer.pq.alias"),p.getProperty("signer.ec.alias"));
        if(!signer.tokenBacked())throw new GeneralSecurityException("hardware signer required");
        return signer;
    }
    private static String read(Path path,int max)throws IOException{
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){
            byte[] bytes=in.readNBytes(max+1);if(bytes.length>max)throw new IOException("oversized onboarding artifact");
            return new String(bytes,StandardCharsets.US_ASCII);
        }
    }
    private static void writeNew(Path path,String value)throws IOException{
        try(var c=java.nio.channels.FileChannel.open(path,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            var b=StandardCharsets.US_ASCII.encode(value);while(b.hasRemaining())c.write(b);c.force(true);
        }
        try(var dir=java.nio.channels.FileChannel.open(path.toAbsolutePath().getParent(),StandardOpenOption.READ)){dir.force(true);}
    }
}
