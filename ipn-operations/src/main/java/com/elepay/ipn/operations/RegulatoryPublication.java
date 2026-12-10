package com.elepay.ipn.operations;

import com.elepay.ipn.kernel.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.*;
import java.util.*;

/** One-shot, authorized aggregate disclosure. No new financial queries or grants.
 * Publish to an independently controlled read-only distribution mount, not a public endpoint.
 */
public final class RegulatoryPublication {
    private RegulatoryPublication(){}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());Settings.validate();
        if(args.length!=4)throw new IllegalArgumentException("FROM TO PRIVATE_SIGNER_CONFIG OUTPUT");
        LocalDate from=LocalDate.parse(args[0]),to=LocalDate.parse(args[1]);
        if(to.isBefore(from)||java.time.temporal.ChronoUnit.DAYS.between(from,to)>Settings.get(Settings.Key.STATISTICS_MAX_PERIOD_DAYS))throw new IllegalArgumentException("period");
        Path cfg=Path.of(args[2]),output=Path.of(args[3]).toAbsolutePath();SecretFiles.requirePrivate(cfg);
        var p=new Properties();try(var in=Files.newInputStream(cfg,LinkOption.NOFOLLOW_LINKS)){p.load(in);}
        String login=Objects.requireNonNull(System.getenv("IPN_GOVERNANCE_DB_USER"));
        if(!login.equals(p.getProperty("operator.db.login")))throw new IllegalArgumentException("named login mismatch");
        String role=p.getProperty("operator.role");
        if(!Set.of("ipn_maker","ipn_checker","ipn_emergency").contains(role))throw new IllegalArgumentException("operator role");
        String payload;
        try(var c=Database.dataSource("IPN_GOVERNANCE_DB").getConnection()){
            c.setReadOnly(true);c.setAutoCommit(false);
            Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);GovernanceConnector.identity(c,login,role);
            payload=ReportRows.encode("daily-statistics",Governance.dailyStatistics(c,from,to));c.commit();
        }
        var signer=ResponseSigningBackend.provider(p.getProperty("signer.provider"),p.getProperty("signer.keystore.type"),
            SecretFiles.readChars(Path.of(p.getProperty("signer.pin.file"))),p.getProperty("signer.pq.alias"),p.getProperty("signer.ec.alias"));
        String key=p.getProperty("publication.key.id");
        if(key==null||!key.matches("[A-Za-z0-9._-]{1,64}")||!signer.tokenBacked())throw new IllegalArgumentException("publication key");
        var base64=Base64.getEncoder();
        String signed=String.join("\n",SigningDomain.current().statement("REGULATORY-STATISTICS"),key,Instant.now().toString(),from.toString(),to.toString(),
            base64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)));
        byte[] bytes=signed.getBytes(StandardCharsets.US_ASCII);
        String envelope=signed+"\n"+base64.encodeToString(signer.signPq(bytes))+"\n"+base64.encodeToString(signer.signEc(bytes))+"\n";
        Path tmp=Files.createTempFile(output.getParent(),".publication-",".tmp",PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try{
            Files.writeString(tmp,envelope,StandardCharsets.US_ASCII,StandardOpenOption.WRITE,StandardOpenOption.SYNC);
            Files.move(tmp,output,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
            try(var dir=java.nio.channels.FileChannel.open(output.getParent(),StandardOpenOption.READ)){dir.force(true);}
        }finally{Files.deleteIfExists(tmp);}
        System.out.println("Signed aggregate publication written for "+from+" through "+to);
    }
}
