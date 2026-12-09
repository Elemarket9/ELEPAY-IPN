package com.elepay.ipn.witness;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.AuditLog;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.SecretFiles;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.proof.KeyRevocationList;
import com.elepay.ipn.proof.SchemeAuthorityTool;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.TrustAnchor;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.time.Clock;
import java.util.Properties;

/**
 * Witness process. Run it on infrastructure the IPN operator does not control (the settlement agent, scheme
 * operator or an auditor), with:
 *   IPN_WITNESS_DB_URL / _USER / _PASSWORD  a login IN ROLE ipn_witness (CONNECTION LIMIT 1-8, nothing else)
 *   IPN_WITNESS_ANCHOR_KEY_ID, IPN_WITNESS_ANCHOR_PQ, IPN_WITNESS_ANCHOR_EC   the pinned scheme authority public keys
 *   IPN_WITNESS_LOG                          its own hash-chained log file
 *   IPN_WITNESS_REVOCATION_LIST              (optional) scheme-authority-signed KeyRevocationList file
 *   IPN_WITNESS_SIGNER_CONFIG                (optional) private hardware-signer config to emit WitnessHeadAttestation files
 */
public final class WitnessService {
    private record HeadSigner(String keyId,PublicKey pq,PublicKey ec,String attestation,ResponseSigningBackend signer,Path outputDir){}

    private WitnessService(){}
    public static void main(String[] args)throws Exception{
        Settings.requireOperationalMode();
        if(com.elepay.ipn.kernel.RuntimeMode.isProduction())com.elepay.ipn.kernel.RuntimeMode.requireProductionReady(System.getenv());
        var domain=SigningDomain.current();
        var anchor=TrustAnchor.load(required("IPN_WITNESS_ANCHOR_KEY_ID"),Path.of(required("IPN_WITNESS_ANCHOR_PQ")),Path.of(required("IPN_WITNESS_ANCHOR_EC")));
        var revocations=loadRevocations(anchor,domain);
        var headSigner=loadHeadSigner();
        var log=new WitnessLog(Path.of(required("IPN_WITNESS_LOG")));
        var db=Database.dataSource("IPN_WITNESS_DB");
        try(var c=db.getConnection()){domain.requireDatabase(c);}
        var witness=new Witness(db,anchor,new SettlementVerifier(anchor,new IsoProfile(),domain,Clock.systemUTC(),revocations),log.lastCheckpoint());
        String publication=System.getenv("IPN_WITNESS_PUBLICATION_CONFIG");
        var publisher=publication==null?null:com.elepay.ipn.kernel.EvidencePublication.writer("reconciliation",Path.of(publication));
        System.out.println("Witness running; trusts only scheme authority "+anchor.keyId());
        while(!Thread.currentThread().isInterrupted()){
            try{
                var observed=java.time.Instant.now();
                var alarms=witness.pass();
                log.record(witness.checkpoint(),alarms.size());
                if(headSigner!=null&&alarms.isEmpty()){
                    try{publishHeads(witness,headSigner,domain);}
                    catch(Exception failure){System.err.println("Witness head signing unavailable: "+AuditLog.failureCode(failure));}
                }
                if(publisher!=null){
                    try{publisher.publish(observation(witness,alarms),observed);}
                    catch(Exception failure){System.err.println("Witness observation unavailable ("+AuditLog.failureCode(failure)+"); previous evidence expires");}
                }
            }catch(java.sql.SQLException e){
                System.err.println("WITNESS cannot read IPN ("+e.getSQLState()+"); an unreadable ledger is itself a reason to stop crediting");
            }
            Thread.sleep(Settings.get(Settings.Key.WITNESS_POLL_MS));
        }
    }
    private static KeyRevocationList loadRevocations(TrustAnchor anchor,SigningDomain domain)throws IOException{
        String file=System.getenv("IPN_WITNESS_REVOCATION_LIST");
        if(file==null||file.isBlank())return KeyRevocationList.empty();
        String encoded=readText(Path.of(file),ProtocolLimits.MAX_MESSAGE_BYTES).strip();
        var crl=KeyRevocationList.decode(encoded,domain);
        if(!crl.signedBy(anchor,domain))throw new IllegalStateException("witness revocation list is not signed by the pinned scheme authority");
        return crl;
    }
    private static HeadSigner loadHeadSigner()throws Exception{
        String file=System.getenv("IPN_WITNESS_SIGNER_CONFIG");
        if(file==null||file.isBlank())return null;
        Path config=Path.of(file);SecretFiles.requirePrivate(config);
        var p=new Properties();p.load(new StringReader(readText(config,16384)));
        var signer=ResponseSigningBackend.provider(prop(p,"signer.provider"),prop(p,"signer.keystore.type"),
            SecretFiles.readChars(Path.of(prop(p,"signer.pin.file"))),prop(p,"signer.pq.alias"),prop(p,"signer.ec.alias"));
        if(!signer.tokenBacked())throw new GeneralSecurityException("hardware signer required for witness head attestations");
        Path out=Path.of(prop(p,"witness.heads.dir"));Files.createDirectories(out);
        return new HeadSigner(prop(p,"witness.key.id"),SchemeAuthorityTool.publicKey(Path.of(prop(p,"witness.pq.spki")),"ML-DSA-65"),
            SchemeAuthorityTool.publicKey(Path.of(prop(p,"witness.ec.spki")),"EC"),
            readText(Path.of(prop(p,"witness.attestation.file")),ProtocolLimits.MAX_ATTESTATION_CHARS).strip(),signer,out);
    }
    private static void publishHeads(Witness witness,HeadSigner hs,SigningDomain domain)throws Exception{
        for(int shard:witness.activeShards()){
            var att=witness.signShardHead(shard,hs.keyId(),hs.pq(),hs.ec(),hs.attestation(),hs.signer(),domain);
            Path target=hs.outputDir().resolve("shard-"+shard+".head");
            Path tmp=hs.outputDir().resolve(".shard-"+shard+".head.tmp");
            Files.writeString(tmp,att.encode(domain)+"\n",StandardCharsets.US_ASCII);
            Files.move(tmp,target,StandardCopyOption.REPLACE_EXISTING,StandardCopyOption.ATOMIC_MOVE);
        }
    }
    private static String prop(Properties p,String key){
        String v=p.getProperty(key);if(v==null||v.isBlank())throw new IllegalArgumentException("missing "+key);return v.strip();
    }
    private static String readText(Path path,int max)throws IOException{
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){
            byte[] b=in.readNBytes(max+1);if(b.length>max)throw new IOException("oversized "+path.getFileName());
            return new String(b,StandardCharsets.US_ASCII);
        }
    }
    private static String observation(Witness witness,java.util.List<Witness.Alarm> alarms){
        var c=witness.checkpoint();var coverage=witness.statementCoverage();
        var kinds=new java.util.TreeMap<String,Integer>();
        for(var alarm:alarms){
            if(!alarm.kind().matches("[A-Z_]{1,64}"))throw new IllegalArgumentException("alarm kind");
            kinds.merge(alarm.kind(),1,Math::addExact);
        }
        var rows=new java.util.StringJoiner(",","[","]");
        for(var e:kinds.entrySet())rows.add("{\"kind\":\""+e.getKey()+"\",\"count\":\""+e.getValue()+"\"}");
        return "{\"schema\":\"ipn-witness-observation-v1\",\"alarmCount\":\""+alarms.size()+
            "\",\"sequence\":\""+c.sequence()+"\",\"head\":\""+c.head()+"\",\"fundings\":\""+c.fundings()+
            "\",\"fundingsDigest\":\""+c.fundingsDigest()+"\",\"shards\":\""+c.shards()+
            "\",\"statementsSeen\":\""+coverage.seen()+"\",\"statementsMatched\":\""+coverage.matched()+
            "\",\"latestMatchedStatement\":"+(coverage.latestMatched()==null?"null":"\""+coverage.latestMatched()+"\"")+
            ",\"alarms\":"+rows+"}";
    }
    private static String required(String name){
        String v=System.getenv(name);
        if(v==null||v.isBlank())throw new IllegalStateException("Missing "+name);
        return v;
    }
}
