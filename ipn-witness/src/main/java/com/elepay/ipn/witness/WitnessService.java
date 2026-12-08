package com.elepay.ipn.witness;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.TrustAnchor;
import java.nio.file.Path;

/**
 * Witness process. Run it on infrastructure the IPN operator does not control (the settlement agent, scheme
 * operator or an auditor), with:
 *   IPN_WITNESS_DB_URL / _USER / _PASSWORD  a login IN ROLE ipn_witness (CONNECTION LIMIT 1-8, nothing else)
 *   IPN_WITNESS_ANCHOR_KEY_ID, IPN_WITNESS_ANCHOR_PQ, IPN_WITNESS_ANCHOR_EC   the pinned scheme authority public keys
 *   IPN_WITNESS_LOG                          its own hash-chained log file
 */
public final class WitnessService {
    private WitnessService(){}
    public static void main(String[] args)throws Exception{
        Settings.requireOperationalMode();
        var anchor=TrustAnchor.load(required("IPN_WITNESS_ANCHOR_KEY_ID"),Path.of(required("IPN_WITNESS_ANCHOR_PQ")),Path.of(required("IPN_WITNESS_ANCHOR_EC")));
        var log=new WitnessLog(Path.of(required("IPN_WITNESS_LOG")));
        var db=Database.dataSource("IPN_WITNESS_DB");
        try(var c=db.getConnection()){com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);}
        var witness=new Witness(db,anchor,new SettlementVerifier(anchor,new IsoProfile()),log.lastCheckpoint());
        String publication=System.getenv("IPN_WITNESS_PUBLICATION_CONFIG");
        var publisher=publication==null?null:com.elepay.ipn.kernel.EvidencePublication.writer("reconciliation",Path.of(publication));
        System.out.println("Witness running; trusts only scheme authority "+anchor.keyId());
        while(!Thread.currentThread().isInterrupted()){
            try{
                var observed=java.time.Instant.now();
                var alarms=witness.pass();
                log.record(witness.checkpoint(),alarms.size());
                if(publisher!=null){
                    try{publisher.publish(observation(witness,alarms),observed);}
                    catch(Exception failure){System.err.println("Witness observation unavailable; previous evidence expires");}
                }
            }catch(java.sql.SQLException e){
                System.err.println("WITNESS cannot read IPN ("+e.getSQLState()+"); an unreadable ledger is itself a reason to stop crediting");
            }
            Thread.sleep(Settings.get(Settings.Key.WITNESS_POLL_MS));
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
