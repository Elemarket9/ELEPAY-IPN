package com.elepay.ipn.witness;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.JournalDigest;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.proof.FundingInstruction;
import com.elepay.ipn.proof.KeyAttestation;
import com.elepay.ipn.proof.KeyRevocationList;
import com.elepay.ipn.proof.SettlementStatement;
import com.elepay.ipn.proof.SettlementProof;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.TrustAnchor;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.sql.DataSource;

/**
 * Recomputes every participant's balance from evidence IPN cannot forge, and compares it with IPN's books.
 *
 * Trusted inputs: the pinned scheme authority's public keys, nothing else. A funding instruction counts only if
 * the settlement agent signed it under an attested key; a ledger entry counts only if its settlement proof
 * verifies (the sender's signed instruction naming this receiver and amount, and the receiver's signed
 * acceptance). Anything else in IPN's books is unexplained money: the witness raises an alarm and, by default,
 * the database pauses that participant. It also remembers what it has verified (in memory and in its own
 * {@link WitnessLog}), so a later rewrite of that history is caught too.
 */
public final class Witness implements AutoCloseable {
    public record Alarm(String participant,String kind,String detail){
        public String key(){return participant+"|"+kind;}
    }
    /**
     * What the witness had verified when it last wrote its log: ledger position and funding history. sequence and
     * head are journal shard 0's (the only chain before V048); shards lists the other shards that have entries as
     * "shard:sequence:head" joined by ";", empty when there are none.
     */
    public record Checkpoint(long sequence,String head,int fundings,String fundingsDigest,String shards){
        public Checkpoint{if(shards==null||!shards.matches("([0-9]{1,2}:[0-9]{1,19}:[0-9a-f]{64}(;|$))*"))throw new IllegalArgumentException("shards");}
        public Checkpoint(long sequence,String head,int fundings,String fundingsDigest){this(sequence,head,fundings,fundingsDigest,"");}
        /** Shard -> {sequence, head} for every shard named, shard 0 included when it has entries. */
        Map<Integer,Object[]> heads(){
            var m=new HashMap<Integer,Object[]>();
            if(sequence>0)m.put(0,new Object[]{sequence,head});
            if(!shards.isEmpty())for(String e:shards.split(";")){String[] f=e.split(":");m.put(Integer.parseInt(f[0]),new Object[]{Long.parseLong(f[1]),f[2]});}
            return m;
        }
    }
    /** One ledger entry read from IPN, with its settlement proof assembled (or the reason it could not be). */
    private record Entry(int shard,long seq,UUID transfer,String debit,String credit,BigDecimal amount,byte[] prev,byte[] hash,
                         UUID instructionRequest,SettlementProof proof,String problem){}
    private record InstructionExpiry(String key,Instant signedAt){}

    private static final byte[] GENESIS=new byte[32];
    private final DataSource db;
    private final TrustAnchor anchor;
    private final SigningDomain domain;
    private volatile SettlementVerifier verifier;
    private volatile KeyRevocationList revocations;
    private final Checkpoint remembered;
    private final Map<Integer,Object[]> rememberedHeads;
    private final ExecutorService verifyPool;
    private final IsoEnvelope isoEnvelope;
    private static final int SHARDS=ProtocolLimits.MAX_JOURNAL_SHARD+1;
    private final long[] sequence=new long[SHARDS];          // V048: verified position per journal shard
    private final byte[][] head=new byte[SHARDS][];
    { for(int i=0;i<SHARDS;i++)head[i]=GENESIS.clone(); }
    private final Map<String,BigDecimal> booked=new HashMap<>();
    private final Map<String,Alarm> standing=new HashMap<>();   // ledger-entry alarms persist once found
    private final Map<UUID,byte[]> seenFundings=new LinkedHashMap<>();
    private final Map<String,String> instructionUse=new HashMap<>();   // signed instruction -> the one entry it backs
    private final ArrayDeque<InstructionExpiry> instructionExpiry=new ArrayDeque<>();
    private Instant maxInstructionSignedAt;
    private Map<String,Alarm> active=new LinkedHashMap<>();
    private int fundingCount;
    private String fundingDigest=digest(List.of());
    private boolean checkedRememberedFundings;

    public Witness(DataSource db,TrustAnchor anchor,SettlementVerifier verifier,Checkpoint remembered){
        this(db,anchor,verifier,remembered,SigningDomain.current(),KeyRevocationList.empty());
    }

    public Witness(DataSource db,TrustAnchor anchor,SettlementVerifier verifier,Checkpoint remembered,
                   SigningDomain domain,KeyRevocationList revocations){
        this.db=Objects.requireNonNull(db);this.anchor=Objects.requireNonNull(anchor);
        this.domain=Objects.requireNonNull(domain);
        this.verifier=Objects.requireNonNull(verifier);
        Objects.requireNonNull(revocations);
        if(!revocations.signedBy(anchor,domain))
            throw new IllegalArgumentException("key revocation list is not signed by the pinned scheme authority");
        this.revocations=revocations;
        this.remembered=remembered;
        this.rememberedHeads=remembered==null?Map.of():remembered.heads();
        int threads=Settings.getInt(Settings.Key.WITNESS_VERIFY_THREADS);
        this.verifyPool=threads>1?Executors.newFixedThreadPool(threads,Thread.ofPlatform().daemon().name("witness-verify-",0).factory()):null;
        this.isoEnvelope=createIsoEnvelope();
    }

    private static IsoEnvelope createIsoEnvelope(){
        try{return new IsoEnvelope(new IsoProfile());}
        catch(java.io.IOException|org.xml.sax.SAXException e){throw new IllegalStateException("unable to initialize ISO profile",e);}
    }

    /** Atomically updates the verified revocation list and settlement verifier used by future passes. */
    public void updateRevocations(KeyRevocationList revocations,SettlementVerifier verifier){
        Objects.requireNonNull(revocations);
        Objects.requireNonNull(verifier);
        if(!revocations.signedBy(anchor,domain))
            throw new IllegalArgumentException("key revocation list is not signed by the pinned scheme authority");
        this.revocations=revocations;
        this.verifier=verifier;
    }

    @Override
    public void close(){
        if(verifyPool!=null)verifyPool.shutdownNow();
    }

    /** One pass: read a consistent snapshot, verify, compare; then record alarms that started or cleared. */
    public List<Alarm> pass()throws SQLException{
        var found=new LinkedHashMap<String,Alarm>();
        try(Connection c=db.getConnection()){
            c.setAutoCommit(false);c.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);c.setReadOnly(true);
            Map<String,BigDecimal> funded=fundings(c,found);
            settlementAccount(c,found);
            sponsorshipHistory(c,found);
            journal(c,found);
            reverifySponsoredRouting(c,found);
            positions(c,funded,claimHolds(c,found),found);
            c.commit();
        }
        found.putAll(standing);
        record(found);
        return List.copyOf(found.values());
    }

    /** Signs a verified shard head for bank-side inclusion checks; refuses if any standing alarm is active. */
    public com.elepay.ipn.proof.WitnessHeadAttestation signShardHead(int shard,String witnessKeyId,
            java.security.PublicKey mlDsa,java.security.PublicKey ecdsa,String attestation,
            java.security.PrivateKey pq,java.security.PrivateKey ec,
            com.elepay.ipn.kernel.SigningDomain domain)throws java.security.GeneralSecurityException{
        if(shard<0||shard>=SHARDS)throw new IllegalArgumentException("invalid shard "+shard);
        if(!standing.isEmpty())throw new IllegalStateException("refusing to attest shard head while standing alarms exist");
        if(sequence[shard]<=0)throw new IllegalStateException("shard "+shard+" has no verified entries");
        return com.elepay.ipn.proof.WitnessHeadAttestation.issue(shard,sequence[shard],head[shard],
            java.time.Instant.now(),witnessKeyId,mlDsa,ecdsa,attestation,pq,ec,domain);
    }

    /** Hardware/token-backed overload of {@link #signShardHead}. */
    public com.elepay.ipn.proof.WitnessHeadAttestation signShardHead(int shard,String witnessKeyId,
            java.security.PublicKey mlDsa,java.security.PublicKey ecdsa,String attestation,
            com.elepay.ipn.kernel.ResponseSigningBackend signer,
            com.elepay.ipn.kernel.SigningDomain domain)throws java.security.GeneralSecurityException{
        if(shard<0||shard>=SHARDS)throw new IllegalArgumentException("invalid shard "+shard);
        if(!standing.isEmpty())throw new IllegalStateException("refusing to attest shard head while standing alarms exist");
        if(sequence[shard]<=0)throw new IllegalStateException("shard "+shard+" has no verified entries");
        return com.elepay.ipn.proof.WitnessHeadAttestation.issue(shard,sequence[shard],head[shard],
            java.time.Instant.now(),witnessKeyId,mlDsa,ecdsa,attestation,signer,domain);
    }

    /** Shard numbers that currently have at least one verified entry. */
    public List<Integer> activeShards(){
        var out=new ArrayList<Integer>();
        for(int i=0;i<SHARDS;i++)if(sequence[i]>0)out.add(i);
        return List.copyOf(out);
    }

    private record Movement(java.time.Instant signedAt,BigDecimal amount){}
    private List<Movement> movements=List.of();
    private int statementsSeen,statementsMatched;
    private java.time.Instant latestMatchedStatement;
    public record StatementCoverage(int seen,int matched,java.time.Instant latestMatched){}
    public StatementCoverage statementCoverage(){return new StatementCoverage(statementsSeen,statementsMatched,latestMatchedStatement);}

    /**
     * V069: the settlement account at the RTGS must hold exactly the liquidity the agent signed into IPN. For each
     * agent-signed statement, the balance must equal every verified FUND minus every verified DEFUND the agent signed
     * up to the statement's moment. Trusts only the pinned scheme authority, never the IPN database's totals.
     */
    private void settlementAccount(Connection c,Map<String,Alarm> found)throws SQLException{
        statementsSeen=0;statementsMatched=0;latestMatchedStatement=null;
        try(var p=c.prepareStatement("SELECT * FROM witness_settlement_statements()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                String currency=Settings.settlementCurrency();
                while(r.next()){
                    statementsSeen++;
                    UUID id=r.getObject("statement_id",UUID.class);
                    SettlementStatement s;
                    try{s=SettlementStatement.decode(r.getString("encoded"),domain);}
                    catch(RuntimeException e){add(found,"*","INVALID_STATEMENT","settlement statement "+id+": unreadable");continue;}
                    String why=!s.id().equals(id)||s.balance().compareTo(r.getBigDecimal("balance"))!=0?"stored terms differ from the signed statement":s.verify(anchor,domain,revocations);
                    if(why!=null){add(found,"*","INVALID_STATEMENT","settlement statement "+id+": "+why);continue;}
                    BigDecimal signedIn=BigDecimal.ZERO;
                    for(var m:movements)if(!m.signedAt().isAfter(s.asOf()))signedIn=signedIn.add(m.amount());
                    if(signedIn.compareTo(s.balance())!=0)
                        add(found,"*","SETTLEMENT_ACCOUNT_MISMATCH","settlement account "+s.account()+" held "+s.balance().toPlainString()
                            +" "+currency+" at "+s.asOf()+" but signed funding into IPN totals "+signedIn.toPlainString()+" "+currency);
                    else{
                        statementsMatched++;
                        if(latestMatchedStatement==null||s.asOf().isAfter(latestMatchedStatement))latestMatchedStatement=s.asOf();
                    }
                }
            }
        }
    }

    private Map<String,BigDecimal> fundings(Connection c,Map<String,Alarm> found)throws SQLException{
        var funded=new HashMap<String,BigDecimal>();var order=new ArrayList<UUID>();var present=new LinkedHashSet<UUID>();
        movements=new ArrayList<>();
        try(var p=c.prepareStatement("SELECT * FROM witness_fundings()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                while(r.next()){
                    UUID id=r.getObject("instruction_id",UUID.class);String who=r.getString("participant"),encoded=r.getString("encoded");
                    present.add(id);order.add(id);
                    byte[] encodedHash=sha256(encoded);
                    byte[] before=seenFundings.get(id);
                    if(before!=null&&!MessageDigest.isEqual(before,encodedHash))add(found,who,"HISTORY_REWRITTEN","funding instruction "+id+" changed after it was verified");
                    String why;
                    try{
                        var f=FundingInstruction.decode(encoded,domain);
                        if(!f.id().equals(id)||!f.participant().equals(who)||!f.direction().equals(r.getString("direction"))
                                ||f.amount().compareTo(r.getBigDecimal("amount"))!=0)why="stored terms differ from the signed instruction";
                        else why=f.verify(anchor,domain,revocations);
                        if(why==null){
                            funded.merge(who,"FUND".equals(f.direction())?f.amount():f.amount().negate(),BigDecimal::add);
                            movements.add(new Movement(f.signedAt(),"FUND".equals(f.direction())?f.amount():f.amount().negate()));
                            seenFundings.putIfAbsent(id,encodedHash);
                        }
                    }catch(RuntimeException e){why="unreadable funding instruction";}
                    if(why!=null)add(found,who,"INVALID_FUNDING","funding instruction "+id+": "+why);
                }
            }
        }
        for(UUID id:seenFundings.keySet())if(!present.contains(id))add(found,"*","HISTORY_REWRITTEN","verified funding instruction "+id+" was removed");
        if(remembered!=null&&!checkedRememberedFundings){
            checkedRememberedFundings=true;
            if(order.size()<remembered.fundings()||!digest(order.subList(0,remembered.fundings())).equals(remembered.fundingsDigest()))
                add(found,"*","HISTORY_REWRITTEN","funding history differs from the witness log");
        }
        fundingCount=order.size();
        fundingDigest=digest(order);
        return funded;
    }

    private void journal(Connection c,Map<String,Alarm> found)throws SQLException{
        int batch=Settings.getInt(Settings.Key.WITNESS_JOURNAL_BATCH);
        for(int shard=0;shard<SHARDS;shard++){
            if(sequence[shard]==0)continue;     // what was verified must still be there, unchanged
            try(var p=c.prepareStatement("SELECT seq,entry_hash FROM witness_journal(?::smallint,?,1)")){
                p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setInt(1,shard);p.setLong(2,sequence[shard]-1);
                try(var r=p.executeQuery()){
                    if(!r.next()||r.getLong(1)!=sequence[shard]||!MessageDigest.isEqual(r.getBytes(2),head[shard]))
                        standing.putIfAbsent("*|HISTORY_REWRITTEN",new Alarm("*","HISTORY_REWRITTEN","ledger entry "+shard+"/"+sequence[shard]+" changed or vanished after it was verified"));
                }
            }
        }
        // Heads first: the snapshot is repeatable read, so the pages below end exactly at these heads.
        long[] headSeq=new long[SHARDS];byte[][] headHash=new byte[SHARDS][];int heads=0;
        try(var p=c.prepareStatement("SELECT shard,seq,hash FROM witness_journal_heads()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){while(r.next()){int sh=r.getInt(1);if(sh>=0&&sh<SHARDS){headSeq[sh]=r.getLong(2);headHash[sh]=r.getBytes(3);heads++;}}}
        }
        if(heads!=SHARDS)add(found,"*","BROKEN_CHAIN","the ledger reports "+heads+" journal shard heads, expected "+SHARDS);
        for(int shard=0;shard<SHARDS;shard++){
            while(sequence[shard]<headSeq[shard]){
                var page=new ArrayList<Entry>();
                try(var p=c.prepareStatement("SELECT * FROM witness_journal(?::smallint,?,?)")){
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setInt(1,shard);p.setLong(2,sequence[shard]);p.setInt(3,batch);
                    try(var r=p.executeQuery()){while(r.next())page.add(read(shard,r));}
                }
                if(page.isEmpty())break;
                // Signature checks are the expensive part and independent per entry: run them in parallel,
                // then apply the results in ledger order so chains, totals and reuse checks stay sequential.
                if(verifyPool==null||page.size()<=1){
                    for(var e:page){
                        var ver=verify(e);
                        apply(e,checkSponsoredRouting(c,e,ver));
                    }
                }else{
                    var verdicts=new ArrayList<java.util.concurrent.Future<Verification>>(page.size());
                    for(var e:page)verdicts.add(verifyPool.submit(()->verify(e)));
                    for(int i=0;i<page.size();i++){
                        Verification ver;
                        try{ver=verdicts.get(i).get();}
                        catch(InterruptedException ie){Thread.currentThread().interrupt();throw new SQLException("witness interrupted",ie);}
                        catch(java.util.concurrent.ExecutionException ee){ver=new Verification("unreadable settlement evidence",null,null);}
                        apply(page.get(i),checkSponsoredRouting(c,page.get(i),ver));
                    }
                }
                if(page.size()<batch)break;
            }
        }
        pruneExpiredInstructions();
        for(int shard=0;shard<SHARDS;shard++){
            if(headHash[shard]==null)continue;
            if(headSeq[shard]!=sequence[shard]||!MessageDigest.isEqual(headHash[shard],head[shard]))
                add(found,"*","BROKEN_CHAIN","ledger head of journal shard "+shard+" does not match the verified chain");
        }
    }

    private record Verification(String why,String debtorAgent,String creditorAgent){}

    private Entry read(int shard,ResultSet r)throws SQLException{
        long seq=r.getLong("seq");UUID transfer=r.getObject("transfer",UUID.class);
        String debit=r.getString("debit"),credit=r.getString("credit");BigDecimal amount=r.getBigDecimal("amount");
        byte[] prev=r.getBytes("prev_hash"),hash=r.getBytes("entry_hash");UUID iRequest=r.getObject("i_request",UUID.class);
        if(r.getString("i_operation")==null||r.getString("a_operation")==null)
            return new Entry(shard,seq,transfer,debit,credit,amount,prev,hash,iRequest,null,"no signed instruction and acceptance behind it");
        if(r.getString("i_attestation")==null||r.getString("a_attestation")==null)
            return new Entry(shard,seq,transfer,debit,credit,amount,prev,hash,iRequest,null,"a signing key has no scheme-authority attestation");
        try{
            var hex=HexFormat.of();
            var instruction=new SettlementProof.Signed(debit,r.getString("i_key_id"),r.getString("i_operation"),iRequest,
                r.getString("i_signed"),r.getBytes("i_body"),r.getBytes("i_pq"),r.getBytes("i_ec"),r.getBytes("i_ml_dsa"),r.getBytes("i_ecdsa"),r.getString("i_attestation"));
            var acceptance=new SettlementProof.Signed(credit,r.getString("a_key_id"),r.getString("a_operation"),r.getObject("a_request",UUID.class),
                r.getString("a_signed"),r.getBytes("a_body"),r.getBytes("a_pq"),r.getBytes("a_ec"),r.getBytes("a_ml_dsa"),r.getBytes("a_ecdsa"),r.getString("a_attestation"));
            var proof=new SettlementProof(transfer,debit,credit,amount,shard,seq,hex.formatHex(prev),hex.formatHex(hash),instruction,acceptance);
            return new Entry(shard,seq,transfer,debit,credit,amount,prev,hash,iRequest,proof,null);
        }catch(RuntimeException e){return new Entry(shard,seq,transfer,debit,credit,amount,prev,hash,iRequest,null,"unreadable settlement evidence");}
    }

    /** Null why when the entry's settlement proof verifies against the pinned scheme authority. Thread-safe. */
    private Verification verify(Entry e){
        if(e.problem()!=null)return new Verification(e.problem(),null,null);
        try{
            var verdict=verifier.verify(e.proof().encode(),e.debit(),SettlementVerifier.Role.SENDER);
            return verdict.valid()?new Verification(null,verdict.debtorAgent(),verdict.creditorAgent()):new Verification(verdict.reason(),null,null);
        }catch(RuntimeException x){return new Verification("unreadable settlement evidence",null,null);}
    }

    private record SponsorshipVersion(long id,String indirectId,String sponsor,long version,String action,String status,
                                      BigDecimal perTransferLimit,BigDecimal dailyLimit,java.time.LocalDate since,
                                      java.time.LocalDate until,java.time.Instant recordedAt){}
    private final Map<Long,byte[]> seenSponsorshipHistory=new LinkedHashMap<>();
    private final Map<UUID,byte[]> seenSponsoredRouting=new LinkedHashMap<>();
    private Map<String,SponsorshipVersion> sponsorshipByKey=Map.of();

    private void sponsorshipHistory(Connection c,Map<String,Alarm> found)throws SQLException{
        var map=new HashMap<String,SponsorshipVersion>();
        var present=new LinkedHashSet<Long>();
        try(var p=c.prepareStatement("SELECT * FROM witness_sponsorship_history()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                while(r.next()){
                    long id=r.getLong("id");
                    String ind=r.getString("indirect_id"),spon=r.getString("sponsor"),act=r.getString("action"),st=r.getString("status");
                    long ver=r.getLong("version");
                    BigDecimal perTx=r.getBigDecimal("per_transfer_limit"),daily=r.getBigDecimal("daily_limit");
                    java.sql.Date dSince=r.getDate("since"),dUntil=r.getDate("until");
                    java.time.LocalDate since=dSince==null?null:dSince.toLocalDate();
                    java.time.LocalDate until=dUntil==null?null:dUntil.toLocalDate();
                    java.time.Instant recAt=instant(r,"recorded_at");
                    present.add(id);
                    String canonical=id+"|"+ind+"|"+spon+"|"+ver+"|"+act+"|"+st+"|"+perTx.toPlainString()+"|"
                        +daily.toPlainString()+"|"+since+"|"+until+"|"+recAt;
                    byte[] h=sha256(canonical);
                    byte[] prev=seenSponsorshipHistory.get(id);
                    if(prev!=null&&!MessageDigest.isEqual(prev,h))
                        add(found,spon,"HISTORY_REWRITTEN","sponsorship history "+ind+" v"+ver+" changed after verification");
                    else seenSponsorshipHistory.putIfAbsent(id,h);
                    map.put(ind+"#"+ver,new SponsorshipVersion(id,ind,spon,ver,act,st,perTx,daily,since,until,recAt));
                }
            }
        }
        for(Long id:seenSponsorshipHistory.keySet())
            if(!present.contains(id))add(found,"*","HISTORY_REWRITTEN","verified sponsorship history row "+id+" was removed");
        sponsorshipByKey=map;
    }

    private void reverifySponsoredRouting(Connection c,Map<String,Alarm> found)throws SQLException{
        if(seenSponsoredRouting.isEmpty())return;
        var current=new HashMap<UUID,byte[]>();
        try(var p=c.prepareStatement("SELECT * FROM witness_sponsored_routing_all()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                while(r.next()){
                    UUID tx=r.getObject("transfer",UUID.class);
                    current.put(tx,routingDigest(tx,r.getString("sending_sponsor"),r.getString("receiving_sponsor"),
                        r.getString("debtor_agent"),r.getString("creditor_agent"),
                        r.getObject("debtor_sponsorship_version",Long.class),
                        r.getObject("creditor_sponsorship_version",Long.class),
                        instant(r,"recorded_at")));
                }
            }
        }
        for(var entry:seenSponsoredRouting.entrySet()){
            byte[] now=current.get(entry.getKey());
            if(now==null||!MessageDigest.isEqual(entry.getValue(),now))
                add(found,"*","HISTORY_REWRITTEN","verified sponsored routing for transfer "+entry.getKey()+" was altered or removed");
        }
    }

    private static byte[] routingDigest(UUID tx,String sSpon,String rSpon,String dAgt,String cAgt,Long dVer,Long cVer,java.time.Instant recAt){
        return sha256(tx+"|"+sSpon+"|"+rSpon+"|"+dAgt+"|"+cAgt+"|"+dVer+"|"+cVer+"|"+recAt);
    }

    /** Independently verifies V107/V111 transfer_sponsored_routing, sponsorship versions, eligibility, and limits. */
    private String checkSponsoredRouting(Connection c,Entry e,Verification ver)throws SQLException{
        if(ver.why()!=null||e.proof()==null)return ver.why();
        boolean isCredit="pacs.008".equals(e.proof().instruction().operation());
        boolean sponsored=isCredit&&(!e.debit().equals(ver.debtorAgent())||!e.credit().equals(ver.creditorAgent()));
        try(var p=c.prepareStatement("SELECT sending_sponsor,receiving_sponsor,debtor_agent,creditor_agent,"
                +"debtor_sponsorship_version,creditor_sponsorship_version,recorded_at FROM witness_sponsored_routing(?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setObject(1,e.transfer());
            try(var r=p.executeQuery()){
                if(!r.next()){
                    if(sponsored){
                        standing.putIfAbsent(e.debit()+"|SPONSORED_ROUTING_MISMATCH",new Alarm(e.debit(),"SPONSORED_ROUTING_MISMATCH",
                            "transfer "+e.transfer()+" missing sponsored routing for "+ver.debtorAgent()+" -> "+ver.creditorAgent()));
                    }
                    return null;
                }
                if(!isCredit){
                    standing.putIfAbsent(e.debit()+"|SPONSORED_ROUTING_MISMATCH",new Alarm(e.debit(),"SPONSORED_ROUTING_MISMATCH",
                        "non-pacs.008 transfer "+e.transfer()+" must not carry transfer_sponsored_routing"));
                    return null;
                }
                String sSpon=r.getString(1),rSpon=r.getString(2),dAgt=r.getString(3),cAgt=r.getString(4);
                Long dVer=r.getObject(5,Long.class),cVer=r.getObject(6,Long.class);
                java.time.Instant recAt=instant(r,"recorded_at");
                boolean match=e.debit().equals(sSpon)&&e.credit().equals(rSpon)
                    &&ver.debtorAgent().equals(dAgt)&&ver.creditorAgent().equals(cAgt);
                if(!sponsored||!match){
                    standing.putIfAbsent(e.debit()+"|SPONSORED_ROUTING_MISMATCH",new Alarm(e.debit(),"SPONSORED_ROUTING_MISMATCH",
                        "transfer "+e.transfer()+" sponsored routing disagrees with signed pacs.008 agents"));
                    return null;
                }
                String err=verifyIndirectVersion(e,sSpon,dAgt,dVer,recAt,true);
                if(err==null)err=verifyIndirectVersion(e,rSpon,cAgt,cVer,recAt,false);
                if(err!=null){
                    standing.putIfAbsent(e.debit()+"|SPONSORED_ROUTING_MISMATCH",new Alarm(e.debit(),"SPONSORED_ROUTING_MISMATCH",err));
                    return null;
                }
                seenSponsoredRouting.putIfAbsent(e.transfer(),routingDigest(e.transfer(),sSpon,rSpon,dAgt,cAgt,dVer,cVer,recAt));
                return null;
            }
        }
    }

    private String verifyIndirectVersion(Entry e,String sponsor,String agent,Long version,java.time.Instant recAt,boolean debtor){
        if(sponsor.equals(agent)){
            return version==null?null:"transfer "+e.transfer()+" direct "+sponsor+" must not carry sponsorship version";
        }
        if(version==null)return "transfer "+e.transfer()+" indirect "+agent+" missing sponsorship version";
        var h=sponsorshipByKey.get(agent+"#"+version);
        if(h==null)return "transfer "+e.transfer()+" references unknown sponsorship version "+agent+" v"+version;
        if(!sponsor.equals(h.sponsor()))return "transfer "+e.transfer()+" sponsorship "+agent+" v"+version+" belongs to "+h.sponsor()+", not "+sponsor;
        if(!"ACTIVE".equals(h.status()))return "transfer "+e.transfer()+" used non-ACTIVE sponsorship "+agent+" v"+version+" ("+h.status()+")";
        if(recAt!=null&&h.recordedAt()!=null&&recAt.isBefore(h.recordedAt()))
            return "transfer "+e.transfer()+" recorded before sponsorship "+agent+" v"+version;
        if(recAt!=null){
            var day=recAt.atZone(Settings.settlementZone()).toLocalDate();
            if((h.since()!=null&&day.isBefore(h.since()))||(h.until()!=null&&day.isAfter(h.until())))
                return "transfer "+e.transfer()+" outside sponsorship validity window for "+agent+" v"+version;
        }
        if(debtor&&h.perTransferLimit()!=null&&e.amount().compareTo(h.perTransferLimit())>0)
            return "transfer "+e.transfer()+" amount "+e.amount()+" exceeds "+agent+" v"+version+" per-transfer limit "+h.perTransferLimit();
        return null;
    }

    private void apply(Entry e,String why){
        int shard=e.shard();long seq=e.seq();String at=shard+"/"+seq;
        if(seq!=sequence[shard]+1||!MessageDigest.isEqual(e.prev(),head[shard])
                ||!MessageDigest.isEqual(e.hash(),JournalDigest.hash(shard,e.prev(),seq,e.transfer(),e.debit(),e.credit(),e.amount())))
            standing.putIfAbsent("*|BROKEN_CHAIN",new Alarm("*","BROKEN_CHAIN","ledger entry "+at+" does not continue the verified chain"));
        Object[] known=rememberedHeads.get(shard);
        if(known!=null&&seq==(Long)known[0]&&!HexFormat.of().formatHex(e.hash()).equals(known[1]))
            standing.putIfAbsent("*|HISTORY_REWRITTEN",new Alarm("*","HISTORY_REWRITTEN","ledger entry "+at+" differs from the witness log"));
        if(why==null){      // one signed instruction backs at most one ledger entry (returns carry no signed transfer ID)
            String key=e.debit()+"|"+e.instructionRequest();
            String earlier=instructionUse.putIfAbsent(key,at);
            if(earlier!=null)why="its signed instruction already backs ledger entry "+earlier;
            else if(e.proof()!=null){
                Instant signedAt=Instant.parse(e.proof().instruction().signedAt());
                if(maxInstructionSignedAt==null||signedAt.isAfter(maxInstructionSignedAt))maxInstructionSignedAt=signedAt;
                instructionExpiry.addLast(new InstructionExpiry(key,signedAt));
            }
        }
        if(why==null){
            booked.merge(e.debit(),e.amount().negate(),BigDecimal::add);booked.merge(e.credit(),e.amount(),BigDecimal::add);
        }else{
            standing.putIfAbsent(e.credit()+"|UNSIGNED_SETTLEMENT",new Alarm(e.credit(),"UNSIGNED_SETTLEMENT","ledger entry "+at+" ("+e.transfer()+"): "+why));
        }
        sequence[shard]=seq;head[shard]=e.hash();
    }

    private void pruneExpiredInstructions(){
        if(maxInstructionSignedAt==null)return;
        Instant cutoff=maxInstructionSignedAt
            .minusSeconds(Settings.get(Settings.Key.PROOF_MAX_AGE_SECONDS))
            .minus(ProtocolLimits.MAX_SIGNATURE_SKEW);
        while(!instructionExpiry.isEmpty()&&instructionExpiry.peekFirst().signedAt().isBefore(cutoff)){
            instructionUse.remove(instructionExpiry.removeFirst().key());
        }
    }

    private Map<String,BigDecimal> claimHolds(Connection c,Map<String,Alarm> found)throws SQLException{
        var totals=new HashMap<String,BigDecimal>();
        try(var p=c.prepareStatement("SELECT * FROM witness_claim_holds()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setFetchSize(Settings.getInt(Settings.Key.WITNESS_JOURNAL_BATCH));
            try(var row=p.executeQuery()){
                while(row.next()){
                    String sponsor=row.getString("hold_sponsor");UUID id=row.getObject("claim_id",UUID.class);
                    try{
                        var intent=new com.elepay.ipn.claims.ClaimIntent(id,row.getString("platform"),row.getObject("platform_reference",UUID.class),
                            row.getString("sponsor"),new com.elepay.ipn.claims.ClaimIdentity.Tag(row.getInt("identity_key_version"),row.getString("identity_tag")),
                            row.getBigDecimal("amount"),com.elepay.ipn.claims.ClaimIntent.Purpose.valueOf(row.getString("purpose")),instant(row,"expires_at"));
                        var issued=java.time.Instant.parse(row.getString("signed_at_exact"));var at=instant(row,"reserved_at");
                        var revoked=instant(row,"revoked_at");var released=instant(row,"released_at");var verified=instant(row,"verified_at");
                        var keys=new com.elepay.ipn.kernel.HybridVerifier.Keys(intent.sponsor(),row.getString("key_id"),
                            java.security.KeyFactory.getInstance("ML-DSA-65").generatePublic(new java.security.spec.X509EncodedKeySpec(row.getBytes("ml_dsa"))),
                            java.security.KeyFactory.getInstance("EC").generatePublic(new java.security.spec.X509EncodedKeySpec(row.getBytes("ecdsa"))),
                            instant(row,"valid_from"),instant(row,"valid_until"),revoked!=null&&!revoked.isAfter(at));
                        var req=new com.elepay.ipn.claims.ClaimFundingAuthorization.Request(id,row.getObject("request_id",UUID.class),
                            intent.sponsor(),keys.keyId(),row.getString("cert_fingerprint"),issued,row.getString("intent_digest"),
                            row.getBytes("pq_signature"),row.getBytes("ec_signature"));
                        var now=java.time.Instant.now();
                        if(!row.getBoolean("credential_bound")||!intent.sponsor().equals(sponsor)||intent.amount().compareTo(row.getBigDecimal("hold_amount"))!=0||
                            verified.isBefore(issued)||verified.isAfter(at)||at.isAfter(now)||
                            (released!=null&&(released.isBefore(intent.expiresAt())||released.isAfter(now)))||
                            revocations.isRevoked(intent.sponsor(),keys.keyId(),at)||
                            !com.elepay.ipn.claims.ClaimFundingAuthorization.verify(intent,req,keys,
                                KeyAttestation.decode(row.getString("attestation"),domain),anchor,domain,at))
                            throw new java.security.GeneralSecurityException("claim funding evidence");
                        boolean converted=verifyClaimConversion(c,intent,at,now);
                        if(converted&&released!=null)throw new java.security.GeneralSecurityException("converted claim also expired");
                        int local=verifyLocalClaim(c,intent,at,now);
                        if(local!=0&&(converted||released!=null))throw new java.security.GeneralSecurityException("conflicting claim disposition");
                        if(released==null&&!converted&&local!=2)totals.merge(sponsor,intent.amount(),BigDecimal::add);
                    }catch(RuntimeException|java.security.GeneralSecurityException invalid){
                        add(found,sponsor,"HOLDS_MISMATCH","unverified claim reservation "+id);
                    }
                }
            }
        }
        return totals;
    }
    /** Verify conversion independently of the database's accounting projection. The ordinary journal proof
     * still verifies settlement separately. This never credits a customer account. */
    private boolean verifyClaimConversion(Connection c,com.elepay.ipn.claims.ClaimIntent intent,java.time.Instant reserved,java.time.Instant now)
            throws SQLException,java.security.GeneralSecurityException{
        try(var p=c.prepareStatement("SELECT * FROM witness_claim_conversion(?)")){
            p.setObject(1,intent.id());p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var row=p.executeQuery()){
                if(!row.next())return false;
                var at=instant(row,"converted_at");var authorized=instant(row,"authorized_at");var until=instant(row,"usable_until");
                UUID transfer=row.getObject("attempt_id",UUID.class);String receiver=row.getString("receiver");
                if(at.isBefore(reserved)||authorized.isBefore(reserved)||at.isBefore(authorized)||!at.isBefore(until)||at.isAfter(now)||
                   !at.isBefore(intent.expiresAt())||!intent.sponsor().equals(row.getString("payment_sender"))||
                   !receiver.equals(row.getString("payment_receiver"))||intent.amount().compareTo(row.getBigDecimal("payment_amount"))!=0||
                   row.getInt("payment_stripe")!=row.getInt("hold_stripe"))
                    throw new java.security.GeneralSecurityException("claim conversion terms");
                var a=com.elepay.ipn.claims.RedemptionEvidence.Attempt.forClaim(transfer,intent,receiver,row.getString("account_digest"),domain);
                var identity=claimKeys(row,"provider",row.getString("provider"),row.getString("provider_key"),at);
                var bank=claimKeys(row,"receiver",receiver,row.getString("receiver_key"),at);
                var i=new com.elepay.ipn.claims.RedemptionEvidence.Signed(row.getObject("identity_reference",UUID.class),
                    java.time.Instant.parse(row.getString("identity_issued")),row.getBytes("identity_pq"),row.getBytes("identity_ec"));
                var o=new com.elepay.ipn.claims.RedemptionEvidence.Signed(row.getObject("ownership_reference",UUID.class),
                    java.time.Instant.parse(row.getString("ownership_issued")),row.getBytes("ownership_pq"),row.getBytes("ownership_ec"));
                // Configurable rulebook cap; exact admission freshness is enforced by the clearing transaction.
                if(!com.elepay.ipn.claims.RedemptionEvidence.verify(intent,a,
                    new com.elepay.ipn.claims.RedemptionEvidence.Authority(com.elepay.ipn.claims.RedemptionEvidence.Role.IDENTITY_PROVIDER,identity),i,
                    new com.elepay.ipn.claims.RedemptionEvidence.Authority(com.elepay.ipn.claims.RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION,bank),o,
                    domain,at,Duration.ofSeconds(Settings.get(Settings.Key.WITNESS_CLAIM_EVIDENCE_MAX_AGE_SECONDS))))
                    throw new java.security.GeneralSecurityException("claim ownership signatures");
                var sender=claimKeys(row,"sender",intent.sponsor(),row.getString("payment_key"),at);
                var signed=java.time.Instant.parse(row.getString("payment_signed"));
                byte[] body=row.getBytes("payment_body");
                var message=new com.elepay.ipn.kernel.HybridVerifier.Message(intent.sponsor(),sender.keyId(),"pacs.008",
                    row.getObject("source_request",UUID.class),signed,body);
                if(signed.isAfter(at)||!new com.elepay.ipn.kernel.HybridVerifier(java.time.Clock.fixed(signed,java.time.ZoneOffset.UTC),domain)
                    .verify(intent.sponsor(),sender,message,row.getBytes("payment_pq"),row.getBytes("payment_ec")))
                    throw new java.security.GeneralSecurityException("claim payment signature");
                try{
                    var parsed=isoEnvelope.verify("pacs.008",intent.sponsor(),signed,body);
                    if(!(parsed instanceof com.elepay.ipn.iso.IsoProfile.Credit credit)||!credit.uetr().equals(transfer)||
                        !credit.receiver().equals(receiver)||credit.amount().compareTo(intent.amount())!=0||
                        !com.elepay.ipn.claims.ClaimAccount.digest(domain,receiver,credit.creditorAccount()).equals(a.accountDigest()))
                        throw new java.security.GeneralSecurityException("claim payment destination");
                }catch(java.io.IOException|javax.xml.parsers.ParserConfigurationException e){throw new java.security.GeneralSecurityException("claim payment parsing",e);}
                return true;
            }
        }
    }
    /** 0=no local dispatch, 1=still encumbered, 2=verified local credit and release. */
    private int verifyLocalClaim(Connection c,com.elepay.ipn.claims.ClaimIntent intent,java.time.Instant reserved,java.time.Instant now)
            throws SQLException,java.security.GeneralSecurityException{
        try(var p=c.prepareStatement("SELECT * FROM witness_claim_local(?)")){
            p.setObject(1,intent.id());p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var row=p.executeQuery()){
                if(!row.next())return 0;
                var at=instant(row,"dispatched_at");var authorized=instant(row,"authorized_at");var until=instant(row,"usable_until");
                var receiver=row.getString("receiver");UUID attempt=row.getObject("attempt_id",UUID.class);
                if(!intent.sponsor().equals(receiver)||authorized.isBefore(reserved)||at.isBefore(authorized)||!at.isBefore(until)||
                    !at.isBefore(intent.expiresAt())||at.isAfter(now))throw new java.security.GeneralSecurityException("local dispatch terms");
                var a=com.elepay.ipn.claims.RedemptionEvidence.Attempt.forClaim(attempt,intent,receiver,row.getString("account_digest"),domain);
                var identity=claimKeys(row,"provider",row.getString("provider"),row.getString("provider_key"),at);
                var bank=claimKeys(row,"receiver",receiver,row.getString("receiver_key"),at);
                var i=new com.elepay.ipn.claims.RedemptionEvidence.Signed(row.getObject("identity_reference",UUID.class),
                    java.time.Instant.parse(row.getString("identity_issued")),row.getBytes("identity_pq"),row.getBytes("identity_ec"));
                var o=new com.elepay.ipn.claims.RedemptionEvidence.Signed(row.getObject("ownership_reference",UUID.class),
                    java.time.Instant.parse(row.getString("ownership_issued")),row.getBytes("ownership_pq"),row.getBytes("ownership_ec"));
                if(!com.elepay.ipn.claims.RedemptionEvidence.verify(intent,a,
                    new com.elepay.ipn.claims.RedemptionEvidence.Authority(com.elepay.ipn.claims.RedemptionEvidence.Role.IDENTITY_PROVIDER,identity),i,
                    new com.elepay.ipn.claims.RedemptionEvidence.Authority(com.elepay.ipn.claims.RedemptionEvidence.Role.ACCOUNT_OWNER_INSTITUTION,bank),o,
                    domain,at,Duration.ofSeconds(Settings.get(Settings.Key.WITNESS_CLAIM_EVIDENCE_MAX_AGE_SECONDS))))throw new java.security.GeneralSecurityException("local ownership evidence");
                var released=instant(row,"released_at");var recorded=instant(row,"recorded_at");
                if(recorded==null){if(released!=null)throw new java.security.GeneralSecurityException("local release without credit");return 1;}
                var receipt=new com.elepay.ipn.claims.LocalClaimCredit(intent.id(),row.getObject("receipt_attempt",UUID.class),row.getString("receipt_receiver"),
                    row.getString("credit_key"),row.getObject("receipt_reference",UUID.class),row.getObject("posting_reference",UUID.class),
                    row.getString("receipt_intent"),row.getString("receipt_account"),row.getBigDecimal("receipt_amount"),
                    java.time.Instant.parse(row.getString("credited_at_exact")),java.time.Instant.parse(row.getString("signed_at_exact")));
                var keys=claimKeys(row,"credit",receiver,receipt.keyId(),recorded);
                if(!attempt.equals(receipt.attempt())||recorded.isAfter(now)||(released!=null&&(released.isBefore(recorded)||released.isAfter(now)))||
                    !receipt.verify(intent.digest(domain),a.accountDigest(),intent.amount(),at,keys,
                        KeyAttestation.decode(row.getString("credit_attestation"),domain),anchor,domain,recorded,row.getBytes("receipt_pq"),row.getBytes("receipt_ec")))
                    throw new java.security.GeneralSecurityException("local credit evidence");
                return released==null?1:2;
            }
        }
    }
    private com.elepay.ipn.kernel.HybridVerifier.Keys claimKeys(ResultSet row,String prefix,String actor,String kid,java.time.Instant at)
            throws SQLException,java.security.GeneralSecurityException{
        var pq=java.security.KeyFactory.getInstance("ML-DSA-65").generatePublic(new java.security.spec.X509EncodedKeySpec(row.getBytes(prefix+"_pq")));
        var ec=java.security.KeyFactory.getInstance("EC").generatePublic(new java.security.spec.X509EncodedKeySpec(row.getBytes(prefix+"_ec")));
        var att=KeyAttestation.decode(row.getString(prefix+"_attestation"),domain);
        if(!att.signedBy(anchor,domain)||!att.covers(actor,kid,pq,ec,at)||revocations.isRevoked(actor,kid,at))throw new java.security.GeneralSecurityException("claim key attestation");
        var revoked=instant(row,prefix+"_revoked");
        return new com.elepay.ipn.kernel.HybridVerifier.Keys(actor,kid,pq,ec,instant(row,prefix+"_from"),instant(row,prefix+"_until"),revoked!=null&&!revoked.isAfter(at));
    }
    private static java.time.Instant instant(ResultSet row,String field)throws SQLException{
        var v=row.getObject(field,java.time.OffsetDateTime.class);return v==null?null:v.toInstant();
    }

    private void positions(Connection c,Map<String,BigDecimal> funded,Map<String,BigDecimal> claimHolds,Map<String,Alarm> found)throws SQLException{
        try(var p=c.prepareStatement("SELECT * FROM witness_positions()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                while(r.next()){
                    String who=r.getString("participant");
                    BigDecimal opening=r.getBigDecimal("opening"),available=r.getBigDecimal("available"),reserved=r.getBigDecimal("reserved"),holds=r.getBigDecimal("holds").add(claimHolds.getOrDefault(who,BigDecimal.ZERO));
                    BigDecimal signed=funded.getOrDefault(who,BigDecimal.ZERO),net=booked.getOrDefault(who,BigDecimal.ZERO);
                    if(opening.compareTo(signed)!=0)
                        add(found,who,"UNBACKED_OPENING","opening balance "+opening.toPlainString()+" but signed funding totals "+signed.toPlainString());
                    if(available.add(reserved).compareTo(signed.add(net))!=0)
                        add(found,who,"BALANCE_MISMATCH","books hold "+available.add(reserved).toPlainString()+" but signed funding and verified settlements give "+signed.add(net).toPlainString());
                    if(reserved.compareTo(holds)!=0)
                        add(found,who,"HOLDS_MISMATCH","reserved "+reserved.toPlainString()+" but pending payments and verified claim holds total "+holds.toPlainString());
                }
            }
        }
    }

    /** Alarms that started are raised (and, by default, pause the participant); alarms that ended are marked cleared. */
    private void record(Map<String,Alarm> found)throws SQLException{
        try(Connection c=db.getConnection()){
            c.setAutoCommit(true);
            for(var a:found.values())if(!active.containsKey(a.key()))raise(c,a.participant(),a.kind(),a.detail());
            for(var a:active.values())if(!found.containsKey(a.key()))raise(c,a.participant(),"CLEARED",a.kind()+" no longer observed");
        }
        active=new LinkedHashMap<>(found);
    }
    private static void raise(Connection c,String who,String kind,String detail)throws SQLException{
        try(var p=c.prepareStatement("SELECT witness_raise(?,?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,who);p.setString(2,kind);p.setString(3,detail);
            try(var r=p.executeQuery()){r.next();System.err.println("WITNESS "+kind+" "+who+": "+detail+" -> "+r.getString(1));}
        }
    }

    public Checkpoint checkpoint(){
        var hex=HexFormat.of();var shards=new StringBuilder();
        for(int i=1;i<SHARDS;i++)if(sequence[i]>0)shards.append(shards.isEmpty()?"":";").append(i).append(':').append(sequence[i]).append(':').append(hex.formatHex(head[i]));
        return new Checkpoint(sequence[0],hex.formatHex(head[0]),fundingCount,fundingDigest,shards.toString());
    }
    public List<Alarm> active(){return List.copyOf(active.values());}

    private static void add(Map<String,Alarm> found,String who,String kind,String detail){found.putIfAbsent(who+"|"+kind,new Alarm(who,kind,detail));}
    private static byte[] sha256(String value){
        try{return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    static String digest(List<UUID> ids){
        try{
            var d=MessageDigest.getInstance("SHA-256");
            for(UUID id:ids)d.update((id+"\n").getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().formatHex(d.digest());
        }catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
}
