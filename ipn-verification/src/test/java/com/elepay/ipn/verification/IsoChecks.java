package com.elepay.ipn.verification;

import com.elepay.ipn.clearing.CustomerReviewDispatch;
import com.elepay.ipn.clearing.IsoClearingProcessor;
import com.elepay.ipn.clearing.IsoRecallCases;
import com.elepay.ipn.clearing.IsoRequestToPay;
import com.elepay.ipn.clearing.IsoStatusReports;
import com.elepay.ipn.clearing.NativeDispatch;
import com.elepay.ipn.clearing.TransactionIdentity;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.gateway.NativeParticipantApi;
import com.elepay.ipn.gateway.ParticipantAuthenticator;
import com.elepay.ipn.iso.IsoAccountReports;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.ledger.JdbcClearingStore;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneId;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;
import org.postgresql.ds.PGSimpleDataSource;

/** Full schema, real signature admission and database clearing; no test-only ledger. */
public final class IsoChecks {
    private static final String A="BANK-A",B="BANK-B",C="BANK-C";
    private final PGSimpleDataSource admin=Database.dataSource("IPN_OWNER");
    private final TestMandates mandates=new TestMandates(admin);
    private boolean useAuthorityProcess;
    private final PGSimpleDataSource runtime=Database.dataSource("IPN_DB");
    private final IsoProfile profile;
    private final IsoClearingProcessor processor;
    private DebitMandates.Extractor isoMandates;
    /** Each participant's own gateway login (V034): only it can record the debit mandate its signed message instructs.
     *  One authenticator per bank over a small connection pool, as the real gateway runs. Building a new login
     *  lookup and an unpooled TLS connection for every admission was measured inside the capacity drill's latency.
     *  Safe here: this suite never retires a gateway login. */
    private final java.util.concurrent.ConcurrentHashMap<String,ParticipantAuthenticator> gateways=new java.util.concurrent.ConcurrentHashMap<>();
    private ParticipantAuthenticator gatewayFor(String actor)throws Exception{
        var cached=gateways.get(actor);
        if(cached!=null)return cached;
        var config=new com.zaxxer.hikari.HikariConfig();
        config.setDataSource(mandates.gatewayLogin(actor));config.setPoolName("iso-gateway-"+actor);
        config.setMaximumPoolSize(4);config.setMinimumIdle(0);config.setRegisterMbeans(false);
        var built=mandates.gateway(new com.zaxxer.hikari.HikariDataSource(config),isoMandates);
        var raced=gateways.putIfAbsent(actor,built);
        return raced!=null?raced:built;
    }
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);
    private record Keys(String actor,String cert,KeyPair pq,KeyPair ec){}
    private record Payment(UUID id,String msg,String end,String tx,Instant at){}
    private IsoChecks()throws Exception{
        profile=new IsoProfile();isoMandates=DebitMandates.iso20022(profile);processor=new IsoClearingProcessor(runtime,profile);
        mandates.identityAnchor(new com.elepay.ipn.proof.TrustAnchor("scheme-2026",scheme[0].getPublic(),scheme[1].getPublic()));
    }
    public static void main(String[] args)throws Exception{
        var checks=new IsoChecks();
        if(args.length==1&&"production-crash".equals(args[0]))checks.productionCrash();
        else{if(args.length!=0)throw new IllegalArgumentException("unexpected test arguments");checks.run();}
    }

    /** Actual production clearing executable, synthetic bank credentials, isolated TLS-enabled CI database.
     * Deliberately not a live bank, mTLS gateway, HSM, throughput or multi-site test. */
    private void productionCrash()throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.PRODUCTION);
        var a=keys(A,"d".repeat(64));var b=keys(B,"e".repeat(64));ordinaryCustomerFixtures();
        // Prove that the real money boundary overrides unsafe session durability without downgrading remote_apply.
        try(var c=runtime.getConnection();var q=c.createStatement()){
            c.setAutoCommit(false);
            for(String mode:java.util.List.of("off","local","remote_write","remote_apply")){
                q.execute("SET LOCAL synchronous_commit='"+mode+"'");
                q.execute("SELECT gov_assert_open('BANK-A','BANK-B')");
                try(var r=q.executeQuery("SHOW synchronous_commit")){
                    check(r.next()&&r.getString(1).equals(mode.equals("remote_apply")?"remote_apply":"on"),"production durability enforced");
                }
            }
            c.rollback();
        }
        // Direct database-role attacks in the provisioned production network, not the development fixture.
        com.elepay.ipn.ledger.RuntimeIsolation.check(runtime);
        var gateway=mandates.gatewayLogin(A);
        for(String sql:java.util.List.of(
            "UPDATE position_stripes SET available=available+1 WHERE participant='BANK-A'",
            "UPDATE position_accounts SET opening=opening+1 WHERE participant='BANK-A'",
            "UPDATE transfers SET receiver='BANK-C'",
            "UPDATE journal_heads SET seq=seq+1",
            "UPDATE ipn_network_identity SET network_id='other-network'",
            "INSERT INTO funding_instructions(instruction_id,participant,direction,amount,encoded) VALUES(gen_random_uuid(),'BANK-A','FUND',1,'forged')"))
            refusedProduction(runtime,"42501",sql);
        refusedProduction(runtime,"P3501","SELECT * FROM ipn_reserve('BANK-A','BANK-C',gen_random_uuid(),1,repeat('a',64),gen_random_uuid())");
        for(String sql:java.util.List.of(
            "SELECT * FROM gateway_liquidity('BANK-B')",
            "SELECT gateway_certificate_active('BANK-B',repeat('e',64))",
            "SELECT * FROM ipn_reserve('BANK-B','BANK-A',gen_random_uuid(),1,repeat('a',64),gen_random_uuid())"))
            refusedProduction(gateway,"42501",sql);
        check(ledger.reconcile(),"production adversarial denials preserve ledger");
        System.out.println("PASS: production runtime cannot mint or redirect; gateway cannot cross institution boundary");
        useAuthorityProcess=true;
        var authorityDir=java.nio.file.Files.createTempDirectory("ipn-ci-authority-");
        try{
        execute("DO $$ BEGIN CREATE ROLE test_independent_authority LOGIN IN ROLE ipn_authority CONNECTION LIMIT 8 PASSWORD 'disposable-authority-password'; EXCEPTION WHEN duplicate_object THEN NULL; END $$;");
        var password=authorityDir.resolve("password");
        java.nio.file.Files.createFile(password,java.nio.file.attribute.PosixFilePermissions.asFileAttribute(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
        java.nio.file.Files.writeString(password,"disposable-authority-password");
        java.nio.file.Files.write(authorityDir.resolve("pq.der"),scheme[0].getPublic().getEncoded());
        java.nio.file.Files.write(authorityDir.resolve("ec.der"),scheme[1].getPublic().getEncoded());
        var payment=payment();
        UUID req=admit(a,"pacs.008",payment.at(),credit(payment,"10.25"));
        // Kill the actual authority before it commits, then restart and recover the unverified inbox.
        try(var blocker=admin.getConnection()){
            blocker.setAutoCommit(false);
            try(var q=blocker.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){
                q.setString(1,"authority:"+A+":"+req);q.execute();
            }
            Process authority=authorityWorker(authorityDir);
            try{
                await(()->authorityWaiting(),authority,"authority waiting on request lock");
                check(count("SELECT count(*) FROM financial_authorizations WHERE request_id=?",req)==0,"no uncommitted authorization");
            }finally{kill(authority);blocker.rollback();}
        }
        Process authority=authorityWorker(authorityDir);
        try{await(()->count("SELECT count(*) FROM financial_authorizations WHERE request_id=? AND kind='DEBIT'",req)==1,authority,"authority recovery");}
        finally{kill(authority);}
        check(count("SELECT count(*) FROM financial_authorizations WHERE request_id=?",req)==1,"one immutable debit authorization");
        try(var blocker=admin.getConnection()){
            blocker.setAutoCommit(false);
            try(var q=blocker.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){
                q.setString(1,"request:"+A+":"+req);q.execute();
            }
            // Kill the actual service after durable claim and before it can process the instruction.
            Process first=worker(A,"production",freePort());
            try{
                await(()->count("SELECT count(*) FROM native_dispatch_leases WHERE request_id=?",req)==1,first,"durable dispatch lease");
                check(count("SELECT count(*) FROM transfers WHERE id=?",payment.id())==0,"no reservation before request lock");
            }finally{kill(first);blocker.rollback();}
        }
        check(count("SELECT count(*) FROM iso_processing_results WHERE request_id=?",req)==0,"no invented terminal result");
        int port=freePort();
        Process second=worker(A,"production",port);
        try{
            await(()->count("SELECT count(*) FROM iso_processing_results WHERE request_id=? AND status='PDNG'",req)==1,second,"reservation after expired lease");
            check(count("SELECT count(*) FROM transfers WHERE id=? AND state IN ('AWAITING','PENDING_INQUIRY')",payment.id())==1,"hold committed once");
            await(()->metrics(port).contains("ipn_receipt_window_completed{operation=\"pacs.008\"} 1"),second,"durable receipt metric");
        }finally{kill(second);}
        check(ledger.reconcile(),"reconcile after production process death");
        Process wrong=worker(A,"development",freePort());
        try{check(wrong.waitFor(15,java.util.concurrent.TimeUnit.SECONDS)&&wrong.exitValue()!=0,"development worker rejected production database");}
        finally{kill(wrong);}
        int restartPort=freePort();Process restarted=worker(A,"production",restartPort);
        try{
            await(()->metrics(restartPort).contains("ipn_receipt_window_completed{operation=\"pacs.008\"} 1"),restarted,"receipt metric survives process restart");
            // The independently signed receiver instruction settles after sender process restart.
            UUID decision=admit(b,"pacs.002",payment.at(),status(payment,B,"ACSP",null));
            Process authorityRestart=authorityWorker(authorityDir);
            try{await(()->count("SELECT count(*) FROM financial_authorizations WHERE request_id=? AND kind='ACCEPT'",decision)==1,authorityRestart,"receiver authorization after authority restart");}
            finally{kill(authorityRestart);}
            // Crash a production receiver while the decision is blocked inside its database transaction.
            try(var blocker=admin.getConnection()){
                blocker.setAutoCommit(false);
                try(var q=blocker.createStatement()){q.execute("SELECT 1 FROM position_stripes WHERE participant IN ('BANK-A','BANK-B') ORDER BY participant,stripe FOR UPDATE");}
                Process interrupted=worker(B,"production",freePort());
                try{
                    await(()->count("SELECT count(*) FROM native_dispatch_leases WHERE request_id=?",decision)==1,interrupted,"receiver claimed decision");
                    await(()->decisionWaiting(),interrupted,"receiver blocked in decision");
                    check(count("SELECT count(*) FROM journal WHERE transfer=?",payment.id())==0,"no partial journal");
                }finally{kill(interrupted);blocker.rollback();}
            }
            Process receiver=worker(B,"production",freePort());
            try{
                await(()->count("SELECT count(*) FROM iso_processing_results WHERE request_id=? AND status='ACSC'",decision)==1,receiver,"signed receiver settlement");
            }finally{kill(receiver);}
            check(count("SELECT count(*) FROM journal WHERE transfer=?",payment.id())==1,"one journal posting");
            check(ledger.inquiry(A,payment.id()).state()==JdbcClearingStore.State.SETTLED_FINAL,"final payment");
            check(ledger.reconcile(),"production-path crash recovery and reconciliation");
        }finally{kill(restarted);}
        System.out.println("PASS: production authority restart, clearing crash before reserve, after hold and during decision; exactly one settlement");
        productionFinalityTransactionCrash(payment.id());
        productionCapacity(a,b,authorityDir);
        }finally{
            try(var files=java.nio.file.Files.list(authorityDir)){for(var file:files.toList())java.nio.file.Files.deleteIfExists(file);}
            java.nio.file.Files.deleteIfExists(authorityDir);
        }
    }
    /** Actual production database finality privilege and transactional publication test.
     * Synthetic signing in the test harness ONLY; no production signer backend bypass. */
    private void productionFinalityTransactionCrash(UUID transfer)throws Exception{
        var kp=schemeKeys();
        execute("DO $$ BEGIN CREATE ROLE test_crash_finality LOGIN IN ROLE ipn_finality CONNECTION LIMIT 2 PASSWORD 'disposable-finality-crash'; EXCEPTION WHEN duplicate_object THEN NULL; END $$;");
        try(var db=admin.getConnection();var p=db.prepareStatement("INSERT INTO core_finality_keys(key_id,login,ml_dsa,ecdsa,valid_from,valid_until) VALUES('crash-finality','test_crash_finality',?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            p.setBytes(1,kp[0].getPublic().getEncoded());p.setBytes(2,kp[1].getPublic().getEncoded());p.executeUpdate();
        }
        var db=new org.postgresql.ds.PGSimpleDataSource();db.setURL(runtime.getURL());db.setUser("test_crash_finality");db.setPassword("disposable-finality-crash");
        byte[] body,pq,ec;
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            com.elepay.ipn.kernel.WorkerRecovery.check(c);
            int pid;
            try(var q=c.createStatement();var r=q.executeQuery("SELECT pg_backend_pid()")){r.next();pid=r.getInt(1);}
            try(var q=c.createStatement();var r=q.executeQuery("SELECT * FROM finality_candidate('crash-finality')")){
                check(r.next()&&transfer.equals(r.getObject(1,UUID.class)),"committed candidate");body=r.getBytes(2);
            }
            check(com.elepay.ipn.finality.CoreFinality.parse(body).transfer().equals(transfer),"production evidence parses");
            pq=signEvidence("ML-DSA-65",kp[0],body);ec=signEvidence("SHA256withECDSA",kp[1],body);
            try(var p=c.prepareStatement("SELECT finality_publish('crash-finality',?,?,?,?)")){
                p.setObject(1,transfer);p.setBytes(2,body);p.setBytes(3,pq);p.setBytes(4,ec);p.executeQuery().close();
            }
            check(count("SELECT count(*) FROM core_finality_proofs WHERE transfer=?",transfer)==0,"uncommitted proof invisible");
            execute("SELECT pg_terminate_backend("+pid+")");
        }catch(SQLException ended){if(!"57P01".equals(ended.getSQLState())&&!"08006".equals(ended.getSQLState())&&!"08003".equals(ended.getSQLState()))throw ended;returnAfterFinalityCrash(db,transfer,kp);return;}
        returnAfterFinalityCrash(db,transfer,kp);
    }
    private void returnAfterFinalityCrash(javax.sql.DataSource db,UUID transfer,KeyPair[] keys)throws Exception{
        check(count("SELECT count(*) FROM core_finality_proofs WHERE transfer=?",transfer)==0,"crashed publication rolled back");
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            com.elepay.ipn.kernel.WorkerRecovery.check(c);
            byte[] body;
            try(var q=c.createStatement();var r=q.executeQuery("SELECT * FROM finality_candidate('crash-finality')")){
                check(r.next()&&transfer.equals(r.getObject(1,UUID.class)),"candidate recovered");body=r.getBytes(2);
            }
            try(var p=c.prepareStatement("SELECT finality_publish('crash-finality',?,?,?,?)")){
                p.setObject(1,transfer);p.setBytes(2,body);p.setBytes(3,signEvidence("ML-DSA-65",keys[0],body));p.setBytes(4,signEvidence("SHA256withECDSA",keys[1],body));p.executeQuery().close();
            }
            c.commit();
            try(var q=c.createStatement();var r=q.executeQuery("SELECT * FROM finality_candidate('crash-finality')")){check(!r.next(),"published evidence not selected again");}
            c.rollback();
        }
        check(count("SELECT count(*) FROM core_finality_proofs WHERE transfer=?",transfer)==1,"one complete proof");
        check(ledger.reconcile(),"finality recovery leaves ledger unchanged");
        System.out.println("PASS: production finality database role rollback and exact-once publication; synthetic test signatures, not token executable");
    }
    private static void refusedProduction(javax.sql.DataSource source,String state,String sql)throws Exception{
        try(var c=source.getConnection();var q=c.createStatement()){
            try{q.execute(sql);throw new AssertionError("production attack unexpectedly accepted");}
            catch(SQLException denied){check(state.equals(denied.getSQLState()),"expected "+state+", got "+denied.getSQLState());}
        }
    }
    private static byte[] signEvidence(String alg,KeyPair key,byte[] body)throws Exception{
        var signer=Signature.getInstance(alg);signer.initSign(key.getPrivate());signer.update(body);return signer.sign();
    }
    private boolean authorityWaiting()throws SQLException{
        try(var c=admin.getConnection();var q=c.createStatement();var r=q.executeQuery(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='test_independent_authority' AND wait_event_type='Lock' AND query LIKE '%authority_committed%')")){
            r.next();return r.getBoolean(1);
        }
    }
    private boolean decisionWaiting()throws SQLException{
        try(var c=admin.getConnection();var q=c.createStatement();var r=q.executeQuery(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='ipn_app' AND wait_event_type='Lock' AND query LIKE '%ipn_decide%')")){
            r.next();return r.getBoolean(1);
        }
    }
    private Process authorityWorker(java.nio.file.Path dir)throws Exception{
        var pb=new ProcessBuilder(java.nio.file.Path.of(System.getProperty("java.home"),"bin","java").toString(),
            "-cp",System.getenv("IPN_TEST_CLASSPATH"),"com.elepay.ipn.app.Ipn","authority-production");
        pb.environment().keySet().removeIf(k->k.startsWith("IPN_OWNER"));
        var env=pb.environment();
        env.put("IPN_AUTHORITY_DB_URL",System.getenv("IPN_DB_URL")); // preserve the allowlisted URL, not driver-added properties
        env.put("IPN_AUTHORITY_DB_USER","test_independent_authority");
        env.put("IPN_AUTHORITY_DB_PASSWORD_FILE",dir.resolve("password").toString());
        env.put("IPN_AUTHORITY_ANCHOR_KEY_ID","scheme-2026");
        env.put("IPN_AUTHORITY_ANCHOR_PQ",dir.resolve("pq.der").toString());
        env.put("IPN_AUTHORITY_ANCHOR_EC",dir.resolve("ec.der").toString());
        env.put("IPN_AUTHORITY_POLL_MS","25");
        return pb.redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.INHERIT).start();
    }

    /** Closed-loop sustained synthetic workload. Includes signed admission, actual authority, actual clearing,
     * deadline sweep and receiver decision. Client/test harness time is included; TLS gateway and finality are not. */
    private void productionCapacity(Keys a,Keys b,java.nio.file.Path authorityDir)throws Exception{
        int seconds=Integer.parseInt(System.getenv().getOrDefault("IPN_CI_LOAD_SECONDS","60"));
        int concurrency=Integer.parseInt(System.getenv().getOrDefault("IPN_CI_LOAD_CONCURRENCY","4"));
        if(seconds<30||seconds>300||concurrency<2||concurrency>6)throw new IllegalArgumentException("invalid disposable capacity profile");
        int portA=freePort(),portB=freePort();
        Process sender=worker(A,"production",portA),receiver=worker(B,"production",portB),authority=authorityWorker(authorityDir);
        var times=new java.util.concurrent.ConcurrentLinkedQueue<Long>();
        var normalTimes=new java.util.concurrent.ConcurrentLinkedQueue<Long>();
        var overdueTimes=new java.util.concurrent.ConcurrentLinkedQueue<Long>();
        var reserveTimes=new java.util.concurrent.ConcurrentLinkedQueue<Long>();
        var decideTimes=new java.util.concurrent.ConcurrentLinkedQueue<Long>();
        var maxLockAgeMicros=new java.util.concurrent.atomic.AtomicLong();
        var lockAgeSamples=new java.util.concurrent.atomic.AtomicLong();
        var lockAgeMicros=new java.util.concurrent.atomic.AtomicLong();
        var sweepCount=new java.util.concurrent.atomic.AtomicInteger();
        var lockSamples=new java.util.concurrent.atomic.AtomicLong();
        var sampled=new java.util.concurrent.atomic.AtomicInteger();
        var poolSamples=new java.util.concurrent.atomic.AtomicInteger();
        var poolFull=new java.util.concurrent.atomic.AtomicInteger();
        var maxPending=new java.util.concurrent.atomic.AtomicInteger();
        var measuring=new java.util.concurrent.atomic.AtomicBoolean(true);
        try{
            await(()->metrics(portA).contains("ipn_pool_capacity"),sender,"sender pool");
            await(()->metrics(portB).contains("ipn_pool_capacity"),receiver,"receiver pool");
            var start=System.nanoTime();long until=start+java.util.concurrent.TimeUnit.SECONDS.toNanos(seconds);
            Thread sampler=Thread.ofPlatform().daemon().start(()->{
                try(var db=admin.getConnection();var q=db.createStatement()){
                    while(measuring.get()){
                        try(var r=q.executeQuery("SELECT count(*),coalesce(sum(greatest(0,extract(epoch FROM (clock_timestamp()-l.waitstart))*1000000)),0)::bigint,coalesce(max(greatest(0,extract(epoch FROM (clock_timestamp()-l.waitstart))*1000000)),0)::bigint FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE a.datname=current_database() AND a.usename IN ('ipn_app','test_independent_authority') AND NOT l.granted AND l.waitstart IS NOT NULL")){
                            r.next();lockSamples.addAndGet(r.getLong(1));lockAgeSamples.addAndGet(r.getLong(1));
                            lockAgeMicros.addAndGet(r.getLong(2));maxLockAgeMicros.accumulateAndGet(r.getLong(3),Math::max);sampled.incrementAndGet();
                        }
                        for(int port:new int[]{portA,portB}){
                            String m=metrics(port);int active=metricInt(m,"ipn_pool_active"),capacity=metricInt(m,"ipn_pool_capacity"),pending=metricInt(m,"ipn_pool_pending");
                            if(capacity>0){poolSamples.incrementAndGet();if(active>=capacity)poolFull.incrementAndGet();maxPending.accumulateAndGet(pending,Math::max);}
                        }
                        Thread.sleep(250);
                    }
                }catch(InterruptedException stop){Thread.currentThread().interrupt();}
                catch(Exception failure){System.err.println("capacity sampler: "+failure.getClass().getSimpleName());}
            });
            try(var clients=Executors.newFixedThreadPool(concurrency)){
                var jobs=new java.util.ArrayList<java.util.concurrent.Future<?>>();
                for(int i=0;i<concurrency;i++){
                    final int lane=i;
                    jobs.add(clients.submit(()->{
                        while(System.nanoTime()<until){
                            long began=System.nanoTime();
                            var p=payment();String suffix=p.id().toString().replace("-","").substring(0,20);
                            UUID req=admit(a,"pacs.008",p.at(),credit(p,"0.01").replace("TEST1","P"+suffix).replace("TEST2","Q"+suffix));
                            await(()->count("SELECT count(*) FROM iso_processing_results WHERE request_id=? AND status='PDNG'",req)==1,sender,"load reservation");
                            reserveTimes.add(System.nanoTime()-began);
                            if(lane==0){
                                await(()->count("SELECT count(*) FROM transfers WHERE id=? AND state='PENDING_INQUIRY'",p.id())==1,sender,"real overdue sweep");
                                sweepCount.incrementAndGet();
                            }
                            long decisionStarted=System.nanoTime();
                            UUID decision=admit(b,"pacs.002",p.at(),status(p,B,"ACSP",null));
                            await(()->count("SELECT count(*) FROM iso_processing_results WHERE request_id=? AND status='ACSC'",decision)==1,receiver,"load settlement");
                            check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"single posting under load");
                            long completed=System.nanoTime();
                            decideTimes.add(completed-decisionStarted);
                            times.add(completed-began);
                            (lane==0?overdueTimes:normalTimes).add(completed-began);
                        }
                        return null;
                    }));
                }
                for(var job:jobs)job.get(seconds+90,java.util.concurrent.TimeUnit.SECONDS);
            }finally{measuring.set(false);sampler.interrupt();sampler.join();}
            double elapsed=(System.nanoTime()-start)/1e9;
            var sorted=times.stream().sorted().toList();
            check(!normalTimes.isEmpty()&&!overdueTimes.isEmpty()&&times.size()==normalTimes.size()+overdueTimes.size()
                &&reserveTimes.size()==times.size()&&decideTimes.size()==times.size()&&sweepCount.get()==overdueTimes.size()
                &&sampled.get()>0&&poolSamples.get()>0,"capacity evidence incomplete");
            check(ledger.reconcile(),"production workload reconciles");
            System.out.printf(java.util.Locale.ROOT,"PRODUCTION WORKER CAPACITY: clients=%d duration_s=%.2f settled=%d tps=%.2f p99_ms=%.2f overdue_swept=%d avg_lock_waiting_backends=%.3f pool_full_samples=%d/%d max_pool_waiters=%d failures=0 reconcile=OK%n",
                concurrency,elapsed,sorted.size(),sorted.size()/elapsed,sorted.get((int)Math.ceil(sorted.size()*0.99)-1)/1e6,sweepCount.get(),
                lockSamples.get()/(double)sampled.get(),poolFull.get(),poolSamples.get(),maxPending.get());
            System.out.printf(java.util.Locale.ROOT,"PRODUCTION WORKER LATENCY: normal_count=%d normal_p99_ms=%.2f overdue_count=%d overdue_p99_ms=%.2f admission_to_hold_p99_ms=%.2f decision_to_settlement_p99_ms=%.2f%n",
                normalTimes.size(),p99Millis(normalTimes),overdueTimes.size(),p99Millis(overdueTimes),p99Millis(reserveTimes),p99Millis(decideTimes));
            System.out.printf(java.util.Locale.ROOT,"PRODUCTION WORKER LOCKS: samples=%d observed_waits=%d mean_observed_wait_age_ms=%.3f max_observed_wait_age_ms=%.3f%n",
                sampled.get(),lockAgeSamples.get(),lockAgeSamples.get()==0?0:lockAgeMicros.get()/(1000.0*lockAgeSamples.get()),maxLockAgeMicros.get()/1000.0);
        }finally{measuring.set(false);kill(sender);kill(receiver);kill(authority);}
    }
    private static double p99Millis(java.util.Collection<Long> times){
        var sorted=times.stream().sorted().toList();
        if(sorted.isEmpty())throw new IllegalArgumentException("empty latency cohort");
        return sorted.get((int)Math.ceil(sorted.size()*0.99)-1)/1e6;
    }
    private static int metricInt(String text,String name){
        for(String line:text.split("\\n"))if(line.startsWith(name+" "))return Integer.parseInt(line.substring(name.length()+1));
        return -1;
    }
    @FunctionalInterface private interface Condition{boolean ready()throws Exception;}
    private static void await(Condition ready,Process child,String label)throws Exception{
        long end=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(45);
        while(System.nanoTime()<end){
            if(!child.isAlive())throw new AssertionError("worker exited before "+label+" code="+child.exitValue());
            if(ready.ready())return;
            Thread.sleep(25);
        }
        throw new AssertionError("timed out: "+label);
    }
    private static int freePort()throws java.io.IOException{
        try(var socket=new java.net.ServerSocket(0,1,java.net.InetAddress.getByName("127.0.0.1"))){return socket.getLocalPort();}
    }
    private static String metrics(int port){
        try{
            var c=java.net.URI.create("http://127.0.0.1:"+port+"/metrics").toURL().openConnection();
            c.setConnectTimeout(500);c.setReadTimeout(1000);
            try(var stream=c.getInputStream()){return new String(stream.readAllBytes(),StandardCharsets.UTF_8);}
        }catch(java.io.IOException unavailable){return "";}
    }
    private static Process worker(String actor,String mode,int port)throws Exception{
        var pb=new ProcessBuilder(java.nio.file.Path.of(System.getProperty("java.home"),"bin","java").toString(),
            "-cp",System.getenv("IPN_TEST_CLASSPATH"),"com.elepay.ipn.app.Ipn",mode.equals("production")?"clearing-production":"clearing",actor);
        pb.environment().keySet().removeIf(k->k.startsWith("IPN_OWNER"));
        if(mode.equals("development"))pb.environment().remove("IPN_NETWORK_ID"); // test database-side refusal, not only startup refusal
        pb.environment().put("IPN_ENV",mode);pb.environment().put("IPN_HEALTH_PORT",Integer.toString(port));
        pb.environment().put("IPN_HEALTH_BIND","127.0.0.1");pb.environment().put("IPN_POOL_CLEARING","6");
        pb.environment().put("IPN_CLEARING_PRODUCTION_WORKERS","2");
        return pb.redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.INHERIT).start();
    }
    private static void kill(Process child)throws Exception{
        if(child.isAlive())child.destroyForcibly();
        check(child.waitFor(15,java.util.concurrent.TimeUnit.SECONDS),"worker terminated");
    }


    private void run()throws Exception{
        Keys a=keys(A,"d".repeat(64)),b=keys(B,"e".repeat(64)),c=keys(C,"f".repeat(64));
        ordinaryCustomerFixtures();
        allSchemasRejectMalformed();
        nativeNetwork(a,b);
        nativeRisk(a,b);
        bahChecks(a,b);
        rtpChecks(a,b,c);
        Payment p=payment();
        String xml=credit(p,"10.25");
        check(profile.parse("pacs.008",A,p.at(),bytes(xml)) instanceof IsoProfile.Credit,"schema and business validation");
        bad(p,xml.replace("<NbOfTxs>1</NbOfTxs>","<NbOfTxs>2</NbOfTxs>"));
        bad(p,xml.replace("Ccy=\"GHS\"","Ccy=\"USD\""));
        bad(p,xml.replace("10.25","10.251"));
        bad(p,xml.replace("<CtrlSum>10.25</CtrlSum>","<CtrlSum>10.26</CtrlSum>"));
        bad(p,xml.replaceFirst("<IntrBkSttlmDt>[^<]+</IntrBkSttlmDt>",""));
        bad(p,xml.replace("<ChrgBr>", "<IntrBkSttlmDt>"+day(p)+"</IntrBkSttlmDt><ChrgBr>"));
        bad(p,xml.replace("<Dbtr>",agent("InstgAgt",A)+"<Dbtr>"));
        bad(p,xml.replace("<MmbId>BANK-A</MmbId>","<MmbId>BANK-C</MmbId>"));
        bad(p,xml.replace(IsoProfile.CREDIT,"pacs.008.001.09"));
        bad(p,"<!DOCTYPE Document [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>"+xml);
        System.out.println("PASS: full ISO schemas, repository date/agent/count/amount rules and GHS precision");

        UUID req=admit(a,"pacs.008",p.at(),xml);
        expect(processor.process(A,req),"PDNG");
        var reports=new IsoStatusReports(runtime,profile);
        check(new String(reports.report(A,req),StandardCharsets.UTF_8).contains("<TxSts>PDNG</TxSts>"),"pending report");
        expect(processor.process(A,req),"PDNG");
        expect(processor.process(A,admit(a,"pacs.008",p.at(),xml)),"PDNG");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.AWAITING,"reserved");
        try(var identityDb=runtime.getConnection()){
            check(p.id().equals(TransactionIdentity.resolve(identityDb,A,TransactionIdentity.Key.uetr(p.id()))),"native UETR identity");
            check(p.id().equals(TransactionIdentity.resolve(identityDb,B,TransactionIdentity.Key.messageId(A,p.msg()))),"receiver identity correlation");
            check(TransactionIdentity.resolve(identityDb,C,TransactionIdentity.Key.uetr(p.id()))==null,"foreign identity hidden");
        }
        error(processor.process(A,admit(a,"pacs.008",p.at(),xml.replace("10.25","11.25"))),"iso_message_id_conflict");
        Payment duplicate=new Payment(p.id(),shortId(),p.end(),shortId(),p.at());
        error(processor.process(A,admit(a,"pacs.008",p.at(),credit(duplicate,"10.25"))),"iso_uetr_conflict");
        System.out.println("PASS: authenticated credit reservation and duplicate/conflict handling");

        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"ACTC",null))),"PDNG");
        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"ACCP",null))),"PDNG");
        error(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"ACSC",null))),"iso_status_not_allowed");
        error(processor.process(A,admit(a,"pacs.002",p.at(),status(p,A,"ACSP",null))),"transfer_not_found");
        error(processor.process(C,admit(c,"pacs.028",p.at(),inquiry(p,C))),"transfer_not_found");
        error(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"ACSP",null).replace(p.tx(),"WRONG"))),"iso_reference_mismatch");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.AWAITING,"no premature settlement");
        try(var db=admin.getConnection();var st=db.prepareStatement("UPDATE transfers SET deadline=clock_timestamp()-interval '1 second' WHERE id=?")){
            st.setObject(1,p.id());st.executeUpdate();
        }
        ledger.markOverdue(100);
        expect(processor.process(A,admit(a,"pacs.028",p.at(),inquiry(p,A))),"PDNG");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.PENDING_INQUIRY,"hold retained");
        UUID decision=admit(b,"pacs.002",p.at(),status(p,B,"ACSP",null));
        try(var pool=Executors.newFixedThreadPool(4)){
            var jobs=IntStream.range(0,4).mapToObj(i->(Callable<IsoClearingProcessor.Result>)()->processor.process(B,decision)).toList();
            for(var f:pool.invokeAll(jobs))expect(f.get(),"ACSC");
        }
        expect(processor.process(A,admit(a,"pacs.028",p.at(),inquiry(p,A))),"ACSC");
        error(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"RJCT","AC01"))),"decision_conflict");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"exactly one final posting");
        expect(processor.process(A,req),"PDNG");
        expect(processor.process(A,admit(a,"pacs.008",p.at(),xml)),"PDNG");
        expect(processor.process(A,admit(a,"pacs.028",p.at(),inquiry(p,A))),"ACSC");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"original receipt replay after settlement");
        Payment insufficient=payment();
        error(processor.process(A,admit(a,"pacs.008",insufficient.at(),credit(insufficient,"2000.00"))),"insufficient_prefund");
        check(count("SELECT count(*) FROM transfers WHERE id=?",insufficient.id())==0,"actual insufficient prefund rolls back");
        System.out.println("PASS: post-finality original receipt replay, real insufficient prefund");
        byte[] finalReport=reports.report(B,decision);
        check(new String(finalReport,StandardCharsets.UTF_8).contains("<TxSts>ACSC</TxSts>"),"final report");
        check(java.util.Arrays.equals(finalReport,reports.report(B,decision)),"stable report");
        try{reports.report(C,decision);throw new AssertionError("foreign report");}catch(ClearingException e){check("iso_report_not_available".equals(e.code()),e.code());}
        System.out.println("PASS: status authority, provisional acceptance, timeout, late finality and concurrent replay");

        Payment r=payment();
        expect(processor.process(A,admit(a,"pacs.008",r.at(),credit(r,"2.00"))),"PDNG");
        UUID rejection=admit(b,"pacs.002",r.at(),status(r,B,"RJCT","AC01"));
        expect(processor.process(B,rejection),"RJCT");
        String rejectedReport=new String(reports.report(B,rejection),StandardCharsets.UTF_8);
        check(rejectedReport.contains("<TxSts>RJCT</TxSts>")&&rejectedReport.contains("<Cd>AC01</Cd>"),"rejection reason preserved");
        error(processor.process(B,admit(b,"pacs.002",r.at(),status(r,B,"RJCT","AC04"))),"iso_rejection_reason_conflict");
        expect(processor.process(A,admit(a,"pacs.028",r.at(),inquiry(r,A))),"RJCT");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",r.id())==0,"rejected never posted");

        Payment rollback=payment();
        UUID broken=admit(a,"pacs.008",rollback.at(),credit(rollback,"3.00"));
        execute("CREATE FUNCTION fixture_iso_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END; $$");
        execute("CREATE TRIGGER fixture_iso_failure BEFORE INSERT ON iso_processing_results FOR EACH ROW EXECUTE FUNCTION fixture_iso_failure()");
        try{
            try{processor.process(A,broken);throw new AssertionError("expected receipt failure");}
            catch(SQLException e){check("P0001".equals(e.getSQLState()),e.toString());}
            check(count("SELECT count(*) FROM transfers WHERE id=?",rollback.id())==0,"atomic reserve rollback");
        }finally{execute("DROP TRIGGER fixture_iso_failure ON iso_processing_results");execute("DROP FUNCTION fixture_iso_failure()");}
        expect(processor.process(A,broken),"PDNG");
        expect(processor.process(B,admit(b,"pacs.002",rollback.at(),status(rollback,B,"RJCT","AC01"))),"RJCT");
        recalls(a,b,c,p,r,reports);
        returns(a,b,c,p,r,reports);
        var finalCase=new IsoRecallCases(runtime).find(A,p.id());
        String finalResolution=resolutionXml(p,finalCase.cancellationId(),"10.25",B,A,"CNCL");
        UUID resolved=admit(b,"camt.029",p.at(),finalResolution);
        expect(processor.process(B,resolved),"PDNG");
        expect(processor.process(B,resolved),"PDNG");
        check(new IsoRecallCases(runtime).find(A,p.id()).caseOutcome().equals("CNCL"),"full linked return resolves recall");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.SETTLED_FINAL,"recall resolution never changes payment finality");
        error(processor.process(B,admit(b,"camt.029",p.at(),resolutionXml(p,finalCase.cancellationId(),"10.25",B,A,"RJCR"))),"recall_already_resolved");
        try{reports.report(B,resolved);throw new AssertionError("resolution rendered as payment status");}catch(ClearingException e){check("iso_report_not_available".equals(e.code()),e.code());}
        accountReports();
        execute("DELETE FROM customer_risk_policy WHERE participant IN ('BANK-A','BANK-B')");
        customerControls(a,b);
        customerReviewGate(a,b);
        defaultFloodHold(a,b);
        ordinaryCustomerFixtures();
        queuedSecurity(a,b);
        check(ledger.reconcile(),"independent ledger reconciliation");
        System.out.println("PASS: rejected payment, receipt failure rollback and independent reconciliation");
    }
    private void ordinaryCustomerFixtures()throws Exception{
        // Ordinary protocol fixtures deliberately reuse the same synthetic account.
        execute("INSERT INTO customer_risk_policy(participant,large_amount,new_payee_amount,flood_count,flood_amount) VALUES('BANK-A',1000000,1000000,1000,1000000),('BANK-B',1000000,1000000,1000,1000000)");
    }
    private String approvedBody(Payment payment)throws Exception{
        try(var c=admin.getConnection();var p=c.prepareStatement("SELECT payload_hash FROM transfers WHERE id=?")){
            p.setObject(1,payment.id());try(var r=p.executeQuery()){r.next();return payment.id()+"|APPROVE|"+UUID.randomUUID()+"|REGISTERED_CONTACT_CALLBACK|"+Instant.now()+"|"+r.getString(1);}
        }
    }
    private void customerControls(Keys a,Keys b)throws Exception{
        execute("INSERT INTO customer_risk_policy VALUES('BANK-A',20,10,24,5,60,10000),('BANK-B',5000,1000,24,2,600,25)");
        try{
            var p=payment();
            String digital=credit(p,"25.00").replace("TEST2","REVIEW-NEW");
            expect(processor.process(A,admit(a,"pacs.008",p.at(),digital)),"PDNG");
            check(count("SELECT count(*) FROM customer_review_alerts WHERE transfer=? AND recipient='BANK-A' AND reason IN ('LARGE_PAYMENT','NEW_PAYEE_LARGE_PAYMENT')",p.id())==2,"large new payee alerts");
            expect(processor.process(A,admit(a,"pacs.008",p.at(),digital)),"PDNG");
            check(count("SELECT count(*) FROM customer_payment_observations WHERE transfer=?",p.id())==1,"idempotent observation");
            expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"RJCT","AC01"))),"RJCT");
            var repeated=payment();
            String repeat=credit(repeated,"1.00").replace("TEST2","REVIEW-NEW").replace("TEST1","OTHER-PAYER");
            expect(processor.process(A,admit(a,"pacs.008",repeated.at(),repeat)),"PDNG");
            check(count("SELECT count(*) FROM customer_review_alerts WHERE transfer=? AND reason='PAYEE_FLOOD_COUNT'",repeated.id())==2,"same payee across different payer accounts");
            expect(processor.process(B,admit(b,"pacs.002",repeated.at(),status(repeated,B,"RJCT","AC01"))),"RJCT");
            var api=new NativeParticipantApi(runtime);
            check(nativeRead(api,A,"ipn.customer.alerts","0").json().contains("NEW_PAYEE_LARGE_PAYMENT"),"sender alert feed");
            check(!nativeRead(api,C,"ipn.customer.alerts","0").json().contains(p.id().toString()),"unrelated bank no alert");
            var invalid=payment();
            String noProof=credit(invalid,"1.00").replace(customerContext("DIGITAL","UNKNOWN",null,null),customerContext("BRANCH","UNKNOWN",null,null));
            error(processor.process(A,admit(a,"pacs.008",invalid.at(),noProof)),"customer_security_invalid");
            check(count("SELECT count(*) FROM transfers WHERE id=?",invalid.id())==0,"missing branch identity no reservation");
            // Ghana Card at the branch: only an attested identity provider's signed match for this exact payment counts.
            var ivsp=new Ivsp("IVSP-TESTPROV");
            var bare=payment();
            error(processor.process(A,admit(a,"pacs.008",bare.at(),branch(bare,UUID.randomUUID(),bare.at(),null))),"branch_identity_verification_required");
            check(count("SELECT count(*) FROM transfers WHERE id=?",bare.id())==0,"bank's own claim alone no longer enough");
            var stale=payment();UUID staleRef=UUID.randomUUID();
            error(processor.process(A,admit(a,"pacs.008",stale.at(),branch(stale,staleRef,stale.at().minusSeconds(301),ivsp.sign(stale,staleRef,stale.at().minusSeconds(301),"GHA-0001")))),
                "branch_identity_verification_required");
            var moved=payment();var other=payment();UUID movedRef=UUID.randomUUID();
            error(processor.process(A,admit(a,"pacs.008",moved.at(),branch(moved,movedRef,moved.at(),ivsp.sign(other,movedRef,moved.at(),"GHA-0001")))),
                "branch_identity_verification_required");
            var rogue=new Ivsp("IVSP-TESTPROV",true);
            var forged=payment();UUID forgedRef=UUID.randomUUID();
            error(processor.process(A,admit(a,"pacs.008",forged.at(),branch(forged,forgedRef,forged.at(),rogue.sign(forged,forgedRef,forged.at(),"GHA-0001")))),
                "branch_identity_verification_required");
            for(var none:java.util.List.of(stale,moved,forged))check(count("SELECT count(*) FROM transfers WHERE id=?",none.id())==0,"stale, moved and forged verifications reserve nothing");
            // A later invalid debit with the same UETR must neither shadow nor lend identity evidence.
            var exact=payment();UUID exactRef=UUID.randomUUID();
            UUID exactReq=admit(a,"pacs.008",exact.at(),branch(exact,exactRef,exact.at(),ivsp.sign(exact,exactRef,exact.at(),"GHA-0001")));
            admit(a,"pacs.008",exact.at(),branch(exact,exactRef,exact.at(),rogue.sign(exact,exactRef,exact.at(),"GHA-0001")));
            expect(processor.process(A,exactReq),"PDNG");
            check(count("SELECT count(*) FROM customer_payment_observations WHERE source_request=? AND identity_subject IS NOT NULL",exactReq)==1,"exact signed debit supplies identity");
            expect(processor.process(B,admit(b,"pacs.002",exact.at(),status(exact,B,"RJCT","AC01"))),"RJCT");
            var invalidExact=payment();UUID invalidRef=UUID.randomUUID();
            UUID invalidReq=admit(a,"pacs.008",invalidExact.at(),branch(invalidExact,invalidRef,invalidExact.at(),null));
            admit(a,"pacs.008",invalidExact.at(),branch(invalidExact,invalidRef,invalidExact.at(),ivsp.sign(invalidExact,invalidRef,invalidExact.at(),"GHA-0001")));
            error(processor.process(A,invalidReq),"branch_identity_verification_required");
            check(count("SELECT count(*) FROM transfers WHERE id=?",invalidExact.id())==0,"another debit cannot lend identity evidence");

            String payer="HOLDER-RACE";
            var race1=payment();var race2=payment();UUID ref1=UUID.randomUUID(),ref2=UUID.randomUUID();
            UUID req1=admit(a,"pacs.008",race1.at(),branch(race1,ref1,race1.at(),ivsp.sign(race1,ref1,race1.at(),"GHA-0001",payer)).replace("TEST1",payer));
            UUID req2=admit(a,"pacs.008",race2.at(),branch(race2,ref2,race2.at(),ivsp.sign(race2,ref2,race2.at(),"GHA-9999",payer)).replace("TEST1",payer));
            try(var workers=java.util.concurrent.Executors.newFixedThreadPool(2)){
                var start=new java.util.concurrent.CountDownLatch(1);
                var r1=workers.submit(()->{start.await();return processor.process(A,req1);});
                var r2=workers.submit(()->{start.await();return processor.process(A,req2);});start.countDown();
                expect(r1.get(30,java.util.concurrent.TimeUnit.SECONDS),"PDNG");
                expect(r2.get(30,java.util.concurrent.TimeUnit.SECONDS),"PDNG");
            }
            long alerts1=count("SELECT count(*) FROM customer_review_alerts WHERE transfer=? AND reason='BRANCH_IDENTITY_HOLDER_CHANGE'",race1.id());
            long alerts2=count("SELECT count(*) FROM customer_review_alerts WHERE transfer=? AND reason='BRANCH_IDENTITY_HOLDER_CHANGE'",race2.id());
            check(alerts1+alerts2==1,"concurrent conflicting first-holder claim triggers mandatory sender review");
            var held=alerts1==1?race1:race2;
            UUID heldAccept=admit(b,"pacs.002",held.at(),status(held,B,"ACSP",null));
            try{processor.process(B,heldAccept);throw new AssertionError("conflicting holder settled without sender review");}
            catch(SQLException denied){check("P3102".equals(denied.getSQLState()),denied.toString());}
            for(var r:java.util.List.of(race1,race2))expect(processor.process(B,admit(b,"pacs.002",r.at(),status(r,B,"RJCT","AC01"))),"RJCT");
            var branch=payment();UUID proof=UUID.randomUUID();
            expect(processor.process(A,admit(a,"pacs.008",branch.at(),branch(branch,proof,branch.at(),ivsp.sign(branch,proof,branch.at(),"GHA-0001")))),"PDNG");
            check(count("SELECT count(*) FROM customer_payment_observations WHERE transfer=? AND channel='BRANCH' AND identity_provider='IVSP-TESTPROV' AND identity_subject IS NOT NULL",branch.id())==1,"provider-verified holder bound");
            expect(processor.process(B,admit(b,"pacs.002",branch.at(),status(branch,B,"ACSP",null))),"ACSC");
            var same=payment();UUID sameRef=UUID.randomUUID();
            expect(processor.process(A,admit(a,"pacs.008",same.at(),branch(same,sameRef,same.at(),ivsp.sign(same,sameRef,same.at(),"GHA-0001")))),"PDNG");
            check(count("SELECT count(*) FROM customer_review_alerts WHERE transfer=? AND reason='BRANCH_IDENTITY_HOLDER_CHANGE'",same.id())==0,"same card holder: no holder alert");
            expect(processor.process(B,admit(b,"pacs.002",same.at(),status(same,B,"RJCT","AC01"))),"RJCT");
            var impostor=payment();UUID impostorRef=UUID.randomUUID();
            expect(processor.process(A,admit(a,"pacs.008",impostor.at(),branch(impostor,impostorRef,impostor.at(),ivsp.sign(impostor,impostorRef,impostor.at(),"GHA-9999")))),"PDNG");
            check(count("SELECT count(*) FROM customer_review_alerts WHERE transfer=? AND recipient='BANK-A' AND reason='BRANCH_IDENTITY_HOLDER_CHANGE'",impostor.id())==1,"different card holder on the account raises a holder alert");
            check(count("SELECT count(*) FROM customer_review_requirements WHERE transfer=? AND recipient='BANK-A'",impostor.id())==1,"and holds it for the sending bank's mandatory review");
            check(!nativeRead(new NativeParticipantApi(runtime),B,"ipn.customer.alerts","0").json().contains(impostor.id()+"\",\"reason\":\"BRANCH_IDENTITY_HOLDER_CHANGE"),"receiving bank does not see the holder alert");
            expect(processor.process(B,admit(b,"pacs.002",impostor.at(),status(impostor,B,"RJCT","AC01"))),"RJCT");
            var reused=payment();
            error(processor.process(A,admit(a,"pacs.008",reused.at(),branch(reused,proof,reused.at(),ivsp.sign(reused,proof,reused.at(),"GHA-0001")))),"branch_identity_verification_required");
            check(count("SELECT count(*) FROM transfers WHERE id=?",reused.id())==0,"verification replay no reserve");
            check(ledger.reconcile(),"customer controls zero drift");
        }finally{execute("DELETE FROM customer_risk_policy WHERE participant IN ('BANK-A','BANK-B')");}
        System.out.println("PASS: large and new payee alerts, account-level flood, idempotency, scoped alerts and zero drift");
        System.out.println("PASS: Ghana Card branch payments need an attested provider's signed match for that exact payment; stale, moved, forged and replayed verifications refused; a different card holder on a known account is held for sending-bank review");
    }
    private void customerReviewGate(Keys a,Keys b)throws Exception{
        var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
        var review=new Keys(A,a.cert(),KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
        try(var c=admin.getConnection();var p=c.prepareStatement("""
            INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until)
            VALUES('BANK-A','review-test',?,?,now()-interval '1 hour',now()+interval '1 hour')
            """)){
            p.setBytes(1,review.pq().getPublic().getEncoded());p.setBytes(2,review.ec().getPublic().getEncoded());p.executeUpdate();
        }
        var receivingReview=new Keys(B,b.cert(),KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
        try(var c=admin.getConnection();var p=c.prepareStatement("""
            INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until)
            VALUES('BANK-B','review-test',?,?,now()-interval '1 hour',now()+interval '1 hour')
            """)){
            p.setBytes(1,receivingReview.pq().getPublic().getEncoded());p.setBytes(2,receivingReview.ec().getPublic().getEncoded());p.executeUpdate();
        }
        execute("INSERT INTO customer_review_authorities VALUES('BANK-A','review-test'),('BANK-B','review-test')");
        execute("INSERT INTO customer_risk_policy VALUES('BANK-B',5000,1000,24,5,60,20,true)");
        execute("INSERT INTO customer_risk_policy VALUES('BANK-A',20,10,24,5,60,10000,true)");
        try{
            var payment=payment();String xml=credit(payment,"25.00").replace("TEST2","HOLD-REVIEW");
            UUID source=admit(a,"pacs.008",payment.at(),xml);
            String digest;
            try(var c=admin.getConnection();var p=c.prepareStatement("SELECT body FROM ingress_inbox WHERE participant=? AND request_id=?")){
                p.setString(1,A);p.setObject(2,source);try(var r=p.executeQuery()){r.next();digest=IsoProfile.digest(r.getBytes(1));}
            }
            // Bypass the Java processor and call the money procedure directly. The database still
            // runs risk checks and refuses settlement without receiver evidence and sender review.
            try(var c=runtime.getConnection()){
                c.setAutoCommit(false);
                try(var p=c.prepareStatement("SELECT * FROM ipn_reserve(?,?,?,?,?,?)")){
                    p.setString(1,A);p.setString(2,B);p.setObject(3,payment.id());p.setBigDecimal(4,new java.math.BigDecimal("25.00"));
                    p.setString(5,digest);p.setObject(6,source);try(var r=p.executeQuery()){check(r.next(),"direct authorized reserve");}
                }
                try(var p=c.prepareStatement("SELECT count(*) FROM gateway_customer_alerts('BANK-A',0) WHERE transfer=? AND review_state='PENDING'")){
                    p.setObject(1,payment.id());try(var r=p.executeQuery()){r.next();check(r.getInt(1)>=2,"direct money call cannot skip fraud hold");}
                }
                c.rollback();
            }
            expect(processor.process(A,source),"PDNG");
            check(count("SELECT count(*) FROM customer_review_requirements WHERE transfer=? AND recipient='BANK-A'",payment.id())==1,"one sender mandatory review");
            check(count("SELECT count(*) FROM customer_review_requirements WHERE transfer=? AND recipient='BANK-B'",payment.id())==0,"receiver has no review authority");
            check(nativeRead(new NativeParticipantApi(runtime),B,"ipn.customer.alerts","0").json().contains("ADVISORY"),"receiver alert advisory");
            UUID acceptance=admit(b,"pacs.002",payment.at(),status(payment,B,"ACSP",null));
            try{processor.process(B,acceptance);throw new AssertionError("settled before review");}
            catch(SQLException denied){check("P3102".equals(denied.getSQLState()),denied.toString());}
            check(count("SELECT count(*) FROM journal WHERE transfer=?",payment.id())==0,"no premature journal");
            check(ledger.inquiry(A,payment.id()).state()==JdbcClearingStore.State.AWAITING,"reservation retained");
            String body=approvedBody(payment);
            try{reviewAdmit(a,"iso-test","ipn.customer.review",body);throw new AssertionError("payment key approved review");}
            catch(SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
            try{reviewAdmit(review,"review-test","ipn.liquidity","0");throw new AssertionError("review key used as normal key");}
            catch(SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
            var worker=new CustomerReviewDispatch(runtime);
            UUID foreign=reviewAdmit(receivingReview,"review-test","ipn.customer.review",body);
            check(worker.runOnce(B),"recipient review attempt inspected");
            check(nativeRead(new NativeParticipantApi(runtime),B,"ipn.customer.review.status",foreign.toString()).json().contains("DENIED"),"receiving bank cannot approve");
            check(count("SELECT count(*) FROM journal WHERE transfer=?",payment.id())==0,"recipient approval cannot settle");
            UUID missing=reviewAdmit(review,"review-test","ipn.customer.review",payment.id()+"|APPROVE|"+UUID.randomUUID());
            check(worker.runOnce(A),"missing verification inspected");
            check(nativeRead(new NativeParticipantApi(runtime),A,"ipn.customer.review.status",missing.toString()).json().contains("DENIED"),"no customer evidence denied");
            UUID wrong=reviewAdmit(review,"review-test","ipn.customer.review",body.substring(0,body.length()-64)+"0".repeat(64));
            check(worker.runOnce(A),"wrong digest inspected");
            check(nativeRead(new NativeParticipantApi(runtime),A,"ipn.customer.review.status",wrong.toString()).json().contains("DENIED"),"wrong payment digest denied");
            UUID req=reviewAdmit(review,"review-test","ipn.customer.review",body);
            check(worker.runOnce(A),"review worker");
            check(!worker.runOnce(A),"review processed once");
            check(nativeRead(new NativeParticipantApi(runtime),A,"ipn.customer.review.status",req.toString()).json().contains("ACCEPTED"),"own review status");
            check(nativeRead(new NativeParticipantApi(runtime),B,"ipn.customer.review.status",req.toString()).status()==404,"foreign review status hidden");
            expect(processor.process(B,acceptance),"ACSC");
            check(count("SELECT count(*) FROM journal WHERE transfer=?",payment.id())==1,"settlement after review");
            var deny=payment();expect(processor.process(A,admit(a,"pacs.008",deny.at(),credit(deny,"25.00").replace("TEST2","HOLD-DENIED"))),"PDNG");
            UUID deniedReq=reviewAdmit(review,"review-test","ipn.customer.review",deny.id()+"|DENY|"+UUID.randomUUID());
            check(worker.runOnce(A),"deny worker");
            check(nativeRead(new NativeParticipantApi(runtime),A,"ipn.customer.review.status",deniedReq.toString()).json().contains("ACCEPTED"),"deny decision recorded");
            UUID settle=admit(b,"pacs.002",deny.at(),status(deny,B,"ACSP",null));
            try{processor.process(B,settle);throw new AssertionError("denied review settled");}
            catch(SQLException rejected){check("P3102".equals(rejected.getSQLState()),rejected.toString());}
            check(count("SELECT count(*) FROM journal WHERE transfer=?",deny.id())==0,"denial cannot post");
            expect(processor.process(B,admit(b,"pacs.002",deny.at(),status(deny,B,"RJCT","AC01"))),"RJCT");
            check(ledger.reconcile(),"mandatory review preserves ledger");
        }finally{execute("DELETE FROM customer_risk_policy WHERE participant IN ('BANK-A','BANK-B')");}
        System.out.println("PASS: mandatory sender bank review hold, separate review-key authority, independent signed decision, no premature settlement, denied review and zero drift");
    }
    private void defaultFloodHold(Keys a,Keys b)throws Exception{
        Payment last=null;
        for(int i=0;i<5;i++){
            last=payment();
            expect(processor.process(A,admit(a,"pacs.008",last.at(),credit(last,"1.00").replace("TEST2","DEFAULT-FLOOD").replace("TEST1","PAYER-"+i))),"PDNG");
            if(i<4)expect(processor.process(B,admit(b,"pacs.002",last.at(),status(last,B,"RJCT","AC01"))),"RJCT");
        }
        if(last==null)throw new AssertionError("missing flood fixture");
        check(count("SELECT count(*) FROM customer_review_requirements WHERE transfer=? AND recipient='BANK-A'",last.id())==1,"default flood requires sender review");
        UUID acceptance=admit(b,"pacs.002",last.at(),status(last,B,"ACSP",null));
        try{processor.process(B,acceptance);throw new AssertionError("default fraud alert settled");}
        catch(SQLException denied){check("P3102".equals(denied.getSQLState()),denied.toString());}
        expect(processor.process(B,admit(b,"pacs.002",last.at(),status(last,B,"RJCT","AC01"))),"RJCT");
        check(ledger.reconcile(),"default fraud hold reconciles");
        System.out.println("PASS: default mandatory fraud hold without participant policy");
    }
    private UUID reviewAdmit(Keys key,String kid,String operation,String body)throws Exception{
        var m=new HybridVerifier.Message(key.actor(),kid,operation,UUID.randomUUID(),Instant.now(),bytes(body));
        check(gatewayFor(key.actor()).authenticateTrustedFingerprint(key.actor(),key.cert(),m,sign("ML-DSA-65",key.pq(),m),sign("SHA256withECDSA",key.ec(),m)),"review admission");
        if("ipn.customer.review".equals(operation))mandates.verify(key.actor(),m.requestId());
        return m.requestId();
    }
    private void queuedSecurity(Keys a,Keys b)throws Exception{
        var p=payment();
        expect(processor.process(A,admit(a,"pacs.008",p.at(),credit(p,"1.00"))),"PDNG");
        UUID queued=admit(b,"pacs.002",p.at(),status(p,B,"ACSP",null));
        execute("UPDATE participants SET status='QUARANTINED' WHERE id='BANK-A'");
        try{
            try{processor.process(B,queued);throw new AssertionError("quarantined sender settled");}
            catch(SQLException e){check("P1901".equals(e.getSQLState()),e.toString());}
            check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==0,"quarantine no posting");
            check(ledger.inquiry(B,p.id()).state()==JdbcClearingStore.State.AWAITING,"quarantine retains reserve");
        }finally{execute("UPDATE participants SET status='ACTIVE' WHERE id='BANK-A'");}
        expect(processor.process(B,queued),"ACSC");
        // A malicious database writer cannot manufacture a valid signed payment.
        var forged=payment();UUID forgedReq=admit(a,"pacs.008",forged.at(),credit(forged,"1.00"));
        // Disposable owner simulates stored evidence corruption, not a runtime operation.
        execute("ALTER TABLE ingress_inbox DISABLE TRIGGER no_ingress_mutation");execute("ALTER TABLE ingress_inbox DISABLE TRIGGER ingress_erase_only");
        try{execute("UPDATE ingress_inbox SET pq_signature=decode(repeat('00',3309),'hex') WHERE request_id='"+forgedReq+"'");}
        finally{execute("ALTER TABLE ingress_inbox ENABLE TRIGGER no_ingress_mutation");execute("ALTER TABLE ingress_inbox ENABLE TRIGGER ingress_erase_only");}
        error(processor.process(A,forgedReq),"admission_credential_invalid");
        check(count("SELECT count(*) FROM transfers WHERE id=?",forged.id())==0,"invalid signature no reserve");
        var rev=payment();UUID revReq=admit(a,"pacs.008",rev.at(),credit(rev,"1.00"));
        execute("UPDATE participant_signing_keys SET revoked_at=clock_timestamp() WHERE participant='BANK-A' AND key_id='iso-test'");
        error(processor.process(A,revReq),"admission_credential_invalid");
        check(count("SELECT count(*) FROM transfers WHERE id=?",rev.id())==0,"revoked queued key no reserve");
        check(ledger.reconcile(),"security tests leave ledger clean");
        System.out.println("PASS: queued signatures reverified, revoked key denied, quarantine retains funds, valid recovery posts once");
    }
    private void nativeRisk(Keys a,Keys b)throws Exception{
        execute("INSERT INTO native_velocity_policy VALUES('BANK-A',1)");
        try{
            execute("INSERT INTO native_velocity_usage VALUES('BANK-A',floor(extract(epoch FROM clock_timestamp())/60)::bigint,1),('BANK-A',floor(extract(epoch FROM clock_timestamp())/60)::bigint+1,1)");
            var p=payment();UUID request=admit(a,"pacs.008",p.at(),credit(p,"1.00"));
            error(processor.process(A,request),"velocity_limit");
            check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"velocity rejects before reservation");
            check(ledger.reconcile(),"risk rejection has zero drift");
        }finally{execute("DELETE FROM native_velocity_policy WHERE participant='BANK-A'");}
        var p=payment();
        expect(processor.process(A,admit(a,"pacs.008",p.at(),credit(p,"1.00"))),"PDNG");
        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"RJCT","AC01"))),"RJCT");
        execute("INSERT INTO native_liquidity_threshold VALUES('BANK-A',100000)");
        try{check(nativeRead(new NativeParticipantApi(runtime),A,"ipn.liquidity","0").json().contains("\"lowLiquidity\":true"),"liquidity threshold");}
        finally{execute("DELETE FROM native_liquidity_threshold WHERE participant='BANK-A'");}
        System.out.println("PASS: velocity control atomic rollback and own liquidity threshold");
    }
    private void nativeNetwork(Keys a,Keys b)throws Exception{
        var dispatch=new NativeDispatch(runtime,profile);
        var api=new NativeParticipantApi(runtime);
        for(String actor:java.util.List.of(A,B)){
            for(int i=0;i<100&&dispatch.runOnce(actor);i++){/* drain earlier test admissions */}
        }
        Payment p=payment();
        String xml=credit(p,"1.00");
        UUID req=admit(a,"pacs.008",p.at(),xml);
        check(nativeRead(api,A,"ipn.status",req.toString()).status()==202,"admitted not processed");
        check(nativeRead(api,B,"ipn.status",req.toString()).status()==404,"foreign receipt");
        // Simulate worker death after durable claim. A new worker must recover the same request.
        try(var c=runtime.getConnection();var s=c.prepareStatement("SELECT claim_native_dispatch(?)")){
            s.setString(1,A);try(var r=s.executeQuery()){r.next();check(req.equals(r.getObject(1,UUID.class)),"durable claim");}
        }
        check(!dispatch.runOnce(A),"active lease prevents repeat claim");
        try(var c=admin.getConnection();var s=c.prepareStatement("UPDATE native_dispatch_leases SET next_attempt=clock_timestamp()-interval '1 second' WHERE participant=? AND request_id=?")){
            s.setString(1,A);s.setObject(2,req);check(s.executeUpdate()==1,"expire crashed lease");
        }
        check(new NativeDispatch(runtime,profile).runOnce(A),"restart recovers request");
        check(nativeRead(api,A,"ipn.status",req.toString()).json().contains("\"status\":\"PDNG\""),"reserved receipt");
        check(nativeRead(api,C,"ipn.delivery",p.id().toString()).status()==404,"foreign delivery");
        check(nativeRead(api,A,"ipn.delivery",p.id().toString()).status()==404,"sender cannot pull receiver delivery");
        var delivery=nativeRead(api,B,"ipn.delivery",p.id().toString());
        check(delivery.status()==200&&delivery.json().contains("envelopeBase64"),"receiver gets original payment envelope");
        check(delivery.equals(nativeRead(api,B,"ipn.delivery",p.id().toString())),"stable redelivery");
        check(nativeRead(api,B,"ipn.events","0").json().contains(p.id().toString()),"receiver event");
        check(nativeRead(api,C,"ipn.events","0").json().indexOf(p.id().toString())<0,"foreign event isolation");
        check(nativeRead(api,A,"ipn.directory",B).json().contains("\"available\":true"),"directory available");
        UUID decision=admit(b,"pacs.002",p.at(),status(p,B,"ACSP",null));
        check(dispatch.runOnce(B),"receiver decision dispatched");
        check(nativeRead(api,B,"ipn.status",decision.toString()).json().contains("\"status\":\"ACSC\""),"final receipt");
        check(nativeRead(api,B,"ipn.delivery",p.id().toString()).status()==404,"no new delivery after finality");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"single posting");
        check(!dispatch.runOnce(A)&&!dispatch.runOnce(B),"completed requests not reclaimed");
        check(ledger.reconcile(),"native interoperability reconciliation");
        System.out.println("PASS: native dispatch crash recovery, directory, scoped pull delivery, finality and zero drift");
        // A message that keeps failing gets a final answer instead of being retried forever.
        Payment stuck=payment();
        UUID stuckReq=admit(a,"pacs.008",stuck.at(),credit(stuck,"1.00"));
        execute("UPDATE ipn_settings SET value=1 WHERE key='dispatch_max_attempts'");
        try(var holder=admin.getConnection()){
            holder.setAutoCommit(false);
            try(var lock=holder.createStatement()){lock.execute("SELECT 1 FROM position_stripes WHERE participant='BANK-A' FOR UPDATE");}
            check(dispatch.runOnce(A),"stuck message claimed");
            holder.rollback();
        }finally{execute("UPDATE ipn_settings SET value=20 WHERE key='dispatch_max_attempts'");}
        check(nativeRead(api,A,"ipn.status",stuckReq.toString()).json().contains("processing_failed"),"bank gets a final processing_failed answer");
        check(count("SELECT count(*) FROM transfers WHERE id=?",stuck.id())==0,"nothing reserved for the failed message");
        check(!dispatch.runOnce(A),"failed message is not claimed again");
        System.out.println("PASS: a message that keeps failing gets a final processing_failed answer after dispatch_max_attempts, with nothing reserved");
    }
    private static NativeParticipantApi.Reply nativeRead(NativeParticipantApi api,String actor,String op,String value)throws Exception{
        // Internal test seam; real mTLS and signed HTTP exercised in IngressChecks.
        return api.respond(new HybridVerifier.Message(actor,"test",op,UUID.randomUUID(),Instant.now(),bytes(value)));
    }
    private void allSchemasRejectMalformed()throws Exception{
        for(String version:java.util.List.of(IsoProfile.CREDIT,IsoProfile.STATUS,IsoProfile.INQUIRY,IsoProfile.RETURN,
                IsoProfile.CANCELLATION,IsoProfile.RESOLUTION,IsoProfile.RTP,IsoProfile.RTP_STATUS,
                IsoEnvelope.HEADER,IsoAccountReports.REPORT,IsoAccountReports.STATEMENT)){
            for(byte[] bad:new byte[][]{
                bytes("<!DOCTYPE Document [<!ENTITY ext SYSTEM 'file:///etc/passwd'>]><Document>&ext;</Document>"),
                bytes("<Document xmlns='urn:iso:std:iso:20022:tech:xsd:"+version+"'/>"),
                new byte[]{(byte)0xff,(byte)0xff},new byte[65537]}){
                try{profile.validate(version,bad);throw new AssertionError("invalid XML accepted "+version);}
                catch(org.xml.sax.SAXException expected){/* rejected */}
            }
        }
        System.out.println("PASS: all eleven pinned XML schemas reject XXE, invalid structures, malformed bytes and oversized documents");
    }
    private void rtpChecks(Keys a,Keys b,Keys c)throws Exception{
        var view=new IsoRequestToPay(runtime);
        Payment p=payment();
        String info=shortId(), requestMsg=shortId();
        String request=rtpXml(p,requestMsg,info,"8.50",p.at(),p.at().plusSeconds(600));
        UUID requestId=admit(b,"pain.013",p.at(),request);
        expect(processor.process(B,requestId),"PDNG");
        expect(processor.process(B,admit(b,"pain.013",p.at(),request)),"PDNG");
        check(view.find(A,p.id()).state().equals("PENDING"),"request pending");
        check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"request cannot reserve");
        try{view.find(C,p.id());throw new AssertionError("foreign request");}catch(ClearingException e){check("rtp_not_found".equals(e.code()),e.code());}
        try{new IsoStatusReports(runtime,profile).report(B,requestId);throw new AssertionError("request emitted as payment status");}
        catch(ClearingException e){check("iso_report_not_available".equals(e.code()),e.code());}
        error(processor.process(B,admit(b,"pain.013",p.at(),request.replace("8.50","8.51"))),"iso_message_id_conflict");
        error(processor.process(A,admit(a,"pacs.008",p.at(),credit(p,"8.50"))),"rtp_not_accepted");
        try{mandates.reserve(ledger,A,B,p.id(),"8.50");throw new AssertionError("unlinked direct reserve");}
        catch(SQLException e){check("23514".equals(e.getSQLState()),e.toString());}
        check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"unlinked reserve rolled back");
        error(processor.process(C,admit(c,"pain.014",p.at(),rtpDecision(p,requestMsg,info,C,B,"ACCP"))),"rtp_not_found");
        error(processor.process(A,admit(a,"pain.014",p.at(),rtpDecision(p,requestMsg,shortId(),A,B,"ACCP"))),"iso_reference_mismatch");
        error(processor.process(A,admit(a,"pain.014",p.at(),rtpDecision(p,requestMsg,info,A,B,"ACSC"))),"rtp_status_not_allowed");
        expect(processor.process(A,admit(a,"pain.014",p.at(),rtpDecision(p,requestMsg,info,A,B,"PDNG"))),"PDNG");
        check(view.find(B,p.id()).state().equals("PENDING"),"provisional status not authorization");
        String accept=rtpDecision(p,requestMsg,info,A,B,"ACCP");
        UUID acceptId=admit(a,"pain.014",p.at(),accept);
        expect(processor.process(A,acceptId),"PDNG");
        expect(processor.process(A,admit(a,"pain.014",p.at(),accept)),"PDNG");
        check(view.find(B,p.id()).state().equals("ACCEPTED"),"payer accepted");
        check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"acceptance cannot reserve");
        error(processor.process(A,admit(a,"pain.014",p.at(),rtpDecision(p,requestMsg,info,A,B,"RJCT"))),"rtp_already_decided");
        Payment wrong=new Payment(p.id(),shortId(),p.end(),shortId(),p.at());
        error(processor.process(A,admit(a,"pacs.008",p.at(),credit(wrong,"8.51"))),"rtp_payment_mismatch");
        wrong=new Payment(p.id(),shortId(),p.end(),shortId(),p.at());
        error(processor.process(A,admit(a,"pacs.008",p.at(),credit(wrong,"8.50").replace("TEST2","OTHER"))),"rtp_payment_mismatch");
        Payment pay=new Payment(p.id(),shortId(),p.end(),shortId(),p.at());
        String payment=credit(pay,"8.50");
        UUID q1=admit(a,"pacs.008",p.at(),payment),q2=admit(a,"pacs.008",p.at(),payment);
        try(var pool=Executors.newFixedThreadPool(2)){
            var x=pool.submit(()->processor.process(A,q1));var y=pool.submit(()->processor.process(A,q2));
            expect(x.get(),"PDNG");expect(y.get(),"PDNG");
        }
        check(view.find(A,p.id()).state().equals("PAYMENT_PENDING"),"linked payment reserved");
        check(count("SELECT count(*) FROM iso_rtp_payment_links WHERE uetr=?",p.id())==1,"exactly one link");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==0,"no premature posting");
        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(pay,B,"ACSP",null))),"ACSC");
        check(view.find(B,p.id()).state().equals("PAID"),"settlement evidence only");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"one posting");

        Payment refused=payment();String ri=shortId(),rm=shortId();
        expect(processor.process(B,admit(b,"pain.013",refused.at(),rtpXml(refused,rm,ri,"1.00",refused.at(),refused.at().plusSeconds(600)))),"PDNG");
        expect(processor.process(A,admit(a,"pain.014",refused.at(),rtpDecision(refused,rm,ri,A,B,"RJCT"))),"PDNG");
        check(view.find(B,refused.id()).state().equals("DECLINED"),"decline recorded");
        error(processor.process(A,admit(a,"pacs.008",refused.at(),credit(refused,"1.00"))),"rtp_not_accepted");
        Payment expired=new Payment(UUID.randomUUID(),shortId(),shortId(),shortId(),Instant.now().minusSeconds(60));
        error(processor.process(B,admit(b,"pain.013",expired.at(),rtpXml(expired,shortId(),shortId(),"1.00",expired.at(),expired.at().plusSeconds(30)))),"rtp_expired");
        Payment future=payment();String fi=shortId(),fm=shortId();
        expect(processor.process(B,admit(b,"pain.013",future.at(),rtpXml(future,fm,fi,"1.00",future.at().plusSeconds(120),future.at().plusSeconds(600)))),"PDNG");
        expect(processor.process(A,admit(a,"pain.014",future.at(),rtpDecision(future,fm,fi,A,B,"ACCP"))),"PDNG");
        error(processor.process(A,admit(a,"pacs.008",future.at(),credit(future,"1.00"))),"rtp_not_due");
        check(ledger.reconcile(),"RTP linked reconciliation");
        System.out.println("PASS: pain.013/014 payer authorization, expiry, exact account/amount linkage, concurrency and financial finality");
    }
    private static String rtpXml(Payment p,String msg,String info,String amount,Instant execution,Instant expiry){
        String g="<GrpHdr><MsgId>"+msg+"</MsgId><CreDtTm>"+p.at()+"</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum><InitgPty><Nm>"+B+"</Nm></InitgPty></GrpHdr>";
        String pi="<PmtInf><PmtInfId>"+info+"</PmtInfId><PmtMtd>TRF</PmtMtd><ReqdExctnDt><DtTm>"+execution+"</DtTm></ReqdExctnDt><XpryDt><DtTm>"+expiry+"</DtTm></XpryDt><Dbtr><Nm>Test Sender</Nm></Dbtr><DbtrAcct><Id><Othr><Id>TEST1</Id></Othr></Id></DbtrAcct>"+agent("DbtrAgt",A);
        String tx="<CdtTrfTx><PmtId><EndToEndId>"+p.end()+"</EndToEndId><UETR>"+p.id()+"</UETR></PmtId><Amt><InstdAmt Ccy=\"GHS\">"+amount+"</InstdAmt></Amt><ChrgBr>SLEV</ChrgBr>"+agent("CdtrAgt",B)+"<Cdtr><Nm>Test Receiver</Nm></Cdtr><CdtrAcct><Id><Othr><Id>TEST2</Id></Othr></Id></CdtrAcct></CdtTrfTx></PmtInf>";
        return doc(IsoProfile.RTP,"CdtrPmtActvtnReq",g+pi+tx);
    }
    private static String rtpDecision(Payment p,String msg,String info,String from,String to,String code){
        String g="<GrpHdr><MsgId>"+shortId()+"</MsgId><CreDtTm>"+Instant.now()+"</CreDtTm><InitgPty><Nm>"+from+"</Nm></InitgPty>"+agent("DbtrAgt",from)+agent("CdtrAgt",to)+"</GrpHdr>";
        String original="<OrgnlGrpInfAndSts><OrgnlMsgId>"+msg+"</OrgnlMsgId><OrgnlMsgNmId>"+IsoProfile.RTP+"</OrgnlMsgNmId></OrgnlGrpInfAndSts>";
        String tx="<OrgnlPmtInfAndSts><OrgnlPmtInfId>"+info+"</OrgnlPmtInfId><TxInfAndSts><OrgnlEndToEndId>"+p.end()+"</OrgnlEndToEndId><OrgnlUETR>"+p.id()+"</OrgnlUETR><TxSts>"+code+"</TxSts>"+("RJCT".equals(code)?"<StsRsnInf><Rsn><Cd>MS03</Cd></Rsn></StsRsnInf>":"")+"</TxInfAndSts></OrgnlPmtInfAndSts>";
        return doc(IsoProfile.RTP_STATUS,"CdtrPmtActvtnReqStsRpt",g+original+tx);
    }
    private void bahChecks(Keys a,Keys b)throws Exception{
        Payment p=payment();String doc=credit(p,"1.00");
        byte[] h=IsoEnvelope.header(A,B,IsoProfile.CREDIT,p.msg(),p.at());
        byte[] raw=IsoEnvelope.pack(h,bytes(doc));
        var framing=new IsoEnvelope(profile);
        check(framing.verify("pacs.008",A,p.at(),raw) instanceof IsoProfile.Credit,"valid signed BAH binding");
        error(processor.process(A,admitRaw(a,"pacs.008",bytes(doc))),"bah_invalid");
        byte[] wrongSender=IsoEnvelope.header(C,B,IsoProfile.CREDIT,p.msg(),p.at());
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(wrongSender,bytes(doc)))),"bah_sender_mismatch");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,C,IsoProfile.CREDIT,p.msg(),p.at()),bytes(doc)))),"bah_recipient_mismatch");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.STATUS,p.msg(),p.at()),bytes(doc)))),"bah_version_mismatch");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.CREDIT,shortId(),p.at()),bytes(doc)))),"bah_message_id_mismatch");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.CREDIT,p.msg(),p.at().minusSeconds(600)),bytes(doc)))),"bah_timestamp");
        String head=new String(h,StandardCharsets.UTF_8);
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(bytes(head.replace("</AppHdr>","<PssblDplct>true</PssblDplct></AppHdr>")),bytes(doc)))),"bah_invalid");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(bytes("<!DOCTYPE AppHdr [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>"+head),bytes(doc)))),"bah_invalid");
        byte[] trailing=java.util.Arrays.copyOf(raw,raw.length+1);
        error(processor.process(A,admitRaw(a,"pacs.008",trailing)),"bah_invalid");
        byte[] overflow=raw.clone();java.nio.ByteBuffer.wrap(overflow).putInt(8,Integer.MAX_VALUE);
        error(processor.process(A,admitRaw(a,"pacs.008",overflow)),"bah_invalid");
        check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"no invalid header moved funds");
        var signed=new HybridVerifier.Message(A,"iso-test","pacs.008",UUID.randomUUID(),Instant.now(),raw);
        byte[] pq=sign("ML-DSA-65",a.pq(),signed),ec=sign("SHA256withECDSA",a.ec(),signed);
        var mutated=new HybridVerifier.Message(A,"iso-test","pacs.008",signed.requestId(),signed.timestamp(),
            IsoEnvelope.pack(IsoEnvelope.header(A,C,IsoProfile.CREDIT,p.msg(),p.at()),bytes(doc)));
        check(!gatewayFor(A).authenticateTrustedFingerprint(A,a.cert(),mutated,pq,ec),"header tamper invalidates both-body signature binding");
        check(gatewayFor(A).authenticateTrustedFingerprint(A,a.cert(),signed,pq,ec),"original signed pair admitted");
        mandates.verify(A,signed.requestId());
        expect(processor.process(A,signed.requestId()),"PDNG");
        expect(processor.process(A,admitRaw(a,"pacs.008",raw)),"PDNG");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.CREDIT,p.msg(),p.at().plusSeconds(1)),bytes(doc)))),"iso_message_id_conflict");
        var statusReports=new IsoStatusReports(runtime,profile);
        var outbound=IsoEnvelope.unpack(statusReports.envelope(A,signed.requestId()));
        var hdr=framing.readHeader(outbound.header());
        check(hdr.from().equals("IPN")&&hdr.to().equals(A)&&hdr.version().equals(IsoProfile.STATUS),"status report header");
        check(java.util.Arrays.equals(outbound.document(),statusReports.report(A,signed.requestId())),"outbound exact business bytes");
        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"RJCT","AC01"))),"RJCT");
        System.out.println("PASS: mandatory BAH, strict framing, sender/recipient/version/id/freshness binding, hybrid tamper rejection and outbound headers");
    }

    private void accountReports()throws Exception{
        String d="BANK-D",e="BANK-E";
        execute("INSERT INTO participants(id) VALUES ('BANK-D'),('BANK-E'),('BANK-F')");
        execute("INSERT INTO positions(participant,opening,available) VALUES ('BANK-D',100,100),('BANK-E',100,100),('BANK-F',100,100)");
        var reports=new IsoAccountReports(runtime,profile,50);
        var empty=reports.report(d,0);
        var h=new IsoEnvelope(profile).readHeader(IsoEnvelope.unpack(empty.envelope()).header());
        check(h.from().equals("IPN")&&h.to().equals(d)&&h.version().equals(IsoAccountReports.REPORT),"outbound report header");
        check(java.util.Arrays.equals(empty.xml(),IsoEnvelope.unpack(empty.envelope()).document()),"report exact payload");
        check(empty.entries()==0&&empty.opening().toPlainString().equals("100.00")&&empty.through()==0,"empty report");
        UUID outbound=UUID.randomUUID(),inbound=UUID.randomUUID(),pending=UUID.randomUUID();
        mandates.reserve(ledger,d,e,outbound,"10.50");mandates.decide(ledger,e,outbound,JdbcClearingStore.Decision.ACCEPT);
        mandates.reserve(ledger,e,d,inbound,"4.25");mandates.decide(ledger,d,inbound,JdbcClearingStore.Decision.ACCEPT);
        mandates.reserve(ledger,d,e,pending,"3.00");
        var snap=reports.report(d,0);
        check(snap.entries()==2&&snap.opening().toPlainString().equals("100.00")&&snap.closing().toPlainString().equals("93.75")&&snap.available().toPlainString().equals("90.75"),"booked and available balances");
        var dEvents=ledger.events(d,0,100);
        long seqAfterFirstSettle=dEvents.get(1).sequence();
        long seqThroughPending=dEvents.get(4).sequence();
        check(dEvents.size()==5&&snap.through()==seqThroughPending,"participant event boundary includes pending events");
        var doc=profile.validate(IsoAccountReports.REPORT,snap.xml());
        String ns=doc.getDocumentElement().getNamespaceURI();
        check(doc.getElementsByTagNameNS(ns,"Ntry").getLength()==2,"booked entries only");
        String raw=new String(snap.xml(),StandardCharsets.UTF_8);
        check(raw.contains("ITBD")&&raw.contains("ITAV")&&raw.contains("reserved GHS 3.00"),"intraday balance types");
        check(!raw.contains(pending.toString().replace("-","")),"pending transfer excluded");
        var statement=reports.statement(d,0,snap.through());
        check(statement.entries()==2&&statement.available()==null&&statement.closing().compareTo(snap.closing())==0,"booked statement");
        var first=reports.statement(d,0,seqAfterFirstSettle);
        var remainder=reports.statement(d,seqAfterFirstSettle,seqThroughPending);
        check(first.entries()==1&&remainder.entries()==1&&first.closing().compareTo(remainder.opening())==0,"adjacent window reconciliation");
        mandates.decide(ledger,e,pending,JdbcClearingStore.Decision.ACCEPT);
        long seqAfterThirdSettle=ledger.events(d,seqThroughPending,10).getFirst().sequence();
        check(reports.statement(d,0,seqThroughPending).closing().compareTo(statement.closing())==0,"historical cursor stable");
        check(reports.report(d,seqThroughPending).closing().toPlainString().equals("90.75"),"next incremental report");
        var other=reports.report(e,0);
        check(other.closing().toPlainString().equals("109.25")&&other.entries()==3,"counterparty own report");
        check(reports.report("BANK-F",0).entries()==0&&!new String(reports.report("BANK-F",0).xml(),StandardCharsets.UTF_8).contains(outbound.toString().replace("-","")),"foreign posting excluded");
        try{reports.statement(d,0,seqAfterThirdSettle+999999);throw new AssertionError("future cursor");}catch(ClearingException x){check("invalid_report_range".equals(x.code()),x.code());}
        try{reports.report("BANK-UNKNOWN",0);throw new AssertionError("unknown account");}catch(ClearingException x){check("report_account_not_found".equals(x.code()),x.code());}
        execute("UPDATE positions SET available=available+1 WHERE participant='BANK-D'");
        try{reports.report(d,0);throw new AssertionError("drift report");}catch(ClearingException x){check("report_ledger_mismatch".equals(x.code()),x.code());}
        finally{execute("UPDATE positions SET available=available-1 WHERE participant='BANK-D'");}
        UUID fractional=UUID.randomUUID();mandates.reserve(ledger,d,e,fractional,"0.0001");
        try{reports.report(d,0);throw new AssertionError("fractional amount rounded");}catch(ClearingException x){check("report_currency_precision".equals(x.code()),x.code());}
        finally{mandates.decide(ledger,e,fractional,JdbcClearingStore.Decision.REJECT);}
        // Limit is fail-closed, not silent truncation.
        for(int i=0;i<51;i++){UUID id=UUID.randomUUID();mandates.reserve(ledger,d,e,id,"0.01");mandates.decide(ledger,e,id,JdbcClearingStore.Decision.ACCEPT);}
        try{reports.report(d,0);throw new AssertionError("truncated report");}catch(ClearingException x){check("report_range_too_large".equals(x.code()),x.code());}
        check(reports.statement(d,0,seqAfterThirdSettle).entries()==3,"bounded statement still available");
        System.out.println("PASS: camt.052/053 booked and available balances, exact cursor windows, privacy, drift, precision and bounded entries");
    }
    private void recalls(Keys a,Keys b,Keys c,Payment settled,Payment rejected,IsoStatusReports reports)throws Exception{
        var cases=new IsoRecallCases(runtime);
        Payment pending=payment();
        expect(processor.process(A,admit(a,"pacs.008",pending.at(),credit(pending,"5.00"))),"PDNG");
        String assignment=shortId(),cancel=shortId();
        String xml=cancelXml(pending,assignment,cancel,"5.00",A,B);
        UUID req=admit(a,"camt.056",pending.at(),xml);
        expect(processor.process(A,req),"PDNG");
        expect(processor.process(A,req),"PDNG");
        expect(processor.process(A,admit(a,"camt.056",pending.at(),xml)),"PDNG");
        check(count("SELECT count(*) FROM iso_recall_cases WHERE original_uetr=?",pending.id())==1,"one durable case");
        check(cases.find(A,pending.id()).kind().equals("CANCELLATION"),"pending case classification");
        check(cases.received(B,null,100).stream().anyMatch(x->x.originalUetr().equals(pending.id())),"recipient sees case");
        check(cases.received(C,null,100).isEmpty(),"unrelated participant has no case");
        try{cases.find(C,pending.id());throw new AssertionError("foreign case");}catch(ClearingException e){check("recall_not_found".equals(e.code()),e.code());}
        try{reports.report(A,req);throw new AssertionError("case rendered as payment status");}catch(ClearingException e){check("iso_report_not_available".equals(e.code()),e.code());}
        check(ledger.inquiry(A,pending.id()).state()==JdbcClearingStore.State.AWAITING,"request cannot release reservation");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",pending.id())==0,"request cannot post");
        error(processor.process(A,admit(a,"camt.056",pending.at(),cancelXml(pending,shortId(),shortId(),"5.00",A,B))),"recall_case_exists");
        error(processor.process(B,admit(b,"camt.056",pending.at(),cancelXml(pending,shortId(),shortId(),"5.00",B,A))),"transfer_not_found");
        error(processor.process(A,admit(a,"camt.056",pending.at(),xml.replace("<Cd>DUPL</Cd>","<Cd>TECH</Cd>"))),"iso_message_id_conflict");
        expect(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"PDCR"))),"PDNG");
        check(cases.find(A,pending.id()).caseOutcome().equals("PDCR"),"pending investigation");
        error(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"CNCL"))),"recall_financial_evidence_missing");
        error(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,shortId(),"5.00",B,A,"PDCR"))),"recall_not_found");
        error(processor.process(A,admit(a,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",A,B,"PDCR"))),"recall_not_found");
        error(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"PDCR").replace("<TxCxlSts>PDCR</TxCxlSts>","<TxCxlSts>ACCR</TxCxlSts>"))),"iso_profile_invalid");
        expect(processor.process(B,admit(b,"pacs.002",pending.at(),status(pending,B,"RJCT","AC01"))),"RJCT");
        expect(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"CNCL"))),"PDNG");
        check(cases.find(A,pending.id()).caseOutcome().equals("CNCL"),"rejected original resolves cancellation");
        error(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"PDCR"))),"recall_already_resolved");
        check(cases.find(A,pending.id()).currentPaymentState().equals("REJECTED"),"payment state visible separately");
        error(processor.process(A,admit(a,"camt.056",rejected.at(),cancelXml(rejected,shortId(),shortId(),"2.00",A,B))),"recall_original_rejected");
        error(processor.process(A,admit(a,"camt.056",settled.at(),cancelXml(settled,shortId(),shortId(),"10.26",A,B))),"iso_reference_mismatch");
        error(processor.process(A,admit(a,"camt.056",settled.at(),cancelXml(settled,shortId(),shortId(),"10.25",A,B).replace("<NbOfTxs>1</NbOfTxs>","<NbOfTxs>2</NbOfTxs>"))),"iso_profile_invalid");
        error(processor.process(A,admit(a,"camt.056",settled.at(),cancelXml(settled,shortId(),cancel,"10.25",A,B))),"recall_id_conflict");
        String recall=cancelXml(settled,shortId(),shortId(),"10.25",A,B);
        UUID retry=admit(a,"camt.056",settled.at(),recall);
        execute("CREATE FUNCTION fixture_recall_failure() RETURNS trigger LANGUAGE plpgsql AS $fixture$ BEGIN RAISE EXCEPTION 'fixture'; END; $fixture$");
        execute("CREATE TRIGGER fixture_recall_failure BEFORE INSERT ON iso_processing_results FOR EACH ROW EXECUTE FUNCTION fixture_recall_failure()");
        try{
            try{processor.process(A,retry);throw new AssertionError("expected failure");}
            catch(SQLException e){check("P0001".equals(e.getSQLState()),e.toString());}
            check(count("SELECT count(*) FROM iso_recall_cases WHERE original_uetr=?",settled.id())==0,"case rolled back");
        }finally{execute("DROP TRIGGER fixture_recall_failure ON iso_processing_results");execute("DROP FUNCTION fixture_recall_failure()");}
        expect(processor.process(A,retry),"PDNG");
        check(cases.find(B,settled.id()).kind().equals("RECALL"),"settled recall classification");
        check(ledger.inquiry(A,settled.id()).state()==JdbcClearingStore.State.SETTLED_FINAL,"finality preserved");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",settled.id())==1,"original posting remains");
        String settledCase=cases.find(A,settled.id()).cancellationId();
        error(processor.process(B,admit(b,"camt.029",settled.at(),resolutionXml(settled,settledCase,"10.25",B,A,"CNCL"))),"recall_financial_evidence_missing");
        Payment denied=payment();
        expect(processor.process(A,admit(a,"pacs.008",denied.at(),credit(denied,"1.00"))),"PDNG");
        String deniedCase=shortId();
        expect(processor.process(A,admit(a,"camt.056",denied.at(),cancelXml(denied,shortId(),deniedCase,"1.00",A,B))),"PDNG");
        String refusal=resolutionXml(denied,deniedCase,"1.00",B,A,"RJCR");
        UUID refusalReq=admit(b,"camt.029",denied.at(),refusal);
        expect(processor.process(B,refusalReq),"PDNG");
        expect(processor.process(B,admit(b,"camt.029",denied.at(),refusal)),"PDNG");
        check(cases.find(A,denied.id()).caseOutcome().equals("RJCR")&&"AGNT".equals(cases.find(A,denied.id()).resolutionReason()),"refusal reason preserved");
        check(ledger.inquiry(A,denied.id()).state()==JdbcClearingStore.State.AWAITING,"case refusal leaves payment alone");
        expect(processor.process(B,admit(b,"pacs.002",denied.at(),status(denied,B,"RJCT","AC01"))),"RJCT");
        System.out.println("PASS: camt.029 authorization, consistent codes, evidence, immutable final resolution and non-financial rejection");
        System.out.println("PASS: camt.056 case admission, tenant retrieval, idempotency, rollback and no financial mutation");
    }
    private static String resolutionXml(Payment p,String cancel,String amount,String from,String to,String outcome){
        String head="<Assgnmt><Id>"+shortId()+"</Id><Assgnr>"+agent("Agt",from)+"</Assgnr><Assgne>"+agent("Agt",to)+"</Assgne><CreDtTm>"+Instant.now()+"</CreDtTm></Assgnmt>";
        String resolved="<RslvdCase><Id>"+cancel+"</Id><Cretr>"+agent("Agt",to)+"</Cretr></RslvdCase>";
        String status="<Sts><Conf>"+outcome+"</Conf></Sts>";
        String code="CNCL".equals(outcome)?"ACCR":outcome;
        String reason="RJCR".equals(outcome)?"<CxlStsRsnInf><Rsn><Cd>AGNT</Cd></Rsn></CxlStsRsnInf>":"";
        String tx="<CxlDtls><TxInfAndSts>"+original(p)+"<TxCxlSts>"+code+"</TxCxlSts>"+reason+"<OrgnlIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</OrgnlIntrBkSttlmAmt></TxInfAndSts></CxlDtls>";
        return doc(IsoProfile.RESOLUTION,"RsltnOfInvstgtn",head+resolved+status+tx);
    }
    private static String cancelXml(Payment p,String assignment,String cancellation,String amount,String from,String to){
        String head="<Assgnmt><Id>"+assignment+"</Id><Assgnr>"+agent("Agt",from)+"</Assgnr><Assgne>"+agent("Agt",to)+"</Assgne><CreDtTm>"+Instant.now()+"</CreDtTm></Assgnmt>";
        String control="<CtrlData><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum></CtrlData>";
        String tx="<Undrlyg><TxInf><CxlId>"+cancellation+"</CxlId>"+original(p)+"<OrgnlIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</OrgnlIntrBkSttlmAmt><CxlRsnInf><Rsn><Cd>DUPL</Cd></Rsn></CxlRsnInf></TxInf></Undrlyg>";
        return doc(IsoProfile.CANCELLATION,"FIToFIPmtCxlReq",head+control+tx);
    }
    private void returns(Keys a,Keys b,Keys c,Payment p,Payment rejected,IsoStatusReports reports)throws Exception{
        String id1=shortId(),id2=shortId(),msg1=shortId(),msg2=shortId();
        String one=returnXml(p,msg1,id1,"6.00","10.25",B,A),two=returnXml(p,msg2,id2,"6.00","10.25",B,A);
        error(processor.process(C,admit(c,"pacs.004",p.at(),returnXml(p,shortId(),shortId(),"1.00","10.25",C,A))),"transfer_not_found");
        error(processor.process(B,admit(b,"pacs.004",p.at(),returnXml(rejected,shortId(),shortId(),"1.00","2.00",B,A))),"return_original_not_final");
        error(processor.process(B,admit(b,"pacs.004",p.at(),returnXml(p,shortId(),shortId(),"1.00","10.26",B,A))),"iso_reference_mismatch");
        UUID q1=admit(b,"pacs.004",p.at(),one),q2=admit(b,"pacs.004",p.at(),two);
        IsoClearingProcessor.Result x,y;
        try(var pool=Executors.newFixedThreadPool(2)){
            var f1=pool.submit(()->processor.process(B,q1));var f2=pool.submit(()->processor.process(B,q2));
            x=f1.get();y=f2.get();
        }
        boolean first="PDNG".equals(x.status());
        expect(first?x:y,"PDNG");error(first?y:x,"return_limit");
        String winId=first?id1:id2,winMsg=first?msg1:msg2;
        UUID winReq=first?q1:q2, reverse=(first?x:y).uetr();
        check(reverse.equals(processor.process(B,winReq).uetr()),"return request replay");
        check(reverse.equals(processor.process(B,admit(b,"pacs.004",p.at(),first?one:two)).uetr()),"return message replay");
        String pendingReport=new String(reports.report(B,winReq),StandardCharsets.UTF_8);
        check(pendingReport.contains(IsoProfile.RETURN)&&pendingReport.contains(winId)&&!pendingReport.contains("<OrgnlUETR>"),"return report references RtrId");
        error(processor.process(B,admit(b,"pacs.002",p.at(),returnStatus(winMsg,winId,B,"ACSP",null))),"transfer_not_found");
        expect(processor.process(A,admit(a,"pacs.002",p.at(),returnStatus(winMsg,winId,A,"RJCT","AC04"))),"RJCT");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",reverse)==0,"rejected return never posts");
        String partialId=shortId(),partialMsg=shortId();
        var partial=processor.process(B,admit(b,"pacs.004",p.at(),returnXml(p,partialMsg,partialId,"4.25","10.25",B,A).replace("<Cd>AC04</Cd>","<Cd>FOCR</Cd>")));
        expect(partial,"PDNG");
        expect(processor.process(A,admit(a,"pacs.002",p.at(),returnStatus(partialMsg,partialId,A,"ACSP",null))),"ACSC");
        // A settled return carries a settlement proof both banks can verify (the receiver's ACSP names the return).
        for(var k:java.util.List.of(a,b)){
            String att=com.elepay.ipn.proof.KeyAttestation.issue(k.actor(),"iso-test",k.pq().getPublic(),k.ec().getPublic(),Instant.now().minusSeconds(3600),
                Instant.now().plusSeconds(86400),"scheme-2026",scheme[0].getPrivate(),scheme[1].getPrivate()).encode();
            try(var db=admin.getConnection();var st=db.prepareStatement("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES(?,?,?) ON CONFLICT DO NOTHING")){
                st.setString(1,k.actor());st.setString(2,"iso-test");st.setString(3,att);st.executeUpdate();
            }
        }
        var returnVerifier=new com.elepay.ipn.proof.SettlementVerifier(new com.elepay.ipn.proof.TrustAnchor("scheme-2026",scheme[0].getPublic(),scheme[1].getPublic()),profile);
        try(var db=runtime.getConnection()){
            var asReceiver=com.elepay.ipn.proof.SettlementProofs.load(db,A,partial.uetr());
            var asSender=com.elepay.ipn.proof.SettlementProofs.load(db,B,partial.uetr());
            check(asReceiver!=null&&asSender!=null,"return proof available to both banks");
            var r=returnVerifier.verify(asReceiver.encode(),A,com.elepay.ipn.proof.SettlementVerifier.Role.RECEIVER);
            var sd=returnVerifier.verify(asSender.encode(),B,com.elepay.ipn.proof.SettlementVerifier.Role.SENDER);
            check(r.valid()&&sd.valid(),"return proof verifies: receiver "+r.reason()+", sender "+sd.reason());
        }
        error(processor.process(B,admit(b,"camt.029",p.at(),resolutionXml(p,new IsoRecallCases(runtime).find(A,p.id()).cancellationId(),"10.25",B,A,"CNCL"))),"recall_financial_evidence_missing");
        String restId=shortId(),restMsg=shortId();
        var rest=processor.process(B,admit(b,"pacs.004",p.at(),returnXml(p,restMsg,restId,"6.00","10.25",B,A).replace("<Cd>AC04</Cd>","<Cd>FOCR</Cd>")));
        expect(rest,"PDNG");
        expect(processor.process(A,admit(a,"pacs.002",p.at(),returnStatus(restMsg,restId,A,"ACSP",null))),"ACSC");
        error(processor.process(B,admit(b,"pacs.004",p.at(),returnXml(p,shortId(),shortId(),"0.01","10.25",B,A))),"return_limit");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",partial.uetr())==1,"partial posts once");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",rest.uetr())==1,"remaining posts once");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.SETTLED_FINAL,"original remains final");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"original posting immutable");
        System.out.println("PASS: full/partial returns, concurrent cap, rejection recovery, authorization, immutable original and verifiable return proofs");
    }

    private static String returnXml(Payment p,String msg,String returnId,String amount,String originalAmount,String from,String to){
        String g="<GrpHdr><MsgId>"+msg+"</MsgId><CreDtTm>"+p.at()+"</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum><GrpRtr>false</GrpRtr><TtlRtrdIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</TtlRtrdIntrBkSttlmAmt><IntrBkSttlmDt>"+day(p)+"</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"+agent("InstgAgt",from)+agent("InstdAgt",to)+"</GrpHdr>";
        String t="<TxInf><RtrId>"+returnId+"</RtrId>"+original(p)+"<OrgnlIntrBkSttlmAmt Ccy=\"GHS\">"+originalAmount+"</OrgnlIntrBkSttlmAmt><RtrdIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</RtrdIntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr><RtrRsnInf><Rsn><Cd>AC04</Cd></Rsn></RtrRsnInf></TxInf>";
        return doc(IsoProfile.RETURN,"PmtRtr",g+t);
    }
    private static String returnStatus(String msg,String returnId,String actor,String code,String reason){
        String original="<OrgnlGrpInf><OrgnlMsgId>"+msg+"</OrgnlMsgId><OrgnlMsgNmId>"+IsoProfile.RETURN+"</OrgnlMsgNmId></OrgnlGrpInf><OrgnlTxId>"+returnId+"</OrgnlTxId>";
        return doc(IsoProfile.STATUS,"FIToFIPmtStsRpt","<GrpHdr>"+header(shortId(),Instant.now(),actor,"IPN")+"</GrpHdr><TxInfAndSts>"+original+"<TxSts>"+code+"</TxSts>"+(reason==null?"":"<StsRsnInf><Rsn><Cd>"+reason+"</Cd></Rsn></StsRsnInf>")+"</TxInfAndSts>");
    }
    private void bad(Payment p,String xml)throws Exception{
        try{profile.parse("pacs.008",A,p.at(),bytes(xml));throw new AssertionError("invalid ISO accepted");}
        catch(ClearingException expected){/* fail closed */}
    }
    /** Valid, deliberately over-limit payment for testing admission/mandate retries without settling money. */
    static HybridVerifier.Message receiptRetryCredit(String keyId){
        var p=payment();
        byte[] body=IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.CREDIT,p.msg(),p.at()),bytes(credit(p,"9999999999999.00")));
        return new HybridVerifier.Message(A,keyId,"pacs.008",UUID.randomUUID(),p.at(),body);
    }
    private static Payment payment(){return new Payment(UUID.randomUUID(),shortId(),shortId(),shortId(),Instant.now());}
    private static String shortId(){return UUID.randomUUID().toString().replace("-","");}
    private static String day(Payment p){return p.at().atZone(ZoneId.of("Africa/Accra")).toLocalDate().toString();}
    private static String agent(String role,String actor){return "<"+role+"><FinInstnId><ClrSysMmbId><MmbId>"+actor+"</MmbId></ClrSysMmbId></FinInstnId></"+role+">";}
    private static String header(String msg,Instant at,String from,String to){return "<MsgId>"+msg+"</MsgId><CreDtTm>"+at+"</CreDtTm>"+agent("InstgAgt",from)+agent("InstdAgt",to);}
    private static String doc(String version,String root,String payload){return "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:"+version+"\"><"+root+">"+payload+"</"+root+"></Document>";}
    private static String credit(Payment p,String amount){
        String g="<GrpHdr><MsgId>"+p.msg()+"</MsgId><CreDtTm>"+p.at()+"</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum><TtlIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</TtlIntrBkSttlmAmt><IntrBkSttlmDt>"+day(p)+"</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"+agent("InstgAgt",A)+agent("InstdAgt",B)+"</GrpHdr>";
        String t="<CdtTrfTxInf><PmtId><EndToEndId>"+p.end()+"</EndToEndId><TxId>"+p.tx()+"</TxId><UETR>"+p.id()+"</UETR></PmtId><IntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Test Sender</Nm></Dbtr><DbtrAcct><Id><Othr><Id>TEST1</Id></Othr></Id></DbtrAcct>"+agent("DbtrAgt",A)+agent("CdtrAgt",B)+"<Cdtr><Nm>Test Receiver</Nm></Cdtr><CdtrAcct><Id><Othr><Id>TEST2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>";
        return doc(IsoProfile.CREDIT,"FIToFICstmrCdtTrf",g+t+customerContext("DIGITAL","UNKNOWN",null,null));
    }
    private static String branch(Payment p,UUID ref,Instant verified,String attestation){
        return credit(p,"1.00").replace("<Id>TEST2</Id>","<Id>"+payee(p)+"</Id>").replace(customerContext("DIGITAL","UNKNOWN",null,null),customerContext("BRANCH","UNKNOWN",ref,verified)
            .replace("</CustomerSecurity>",attestation==null?"</CustomerSecurity>":"<IdentityAttestation>"+attestation+"</IdentityAttestation></CustomerSecurity>"));
    }
    /** Each branch payment pays its own account, so the receiving bank's flood rule stays out of these checks. */
    private static String payee(Payment p){return "BR"+Long.toHexString(p.id().getMostSignificantBits()&Long.MAX_VALUE);}
    /** A test identity provider. rogue=true: attested by a self-made authority, not the pinned scheme authority. */
    private final class Ivsp{
        final String id;final java.security.KeyPair pq,ec;final String attestation;final byte[] secret=new byte[32];
        Ivsp(String id)throws Exception{this(id,false);}
        Ivsp(String id,boolean rogue)throws Exception{
            this.id=id;pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));ec=g.generateKeyPair();
            var authority=rogue?schemeKeys():scheme;
            attestation=com.elepay.ipn.proof.KeyAttestation.issue(id,"ivsp-1",pq.getPublic(),ec.getPublic(),Instant.now().minusSeconds(3600),
                Instant.now().plusSeconds(86400),"scheme-2026",authority[0].getPrivate(),authority[1].getPrivate()).encode();
            new java.security.SecureRandom().nextBytes(secret);
        }
        String sign(Payment p,UUID ref,Instant at,String card)throws Exception{return sign(p,ref,at,card,"TEST1");}
        String sign(Payment p,UUID ref,Instant at,String card,String payer)throws Exception{
            String challenge=com.elepay.ipn.proof.IdentityVerification.challenge(A,p.id(),new java.math.BigDecimal("1.00"),B,"LOCAL:"+payer,"LOCAL:"+payee(p));
            return com.elepay.ipn.proof.IdentityVerification.issue(ref,id,A,"GHANA_CARD",at,challenge,
                com.elepay.ipn.proof.IdentityProviderTool.subject(secret,A,card),"ivsp-1",pq.getPublic(),ec.getPublic(),attestation,pq.getPrivate(),ec.getPrivate()).encode();
        }
    }
    private final java.security.KeyPair[] scheme=schemeKeys();
    private static java.security.KeyPair[] schemeKeys(){
        try{
            var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));
            return new java.security.KeyPair[]{KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),g.generateKeyPair()};
        }catch(java.security.GeneralSecurityException e){throw new IllegalStateException(e);}
    }
    private static String customerContext(String channel,String added,UUID ref,Instant verified){
        return "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\"><Channel>"+channel+
            "</Channel><PayeeAddedAt>"+added+"</PayeeAddedAt>"+
            (ref==null?"":"<VerificationMethod>NIA_IVSP_BIOMETRIC</VerificationMethod><DocumentType>GHANA_CARD</DocumentType><VerificationRef>"+ref+
             "</VerificationRef><VerifiedAt>"+verified+"</VerifiedAt>")+"</CustomerSecurity></Envlp></SplmtryData>";
    }
    private static String original(Payment p){return "<OrgnlGrpInf><OrgnlMsgId>"+p.msg()+"</OrgnlMsgId><OrgnlMsgNmId>"+IsoProfile.CREDIT+"</OrgnlMsgNmId></OrgnlGrpInf><OrgnlEndToEndId>"+p.end()+"</OrgnlEndToEndId><OrgnlTxId>"+p.tx()+"</OrgnlTxId><OrgnlUETR>"+p.id()+"</OrgnlUETR>";}
    private static String status(Payment p,String actor,String code,String reason){return doc(IsoProfile.STATUS,"FIToFIPmtStsRpt","<GrpHdr>"+header(shortId(),p.at(),actor,"IPN")+"</GrpHdr><TxInfAndSts>"+original(p)+"<TxSts>"+code+"</TxSts>"+(reason==null?"":"<StsRsnInf><Rsn><Cd>"+reason+"</Cd></Rsn></StsRsnInf>")+"</TxInfAndSts>");}
    private static String inquiry(Payment p,String actor){return doc(IsoProfile.INQUIRY,"FIToFIPmtStsReq","<GrpHdr>"+header(shortId(),p.at(),actor,"IPN")+"</GrpHdr><TxInf>"+original(p)+"</TxInf>");}
    private Keys keys(String actor,String cert)throws Exception{
        var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
        var k=new Keys(actor,cert,KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
        try(var db=admin.getConnection();var s=db.prepareStatement("INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES(?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            s.setString(1,cert);s.setString(2,actor);s.executeUpdate();
        }
        try(var db=admin.getConnection();var s=db.prepareStatement("INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,'iso-test',?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            s.setString(1,actor);s.setBytes(2,k.pq().getPublic().getEncoded());s.setBytes(3,k.ec().getPublic().getEncoded());s.executeUpdate();
        }
        return k;
    }
    private UUID admit(Keys k,String op,Instant at,String xml)throws Exception{
        boolean assignment=op.startsWith("camt.");
        String tag=assignment?"Assgne":op.equals("pain.013")?"DbtrAgt":op.equals("pain.014")?"CdtrAgt":"InstdAgt";
        String target=match(xml,"<"+tag+">.*?<MmbId>([^<]+)</MmbId>");
        String id=match(xml,assignment?"<Assgnmt><Id>([^<]+)</Id>":"<MsgId>([^<]+)</MsgId>");
        Instant created=Instant.parse(match(xml,"<CreDtTm>([^<]+)</CreDtTm>"));
        byte[] header=IsoEnvelope.header(k.actor(),target,IsoProfile.versionFor(op),id,created);
        return admitRaw(k,op,IsoEnvelope.pack(header,bytes(xml)));
    }
    private static String match(String xml,String pattern){
        var m=java.util.regex.Pattern.compile(pattern).matcher(xml);
        if(!m.find())throw new AssertionError("fixture missing "+pattern);
        return m.group(1);
    }
    private UUID admitRaw(Keys k,String op,byte[] body)throws Exception{
        var m=new HybridVerifier.Message(k.actor(),"iso-test",op,UUID.randomUUID(),Instant.now(),body);
        check(gatewayFor(k.actor()).authenticateTrustedFingerprint(k.actor(),k.cert(),m,sign("ML-DSA-65",k.pq(),m),sign("SHA256withECDSA",k.ec(),m)),"signed admission");
        if(!useAuthorityProcess&&java.util.Set.of("pacs.008","pacs.004","pacs.002").contains(op))mandates.verify(k.actor(),m.requestId());
        return m.requestId();
    }
    private static byte[] sign(String alg,KeyPair k,HybridVerifier.Message m)throws Exception{
        var s=Signature.getInstance(alg);s.initSign(k.getPrivate());s.update(HybridVerifier.signingInput(m));return s.sign();
    }
    /** One reused probe connection per harness thread: a fresh TLS + SCRAM connection per poll was measured
     *  inside every payment's latency in the capacity drill. Reopened once if it breaks. */
    private final ThreadLocal<java.sql.Connection> probe=new ThreadLocal<>();
    private long count(String sql,UUID id)throws Exception{
        for(int attempt=0;;attempt++){
            var db=probe.get();
            if(db==null||db.isClosed()){db=admin.getConnection();probe.set(db);}
            try(var s=db.prepareStatement(sql)){s.setObject(1,id);try(var r=s.executeQuery()){r.next();return r.getLong(1);}}
            catch(java.sql.SQLException failure){
                try{db.close();}catch(java.sql.SQLException ignored){/* replaced below */}
                probe.remove();
                if(attempt>0)throw failure;
            }
        }
    }
    private void execute(String sql)throws Exception{try(var db=admin.getConnection();var s=db.createStatement()){s.execute(sql);}}
    private static byte[] bytes(String s){return s.getBytes(StandardCharsets.UTF_8);}
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
    private static void expect(IsoClearingProcessor.Result r,String status){check(status.equals(r.status())&&r.error()==null,"expected "+status+": "+r);}
    private static void error(IsoClearingProcessor.Result r,String error){check(error.equals(r.error()),"expected "+error+": "+r);}
}
