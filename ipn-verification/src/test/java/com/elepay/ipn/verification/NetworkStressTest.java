package com.elepay.ipn.verification;

import com.elepay.ipn.clearing.NativeClearingService;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.gateway.ParticipantAuthenticator;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.sql.DataSource;

/**
 * Network stress test (manual; scripts/run-network-stress.sh): many banks pay each other at once, end to end.
 *
 * Every payment takes the real path: the sending bank signs an ISO 20022 pacs.008 (ML-DSA-65 + ECDSA) and submits it
 * through its own restricted gateway login; separate independent-authority processes verify it; that bank's clearing
 * worker reserves the funds; the receiving bank signs a pacs.002 acceptance, submitted through its own gateway login;
 * the authority verifies it; the receiver's clearing worker settles and posts to the journal.
 *
 * Differences from production, stated in the report: the 100 banks' clearing workers run in this one process (same
 * code, one shared connection pool) instead of one process per bank; banks reach the database through their gateway
 * logins rather than over HTTPS; liquidity is a development fixture rather than signed funding; everything shares one
 * host. Arguments: banks perBank lanes authorities senders responders maxAmount.
 */
public final class NetworkStressTest {
    record Bank(String id, String cert, KeyPair pq, KeyPair ec, ParticipantAuthenticator gate) {}
    record Pay(UUID id, String msg, String end, String tx, Instant at, Bank sender, Bank receiver, String amount) {}

    private static final BigDecimal OPENING = new BigDecimal("100000000.00");
    private final DataSource owner = Database.dataSource("IPN_OWNER");
    private final TestMandates mandates = new TestMandates(Database.dataSource("IPN_OWNER"));
    private final Map<UUID, Pay> payments = new ConcurrentHashMap<>();
    private final Map<UUID, Long> admittedAtMillis = new ConcurrentHashMap<>();
    private final Set<UUID> answered = ConcurrentHashMap.newKeySet();
    private final AtomicInteger admitted = new AtomicInteger(), admissionFailures = new AtomicInteger(), answeredCount = new AtomicInteger(), answerFailures = new AtomicInteger();
    private final Map<String, AtomicInteger> failureKinds = new ConcurrentHashMap<>();

    public static void main(String[] args) throws Exception {
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        int banks = arg(args, 0, 100), perBank = arg(args, 1, 1000), lanes = arg(args, 2, 2), authorities = arg(args, 3, 2),
            senders = arg(args, 4, 6), responders = arg(args, 5, 4), maxAmount = arg(args, 6, 50000);
        if (banks < 2 || banks > 500 || perBank < 1 || lanes < 1 || authorities < 1 || authorities > 4 || senders < 1 || responders < 1 || maxAmount < 1)
            throw new IllegalArgumentException("invalid stress profile");
        new NetworkStressTest().run(banks, perBank, lanes, authorities, senders, responders, maxAmount);
        System.exit(0);
    }

    private void run(int bankCount, int perBank, int lanes, int authorityCount, int senderThreads, int responderThreads, int maxAmount) throws Exception {
        int total = Math.multiplyExact(bankCount, perBank);
        System.out.printf(Locale.ROOT, "STRESS PROFILE: banks=%d transfers_per_bank=%d total=%d clearing_lanes_per_bank=%d authority_processes=%d sender_threads=%d responder_threads=%d max_amount=%d GHS cores=%d%n",
            bankCount, perBank, total, lanes, authorityCount, senderThreads, responderThreads, maxAmount, Runtime.getRuntime().availableProcessors());
        Path work = Files.createTempDirectory("ipn-stress");
        long setupStarted = System.nanoTime();
        var banks = setUpBanks(bankCount);
        System.out.printf(Locale.ROOT, "setup: %d banks with keys, gateway logins, 8-stripe positions of %s GHS each (%.1f s)%n",
            bankCount, OPENING.toPlainString(), (System.nanoTime() - setupStarted) / 1e9);
        var authorities = new ArrayList<Process>();
        for (int i = 1; i <= authorityCount; i++) authorities.add(authority(i, work));
        // Clearing: every bank's own worker (lanes, wake-ups, deadline sweeps), sharing one pool in this process.
        var audit = new java.io.PrintStream(Files.newOutputStream(work.resolve("clearing-audit.jsonl")), true, StandardCharsets.UTF_8);
        com.elepay.ipn.kernel.AuditLog.to(audit);
        var clearingPool = Database.pooled("IPN_DB", "stress-clearing", 64);
        for (var b : banks) Thread.ofPlatform().daemon().name("stress-clearing-" + b.id()).start(() -> {
            try { NativeClearingService.runWorker(b.id(), clearingPool, lanes); }
            catch (Exception e) { System.err.println("clearing worker " + b.id() + " stopped: " + e); }
        });
        Thread.sleep(3000);   // let workers and authorities open their listeners

        // Every bank sends perBank payments to random other banks; all banks start together, interleaved.
        var random = new Random(2026);
        var plan = new ArrayList<Pay>(total);
        for (int round = 0; round < perBank; round++)
            for (var s : banks) {
                Bank r; do { r = banks.get(random.nextInt(banks.size())); } while (r == s);
                long cents = 100 + (long) (random.nextDouble() * (maxAmount * 100L - 100));
                plan.add(new Pay(UUID.randomUUID(), id(), id(), id(), null, s, r, BigDecimal.valueOf(cents, 2).toPlainString()));
            }
        var runtime = Database.pooled("IPN_DB", "stress-monitor", 4);
        long started = System.nanoTime();
        var responder = Executors.newFixedThreadPool(responderThreads, Thread.ofPlatform().daemon().name("stress-responder-", 0).factory());
        var watcher = Thread.ofPlatform().daemon().name("stress-watch").start(() -> watchAndAnswer(runtime, responder));
        ExecutorService send = Executors.newFixedThreadPool(senderThreads, Thread.ofPlatform().daemon().name("stress-sender-", 0).factory());
        for (var p : plan) send.submit(() -> sendPayment(p));
        send.shutdown();

        // Progress until every payment is final or nothing moves for three minutes.
        long lastProgress = System.nanoTime(); int lastFinal = -1; var lockSamples = new AtomicLong(); var samples = new AtomicInteger();
        var series = new ArrayList<String>();
        while (true) {
            Thread.sleep(5000);
            int settled = count(runtime, "SELECT count(*) FROM transfers WHERE sender LIKE 'STRESS-%' AND state='SETTLED_FINAL'");
            int rejected = count(runtime, "SELECT count(*) FROM transfers WHERE sender LIKE 'STRESS-%' AND state='REJECTED'");
            int awaiting = count(runtime, "SELECT count(*) FROM transfers WHERE sender LIKE 'STRESS-%' AND state IN ('AWAITING','PENDING_INQUIRY')");
            int waits = count(owner, "SELECT count(*) FROM pg_locks WHERE NOT granted");
            lockSamples.addAndGet(waits); samples.incrementAndGet();
            int done = settled + rejected;
            double secs = (System.nanoTime() - started) / 1e9;
            String line = String.format(Locale.ROOT, "t=%5.0fs admitted=%d/%d reserved_waiting=%d answered=%d settled=%d rejected=%d settled_per_s=%.1f lock_waiters=%d",
                secs, admitted.get(), total, awaiting, answeredCount.get(), settled, rejected, settled / secs, waits);
            System.out.println(line); series.add(line);
            if (done != lastFinal) { lastFinal = done; lastProgress = System.nanoTime(); }
            int unresolved = total - admissionFailures.get();
            if (done >= unresolved && send.isTerminated()) break;
            if (System.nanoTime() - lastProgress > TimeUnit.MINUTES.toNanos(3)) { System.out.println("STALLED: no payment became final for 3 minutes"); break; }
        }
        double elapsed = (System.nanoTime() - started) / 1e9;
        watcher.interrupt();
        report(runtime, banks, total, elapsed, lockSamples.get() / (double) Math.max(1, samples.get()), work);
        for (var a : authorities) a.destroy();
    }

    // ---------------------------------------------------------------- banks

    private List<Bank> setUpBanks(int n) throws Exception {
        var ids = new ArrayList<String>();
        for (int i = 1; i <= n; i++) ids.add(String.format(Locale.ROOT, "STRESS-%03d", i));
        try (var c = owner.getConnection(); var s = c.createStatement()) {
            s.execute("INSERT INTO participants(id,daily_limit,per_transfer) SELECT x,100000000000,1000000 FROM unnest(ARRAY['" + String.join("','", ids) + "']) x");
            s.execute("INSERT INTO positions(participant,opening,available) SELECT id," + OPENING + "," + OPENING + " FROM participants WHERE id LIKE 'STRESS-%'");
            // Each bank's own operating limits, as a large bank would set them (rate, customer alerts).
            s.execute("INSERT INTO native_request_limits(participant,per_second,cop_per_minute) SELECT id,10000,1000 FROM participants WHERE id LIKE 'STRESS-%'");
            s.execute("INSERT INTO customer_risk_policy(participant,large_amount,new_payee_amount,flood_count,flood_amount) SELECT id,100000000,100000000,1000,1000000000 FROM participants WHERE id LIKE 'STRESS-%'");
            for (String id : ids) s.execute("SELECT ipn_set_position_stripes('" + id + "',8)");
        }
        var banks = new ArrayList<Bank>();
        var ec = KeyPairGenerator.getInstance("EC"); ec.initialize(new ECGenParameterSpec("secp256r1"));
        var pqGen = KeyPairGenerator.getInstance("ML-DSA-65");
        var profile = new IsoProfile();
        for (String id : ids) {
            byte[] fp = new byte[32]; new java.security.SecureRandom().nextBytes(fp);
            String cert = HexFormat.of().formatHex(fp);
            KeyPair pq = pqGen.generateKeyPair(), e = ec.generateKeyPair();
            try (var c = owner.getConnection()) {
                try (var p = c.prepareStatement("INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES(?,?,now()-interval '1 hour',now()+interval '2 days')")) {
                    p.setString(1, cert); p.setString(2, id); p.executeUpdate(); }
                try (var p = c.prepareStatement("INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,'iso-test',?,?,now()-interval '1 hour',now()+interval '2 days')")) {
                    p.setString(1, id); p.setBytes(2, pq.getPublic().getEncoded()); p.setBytes(3, e.getPublic().getEncoded()); p.executeUpdate(); }
            }
            var config = new com.zaxxer.hikari.HikariConfig();
            config.setDataSource(mandates.gatewayLogin(id)); config.setPoolName("gw-" + id);
            config.setMaximumPoolSize(3); config.setMinimumIdle(0); config.setRegisterMbeans(false);
            var gate = mandates.gateway(new com.zaxxer.hikari.HikariDataSource(config), DebitMandates.iso20022(profile));
            banks.add(new Bank(id, cert, pq, e, gate));
        }
        return banks;
    }

    private Process authority(int n, Path work) throws Exception {
        String login = "stress_authority_" + n;
        try (var c = owner.getConnection(); var s = c.createStatement()) {
            s.execute("DO $$ BEGIN CREATE ROLE " + login + " LOGIN IN ROLE ipn_authority CONNECTION LIMIT 8 PASSWORD 'disposable-stress-authority'; EXCEPTION WHEN duplicate_object THEN NULL; END $$");
        }
        var pb = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-Xmx512m",
            "-cp", System.getenv("IPN_TEST_CLASSPATH"), "com.elepay.ipn.app.Ipn", "authority");
        var env = pb.environment();
        env.keySet().removeIf(k -> k.startsWith("IPN_OWNER"));
        env.put("IPN_AUTHORITY_DB_URL", System.getenv("IPN_DB_URL"));
        env.put("IPN_AUTHORITY_DB_USER", login);
        env.put("IPN_POOL_AUTHORITY", "8");
        env.put("IPN_AUTHORITY_VERIFY_THREADS", "7");
        pb.redirectErrorStream(true).redirectOutput(work.resolve("authority-" + n + ".log").toFile());
        return pb.start();
    }

    // ---------------------------------------------------------------- traffic

    private void sendPayment(Pay planned) {
        var p = new Pay(planned.id(), planned.msg(), planned.end(), planned.tx(), Instant.now(), planned.sender(), planned.receiver(), planned.amount());
        payments.put(p.id(), p);
        // A distinct creditor account per payment: this is load, not a flood on one customer.
        String xml = credit(p).replace("<Id>TEST2</Id>", "<Id>P" + p.id().toString().replace("-", "").substring(0, 24) + "</Id>");
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                long at = System.currentTimeMillis();
                if (admit(p.sender(), "pacs.008", p.receiver().id(), p.msg(), p.at(), xml)) {
                    admittedAtMillis.put(p.id(), at); admitted.incrementAndGet(); return;
                }
                fail("pacs.008 refused at admission"); admissionFailures.incrementAndGet(); return;
            } catch (SQLException e) {
                fail("pacs.008 " + e.getSQLState());
                if (attempt == 4) { admissionFailures.incrementAndGet(); return; }
                sleep(200L * (attempt + 1));
            } catch (Exception e) { fail("pacs.008 " + e.getClass().getSimpleName()); admissionFailures.incrementAndGet(); return; }
        }
    }

    /** The receiving banks' side: each reserved payment is answered with a signed acceptance. */
    private void watchAndAnswer(DataSource runtime, ExecutorService responder) {
        while (!Thread.currentThread().isInterrupted()) {
            try (var c = runtime.getConnection(); var s = c.prepareStatement(
                    "SELECT id FROM transfers WHERE state IN ('AWAITING','PENDING_INQUIRY') AND receiver LIKE 'STRESS-%'"); var r = s.executeQuery()) {
                while (r.next()) {
                    UUID id = r.getObject(1, UUID.class);
                    var p = payments.get(id);
                    if (p != null && answered.add(id)) responder.submit(() -> answer(p));
                }
            } catch (SQLException e) { fail("watch " + e.getSQLState()); }
            sleep(50);
        }
    }

    private void answer(Pay p) {
        // The receiving bank answers now, stamped now: under a backlog the original payment time may be minutes old.
        Instant now = Instant.now();
        String msgId = id(), xml = status(p, msgId, now);
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                if (admit(p.receiver(), "pacs.002", "IPN", msgId, now, xml)) { answeredCount.incrementAndGet(); return; }
                fail("pacs.002 refused at admission"); answerFailures.incrementAndGet(); return;
            } catch (SQLException e) {
                fail("pacs.002 " + e.getSQLState());
                if (attempt == 4) { answerFailures.incrementAndGet(); answered.remove(p.id()); return; }
                sleep(200L * (attempt + 1));
            } catch (Exception e) { fail("pacs.002 " + e.getClass().getSimpleName()); answerFailures.incrementAndGet(); return; }
        }
    }

    private boolean admit(Bank b, String op, String target, String msgId, Instant created, String xml) throws Exception {
        byte[] header = IsoEnvelope.header(b.id(), target, IsoProfile.versionFor(op), msgId, created);
        var m = new HybridVerifier.Message(b.id(), "iso-test", op, UUID.randomUUID(), Instant.now(), IsoEnvelope.pack(header, xml.getBytes(StandardCharsets.UTF_8)));
        return b.gate().authenticateTrustedFingerprint(b.id(), b.cert(), m, sign("ML-DSA-65", b.pq(), m), sign("SHA256withECDSA", b.ec(), m));
    }

    // ---------------------------------------------------------------- report

    private void report(DataSource runtime, List<Bank> banks, int total, double elapsed, double avgLockWaiters, Path work) throws Exception {
        int settled = count(runtime, "SELECT count(*) FROM transfers WHERE sender LIKE 'STRESS-%' AND state='SETTLED_FINAL'");
        int rejected = count(runtime, "SELECT count(*) FROM transfers WHERE sender LIKE 'STRESS-%' AND state='REJECTED'");
        int open = count(runtime, "SELECT count(*) FROM transfers WHERE sender LIKE 'STRESS-%' AND state IN ('AWAITING','PENDING_INQUIRY')");
        int postings = count(runtime, "SELECT count(*) FROM journal j JOIN transfers t ON t.id=j.transfer WHERE t.sender LIKE 'STRESS-%'");
        int doubles = count(runtime, "SELECT count(*) FROM (SELECT transfer FROM journal GROUP BY transfer HAVING count(*)>1) d");
        BigDecimal held = scalar(owner, "SELECT coalesce(sum(available+reserved),0) FROM position_stripes WHERE participant LIKE 'STRESS-%'");
        BigDecimal expected = OPENING.multiply(BigDecimal.valueOf(banks.size()));
        BigDecimal reserved = scalar(owner, "SELECT coalesce(sum(reserved),0) FROM position_stripes WHERE participant LIKE 'STRESS-%'");
        BigDecimal pending = scalar(owner, "SELECT coalesce(sum(amount),0) FROM transfers WHERE sender LIKE 'STRESS-%' AND state IN ('AWAITING','PENDING_INQUIRY')");
        boolean reconciles = new JdbcClearingStore(runtime).reconcile();
        // End-to-end latency: sending bank's submission to the ledger posting (database clock, same host).
        var lat = new ArrayList<Long>();
        try (var c = owner.getConnection(); var p = c.prepareStatement("SELECT id,(extract(epoch FROM decided_at)*1000)::bigint FROM transfers WHERE sender LIKE 'STRESS-%' AND state='SETTLED_FINAL'");
             var r = p.executeQuery()) {
            while (r.next()) { Long at = admittedAtMillis.get(r.getObject(1, UUID.class)); if (at != null) lat.add(r.getLong(2) - at); }
        }
        lat.sort(null);
        var results = new StringBuilder();
        try (var c = owner.getConnection(); var p = c.prepareStatement(
                "SELECT coalesce(r.error_code,r.status),count(*) FROM iso_processing_results r JOIN authenticated_requests a USING(participant,request_id) WHERE a.participant LIKE 'STRESS-%' GROUP BY 1 ORDER BY 2 DESC");
             var r = p.executeQuery()) { while (r.next()) results.append(' ').append(r.getString(1)).append('=').append(r.getLong(2)); }
        System.out.println();
        System.out.printf(Locale.ROOT, "STRESS RESULT: banks=%d submitted=%d admitted=%d admission_failures=%d answered=%d answer_failures=%d settled=%d rejected=%d still_open=%d elapsed_s=%.1f settled_per_s=%.1f%n",
            banks.size(), total, admitted.get(), admissionFailures.get(), answeredCount.get(), answerFailures.get(), settled, rejected, open, elapsed, settled / elapsed);
        if (!lat.isEmpty())
            System.out.printf(Locale.ROOT, "STRESS LATENCY (bank submits pacs.008 -> settled, incl. receiving bank's reply): p50_ms=%d p95_ms=%d p99_ms=%d max_ms=%d%n",
                pct(lat, 0.50), pct(lat, 0.95), pct(lat, 0.99), lat.getLast());
        System.out.printf(Locale.ROOT, "STRESS INTEGRITY: journal_postings=%d (settled %d) double_postings=%d money_total=%s expected=%s conserved=%s reserved=%s open_amount=%s reconcile=%s avg_lock_waiters=%.2f%n",
            postings, settled, doubles, held.toPlainString(), expected.toPlainString(), held.compareTo(expected) == 0, reserved.toPlainString(), pending.toPlainString(), reconciles, avgLockWaiters);
        System.out.println("STRESS MESSAGE OUTCOMES:" + results);
        System.out.println("STRESS DEADLINE: receiving banks have payee_response_deadline_seconds="
            + count(owner, "SELECT value FROM ipn_settings WHERE key='payee_response_deadline_seconds'")
            + " s; overdue sweeps that moved payments to PENDING_INQUIRY are counted in clearing-audit.jsonl (clearing.sweep)");
        System.out.println("STRESS CLIENT ERRORS: " + failureKinds);
        System.out.println("STRESS ARTIFACTS: " + work);
    }

    // ---------------------------------------------------------------- ISO 20022 fixtures (as in IsoChecks)

    private static String credit(Pay p) {
        String g = "<GrpHdr><MsgId>" + p.msg() + "</MsgId><CreDtTm>" + p.at() + "</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>" + p.amount() + "</CtrlSum><TtlIntrBkSttlmAmt Ccy=\"GHS\">" + p.amount()
            + "</TtlIntrBkSttlmAmt><IntrBkSttlmDt>" + p.at().atZone(ZoneId.of("Africa/Accra")).toLocalDate() + "</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
            + agent("InstgAgt", p.sender().id()) + agent("InstdAgt", p.receiver().id()) + "</GrpHdr>";
        String t = "<CdtTrfTxInf><PmtId><EndToEndId>" + p.end() + "</EndToEndId><TxId>" + p.tx() + "</TxId><UETR>" + p.id() + "</UETR></PmtId><IntrBkSttlmAmt Ccy=\"GHS\">" + p.amount()
            + "</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Test Sender</Nm></Dbtr><DbtrAcct><Id><Othr><Id>TEST1</Id></Othr></Id></DbtrAcct>" + agent("DbtrAgt", p.sender().id())
            + agent("CdtrAgt", p.receiver().id()) + "<Cdtr><Nm>Test Receiver</Nm></Cdtr><CdtrAcct><Id><Othr><Id>TEST2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>";
        String context = "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\"><Channel>DIGITAL</Channel><PayeeAddedAt>UNKNOWN</PayeeAddedAt></CustomerSecurity></Envlp></SplmtryData>";
        return doc(IsoProfile.CREDIT, "FIToFICstmrCdtTrf", g + t + context);
    }
    private static String status(Pay p, String msgId, Instant created) {
        String original = "<OrgnlGrpInf><OrgnlMsgId>" + p.msg() + "</OrgnlMsgId><OrgnlMsgNmId>" + IsoProfile.CREDIT + "</OrgnlMsgNmId></OrgnlGrpInf><OrgnlEndToEndId>" + p.end()
            + "</OrgnlEndToEndId><OrgnlTxId>" + p.tx() + "</OrgnlTxId><OrgnlUETR>" + p.id() + "</OrgnlUETR>";
        return doc(IsoProfile.STATUS, "FIToFIPmtStsRpt", "<GrpHdr><MsgId>" + msgId + "</MsgId><CreDtTm>" + created + "</CreDtTm>" + agent("InstgAgt", p.receiver().id()) + agent("InstdAgt", "IPN")
            + "</GrpHdr><TxInfAndSts>" + original + "<TxSts>ACSP</TxSts></TxInfAndSts>");
    }
    private static String agent(String role, String actor) { return "<" + role + "><FinInstnId><ClrSysMmbId><MmbId>" + actor + "</MmbId></ClrSysMmbId></FinInstnId></" + role + ">"; }
    private static String doc(String version, String root, String payload) { return "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:" + version + "\"><" + root + ">" + payload + "</" + root + "></Document>"; }
    private static String id() { return UUID.randomUUID().toString().replace("-", ""); }

    // ---------------------------------------------------------------- helpers

    private static byte[] sign(String alg, KeyPair k, HybridVerifier.Message m) throws Exception {
        var s = Signature.getInstance(alg); s.initSign(k.getPrivate()); s.update(HybridVerifier.signingInput(m)); return s.sign();
    }
    private void fail(String kind) { failureKinds.computeIfAbsent(kind, k -> new AtomicInteger()).incrementAndGet(); }
    private static int count(DataSource db, String sql) throws SQLException { return scalar(db, sql).intValue(); }
    private static BigDecimal scalar(DataSource db, String sql) throws SQLException {
        try (var c = db.getConnection(); var s = c.createStatement(); var r = s.executeQuery(sql)) { r.next(); var v = r.getBigDecimal(1); return v == null ? BigDecimal.ZERO : v; }
    }
    private static long pct(List<Long> sorted, double q) { return sorted.get(Math.min(sorted.size() - 1, (int) Math.ceil(sorted.size() * q) - 1)); }
    private static void sleep(long ms) { try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }
    private static int arg(String[] args, int i, int fallback) { return args.length > i ? Integer.parseInt(args[i]) : fallback; }
}
