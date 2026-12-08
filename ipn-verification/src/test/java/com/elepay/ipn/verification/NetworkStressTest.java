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
 * host. Arguments: banks perBank lanes authorities senders responders maxAmount [mix].
 *
 * mix=scenario (perBank a multiple of 100) gives every bank, per 100 payments: 75 ordinary payments; 10 large
 * payments that raise a customer fraud alert, of which the sending bank approves 7 after a customer callback and
 * declines 3 as fraud; 5 the receiving bank rejects; 5 with a forged signature; 5 above the bank's per-transfer
 * limit. The report checks that every category ends exactly as it should.
 */
public final class NetworkStressTest {
    record Bank(String id, String cert, KeyPair pq, KeyPair ec, KeyPair reviewPq, KeyPair reviewEc, ParticipantAuthenticator gate) {}
    enum Kind { NORMAL, ALERT_APPROVE, ALERT_DENY, RECEIVER_REJECT, FORGED, OVER_LIMIT }
    record Pay(UUID id, String msg, String end, String tx, Instant at, Bank sender, Bank receiver, String amount, Kind kind) {}
    private final Set<UUID> reviewed = ConcurrentHashMap.newKeySet();
    private final AtomicInteger reviews = new AtomicInteger(), forgedRefused = new AtomicInteger(), forgedAdmitted = new AtomicInteger(),
        refusedAtGateway = new AtomicInteger();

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
        boolean scenario = args.length > 7 && "scenario".equals(args[7]);
        if (scenario && perBank % 100 != 0) throw new IllegalArgumentException("scenario needs transfers_per_bank in multiples of 100");
        if (banks < 2 || banks > 500 || perBank < 1 || lanes < 1 || authorities < 1 || authorities > 4 || senders < 1 || responders < 1 || maxAmount < 1)
            throw new IllegalArgumentException("invalid stress profile");
        new NetworkStressTest().run(banks, perBank, lanes, authorities, senders, responders, maxAmount, scenario);
        System.exit(0);
    }

    private boolean scenario;
    private void run(int bankCount, int perBank, int lanes, int authorityCount, int senderThreads, int responderThreads, int maxAmount, boolean scenario) throws Exception {
        this.scenario = scenario;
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
            try { NativeClearingService.runDevelopmentWorker(b.id(), clearingPool, lanes); }
            catch (Exception e) { System.err.println("clearing worker " + b.id() + " stopped: " + e); }
        });
        Thread.sleep(3000);   // let workers and authorities open their listeners

        // Every bank sends perBank payments to random other banks; all banks start together, interleaved.
        var random = new Random(2026);
        var plan = new ArrayList<Pay>(total);
        var kinds = new java.util.HashMap<String, List<Kind>>();
        for (var s : banks) {
            var mine = new ArrayList<Kind>();
            for (int i = 0; i < perBank; i++) {
                int k = i % 100;
                mine.add(!scenario || k < 75 ? Kind.NORMAL : k < 82 ? Kind.ALERT_APPROVE : k < 85 ? Kind.ALERT_DENY
                    : k < 90 ? Kind.RECEIVER_REJECT : k < 95 ? Kind.FORGED : Kind.OVER_LIMIT);
            }
            java.util.Collections.shuffle(mine, random);      // failures and alerts arrive mixed in with ordinary traffic
            kinds.put(s.id(), mine);
        }
        for (int round = 0; round < perBank; round++)
            for (var s : banks) {
                Bank r; do { r = banks.get(random.nextInt(banks.size())); } while (r == s);
                Kind kind = kinds.get(s.id()).get(round);
                long cents = switch (kind) {
                    case ALERT_APPROVE, ALERT_DENY -> 15_000_000L + (long) (random.nextDouble() * 35_000_000L);   // 150,000-500,000 GHS
                    case OVER_LIMIT -> 200_000_000L;                                                              // 2,000,000 GHS
                    default -> 100 + (long) (random.nextDouble() * (maxAmount * 100L - 100));
                };
                plan.add(new Pay(UUID.randomUUID(), id(), id(), id(), null, s, r, BigDecimal.valueOf(cents, 2).toPlainString(), kind));
            }
        var runtime = Database.pooled("IPN_DB", "stress-monitor", 4);
        long started = System.nanoTime();
        var responder = Executors.newFixedThreadPool(responderThreads, Thread.ofPlatform().daemon().name("stress-responder-", 0).factory());
        // The observer reads as the owner: fraud-review state is deliberately hidden from the clearing runtime role.
        // (A real bank sees its own alerts and review outcomes through its gateway.)
        var watcher = Thread.ofPlatform().daemon().name("stress-watch").start(() -> watchAndAnswer(owner, responder));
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
            int unresolved = total - admissionFailures.get() - forgedRefused.get() - refusedAtGateway.get() - (scenario ? overLimitDone(owner) : 0);
            if (done >= unresolved && send.isTerminated()) break;
            if (System.nanoTime() - lastProgress > TimeUnit.MINUTES.toNanos(3)) { System.out.println("STALLED: no payment became final for 3 minutes"); break; }
        }
        double elapsed = (System.nanoTime() - started) / 1e9;
        watcher.interrupt();
        try {
            report(runtime, banks, total, elapsed, lockSamples.get() / (double) Math.max(1, samples.get()), work);
        } finally {
            for (var a : authorities) a.destroy();
        }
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
            // Alerts: payments of 100,000 GHS or more need the sending bank's customer confirmation (scenario mode).
            String large = scenario ? "100000" : "100000000";
            s.execute("INSERT INTO customer_risk_policy(participant,large_amount,new_payee_amount,flood_count,flood_amount) SELECT id," + large + "," + large + ",1000,1000000000 FROM participants WHERE id LIKE 'STRESS-%'");
            for (String id : ids) s.execute("SELECT ipn_set_position_stripes('" + id + "',8)");
        }
        var banks = new ArrayList<Bank>();
        var ec = KeyPairGenerator.getInstance("EC"); ec.initialize(new ECGenParameterSpec("secp256r1"));
        var pqGen = KeyPairGenerator.getInstance("ML-DSA-65");
        var profile = new IsoProfile();
        for (String id : ids) {
            byte[] fp = new byte[32]; new java.security.SecureRandom().nextBytes(fp);
            String cert = HexFormat.of().formatHex(fp);
            KeyPair pq = pqGen.generateKeyPair(), e = ec.generateKeyPair(), rpq = pqGen.generateKeyPair(), rec = ec.generateKeyPair();
            try (var c = owner.getConnection()) {
                try (var p = c.prepareStatement("INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES(?,?,now()-interval '1 hour',now()+interval '2 days')")) {
                    p.setString(1, cert); p.setString(2, id); p.executeUpdate(); }
                try (var p = c.prepareStatement("INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,'iso-test',?,?,now()-interval '1 hour',now()+interval '2 days')")) {
                    p.setString(1, id); p.setBytes(2, pq.getPublic().getEncoded()); p.setBytes(3, e.getPublic().getEncoded()); p.executeUpdate(); }
                // A separate key that may only sign customer-review decisions (V032/V033).
                try (var p = c.prepareStatement("INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,'review-test',?,?,now()-interval '1 hour',now()+interval '2 days')")) {
                    p.setString(1, id); p.setBytes(2, rpq.getPublic().getEncoded()); p.setBytes(3, rec.getPublic().getEncoded()); p.executeUpdate(); }
                try (var p = c.prepareStatement("INSERT INTO customer_review_authorities VALUES(?,'review-test')")) { p.setString(1, id); p.executeUpdate(); }
            }
            var config = new com.zaxxer.hikari.HikariConfig();
            config.setDataSource(mandates.gatewayLogin(id)); config.setPoolName("gw-" + id);
            config.setMaximumPoolSize(3); config.setMinimumIdle(0); config.setRegisterMbeans(false);
            var gate = mandates.gateway(new com.zaxxer.hikari.HikariDataSource(config), DebitMandates.iso20022(profile));
            banks.add(new Bank(id, cert, pq, e, rpq, rec, gate));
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
        var p = new Pay(planned.id(), planned.msg(), planned.end(), planned.tx(), Instant.now(), planned.sender(), planned.receiver(), planned.amount(), planned.kind());
        payments.put(p.id(), p);
        // A distinct creditor account per payment: this is load, not a flood on one customer.
        String xml = credit(p).replace("<Id>TEST2</Id>", "<Id>P" + p.id().toString().replace("-", "").substring(0, 24) + "</Id>");
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                long at = System.currentTimeMillis();
                boolean ok = admit(p.sender(), "pacs.008", p.receiver().id(), p.msg(), p.at(), xml, p.kind() == Kind.FORGED);
                if (p.kind() == Kind.FORGED) { (ok ? forgedAdmitted : forgedRefused).incrementAndGet(); return; }
                if (ok) { admittedAtMillis.put(p.id(), at); admitted.incrementAndGet(); return; }
                if (p.kind() == Kind.OVER_LIMIT) { refusedAtGateway.incrementAndGet(); return; }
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
                    "SELECT t.id,t.payload_hash,EXISTS(SELECT 1 FROM customer_review_decisions d WHERE d.transfer=t.id) FROM transfers t "
                    + "WHERE t.state IN ('AWAITING','PENDING_INQUIRY') AND t.receiver LIKE 'STRESS-%'"); var r = s.executeQuery()) {
                while (r.next()) {
                    UUID id = r.getObject(1, UUID.class);
                    var p = payments.get(id);
                    if (p == null) continue;
                    boolean alert = p.kind() == Kind.ALERT_APPROVE || p.kind() == Kind.ALERT_DENY;
                    // A fraud alert holds the payment: the sending bank calls its customer and signs a decision first;
                    // the receiving bank answers once that decision is on record.
                    if (alert && !r.getBoolean(3)) {
                        String hash = r.getString(2);
                        if (reviewed.add(id)) responder.submit(() -> review(p, hash));
                        continue;
                    }
                    if (answered.add(id)) responder.submit(() -> answer(p));
                }
            } catch (SQLException e) { fail("watch " + e.getSQLState()); }
            sleep(50);
        }
    }

    private void answer(Pay p) {
        // The receiving bank answers now, stamped now: under a backlog the original payment time may be minutes old.
        Instant now = Instant.now();
        boolean reject = p.kind() == Kind.RECEIVER_REJECT || p.kind() == Kind.ALERT_DENY;
        String msgId = id(), xml = status(p, msgId, now, reject ? "RJCT" : "ACSP", reject ? "AC01" : null);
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
        return admit(b, op, target, msgId, created, xml, false);
    }
    private boolean admit(Bank b, String op, String target, String msgId, Instant created, String xml, boolean forge) throws Exception {
        byte[] header = IsoEnvelope.header(b.id(), target, IsoProfile.versionFor(op), msgId, created);
        var m = new HybridVerifier.Message(b.id(), "iso-test", op, UUID.randomUUID(), Instant.now(), IsoEnvelope.pack(header, xml.getBytes(StandardCharsets.UTF_8)));
        byte[] pq = sign("ML-DSA-65", b.pq(), m);
        if (forge) pq[pq.length / 2] ^= 0x01;     // an attacker's altered post-quantum signature
        return b.gate().authenticateTrustedFingerprint(b.id(), b.cert(), m, pq, sign("SHA256withECDSA", b.ec(), m));
    }

    /** The sending bank's customer-review decision, signed with its separate review key. */
    private void review(Pay p, String payloadHash) {
        String body = p.kind() == Kind.ALERT_APPROVE
            ? p.id() + "|APPROVE|" + UUID.randomUUID() + "|REGISTERED_CONTACT_CALLBACK|" + Instant.now() + "|" + payloadHash
            : p.id() + "|DENY|" + UUID.randomUUID();
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                var m = new HybridVerifier.Message(p.sender().id(), "review-test", "ipn.customer.review", UUID.randomUUID(), Instant.now(), body.getBytes(StandardCharsets.UTF_8));
                if (p.sender().gate().authenticateTrustedFingerprint(p.sender().id(), p.sender().cert(), m, sign("ML-DSA-65", p.sender().reviewPq(), m), sign("SHA256withECDSA", p.sender().reviewEc(), m))) {
                    reviews.incrementAndGet(); return;
                }
                fail("review refused at admission"); return;
            } catch (SQLException e) { fail("review " + e.getSQLState()); sleep(200L * (attempt + 1)); }
            catch (Exception e) { fail("review " + e.getClass().getSimpleName()); return; }
        }
        reviewed.remove(p.id());
    }

    /** Over-limit instructions refused by clearing. Refusals carry no UETR, so count them by bank and error code. */
    private int overLimitDone(DataSource runtime) throws SQLException {
        try (var c = runtime.getConnection(); var p = c.prepareStatement(
                "SELECT count(*) FROM iso_processing_results WHERE participant LIKE 'STRESS-%' AND error_code='transfer_limit'");
             var r = p.executeQuery()) { r.next(); return r.getInt(1); }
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
        long auditStarted = System.nanoTime();
        boolean reconciles = new JdbcClearingStore(runtime).reconcile();
        System.out.printf(Locale.ROOT, "STRESS AUDIT: elapsed_ms=%d reconciled=%b%n",
            TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - auditStarted), reconciles);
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
        reportStages(settled);
        System.out.println("STRESS MESSAGE OUTCOMES:" + results);
        System.out.println("STRESS DEADLINE: receiving banks have payee_response_deadline_seconds="
            + count(owner, "SELECT value FROM ipn_settings WHERE key='payee_response_deadline_seconds'")
            + " s; overdue sweeps that moved payments to PENDING_INQUIRY are counted in clearing-audit.jsonl (clearing.sweep)");
        boolean outcomesOk = !scenario || scenarioReport(owner);
        System.out.println("STRESS CLIENT ERRORS: " + failureKinds);
        System.out.println("STRESS ARTIFACTS: " + work);
        if (!reconciles || !outcomesOk || postings != settled || doubles != 0 || open != 0
            || held.compareTo(expected) != 0 || reserved.signum() != 0 || pending.signum() != 0
            || admissionFailures.get() != 0 || answerFailures.get() != 0
            || settled + rejected + forgedRefused.get() + refusedAtGateway.get() + (scenario ? overLimitDone(owner) : 0) != total) {
            throw new IllegalStateException("stress run failed integrity or completion checks");
        }
    }

    /** Diagnostic only: split settlement latency at durable milestones using one database clock. */
    private void reportStages(int settled)throws SQLException {
        String[] stages={"credit_authority","authority_to_reserve","reserve_to_reply","reply_authority","authority_to_settle"};
        var samples=new ArrayList<List<Long>>();
        for(String stage:stages)samples.add(new ArrayList<>());
        try(var c=owner.getConnection();var p=c.prepareStatement("""
                SELECT (extract(epoch FROM (credit.created_at - admission.accepted_at))*1000)::bigint,
                       (extract(epoch FROM (t.created_at - credit.created_at))*1000)::bigint,
                       (extract(epoch FROM (reply.accepted_at - t.created_at))*1000)::bigint,
                       (extract(epoch FROM (decision.created_at - reply.accepted_at))*1000)::bigint,
                       (extract(epoch FROM (t.decided_at - decision.created_at))*1000)::bigint
                FROM transfers t
                JOIN authenticated_requests admission ON (admission.participant,admission.request_id)=(t.sender,t.source_request)
                JOIN financial_authorizations credit USING (participant,request_id)
                JOIN iso_processing_results result ON result.uetr=t.id AND result.participant=t.receiver AND result.status='ACSC'
                JOIN authenticated_requests reply ON (reply.participant,reply.request_id)=(result.participant,result.request_id)
                  AND reply.operation='pacs.002'
                JOIN financial_authorizations decision ON (decision.participant,decision.request_id)=(reply.participant,reply.request_id)
                WHERE t.sender LIKE 'STRESS-%' AND t.state='SETTLED_FINAL'
                """);var r=p.executeQuery()){
            while(r.next())for(int i=0;i<stages.length;i++)samples.get(i).add(r.getLong(i+1));
        }
        for(int i=0;i<stages.length;i++){
            var data=samples.get(i);data.sort(null);
            if(!data.isEmpty())System.out.printf(Locale.ROOT,
                "STRESS STAGE: %s samples=%d/%d p50_ms=%d p95_ms=%d p99_ms=%d%n",
                stages[i],data.size(),settled,pct(data,0.50),pct(data,0.95),pct(data,0.99));
        }
    }

    private boolean scenarioReport(DataSource runtime) throws SQLException {
        System.out.println("STRESS SCENARIO (expected outcome per category):");
        boolean allOk = true;
        for (Kind k : Kind.values()) {
            var ids = payments.values().stream().filter(p -> p.kind() == k).map(Pay::id).toList();
            if (ids.isEmpty()) continue;
            int settledN, rejectedN, transfersN, journalN, holds;
            try (var c = runtime.getConnection(); var p = c.prepareStatement("""
                    SELECT count(*) FILTER (WHERE t.state='SETTLED_FINAL'), count(*) FILTER (WHERE t.state='REJECTED'), count(t.id),
                           (SELECT count(*) FROM journal j WHERE j.transfer = ANY(?)),
                           (SELECT count(*) FROM customer_review_requirements q WHERE q.transfer = ANY(?))
                    FROM unnest(?::uuid[]) u(id) LEFT JOIN transfers t ON t.id=u.id""")) {
                var arr = c.createArrayOf("uuid", ids.toArray());
                p.setArray(1, arr); p.setArray(2, arr); p.setArray(3, arr);
                try (var r = p.executeQuery()) { r.next(); settledN = r.getInt(1); rejectedN = r.getInt(2); transfersN = r.getInt(3); journalN = r.getInt(4); holds = r.getInt(5); }
            }
            int n = ids.size();
            String verdict; boolean ok;
            switch (k) {
                case NORMAL -> { ok = settledN == n && journalN == n && holds == 0; verdict = "all settled, one posting each, no fraud hold"; }
                case ALERT_APPROVE -> { ok = settledN == n && journalN == n && holds == n; verdict = "fraud hold raised, customer approved, settled"; }
                case ALERT_DENY -> { ok = rejectedN == n && journalN == 0 && holds == n; verdict = "fraud hold raised, declined as fraud, rejected, nothing posted"; }
                case RECEIVER_REJECT -> { ok = rejectedN == n && journalN == 0; verdict = "rejected by receiving bank, funds released"; }
                case FORGED -> { ok = transfersN == 0 && forgedAdmitted.get() == 0 && forgedRefused.get() == n; verdict = "refused at the gateway, never admitted"; }
                case OVER_LIMIT -> { ok = transfersN == 0; verdict = "refused, nothing reserved"; }
                default -> throw new IllegalStateException();
            }
            allOk &= ok;
            System.out.printf(Locale.ROOT, "  %-16s n=%5d settled=%5d rejected=%5d no_transfer=%5d postings=%5d fraud_holds=%5d -> %s: %s%n",
                k, n, settledN, rejectedN, n - transfersN, journalN, holds, ok ? "OK" : "WRONG", verdict);
        }
        System.out.printf(Locale.ROOT, "  reviews_signed=%d forged_refused=%d forged_admitted=%d over_limit_refused_at_gateway=%d over_limit_refused_by_clearing=%d%n",
            reviews.get(), forgedRefused.get(), forgedAdmitted.get(), refusedAtGateway.get(), overLimitDone(runtime));
        System.out.println("STRESS SCENARIO VERDICT: " + (allOk ? "every category ended exactly as expected" : "SOME CATEGORY ENDED WRONGLY"));
        return allOk;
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
    private static String status(Pay p, String msgId, Instant created, String code, String reason) {
        String original = "<OrgnlGrpInf><OrgnlMsgId>" + p.msg() + "</OrgnlMsgId><OrgnlMsgNmId>" + IsoProfile.CREDIT + "</OrgnlMsgNmId></OrgnlGrpInf><OrgnlEndToEndId>" + p.end()
            + "</OrgnlEndToEndId><OrgnlTxId>" + p.tx() + "</OrgnlTxId><OrgnlUETR>" + p.id() + "</OrgnlUETR>";
        return doc(IsoProfile.STATUS, "FIToFIPmtStsRpt", "<GrpHdr><MsgId>" + msgId + "</MsgId><CreDtTm>" + created + "</CreDtTm>" + agent("InstgAgt", p.receiver().id()) + agent("InstdAgt", "IPN")
            + "</GrpHdr><TxInfAndSts>" + original + "<TxSts>" + code + "</TxSts>"
            + (reason == null ? "" : "<StsRsnInf><Rsn><Cd>" + reason + "</Cd></Rsn></StsRsnInf>") + "</TxInfAndSts>");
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
