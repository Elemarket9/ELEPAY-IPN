package com.elepay.ipn.authority;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.HybridVerifier;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class IndependentAuthorityFailClosedTest {
    /** Subprocess probe so IPN_ENV=production and IPN_ISO_BIZ_SVC are exercised with real System.getenv(). */
    public static final class IsoEnvelopeProbe {
        public static void main(String[] args) throws Exception {
            new IsoEnvelope(new IsoProfile());
            System.out.println("CONSTRUCTED");
        }
    }

    private static String effectiveClassPath() {
        var cl = IndependentAuthorityFailClosedTest.class.getClassLoader();
        if (cl instanceof java.net.URLClassLoader ucl) {
            var joiner = new java.util.StringJoiner(java.io.File.pathSeparator);
            for (var url : ucl.getURLs()) {
                try { joiner.add(Path.of(url.toURI()).toString()); }
                catch (java.net.URISyntaxException ignored) {}
            }
            String joined = joiner.toString();
            if (!joined.isEmpty()) return joined;
        }
        return System.getProperty("java.class.path");
    }

    private static ProcessResult runProbe(String bizSvc) throws Exception {
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String cp = effectiveClassPath();
        var pb = new ProcessBuilder(javaBin, "-cp", cp, IsoEnvelopeProbe.class.getName());
        pb.redirectErrorStream(true);
        var env = pb.environment();
        env.put("IPN_ENV", "production");
        env.put("IPN_NETWORK_ID", "prod-iso-envelope-test");
        if (bizSvc == null) env.remove("IPN_ISO_BIZ_SVC");
        else env.put("IPN_ISO_BIZ_SVC", bizSvc);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(p.waitFor(30, TimeUnit.SECONDS), "probe timed out");
        return new ProcessResult(p.exitValue(), out);
    }

    private record ProcessResult(int exitCode, String output) {}

    @Test void isoEnvelopeFailsClosedInProductionWithoutBizSvc() throws Exception {
        var unset = runProbe(null);
        assertNotEquals(0, unset.exitCode(), "expected failure when IPN_ISO_BIZ_SVC unset: " + unset.output());
        assertTrue(unset.output().contains("IPN_ISO_BIZ_SVC"), unset.output());

        var devSvc = runProbe("elepay.ipn.dev.v1");
        assertNotEquals(0, devSvc.exitCode(), "expected failure when IPN_ISO_BIZ_SVC contains .dev.: " + devSvc.output());
        assertTrue(devSvc.output().contains(".dev."), devSvc.output());

        var valid = runProbe("elepay.ipn.prod.v1");
        assertEquals(0, valid.exitCode(), "expected success with valid production BizSvc: " + valid.output());
        assertTrue(valid.output().contains("CONSTRUCTED"), valid.output());
    }

    @Test void authorityDoesNotCommitIgnoredOnIllegalStateException() {
        var msg = new HybridVerifier.Message("BANK-A", "k1", "pacs.008", UUID.randomUUID(), Instant.now(), new byte[]{1, 2, 3});
        var misconfigured = new IndependentAuthority(null, (op, actor, ts, body) -> {
            throw new IllegalStateException("IPN_ISO_BIZ_SVC must be explicitly configured in production");
        }, false, null);
        Map<String, String> fields = new LinkedHashMap<>();
        IllegalStateException ex = assertThrows(IllegalStateException.class, () -> misconfigured.classify("BANK-A", msg, fields));
        assertTrue(ex.getMessage().contains("IPN_ISO_BIZ_SVC"));

        var malformedClearing = new IndependentAuthority(null, (op, actor, ts, body) -> {
            throw new ClearingException("invalid_iso");
        }, false, null);
        Map<String, String> f1 = new LinkedHashMap<>();
        assertEquals("IGNORED", malformedClearing.classify("BANK-A", msg, f1));
        assertEquals(Map.of("operation", "pacs.008"), f1);

        var malformedIo = new IndependentAuthority(null, (op, actor, ts, body) -> {
            throw new IOException("truncated xml");
        }, false, null);
        Map<String, String> f2 = new LinkedHashMap<>();
        assertEquals("IGNORED", malformedIo.classify("BANK-A", msg, f2));
        assertEquals(Map.of("operation", "pacs.008"), f2);
    }
}
