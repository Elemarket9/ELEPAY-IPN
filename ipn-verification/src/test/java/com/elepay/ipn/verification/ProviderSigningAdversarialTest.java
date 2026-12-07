package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.RuntimeMode;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStoreSpi;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureSpi;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The "provider" signing backend (an HSM vendor's own JCA provider, or the sandbox's separate signer). The JDK's
 * SunPKCS11 bridge cannot sign ML-DSA, so this is how an ML-DSA-capable device is reached. The test provider here keeps
 * keys behind non-exportable handles, like a device; variants that leak keys or sign wrongly must be refused.
 */
@DisplayName("vendor signing provider backend")
class ProviderSigningAdversarialTest {
    @BeforeAll static void register() throws Exception {
        Security.addProvider(new TestDevice("IpnTestDevice", Mode.GOOD));
        Security.addProvider(new TestDevice("IpnLeakyDevice", Mode.EXPORTABLE));
        Security.addProvider(new TestDevice("IpnWrongDevice", Mode.WRONG_SIGNATURE));
    }
    @AfterAll static void unregister() {
        for (String name : new String[]{"IpnTestDevice", "IpnLeakyDevice", "IpnWrongDevice"}) Security.removeProvider(name);
    }

    @Test @DisplayName("device-held ML-DSA-65 and ECDSA keys sign through the provider and pass the self-test")
    void deviceKeysSign() throws Exception {
        var backend = ResponseSigningBackend.provider("IpnTestDevice", "IpnDevice", "pin".toCharArray(), "pq", "ec");
        assertTrue(backend.tokenBacked());
        byte[] message = "pacs.002 response".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        var verify = Signature.getInstance("ML-DSA-65");
        verify.initVerify(TestDevice.KEYS.get("pq").getPublic()); verify.update(message);
        assertTrue(verify.verify(backend.signPq(message)), "ML-DSA-65 signature verifies under the device's public key");
        assertTrue(RuntimeMode.tokenBackend("provider") && RuntimeMode.tokenBackend("pkcs11"));
        assertTrue(!RuntimeMode.tokenBackend(null) && !RuntimeMode.tokenBackend("development-file"));
        assertTrue(RuntimeMode.productionProblems(Map.of("IPN_RESPONSE_BACKEND", "provider", "IPN_FINALITY_BACKEND", "provider")).isEmpty(),
            "production preflight accepts the provider backend");
    }

    @Test @DisplayName("software, unregistered, key-leaking and wrongly signing providers are refused")
    void unsafeProvidersRefused() {
        for (String software : new String[]{"SUN", "SunEC", "SunPKCS11", "BC"})
            assertThrows(GeneralSecurityException.class, () -> ResponseSigningBackend.provider(software, "PKCS12", "x".toCharArray(), "pq", "ec"), software);
        assertThrows(GeneralSecurityException.class, () -> ResponseSigningBackend.provider("NoSuchDevice", "IpnDevice", "x".toCharArray(), "pq", "ec"));
        assertThrows(IllegalArgumentException.class, () -> ResponseSigningBackend.provider("IpnTestDevice", "IpnDevice", "x".toCharArray(), "pq", "pq"));
        assertThrows(GeneralSecurityException.class, () -> ResponseSigningBackend.provider("IpnLeakyDevice", "IpnDevice", "x".toCharArray(), "pq", "ec"));
        var wrong = assertThrows(GeneralSecurityException.class, () -> ResponseSigningBackend.provider("IpnWrongDevice", "IpnDevice", "x".toCharArray(), "pq", "ec"));
        assertTrue(wrong.getMessage().contains("self-test"), wrong.getMessage());
    }

    @Test @DisplayName("the PIN is wiped after loading")
    void pinWiped() throws Exception {
        char[] pin = "secret-pin".toCharArray();
        ResponseSigningBackend.provider("IpnTestDevice", "IpnDevice", pin, "pq", "ec");
        assertArrayEquals(new char[pin.length], pin);
    }

    // ---- a minimal device-like JCA provider: keys live in this class, callers only ever hold handles ----
    enum Mode { GOOD, EXPORTABLE, WRONG_SIGNATURE }
    static final class TestDevice extends Provider {
        private static final long serialVersionUID = 1L;
        static final Map<String, KeyPair> KEYS = new ConcurrentHashMap<>();
        static final KeyPair OTHER_PQ;
        static {
            try {
                KEYS.put("pq", KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair());
                var g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1"));
                KEYS.put("ec", g.generateKeyPair());
                OTHER_PQ = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            } catch (GeneralSecurityException e) { throw new ExceptionInInitializerError(e); }
        }
        TestDevice(String name, Mode mode) {
            super(name, "1", "test device");
            putService(new Service(this, "KeyStore", "IpnDevice", Store.class.getName(), null, null) {
                @Override public Object newInstance(Object p) { return new Store(mode); }
            });
            for (String alg : new String[]{"ML-DSA-65", "SHA256withECDSA"})
                putService(new Service(this, "Signature", alg, Sign.class.getName(), null, null) {
                    @Override public Object newInstance(Object p) { return new Sign(alg, mode); }
                });
        }
    }
    record Handle(String alias, String algorithm, boolean exportable) implements PrivateKey {
        @Override public String getAlgorithm() { return algorithm; }
        @Override public String getFormat() { return exportable ? "PKCS#8" : null; }
        @Override public byte[] getEncoded() { return exportable ? TestDevice.KEYS.get(alias).getPrivate().getEncoded() : null; }
    }
    static final class Cert extends Certificate {
        private static final long serialVersionUID = 1L;
        private final transient PublicKey key;
        Cert(PublicKey key) { super("X.509"); this.key = key; }
        @Override public byte[] getEncoded() { return key.getEncoded(); }
        @Override public void verify(PublicKey k) { throw new UnsupportedOperationException(); }
        @Override public void verify(PublicKey k, String p) { throw new UnsupportedOperationException(); }
        @Override public String toString() { return "test certificate"; }
        @Override public PublicKey getPublicKey() { return key; }
    }
    static final class Store extends KeyStoreSpi {
        private final Mode mode;
        Store(Mode mode) { this.mode = mode; }
        @Override public Key engineGetKey(String alias, char[] p) {
            var pair = TestDevice.KEYS.get(alias);
            return pair == null ? null : new Handle(alias, pair.getPrivate().getAlgorithm(), mode == Mode.EXPORTABLE);
        }
        @Override public Certificate engineGetCertificate(String alias) {
            var pair = TestDevice.KEYS.get(alias); return pair == null ? null : new Cert(pair.getPublic());
        }
        @Override public Certificate[] engineGetCertificateChain(String alias) { return new Certificate[]{engineGetCertificate(alias)}; }
        @Override public Date engineGetCreationDate(String alias) { return new Date(); }
        @Override public void engineSetKeyEntry(String a, Key k, char[] p, Certificate[] c) { throw new UnsupportedOperationException(); }
        @Override public void engineSetKeyEntry(String a, byte[] k, Certificate[] c) { throw new UnsupportedOperationException(); }
        @Override public void engineSetCertificateEntry(String a, Certificate c) { throw new UnsupportedOperationException(); }
        @Override public void engineDeleteEntry(String a) { throw new UnsupportedOperationException(); }
        @Override public Enumeration<String> engineAliases() { return Collections.enumeration(TestDevice.KEYS.keySet()); }
        @Override public boolean engineContainsAlias(String a) { return TestDevice.KEYS.containsKey(a); }
        @Override public int engineSize() { return TestDevice.KEYS.size(); }
        @Override public boolean engineIsKeyEntry(String a) { return true; }
        @Override public boolean engineIsCertificateEntry(String a) { return false; }
        @Override public String engineGetCertificateAlias(Certificate c) { return null; }
        @Override public void engineStore(OutputStream s, char[] p) { throw new UnsupportedOperationException(); }
        @Override public void engineLoad(InputStream s, char[] p) { /* a device needs no file */ }
    }
    static final class Sign extends SignatureSpi {
        private final String algorithm; private final Mode mode; private Signature inner;
        Sign(String algorithm, Mode mode) { this.algorithm = algorithm; this.mode = mode; }
        @Override protected void engineInitSign(PrivateKey key) throws java.security.InvalidKeyException {
            if (!(key instanceof Handle h)) throw new java.security.InvalidKeyException("device handle required");
            try {
                var real = mode == Mode.WRONG_SIGNATURE && algorithm.startsWith("ML-DSA") ? TestDevice.OTHER_PQ.getPrivate() : TestDevice.KEYS.get(h.alias()).getPrivate();
                inner = Signature.getInstance(algorithm, algorithm.startsWith("ML-DSA") ? "SUN" : "SunEC"); inner.initSign(real);
            } catch (GeneralSecurityException e) { throw new java.security.InvalidKeyException(e); }
        }
        @Override protected void engineInitVerify(PublicKey key) { throw new UnsupportedOperationException(); }
        @Override protected void engineUpdate(byte b) throws java.security.SignatureException { inner.update(b); }
        @Override protected void engineUpdate(byte[] b, int off, int len) throws java.security.SignatureException { inner.update(b, off, len); }
        @Override protected byte[] engineSign() throws java.security.SignatureException { return inner.sign(); }
        @Override protected boolean engineVerify(byte[] s) { throw new UnsupportedOperationException(); }
        @Override @Deprecated protected void engineSetParameter(String k, Object v) { throw new UnsupportedOperationException(); }
        @Override @Deprecated protected Object engineGetParameter(String k) { return null; }
    }
}
