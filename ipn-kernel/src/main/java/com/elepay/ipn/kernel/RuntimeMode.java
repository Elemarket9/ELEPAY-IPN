package com.elepay.ipn.kernel;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * The one place that reads IPN_ENV. Every role states which modes it may run in; anything else refuses to start.
 * <ul>
 *   <li>{@code DEVELOPMENT}: the current system (loopback listeners, software key files, local databases).</li>
 *   <li>{@code PRODUCTION}: only roles that declare it may start, and only after {@link #requireProductionReady}
 *       finds no development-only component in the environment.</li>
 * </ul>
 * A missing or unknown IPN_ENV is not treated as either: it fails closed.
 */
public enum RuntimeMode {
    DEVELOPMENT, PRODUCTION;

    /** Signing backends that keep private keys in a device: a PKCS#11 token, or a registered vendor or signer provider. */
    public static boolean tokenBackend(String backend){return "pkcs11".equals(backend)||"provider".equals(backend);}

    /** Parses an IPN_ENV value strictly (exact lower-case name). */
    public static RuntimeMode parse(String value) {
        if (value != null) for (var mode : values()) if (mode.name().toLowerCase(Locale.ROOT).equals(value)) return mode;
        throw new IllegalStateException("IPN_ENV must be \"development\" or \"production\"; refusing to start");
    }

    /** The mode of this process. Throws if IPN_ENV is missing or unknown. */
    public static RuntimeMode current() { return parse(System.getenv("IPN_ENV")); }

    /** True only when IPN_ENV is exactly "production". Never throws (for defence-in-depth checks). */
    public static boolean isProduction() { return "production".equals(System.getenv("IPN_ENV")); }

    /** Refuses to continue unless this process runs in one of {@code allowed}. Returns the current mode. */
    public static RuntimeMode require(RuntimeMode... allowed) {
        var mode = current();
        if (!Arrays.asList(allowed).contains(mode)) {
            String caller = StackWalker.getInstance().walk(s -> s.skip(2).findFirst()
                .map(f -> f.getClassName().substring(f.getClassName().lastIndexOf('.') + 1)).orElse("this role"));
            throw new IllegalStateException(caller + " runs only with IPN_ENV=" + names(allowed)
                + "; it is a development-only component and production refuses it");
        }
        if(mode==DEVELOPMENT){
            var env=System.getenv();
            if(env.containsKey("IPN_NETWORK_ID")||tokenBackend(env.get("IPN_RESPONSE_BACKEND"))||tokenBackend(env.get("IPN_FINALITY_BACKEND")))
                throw new IllegalStateException("development entry point refuses production network identity or token backend");
        }
        return mode;
    }

    /**
     * Development-only components found in {@code env}. Empty means the environment may start in production.
     * Checks: no software key files, the response signer is a hardware token, every database URL verifies the
     * server certificate (loopback included), and the gateway binds a real interface.
     */
    public static List<String> productionProblems(Map<String, String> env) {
        var problems = new ArrayList<String>();
        if(("production".equals(env.get("IPN_ENV"))||env.containsKey("IPN_NETWORK_ID"))
            && !SigningDomain.validNetworkId(env.get("IPN_NETWORK_ID")))
            problems.add("IPN_NETWORK_ID must be an explicit lowercase network identifier");
        for (var e : new TreeMap<>(env).entrySet()) {
            String key = e.getKey(), value = e.getValue() == null ? "" : e.getValue();
            if (!key.startsWith("IPN_")) continue;
            if (key.endsWith("_PKCS8"))
                problems.add(key + " names a software private key file; production keys live in a hardware token");
            if ((key.endsWith("_PASSWORD_FILE") || key.endsWith("_PIN_FILE"))) {
                try { SecretFiles.requirePrivate(java.nio.file.Path.of(value)); }
                catch (java.io.IOException | RuntimeException unsafe) {
                    problems.add(key + " must name an owner-readable private regular file (0400 or 0600; no symlinks)");
                }
            }
            if (key.endsWith("_BACKEND") && "development-file".equals(value)
                    && !List.of("IPN_RESPONSE_BACKEND","IPN_FINALITY_BACKEND").contains(key))
                problems.add(key + " is a development-file backend");
            if (key.endsWith("_PASSWORD"))
                problems.add(key + " must be supplied through a private password file in production");
            if (key.endsWith("_URL") && (value.startsWith("jdbc:postgresql:") || key.endsWith("_DB_URL") || key.equals("IPN_OWNER_URL"))) {
                try { Database.requireProductionUrl(key,value); }
                catch (IllegalStateException unsafe) { problems.add(unsafe.getMessage()); }
            }
        }
        for (String name : List.of("IPN_RESPONSE_BACKEND", "IPN_FINALITY_BACKEND")) {
            String backend = env.get(name);
            if (backend != null && !tokenBackend(backend))
                problems.add(name + " must be pkcs11 or provider in production");
        }
        if (env.containsKey("IPN_ISO_BIZ_SVC")) {
            String bizSvc = env.get("IPN_ISO_BIZ_SVC");
            if (bizSvc == null || bizSvc.isBlank() || !Settings.TextKey.ISO_BIZ_SVC.isValid(bizSvc.trim())
                    || bizSvc.trim().toLowerCase(Locale.ROOT).contains(".dev."))
                problems.add("IPN_ISO_BIZ_SVC must be a valid non-dev ISO 20022 business service identifier in production");
        }
        try {
            if (!HealthServer.isPrivateBind(HealthServer.bindAddress(env.get("IPN_HEALTH_BIND"))))
                problems.add("IPN_HEALTH_BIND must be loopback, RFC1918/CGNAT IPv4 or unique-local IPv6 in production");
        } catch (java.io.IOException | RuntimeException invalid) {
            problems.add("IPN_HEALTH_BIND must be a literal private or loopback IP address");
        }
        return problems;
    }

    /** Refuses to start unless the process is in production mode and {@link #productionProblems} finds nothing. */
    public static void requireProductionReady(Map<String, String> env) {
        if (!"production".equals(env.get("IPN_ENV"))) throw new IllegalStateException("production entry point requires IPN_ENV=production");
        var problems = productionProblems(env);
        if (!problems.isEmpty())
            throw new IllegalStateException("production refuses development-only components:\n  - " + String.join("\n  - ", problems));
    }

    private static String names(RuntimeMode... modes) {
        var out = new ArrayList<String>();
        for (var m : modes) out.add(m.name().toLowerCase(Locale.ROOT));
        return String.join(" or ", out);
    }
}
