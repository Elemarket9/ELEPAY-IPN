package com.elepay.ipn.kernel;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * GET /health for one role: runs that role's checks and answers 200 when every check passes, otherwise 503.
 * The body names each check as UP or DOWN and nothing more (no error text, versions or configuration); the
 * failure reason goes to standard error. Results are cached for IPN_HEALTH_CACHE_MS so probes cannot load the
 * database. Disabled unless IPN_HEALTH_PORT is set. Binds loopback, or the literal address in IPN_HEALTH_BIND
 * (for orchestrator probes); plain HTTP, so it must not be routed beyond the host or cluster network.
 */
public final class HealthServer implements AutoCloseable {
    /** One check: returns normally when healthy, throws when not. */
    @FunctionalInterface public interface Check { void run() throws Exception; }
    @FunctionalInterface public interface Metrics { String export() throws Exception; }
    private static final Pattern ADDRESS = Pattern.compile("^(\\[[0-9a-fA-F:.]+\\]|[0-9.]+)$");
    private final HttpServer server;
    private final ThreadPoolExecutor executor;
    private final String role;
    private final Map<String, Check> checks;
    private long cachedAt;
    private boolean cachedUp;
    private String cachedBody;

    public HealthServer(String role, InetSocketAddress bind, Map<String, Check> checks) throws IOException {
        this(role,bind,checks,()->"");
    }
    public HealthServer(String role,InetSocketAddress bind,Map<String,Check> checks,Metrics metrics)throws IOException {
        if (role == null || !role.matches("[a-z][a-z0-9-]{0,31}")) throw new IllegalArgumentException("role");
        if (RuntimeMode.isProduction() && !isPrivateBind(bind.getAddress()))
            throw new IllegalStateException("production health and metrics require a private or loopback bind");
        this.role = role;
        this.checks = new LinkedHashMap<>(checks);
        int queue=Settings.getInt(Settings.Key.HEALTH_QUEUE);
        if (System.getProperty("sun.net.httpserver.maxReqTime") == null)
            System.setProperty("sun.net.httpserver.maxReqTime", Long.toString(Settings.get(Settings.Key.GATEWAY_REQUEST_DEADLINE_SECONDS)));
        if (System.getProperty("sun.net.httpserver.maxRspTime") == null)
            System.setProperty("sun.net.httpserver.maxRspTime", Long.toString(Settings.get(Settings.Key.GATEWAY_RESPONSE_DEADLINE_SECONDS)));
        if (System.getProperty("sun.net.httpserver.idleInterval") == null)
            System.setProperty("sun.net.httpserver.idleInterval", Long.toString(Settings.get(Settings.Key.GATEWAY_IDLE_SECONDS)));
        server = HttpServer.create(bind, queue);
        executor=new ThreadPoolExecutor(1,1,0,TimeUnit.MILLISECONDS,new ArrayBlockingQueue<>(queue),
            Thread.ofPlatform().daemon().name("ipn-health-" + role).factory(),new ThreadPoolExecutor.AbortPolicy());
        server.setExecutor(executor);
        server.createContext("/health", x -> {
            try (x) {
                if (!"/health".equals(x.getRequestURI().getPath())) { x.sendResponseHeaders(404, -1); return; }
                if (!"GET".equals(x.getRequestMethod())) { x.sendResponseHeaders(405, -1); return; }
                boolean up; String body;
                synchronized (this) { evaluate(); up = cachedUp; body = cachedBody; }
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                x.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
                x.getResponseHeaders().set("Cache-Control", "no-store");
                x.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
                x.sendResponseHeaders(up ? 200 : 503, bytes.length);
                x.getResponseBody().write(bytes);
            }
        });
        server.createContext("/metrics", x -> {
            try (x) {
                if (!"/metrics".equals(x.getRequestURI().getPath())) { x.sendResponseHeaders(404, -1); return; }
                if (!"GET".equals(x.getRequestMethod())) { x.sendResponseHeaders(405, -1); return; }
                byte[] bytes;
                try { bytes = (OperationalMetrics.prometheus() + metrics.export()).getBytes(StandardCharsets.UTF_8); }
                catch (Exception failure) {
                    System.err.println("Metrics export " + role + " failed: "
                        + (failure instanceof java.sql.SQLException s ? s.getSQLState() : failure.getClass().getSimpleName()));
                    x.sendResponseHeaders(503, -1);
                    return;
                }
                x.getResponseHeaders().set("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
                x.getResponseHeaders().set("Cache-Control", "no-store");
                x.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
                x.sendResponseHeaders(200, bytes.length);
                x.getResponseBody().write(bytes);
            }
        });
        server.start();
    }

    private void evaluate() {
        long now = System.nanoTime();
        if (cachedBody != null && now - cachedAt < Settings.get(Settings.Key.HEALTH_CACHE_MS) * 1_000_000L) return;
        var b = new StringBuilder("{\"role\":\"").append(role).append("\",\"checks\":{");
        boolean up = true, first = true;
        for (var e : checks.entrySet()) {
            boolean ok;
            try { e.getValue().run(); ok = true; }
            catch (Exception failure) {
                ok = false;
                System.err.println("Health check " + role + "/" + e.getKey() + " failed: "
                    + (failure instanceof java.sql.SQLException s ? s.getSQLState() : failure.getClass().getSimpleName()));
            }
            up &= ok;
            b.append(first ? "" : ",").append('"').append(e.getKey()).append("\":\"").append(ok ? "UP" : "DOWN").append('"');
            first = false;
        }
        b.append("},\"status\":\"").append(up ? "UP" : "DOWN").append("\"}");
        cachedAt = now; cachedUp = up; cachedBody = b.toString();
    }

    public int port() { return server.getAddress().getPort(); }
    @Override public void close() { server.stop(0); executor.shutdownNow(); }

    /** Starts the endpoint when IPN_HEALTH_PORT is set (non-zero); returns null otherwise. */
    public static HealthServer startIfConfigured(String role, Map<String, Check> checks) throws IOException {
        return startIfConfigured(role,checks,()->"");
    }
    public static HealthServer startIfConfigured(String role,Map<String,Check> checks,Metrics metrics)throws IOException{
        int port = Settings.getInt(Settings.Key.HEALTH_PORT);
        if (port == 0) return null;
        return new HealthServer(role, new InetSocketAddress(bindAddress(System.getenv("IPN_HEALTH_BIND")), port), checks,metrics);
    }

    /** IPN_HEALTH_BIND: a literal address (no host names); loopback when unset. */
    public static InetAddress bindAddress(String value) throws IOException {
        if (value == null || value.isBlank()) return InetAddress.getLoopbackAddress();
        if (!ADDRESS.matcher(value).matches()) throw new IllegalStateException("IPN_HEALTH_BIND must be a literal IP address");
        String host = value.startsWith("[") ? value.substring(1, value.length() - 1) : value;
        return InetAddress.getByName(host);
    }

    /** Only loopback, RFC1918/RFC6598 IPv4 and RFC4193 unique-local IPv6; never wildcard or public addresses. */
    public static boolean isPrivateBind(InetAddress address) {
        if (address == null || address.isAnyLocalAddress() || address.isMulticastAddress()) return false;
        if (address.isLoopbackAddress()) return true;
        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            if (address.isSiteLocalAddress()) return true;
            return (bytes[0] & 0xff) == 100 && (bytes[1] & 0xc0) == 64;
        }
        return bytes.length == 16 && (bytes[0] & 0xfe) == 0xfc;
    }

    /** Non-loopback private bind (RFC1918/RFC6598 IPv4 or RFC4193 unique-local IPv6). */
    public static boolean isNonLoopbackPrivateBind(InetAddress address) {
        return address != null && !address.isLoopbackAddress() && isPrivateBind(address);
    }

    /** Database reachable within the statement timeout. */
    public static Check database(javax.sql.DataSource db) {
        return () -> { try (var c = db.getConnection(); var p = c.prepareStatement("SELECT 1")) {
            p.setQueryTimeout(Settings.queryTimeoutSeconds()); try (var r = p.executeQuery()) { if (!r.next()) throw new IllegalStateException("no row"); } } };
    }
}
