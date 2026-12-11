package com.elepay.ipn.kernel;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.postgresql.ds.PGSimpleDataSource;

/** Connection settings from the environment: PREFIX_URL, PREFIX_USER and optional PREFIX_PASSWORD. */
public final class Database {
    private Database() {}

    /** Bounded connection pool for a long-running role. Opening a fresh PostgreSQL connection per operation
     * (backend fork, authentication, TLS where used) dominated clearing latency in the load test.
     * maxSize must not exceed the role's login connection limit. The pool resets auto-commit, read-only and
     * isolation level on return; the code sets no other session state (only SET LOCAL). */
    public static HikariDataSource pooled(String prefix, String name, int maxSize) {
        if (maxSize < 1 || maxSize > 64) throw new IllegalArgumentException("pool size must be 1–64");
        var config = new HikariConfig();
        config.setDataSource(dataSource(prefix));
        config.setPoolName("ipn-" + name);
        config.setMaximumPoolSize(maxSize);
        long connect = Settings.get(Settings.Key.DB_POOL_CONNECTION_TIMEOUT_MS), validate = Settings.get(Settings.Key.DB_POOL_VALIDATION_TIMEOUT_MS);
        long idle = Settings.get(Settings.Key.DB_POOL_IDLE_TIMEOUT_MS), lifetime = Settings.get(Settings.Key.DB_POOL_MAX_LIFETIME_MS);
        long keepalive = Settings.get(Settings.Key.DB_POOL_KEEPALIVE_MS);
        if (validate >= connect) throw new IllegalStateException("IPN_DB_POOL_VALIDATION_TIMEOUT_MS must be below IPN_DB_POOL_CONNECTION_TIMEOUT_MS");
        if (idle >= lifetime) throw new IllegalStateException("IPN_DB_POOL_IDLE_TIMEOUT_MS must be below IPN_DB_POOL_MAX_LIFETIME_MS");
        if (keepalive != 0 && (keepalive < 30_000L || keepalive >= lifetime))
            throw new IllegalStateException("IPN_DB_POOL_KEEPALIVE_MS must be 0 or between 30000 and below IPN_DB_POOL_MAX_LIFETIME_MS");
        config.setMinimumIdle(Math.min(Settings.getInt(Settings.Key.DB_POOL_MIN_IDLE), maxSize));
        config.setConnectionTimeout(connect);
        config.setValidationTimeout(validate);
        config.setIdleTimeout(idle);
        config.setMaxLifetime(lifetime);
        if (keepalive > 0) config.setKeepaliveTime(keepalive);
        config.setRegisterMbeans(false);
        // Immediately evict pooled connections pointing at a demoted primary or severed backend on failover.
        config.setExceptionOverride(new com.zaxxer.hikari.SQLExceptionOverride() {
            @java.lang.Override
            public Override adjudicate(java.sql.SQLException sqlException) {
                String state = sqlException.getSQLState();
                if ("25006".equals(state) || "57P01".equals(state) || "57P02".equals(state) || "57P03".equals(state)
                        || (state != null && state.startsWith("08"))) {
                    return Override.MUST_EVICT;
                }
                return Override.CONTINUE_EVICT;
            }
        });
        // A reconnect must not quietly select a database with the wrong trust domain.
        String network=SigningDomain.current().networkId();
        config.setConnectionInitSql("SELECT public.ipn_assert_connection_network("+(network==null?"NULL":"\'"+network+"\'")+")");
        var pool=new HikariDataSource(config);
        try(var c=pool.getConnection()){
            SigningDomain.current().requireDatabase(c);
            return pool;
        }catch(java.sql.SQLException|RuntimeException failure){
            pool.close();
            throw new IllegalStateException("database network identity check failed",failure);
        }
    }

    /** Fixed-cardinality live pool gauges for the independent health endpoint. */
    public static String poolMetrics(javax.sql.DataSource source){
        if(!(source instanceof HikariDataSource pool))return "";
        var stats=pool.getHikariPoolMXBean();
        if(stats==null)return "";
        return "ipn_pool_active "+stats.getActiveConnections()+"\n"
            +"ipn_pool_idle "+stats.getIdleConnections()+"\n"
            +"ipn_pool_pending "+stats.getThreadsAwaitingConnection()+"\n"
            +"ipn_pool_capacity "+pool.getMaximumPoolSize()+"\n";
    }

    public static PGSimpleDataSource dataSource(String prefix) {
        var db = new PGSimpleDataSource();
        String url=required(prefix+"_URL");
        if(RuntimeMode.isProduction())requireProductionUrl(prefix,url);
        db.setURL(url);
        if(RuntimeMode.isProduction())db.setTargetServerType("primary"); // never prefer a standby or arbitrary host
        if(!url.contains("hostRecheckSeconds="))db.setHostRecheckSeconds(Settings.getInt(Settings.Key.DB_HOST_RECHECK_SECONDS));
        db.setUser(required(prefix+"_USER"));
        var password = System.getenv(prefix+"_PASSWORD");
        var file = System.getenv(prefix+"_PASSWORD_FILE");
        if(password!=null&&(file!=null||RuntimeMode.isProduction()))
            throw new IllegalStateException(prefix+"_PASSWORD is not allowed with a password file or in production");
        if(file!=null){
            char[] secret;
            try{secret=SecretFiles.readChars(java.nio.file.Path.of(file));}
            catch(java.io.IOException|RuntimeException failure){throw new IllegalStateException(prefix+"_PASSWORD_FILE could not be read securely");}
            try{db.setPassword(new String(secret));}
            finally{java.util.Arrays.fill(secret,'\0');}
        }else if(password!=null)db.setPassword(password);
        requireTlsOffLoopback(prefix, db);
        db.setConnectTimeout(Settings.getInt(Settings.Key.DB_CONNECT_TIMEOUT_SECONDS));
        db.setSocketTimeout(Settings.getInt(Settings.Key.DB_SOCKET_TIMEOUT_SECONDS));
        return db;
    }

    /**
     * Production JDBC configuration is an allowlist, not a denylist of currently known TLS bypasses.
     * In particular, custom SSL factories, hostname verifiers, credential properties, service files,
     * duplicate options and session options are not accepted from a URL.
     */
    public static void requireProductionUrl(String prefix,String url){
        String message=prefix+" requires an explicit PostgreSQL URL, unique approved properties and sslmode=verify-full";
        if(url==null||!url.startsWith("jdbc:postgresql://"))throw new IllegalStateException(message);
        int q=url.indexOf('?'),slash=url.indexOf('/',"jdbc:postgresql://".length());
        if(q<0||slash<0||slash>=q||slash=="jdbc:postgresql://".length())throw new IllegalStateException(message);
        String authority=url.substring("jdbc:postgresql://".length(),slash);
        if(authority.contains("@"))throw new IllegalStateException(message);
        for(String hostPort:authority.split(",",-1)){
            if(hostPort.isBlank())throw new IllegalStateException(message);
        }
        var allowed=java.util.Set.of("sslmode","sslrootcert","sslcert","sslkey","targetServerType","hostRecheckSeconds","ApplicationName");
        var properties=new java.util.HashMap<String,String>();
        for(String option:url.substring(q+1).split("&",-1)){
            int equal=option.indexOf('=');
            if(equal<1)throw new IllegalStateException(message);
            String key,value;
            try{
                key=java.net.URLDecoder.decode(option.substring(0,equal),java.nio.charset.StandardCharsets.UTF_8);
                value=java.net.URLDecoder.decode(option.substring(equal+1),java.nio.charset.StandardCharsets.UTF_8);
            }catch(IllegalArgumentException invalid){throw new IllegalStateException(message);}
            if(!allowed.contains(key)||value.isBlank()||properties.putIfAbsent(key,value)!=null)
                throw new IllegalStateException(message);
        }
        if(!"verify-full".equals(properties.get("sslmode")))throw new IllegalStateException(message);
        if(!"primary".equals(properties.getOrDefault("targetServerType","primary")))
            throw new IllegalStateException(prefix+" requires targetServerType=primary in production");
        if(properties.containsKey("hostRecheckSeconds")){
            long recheck;
            try{recheck=Long.parseLong(properties.get("hostRecheckSeconds"));}
            catch(NumberFormatException invalid){throw new IllegalStateException(message);}
            if(recheck<Settings.Key.DB_HOST_RECHECK_SECONDS.min()||recheck>Settings.Key.DB_HOST_RECHECK_SECONDS.max())
                throw new IllegalStateException(message);
        }
    }

    /** Database traffic that leaves the host must be encrypted and the server authenticated: any non-loopback
     * host requires sslmode=verify-full in PREFIX_URL. Loopback (127.0.0.0/8, ::1, localhost) is exempt. */
    public static void requireTlsOffLoopback(String prefix, PGSimpleDataSource db) {
        for (String host : db.getServerNames()) {
            String h = host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
            boolean loopback = h.equals("localhost") || h.equals("::1") || h.matches("127(\\.\\d{1,3}){3}");
            if ((!loopback || RuntimeMode.isProduction()) && !"verify-full".equals(db.getSslMode()))
                throw new IllegalStateException(prefix + "_URL requires sslmode=verify-full (and trusted CA) for this connection");
        }
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalStateException("Missing "+name);
        return value;
    }

    /**
     * Sends a wake-up after the caller's transaction has committed: {@code sql} must call one of the V063 wake
     * functions, which only NOTIFY. It runs in its own autocommit statement that writes nothing, so it never holds
     * PostgreSQL's notification lock across a WAL flush or a standby acknowledgement. Failure is reported and
     * ignored: a lost wake-up costs one poll interval, never correctness.
     */
    public static void wakeAfterCommit(java.sql.Connection c, String sql, Object... args) {
        try {
            if (!c.getAutoCommit()) c.setAutoCommit(true);
            try (var p = c.prepareStatement(sql)) {
                p.setQueryTimeout(Settings.queryTimeoutSeconds());
                for (int i = 0; i < args.length; i++) p.setObject(i + 1, args[i]);
                p.execute();
            }
        } catch (java.sql.SQLException e) {
            System.err.println("Wake-up not sent (" + e.getSQLState() + "); the receiver will poll");
        }
    }

    /** Shared transactional unit of work with standard lock/statement timeouts and rollback-with-suppressed. */
    @FunctionalInterface public interface SqlWork<T> { T run(java.sql.Connection c) throws java.sql.SQLException; }

    public static <T> T inTransaction(javax.sql.DataSource db, SqlWork<T> work) throws java.sql.SQLException {
        try (var c = db.getConnection()) {
            c.setAutoCommit(false);
            try {
                Settings.applyTransactionTimeouts(c);
                T result = work.run(c);
                c.commit();
                return result;
            } catch (java.sql.SQLException | RuntimeException | Error e) {
                try { c.rollback(); } catch (java.sql.SQLException rb) { e.addSuppressed(rb); }
                throw e;
            }
        }
    }
}
