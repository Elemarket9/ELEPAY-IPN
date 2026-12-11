package com.elepay.ipn.kernel;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import org.postgresql.PGConnection;

/**
 * Listens on one private PostgreSQL notification channel (V042) and wakes whoever is waiting.
 * Uses its own dedicated connection, never a pooled one. Notifications only shorten waits: every waiter
 * still re-checks the database after NOTIFY_RECHECK_MS, so a lost notification or a dropped listener
 * costs latency, never correctness.
 */
public final class DatabaseWakeups implements AutoCloseable {
    /** Returns this process's channel name from a trusted database function. */
    @FunctionalInterface public interface ChannelLookup { String channel(Connection c) throws SQLException; }
    private static final Pattern CHANNEL = Pattern.compile("ipn_[0-9a-f]{32}");
    private final DataSource source;
    private final ChannelLookup lookup;
    private final Thread thread;
    private volatile boolean running = true;
    private volatile boolean listening;
    private long generation;

    public DatabaseWakeups(String name, DataSource source, ChannelLookup lookup) {
        if (Settings.get(Settings.Key.NOTIFY_RECHECK_MS) >= Settings.get(Settings.Key.DB_SOCKET_TIMEOUT_SECONDS) * 1000)
            throw new IllegalStateException("IPN_NOTIFY_RECHECK_MS must be below IPN_DB_SOCKET_TIMEOUT_SECONDS");
        this.source = source;
        this.lookup = lookup;
        thread = Thread.ofPlatform().daemon().name("ipn-wakeups-" + name).start(this::run);
    }

    private void run() {
        long baseBackoff = Settings.get(Settings.Key.NOTIFY_RECONNECT_MS);
        long maxBackoff = Math.max(baseBackoff, Settings.get(Settings.Key.NOTIFY_RECONNECT_MAX_MS));
        long backoff = baseBackoff;
        while (running) {
            try (Connection c = source.getConnection()) {
                c.setAutoCommit(true);
                SigningDomain.current().requireDatabase(c);
                String channel = lookup.channel(c);
                if (channel == null || !CHANNEL.matcher(channel).matches()) throw new SQLException("invalid notification channel");
                try (var s = c.createStatement()) { s.execute("LISTEN " + channel); }
                var pg = c.unwrap(PGConnection.class);
                listening = true;
                backoff = baseBackoff;
                wake();                                   // anything that arrived before LISTEN is picked up by a re-check
                while (running) {
                    var notes = pg.getNotifications(Settings.getInt(Settings.Key.NOTIFY_RECHECK_MS));
                    if (notes != null && notes.length > 0) wake();
                }
            } catch (SQLException e) {
                listening = false;
                if (!running) return;
                System.err.println("Notification listener reconnecting: " + e.getSQLState());
                try { Thread.sleep(backoff); }
                catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); return; }
                backoff = Math.min(maxBackoff, backoff >= maxBackoff / 2 ? maxBackoff : backoff * 2);
            }
        }
    }

    /** True while subscribed; false while reconnecting (waiters then fall back to timed re-checks). */
    public boolean listening() { return listening; }
    public synchronized long generation() { return generation; }
    public synchronized void wake() { generation++; notifyAll(); }

    /** Waits until a wake-up newer than {@code seen}, or until {@code millis} pass. */
    public synchronized void awaitAfter(long seen, long millis) throws InterruptedException {
        long deadline = System.nanoTime() + millis * 1_000_000L;
        while (generation == seen) {
            long left = (deadline - System.nanoTime()) / 1_000_000L;
            if (left <= 0) return;
            wait(left);
        }
    }

    @Override public void close() { running = false; thread.interrupt(); wake(); }
}
