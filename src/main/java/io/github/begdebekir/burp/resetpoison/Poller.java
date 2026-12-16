package io.github.begdebekir.burp.resetpoison;

import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * The extension's single Collaborator poller. One daemon thread polls the client at a fixed interval (3 s in
 * production, never below {@link #MIN_INTERVAL_MS}), and only while at least one run is waiting for interactions
 * ({@link #acquire()} / {@link #release()}), so an idle extension never contacts Collaborator. Interactions are fed into
 * one shared {@link Hits}, which keeps only the ids a run registered. {@link #shutdown()} stops it on unload.
 */
public final class Poller {
    /** Production interval: one poll every 3 seconds for the whole extension. */
    public static final long INTERVAL_MS = 3000;
    /** Lower bound for any interval, so the Collaborator server is never polled more often than every 2 seconds. */
    public static final long MIN_INTERVAL_MS = 2000;

    /** Fetches the client's interactions as {id, type, time} triples. */
    public interface Source {
        List<String[]> fetch() throws Exception;
    }

    private final Source source;
    private final long intervalMs;
    private final Consumer<Throwable> onError;
    private final Hits hits = new Hits(true);
    private final AtomicInteger users = new AtomicInteger();
    private final AtomicInteger polls = new AtomicInteger();
    private final AtomicInteger failures = new AtomicInteger();
    private final AtomicLong lastPollStart = new AtomicLong();
    private final AtomicLong lastCompletedPollStart = new AtomicLong();
    private final ScheduledExecutorService timer;
    private ScheduledFuture<?> task;

    public Poller(Source source, long intervalMs, Consumer<Throwable> onError) {
        this.source = source;
        this.intervalMs = Math.max(MIN_INTERVAL_MS, intervalMs);
        this.onError = onError;
        this.timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "resetpoison-collaborator-poller");
            t.setDaemon(true);
            return t;
        });
    }

    public long intervalMs() {
        return intervalMs;
    }

    /** The shared interaction store. */
    public Hits hits() {
        return hits;
    }

    /** A run starts waiting for interactions; the timer is started on first use. */
    public synchronized void acquire() {
        users.incrementAndGet();
        if (task == null && !timer.isShutdown())
            task = timer.scheduleWithFixedDelay(this::tick, intervalMs, intervalMs, TimeUnit.MILLISECONDS);
    }

    /** A run no longer waits; polling pauses when nobody waits. */
    public void release() {
        users.updateAndGet(n -> Math.max(0, n - 1));
    }

    /** One scheduled tick: polls only when a run is waiting. Package-private for tests. */
    void tick() {
        if (users.get() <= 0) return;
        long start = System.currentTimeMillis();
        lastPollStart.set(start);
        try {
            for (String[] i : source.fetch()) hits.add(i[0], i[1], i[2]);
            polls.incrementAndGet();
        } catch (Throwable t) {
            failures.incrementAndGet();
            onError.accept(t);
        } finally {
            lastCompletedPollStart.set(start);
        }
    }

    /** Start time of the most recent poll that has finished (its interactions are in {@link #hits()}). */
    public long lastCompletedPollStart() {
        return lastCompletedPollStart.get();
    }

    /** Start time (epoch ms) of the most recent poll, 0 before the first one. */
    public long lastPollStart() {
        return lastPollStart.get();
    }

    public int polls() {
        return polls.get();
    }

    public int failures() {
        return failures.get();
    }

    public boolean isShutdown() {
        return timer.isShutdown();
    }

    /** Stops the timer and drops every registered id (extension unload). */
    public synchronized void shutdown() {
        timer.shutdownNow();
        hits.clear();
    }
}
