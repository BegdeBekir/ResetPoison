package io.github.begdebekir.burp.resetpoison;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Collaborator interactions keyed by interaction id. Only the first interaction of each type is kept per id (a client
 * may report the same interaction on every poll). In registered-only mode (the shared poller's store) interactions are
 * kept only for ids a run registered with {@link #expect(String)}, at most {@link #MAX_IDS} of them, and a run removes
 * its ids with {@link #forget(Iterable)} when it ends, so memory stays bounded however long Burp runs.
 */
public final class Hits {
    /** Upper bound on registered ids (a run registers at most 50). */
    public static final int MAX_IDS = 2000;

    private final boolean registeredOnly;
    private final Set<String> expected = ConcurrentHashMap.newKeySet();
    private final Map<String, LinkedHashMap<String, String>> byId = new ConcurrentHashMap<>();

    /** Accepts interactions for any id. */
    public Hits() {
        this(false);
    }

    public Hits(boolean registeredOnly) {
        this.registeredOnly = registeredOnly;
    }

    private static String key(String id) {
        return id.toLowerCase(Locale.ROOT);
    }

    /** Registers an id whose interactions must be kept; false when the store is full. */
    public boolean expect(String id) {
        if (id == null || id.isEmpty()) return false;
        if (expected.size() >= MAX_IDS) return false;
        expected.add(key(id));
        return true;
    }

    /** Drops the given ids and their interactions. */
    public void forget(Iterable<String> ids) {
        for (String id : ids) {
            if (id == null) continue;
            expected.remove(key(id));
            byId.remove(key(id));
        }
    }

    public void clear() {
        expected.clear();
        byId.clear();
    }

    /** Number of ids with at least one interaction. */
    public int size() {
        return byId.size();
    }

    /** Records an interaction of {@code type} at {@code time} for payload {@code id}. */
    public void add(String id, String type, String time) {
        if (id == null || id.isEmpty()) return;
        String k = key(id);
        if (registeredOnly && !expected.contains(k)) return;
        LinkedHashMap<String, String> m = byId.computeIfAbsent(k, x -> new LinkedHashMap<>());
        synchronized (m) {
            m.putIfAbsent(type == null ? "?" : type, time == null ? "" : time);
        }
    }

    public boolean has(String id) {
        return id != null && byId.containsKey(key(id));
    }

    /** "HTTP at 12:00:01, DNS at 12:00:00" or "—" when nothing arrived. */
    public String summary(String id) {
        LinkedHashMap<String, String> m = id == null ? null : byId.get(key(id));
        if (m == null) return "—";
        StringBuilder sb = new StringBuilder();
        synchronized (m) {
            for (Map.Entry<String, String> e : m.entrySet()) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(e.getKey());
                if (!e.getValue().isEmpty()) sb.append(" at ").append(e.getValue());
            }
        }
        return sb.toString();
    }

    /** True when every given id has at least one interaction. */
    public boolean all(Iterable<String> ids) {
        boolean any = false;
        for (String id : ids) {
            any = true;
            if (!has(id)) return false;
        }
        return any;
    }
}
