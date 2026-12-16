package io.github.begdebekir.burp.resetpoison;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * One client-controlled host input that a password-reset handler might use to build the link in the email.
 * Each variant is sent on its own, carrying its own Collaborator host, so an interaction proves exactly which input
 * the application trusted.
 */
public record Variant(Kind kind, String header) {

    public enum Kind {
        /** The Host header itself is replaced. */
        HOST,
        /** A forwarded-host style header is added (or replaced); Host stays as captured. */
        HEADER,
        /** The request line uses the absolute form with the tester's host; Host stays as captured. */
        ABSOLUTE_URI,
        /** The request line uses the absolute form with the real host, and Host carries the tester's host. */
        ABSOLUTE_URI_HOST
    }

    public static final String TOKEN_HOST = "Host";
    public static final String TOKEN_ABSOLUTE = "absolute-uri";
    public static final String TOKEN_ABSOLUTE_HOST = "absolute-uri+host";

    /** Default inputs, most commonly trusted first (the cap cuts from the end). */
    public static final String DEFAULT_INPUTS = String.join("\n",
            "X-Forwarded-Host",
            TOKEN_HOST,
            "X-Host",
            "X-Original-Host",
            "X-Forwarded-Server",
            "X-HTTP-Host-Override",
            "Forwarded",
            TOKEN_ABSOLUTE,
            TOKEN_ABSOLUTE_HOST);

    private static final Pattern HEADER_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{0,63}");

    /** Short name shown in the results table and issues. */
    public String label() {
        return switch (kind) {
            case HOST -> "Host";
            case HEADER -> header;
            case ABSOLUTE_URI -> "Absolute-URI request line";
            case ABSOLUTE_URI_HOST -> "Absolute-URI + Host";
        };
    }

    /** The header value to send for a HEADER variant ({@code Forwarded} uses its {@code host=} parameter). */
    public String headerValue(String host) {
        return header != null && header.equalsIgnoreCase("Forwarded") ? "host=" + host : host;
    }

    /** Plain-text description of what was changed, for issue details and logs. */
    public String describe(String host) {
        return switch (kind) {
            case HOST -> "Host: " + host;
            case HEADER -> header + ": " + headerValue(host);
            case ABSOLUTE_URI -> "request line target http(s)://" + host + "/… (Host header unchanged)";
            case ABSOLUTE_URI_HOST -> "request line target with the real host, Host: " + host;
        };
    }

    /**
     * Parses the "inputs to test" setting: one per line, {@code #} comments allowed. {@code Host},
     * {@code absolute-uri} and {@code absolute-uri+host} are special; any other valid token is a header name.
     * Duplicates (case-insensitive) and invalid lines are dropped; order is kept.
     */
    public static List<Variant> parse(String text) {
        List<Variant> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        if (text == null) return out;
        for (String raw : text.split("\\r?\\n")) {
            String t = raw.trim();
            if (t.isEmpty() || t.startsWith("#")) continue;
            if (t.endsWith(":")) t = t.substring(0, t.length() - 1).trim();
            String key = t.toLowerCase(Locale.ROOT);
            Variant v;
            if (key.equals("host")) v = new Variant(Kind.HOST, null);
            else if (key.equals(TOKEN_ABSOLUTE)) v = new Variant(Kind.ABSOLUTE_URI, null);
            else if (key.equals(TOKEN_ABSOLUTE_HOST)) v = new Variant(Kind.ABSOLUTE_URI_HOST, null);
            else if (HEADER_NAME.matcher(t).matches()) v = new Variant(Kind.HEADER, t);
            else continue;
            if (seen.add(v.kind + "|" + (v.header == null ? "" : v.header.toLowerCase(Locale.ROOT)))) out.add(v);
        }
        return out;
    }

    /** Lines of the "inputs to test" setting that are neither a special token nor a valid header name. */
    public static List<String> invalidLines(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        for (String raw : text.split("\\r?\\n")) {
            String t = raw.trim();
            if (t.isEmpty() || t.startsWith("#")) continue;
            if (t.endsWith(":")) t = t.substring(0, t.length() - 1).trim();
            String key = t.toLowerCase(Locale.ROOT);
            if (key.equals("host") || key.equals(TOKEN_ABSOLUTE) || key.equals(TOKEN_ABSOLUTE_HOST)) continue;
            if (!HEADER_NAME.matcher(t).matches()) out.add(raw.trim());
        }
        return out;
    }

    /** The inline error for the "inputs to test" setting, or null when it is valid. */
    public static String validate(String text) {
        List<String> bad = invalidLines(text);
        if (!bad.isEmpty())
            return "Not a header name or token (will be skipped): " + String.join(", ", bad.subList(0, Math.min(3, bad.size())))
                    + (bad.size() > 3 ? " and " + (bad.size() - 3) + " more" : "");
        if (parse(text).isEmpty()) return "No host input configured: add at least one line (e.g. X-Forwarded-Host).";
        return null;
    }

    /** Absolute-form request target: {@code scheme://authority/path}. */
    public static String absoluteTarget(boolean secure, String authority, String path) {
        String p = path == null || path.isEmpty() ? "/" : path;
        if (p.startsWith("http://") || p.startsWith("https://")) {
            int slash = p.indexOf('/', p.indexOf("//") + 2);
            p = slash < 0 ? "/" : p.substring(slash);
        }
        if (!p.startsWith("/")) p = "/" + p;
        return (secure ? "https://" : "http://") + authority + p;
    }
}
