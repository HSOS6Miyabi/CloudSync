package com.cloudsync.wps.internal;

import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Cookie request-header jar with Set-Cookie merge semantics matching the WPS
 * account renewal flow: rotated cookies replace prior values, deletions remove
 * them, and unrelated cookies keep their original order. Values are never
 * logged here.
 */
public final class CookieJar {
    public record MergeResult(String cookie, boolean changed) {}

    private final LinkedHashMap<String, String> cookies = new LinkedHashMap<>();

    private CookieJar() {}

    public static CookieJar parse(String cookieHeader) {
        CookieJar jar = new CookieJar();
        if (cookieHeader == null) return jar;
        for (String part : cookieHeader.split(";")) {
            String item = part.trim();
            int eq = item.indexOf('=');
            if (eq <= 0) continue;
            String name = item.substring(0, eq).trim();
            String value = item.substring(eq + 1).trim();
            if (!name.isEmpty()) jar.cookies.put(name, value);
        }
        return jar;
    }

    public synchronized String header() {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : cookies.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }

    public synchronized Map<String, String> asMap() {
        return Map.copyOf(cookies);
    }

    /** TTL advertised by WPS exp/nexp cookies (seconds), 0 when unavailable. */
    public synchronized long ttlSeconds() {
        long ttl = parseTtl(cookies.get("nexp"));
        if (ttl <= 0) ttl = parseTtl(cookies.get("exp"));
        return ttl;
    }

    private static long parseTtl(String value) {
        if (value == null) return 0;
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /**
     * Apply Set-Cookie header values (without the leading header name).
     */
    public synchronized MergeResult merge(List<String> setCookieHeaders) {
        boolean changed = false;
        if (setCookieHeaders == null) return new MergeResult(header(), false);
        for (String raw : setCookieHeaders) {
            if (raw == null || raw.isBlank()) continue;
            String[] parts = raw.split(";");
            String first = parts[0].trim();
            int eq = first.indexOf('=');
            if (eq <= 0) continue;
            String name = first.substring(0, eq).trim();
            String value = first.substring(eq + 1).trim();
            if (name.isEmpty()) continue;
            boolean delete = false;
            boolean sawMaxAge = false;
            for (int i = 1; i < parts.length; i++) {
                String attr = parts[i].trim();
                int aeq = attr.indexOf('=');
                if (aeq <= 0) continue;
                String an = attr.substring(0, aeq).trim().toLowerCase(Locale.ROOT);
                String av = attr.substring(aeq + 1).trim();
                if (an.equals("max-age")) {
                    sawMaxAge = true;
                    try {
                        if (Long.parseLong(av) <= 0) delete = true;
                    } catch (NumberFormatException ignored) {
                        // ignore malformed attribute
                    }
                } else if (an.equals("expires")) {
                    try {
                        ZonedDateTime when = ZonedDateTime.parse(av, DateTimeFormatter.RFC_1123_DATE_TIME);
                        if (when.toInstant().isBefore(java.time.Instant.now())) delete = true;
                    } catch (DateTimeParseException ignored) {
                        // ignore malformed attribute
                    }
                }
            }
            if (value.isEmpty() && !sawMaxAge) delete = true;
            if (delete) {
                if (cookies.remove(name) != null) changed = true;
                continue;
            }
            String previous = cookies.put(name, value);
            if (!value.equals(previous)) changed = true;
        }
        return new MergeResult(header(), changed);
    }
}
