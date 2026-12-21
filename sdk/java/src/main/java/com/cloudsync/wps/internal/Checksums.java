package com.cloudsync.wps.internal;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Hex digests, ETag normalization and small XML-tag extraction helpers. */
public final class Checksums {
    private Checksums() {}

    public record Digests(String md5, String sha1, String sha256) {}

    public static String hex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = digits[v >>> 4];
            out[i * 2 + 1] = digits[v & 0x0f];
        }
        return new String(out);
    }

    public static byte[] digest(String algorithm, byte[] data) {
        try {
            return MessageDigest.getInstance(algorithm).digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK is missing digest " + algorithm, e);
        }
    }

    public static String md5Hex(byte[] data) {
        return hex(digest("MD5", data));
    }

    public static String sha1Hex(byte[] data) {
        return hex(digest("SHA-1", data));
    }

    public static String sha256Hex(byte[] data) {
        return hex(digest("SHA-256", data));
    }

    public static Digests digest(byte[] data) {
        return new Digests(md5Hex(data), sha1Hex(data), sha256Hex(data));
    }

    public static Digests digest(Path file) throws IOException {
        try {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[256 * 1024];
            try (InputStream in = Files.newInputStream(file)) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    md5.update(buf, 0, n);
                    sha1.update(buf, 0, n);
                    sha256.update(buf, 0, n);
                }
            }
            return new Digests(hex(md5.digest()), hex(sha1.digest()), hex(sha256.digest()));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK is missing a required digest algorithm", e);
        }
    }

    public static String sha1Hex(String text) {
        try {
            return hex(MessageDigest.getInstance("SHA-1").digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String normalizeEtag(String value) {
        if (value == null) return "";
        String v = value.trim();
        if (v.regionMatches(true, 0, "W/", 0, 2)) v = v.substring(2).trim();
        if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"")) v = v.substring(1, v.length() - 1);
        return v.trim();
    }

    /** Extract an XML element's text case-insensitively, stripping entity quotes. */
    public static String xmlTag(String xml, String tag) {
        if (xml == null || xml.isEmpty()) return "";
        String lower = xml.toLowerCase(java.util.Locale.ROOT);
        String open = "<" + tag.toLowerCase(java.util.Locale.ROOT) + ">";
        String close = "</" + tag.toLowerCase(java.util.Locale.ROOT) + ">";
        int i = lower.indexOf(open);
        if (i < 0) return "";
        int start = i + open.length();
        int j = lower.indexOf(close, start);
        if (j < 0) return "";
        String value = xml.substring(start, j).trim();
        value = value.replace("&quot;", "").replace("&#34;", "");
        return value.replaceAll("^[\"']+|[\"']+$", "").trim();
    }
}
