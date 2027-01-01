package com.cloudsync.wps.internal;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import org.apache.commons.codec.digest.Blake3;

/** Hex digests, ETag normalization and small XML-tag extraction helpers. */
public final class Checksums {
    private Checksums() {}
    // The alphabet is immutable by convention and never exposed. Reuse it
    // rather than allocating the same lookup array on every digest rendering.
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    public record Digests(String md5, String sha1, String sha256, String blake3) {
        public Digests(String md5, String sha1, String sha256) { this(md5, sha1, sha256, ""); }
    }
    public record ContentDigests(String sha1, String blake3) {}

    public static String hex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];

        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = HEX_DIGITS[v >>> 4];
            out[i * 2 + 1] = HEX_DIGITS[v & 0x0f];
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
        return uploadDigests(file, true);
    }

    /** Upload hashes in one pass; full-file MD5 is only needed for rapid lookup. */
    public static Digests uploadDigests(byte[] data, boolean includeMd5) {
        return uploadDigests(data, includeMd5, true);
    }

    public static Digests uploadDigests(byte[] data, boolean includeMd5, boolean includeSha256) {
        MessageDigest md5 = includeMd5 ? messageDigest("MD5") : null;
        MessageDigest sha1 = messageDigest("SHA-1");
        MessageDigest sha256 = includeSha256 ? messageDigest("SHA-256") : null;
        Blake3 blake3 = Blake3.initHash();
        if (md5 != null) md5.update(data);
        sha1.update(data);
        if (sha256 != null) sha256.update(data);
        blake3.update(data);
        return new Digests(md5 == null ? "" : hex(md5.digest()), hex(sha1.digest()),
                sha256 == null ? "" : hex(sha256.digest()), finish(blake3));
    }

    /** Stream protocol hashes and a local integrity identity together. */
    public static Digests uploadDigests(Path file, boolean includeMd5) throws IOException {
        return uploadDigests(file, includeMd5, true);
    }

    public static Digests uploadDigests(Path file, boolean includeMd5, boolean includeSha256) throws IOException {
        try {
            MessageDigest md5 = includeMd5 ? MessageDigest.getInstance("MD5") : null;
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            MessageDigest sha256 = includeSha256 ? MessageDigest.getInstance("SHA-256") : null;
            Blake3 blake3 = Blake3.initHash();
            byte[] buf = new byte[256 * 1024];
            try (InputStream in = Files.newInputStream(file)) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    if (md5 != null) md5.update(buf, 0, n);
                    sha1.update(buf, 0, n);
                    if (sha256 != null) sha256.update(buf, 0, n);
                    blake3.update(buf, 0, n);
                }
            }
            return new Digests(md5 == null ? "" : hex(md5.digest()), hex(sha1.digest()),
                    sha256 == null ? "" : hex(sha256.digest()), finish(blake3));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK is missing a required digest algorithm", e);
        }
    }

    /** Stream a local file through SHA-1 only when its caller needs no other digest. */
    public static String sha1Hex(Path file) throws IOException {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            update(file, sha1);
            return hex(sha1.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK is missing digest SHA-1", e);
        }
    }

    /** BLAKE3 identity for local content, with no WPS-facing digest semantics. */
    public static String blake3Hex(byte[] data) {
        return hex(Blake3.hash(data));
    }

    /** Stream a local file through BLAKE3 only. */
    public static String blake3Hex(Path file) throws IOException {
        Blake3 blake3 = Blake3.initHash();
        byte[] buf = new byte[256 * 1024];
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buf)) > 0) blake3.update(buf, 0, n);
        }
        return finish(blake3);
    }

    /** Compute the local BLAKE3 identity and WPS comparison SHA-1 in one pass. */
    public static ContentDigests contentDigests(byte[] data) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(data);
            Blake3 blake3 = Blake3.initHash();
            blake3.update(data);
            return new ContentDigests(hex(sha1.digest()), finish(blake3));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK is missing digest SHA-1", e);
        }
    }

    /** Stream the local state identity and the protocol-required SHA-1 together. */
    public static ContentDigests contentDigests(Path file) throws IOException {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            Blake3 blake3 = Blake3.initHash();
            byte[] buf = new byte[256 * 1024];
            try (InputStream in = Files.newInputStream(file)) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    sha1.update(buf, 0, n);
                    blake3.update(buf, 0, n);
                }
            }
            return new ContentDigests(hex(sha1.digest()), finish(blake3));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK is missing digest SHA-1", e);
        }
    }

    private static String finish(Blake3 blake3) {
        byte[] bytes = new byte[32];
        blake3.doFinalize(bytes);
        return hex(bytes);
    }

    private static MessageDigest messageDigest(String algorithm) {
        try { return MessageDigest.getInstance(algorithm); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException("JDK is missing digest " + algorithm, e); }
    }

    private static void update(Path file, MessageDigest... digests) throws IOException {
        byte[] buf = new byte[256 * 1024];
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buf)) > 0) {
                for (MessageDigest digest : digests) digest.update(buf, 0, n);
            }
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
