package com.cloudsync.wps.auth;

import com.cloudsync.wps.NwafuLoginException;
import com.cloudsync.wps.internal.Json;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Self-contained, pure-JDK solver for the NWAFU CAS jigsaw slider captcha
 * ({@code captchaSwitch=2}).
 *
 * <p>This is a dependency-free port of the Rust SDK's {@code captcha.rs}: it
 * uses ImageIO for the JPEG/PNG images, a pure-Java alpha-outline/white-stroke
 * correlation to locate the hole, smoothstep track generation, and AES-128-CBC
 * (PKCS#7) for the {@code sign} field. No browser, JavaScript engine, native
 * library, OCR model or external process is needed, so the solver ships inside
 * the ordinary SDK jar.
 *
 * <p>Protocol (all requests share the CAS session cookie):
 * <ol>
 *   <li>{@code GET /authserver/common/toSliderCaptcha.htl}</li>
 *   <li>{@code GET /authserver/common/openSliderCaptcha.htl} → challenge JSON
 *       ({@code bigImage}, {@code smallImage}, {@code tagWidth}, {@code yHeight})</li>
 *   <li>Locate the hole, build 19–22 drag samples, wait {@code sum(tracks[].c)}
 *       ms, then {@code POST /authserver/common/verifySliderCaptcha.htl} with
 *       form field {@code sign}.</li>
 * </ol>
 *
 * <p>Only the challenge images and the returned signature are handled here;
 * credentials, TOTP secrets and cookies never appear in diagnostics. See
 * {@code NwafuLoginClient} for the full login/re-login integration.
 */
public final class NwafuSliderCaptcha {
    /** CSS width of {@code #sliderDiv} / the slider canvas. */
    public static final int SLIDER_CANVAS_WIDTH = 280;
    /** CSS height of the slider canvas. */
    public static final int SLIDER_CANVAS_HEIGHT = 155;
    /** Alphabet used by CAS {@code encrypt.js} for random IV/prefix characters. */
    static final String AES_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678";
    /** Number of random characters prepended by {@code encryptPassword} (the server skips these four AES blocks). */
    static final int RANDOM_PREFIX_LEN = 64;
    private static final SecureRandom RANDOM = new SecureRandom();

    private NwafuSliderCaptcha() {}

    /** Raw JSON returned by {@code GET /authserver/common/openSliderCaptcha.htl}. */
    public record Challenge(String bigImage, String smallImage, int tagWidth, int yHeight) {
        public Challenge {
            if (bigImage == null || bigImage.isBlank()) throw new IllegalArgumentException("slider captcha bigImage is empty");
            if (smallImage == null || smallImage.isBlank()) throw new IllegalArgumentException("slider captcha smallImage is empty");
        }

        /** Parse the {@code openSliderCaptcha.htl} JSON body. */
        public static Challenge fromJson(String json) {
            if (json == null) throw new NwafuLoginException("decode NWAFU CAS slider challenge: empty body");
            try {
                Map<String, Object> obj = Json.parseObject(json);
                String big = Json.string(obj, "bigImage");
                String small = Json.string(obj, "smallImage");
                if (big.isEmpty() || small.isEmpty()) {
                    throw new NwafuLoginException("decode NWAFU CAS slider challenge: missing bigImage/smallImage");
                }
                return new Challenge(big, small,
                        (int) Json.longValue(obj, "tagWidth"), (int) Json.longValue(obj, "yHeight"));
            } catch (NwafuLoginException e) {
                throw e;
            } catch (RuntimeException e) {
                throw new NwafuLoginException("decode NWAFU CAS slider challenge: " + e.getMessage(), e);
            }
        }
    }

    /**
     * Location of the jigsaw hole in natural {@code bigImage} pixels.
     *
     * @param x          left edge of the hole's bounding box
     * @param y          top edge of the hole; equals the alpha top of the piece
     * @param moveLength {@code x * 280 / bigWidth}, sent as the top-level payload field
     * @param score      mean whiteness on the piece outline minus the outside ring
     */
    public record Target(int x, int y, int bigWidth, int bigHeight, int smallWidth, int smallHeight,
                         int pieceWidth, int pieceHeight, double score, double moveLength) {}

    /**
     * One drag sample: {@code a} is the horizontal offset (integer for
     * intermediate samples, the float {@code moveLength} for the final one),
     * {@code b} the vertical wobble (−1/0/1) and {@code c} the interval in ms.
     */
    public record TrackPoint(double a, boolean integral, int b, long c) {}

    /** A generated drag trajectory; {@link #waitMillis()} is {@code sum(c)}. */
    public record Track(int canvasLength, double moveLength, List<TrackPoint> points) {
        public Track {
            points = List.copyOf(points);
        }

        public long waitMillis() {
            long total = 0;
            for (TrackPoint p : points) total += p.c();
            return total;
        }
    }

    /** Complete solution for one challenge: target, track, exact JSON payload and {@code sign}. */
    public record Solution(Target target, Track track, String payloadJson, String sign, long waitMillis) {}

    /** Decode a standard Base64 image body. */
    private static byte[] decodeImageBase64(String name, String encoded) {
        String trimmed = encoded == null ? "" : encoded.trim();
        if (trimmed.isEmpty()) throw new NwafuLoginException("slider captcha " + name + " is empty");
        try {
            return Base64.getDecoder().decode(trimmed.replaceAll("\\s+", ""));
        } catch (IllegalArgumentException e) {
            throw new NwafuLoginException("decode slider captcha " + name + " base64", e);
        }
    }

    /**
     * Derive the AES key exactly like the browser's {@code safeSecure}:
     * {@code atob(smallImage)} yields a binary string; its last 16 code units
     * are UTF-8 encoded (non-ASCII bytes widen to two bytes) and used as the
     * AES key, mirroring {@code CryptoJS.enc.Utf8.parse}.
     */
    public static byte[] safeSecureKey(byte[] smallImage) {
        if (smallImage == null || smallImage.length < 16) {
            throw new NwafuLoginException("slider captcha smallImage is shorter than 16 bytes");
        }
        ByteArrayOutputStream key = new ByteArrayOutputStream(32);
        for (int i = smallImage.length - 16; i < smallImage.length; i++) {
            int b = smallImage[i] & 0xff;
            if (b < 0x80) {
                key.write(b);
            } else {
                key.write(0xC0 | (b >> 6));
                key.write(0x80 | (b & 0x3F));
            }
        }
        // Rust's safe_secure_key returns the UTF-8 bytes even when widening a
        // non-ASCII tail yields a length AES cannot use; the AES helper reports
        // the unsupported length. Observed challenges are ASCII (16 bytes).
        return key.toByteArray();
    }

    private static String randomChars(int count, Random random) {
        Random r = random == null ? RANDOM : random;
        StringBuilder sb = new StringBuilder(count);
        for (int i = 0; i < count; i++) sb.append(AES_CHARS.charAt(r.nextInt(AES_CHARS.length())));
        return sb.toString();
    }

    private static byte[] aesCbcEncrypt(byte[] key, byte[] iv, byte[] plain) {
        if (iv.length != 16) throw new NwafuLoginException("AES-CBC IV must be 16 bytes");
        if (key.length != 16 && key.length != 24 && key.length != 32) {
            throw new NwafuLoginException("unsupported slider captcha AES key length " + key.length + " (expected 16, 24 or 32 bytes)");
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return cipher.doFinal(plain);
        } catch (GeneralSecurityException e) {
            throw new NwafuLoginException("slider captcha AES encryption failed", e);
        }
    }

    /**
     * Replicate CAS {@code encryptPassword(plaintext, safeSecure)} used to sign
     * the slider payload: {@code random64 + plaintext}, a random 16-char IV,
     * AES-CBC/PKCS#7 and standard Base64.
     *
     * @param payloadJson  exact JSON payload to sign
     * @param safeSecureKey key from {@link #safeSecureKey(byte[])}
     */
    public static String encryptSliderSign(String payloadJson, byte[] safeSecureKey) {
        return encryptSliderSign(payloadJson, safeSecureKey, null);
    }

    /** Deterministic variant for tests; {@code random} supplies IV and prefix characters. */
    public static String encryptSliderSign(String payloadJson, byte[] safeSecureKey, Random random) {
        if (payloadJson == null) throw new IllegalArgumentException("payloadJson is required");
        byte[] iv = randomChars(16, random).getBytes(StandardCharsets.US_ASCII);
        String prefix = randomChars(RANDOM_PREFIX_LEN, random);
        byte[] payload = payloadJson.getBytes(StandardCharsets.UTF_8);
        byte[] plain = new byte[prefix.length() + payload.length];
        System.arraycopy(prefix.getBytes(StandardCharsets.US_ASCII), 0, plain, 0, prefix.length());
        System.arraycopy(payload, 0, plain, prefix.length(), payload.length);
        return Base64.getEncoder().encodeToString(aesCbcEncrypt(safeSecureKey, iv, plain));
    }

    private static BufferedImage decodeImage(String name, byte[] bytes) {
        try {
            BufferedImage image = ImageIO.read(new ByteArrayInputStream(bytes));
            if (image == null) throw new NwafuLoginException("decode slider captcha " + name + ": unsupported image data");
            return image;
        } catch (NwafuLoginException e) {
            throw e;
        } catch (Exception e) {
            throw new NwafuLoginException("decode slider captcha " + name + ": " + e.getMessage(), e);
        }
    }

    private static boolean[] dilate(boolean[] mask, int w, int h, int iterations) {
        boolean[] current = mask.clone();
        for (int it = 0; it < iterations; it++) {
            boolean[] next = current.clone();
            for (int y = 0; y < h; y++) {
                int y0 = Math.max(0, y - 1), y1 = Math.min(h - 1, y + 1);
                for (int x = 0; x < w; x++) {
                    if (current[y * w + x]) continue;
                    int x0 = Math.max(0, x - 1), x1 = Math.min(w - 1, x + 1);
                    boolean hit = false;
                    for (int yy = y0; yy <= y1 && !hit; yy++) {
                        for (int xx = x0; xx <= x1; xx++) {
                            if (current[yy * w + xx]) { hit = true; break; }
                        }
                    }
                    if (hit) next[y * w + x] = true;
                }
            }
            current = next;
        }
        return current;
    }

    /**
     * Locate the jigsaw hole in a slider challenge.
     *
     * <p>The outline comes from {@code smallImage}'s alpha channel and the
     * hole is drawn as a bright white outline in {@code bigImage}. Both images
     * share the same natural vertical coordinate system, so only x is searched:
     * {@code mean(outline brightness) - mean(ring 2–4 px outside brightness)}.
     */
    public static Target detectTarget(byte[] bigJpeg, byte[] smallPng) {
        BufferedImage big = decodeImage("bigImage", bigJpeg);
        BufferedImage small = decodeImage("smallImage", smallPng);
        int bw = big.getWidth(), bh = big.getHeight();
        int sw = small.getWidth(), sh = small.getHeight();
        if (bw < 100 || bh < 60) throw new NwafuLoginException("slider captcha bigImage is unexpectedly small");
        if (sw < 20 || sh < 20) throw new NwafuLoginException("slider captcha smallImage is unexpectedly small");
        if (Math.abs(bh - sh) > 4) {
            throw new NwafuLoginException("slider captcha big/small heights differ unexpectedly (" + bh + " vs " + sh + ")");
        }

        int[] smallPixels = small.getRGB(0, 0, sw, sh, null, 0, sw);
        boolean[] mask = new boolean[sw * sh];
        int minX = sw, maxX = -1, minY = sh, maxY = -1;
        for (int y = 0; y < sh; y++) {
            for (int x = 0; x < sw; x++) {
                int alpha = (smallPixels[y * sw + x] >>> 24) & 0xff;
                if (alpha > 128) {
                    mask[y * sw + x] = true;
                    if (x < minX) minX = x;
                    if (x > maxX) maxX = x;
                    if (y < minY) minY = y;
                    if (y > maxY) maxY = y;
                }
            }
        }
        if (maxX < minX || maxY < minY) throw new NwafuLoginException("slider captcha smallImage has no opaque piece");
        int pieceW = maxX - minX + 1, pieceH = maxY - minY + 1;
        if (pieceW < 16 || pieceH < 16) throw new NwafuLoginException("slider captcha piece is unexpectedly small");
        if (pieceW + minX > sw || pieceH + minY > sh) throw new NwafuLoginException("slider captcha piece exceeds its image");

        List<int[]> boundary = new ArrayList<>();
        for (int y = 0; y < sh; y++) {
            for (int x = 0; x < sw; x++) {
                if (!mask[y * sw + x]) continue;
                boolean edge = x == 0 || y == 0 || x + 1 >= sw || y + 1 >= sh
                        || !mask[y * sw + x - 1] || !mask[y * sw + x + 1]
                        || !mask[(y - 1) * sw + x] || !mask[(y + 1) * sw + x];
                if (edge) boundary.add(new int[]{x - minX, y - minY});
            }
        }
        if (boundary.isEmpty()) throw new NwafuLoginException("slider captcha piece outline is empty");

        boolean[] near = dilate(mask, sw, sh, 1);
        boolean[] far = dilate(mask, sw, sh, 4);
        List<int[]> ring = new ArrayList<>();
        for (int y = 0; y < sh; y++) {
            for (int x = 0; x < sw; x++) {
                if (far[y * sw + x] && !near[y * sw + x]) ring.add(new int[]{x - minX, y - minY});
            }
        }
        if (ring.isEmpty()) throw new NwafuLoginException("slider captcha outside ring is empty");

        int[] bigPixels = big.getRGB(0, 0, bw, bh, null, 0, bw);
        int[] luminance = new int[bw * bh];
        for (int i = 0; i < bigPixels.length; i++) {
            int p = bigPixels[i];
            luminance[i] = Math.min((p >> 16) & 0xff, Math.min((p >> 8) & 0xff, p & 0xff));
        }

        double[] ringMean = new double[bw];
        boolean[] ringValid = new boolean[bw];
        if (bw >= pieceW) {
            for (int ox = 0; ox <= bw - pieceW; ox++) {
                double sum = 0;
                int count = 0;
                for (int[] r : ring) {
                    int yy = minY + r[1], xx = ox + r[0];
                    if (yy >= 0 && yy < bh && xx >= 0 && xx < bw) {
                        sum += luminance[yy * bw + xx];
                        count++;
                    }
                }
                if (count * 10 >= ring.size() * 7) {
                    ringValid[ox] = true;
                    ringMean[ox] = sum / count;
                }
            }
        }

        double bestScore = Double.NEGATIVE_INFINITY;
        int bestX = -1;
        for (int ox = 0; ox <= bw - pieceW; ox++) {
            if (!ringValid[ox]) continue;
            double sum = 0;
            int count = 0;
            for (int[] b : boundary) {
                int yy = minY + b[1], xx = ox + b[0];
                if (yy < 0 || yy >= bh || xx < 0 || xx >= bw) continue;
                sum += luminance[yy * bw + xx];
                count++;
            }
            if (count * 10 < boundary.size() * 7) continue;
            double score = sum / count - ringMean[ox];
            if (score > bestScore) {
                bestScore = score;
                bestX = ox;
            }
        }
        if (bestX < 0) throw new NwafuLoginException("slider captcha hole could not be located");
        double moveLength = (double) bestX * SLIDER_CANVAS_WIDTH / (double) bw;
        return new Target(bestX, minY, bw, bh, sw, sh, pieceW, pieceH, bestScore, moveLength);
    }

    private static long randomRange(Random random, long lo, long hi) {
        long span = hi - lo + 1;
        return lo + Math.floorMod(random.nextLong(), span);
    }

    private static double randomJitter(Random random, double span) {
        long bits = random.nextLong() >>> 11;
        double unit = (double) bits / (double) (1L << 53);
        return (unit * 2.0 - 1.0) * span;
    }

    /** Build a plausible, monotonic 19–22 sample drag trajectory (smoothstep + jitter). */
    public static Track generateTrack(double moveLength) {
        return generateTrack(moveLength, null);
    }

    /** Deterministic variant for tests; {@code random} supplies sample count, jitter and timings. */
    public static Track generateTrack(double moveLength, Random random) {
        if (!Double.isFinite(moveLength) || moveLength < 0) {
            throw new NwafuLoginException("invalid slider move length " + moveLength);
        }
        Random r = random == null ? RANDOM : random;
        int sampleCount = (int) randomRange(r, 19, 22);
        List<TrackPoint> points = new ArrayList<>(sampleCount);
        long previousX = 0;
        for (int index = 1; index <= sampleCount; index++) {
            double progress = (double) index / (double) sampleCount;
            double eased = progress * progress * (3.0 - 2.0 * progress);
            long x;
            boolean integral;
            if (index < sampleCount) {
                eased += randomJitter(r, 0.004);
                long upper = (long) Math.floor(moveLength);
                x = Math.round(moveLength * eased);
                if (x < previousX) x = previousX;
                if (x > upper) x = upper;
                integral = true;
            } else {
                x = Math.round(moveLength);
                integral = false;
            }
            long interval;
            if (index <= 2) interval = randomRange(r, 45, 85);
            else if (index == sampleCount) interval = randomRange(r, 400, 700);
            else if (index >= sampleCount - 2) interval = randomRange(r, 70, 160);
            else interval = randomRange(r, 28, 38);
            int vertical;
            if (index == sampleCount) {
                vertical = 0;
            } else {
                long pick = randomRange(r, 0, 4);
                vertical = pick == 0 ? -1 : (pick == 4 ? 1 : 0);
            }
            points.add(new TrackPoint(index < sampleCount ? (double) x : moveLength, integral, vertical, interval));
            previousX = x;
        }
        return new Track(SLIDER_CANVAS_WIDTH, moveLength, points);
    }

    /** Serialize a track exactly like the Rust SDK / browser {@code JSON.stringify} field order. */
    public static String payloadJson(Track track) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"canvasLength\":").append(track.canvasLength())
                .append(",\"moveLength\":").append(Double.toString(track.moveLength()))
                .append(",\"tracks\":[");
        for (int i = 0; i < track.points().size(); i++) {
            TrackPoint p = track.points().get(i);
            if (i > 0) sb.append(',');
            sb.append("{\"a\":");
            if (p.integral()) sb.append((long) p.a());
            else sb.append(Double.toString(p.a()));
            sb.append(",\"b\":").append(p.b()).append(",\"c\":").append(p.c()).append('}');
        }
        return sb.append("]}").toString();
    }

    /** Solve one challenge end to end: locate the hole, build the track, derive the key and sign. */
    public static Solution solve(Challenge challenge) {
        if (challenge == null) throw new IllegalArgumentException("challenge is required");
        byte[] big = decodeImageBase64("bigImage", challenge.bigImage());
        byte[] small = decodeImageBase64("smallImage", challenge.smallImage());
        Target target;
        try {
            target = detectTarget(big, small);
        } catch (NwafuLoginException e) {
            throw new NwafuLoginException("locate NWAFU slider captcha hole (tagWidth "
                    + challenge.tagWidth() + "): " + e.getMessage(), e);
        }
        Track track = generateTrack(target.moveLength());
        String payload = payloadJson(track);
        byte[] key = safeSecureKey(small);
        String sign = encryptSliderSign(payload, key);
        return new Solution(target, track, payload, sign, track.waitMillis());
    }
}
