package com.cloudsync.wps.auth;

import com.cloudsync.wps.NwafuLoginException;
import com.cloudsync.wps.internal.Json;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Native ONNX Runtime YOLO hook for the legacy NWAFU CAS image captcha
 * ({@code captchaSwitch=1}).
 *
 * <p>When the CAS password page declares {@code captchaSwitch=1} and
 * {@code checkNeedCaptcha} says a captcha is required, {@link #solve} obtains a
 * fresh 80x30 JPEG from {@code /authserver/getCaptcha.htl} on the caller's CAS
 * session, writes it to a private temporary file, and runs the offline helper
 * once (one short-lived process, so the ONNX Runtime session and model weights
 * are unloaded when it exits). The bundled native helper is
 * {@code sdk/captcha-yolo/bin/nwafu-captcha-yolo.exe} (or its {@code .cmd}
 * wrapper); no Python is required for that path.
 *
 * <p>Helper resolution order: {@code nwafuCaptchaYoloCmd} /
 * {@code NWAFU_CAPTCHA_YOLO_CMD}, then the bundled
 * {@code sdk/captcha-yolo/bin} location under the working directory / code
 * location or one of their parents. The provider is
 * {@code NWAFU_CAPTCHA_YOLO_PROVIDER} (or {@code nwafuCaptchaYoloProvider}),
 * defaulting to {@code auto}. The helper contract is:
 * {@code <helper> <image> --json --provider <auto|cpu|dml|cuda|winml>} printing
 * one JSON object whose {@code text} is the four-character answer.
 */
public final class NwafuImageCaptcha {
    public static final String ENV_IMAGE = "NWAFU_CAPTCHA_IMAGE";
    public static final String ENV_YOLO_CMD = "NWAFU_CAPTCHA_YOLO_CMD";
    public static final String ENV_YOLO_PROVIDER = "NWAFU_CAPTCHA_YOLO_PROVIDER";
    public static final String ENV_YOLO_PYTHON = "NWAFU_CAPTCHA_YOLO_PYTHON";
    public static final Duration DEFAULT_HELPER_TIMEOUT = Duration.ofSeconds(30);

    private static final Pattern CAPTCHA_SWITCH = Pattern.compile("captchaSwitch\\s*=\\s*[\"']?(\\d+)");
    private static final int ANSWER_LENGTH = 4;
    private static final int MAX_STDOUT_BYTES = 1 << 20;
    private static final int MAX_STDERR_BYTES = 8 << 10;
    private static final int MAX_HELPER_DETAIL = 500;
    private static final String HELPER_DIR = "sdk/captcha-yolo/bin";

    /** Fetches one fresh captcha JPEG from the current CAS session. */
    @FunctionalInterface
    public interface Fetcher {
        byte[] fetch();
    }

    private record HelperResult(String text, double confidence, String providerUsed) {}

    private NwafuImageCaptcha() {}

    /**
     * Parse {@code var captchaSwitch = "1"|"2"} from a CAS login or refreshed
     * 401 form. A missing or malformed value defaults to the slider flow (2),
     * matching the Rust and OpenList SDKs.
     */
    public static int parseSwitch(String html) {
        if (html == null) return 2;
        Matcher m = CAPTCHA_SWITCH.matcher(html);
        if (m.find()) {
            try {
                return Integer.parseInt(m.group(1));
            } catch (NumberFormatException ignored) {
                // fall through to the slider default
            }
        }
        return 2;
    }

    /** Validate the 4-character ASCII alphanumeric answer; {@code null} when invalid. */
    public static String normalizeAnswer(String value) {
        String v = value == null ? "" : value.trim();
        if (v.length() != ANSWER_LENGTH) return null;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            if (!ok) return null;
        }
        return v;
    }

    /**
     * Fetch, recognize and return one image-captcha answer. Automation
     * failures (disabled, missing helper, invalid helper output, helper exit
     * failure/timeout) throw a clear {@link NwafuLoginException} and are not
     * retried; a captcha-worded password rejection is retried by the caller,
     * which invokes this method again for a fresh image.
     */
    public static String solve(NwafuLoginOptions options, Fetcher fetcher) {
        if (options == null) throw new IllegalArgumentException("options is required");
        if (fetcher == null) throw new IllegalArgumentException("fetcher is required");
        if (!options.solveImageCaptcha()) {
            throw fail("NWAFU CAS requires an image captcha (captchaSwitch=1) but automatic solving is disabled "
                    + "(set NwafuLoginOptions.solveImageCaptcha=true or unset NWAFU_CAPTCHA_IMAGE=off)");
        }
        String provider = normalizeProvider(options.nwafuCaptchaYoloProvider());
        String helper = resolveHelper(options.nwafuCaptchaYoloCmd());

        byte[] image;
        try {
            image = fetcher.fetch();
        } catch (NwafuLoginException e) {
            throw e;
        } catch (RuntimeException e) {
            throw fail("fetch NWAFU CAS image captcha: " + e.getMessage());
        }
        if (image == null || image.length <= 100 || image[0] != (byte) 0xFF || image[1] != (byte) 0xD8) {
            throw fail("NWAFU CAS getCaptcha did not return a JPEG (" + (image == null ? 0 : image.length) + " bytes)");
        }

        Path temp = null;
        try {
            temp = Files.createTempFile("nwafu-captcha-image-", ".jpg");
            Files.write(temp, image);
            HelperResult result = runHelper(helper, temp, provider, DEFAULT_HELPER_TIMEOUT);
            String answer = normalizeAnswer(result.text());
            if (answer == null) {
                throw fail("NWAFU image-captcha helper returned an invalid answer: \""
                        + abbreviate(result.text(), 80) + "\" (want 4 ASCII alphanumeric characters)");
            }
            if (options.captchaTrace()) {
                System.err.printf(Locale.ROOT,
                        "[nwafu-captcha] image captcha recognized: %s (confidence %.3f, provider=%s, requested=%s)%n",
                        answer, result.confidence(),
                        result.providerUsed().isEmpty() ? "?" : result.providerUsed(), provider);
            }
            return answer;
        } catch (IOException e) {
            throw new NwafuLoginException("write NWAFU image captcha temp file: " + e.getMessage(), e);
        } finally {
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                    // Best-effort cleanup; the image contains no credentials.
                }
            }
        }
    }

    /** Validate/normalize the acceleration provider; empty means {@code auto}. */
    public static String normalizeProvider(String raw) {
        String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (value.isEmpty()) return "auto";
        switch (value) {
            case "auto":
            case "cpu":
            case "dml":
            case "cuda":
            case "winml":
                return value;
            default:
                throw fail("invalid NWAFU_CAPTCHA_YOLO_PROVIDER \"" + raw
                        + "\" (expected auto|cpu|dml|cuda|winml)");
        }
    }

    /**
     * Resolve an existing helper file. Explicit configuration wins; otherwise
     * only the bundled {@code sdk/captcha-yolo/bin} directory under the working
     * directory, the code location and their parents is searched.
     */
    public static String resolveHelper(String explicit) {
        String configured = explicit == null ? "" : explicit.trim();
        if (!configured.isEmpty()) {
            Path path = Path.of(configured).toAbsolutePath().normalize();
            if (Files.isDirectory(path)) {
                for (String name : helperNames()) {
                    Path candidate = path.resolve(name);
                    if (Files.isRegularFile(candidate)) return candidate.toString();
                }
                throw fail("NWAFU image-captcha helper directory \"" + path + "\" contains no "
                        + String.join(" or ", helperNames()));
            }
            if (!Files.isRegularFile(path)) {
                throw fail("NWAFU image-captcha helper \"" + path + "\" was not found; set nwafuCaptchaYoloCmd "
                        + "or NWAFU_CAPTCHA_YOLO_CMD to sdk/captcha-yolo/bin/nwafu-captcha-yolo.exe (or .cmd)");
            }
            return path.toString();
        }

        List<Path> roots = new ArrayList<>();
        String cwd = System.getProperty("user.dir", ".");
        if (!cwd.isBlank()) roots.add(Path.of(cwd).toAbsolutePath().normalize());
        try {
            var source = NwafuImageCaptcha.class.getProtectionDomain().getCodeSource();
            if (source != null && source.getLocation() != null && "file".equals(source.getLocation().getProtocol())) {
                roots.add(Path.of(source.getLocation().toURI()).toAbsolutePath().normalize());
            }
        } catch (RuntimeException | java.net.URISyntaxException ignored) {
            // Code-source discovery is best effort; the working directory still applies.
        }
        for (Path root : roots) {
            Path dir = Files.isDirectory(root) ? root : root.getParent();
            for (int up = 0; up <= 6 && dir != null; up++, dir = dir.getParent()) {
                for (String rel : new String[]{HELPER_DIR, "captcha-yolo/bin"}) {
                    for (String name : helperNames()) {
                        Path candidate = dir.resolve(rel).resolve(name).normalize();
                        if (Files.isRegularFile(candidate)) return candidate.toString();
                    }
                }
            }
        }
        throw fail("NWAFU image-captcha helper was not found: set nwafuCaptchaYoloCmd or NWAFU_CAPTCHA_YOLO_CMD, "
                + "or place " + HELPER_DIR + "/nwafu-captcha-yolo.exe (or .cmd) under the working directory or a parent");
    }

    private static List<String> helperNames() {
        if (isWindows()) {
            return List.of("nwafu-captcha-yolo.exe", "nwafu-captcha-yolo.cmd", "nwafu-captcha-yolo.bat");
        }
        return List.of("nwafu-captcha-yolo", "nwafu-captcha-yolo.sh", "nwafu-captcha-yolo.cmd");
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    private static HelperResult runHelper(String helper, Path image, String provider, Duration timeout) {
        List<String> command = helperCommand(helper, image, provider);
        ProcessBuilder pb = new ProcessBuilder(command);
        Map<String, String> env = new LinkedHashMap<>(pb.environment());
        env.put(ENV_YOLO_PROVIDER, provider);
        pb.environment().clear();
        pb.environment().putAll(env);
        Process proc;
        try {
            proc = pb.start();
        } catch (IOException e) {
            throw fail("run NWAFU image-captcha helper \"" + helper + "\": " + e.getMessage());
        }
        byte[][] buffers = new byte[2][];
        IOException[] readErrors = new IOException[2];
        Thread stdoutReader = streamReader(proc.getInputStream(), MAX_STDOUT_BYTES, buffers, readErrors, 0,
                "nwafu-yolo-stdout");
        Thread stderrReader = streamReader(proc.getErrorStream(), MAX_STDERR_BYTES, buffers, readErrors, 1,
                "nwafu-yolo-stderr");
        stdoutReader.start();
        stderrReader.start();
        try {
            boolean finished = proc.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS);
            if (!finished) {
                proc.destroyForcibly();
                proc.waitFor(2, TimeUnit.SECONDS);
                throw fail("NWAFU image-captcha helper timed out after " + timeout.toSeconds() + "s");
            }
            stdoutReader.join(2000);
            stderrReader.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            proc.destroyForcibly();
            throw fail("Interrupted while running the NWAFU image-captcha helper");
        }
        String stdout = new String(buffers[0] == null ? new byte[0] : buffers[0], StandardCharsets.UTF_8);
        String stderr = new String(buffers[1] == null ? new byte[0] : buffers[1], StandardCharsets.UTF_8).trim();
        if (proc.exitValue() != 0) {
            String detail = stderr.isEmpty() ? stdout.trim() : stderr;
            throw fail("NWAFU image-captcha helper failed (exit " + proc.exitValue() + ")"
                    + (detail.isEmpty() ? "" : ": " + abbreviate(detail, MAX_HELPER_DETAIL)));
        }
        if (readErrors[0] != null) {
            throw fail("read NWAFU image-captcha helper output: " + readErrors[0].getMessage());
        }
        Map<String, Object> json;
        try {
            json = Json.parseObject(stdout.trim());
        } catch (RuntimeException e) {
            throw fail("decode NWAFU image-captcha helper JSON: " + e.getMessage()
                    + (stderr.isEmpty() ? "" : " (helper stderr: " + abbreviate(stderr, MAX_HELPER_DETAIL) + ")"));
        }
        String text = Json.string(json, "text");
        if (text.trim().isEmpty()) {
            throw fail("NWAFU image-captcha helper JSON is missing text");
        }
        Object confidenceValue = json.get("confidence");
        double confidence = confidenceValue instanceof Number n ? n.doubleValue() : 0.0;
        return new HelperResult(text, confidence, Json.string(json, "provider_used"));
    }

    private static List<String> helperCommand(String helper, Path image, String provider) {
        String lower = helper.toLowerCase(Locale.ROOT);
        List<String> command = new ArrayList<>();
        if (lower.endsWith(".py")) {
            String python = System.getenv(ENV_YOLO_PYTHON);
            command.add(python == null || python.isBlank() ? "python" : python.trim());
            command.add(helper);
        } else if (isWindows() && (lower.endsWith(".cmd") || lower.endsWith(".bat"))) {
            String comspec = System.getenv("ComSpec");
            command.add(comspec == null || comspec.isBlank() ? "cmd.exe" : comspec);
            command.add("/d");
            command.add("/c");
            // "call" preserves batch arguments even when the helper or image
            // path contains spaces (plain `cmd /c "quoted path" ...` does not).
            command.add("call");
            command.add(helper);
        } else {
            command.add(helper);
        }
        command.add(image.toString());
        command.add("--json");
        command.add("--provider");
        command.add(provider);
        return command;
    }

    private static Thread streamReader(InputStream in, int limit, byte[][] buffers, IOException[] errors, int index,
                                       String name) {
        Thread t = new Thread(() -> {
            try (in) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    int room = limit - out.size();
                    if (room > 0) out.write(buf, 0, Math.min(room, n));
                }
                buffers[index] = out.toByteArray();
            } catch (IOException e) {
                errors[index] = e;
            }
        }, name);
        t.setDaemon(true);
        return t;
    }

    private static String abbreviate(String text, int max) {
        String t = text == null ? "" : text.replaceAll("\\s+", " ").trim();
        return t.length() <= max ? t : t.substring(0, max) + "...";
    }

    private static NwafuLoginException fail(String message) {
        return new NwafuLoginException(message);
    }
}
