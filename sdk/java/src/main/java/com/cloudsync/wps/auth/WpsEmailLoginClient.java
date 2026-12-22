package com.cloudsync.wps.auth;

import com.cloudsync.wps.WpsEmailLoginException;
import com.cloudsync.wps.internal.Json;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * WPS native email/password sign-in through the browser-assisted Geetest
 * helper ({@code tools/wps-email-login/wps-email-login.mjs}).
 *
 * <p>The helper receives {@code WPS_EMAIL}/{@code WPS_PASSWORD} only through
 * its process environment, writes the raw Cookie header to a private temporary
 * file via {@code --cookie-out}, and prints one JSON summary on stdout. This
 * class resolves/dispatches the helper, enforces a bounded process timeout,
 * drains and bounds captured stdout/stderr, validates the cookie file, and
 * removes the temporary directory. Passwords/cookies are never logged or put
 * in argv.
 */
public final class WpsEmailLoginClient {
    private static final String HELPER_ENV = "CLOUDSYNC_WPS_EMAIL_HELPER";
    private static final String NODE_ENV = "CLOUDSYNC_NODE";
    private static final List<String> HELPER_ENTRIES = List.of(
            "wps-email-login.exe", "wps-email-login.mjs", "wps-email-login.js",
            "wps-email-login.cjs", "wps-email-login.cmd", "wps-email-login.bat", "wps-email-login");
    private static final int OUTPUT_LIMIT = 256 * 1024;
    private static final int COOKIE_LIMIT = 64 * 1024;

    private final WpsEmailLoginOptions options;

    public WpsEmailLoginClient() {
        this(WpsEmailLoginOptions.defaults());
    }

    public WpsEmailLoginClient(WpsEmailLoginOptions options) {
        if (options == null) throw new IllegalArgumentException("options is required");
        this.options = options;
    }

    public WpsEmailLoginOptions options() {
        return options;
    }

    /**
     * Stable {@code wps-session.json} key material for credential-only email
     * login. Matches the Rust SDK's namespace: email is trimmed/lower-cased and
     * the account base is kept so deployments do not share a session entry.
     */
    public static String sessionSource(String email, String accountBase) {
        String e = email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
        String base = accountBase == null ? "" : accountBase.trim();
        while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        return "wps-email-login-v1:" + e + ":" + base;
    }

    public WpsEmailSession login(String email, String password) {
        return login(new WpsEmailCredentials(email, password));
    }

    /** Run the helper once and return its fresh WPS session. */
    public WpsEmailSession login(WpsEmailCredentials credentials) {
        if (credentials == null) throw new IllegalArgumentException("credentials is required");
        Path helper = resolveHelper(options.helper());
        Path tempDir = null;
        try {
            tempDir = Files.createTempDirectory("wps-email-login-");
            Path cookieFile = tempDir.resolve("wps-email-cookie.txt");
            List<String> command = helperCommand(helper, cookieFile);
            ProcessBuilder pb = new ProcessBuilder(command);
            // Credentials only through the child environment, never argv/files.
            pb.environment().put("WPS_EMAIL", credentials.email());
            pb.environment().put("WPS_PASSWORD", credentials.password());
            pb.environment().put("WPS_HEADLESS", options.headless() ? "1" : "0");
            pb.redirectInput(ProcessBuilder.Redirect.PIPE);
            Process process;
            try {
                process = pb.start();
            } catch (IOException e) {
                throw new WpsEmailLoginException("Unable to start WPS email login helper " + helper
                        + " (Node.js 20+ is required for .mjs/.js helpers, or use a packaged wps-email-login.exe): "
                        + e.getMessage(), e);
            }
            try {
                process.getOutputStream().close();
            } catch (IOException ignored) {
                // stdin is not used by the helper; ignore a broken pipe
            }
            Capture out = new Capture(process.getInputStream(), "wps-email-helper-stdout");
            Capture err = new Capture(process.getErrorStream(), "wps-email-helper-stderr");
            out.start();
            err.start();
            long timeoutMs = options.timeout().toMillis();
            boolean finished;
            try {
                finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new WpsEmailLoginException("Interrupted while waiting for WPS email login helper", e);
            }
            if (!finished) {
                process.destroyForcibly();
                try {
                    process.waitFor(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                out.join(400);
                err.join(250);
                String tail = tail(err.text(), 1200);
                throw new WpsEmailLoginException("WPS email login helper timed out after "
                        + options.timeout().toSeconds() + "s" + (tail.isEmpty() ? "" : ": " + tail));
            }
            out.join(1500);
            err.join(1000);
            int exit = process.exitValue();
            String stdout = out.text();
            String stderr = err.text();
            String stderrTail = tail(stderr, 2000);
            if (exit != 0) {
                throw new WpsEmailLoginException("WPS email login helper " + helper + " failed (exit " + exit + ")"
                        + (stderrTail.isEmpty() ? "" : ": " + stderrTail));
            }
            Map<String, Object> summary = parseSummary(stdout);
            String result = Json.string(summary, "result");
            if (!"ok".equals(result)) {
                String msg = Json.string(summary, "msg", "message");
                throw new WpsEmailLoginException("WPS email login helper did not return result=ok (got "
                        + result + ")" + (!msg.isEmpty() ? ": " + msg : "")
                        + (stderrTail.isEmpty() ? "" : " | " + stderrTail));
            }
            String cookie = readCookieFile(cookieFile);
            long userId = Json.longValue(summary, "userid", "user_id");
            String reportedEmail = Json.string(summary, "email");
            if (reportedEmail.isBlank()) reportedEmail = credentials.email();
            String loginMode = Json.string(summary, "loginmode", "login_mode");
            return new WpsEmailSession(cookie, reportedEmail, userId, loginMode);
        } catch (IOException e) {
            throw new WpsEmailLoginException("WPS email login helper I/O failed: " + e.getMessage(), e);
        } finally {
            if (tempDir != null) deleteTree(tempDir);
        }
    }

    private List<String> helperCommand(Path helper, Path cookieFile) {
        String name = helper.getFileName().toString().toLowerCase(Locale.ROOT);
        String ext = "";
        int dot = name.lastIndexOf('.');
        if (dot >= 0) ext = name.substring(dot + 1);
        List<String> cmd = new ArrayList<>();
        switch (ext) {
            case "mjs", "js", "cjs" -> {
                String node = System.getenv(NODE_ENV);
                cmd.add(node == null || node.isBlank() ? "node" : node);
                cmd.add(helper.toString());
            }
            case "cmd", "bat" -> {
                boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
                cmd.add(windows ? "cmd.exe" : "cmd");
                cmd.add("/D");
                cmd.add("/C");
                cmd.add(helper.toString());
            }
            default -> cmd.add(helper.toString());
        }
        cmd.add("--cookie-out");
        cmd.add(cookieFile.toString());
        if (!options.headless()) cmd.add("--headed");
        return cmd;
    }

    private static Map<String, Object> parseSummary(String stdout) {
        String trimmed = stdout == null ? "" : stdout.trim();
        if (trimmed.isEmpty()) throw new WpsEmailLoginException("WPS email login helper produced no JSON output");
        try {
            return Json.parseObject(trimmed);
        } catch (RuntimeException whole) {
            // Contract is one JSON object; tolerate diagnostics printed before it.
            String[] lines = trimmed.split("\\R");
            for (int i = lines.length - 1; i >= 0; i--) {
                String line = lines[i].trim();
                if (line.isEmpty()) continue;
                try {
                    return Json.parseObject(line);
                } catch (RuntimeException ignored) {
                    break;
                }
            }
            String preview = trimmed.length() <= 300 ? trimmed : trimmed.substring(0, 300);
            throw new WpsEmailLoginException("WPS email login helper returned invalid JSON output: " + preview);
        }
    }

    private static String readCookieFile(Path path) {
        try {
            if (!Files.isRegularFile(path)) {
                throw new WpsEmailLoginException("WPS email login helper did not write the --cookie-out cookie file");
            }
            long size = Files.size(path);
            if (size == 0 || size > COOKIE_LIMIT) {
                throw new WpsEmailLoginException("WPS email login helper wrote an empty or oversized cookie file (" + size + " bytes)");
            }
            String cookie = Files.readString(path, StandardCharsets.UTF_8).trim();
            if (cookie.isEmpty()) throw new WpsEmailLoginException("WPS email login helper wrote an empty cookie");
            for (int i = 0; i < cookie.length(); i++) {
                char c = cookie.charAt(i);
                if (c == '\r' || c == '\n' || c == '\0' || Character.isISOControl(c)) {
                    throw new WpsEmailLoginException("WPS email login cookie output contains control characters (expected one raw Cookie header)");
                }
            }
            if (!cookie.contains("=")) throw new WpsEmailLoginException("WPS email login cookie output is not a raw Cookie header");
            return cookie;
        } catch (IOException e) {
            throw new WpsEmailLoginException("Unable to read WPS email login cookie output: " + e.getMessage(), e);
        }
    }

    /**
     * Explicit helper path (file or directory) or auto-discovery. The default
     * looks at {@code CLOUDSYNC_WPS_EMAIL_HELPER}, then {@code tools/wps-email-login}
     * (and {@code wps-email-login}) beside {@code wps-email-login.*} in the
     * current/class location and their ancestors (including the repository's
     * {@code tools/wps-email-login}). A directory is accepted.
     */
    public static Path resolveHelper(Path explicit) {
        return resolveHelper(explicit, Path.of("").toAbsolutePath());
    }

    /**
     * Same as {@link #resolveHelper(Path)} with an explicit current-directory
     * root for deterministic discovery tests. The repository's
     * {@code tools/wps-email-login} is found from the class location as a
     * fallback when the current-directory tree has no helper.
     */
    public static Path resolveHelper(Path explicit, Path currentDirectory) {
        if (explicit != null) return resolveExplicit(explicit, "wps_email_helper");
        String env = System.getenv(HELPER_ENV);
        if (env != null && !env.isBlank()) return resolveExplicit(Path.of(env), HELPER_ENV);
        Set<Path> dirs = new LinkedHashSet<>();
        addAncestors(currentDirectory == null ? Path.of("").toAbsolutePath() : currentDirectory, dirs);
        try {
            Path code = Path.of(WpsEmailLoginClient.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            if (Files.isRegularFile(code)) code = code.getParent();
            addAncestors(code, dirs);
        } catch (Exception ignored) {
            // code source is optional for helper discovery
        }
        for (Path dir : dirs) {
            Path entry = findHelperEntry(dir);
            if (entry != null) return canonical(entry);
        }
        throw new WpsEmailLoginException("WPS email login helper not found: set wps_email_helper (or "
                + HELPER_ENV + ") to wps-email-login.exe/.mjs, or place the helper in tools/wps-email-login "
                + "beside the current/class location (repository: tools/wps-email-login)");
    }

    private static void addAncestors(Path start, Set<Path> out) {
        Path cur = start == null ? null : start.toAbsolutePath().normalize();
        for (int i = 0; i < 7 && cur != null; i++) {
            out.add(cur);
            out.add(cur.resolve("tools").resolve("wps-email-login"));
            out.add(cur.resolve("wps-email-login"));
            cur = cur.getParent();
        }
    }

    private static Path resolveExplicit(Path path, String source) {
        Path absolute = path.toAbsolutePath().normalize();
        if (!Files.exists(absolute)) {
            throw new WpsEmailLoginException("WPS email login helper from " + source + " was not found at " + absolute);
        }
        Path helper = Files.isDirectory(absolute) ? findHelperEntry(absolute) : absolute;
        if (helper == null) {
            throw new WpsEmailLoginException("WPS email login helper directory from " + source
                    + " has no wps-email-login.exe/.mjs: " + absolute);
        }
        if (!Files.isRegularFile(helper)) {
            throw new WpsEmailLoginException("WPS email login helper from " + source + " is not a regular file: " + helper);
        }
        return canonical(helper);
    }

    private static Path findHelperEntry(Path dir) {
        for (String name : HELPER_ENTRIES) {
            Path candidate = dir.resolve(name);
            if (Files.isRegularFile(candidate)) return candidate;
        }
        return null;
    }

    private static Path canonical(Path path) {
        try {
            return path.toRealPath();
        } catch (IOException e) {
            return path.toAbsolutePath().normalize();
        }
    }

    private static String tail(String text, int maxChars) {
        if (text == null) return "";
        String trimmed = text.trim();
        return trimmed.length() <= maxChars ? trimmed : trimmed.substring(trimmed.length() - maxChars);
    }

    private static void deleteTree(Path dir) {
        try (var stream = Files.walk(dir)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // best-effort cleanup of the private temp dir (contains cookie output)
                }
            });
        } catch (IOException ignored) {
            // best-effort cleanup
        }
    }

    private static final class Capture implements Runnable {
        private final InputStream in;
        private final Thread thread;
        private final ByteArrayOutputStream kept = new ByteArrayOutputStream();
        private final Object lock = new Object();

        Capture(InputStream in, String name) {
            this.in = in;
            this.thread = new Thread(this, name);
            this.thread.setDaemon(true);
        }

        void start() { thread.start(); }

        @Override
        public void run() {
            byte[] buf = new byte[8192];
            try {
                int n;
                while ((n = in.read(buf)) > 0) {
                    synchronized (lock) {
                        int keep = Math.min(n, OUTPUT_LIMIT - kept.size());
                        if (keep > 0) kept.write(buf, 0, keep);
                    }
                }
            } catch (IOException ignored) {
                // pipe closed on timeout/destroy
            } finally {
                try {
                    in.close();
                } catch (IOException ignored) {
                }
            }
        }

        void join(long millis) {
            try {
                thread.join(millis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        String text() {
            synchronized (lock) {
                return kept.toString(StandardCharsets.UTF_8);
            }
        }
    }
}
