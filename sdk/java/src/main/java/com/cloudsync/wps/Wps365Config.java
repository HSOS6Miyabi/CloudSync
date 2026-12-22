package com.cloudsync.wps;

import com.cloudsync.wps.auth.NwafuCredentials;
import com.cloudsync.wps.auth.NwafuLoginOptions;
import com.cloudsync.wps.auth.WpsEmailCredentials;
import com.cloudsync.wps.auth.WpsEmailLoginOptions;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Immutable configuration for {@link Wps365Client}, the NIO provider and the
 * sync helper. Create it with {@link #builder()} or one of the cookie or
 * environment factories. Cookie values are held in memory only and are never
 * printed by the library.
 */
public final class Wps365Config {
    public static final String DEFAULT_USER_AGENT =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    public static final String DEFAULT_DRIVE_BASE = "https://drive.wps.cn";
    public static final String DEFAULT_ACCOUNT_BASE = "https://account.wps.cn";
    public static final String DEFAULT_PLUS_BASE = "https://365.kdocs.cn";
    public static final long DEFAULT_BLOCK_THRESHOLD_BYTES = 20L * 1024 * 1024;
    public static final long DEFAULT_BLOCK_PART_SIZE = 10L * 1024 * 1024;

    private final String cookie;
    private final String driveBase;
    private final String accountBase;
    private final String plusBase;
    private final String userAgent;
    private final Path sessionFile;
    private final Long groupId;
    private final long rootFolderId;
    private final Duration connectTimeout;
    private final Duration requestTimeout;
    private final Duration downloadTimeout;
    private final long retryBaseMillis;
    private final int maxTransientRetries;
    private final long blockThresholdBytes;
    private final long blockPartSize;
    private final NwafuCredentials nwafuCredentials;
    private final NwafuLoginOptions nwafuLoginOptions;
    private final String nwafuAuthBase;
    private final boolean autoRelogin;
    private final Boolean nwafuCaptchaSolve;
    private final Boolean nwafuCaptchaForce;
    private final Boolean nwafuCaptchaTrace;
    private final Integer nwafuCaptchaSliderMaxAttempts;
    private final Boolean nwafuCaptchaSolveImage;
    private final String nwafuCaptchaYoloCmd;
    private final String nwafuCaptchaYoloProvider;
    private final WpsEmailCredentials wpsEmailCredentials;
    private final Path wpsEmailHelper;
    private final boolean wpsEmailHeadless;
    private final Duration wpsEmailTimeout;

    private Wps365Config(Builder b) {
        this.cookie = b.cookie == null ? "" : b.cookie.trim();
        this.driveBase = stripSlash(b.driveBase);
        this.accountBase = stripSlash(b.accountBase);
        this.plusBase = stripSlash(b.plusBase);
        this.userAgent = b.userAgent;
        this.sessionFile = b.sessionFile;
        this.groupId = b.groupId;
        this.rootFolderId = b.rootFolderId;
        this.connectTimeout = b.connectTimeout;
        this.requestTimeout = b.requestTimeout;
        this.downloadTimeout = b.downloadTimeout;
        this.retryBaseMillis = b.retryBaseMillis;
        this.maxTransientRetries = b.maxTransientRetries;
        this.blockThresholdBytes = b.blockThresholdBytes;
        this.blockPartSize = b.blockPartSize;
        this.nwafuCredentials = b.nwafuCredentials;
        this.nwafuLoginOptions = b.nwafuLoginOptions;
        this.nwafuAuthBase = stripSlash(b.nwafuAuthBase);
        this.autoRelogin = b.autoRelogin;
        this.nwafuCaptchaSolve = b.nwafuCaptchaSolve;
        this.nwafuCaptchaForce = b.nwafuCaptchaForce;
        this.nwafuCaptchaTrace = b.nwafuCaptchaTrace;
        this.nwafuCaptchaSliderMaxAttempts = b.nwafuCaptchaSliderMaxAttempts;
        this.nwafuCaptchaSolveImage = b.nwafuCaptchaSolveImage;
        this.nwafuCaptchaYoloCmd = b.nwafuCaptchaYoloCmd == null || b.nwafuCaptchaYoloCmd.isBlank()
                ? null : b.nwafuCaptchaYoloCmd.trim();
        this.nwafuCaptchaYoloProvider = b.nwafuCaptchaYoloProvider == null || b.nwafuCaptchaYoloProvider.isBlank()
                ? null : b.nwafuCaptchaYoloProvider.trim().toLowerCase(java.util.Locale.ROOT);
        String email = b.wpsEmail;
        String emailPassword = b.wpsPassword;
        if (b.wpsEmailEnv != null) {
            String v = envRef(b.wpsEmailEnv, "wps_email");
            if (v != null) email = v;
        }
        if (b.wpsPasswordEnv != null) {
            String v = envRef(b.wpsPasswordEnv, "wps_password");
            if (v != null) emailPassword = v;
        }
        email = email == null || email.isBlank() ? null : email.trim();
        emailPassword = emailPassword == null || emailPassword.isBlank() ? null : emailPassword;
        if ((email == null) != (emailPassword == null)) {
            throw new IllegalArgumentException("WPS email login requires both wps_email and wps_password");
        }
        this.wpsEmailCredentials = email == null ? null : new WpsEmailCredentials(email, emailPassword);
        String helperText = b.wpsEmailHelper == null ? null : b.wpsEmailHelper.toString();
        if (b.wpsEmailHelperEnv != null) {
            String v = envRef(b.wpsEmailHelperEnv, "wps_email_helper");
            if (v != null) helperText = v;
        }
        this.wpsEmailHelper = helperText == null || helperText.isBlank() ? null : Path.of(helperText.trim());
        boolean emailHeadless = b.wpsEmailHeadless;
        if (b.wpsEmailHeadlessEnv != null) {
            String v = envRef(b.wpsEmailHeadlessEnv, "wps_email_headless");
            if (v != null) emailHeadless = parseSwitch(v, "wps_email_headless");
        }
        this.wpsEmailHeadless = emailHeadless;
        Duration emailTimeout = b.wpsEmailTimeout;
        if (b.wpsEmailTimeoutEnv != null) {
            String v = envRef(b.wpsEmailTimeoutEnv, "wps_email_timeout_secs");
            if (v != null) emailTimeout = parseEmailTimeout(v);
        }
        this.wpsEmailTimeout = emailTimeout;
        if (emailTimeout == null || emailTimeout.compareTo(WpsEmailLoginOptions.MIN_TIMEOUT) < 0
                || emailTimeout.compareTo(WpsEmailLoginOptions.MAX_TIMEOUT) > 0) {
            throw new IllegalArgumentException("wps_email_timeout_secs must be between 5 and 900 seconds");
        }
        if (cookie.isEmpty() && wpsEmailCredentials == null && nwafuCredentials == null) {
            throw new IllegalArgumentException("WPS cookie, wps_email/wps_password, or NWAFU credentials required "
                    + "(set cookie/cookieFile, WPS_EMAIL/WPS_PASSWORD, CAMPUS_USERNAME/CAMPUS_PASSWORD/TOTP_SECRET, "
                    + "or the corresponding builder methods)");
        }
        if (cookie.indexOf('\r') >= 0 || cookie.indexOf('\n') >= 0) throw new IllegalArgumentException("WPS cookie must be a single header value");
        validateBase("driveBase", driveBase);
        validateBase("accountBase", accountBase);
        validateBase("plusBase", plusBase);
        validateBase("nwafuAuthBase", nwafuAuthBase);
        if (userAgent == null || userAgent.isBlank()) throw new IllegalArgumentException("userAgent must not be blank");
        if (groupId != null && groupId <= 0) throw new IllegalArgumentException("groupId must be positive");
        if (rootFolderId < 0) throw new IllegalArgumentException("rootFolderId must be >= 0");
        if (connectTimeout.isNegative() || connectTimeout.isZero()) throw new IllegalArgumentException("connectTimeout must be positive");
        if (requestTimeout.isNegative() || requestTimeout.isZero()) throw new IllegalArgumentException("requestTimeout must be positive");
        if (downloadTimeout.isNegative() || downloadTimeout.isZero()) throw new IllegalArgumentException("downloadTimeout must be positive");
        if (retryBaseMillis < 0) throw new IllegalArgumentException("retryBaseMillis must be >= 0");
        if (maxTransientRetries < 0 || maxTransientRetries > 20) throw new IllegalArgumentException("maxTransientRetries must be 0..20");
        if (blockThresholdBytes < 1) throw new IllegalArgumentException("blockThresholdBytes must be positive");
        if (blockPartSize < 0) throw new IllegalArgumentException("blockPartSize must be >= 0 (0 = derive from server limits)");
    }

    private static String stripSlash(String s) {
        String v = s == null ? "" : s.trim();
        while (v.endsWith("/")) v = v.substring(0, v.length() - 1);
        return v;
    }

    private static void validateBase(String name, String value) {
        try {
            URI uri = URI.create(value);
            if (!("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
                    || uri.getHost() == null || uri.getUserInfo() != null) {
                throw new IllegalArgumentException(name + " must be an http(s) URL without userinfo: " + value);
            }
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(name + " is not a valid URL: " + value, e);
        }
    }

    private static String envRef(String variable, String key) {
        String value = System.getenv(variable);
        if (value == null) {
            throw new IllegalArgumentException("Missing WPS email credential environment variable " + variable + " for " + key);
        }
        return value.isBlank() ? null : value;
    }

    private static boolean parseSwitch(String value, String key) {
        String v = value.trim().toLowerCase(java.util.Locale.ROOT);
        if (v.equals("1") || v.equals("true") || v.equals("yes") || v.equals("on")) return true;
        if (v.equals("0") || v.equals("false") || v.equals("no") || v.equals("off")) return false;
        throw new IllegalArgumentException("WPS option " + key + " must be true or false (got " + value + ")");
    }

    private static Duration parseEmailTimeout(String value) {
        long secs;
        try {
            secs = Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("wps_email_timeout_secs must be an integer number of seconds (got " + value + ")");
        }
        if (secs < 5 || secs > 900) {
            throw new IllegalArgumentException("wps_email_timeout_secs must be between 5 and 900 seconds");
        }
        return Duration.ofSeconds(secs);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static Wps365Config fromCookie(String cookie) {
        return builder().cookie(cookie).build();
    }

    public static Wps365Config fromCookieFile(Path cookieFile) {
        return builder().cookieFile(cookieFile).build();
    }

    /** Reads {@code WPS365_COOKIE}/{@code WPS365_COOKIE_FILE} and related optional settings. */
    public static Wps365Config fromEnvironment() {
        Map<String, String> env = new LinkedHashMap<>();
        for (String name : new String[]{"WPS365_COOKIE", "WPS365_COOKIE_FILE", "WPS365_SESSION_FILE",
                "WPS365_DRIVE_BASE", "WPS365_ACCOUNT_BASE", "WPS365_PLUS_BASE", "WPS365_GROUP_ID",
                "WPS365_ROOT_FOLDER_ID", "WPS365_BLOCK_THRESHOLD_BYTES", "WPS365_BLOCK_PART_SIZE",
                "NWAFU_CAPTCHA_SLIDER", "NWAFU_CAPTCHA_IMAGE", "NWAFU_CAPTCHA_YOLO_CMD",
                "NWAFU_CAPTCHA_YOLO_PROVIDER", "NWAFU_CAPTCHA_FORCE", "NWAFU_CAPTCHA_TRACE",
                "NWAFU_CAPTCHA_MAX_ATTEMPTS"}) {
            String value = System.getenv(name);
            if (value != null && !value.isBlank()) env.put(name, value);
        }
        String cookie = System.getenv("WPS365_COOKIE");
        String cookieFile = System.getenv("WPS365_COOKIE_FILE");
        if (cookie != null && !cookie.isBlank()) env.put("cookie", cookie);
        if (cookieFile != null && !cookieFile.isBlank()) env.put("cookieFile", cookieFile);
        NwafuCredentials campus = NwafuCredentials.fromEnvironment();
        if (campus != null) {
            env.put("nwafuUsername", campus.username());
            env.put("nwafuPassword", campus.password());
            env.put("nwafuTotpSecret", campus.totpSecret());
        }
        String nwafuAuth = System.getenv("WPS365_NWAFU_AUTH_BASE");
        if (nwafuAuth != null && !nwafuAuth.isBlank()) env.put("nwafuAuthBase", nwafuAuth);
        String autoReloginEnv = System.getenv("WPS365_AUTO_RELOGIN");
        if (autoReloginEnv != null && !autoReloginEnv.isBlank()) env.put("autoRelogin", autoReloginEnv);
        String[] emailEnvKeys = {"WPS_EMAIL", "WPS_PASSWORD", "CLOUDSYNC_WPS_EMAIL_HELPER",
                "CLOUDSYNC_WPS_EMAIL_HEADLESS", "CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS"};
        String[] emailConfigKeys = {"wps_email", "wps_password", "wps_email_helper",
                "wps_email_headless", "wps_email_timeout_secs"};
        for (int i = 0; i < emailEnvKeys.length; i++) {
            String value = System.getenv(emailEnvKeys[i]);
            if (value != null && !value.isBlank()) env.put(emailConfigKeys[i], value);
        }
        for (String key : new String[]{"sessionFile", "driveBase", "accountBase", "plusBase", "groupId", "rootFolderId",
                "blockThresholdBytes", "blockPartSize"}) {
            String value = System.getenv("WPS365_" + key.replaceAll("([a-z])([A-Z])", "$1_$2").toUpperCase(java.util.Locale.ROOT));
            if (value != null && !value.isBlank()) env.put(key, value);
        }
        return fromEnvironment(env);
    }

    /**
     * Build from FileSystem environment values (or a system-like map). Keys:
     * {@code cookie}, {@code cookieFile}, {@code sessionFile}, {@code groupId},
     * {@code rootFolderId}, {@code driveBase}, {@code accountBase},
     * {@code plusBase}, {@code blockThresholdBytes}, {@code blockPartSize}.
     */
    public static Wps365Config fromEnvironment(Map<String, ?> env) {
        if (env == null) env = Map.of();
        Builder b = builder();
        String cookie = value(env, "cookie", "WPS365_COOKIE");
        String cookieFile = value(env, "cookieFile", "WPS365_COOKIE_FILE");
        if (cookieFile != null && cookie == null) b.cookieFile(Path.of(cookieFile));
        if (cookie != null) b.cookie(cookie);
        String sessionFile = value(env, "sessionFile", "WPS365_SESSION_FILE");
        if (sessionFile != null) b.sessionFile(Path.of(sessionFile));
        String drive = value(env, "driveBase", "WPS365_DRIVE_BASE");
        if (drive != null) b.driveBase(drive);
        String account = value(env, "accountBase", "WPS365_ACCOUNT_BASE");
        if (account != null) b.accountBase(account);
        String plus = value(env, "plusBase", "WPS365_PLUS_BASE");
        if (plus != null) b.plusBase(plus);
        String ua = value(env, "userAgent", "WPS365_USER_AGENT");
        if (ua != null) b.userAgent(ua);
        String group = value(env, "groupId", "WPS365_GROUP_ID");
        if (group != null) b.groupId(Long.parseLong(group));
        String root = value(env, "rootFolderId", "WPS365_ROOT_FOLDER_ID");
        if (root != null) b.rootFolderId(Long.parseLong(root));
        String threshold = value(env, "blockThresholdBytes", "WPS365_BLOCK_THRESHOLD_BYTES");
        if (threshold != null) b.blockThresholdBytes(Long.parseLong(threshold));
        String partSize = value(env, "blockPartSize", "WPS365_BLOCK_PART_SIZE");
        if (partSize != null) b.blockPartSize(Long.parseLong(partSize));
        String nwafuUser = value(env, "nwafuUsername", "CAMPUS_USERNAME");
        if (nwafuUser == null) nwafuUser = value(env, "NWAFU_USERNAME", "WPS365_CAMPUS_USERNAME");
        String nwafuPass = value(env, "nwafuPassword", "CAMPUS_PASSWORD");
        if (nwafuPass == null) nwafuPass = value(env, "NWAFU_PASSWORD", "WPS365_CAMPUS_PASSWORD");
        String nwafuTotp = value(env, "nwafuTotpSecret", "TOTP_SECRET");
        if (nwafuTotp == null) nwafuTotp = value(env, "NWAFU_TOTP_SECRET", "WPS365_TOTP_SECRET");
        if (nwafuUser != null || nwafuPass != null || nwafuTotp != null) {
            if (nwafuUser == null || nwafuPass == null || nwafuTotp == null) {
                throw new IllegalArgumentException("Partial NWAFU credentials; set nwafuUsername/nwafuPassword/nwafuTotpSecret "
                        + "(or CAMPUS_USERNAME/CAMPUS_PASSWORD/TOTP_SECRET)");
            }
            b.nwafuCredentials(nwafuUser, nwafuPass, nwafuTotp);
        }
        String nwafuAuth = value(env, "nwafuAuthBase", "WPS365_NWAFU_AUTH_BASE");
        if (nwafuAuth != null) b.nwafuAuthBase(nwafuAuth);
        String autoRelogin = value(env, "autoRelogin", "WPS365_AUTO_RELOGIN");
        if (autoRelogin != null) b.autoRelogin(Boolean.parseBoolean(autoRelogin));
        // Slider-captcha env switches (also readable directly by NwafuLoginOptions;
        // applying them here makes Wps365Config.fromEnvironment(map) honor a
        // system-like map the same way as the OS environment).
        boolean sliderKey = env.containsKey("NWAFU_CAPTCHA_SLIDER");
        boolean imageKey = env.containsKey("NWAFU_CAPTCHA_IMAGE");
        boolean forceKey = env.containsKey("NWAFU_CAPTCHA_FORCE");
        boolean traceKey = env.containsKey("NWAFU_CAPTCHA_TRACE");
        if (sliderKey || imageKey || forceKey || traceKey) {
            NwafuLoginOptions.CaptchaEnvironment captcha = NwafuLoginOptions.captchaFromEnv(env);
            if (sliderKey) b.solveSliderCaptcha(captcha.solveSliderCaptcha());
            if (imageKey) b.solveImageCaptcha(captcha.solveImageCaptcha());
            if (forceKey) b.forceCaptcha(captcha.forceCaptcha());
            if (traceKey) b.captchaTrace(captcha.captchaTrace());
        }
        String yoloCmd = value(env, "nwafuCaptchaYoloCmd", "NWAFU_CAPTCHA_YOLO_CMD");
        if (yoloCmd != null) b.nwafuCaptchaYoloCmd(yoloCmd);
        String yoloProvider = value(env, "nwafuCaptchaYoloProvider", "NWAFU_CAPTCHA_YOLO_PROVIDER");
        if (yoloProvider != null) b.nwafuCaptchaYoloProvider(yoloProvider);
        Object maxAttempts = env.get("NWAFU_CAPTCHA_MAX_ATTEMPTS");
        if (maxAttempts != null && !String.valueOf(maxAttempts).trim().isEmpty()) {
            b.sliderMaxAttempts(Integer.parseInt(String.valueOf(maxAttempts).trim()));
        }
        // WPS native email/password login: env references, inline values, then
        // WPS_EMAIL/WPS_PASSWORD/CLOUDSYNC_WPS_EMAIL_* environment fallbacks.
        String emailRef = value(env, "wps_email_env", "WPS_EMAIL_ENV");
        if (emailRef != null) {
            String v = mapOrSystemEnv(env, emailRef, "wps_email");
            if (v != null) b.wpsEmail(v);
        }
        String passwordRef = value(env, "wps_password_env", "WPS_PASSWORD_ENV");
        if (passwordRef != null) {
            String v = mapOrSystemEnv(env, passwordRef, "wps_password");
            if (v != null) b.wpsPassword(v);
        }
        String helperRef = value(env, "wps_email_helper_env", "CLOUDSYNC_WPS_EMAIL_HELPER_ENV");
        if (helperRef != null) {
            String v = mapOrSystemEnv(env, helperRef, "wps_email_helper");
            if (v != null) b.wpsEmailHelper(v);
        }
        String emailInline = value(env, "wps_email", "WPS_EMAIL");
        if (emailInline != null && b.wpsEmail == null) b.wpsEmail(emailInline);
        String passwordInline = rawValue(env, "wps_password", "WPS_PASSWORD");
        if (passwordInline != null && b.wpsPassword == null) b.wpsPassword(passwordInline);
        String helperInline = value(env, "wps_email_helper", "CLOUDSYNC_WPS_EMAIL_HELPER");
        if (helperInline != null && b.wpsEmailHelper == null) b.wpsEmailHelper(helperInline);
        String headlessRef = value(env, "wps_email_headless_env", "CLOUDSYNC_WPS_EMAIL_HEADLESS_ENV");
        if (headlessRef != null) {
            String v = mapOrSystemEnv(env, headlessRef, "wps_email_headless");
            if (v != null) b.wpsEmailHeadless(parseSwitch(v, "wps_email_headless"));
        }
        String headlessInline = value(env, "wps_email_headless", "CLOUDSYNC_WPS_EMAIL_HEADLESS");
        if (headlessInline != null) b.wpsEmailHeadless(parseSwitch(headlessInline, "wps_email_headless"));
        String timeoutRef = value(env, "wps_email_timeout_env", "CLOUDSYNC_WPS_EMAIL_TIMEOUT_ENV");
        if (timeoutRef != null) {
            String v = mapOrSystemEnv(env, timeoutRef, "wps_email_timeout_secs");
            if (v != null) b.wpsEmailTimeout(parseEmailTimeout(v));
        }
        String timeoutInline = value(env, "wps_email_timeout_secs", "CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS");
        if (timeoutInline != null) b.wpsEmailTimeout(parseEmailTimeout(timeoutInline));
        return b.build();
    }

    private static String mapOrSystemEnv(Map<String, ?> env, String variable, String key) {
        Object v = env.get(variable);
        if (v == null) v = System.getenv(variable);
        if (v == null) {
            throw new IllegalArgumentException("Missing WPS email credential environment variable " + variable + " for " + key);
        }
        String s = String.valueOf(v);
        return s.isBlank() ? null : s;
    }

    /** Like {@link #value} but preserves leading/trailing whitespace (passwords are not trimmed). */
    private static String rawValue(Map<String, ?> env, String key, String alt) {
        Object v = env.get(key);
        if (v == null) v = env.get(alt);
        if (v == null) return null;
        String s = String.valueOf(v);
        return s.isBlank() ? null : s;
    }

    private static String value(Map<String, ?> env, String key, String alt) {
        Object v = env.get(key);
        if (v == null) v = env.get(alt);
        if (v == null) return null;
        String s = String.valueOf(v).trim();
        return s.isEmpty() ? null : s;
    }

    /** Values for {@code FileSystems.newFileSystem(URI.create("wps365:///"), env)}. */
    public Map<String, Object> toEnvironment() {
        Map<String, Object> env = new LinkedHashMap<>();
        env.put("cookie", cookie);
        env.put("driveBase", driveBase);
        env.put("accountBase", accountBase);
        env.put("plusBase", plusBase);
        env.put("userAgent", userAgent);
        if (sessionFile != null) env.put("sessionFile", sessionFile.toString());
        if (groupId != null) env.put("groupId", groupId);
        env.put("rootFolderId", rootFolderId);
        env.put("blockThresholdBytes", blockThresholdBytes);
        env.put("blockPartSize", blockPartSize);
        if (nwafuCredentials != null) {
            env.put("nwafuUsername", nwafuCredentials.username());
            env.put("nwafuPassword", nwafuCredentials.password());
            env.put("nwafuTotpSecret", nwafuCredentials.totpSecret());
            env.put("autoRelogin", autoRelogin);
        }
        if (nwafuCaptchaSolve != null) env.put("NWAFU_CAPTCHA_SLIDER", nwafuCaptchaSolve ? "on" : "off");
        if (nwafuCaptchaForce != null) env.put("NWAFU_CAPTCHA_FORCE", nwafuCaptchaForce ? "1" : "0");
        if (nwafuCaptchaTrace != null) env.put("NWAFU_CAPTCHA_TRACE", nwafuCaptchaTrace ? "1" : "0");
        if (nwafuCaptchaSliderMaxAttempts != null) env.put("NWAFU_CAPTCHA_MAX_ATTEMPTS", nwafuCaptchaSliderMaxAttempts);
        if (nwafuCaptchaSolveImage != null) env.put("NWAFU_CAPTCHA_IMAGE", nwafuCaptchaSolveImage ? "on" : "off");
        if (nwafuCaptchaYoloCmd != null) env.put("NWAFU_CAPTCHA_YOLO_CMD", nwafuCaptchaYoloCmd);
        if (nwafuCaptchaYoloProvider != null) env.put("NWAFU_CAPTCHA_YOLO_PROVIDER", nwafuCaptchaYoloProvider);
        if (wpsEmailCredentials != null) {
            env.put("wps_email", wpsEmailCredentials.email());
            env.put("wps_password", wpsEmailCredentials.password());
            env.put("wps_email_headless", wpsEmailHeadless);
            env.put("wps_email_timeout_secs", wpsEmailTimeout.toSeconds());
        }
        if (wpsEmailHelper != null) env.put("wps_email_helper", wpsEmailHelper.toString());
        return env;
    }

    public String cookie() { return cookie; }
    public String driveBase() { return driveBase; }
    public String accountBase() { return accountBase; }
    public String plusBase() { return plusBase; }
    public String userAgent() { return userAgent; }
    public Path sessionFile() { return sessionFile; }
    public Long groupId() { return groupId; }
    public long rootFolderId() { return rootFolderId; }
    public Duration connectTimeout() { return connectTimeout; }
    public Duration requestTimeout() { return requestTimeout; }
    public Duration downloadTimeout() { return downloadTimeout; }
    public long retryBaseMillis() { return retryBaseMillis; }
    public int maxTransientRetries() { return maxTransientRetries; }
    public long blockThresholdBytes() { return blockThresholdBytes; }
    public long blockPartSize() { return blockPartSize; }
    /** NWAFU credentials when configured, otherwise {@code null}. */
    public NwafuCredentials nwafuCredentials() { return nwafuCredentials; }
    public boolean autoRelogin() { return autoRelogin; }
    /** Explicit native YOLO helper path for captchaSwitch=1, or {@code null} for auto-discovery. */
    public String nwafuCaptchaYoloCmd() { return nwafuCaptchaYoloCmd; }
    /** ONNX Runtime provider override for captchaSwitch=1, or {@code null} for env/default {@code auto}. */
    public String nwafuCaptchaYoloProvider() { return nwafuCaptchaYoloProvider; }
    public WpsEmailCredentials wpsEmailCredentials() { return wpsEmailCredentials; }
    public Path wpsEmailHelper() { return wpsEmailHelper; }
    public boolean wpsEmailHeadless() { return wpsEmailHeadless; }
    public Duration wpsEmailTimeout() { return wpsEmailTimeout; }

    /** Effective options for the native email/password helper; {@code null} when no email credentials are configured. */
    public WpsEmailLoginOptions effectiveWpsEmailLoginOptions() {
        if (wpsEmailCredentials == null) return null;
        return WpsEmailLoginOptions.builder().helper(wpsEmailHelper)
                .headless(wpsEmailHeadless).timeout(wpsEmailTimeout).build();
    }

    /**
     * Effective options for the NWAFU login client: an explicitly supplied
     * {@code nwafuLoginOptions} (used by tests for injectable clock/sleeper; its
     * captcha switches win as-is), or defaults derived from this config's
     * account base, user agent, timeouts and captcha switches
     * ({@code solveSliderCaptcha}/{@code solveImageCaptcha}/{@code forceCaptcha}/
     * {@code captchaTrace}/{@code sliderMaxAttempts}/{@code nwafuCaptchaYoloCmd}/
     * {@code nwafuCaptchaYoloProvider}). {@code null} when no NWAFU credentials
     * are configured.
     */
    public NwafuLoginOptions effectiveNwafuLoginOptions() {
        if (nwafuCredentials == null) return null;
        if (nwafuLoginOptions != null) return nwafuLoginOptions;
        Duration loginRequestTimeout = requestTimeout.compareTo(Duration.ofSeconds(30)) < 0
                ? requestTimeout : Duration.ofSeconds(30);
        NwafuLoginOptions.Builder login = NwafuLoginOptions.builder()
                .accountBase(accountBase)
                .authBase(nwafuAuthBase)
                .userAgent(userAgent)
                .connectTimeout(connectTimeout)
                .requestTimeout(loginRequestTimeout);
        if (nwafuCaptchaSolve != null) login.solveSliderCaptcha(nwafuCaptchaSolve);
        if (nwafuCaptchaForce != null) login.forceCaptcha(nwafuCaptchaForce);
        if (nwafuCaptchaTrace != null) login.captchaTrace(nwafuCaptchaTrace);
        if (nwafuCaptchaSliderMaxAttempts != null) login.sliderMaxAttempts(nwafuCaptchaSliderMaxAttempts);
        if (nwafuCaptchaSolveImage != null) login.solveImageCaptcha(nwafuCaptchaSolveImage);
        if (nwafuCaptchaYoloCmd != null) login.nwafuCaptchaYoloCmd(nwafuCaptchaYoloCmd);
        if (nwafuCaptchaYoloProvider != null) login.nwafuCaptchaYoloProvider(nwafuCaptchaYoloProvider);
        return login.build();
    }

    public Builder toBuilder() {
        Builder b = new Builder();
        b.cookie = cookie;
        b.driveBase = driveBase;
        b.accountBase = accountBase;
        b.plusBase = plusBase;
        b.userAgent = userAgent;
        b.sessionFile = sessionFile;
        b.groupId = groupId;
        b.rootFolderId = rootFolderId;
        b.connectTimeout = connectTimeout;
        b.requestTimeout = requestTimeout;
        b.downloadTimeout = downloadTimeout;
        b.retryBaseMillis = retryBaseMillis;
        b.maxTransientRetries = maxTransientRetries;
        b.blockThresholdBytes = blockThresholdBytes;
        b.blockPartSize = blockPartSize;
        b.nwafuCredentials = nwafuCredentials;
        b.nwafuLoginOptions = nwafuLoginOptions;
        b.nwafuAuthBase = nwafuAuthBase;
        b.autoRelogin = autoRelogin;
        b.nwafuCaptchaSolve = nwafuCaptchaSolve;
        b.nwafuCaptchaForce = nwafuCaptchaForce;
        b.nwafuCaptchaTrace = nwafuCaptchaTrace;
        b.nwafuCaptchaSliderMaxAttempts = nwafuCaptchaSliderMaxAttempts;
        b.nwafuCaptchaSolveImage = nwafuCaptchaSolveImage;
        b.nwafuCaptchaYoloCmd = nwafuCaptchaYoloCmd;
        b.nwafuCaptchaYoloProvider = nwafuCaptchaYoloProvider;
        b.wpsEmail = wpsEmailCredentials == null ? null : wpsEmailCredentials.email();
        b.wpsPassword = wpsEmailCredentials == null ? null : wpsEmailCredentials.password();
        b.wpsEmailHelper = wpsEmailHelper;
        b.wpsEmailHeadless = wpsEmailHeadless;
        b.wpsEmailTimeout = wpsEmailTimeout;
        return b;
    }

    /** Mutable builder; not thread-safe. */
    public static final class Builder {
        private String cookie;
        private String driveBase = DEFAULT_DRIVE_BASE;
        private String accountBase = DEFAULT_ACCOUNT_BASE;
        private String plusBase = DEFAULT_PLUS_BASE;
        private String userAgent = DEFAULT_USER_AGENT;
        private Path sessionFile;
        private Long groupId;
        private long rootFolderId;
        private Duration connectTimeout = Duration.ofSeconds(15);
        private Duration requestTimeout = Duration.ofSeconds(300);
        private Duration downloadTimeout = Duration.ofSeconds(300);
        private long retryBaseMillis = 400;
        private int maxTransientRetries = 8;
        private long blockThresholdBytes = DEFAULT_BLOCK_THRESHOLD_BYTES;
        private long blockPartSize = DEFAULT_BLOCK_PART_SIZE;
        private NwafuCredentials nwafuCredentials;
        private NwafuLoginOptions nwafuLoginOptions;
        private String nwafuAuthBase = NwafuLoginOptions.DEFAULT_AUTH_BASE;
        private boolean autoRelogin = true;
        private Boolean nwafuCaptchaSolve;
        private Boolean nwafuCaptchaForce;
        private Boolean nwafuCaptchaTrace;
        private Integer nwafuCaptchaSliderMaxAttempts;
        private Boolean nwafuCaptchaSolveImage;
        private String nwafuCaptchaYoloCmd;
        private String nwafuCaptchaYoloProvider;
        private String wpsEmail;
        private String wpsPassword;
        private Path wpsEmailHelper;
        private boolean wpsEmailHeadless = true;
        private Duration wpsEmailTimeout = WpsEmailLoginOptions.DEFAULT_TIMEOUT;
        private String wpsEmailEnv;
        private String wpsPasswordEnv;
        private String wpsEmailHelperEnv;
        private String wpsEmailHeadlessEnv;
        private String wpsEmailTimeoutEnv;

        private Builder() {}

        public Builder cookie(String cookie) { this.cookie = cookie; return this; }
        public Builder cookieFile(Path file) { this.cookie = readCookieFile(file); return this; }
        public Builder driveBase(String v) { this.driveBase = v; return this; }
        public Builder accountBase(String v) { this.accountBase = v; return this; }
        public Builder plusBase(String v) { this.plusBase = v; return this; }
        public Builder userAgent(String v) { this.userAgent = v; return this; }
        public Builder sessionFile(Path v) { this.sessionFile = v; return this; }
        public Builder groupId(long v) { this.groupId = v; return this; }
        public Builder rootFolderId(long v) { this.rootFolderId = v; return this; }
        public Builder connectTimeout(Duration v) { this.connectTimeout = v; return this; }
        public Builder requestTimeout(Duration v) { this.requestTimeout = v; return this; }
        public Builder downloadTimeout(Duration v) { this.downloadTimeout = v; return this; }
        public Builder retryBaseMillis(long v) { this.retryBaseMillis = v; return this; }
        public Builder maxTransientRetries(int v) { this.maxTransientRetries = v; return this; }
        public Builder blockThresholdBytes(long v) { this.blockThresholdBytes = v; return this; }
        public Builder blockPartSize(long v) { this.blockPartSize = v; return this; }
        /** Configure NWAFU campus credentials; implies automatic initial login and re-login. */
        public Builder nwafuCredentials(NwafuCredentials v) { this.nwafuCredentials = v; return this; }
        public Builder nwafuCredentials(String username, String password, String totpSecret) {
            return nwafuCredentials(new NwafuCredentials(username, password, totpSecret));
        }
        /** Advanced/test options for the NWAFU login client (clock, sleeper, bases, TOTP window). */
        public Builder nwafuLoginOptions(NwafuLoginOptions v) { this.nwafuLoginOptions = v; return this; }
        public Builder nwafuAuthBase(String v) { this.nwafuAuthBase = v; return this; }
        /** Automatic fallback to NWAFU login after grant-token failure; default true. */
        public Builder autoRelogin(boolean v) { this.autoRelogin = v; return this; }
        /** Override the NWAFU slider-captcha auto-solve switch (default: env/on). */
        public Builder solveSliderCaptcha(boolean v) { this.nwafuCaptchaSolve = v; return this; }
        /** Force a NWAFU slider solve even when checkNeedCaptcha says false (self-test). */
        public Builder forceCaptcha(boolean v) { this.nwafuCaptchaForce = v; return this; }
        /** Print NWAFU slider diagnostics to stderr (never credentials). */
        public Builder captchaTrace(boolean v) { this.nwafuCaptchaTrace = v; return this; }
        /** Fresh slider challenges per solve / image-captcha password attempts, 1..5 (default 3). */
        public Builder sliderMaxAttempts(int v) { this.nwafuCaptchaSliderMaxAttempts = v; return this; }
        /** Override image-captcha solving for captchaSwitch=1 (default: env NWAFU_CAPTCHA_IMAGE/on). */
        public Builder solveImageCaptcha(boolean v) { this.nwafuCaptchaSolveImage = v; return this; }
        /** Native YOLO helper path for captchaSwitch=1 (default: NWAFU_CAPTCHA_YOLO_CMD, then bundled helper). */
        public Builder nwafuCaptchaYoloCmd(String v) { this.nwafuCaptchaYoloCmd = v; return this; }
        /** ONNX Runtime provider for the YOLO helper: auto|cpu|dml|cuda|winml (default: env or auto). */
        public Builder nwafuCaptchaYoloProvider(String v) { this.nwafuCaptchaYoloProvider = v; return this; }
        /** Native WPS email/password login credentials (preferred over NWAFU when both are configured). */
        public Builder wpsEmail(String v) { this.wpsEmail = v; return this; }
        public Builder wpsPassword(String v) { this.wpsPassword = v; return this; }
        /** Helper .exe/.mjs/.js file or directory; null = auto-discover tools/wps-email-login or helper env. */
        public Builder wpsEmailHelper(Path v) { this.wpsEmailHelper = v; return this; }
        public Builder wpsEmailHelper(String v) { this.wpsEmailHelper = v == null || v.isBlank() ? null : Path.of(v); return this; }
        public Builder wpsEmailHeadless(boolean v) { this.wpsEmailHeadless = v; return this; }
        public Builder wpsEmailTimeout(Duration v) { this.wpsEmailTimeout = v; return this; }
        /** Environment-variable reference for wps_email (like Rust's credentials.wps_email). */
        public Builder wpsEmailEnv(String variable) { this.wpsEmailEnv = variable; return this; }
        public Builder wpsPasswordEnv(String variable) { this.wpsPasswordEnv = variable; return this; }
        public Builder wpsEmailHelperEnv(String variable) { this.wpsEmailHelperEnv = variable; return this; }
        public Builder wpsEmailHeadlessEnv(String variable) { this.wpsEmailHeadlessEnv = variable; return this; }
        public Builder wpsEmailTimeoutEnv(String variable) { this.wpsEmailTimeoutEnv = variable; return this; }

        public Wps365Config build() {
            return new Wps365Config(this);
        }
    }

    /** Read a cookie header from a raw text file or a JSON file with a {@code cookie} field. */
    public static String readCookieFile(Path file) {
        try {
            String text = Files.readString(file, StandardCharsets.UTF_8);
            if (text.startsWith("\uFEFF")) text = text.substring(1);
            text = text.trim();
            if (text.startsWith("{")) {
                Map<String, Object> obj = com.cloudsync.wps.internal.Json.parseObject(text);
                String cookie = com.cloudsync.wps.internal.Json.string(obj, "cookie", "Cookie");
                if (cookie.isBlank()) throw new IllegalArgumentException("Cookie JSON file has no 'cookie' field: " + file);
                text = cookie.trim();
            }
            if (text.regionMatches(true, 0, "Cookie:", 0, 7)) text = text.substring(7).trim();
            if (text.isEmpty()) throw new IllegalArgumentException("Cookie file is empty: " + file);
            if (text.indexOf('\n') >= 0 || text.indexOf('\r') >= 0) throw new IllegalArgumentException("Cookie file must contain a single cookie header: " + file);
            return text;
        } catch (IOException e) {
            throw new Wps365Exception("Cannot read cookie file " + file + ": " + e.getMessage(), e);
        }
    }
}
