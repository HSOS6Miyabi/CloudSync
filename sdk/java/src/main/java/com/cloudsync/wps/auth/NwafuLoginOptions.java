package com.cloudsync.wps.auth;

import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Advanced options for {@link NwafuLoginClient}. The defaults match the live
 * NWAFU/WPS endpoints and conservative TOTP timing. {@code clockSeconds} and
 * {@code sleeper} are injectable so mock tests can exercise the 30-second
 * single-use TOTP window logic without real sleeps.
 */
public final class NwafuLoginOptions {
    public static final String DEFAULT_ACCOUNT_BASE = "https://account.wps.cn";
    public static final String DEFAULT_AUTH_BASE = "https://authserver.nwafu.edu.cn";
    public static final String DEFAULT_USER_AGENT =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36";

    @FunctionalInterface
    public interface Sleeper {
        void sleepSeconds(long seconds) throws InterruptedException;
    }

    /** Millisecond sleep used for the slider drag delay; injectable for fast mock tests. */
    @FunctionalInterface
    public interface MillisSleeper {
        void sleepMillis(long millis) throws InterruptedException;
    }

    /**
     * Captcha switches, normally read from the process environment:
     * {@code NWAFU_CAPTCHA_SLIDER=off|0|false|no|disabled} disables automatic
     * slider solving, {@code NWAFU_CAPTCHA_IMAGE=off|0|false|no|disabled}
     * disables automatic image-captcha solving, {@code NWAFU_CAPTCHA_FORCE=1}
     * solves a captcha even when {@code checkNeedCaptcha} says false
     * (self-test / forced live check), and {@code NWAFU_CAPTCHA_TRACE=1} prints
     * captcha diagnostics (never credentials) to stderr. {@code NWAFU_CAPTCHA_YOLO_CMD}
     * and {@code NWAFU_CAPTCHA_YOLO_PROVIDER} configure the image-captcha helper.
     */
    public record CaptchaEnvironment(boolean solveSliderCaptcha, boolean forceCaptcha, boolean captchaTrace,
                                     boolean solveImageCaptcha, String imageCaptchaYoloCmd,
                                     String imageCaptchaYoloProvider) {}

    /** Parse the captcha switches from a system-like environment map; unknown/empty values keep defaults. */
    public static CaptchaEnvironment captchaFromEnv(Map<String, ?> env) {
        if (env == null) env = Map.of();
        boolean off = false;
        Object slider = env.get("NWAFU_CAPTCHA_SLIDER");
        if (slider != null) {
            off = offSwitch(slider);
        }
        boolean imageOff = env.get("NWAFU_CAPTCHA_IMAGE") != null && offSwitch(env.get("NWAFU_CAPTCHA_IMAGE"));
        Object cmd = env.get("NWAFU_CAPTCHA_YOLO_CMD");
        String yoloCmd = cmd == null ? null : String.valueOf(cmd).trim();
        if (yoloCmd != null && yoloCmd.isEmpty()) yoloCmd = null;
        Object provider = env.get("NWAFU_CAPTCHA_YOLO_PROVIDER");
        String yoloProvider = provider == null || String.valueOf(provider).trim().isEmpty()
                ? "auto" : String.valueOf(provider).trim().toLowerCase(Locale.ROOT);
        return new CaptchaEnvironment(!off, envFlag(env.get("NWAFU_CAPTCHA_FORCE")),
                envFlag(env.get("NWAFU_CAPTCHA_TRACE")), !imageOff, yoloCmd, yoloProvider);
    }

    private static boolean offSwitch(Object value) {
        String v = String.valueOf(value).trim().toLowerCase(Locale.ROOT);
        return v.equals("off") || v.equals("0") || v.equals("false") || v.equals("no") || v.equals("disabled");
    }

    private static boolean envFlag(Object value) {
        if (value == null) return false;
        String v = String.valueOf(value).trim().toLowerCase(Locale.ROOT);
        return v.equals("1") || v.equals("true") || v.equals("yes") || v.equals("on");
    }

    private final String accountBase;
    private final String authBase;
    private final String userAgent;
    private final Duration connectTimeout;
    private final Duration requestTimeout;
    private final long minWindowRemainingSeconds;
    private final int maxOtpAttempts;
    private final int totpOffset;
    private final LongSupplier clockSeconds;
    private final Sleeper sleeper;
    private final MillisSleeper millisSleeper;
    private final boolean solveSliderCaptcha;
    private final int sliderMaxAttempts;
    private final boolean forceCaptcha;
    private final boolean captchaTrace;
    private final boolean solveImageCaptcha;
    private final String nwafuCaptchaYoloCmd;
    private final String nwafuCaptchaYoloProvider;

    private NwafuLoginOptions(Builder b) {
        this.accountBase = stripSlash(b.accountBase);
        this.authBase = stripSlash(b.authBase);
        this.userAgent = b.userAgent;
        this.connectTimeout = b.connectTimeout;
        this.requestTimeout = b.requestTimeout;
        this.minWindowRemainingSeconds = b.minWindowRemainingSeconds;
        this.maxOtpAttempts = b.maxOtpAttempts;
        this.totpOffset = b.totpOffset;
        this.clockSeconds = b.clockSeconds;
        this.sleeper = b.sleeper;
        if (b.millisSleeper != null) {
            this.millisSleeper = b.millisSleeper;
        } else if (b.sleeperOverridden) {
            Sleeper fallback = b.sleeper;
            this.millisSleeper = millis -> fallback.sleepSeconds(Math.max(1L, (millis + 999L) / 1000L));
        } else {
            this.millisSleeper = millis -> Thread.sleep(millis);
        }
        this.solveSliderCaptcha = b.solveSliderCaptcha;
        this.sliderMaxAttempts = b.sliderMaxAttempts;
        this.forceCaptcha = b.forceCaptcha;
        this.captchaTrace = b.captchaTrace;
        this.solveImageCaptcha = b.solveImageCaptcha;
        String cmd = b.nwafuCaptchaYoloCmd == null ? null : b.nwafuCaptchaYoloCmd.trim();
        this.nwafuCaptchaYoloCmd = cmd == null || cmd.isEmpty() ? null : cmd;
        String provider = b.nwafuCaptchaYoloProvider == null ? "" : b.nwafuCaptchaYoloProvider.trim().toLowerCase(Locale.ROOT);
        this.nwafuCaptchaYoloProvider = provider.isEmpty() ? "auto" : provider;
        validateBase("accountBase", accountBase);
        validateBase("authBase", authBase);
        if (userAgent == null || userAgent.isBlank()) throw new IllegalArgumentException("userAgent must not be blank");
        if (connectTimeout.isZero() || connectTimeout.isNegative()) throw new IllegalArgumentException("connectTimeout must be positive");
        if (requestTimeout.isZero() || requestTimeout.isNegative()) throw new IllegalArgumentException("requestTimeout must be positive");
        if (minWindowRemainingSeconds < 0 || minWindowRemainingSeconds >= 30) {
            throw new IllegalArgumentException("minWindowRemainingSeconds must be 0..29");
        }
        if (maxOtpAttempts < 1 || maxOtpAttempts > 5) throw new IllegalArgumentException("maxOtpAttempts must be 1..5");
        if (totpOffset < -2 || totpOffset > 2) throw new IllegalArgumentException("totpOffset must be -2..2");
        if (sliderMaxAttempts < 1 || sliderMaxAttempts > 5) throw new IllegalArgumentException("sliderMaxAttempts must be 1..5");
        if (clockSeconds == null || sleeper == null || millisSleeper == null) {
            throw new IllegalArgumentException("clock/sleeper are required");
        }
    }

    private static String stripSlash(String s) {
        String v = s == null ? "" : s.trim();
        while (v.endsWith("/")) v = v.substring(0, v.length() - 1);
        return v;
    }

    private static void validateBase(String name, String value) {
        try {
            java.net.URI uri = java.net.URI.create(value);
            if (!("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
                    || uri.getHost() == null || uri.getUserInfo() != null) {
                throw new IllegalArgumentException(name + " must be an http(s) URL without userinfo: " + value);
            }
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(name + " is not a valid URL: " + value, e);
        }
    }

    public static Builder builder() { return new Builder(); }
    public static NwafuLoginOptions defaults() { return new Builder().build(); }

    public String accountBase() { return accountBase; }
    public String authBase() { return authBase; }
    public String userAgent() { return userAgent; }
    public Duration connectTimeout() { return connectTimeout; }
    public Duration requestTimeout() { return requestTimeout; }
    public long minWindowRemainingSeconds() { return minWindowRemainingSeconds; }
    public int maxOtpAttempts() { return maxOtpAttempts; }
    public int totpOffset() { return totpOffset; }
    public LongSupplier clockSeconds() { return clockSeconds; }
    public Sleeper sleeper() { return sleeper; }
    /** Millisecond sleep used before posting the slider signature (defaults to a real sleep, or ceil seconds via a custom sleeper). */
    public MillisSleeper millisSleeper() { return millisSleeper; }
    /** Whether the NWAFU CAS jigsaw slider may be solved automatically (default true; env off switch honored). */
    public boolean solveSliderCaptcha() { return solveSliderCaptcha; }
    /** Maximum fresh slider challenges per solve; also the fresh-image/password attempt budget for captchaSwitch=1 (default 3). */
    public int sliderMaxAttempts() { return sliderMaxAttempts; }
    /** Force a slider solve even when {@code checkNeedCaptcha} says false (default env {@code NWAFU_CAPTCHA_FORCE}). */
    public boolean forceCaptcha() { return forceCaptcha; }
    /** Print slider diagnostics to stderr ({@code NWAFU_CAPTCHA_TRACE=1}); no credentials are logged. */
    public boolean captchaTrace() { return captchaTrace; }
    /** Whether the legacy image captcha (captchaSwitch=1) may be solved by the native helper (default true; env off switch honored). */
    public boolean solveImageCaptcha() { return solveImageCaptcha; }
    /** Explicit YOLO helper path ({@code NWAFU_CAPTCHA_YOLO_CMD}); {@code null} means auto-discover the bundled helper. */
    public String nwafuCaptchaYoloCmd() { return nwafuCaptchaYoloCmd; }
    /** ONNX Runtime provider for the YOLO helper ({@code NWAFU_CAPTCHA_YOLO_PROVIDER}, default {@code auto}). */
    public String nwafuCaptchaYoloProvider() { return nwafuCaptchaYoloProvider; }

    public Builder toBuilder() {
        Builder b = new Builder();
        b.accountBase = accountBase;
        b.authBase = authBase;
        b.userAgent = userAgent;
        b.connectTimeout = connectTimeout;
        b.requestTimeout = requestTimeout;
        b.minWindowRemainingSeconds = minWindowRemainingSeconds;
        b.maxOtpAttempts = maxOtpAttempts;
        b.totpOffset = totpOffset;
        b.clockSeconds = clockSeconds;
        b.sleeper = sleeper;
        b.sleeperOverridden = true;
        b.millisSleeper = millisSleeper;
        b.solveSliderCaptcha = solveSliderCaptcha;
        b.sliderMaxAttempts = sliderMaxAttempts;
        b.forceCaptcha = forceCaptcha;
        b.captchaTrace = captchaTrace;
        b.solveImageCaptcha = solveImageCaptcha;
        b.nwafuCaptchaYoloCmd = nwafuCaptchaYoloCmd;
        b.nwafuCaptchaYoloProvider = nwafuCaptchaYoloProvider;
        return b;
    }

    /** Mutable builder; not thread-safe. */
    public static final class Builder {
        private String accountBase = DEFAULT_ACCOUNT_BASE;
        private String authBase = DEFAULT_AUTH_BASE;
        private String userAgent = DEFAULT_USER_AGENT;
        private Duration connectTimeout = Duration.ofSeconds(15);
        private Duration requestTimeout = Duration.ofSeconds(30);
        private long minWindowRemainingSeconds = 10;
        private int maxOtpAttempts = 2;
        private int totpOffset = 0;
        private LongSupplier clockSeconds = () -> System.currentTimeMillis() / 1000L;
        private Sleeper sleeper = seconds -> Thread.sleep(seconds * 1000L);
        private boolean sleeperOverridden;
        private MillisSleeper millisSleeper;
        private CaptchaEnvironment captchaEnv = captchaFromEnv(System.getenv());
        private boolean solveSliderCaptcha = captchaEnv.solveSliderCaptcha();
        private int sliderMaxAttempts = 3;
        private boolean forceCaptcha = captchaEnv.forceCaptcha();
        private boolean captchaTrace = captchaEnv.captchaTrace();
        private boolean solveImageCaptcha = captchaEnv.solveImageCaptcha();
        private String nwafuCaptchaYoloCmd = captchaEnv.imageCaptchaYoloCmd();
        private String nwafuCaptchaYoloProvider = captchaEnv.imageCaptchaYoloProvider();

        private Builder() {}

        public Builder accountBase(String v) { this.accountBase = v; return this; }
        public Builder authBase(String v) { this.authBase = v; return this; }
        public Builder userAgent(String v) { this.userAgent = v; return this; }
        public Builder connectTimeout(Duration v) { this.connectTimeout = v; return this; }
        public Builder requestTimeout(Duration v) { this.requestTimeout = v; return this; }
        public Builder minWindowRemainingSeconds(long v) { this.minWindowRemainingSeconds = v; return this; }
        public Builder maxOtpAttempts(int v) { this.maxOtpAttempts = v; return this; }
        public Builder totpOffset(int v) { this.totpOffset = v; return this; }
        public Builder clockSeconds(LongSupplier v) { this.clockSeconds = v; return this; }
        public Builder sleeper(Sleeper v) { this.sleeper = v; this.sleeperOverridden = true; return this; }
        public Builder millisSleeper(MillisSleeper v) { this.millisSleeper = v; return this; }
        public Builder solveSliderCaptcha(boolean v) { this.solveSliderCaptcha = v; return this; }
        public Builder sliderMaxAttempts(int v) { this.sliderMaxAttempts = v; return this; }
        public Builder forceCaptcha(boolean v) { this.forceCaptcha = v; return this; }
        public Builder captchaTrace(boolean v) { this.captchaTrace = v; return this; }
        /** Enable/disable automatic image-captcha solving (captchaSwitch=1); default on / env NWAFU_CAPTCHA_IMAGE. */
        public Builder solveImageCaptcha(boolean v) { this.solveImageCaptcha = v; return this; }
        /** Explicit native YOLO helper path (exe/cmd/bat or optional .py); {@code null}/blank auto-discovers the bundled helper. */
        public Builder nwafuCaptchaYoloCmd(String v) { this.nwafuCaptchaYoloCmd = v; return this; }
        /** ONNX Runtime provider auto|cpu|dml|cuda|winml (default auto / env NWAFU_CAPTCHA_YOLO_PROVIDER). */
        public Builder nwafuCaptchaYoloProvider(String v) { this.nwafuCaptchaYoloProvider = v; return this; }

        public NwafuLoginOptions build() {
            return new NwafuLoginOptions(this);
        }
    }
}
