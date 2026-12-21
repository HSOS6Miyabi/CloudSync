package com.cloudsync.wps.auth;

import java.time.Duration;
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
        if (clockSeconds == null || sleeper == null) throw new IllegalArgumentException("clock/sleeper are required");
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
        public Builder sleeper(Sleeper v) { this.sleeper = v; return this; }

        public NwafuLoginOptions build() {
            return new NwafuLoginOptions(this);
        }
    }
}
