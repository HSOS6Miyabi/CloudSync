package com.cloudsync.wps.auth;

import java.nio.file.Path;
import java.time.Duration;

/**
 * Execution options for the WPS native email/password browser helper. The
 * helper is invoked as a child process with credentials only in its
 * environment; the password never appears in argv or diagnostics.
 */
public final class WpsEmailLoginOptions {
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(240);
    public static final Duration MIN_TIMEOUT = Duration.ofSeconds(5);
    public static final Duration MAX_TIMEOUT = Duration.ofSeconds(900);

    private final Path helper;
    private final boolean headless;
    private final Duration timeout;

    private WpsEmailLoginOptions(Builder b) {
        this.helper = b.helper;
        this.headless = b.headless;
        this.timeout = b.timeout;
        if (timeout == null || timeout.compareTo(MIN_TIMEOUT) < 0 || timeout.compareTo(MAX_TIMEOUT) > 0) {
            throw new IllegalArgumentException("wps_email_timeout_secs must be between 5 and 900 seconds");
        }
    }

    public static Builder builder() { return new Builder(); }
    public static WpsEmailLoginOptions defaults() { return new Builder().build(); }

    public Path helper() { return helper; }
    public boolean headless() { return headless; }
    public Duration timeout() { return timeout; }

    public Builder toBuilder() {
        Builder b = new Builder();
        b.helper = helper;
        b.headless = headless;
        b.timeout = timeout;
        return b;
    }

    /** Mutable builder; not thread-safe. */
    public static final class Builder {
        private Path helper;
        private boolean headless = true;
        private Duration timeout = DEFAULT_TIMEOUT;

        private Builder() {}

        /** Explicit helper file or directory; {@code null} means auto-discovery including CLOUDSYNC_WPS_EMAIL_HELPER. */
        public Builder helper(Path helper) { this.helper = helper; return this; }
        /** Run the browser headlessly (default true); false passes --headed. */
        public Builder headless(boolean headless) { this.headless = headless; return this; }
        /** Upper bound for one helper process including its own retries (5..900 s, default 240 s). */
        public Builder timeout(Duration timeout) { this.timeout = timeout; return this; }

        public WpsEmailLoginOptions build() {
            return new WpsEmailLoginOptions(this);
        }
    }
}
