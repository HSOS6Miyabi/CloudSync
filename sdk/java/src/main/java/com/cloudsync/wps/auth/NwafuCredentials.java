package com.cloudsync.wps.auth;

/**
 * NWAFU campus credentials. Values are held in memory only; {@link #toString()}
 * redacts the password and TOTP secret.
 */
public record NwafuCredentials(String username, String password, String totpSecret) {
    public NwafuCredentials {
        if (username == null || username.isBlank()) throw new IllegalArgumentException("NWAFU username is required");
        if (password == null || password.isEmpty()) throw new IllegalArgumentException("NWAFU password is required");
        if (totpSecret == null || totpSecret.isBlank()) throw new IllegalArgumentException("NWAFU TOTP secret is required");
    }

    @Override
    public String toString() {
        return "NwafuCredentials[username=" + username + ", password=<redacted>, totpSecret=<redacted>]";
    }

    /**
     * Read {@code CAMPUS_USERNAME}, {@code CAMPUS_PASSWORD}, {@code TOTP_SECRET}
     * with {@code NWAFU_USERNAME}, {@code NWAFU_PASSWORD},
     * {@code NWAFU_TOTP_SECRET} as aliases. Returns {@code null} when none are
     * set; a partial set throws {@link IllegalArgumentException} rather than
     * silently falling back to cookie-only mode.
     */
    public static NwafuCredentials fromEnvironment() {
        String user = firstNonBlank(System.getenv("CAMPUS_USERNAME"), System.getenv("NWAFU_USERNAME"),
                System.getenv("WPS365_CAMPUS_USERNAME"));
        String pass = firstNonBlank(System.getenv("CAMPUS_PASSWORD"), System.getenv("NWAFU_PASSWORD"),
                System.getenv("WPS365_CAMPUS_PASSWORD"));
        String totp = firstNonBlank(System.getenv("TOTP_SECRET"), System.getenv("NWAFU_TOTP_SECRET"),
                System.getenv("WPS365_TOTP_SECRET"));
        if (user == null && pass == null && totp == null) return null;
        if (user == null || pass == null || totp == null) {
            throw new IllegalArgumentException("Partial NWAFU credentials in environment; set CAMPUS_USERNAME, "
                    + "CAMPUS_PASSWORD and TOTP_SECRET (or NWAFU_USERNAME/NWAFU_PASSWORD/NWAFU_TOTP_SECRET)");
        }
        return new NwafuCredentials(user, pass, totp);
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) if (v != null && !v.isBlank()) return v.trim();
        return null;
    }
}
