package com.cloudsync.wps.auth;

/**
 * WPS native account email/password credentials. Values are held in memory and
 * passed to the login helper only through its environment. {@link #toString()}
 * redacts the password.
 */
public record WpsEmailCredentials(String email, String password) {
    public WpsEmailCredentials {
        if (email == null || email.isBlank()) throw new IllegalArgumentException("WPS email login requires a non-empty wps_email");
        if (password == null || password.isBlank()) throw new IllegalArgumentException("WPS email login requires a non-empty wps_password");
        email = email.trim();
    }

    @Override
    public String toString() {
        return "WpsEmailCredentials[email=" + email + ", password=<redacted>]";
    }

    /**
     * Read {@code WPS_EMAIL} and {@code WPS_PASSWORD}. Returns {@code null} when
     * neither is set; a partial pair is an error rather than a silent fallback.
     */
    public static WpsEmailCredentials fromEnvironment() {
        String email = nonBlank(System.getenv("WPS_EMAIL"));
        String password = nonBlank(System.getenv("WPS_PASSWORD"));
        if (email == null && password == null) return null;
        if (email == null || password == null) {
            throw new IllegalArgumentException("WPS email login requires both WPS_EMAIL and WPS_PASSWORD");
        }
        return new WpsEmailCredentials(email, password);
    }

    private static String nonBlank(String value) {
        return value == null || value.isBlank() ? null : value;
    }
}
