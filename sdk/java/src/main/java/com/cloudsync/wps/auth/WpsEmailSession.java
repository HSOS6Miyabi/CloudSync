package com.cloudsync.wps.auth;

/** Successful native WPS email/password login: issued Cookie header plus helper-reported identity. */
public record WpsEmailSession(String cookie, String email, long userId, String loginMode) {
    @Override
    public String toString() {
        return "WpsEmailSession[cookie=<redacted>, email=" + email + ", userId=" + userId
                + ", loginMode=" + loginMode + "]";
    }
}
