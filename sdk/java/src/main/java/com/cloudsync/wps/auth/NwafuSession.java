package com.cloudsync.wps.auth;

/** Result of a successful NWAFU campus SSO login: the issued WPS Cookie header plus identity. */
public record NwafuSession(String cookie, String displayName, long userId, long companyId) {
    @Override
    public String toString() {
        return "NwafuSession[cookie=<redacted>, displayName=" + displayName + ", userId=" + userId
                + ", companyId=" + companyId + "]";
    }
}
