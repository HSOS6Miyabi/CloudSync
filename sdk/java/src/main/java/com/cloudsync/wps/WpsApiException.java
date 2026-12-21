package com.cloudsync.wps;

import java.util.Set;

/** A non-success WPS HTTP/API response, or a transport failure (status 0). */
public class WpsApiException extends Wps365Exception {
    private static final long serialVersionUID = 1L;

    private static final Set<String> AUTH_RESULTS = Set.of(
            "TokenInvalid", "InvalidWpssid", "PopTokenInvalid", "userNotLogin",
            "SessionIDNotExist", "InvalidGrant", "TokenExpired");

    private final int httpStatus;
    private final String result;
    private final String apiMessage;

    public WpsApiException(int httpStatus, String result, String apiMessage) {
        super(format(httpStatus, result, apiMessage));
        this.httpStatus = httpStatus;
        this.result = result == null ? "" : result;
        this.apiMessage = apiMessage == null ? "" : apiMessage;
    }

    private static String format(int status, String result, String msg) {
        String r = result == null || result.isBlank() ? "error" : result;
        String suffix = status > 0 ? " (HTTP " + status + ")" : "";
        return msg == null || msg.isBlank() ? "WPS API error: " + r + suffix : "WPS API error: " + r + ": " + msg + suffix;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public String result() {
        return result;
    }

    public String apiMessage() {
        return apiMessage;
    }

    public boolean isAuthError() {
        return httpStatus == 401 || AUTH_RESULTS.contains(result);
    }

    public boolean isNotFound() {
        return result.equals("fileNotExists") || result.equals("fileNotFound") || result.equals("notFound")
                || result.equals("FileNotExists") || httpStatus == 404;
    }
}
