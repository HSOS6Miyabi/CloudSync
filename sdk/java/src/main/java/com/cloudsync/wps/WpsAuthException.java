package com.cloudsync.wps;

/** Session renewal/authentication failure (missing or unusable cookie rotation). */
public class WpsAuthException extends Wps365Exception {
    private static final long serialVersionUID = 1L;

    public WpsAuthException(String message) {
        super(message);
    }

    public WpsAuthException(String message, Throwable cause) {
        super(message, cause);
    }
}
