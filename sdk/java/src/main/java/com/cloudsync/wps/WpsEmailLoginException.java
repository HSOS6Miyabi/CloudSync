package com.cloudsync.wps;

/** WPS native email/password helper failure. Credentials/cookie values are never included. */
public class WpsEmailLoginException extends Wps365Exception {
    private static final long serialVersionUID = 1L;

    public WpsEmailLoginException(String message) {
        super(message);
    }

    public WpsEmailLoginException(String message, Throwable cause) {
        super(message, cause);
    }
}
