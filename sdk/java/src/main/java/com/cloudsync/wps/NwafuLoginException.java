package com.cloudsync.wps;

/** NWAFU campus SSO / direct WPS login failure. Credentials and OTP values are never included. */
public class NwafuLoginException extends Wps365Exception {
    private static final long serialVersionUID = 1L;

    public NwafuLoginException(String message) {
        super(message);
    }

    public NwafuLoginException(String message, Throwable cause) {
        super(message, cause);
    }
}
