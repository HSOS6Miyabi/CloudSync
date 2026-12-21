package com.cloudsync.wps;

/** Base unchecked exception for SDK and transport failures. */
public class Wps365Exception extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public Wps365Exception(String message) {
        super(message);
    }

    public Wps365Exception(String message, Throwable cause) {
        super(message, cause);
    }
}
