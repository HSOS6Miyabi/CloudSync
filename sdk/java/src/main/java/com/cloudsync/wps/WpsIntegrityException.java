package com.cloudsync.wps;

/** Downloaded bytes did not match the expected size or SHA-1. */
public class WpsIntegrityException extends Wps365Exception {
    private static final long serialVersionUID = 1L;

    public WpsIntegrityException(String message) {
        super(message);
    }
}
