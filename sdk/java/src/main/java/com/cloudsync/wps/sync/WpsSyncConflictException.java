package com.cloudsync.wps.sync;

import com.cloudsync.wps.Wps365Exception;

/** A same-path conflict when {@link ConflictPolicy#ERROR} is selected. */
public class WpsSyncConflictException extends Wps365Exception {
    private static final long serialVersionUID = 1L;
    private final String path;

    public WpsSyncConflictException(String path, String detail) {
        super("WPS sync conflict at '" + path + "': " + detail);
        this.path = path;
    }

    public String path() {
        return path;
    }
}
