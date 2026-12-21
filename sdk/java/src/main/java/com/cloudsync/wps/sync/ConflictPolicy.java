package com.cloudsync.wps.sync;

/** How a same-path content conflict (or newer-wins decision) is resolved. */
public enum ConflictPolicy {
    /** Throw {@link WpsSyncConflictException}; no conflicting path is modified. */
    ERROR,
    /** Local content wins: upload the local file to the remote path. */
    PREFER_LOCAL,
    /** Remote content wins: download the remote file over the local path. */
    PREFER_REMOTE,
    /** Compare local mtime with remote mtime (seconds); ties go to remote. */
    NEWER_WINS,
    /**
     * Preserve both versions: local is renamed to
     * {@code name.conflict-local-<UTC timestamp>} and uploaded as a sibling, then
     * the remote version is downloaded to the original path. Works in every mode
     * (mirror modes upload only this conflict copy as an exception).
     */
    KEEP_BOTH
}
