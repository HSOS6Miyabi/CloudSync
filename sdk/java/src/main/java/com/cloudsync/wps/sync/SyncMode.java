package com.cloudsync.wps.sync;

/** Direction(s) in which {@link WpsFolderSync} reconciles a local and WPS folder. */
public enum SyncMode {
    /** Three-way reconciliation using a local baseline state file (conflicts and deletions handled). */
    TWO_WAY,
    /** Make the local folder mirror the remote folder; remote is the source of truth. */
    DOWNLOAD_MIRROR,
    /** Make the remote folder mirror the local folder; local is the source of truth. */
    UPLOAD_MIRROR
}
