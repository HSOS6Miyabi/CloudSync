package com.cloudsync.wps.sync;

/** One reported action (or non-action) taken during {@link WpsFolderSync#sync(SyncOptions)}. */
public record SyncAction(Action action, String path, String detail) {
    public enum Action {
        UPLOADED, DOWNLOADED, DELETED_LOCAL, DELETED_REMOTE,
        CREATED_LOCAL_DIR, CREATED_REMOTE_DIR, CONFLICT, CONFLICT_RESOLVED, SKIPPED
    }
}
