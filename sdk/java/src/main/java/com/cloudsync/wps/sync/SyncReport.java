package com.cloudsync.wps.sync;

import java.util.List;

/** Immutable report returned by a sync run. Paths are relative to the synced root and use '/'. */
public final class SyncReport {
    private final List<SyncAction> actions;

    SyncReport(List<SyncAction> actions) {
        this.actions = List.copyOf(actions);
    }

    public List<SyncAction> actions() {
        return actions;
    }

    private long count(SyncAction.Action action) {
        return actions.stream().filter(a -> a.action() == action).count();
    }

    public long uploaded() { return count(SyncAction.Action.UPLOADED); }
    public long downloaded() { return count(SyncAction.Action.DOWNLOADED); }
    public long deletedLocal() { return count(SyncAction.Action.DELETED_LOCAL); }
    public long deletedRemote() { return count(SyncAction.Action.DELETED_REMOTE); }
    public long createdLocalDir() { return count(SyncAction.Action.CREATED_LOCAL_DIR); }
    public long createdRemoteDir() { return count(SyncAction.Action.CREATED_REMOTE_DIR); }
    public long unresolvedConflicts() { return count(SyncAction.Action.CONFLICT); }
    public long conflictsResolved() { return count(SyncAction.Action.CONFLICT_RESOLVED); }
    public long skipped() { return count(SyncAction.Action.SKIPPED); }
    public boolean hasConflicts() { return unresolvedConflicts() > 0 || conflictsResolved() > 0; }
    public boolean hasChanges() {
        return uploaded() + downloaded() + deletedLocal() + deletedRemote()
                + createdLocalDir() + createdRemoteDir() + conflictsResolved() > 0;
    }

    public String summary() {
        return "uploaded=" + uploaded() + ", downloaded=" + downloaded()
                + ", deletedLocal=" + deletedLocal() + ", deletedRemote=" + deletedRemote()
                + ", createdLocalDir=" + createdLocalDir() + ", createdRemoteDir=" + createdRemoteDir()
                + ", unresolvedConflicts=" + unresolvedConflicts() + ", conflictsResolved=" + conflictsResolved()
                + ", skipped=" + skipped();
    }

    @Override
    public String toString() {
        return "SyncReport{" + summary() + "}";
    }
}
