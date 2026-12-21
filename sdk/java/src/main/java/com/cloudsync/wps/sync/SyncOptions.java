package com.cloudsync.wps.sync;

import java.nio.file.Path;
import java.util.function.Predicate;

/**
 * Options for {@link WpsFolderSync}. The default is a safe two-way sync with
 * {@link ConflictPolicy#KEEP_BOTH} and deletion propagation based on the state
 * file. State is stored at {@code <localRoot>/.wps365-sync-state.json} unless
 * overridden.
 */
public final class SyncOptions {
    private final SyncMode mode;
    private final ConflictPolicy conflictPolicy;
    private final boolean propagateDeletes;
    private final Path stateFile;
    private final Predicate<String> exclude;

    private SyncOptions(Builder b) {
        this.mode = b.mode;
        this.conflictPolicy = b.conflictPolicy;
        this.propagateDeletes = b.propagateDeletes;
        this.stateFile = b.stateFile;
        this.exclude = b.exclude;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static SyncOptions defaults() {
        return new Builder().build();
    }

    public SyncMode mode() { return mode; }
    public ConflictPolicy conflictPolicy() { return conflictPolicy; }
    public boolean propagateDeletes() { return propagateDeletes; }
    public Path stateFile() { return stateFile; }
    public Predicate<String> exclude() { return exclude; }

    public static final class Builder {
        private SyncMode mode = SyncMode.TWO_WAY;
        private ConflictPolicy conflictPolicy = ConflictPolicy.KEEP_BOTH;
        private boolean propagateDeletes = true;
        private Path stateFile;
        private Predicate<String> exclude = rel -> false;

        private Builder() {}

        public Builder mode(SyncMode mode) { this.mode = mode; return this; }
        public Builder conflictPolicy(ConflictPolicy policy) { this.conflictPolicy = policy; return this; }

        /**
         * TWO_WAY: propagate deletions only when the surviving side is unchanged
         * from the baseline. Mirrors: remove extra files on the target side.
         */
        public Builder propagateDeletes(boolean propagate) { this.propagateDeletes = propagate; return this; }

        /** Baseline JSON location. Relative paths are resolved against the local root. Default is in the local root. */
        public Builder stateFile(Path stateFile) { this.stateFile = stateFile; return this; }

        /** Exclude relative paths ('/' separated). The state file is always excluded. */
        public Builder exclude(Predicate<String> exclude) { this.exclude = exclude == null ? rel -> false : exclude; return this; }

        public SyncOptions build() {
            if (mode == null) throw new IllegalArgumentException("mode is required");
            if (conflictPolicy == null) throw new IllegalArgumentException("conflictPolicy is required");
            return new SyncOptions(this);
        }
    }
}
