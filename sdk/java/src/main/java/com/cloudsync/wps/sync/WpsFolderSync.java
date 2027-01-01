package com.cloudsync.wps.sync;

import com.cloudsync.wps.Wps365Client;
import com.cloudsync.wps.Wps365Exception;
import com.cloudsync.wps.WpsApiException;
import com.cloudsync.wps.WpsIntegrityException;
import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.internal.Json;
import com.cloudsync.wps.model.WpsFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Predicate;

/**
 * Folder sync helper covering two-way sync and download/upload mirrors.
 *
 * <p>Two-way mode is a three-way reconciliation using a local baseline JSON
 * state file: local-only and remote-only files are distinguished from deletions
 * by comparing their content with the last synchronized version. Deletions are
 * propagated only when the surviving side is unchanged, unless
 * {@code propagateDeletes=false}. Mirrors make one side match the other and
 * delete extraneous files when deletion propagation is enabled.
 *
 * <p>Content is compared by WPS's SHA-1 ({@code fsha}) against the local file
 * SHA-1; WPS timestamps are seconds, local timestamps milliseconds. Local
 * changes are detected by content hash rather than mtime. Downloads are
 * verified for size and SHA-1 and written via a sibling temp file. Uploads of
 * updated files use the version observed in the snapshot; a concurrent remote
 * change surfaces as {@link WpsSyncConflictException} (or the configured
 * policy is applied again on the next run).
 *
 * <p>Limitations: files are buffered in memory by the client; local names
 * starting with '.' are skipped (WPS does not reliably support them); a file
 * vs directory type conflict at the same path is reported as an unresolved
 * conflict and left unchanged (or throws under {@link ConflictPolicy#ERROR});
 * symlinks are followed as ordinary files and are not recreated as links.
 * {@link ConflictPolicy#KEEP_BOTH} is the only policy that preserves the local
 * bytes at a content conflict.
 */
public final class WpsFolderSync {
    private static final String STATE_FILE_NAME = ".wps365-sync-state.json";
    private static final long STATE_VERSION = 2;
    private static final DateTimeFormatter CONFLICT_TS =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC);

    private final Wps365Client client;
    private final long groupId;
    private final long remoteRootFolderId;
    private final Path localRoot;

    public WpsFolderSync(Wps365Client client, long groupId, long remoteRootFolderId, Path localRoot) {
        if (client == null) throw new IllegalArgumentException("client is required");
        if (groupId <= 0) throw new IllegalArgumentException("groupId must be positive");
        if (remoteRootFolderId < 0) throw new IllegalArgumentException("remoteRootFolderId must be >= 0");
        if (localRoot == null) throw new IllegalArgumentException("localRoot is required");
        this.client = client;
        this.groupId = groupId;
        this.remoteRootFolderId = remoteRootFolderId;
        this.localRoot = localRoot.toAbsolutePath().normalize();
    }

    /** Convenience one-shot sync. */
    public static SyncReport sync(Wps365Client client, long groupId, long remoteRootFolderId, Path localRoot, SyncOptions options) {
        return new WpsFolderSync(client, groupId, remoteRootFolderId, localRoot).sync(options);
    }

    public long groupId() { return groupId; }
    public long remoteRootFolderId() { return remoteRootFolderId; }
    public Path localRoot() { return localRoot; }

    public SyncReport sync(SyncOptions options) {
        SyncOptions opts = options == null ? SyncOptions.defaults() : options;
        Path state = statePath(opts);
        try {
            return new Run(opts, state).execute();
        } catch (IOException e) {
            throw new Wps365Exception("WPS folder sync failed: " + e.getMessage(), e);
        } catch (java.io.UncheckedIOException e) {
            throw new Wps365Exception("WPS folder sync failed: " + e.getMessage(), e.getCause());
        }
    }

    private Path statePath(SyncOptions opts) {
        Path p = opts.stateFile() == null ? Path.of(STATE_FILE_NAME) : opts.stateFile();
        if (!p.isAbsolute()) p = localRoot.resolve(p);
        return p.toAbsolutePath().normalize();
    }

    private record LocalFile(String rel, Path path, long size, long mtime, String sha1, String blake3) {
        boolean matches(BasicFileAttributes attrs) {
            return attrs.isRegularFile() && attrs.size() == size && attrs.lastModifiedTime().toMillis() == mtime;
        }
    }
    private record RemoteFile(String rel, WpsFile file) {}
    private record BaselineEntry(long remoteFver, String remoteSha1, long remoteSize,
                                 String localBlake3, String legacyLocalSha1, long localMtime) {}

    private static final class LocalScan {
        final LinkedHashMap<String, LocalFile> files = new LinkedHashMap<>();
        final LinkedHashMap<String, Path> dirs = new LinkedHashMap<>();
        final Set<String> skipped = new LinkedHashSet<>();
    }

    private static final class RemoteScan {
        final LinkedHashMap<String, RemoteFile> files = new LinkedHashMap<>();
        final LinkedHashMap<String, Long> dirs = new LinkedHashMap<>();
        final Set<String> protectedDirs = new LinkedHashSet<>();
    }

    private final class Run {
        final SyncOptions options;
        final SyncMode mode;
        final boolean twoWay;
        final boolean uploadDirs;
        final boolean downloadDirs;
        final Path statePath;
        final String stateRel;
        final Path activeLocalRoot;
        final List<SyncAction> actions = new ArrayList<>();
        final LinkedHashMap<String, BaselineEntry> baseline = new LinkedHashMap<>();
        final LinkedHashMap<String, Long> remoteDirs = new LinkedHashMap<>();
        final LinkedHashMap<String, RemoteFile> remoteFiles = new LinkedHashMap<>();

        Run(SyncOptions options, Path statePath) {
            this.options = options;
            this.mode = options.mode();
            this.twoWay = mode == SyncMode.TWO_WAY;
            this.uploadDirs = mode != SyncMode.DOWNLOAD_MIRROR;
            this.downloadDirs = mode != SyncMode.UPLOAD_MIRROR;
            this.statePath = statePath;
            this.activeLocalRoot = localRoot;
            this.stateRel = statePath.startsWith(activeLocalRoot)
                    ? activeLocalRoot.relativize(statePath).toString().replace('\\', '/') : null;
        }

        SyncReport execute() throws IOException {
            if (twoWay) baseline.putAll(loadState());
            boolean missingRoot = Files.notExists(activeLocalRoot, LinkOption.NOFOLLOW_LINKS);
            if (missingRoot && (mode == SyncMode.UPLOAD_MIRROR || !baseline.isEmpty())) {
                throw new IOException("Local sync source is missing: " + activeLocalRoot);
            }
            if (!missingRoot && !Files.isDirectory(activeLocalRoot, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Local sync root must be a directory, not a symbolic link: " + activeLocalRoot);
            }
            if (remoteRootFolderId != 0) {
                WpsFile root = client.getMetadata(remoteRootFolderId);
                if (!root.isFolder()) throw new Wps365Exception("Remote sync root " + remoteRootFolderId + " is not a folder");
                if (root.groupId() != 0 && root.groupId() != groupId) {
                    throw new Wps365Exception("Remote sync root " + remoteRootFolderId + " belongs to group " + root.groupId()
                            + ", not " + groupId);
                }
            }
            LocalScan local;
            RemoteScan remote;
            if (missingRoot) {
                // Validate the listing before even creating a fresh destination.
                remote = scanRemote();
                Files.createDirectories(activeLocalRoot);
                local = scanLocal();
            } else {
                local = scanLocal();
                remote = scanRemote();
            }

            Set<String> blocked = new LinkedHashSet<>();
            for (String rel : local.dirs.keySet()) {
                if (remote.files.containsKey(rel)) typeConflict(rel, "local directory vs remote file", blocked);
            }
            for (String rel : local.files.keySet()) {
                if (remote.dirs.containsKey(rel)) typeConflict(rel, "local file vs remote directory", blocked);
            }
            if (twoWay) baseline.keySet().removeIf(rel -> absentOnBothSides(rel, local, remote, blocked));

            if (uploadDirs) {
                List<String> rels = new ArrayList<>(local.dirs.keySet());
                rels.sort(Comparator.comparingInt(WpsFolderSync::depth).thenComparing(Comparator.naturalOrder()));
                for (String rel : rels) {
                    if (isBlocked(rel, blocked) || remote.dirs.containsKey(rel)) continue;
                    String parent = parent(rel);
                    Long parentId = remote.dirs.get(parent);
                    if (parentId == null) throw new IOException("Remote parent directory missing for " + rel);
                    WpsFile created = client.mkdir(groupId, parentId, fileName(rel));
                    remote.dirs.put(rel, created.id());
                    remoteDirs.put(rel, created.id());
                    actions.add(new SyncAction(SyncAction.Action.CREATED_REMOTE_DIR, rel, "created remote directory"));
                }
            }
            if (downloadDirs) {
                List<String> rels = new ArrayList<>(remote.dirs.keySet());
                rels.remove("");
                rels.sort(Comparator.comparingInt(WpsFolderSync::depth).thenComparing(Comparator.naturalOrder()));
                for (String rel : rels) {
                    if (isBlocked(rel, blocked) || local.dirs.containsKey(rel)) continue;
                    Path p = localPath(rel);
                    if (Files.exists(p)) continue;
                    Files.createDirectories(p);
                    local.dirs.put(rel, p);
                    actions.add(new SyncAction(SyncAction.Action.CREATED_LOCAL_DIR, rel, "created local directory"));
                }
            }

            TreeSet<String> all = new TreeSet<>();
            all.addAll(local.files.keySet());
            all.addAll(remote.files.keySet());
            for (String rel : all) {
                if (isBlocked(rel, blocked)) continue;
                LocalFile lf = local.files.get(rel);
                RemoteFile rf = remote.files.get(rel);
                BaselineEntry base = baseline.get(rel);
                if (lf != null && rf == null) localOnly(rel, lf, base);
                else if (lf == null && rf != null) remoteOnly(rel, rf, base);
                else if (lf != null) both(rel, lf, rf, base);
            }

            if (mode == SyncMode.UPLOAD_MIRROR && options.propagateDeletes()) {
                List<String> extra = new ArrayList<>();
                for (String rel : remote.dirs.keySet()) {
                    if (!rel.isEmpty() && !local.dirs.containsKey(rel) && !isBlocked(rel, blocked)
                            && !remote.protectedDirs.contains(rel)) extra.add(rel);
                }
                extra.sort(Comparator.comparingInt(WpsFolderSync::depth).reversed().thenComparing(Comparator.naturalOrder()));
                for (String rel : extra) {
                    Long id = remote.dirs.get(rel);
                    if (id == null) continue;
                    try {
                        client.delete(groupId, id);
                        remote.dirs.remove(rel);
                        actions.add(new SyncAction(SyncAction.Action.DELETED_REMOTE, rel, "extraneous remote directory"));
                    } catch (Wps365Exception e) {
                        actions.add(new SyncAction(SyncAction.Action.SKIPPED, rel,
                                "remote directory not deleted: " + e.getMessage()));
                    }
                }
            }
            if (mode == SyncMode.DOWNLOAD_MIRROR && options.propagateDeletes()) {
                List<String> extra = new ArrayList<>();
                for (String rel : local.dirs.keySet()) {
                    if (!remote.dirs.containsKey(rel) && !isBlocked(rel, blocked)) extra.add(rel);
                }
                extra.sort(Comparator.comparingInt(WpsFolderSync::depth).reversed().thenComparing(Comparator.naturalOrder()));
                for (String rel : extra) {
                    Path p = localPath(rel);
                    if (!Files.isDirectory(p)) continue;
                    try {
                        Files.delete(p);
                        local.dirs.remove(rel);
                        actions.add(new SyncAction(SyncAction.Action.DELETED_LOCAL, rel, "extraneous local directory"));
                    } catch (DirectoryNotEmptyException e) {
                        actions.add(new SyncAction(SyncAction.Action.SKIPPED, rel, "local directory not empty; left in place"));
                    }
                }
            }
            if (twoWay) saveState(local);
            return new SyncReport(actions);
        }

        private boolean excluded(String rel) {
            return (stateRel != null && rel.equals(stateRel)) || options.exclude().test(rel);
        }

        private boolean absentOnBothSides(String rel, LocalScan local, RemoteScan remote, Set<String> blocked) {
            if (local.files.containsKey(rel) || remote.files.containsKey(rel)
                    || local.dirs.containsKey(rel) || remote.dirs.containsKey(rel) || hasDotSegment(rel)) return false;
            // Even a missing ancestor can be excluded by an exact-match predicate.
            for (String p = rel; !p.isEmpty(); p = parent(p)) {
                if (excluded(p) || local.skipped.contains(p) || blocked.contains(p)) return false;
            }
            return true;
        }

        private boolean isBlocked(String rel, Set<String> blocked) {
            for (String b : blocked) {
                if (rel.equals(b) || rel.startsWith(b + "/")) return true;
            }
            return false;
        }

        private void typeConflict(String rel, String detail, Set<String> blocked) {
            if (options.conflictPolicy() == ConflictPolicy.ERROR) throw new WpsSyncConflictException(rel, detail);
            blocked.add(rel);
            actions.add(new SyncAction(SyncAction.Action.CONFLICT, rel, detail + " (left unchanged; manual resolution required)"));
        }

        private LocalScan scanLocal() throws IOException {
            LocalScan scan = new LocalScan();
            Files.walkFileTree(activeLocalRoot, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                    if (file.equals(activeLocalRoot)) throw new IOException("Local sync root changed during scan: " + file);
                    String rel = rel(file);
                    if (excluded(rel)) return FileVisitResult.CONTINUE;
                    if (hasDotSegment(rel)) {
                        if (attrs.isRegularFile()) {
                            actions.add(new SyncAction(SyncAction.Action.SKIPPED, rel,
                                    "local dot-prefixed name skipped (WPS name limitation)"));
                        }
                        return FileVisitResult.CONTINUE;
                    }
                    if (!attrs.isRegularFile()) {
                        scan.skipped.add(rel);
                        return FileVisitResult.CONTINUE;
                    }
                    Checksums.ContentDigests digests = Checksums.contentDigests(file);
                    scan.files.put(rel, new LocalFile(rel, file, attrs.size(),
                            attrs.lastModifiedTime().toMillis(), digests.sha1(), digests.blake3()));
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    if (dir.equals(activeLocalRoot)) return FileVisitResult.CONTINUE;
                    String rel = rel(dir);
                    if (excluded(rel)) return FileVisitResult.SKIP_SUBTREE;
                    if (hasDotSegment(rel)) {
                        skipped(rel, "local dot-prefixed directory skipped (WPS name limitation)");
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    scan.dirs.put(rel, dir);
                    return FileVisitResult.CONTINUE;
                }
            });
            return scan;
        }

        private boolean validChildName(String name) {
            if (name == null || name.isBlank() || name.equals(".") || name.equals("..") || name.length() > 255
                    || name.indexOf('/') >= 0 || name.indexOf('\\') >= 0 || name.indexOf('\0') >= 0) return false;
            try {
                Path child = activeLocalRoot.getFileSystem().getPath(name);
                return child.getRoot() == null && child.getNameCount() == 1;
            } catch (InvalidPathException e) {
                return false;
            }
        }

        private RemoteScan scanRemote() {
            RemoteScan scan = new RemoteScan();
            scan.dirs.put("", remoteRootFolderId);
            Deque<String> queue = new ArrayDeque<>();
            queue.add("");
            while (!queue.isEmpty()) {
                String dirRel = queue.removeFirst();
                long dirId = scan.dirs.get(dirRel);
                for (WpsFile f : client.listFilesVerified(groupId, dirId)) {
                    String name = f.name();
                    if (!validChildName(name)) {
                        throw new Wps365Exception("Invalid child name in WPS listing for folder " + dirId + ", id " + f.id());
                    }
                    String rel = dirRel.isEmpty() ? name : dirRel + "/" + name;
                    if (excluded(rel) || hasDotSegment(rel)) {
                        // A remote directory delete can also remove its excluded descendants.
                        for (String p = dirRel; !p.isEmpty(); p = parent(p)) scan.protectedDirs.add(p);
                        continue;
                    }
                    if (f.isFolder()) {
                        if (scan.files.containsKey(rel) || scan.dirs.containsKey(rel)) {
                            throw new Wps365Exception("WPS listing returned duplicate remote name '" + rel + "'");
                        }
                        scan.dirs.put(rel, f.id());
                        queue.addLast(rel);
                    } else {
                        if (scan.files.containsKey(rel) || scan.dirs.containsKey(rel)) {
                            throw new Wps365Exception("WPS listing returned duplicate remote name '" + rel + "'");
                        }
                        scan.files.put(rel, new RemoteFile(rel, f));
                    }
                }
            }
            remoteDirs.putAll(scan.dirs);
            remoteFiles.putAll(scan.files);
            return scan;
        }

        private boolean sameContent(LocalFile lf, RemoteFile rf) {
            if (!rf.file().sha1().isEmpty()) return lf.sha1().equalsIgnoreCase(rf.file().sha1());
            return lf.size() == rf.file().size();
        }

        private boolean remoteChanged(WpsFile f, BaselineEntry b) {
            if (f.fver() != b.remoteFver()) return true;
            return !f.sha1().isEmpty() && !b.remoteSha1().isEmpty() && !f.sha1().equalsIgnoreCase(b.remoteSha1());
        }

        private void localOnly(String rel, LocalFile lf, BaselineEntry base) throws IOException {
            if (mode == SyncMode.UPLOAD_MIRROR) {
                upload(rel, lf, null, "local-only file");
            } else if (mode == SyncMode.DOWNLOAD_MIRROR) {
                if (options.propagateDeletes()) deleteLocal(lf, "local-only file (download mirror)");
                else skipped(rel, "local-only file; deletion propagation disabled");
            } else if (base == null) {
                upload(rel, lf, null, "new local file");
            } else {
                boolean localChanged = localChanged(lf, base);
                if (localChanged || !options.propagateDeletes()) {
                    upload(rel, lf, null, localChanged ? "remote was deleted; local changed, uploading local"
                            : "remote was deleted; deletion propagation disabled, uploading local");
                } else {
                    deleteLocal(lf, "remote deletion propagated (local unchanged)");
                }
            }
        }

        private void remoteOnly(String rel, RemoteFile rf, BaselineEntry base) throws IOException {
            if (mode == SyncMode.DOWNLOAD_MIRROR) {
                download(rel, rf, null, "remote-only file");
            } else if (mode == SyncMode.UPLOAD_MIRROR) {
                if (options.propagateDeletes()) deleteRemote(rel, rf, "remote-only file (upload mirror)");
                else skipped(rel, "remote-only file; deletion propagation disabled");
            } else if (base == null) {
                download(rel, rf, null, "new remote file");
            } else {
                boolean remoteChanged = remoteChanged(rf.file(), base);
                if (remoteChanged || !options.propagateDeletes()) {
                    download(rel, rf, null, remoteChanged ? "local was deleted; remote changed, downloading remote"
                            : "local was deleted; deletion propagation disabled, downloading remote");
                } else {
                    deleteRemote(rel, rf, "local deletion propagated (remote unchanged)");
                }
            }
        }

        private void both(String rel, LocalFile lf, RemoteFile rf, BaselineEntry base) throws IOException {
            if (sameContent(lf, rf)) {
                if (twoWay) recordBaseline(rel, rf.file(), lf);
                skipped(rel, "up to date");
                return;
            }
            if (mode == SyncMode.TWO_WAY && base != null) {
                boolean localChanged = localChanged(lf, base);
                boolean remoteChanged = remoteChanged(rf.file(), base);
                if (localChanged && !remoteChanged) {
                    upload(rel, lf, rf.file(), "local changed");
                } else if (remoteChanged && !localChanged) {
                    download(rel, rf, lf, "remote changed");
                } else {
                    resolveConflict(rel, lf, rf,
                            localChanged ? "both local and remote changed since the last sync"
                                    : "content differs from baseline on both sides");
                }
            } else {
                resolveConflict(rel, lf, rf,
                        mode == SyncMode.TWO_WAY ? "both sides exist with different content and no baseline" : "content differs");
            }
        }

        private void resolveConflict(String rel, LocalFile lf, RemoteFile rf, String reason) throws IOException {
            switch (options.conflictPolicy()) {
                case ERROR -> throw new WpsSyncConflictException(rel, reason);
                case PREFER_LOCAL -> {
                    actions.add(new SyncAction(SyncAction.Action.CONFLICT_RESOLVED, rel, "PREFER_LOCAL: " + reason));
                    upload(rel, lf, rf.file(), "conflict policy PREFER_LOCAL");
                }
                case PREFER_REMOTE -> {
                    if (!download(rel, rf, lf, "conflict policy PREFER_REMOTE")) return;
                    actions.add(new SyncAction(SyncAction.Action.CONFLICT_RESOLVED, rel, "PREFER_REMOTE: " + reason));
                }
                case NEWER_WINS -> {
                    boolean localNewer = lf.mtime() > rf.file().mtime() * 1000L;
                    if (localNewer) upload(rel, lf, rf.file(), "conflict policy NEWER_WINS (local newer)");
                    else if (!download(rel, rf, lf, "conflict policy NEWER_WINS (remote newer or tie)")) return;
                    actions.add(new SyncAction(SyncAction.Action.CONFLICT_RESOLVED, rel,
                            "NEWER_WINS -> " + (localNewer ? "local" : "remote") + ": " + reason));
                }
                case KEEP_BOTH -> keepBoth(rel, lf, rf, reason);
            }
        }

        private void keepBoth(String rel, LocalFile lf, RemoteFile rf, String reason) throws IOException {
            String tag = CONFLICT_TS.format(Instant.now());
            Path backup = null;
            String conflictRel = null;
            for (int n = 1; n <= 1000 && backup == null; n++) {
                String stem = fileName(rel);
                String base = stem;
                String ext = "";
                int dot = stem.lastIndexOf('.');
                if (dot > 0) {
                    base = stem.substring(0, dot);
                    ext = stem.substring(dot);
                }
                String suffix = ".conflict-local-" + tag + (n == 1 ? "" : "-" + n);
                String candidateName = base + suffix + ext;
                String candidateRel = parent(rel).isEmpty() ? candidateName : parent(rel) + "/" + candidateName;
                Path candidate = localPath(candidateRel);
                if (Files.notExists(candidate, LinkOption.NOFOLLOW_LINKS)
                        && !remoteFiles.containsKey(candidateRel) && !remoteDirs.containsKey(candidateRel)) {
                    backup = candidate;
                    conflictRel = candidateRel;
                }
            }
            if (backup == null) throw new IOException("Could not find a unique conflict-copy name for " + rel);
            if (!unchangedLocal(lf)) return;
            try {
                Files.move(lf.path(), backup);
            } catch (FileAlreadyExistsException e) {
                localConflict(rel);
                return;
            }
            long backupMtime = Files.getLastModifiedTime(backup).toMillis();
            String backupName = fileName(conflictRel);
            Long parentId = remoteDirs.get(parent(conflictRel));
            if (parentId == null) throw new IOException("Remote parent missing for conflict copy " + conflictRel);
            WpsFile uploaded;
            try {
                uploaded = client.uploadFile(groupId, parentId, backupName, backup, null);
            } catch (Wps365Exception e) {
                throw e;
            }
            remoteFiles.put(conflictRel, new RemoteFile(conflictRel, uploaded));
            if (twoWay) {
                baseline.put(conflictRel, new BaselineEntry(uploaded.fver(),
                        uploaded.sha1().isEmpty() ? lf.sha1() : uploaded.sha1(),
                        uploaded.size() > 0 ? uploaded.size() : lf.size(), lf.blake3(), "", backupMtime));
            }
            actions.add(new SyncAction(SyncAction.Action.UPLOADED, conflictRel, "conflict copy uploaded"));
            if (!download(rel, rf, null, "KEEP_BOTH: remote restored at original path")) return;
            actions.add(new SyncAction(SyncAction.Action.CONFLICT_RESOLVED, rel,
                    "KEEP_BOTH: local preserved as " + conflictRel + " (" + reason + ")"));
        }

        private void upload(String rel, LocalFile lf, WpsFile existing, String detail) throws IOException {
            Long parentId = remoteDirs.get(parent(rel));
            if (parentId == null) throw new IOException("Remote parent directory missing for " + rel);
            WpsFile uploaded;
            try {
                uploaded = client.uploadFile(groupId, parentId, fileName(rel), lf.path(), existing);
            } catch (WpsApiException e) {
                if ("versionConflict".equals(e.result())) throw new WpsSyncConflictException(rel, e.getMessage());
                throw e;
            }
            if (twoWay) {
                baseline.put(rel, new BaselineEntry(uploaded.fver(),
                        uploaded.sha1().isEmpty() ? lf.sha1() : uploaded.sha1(),
                        uploaded.size() > 0 ? uploaded.size() : lf.size(), lf.blake3(), "", lf.mtime()));
            }
            remoteFiles.put(rel, new RemoteFile(rel, uploaded));
            actions.add(new SyncAction(SyncAction.Action.UPLOADED, rel, detail));
        }

        private boolean download(String rel, RemoteFile rf, LocalFile expected, String detail) throws IOException {
            WpsFile file = rf.file();
            byte[] data;
            try {
                data = client.downloadFileVerified(groupId, file.id());
            } catch (Wps365Exception e) {
                throw e;
            }
            if (data.length != file.size()) {
                throw new WpsIntegrityException("Downloaded size mismatch for " + rel + ": expected " + file.size() + ", got " + data.length);
            }
            Checksums.ContentDigests actual = Checksums.contentDigests(data);
            if (!file.sha1().isEmpty() && !actual.sha1().equalsIgnoreCase(file.sha1())) {
                throw new WpsIntegrityException("Downloaded SHA-1 mismatch for " + rel + ": expected " + file.sha1() + ", got " + actual.sha1());
            }
            Path target = expected == null ? localPath(rel) : expected.path();
            Path parent = target.getParent();
            if (parent != null) Files.createDirectories(parent);
            Path tmp = target.resolveSibling(".wps-sync-tmp-" + UUID.randomUUID());
            try {
                Files.write(tmp, data, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                if (file.mtime() > 0) Files.setLastModifiedTime(tmp, FileTime.fromMillis(file.mtime() * 1000L));
                if (expected == null) {
                    try {
                        publishNew(tmp, target);
                    } catch (FileAlreadyExistsException e) {
                        localConflict(rel);
                        return false;
                    }
                } else {
                    if (!unchangedLocal(expected)) return false;
                    try {
                        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                    } catch (AtomicMoveNotSupportedException e) {
                        if (!unchangedLocal(expected)) return false;
                        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                    }
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
            long localMtime = Files.getLastModifiedTime(target).toMillis();
            if (twoWay) baseline.put(rel, new BaselineEntry(file.fver(), actual.sha1(), data.length,
                    actual.blake3(), "", localMtime));
            actions.add(new SyncAction(SyncAction.Action.DOWNLOADED, rel, detail));
            return true;
        }

        private void publishNew(Path tmp, Path target) throws IOException {
            // Linking checks absence at publication. ATOMIC_MOVE can silently replace an existing name.
            try {
                Files.createLink(target, tmp);
            } catch (FileAlreadyExistsException e) {
                throw e;
            } catch (UnsupportedOperationException | IOException e) {
                // Some volumes lack hard links even when the provider supports them.
                if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) throw new FileAlreadyExistsException(target.toString());
                Files.move(tmp, target);
            }
        }

        private boolean unchangedLocal(LocalFile lf) throws IOException {
            try {
                var before = Files.readAttributes(lf.path(), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (lf.matches(before) && lf.blake3().equals(Checksums.blake3Hex(lf.path()))) {
                    var after = Files.readAttributes(lf.path(), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (lf.matches(after) && Objects.equals(before.fileKey(), after.fileKey())) return true;
                }
            } catch (NoSuchFileException e) {
                // Disappeared since the scan or during the hash.
            }
            localConflict(lf.rel());
            return false;
        }

        private void localConflict(String rel) {
            actions.add(new SyncAction(SyncAction.Action.CONFLICT, rel, "local path changed since scan; retry sync"));
        }

        private void deleteLocal(LocalFile lf, String detail) throws IOException {
            if (!unchangedLocal(lf)) return;
            if (!Files.deleteIfExists(lf.path())) {
                localConflict(lf.rel());
                return;
            }
            baseline.remove(lf.rel());
            actions.add(new SyncAction(SyncAction.Action.DELETED_LOCAL, lf.rel(), detail));
        }

        private void deleteRemote(String rel, RemoteFile rf, String detail) {
            client.delete(groupId, rf.file().id());
            baseline.remove(rel);
            remoteFiles.remove(rel);
            actions.add(new SyncAction(SyncAction.Action.DELETED_REMOTE, rel, detail));
        }

        private void skipped(String rel, String detail) {
            actions.add(new SyncAction(SyncAction.Action.SKIPPED, rel, detail));
        }

        private boolean localChanged(LocalFile local, BaselineEntry baseline) {
            if (!baseline.localBlake3().isEmpty()) return !local.blake3().equalsIgnoreCase(baseline.localBlake3());
            if (!baseline.legacyLocalSha1().isEmpty()) return !local.sha1().equalsIgnoreCase(baseline.legacyLocalSha1());
            return true;
        }

        private void recordBaseline(String rel, WpsFile remote, LocalFile local) {
            baseline.put(rel, new BaselineEntry(remote.fver(),
                    remote.sha1().isEmpty() ? local.sha1() : remote.sha1(),
                    remote.size(),
                    local.blake3(), "", local.mtime()));
        }

        private Path localPath(String rel) {
            return activeLocalRoot.resolve(rel.replace('/', java.io.File.separatorChar));
        }

        private String rel(Path file) {
            return activeLocalRoot.relativize(file).toString().replace('\\', '/');
        }

        private LinkedHashMap<String, BaselineEntry> loadState() throws IOException {
            LinkedHashMap<String, BaselineEntry> out = new LinkedHashMap<>();
            if (Files.notExists(statePath)) return out;
            String text = Files.readString(statePath, StandardCharsets.UTF_8);
            Map<String, Object> root;
            try {
                root = Json.parseObject(text);
            } catch (RuntimeException e) {
                throw new Wps365Exception("Corrupt WPS sync state file " + statePath
                        + "; fix or remove it before syncing two-way: " + e.getMessage(), e);
            }
            // Json parses integers as Long. Do not coerce a missing root ID to zero (group root).
            Long version = root.get("version") instanceof Number n ? n.longValue() : null;
            if (!(Long.valueOf(1).equals(version) || Long.valueOf(STATE_VERSION).equals(version))
                    || !Long.valueOf(groupId).equals(root.get("group_id"))
                    || !Long.valueOf(remoteRootFolderId).equals(root.get("remote_root_folder_id"))) {
                throw new Wps365Exception("Unsupported version or wrong remote target in WPS sync state file "
                        + statePath + "; remove it or use a different state path to re-baseline");
            }
            Map<String, Object> entries = Json.map(root.get("entries"));
            if (entries == null) return out;
            for (Map.Entry<String, Object> e : entries.entrySet()) {
                Map<String, Object> m = Json.map(e.getValue());
                if (m == null) throw new Wps365Exception("Corrupt WPS sync state entry " + e.getKey() + " in " + statePath);
                String localBlake3 = version == 1 ? "" : Json.string(m, "localBlake3");
                String legacyLocalSha1 = version == 1 ? Json.string(m, "localSha1") : Json.string(m, "legacyLocalSha1");
                out.put(e.getKey(), new BaselineEntry(Json.longValue(m, "remoteFver"), Json.string(m, "remoteSha1"),
                        Json.longValue(m, "remoteSize"), localBlake3, legacyLocalSha1, Json.longValue(m, "localMtime")));
            }
            return out;
        }

        private void saveState(LocalScan local) throws IOException {
            Map<String, Object> entries = new LinkedHashMap<>();
            List<String> keys = new ArrayList<>(baseline.keySet());
            keys.sort(Comparator.naturalOrder());
            for (String key : keys) {
                BaselineEntry b = baseline.get(key);
                if (b.localBlake3().isEmpty() && !b.legacyLocalSha1().isEmpty()) {
                    LocalFile lf = local.files.get(key);
                    if (lf != null && lf.sha1().equalsIgnoreCase(b.legacyLocalSha1())) {
                        b = new BaselineEntry(b.remoteFver(), b.remoteSha1(), b.remoteSize(),
                                lf.blake3(), "", lf.mtime());
                        baseline.put(key, b);
                    }
                }
                entries.put(key, Json.obj("remoteFver", b.remoteFver(), "remoteSha1", b.remoteSha1(),
                        "remoteSize", b.remoteSize(), "localBlake3", b.localBlake3(),
                        "legacyLocalSha1", b.legacyLocalSha1(), "localMtime", b.localMtime()));
            }
            String text = Json.stringify(Json.obj("version", STATE_VERSION, "group_id", groupId,
                    "remote_root_folder_id", remoteRootFolderId, "updatedAt", Instant.now().toString(), "entries", entries));
            Path parent = statePath.getParent();
            if (parent != null) Files.createDirectories(parent);
            Path tmp = statePath.resolveSibling(statePath.getFileName() + ".tmp-" + UUID.randomUUID());
            try {
                Files.writeString(tmp, text, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                try {
                    Files.move(tmp, statePath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tmp, statePath, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
        }
    }

    private static String parent(String rel) {
        int i = rel.lastIndexOf('/');
        return i < 0 ? "" : rel.substring(0, i);
    }

    private static String fileName(String rel) {
        int i = rel.lastIndexOf('/');
        return i < 0 ? rel : rel.substring(i + 1);
    }

    private static int depth(String rel) {
        if (rel.isEmpty()) return 0;
        int d = 1;
        for (int i = 0; i < rel.length(); i++) if (rel.charAt(i) == '/') d++;
        return d;
    }

    private static boolean hasDotSegment(String rel) {
        for (String segment : rel.split("/")) {
            if (segment.startsWith(".")) return true;
        }
        return false;
    }
}
