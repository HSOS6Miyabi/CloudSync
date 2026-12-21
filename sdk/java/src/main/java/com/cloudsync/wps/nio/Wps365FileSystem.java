package com.cloudsync.wps.nio;

import com.cloudsync.wps.Wps365Client;
import com.cloudsync.wps.Wps365Config;

import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.WatchService;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.util.List;
import java.util.Set;

/**
 * A wps365:// NIO filesystem. With {@code groupId == null} the filesystem root
 * lists all WPS spaces, each space directory mapping to a group root. With a
 * fixed {@code groupId} the filesystem root is that group (or {@code rootFolderId}
 * when non-zero).
 */
public final class Wps365FileSystem extends FileSystem {
    private final Wps365FileSystemProvider provider;
    private final Wps365Config config;
    private final Wps365Path root;
    private volatile boolean open = true;

    Wps365FileSystem(Wps365FileSystemProvider provider, Wps365Config config) {
        this.provider = provider;
        this.config = config;
        this.root = new Wps365Path(this, true, List.of());
    }

    @Override
    public Wps365FileSystemProvider provider() {
        return provider;
    }

    /** Underlying direct-call client (same cookie/session state). */
    public Wps365Client client() {
        return provider.client();
    }

    public Long fixedGroupId() {
        return provider.fixedGroupId() == 0 ? null : provider.fixedGroupId();
    }

    public long fixedRootFolderId() {
        return provider.fixedRootFolderId();
    }

    Wps365Path rootPath() {
        return root;
    }

    @Override
    public void close() throws IOException {
        if (!open) return;
        open = false;
        Wps365FileSystems.unregister(this);
        provider.close();
    }

    @Override
    public boolean isOpen() {
        return open;
    }

    @Override
    public boolean isReadOnly() {
        return false;
    }

    @Override
    public String getSeparator() {
        return "/";
    }

    @Override
    public Iterable<Path> getRootDirectories() {
        return List.of(root);
    }

    @Override
    public Iterable<FileStore> getFileStores() {
        return List.of(new Wps365FileStore(this));
    }

    @Override
    public Set<String> supportedFileAttributeViews() {
        return Set.of("basic", "wps365");
    }

    @Override
    public Path getPath(String first, String... more) {
        StringBuilder sb = new StringBuilder(first == null ? "" : first);
        if (more != null) {
            for (String m : more) {
                if (m == null) throw new NullPointerException("more");
                if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '/') sb.append('/');
                sb.append(m);
            }
        }
        return Wps365Path.parse(this, sb.toString());
    }

    @Override
    public PathMatcher getPathMatcher(String syntaxAndPattern) {
        return FileSystems.getDefault().getPathMatcher(syntaxAndPattern);
    }

    @Override
    public WatchService newWatchService() throws IOException {
        throw new UnsupportedOperationException("wps365 file watching is not supported; use WpsFolderSync");
    }

    @Override
    public UserPrincipalLookupService getUserPrincipalLookupService() {
        return new UserPrincipalLookupService() {
            @Override
            public java.nio.file.attribute.UserPrincipal lookupPrincipalByName(String name) {
                throw new UnsupportedOperationException("wps365 does not expose user principals");
            }

            @Override
            public java.nio.file.attribute.GroupPrincipal lookupPrincipalByGroupName(String group) {
                throw new UnsupportedOperationException("wps365 does not expose group principals");
            }
        };
    }

    @Override
    public String toString() {
        return "wps365:/// (" + (fixedGroupId() == null ? "spaces" : "group " + fixedGroupId()
                + (fixedRootFolderId() == 0 ? "" : ", folder " + fixedRootFolderId())) + ")";
    }
}
