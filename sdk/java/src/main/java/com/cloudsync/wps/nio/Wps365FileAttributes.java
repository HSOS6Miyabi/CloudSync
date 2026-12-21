package com.cloudsync.wps.nio;

import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;

/**
 * WPS file attributes. Implements {@link BasicFileAttributes} and adds the WPS
 * identity/version fields. Usable via
 * {@code Files.readAttributes(path, Wps365FileAttributes.class)} or
 * {@code Files.readAttributes(path, "wps365:*")}.
 */
public final class Wps365FileAttributes implements BasicFileAttributes {
    private final long groupId;
    private final long fileId;
    private final long parentId;
    private final long fver;
    private final String sha1;
    private final String name;
    private final String type;
    private final long size;
    private final long ctimeMillis;
    private final long mtimeMillis;
    private final String fileKey;
    private final boolean directory;
    private final boolean regularFile;

    Wps365FileAttributes(Wps365FileSystemProvider.Resolved r) {
        this.groupId = r.groupId;
        this.fileId = r.fileId;
        this.parentId = r.parentId;
        this.fver = r.fver;
        this.sha1 = r.sha1;
        this.name = r.name;
        this.type = r.type;
        this.size = r.size;
        this.ctimeMillis = r.ctime > 0 ? r.ctime * 1000L : 0L;
        this.mtimeMillis = r.mtime > 0 ? r.mtime * 1000L : 0L;
        this.fileKey = r.fileKey;
        this.directory = r.directory;
        this.regularFile = r.node != null && !r.node.isFolder();
    }

    public long groupId() { return groupId; }
    public long fileId() { return fileId; }
    public long parentId() { return parentId; }
    public long fver() { return fver; }
    public String sha1() { return sha1; }
    public String name() { return name; }
    public String wpsType() { return type; }

    @Override
    public FileTime lastModifiedTime() {
        return FileTime.fromMillis(mtimeMillis);
    }

    @Override
    public FileTime lastAccessTime() {
        return FileTime.fromMillis(mtimeMillis);
    }

    @Override
    public FileTime creationTime() {
        return FileTime.fromMillis(ctimeMillis > 0 ? ctimeMillis : mtimeMillis);
    }

    @Override
    public boolean isRegularFile() {
        return regularFile;
    }

    @Override
    public boolean isDirectory() {
        return directory;
    }

    @Override
    public boolean isSymbolicLink() {
        return false;
    }

    @Override
    public boolean isOther() {
        return false;
    }

    @Override
    public long size() {
        return size;
    }

    @Override
    public Object fileKey() {
        return fileKey;
    }
}
