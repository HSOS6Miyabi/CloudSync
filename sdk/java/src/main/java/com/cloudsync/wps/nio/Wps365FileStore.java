package com.cloudsync.wps.nio;

import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.attribute.FileStoreAttributeView;

/** Minimal read/write FileStore facade for a wps365 filesystem. */
final class Wps365FileStore extends FileStore {
    private final Wps365FileSystem fs;

    Wps365FileStore(Wps365FileSystem fs) {
        this.fs = fs;
    }

    @Override
    public String name() {
        return "wps365";
    }

    @Override
    public String type() {
        return "wps365";
    }

    @Override
    public boolean isReadOnly() {
        return false;
    }

    @Override
    public long getTotalSpace() {
        return 0L;
    }

    @Override
    public long getUsableSpace() {
        return 0L;
    }

    @Override
    public long getUnallocatedSpace() {
        return 0L;
    }

    @Override
    public boolean supportsFileAttributeView(Class<? extends FileAttributeView> type) {
        return type == java.nio.file.attribute.BasicFileAttributeView.class;
    }

    @Override
    public boolean supportsFileAttributeView(String name) {
        return "basic".equals(name);
    }

    @Override
    public <V extends FileStoreAttributeView> V getFileStoreAttributeView(Class<V> type) {
        return null;
    }

    @Override
    public Object getAttribute(String attribute) throws IOException {
        throw new UnsupportedOperationException("WPS file store attributes are not exposed; attribute=" + attribute);
    }

    @Override
    public String toString() {
        return "wps365 (" + (fs.fixedGroupId() == 0 ? "spaces" : "group " + fs.fixedGroupId()) + ")";
    }
}
