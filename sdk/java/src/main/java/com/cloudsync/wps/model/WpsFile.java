package com.cloudsync.wps.model;

/**
 * A WPS file/folder entry. WPS v5 calls the display name {@code fname}, the
 * size {@code fsize}, the type {@code ftype} and the SHA-1 {@code fsha}; this
 * record exposes those as {@code name}, {@code size}, {@code type}, {@code sha1}.
 */
public record WpsFile(
        long id,
        long groupId,
        long parentId,
        String name,
        long size,
        String type,
        long ctime,
        long mtime,
        long fver,
        String sha1,
        boolean deleted) {

    public boolean isFolder() {
        return "folder".equalsIgnoreCase(type);
    }

    public boolean isFile() {
        return !isFolder();
    }
}
