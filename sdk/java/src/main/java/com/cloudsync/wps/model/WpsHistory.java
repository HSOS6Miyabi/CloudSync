package com.cloudsync.wps.model;

/**
 * One WPS file-history revision. {@code historyId} is the opaque version id used
 * by download/recover; {@code 0} denotes the current version. It is not the
 * revision counter {@code fver}.
 */
public record WpsHistory(
        long historyId,
        long fileId,
        long groupId,
        long parentId,
        String name,
        long size,
        long ctime,
        long mtime,
        long fver,
        String sha1,
        String deviceName,
        boolean deleted) {
}
