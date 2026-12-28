package com.cloudsync.wps.model;

/**
 * Baseline identity and content attributes required to qualify a unique WPS
 * recycle-bin entry before submitting an original-object restore request.
 *
 * <p>Native {@code POST /api/v3/recycles/batch/recover} accepts only
 * {@code {"fileids":[...],"groupids":[...]}} without a version, parent, or
 * content hash CAS field. Callers must therefore match every baseline field
 * against a complete terminal recycle scan before issuing a single-shot
 * restore, and independently read back live metadata afterwards.
 */
public record WpsRecycleTarget(
        long groupId,
        long fileId,
        long parentId,
        String name,
        String ftype,
        long version,
        long size,
        String sha1) {

    public WpsRecycleTarget {
        if (groupId <= 0) throw new IllegalArgumentException("groupId must be positive");
        if (fileId <= 0) throw new IllegalArgumentException("fileId must be positive");
        if (parentId < 0) throw new IllegalArgumentException("parentId must be >= 0");
        if (name == null || name.isEmpty()) throw new IllegalArgumentException("name must not be empty");
        if (ftype == null || ftype.isEmpty()) throw new IllegalArgumentException("ftype must not be empty");
        if (size < 0) throw new IllegalArgumentException("size must be >= 0");
        boolean isFile = "file".equalsIgnoreCase(ftype) || "delfile".equalsIgnoreCase(ftype);
        if (isFile && version <= 0) throw new IllegalArgumentException("file version must be positive");
        if (!isFile && version < 0) throw new IllegalArgumentException("version must be >= 0");
        if (sha1 != null && !sha1.isEmpty()) {
            if (sha1.length() != 40 || !isHex40(sha1)) {
                throw new IllegalArgumentException("sha1 must be 40 hexadecimal characters");
            }
        } else if (isFile) {
            throw new IllegalArgumentException("file target requires a 40-character hexadecimal sha1");
        }
    }

    private static boolean isHex40(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return false;
        }
        return true;
    }
}
