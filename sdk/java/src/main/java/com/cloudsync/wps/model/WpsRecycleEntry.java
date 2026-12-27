package com.cloudsync.wps.model;

import com.cloudsync.wps.internal.Json;

import java.util.Map;

/**
 * One recycle-bin entry observed from {@code GET /api/v5/recycles}, retaining
 * the complete raw JSON object alongside normalized identity and expiry flags.
 *
 * <p>Nullable boxed fields distinguish omitted fields from explicit zeros so
 * pre-flight restore qualification never treats an omitted field as {@code 0}.
 */
public record WpsRecycleEntry(
        int pageIndex,
        int entryIndex,
        String recordId,
        Long groupId,
        Long fileId,
        Long parentId,
        String name,
        String ftype,
        Long version,
        Long size,
        String sha1,
        Long ctime,
        Long mtime,
        Long deletedAt,
        Long remainingDays,
        Long expireTime,
        Boolean deleted,
        boolean expired,
        boolean duplicate,
        Map<String, Object> raw) {

    public WpsRecycleEntry {
        raw = Json.deepUnmodifiableMap(raw);
    }

    public boolean hasObjectIdentity() {
        return groupId != null && groupId > 0 && fileId != null && fileId > 0;
    }

    public WpsRecycleEntry withDuplicate(boolean isDuplicate) {
        if (this.duplicate == isDuplicate) return this;
        return new WpsRecycleEntry(
                pageIndex, entryIndex, recordId, groupId, fileId, parentId,
                name, ftype, version, size, sha1, ctime, mtime, deletedAt,
                remainingDays, expireTime, deleted, expired, isDuplicate, raw);
    }
}
