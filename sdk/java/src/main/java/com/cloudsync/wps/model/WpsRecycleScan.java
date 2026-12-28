package com.cloudsync.wps.model;

import com.cloudsync.wps.WpsApiException;
import com.cloudsync.wps.internal.Json;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Complete multi-page observation of {@code GET /api/v5/recycles}.
 *
 * <p>A recycle listing observation does not prove server-side conditional
 * restore. Callers must qualify a unique non-expired candidate via
 * {@link #findUniqueRecoverable(WpsRecycleTarget)}, issue at most one
 * non-replaying {@code POST /api/v3/recycles/batch/recover}, and independently
 * verify live metadata and parent listing after recovery.
 */
public record WpsRecycleScan(
        Long corpId,
        int pageSize,
        Long expire,
        boolean terminal,
        List<Map<String, Object>> pages,
        List<WpsRecycleEntry> entries,
        List<WpsRecycleEntry> activeEntries,
        List<WpsRecycleEntry> expiredEntries,
        List<WpsRecycleEntry> duplicateEntries) {

    public WpsRecycleScan {
        List<Map<String, Object>> copiedPages = new ArrayList<>(pages.size());
        for (Map<String, Object> page : pages) {
            copiedPages.add(Json.deepUnmodifiableMap(page));
        }
        pages = Collections.unmodifiableList(copiedPages);
        entries = List.copyOf(entries);
        activeEntries = List.copyOf(activeEntries);
        expiredEntries = List.copyOf(expiredEntries);
        duplicateEntries = List.copyOf(duplicateEntries);
    }

    /** Count non-expired entries sharing the target {@code (groupId, parentId, name)} path. */
    public int samePathCandidateCount(long groupId, long parentId, String name) {
        if (name == null) return 0;
        int count = 0;
        for (WpsRecycleEntry e : entries) {
            if (!e.expired()
                    && e.groupId() != null && e.groupId() == groupId
                    && e.parentId() != null && e.parentId() == parentId
                    && name.equals(e.name())) {
                count++;
            }
        }
        return count;
    }

    /**
     * Qualify exactly one non-expired, non-duplicate recycle entry matching
     * every baseline identity and content attribute of {@code target}.
     */
    public WpsRecycleEntry findUniqueRecoverable(WpsRecycleTarget target) {
        Objects.requireNonNull(target, "target is required");
        if (!terminal) {
            throw new WpsApiException(200, "recycleScanIncomplete",
                    "WPS recycle scan did not reach a terminal page");
        }
        List<WpsRecycleEntry> sameIdentity = new ArrayList<>();
        for (WpsRecycleEntry entry : entries) {
            if (entry.groupId() != null && entry.groupId() == target.groupId()
                    && entry.fileId() != null && entry.fileId() == target.fileId()) {
                sameIdentity.add(entry);
            }
        }
        if (sameIdentity.isEmpty()) {
            throw new WpsApiException(404, "recycleTargetNotFound",
                    "WPS recycle target (" + target.groupId() + "/" + target.fileId() + ") was not found");
        }
        if (sameIdentity.size() > 1 || sameIdentity.get(0).duplicate()) {
            throw new WpsApiException(409, "recycleTargetAmbiguous",
                    "WPS recycle target (" + target.groupId() + "/" + target.fileId() + ") has duplicate recycle entries");
        }
        WpsRecycleEntry candidate = sameIdentity.get(0);
        if (candidate.expired()) {
            throw new WpsApiException(410, "recycleTargetExpired",
                    "WPS recycle target (" + target.groupId() + "/" + target.fileId() + ") is expired");
        }
        if (Boolean.FALSE.equals(candidate.deleted())) {
            throw new WpsApiException(409, "recycleTargetMismatch",
                    "WPS recycle target (" + target.groupId() + "/" + target.fileId() + ") explicitly reports deleted=false");
        }
        String expectedKind = canonicalRecycleFtype(target.ftype());
        boolean versionMatches = candidate.version() != null
                && (candidate.version() == target.version()
                || ("folder".equals(expectedKind) && target.version() == 0L && candidate.version() == 1L));
        if (candidate.parentId() == null || candidate.parentId() != target.parentId()
                || !target.name().equals(candidate.name())
                || candidate.ftype() == null || !canonicalRecycleFtype(candidate.ftype()).equalsIgnoreCase(expectedKind)
                || !versionMatches
                || candidate.size() == null || candidate.size() != target.size()) {
            throw new WpsApiException(409, "recycleTargetMismatch",
                    "WPS recycle entry attributes do not match expected original object ("
                            + target.groupId() + "/" + target.fileId() + ")");
        }
        if (target.sha1() != null && !target.sha1().isEmpty()) {
            if (candidate.sha1() == null || !candidate.sha1().equalsIgnoreCase(target.sha1())) {
                throw new WpsApiException(409, "recycleTargetMismatch",
                        "WPS recycle entry SHA-1 does not match expected original object ("
                                + target.groupId() + "/" + target.fileId() + ")");
            }
        }
        return candidate;
    }

    private static String canonicalRecycleFtype(String raw) {
        if ("file".equalsIgnoreCase(raw) || "delfile".equalsIgnoreCase(raw)) return "file";
        if ("folder".equalsIgnoreCase(raw) || "delfolder".equalsIgnoreCase(raw)) return "folder";
        return raw;
    }
}
