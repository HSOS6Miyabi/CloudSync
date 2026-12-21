package com.cloudsync.wps.model;

/** A top-level WPS space (team, company private, or personal). */
public record WpsSpace(String kind, long groupId, long companyId, String name, long rootFolderId) {
    public boolean isTeam() {
        return "team".equals(kind);
    }
}
