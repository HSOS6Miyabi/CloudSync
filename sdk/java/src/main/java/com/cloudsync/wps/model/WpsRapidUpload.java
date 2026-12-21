package com.cloudsync.wps.model;

/** A rapid-upload hit: content already stored under store/etag/key. */
public record WpsRapidUpload(String store, String etag, String key) {
}
