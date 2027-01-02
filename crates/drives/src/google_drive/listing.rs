//! Drive names are not unique. Build an unambiguous view of the whole scope
//! before interpreting any missing path as a removal.
use super::{
    http::{json, Client, RetryPolicy},
    parse_rfc3339, valid_id, Item, QuotaUsage, Scope, Tree,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use cloudsync_transfer_io::http::Response;
use reqwest::{header::ETAG, Method};
use serde::Deserialize;
use std::collections::HashSet;

pub(super) const FIELDS: &str =
    "id,name,mimeType,version,trashed,parents,size,sha256Checksum,md5Checksum,driveId,modifiedTime";
const MAX_LIST_PAGES: usize = 1024;
const MAX_TREE_DEPTH: usize = 128;
const MAX_QUOTA_BYTES: u64 = 9_007_199_254_740_991;

/// Escapes a string literal for Google Drive API v3 `q=` single-quoted strings.
pub(super) fn escape_query_literal(value: &str) -> Result<String> {
    ensure!(
        !value.chars().any(|c| c.is_control()),
        "invalid Google Drive query literal"
    );
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | '\'') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    Ok(escaped)
}

fn parse_quota_bytes(raw: &str) -> Result<u64> {
    ensure!(
        !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()),
        "invalid Google Drive storage quota value"
    );
    let value = raw
        .parse::<u64>()
        .map_err(|_| anyhow!("invalid Google Drive storage quota value"))?;
    ensure!(
        value <= MAX_QUOTA_BYTES,
        "Google Drive storage quota exceeds supported range"
    );
    Ok(value)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    files: Vec<Item>,
    next_page_token: Option<String>,
    incomplete_search: bool,
}

pub(super) fn validate_metadata(item: &Item) -> Result<()> {
    ensure!(
        valid_id(&item.id)
            && item.drive_id.as_deref().is_none_or(valid_id)
            && item.parents.iter().all(|p| valid_id(p))
            && !item.name.is_empty()
            && !item.mime_type.trim().is_empty()
            && item.mime_type.len() <= 255
            && item
                .mime_type
                .bytes()
                .all(|b| b == b' ' || b.is_ascii_graphic()),
        "invalid Google Drive file metadata"
    );
    let decimal = |s: &str| s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<i64>().is_ok();
    ensure!(
        decimal(&item.version) && !item.version.starts_with('0'),
        "invalid Google Drive version"
    );
    if let Some(size) = &item.size {
        ensure!(
            decimal(size) && (size == "0" || !size.starts_with('0')),
            "invalid Google Drive file size"
        );
    }
    if let Some(mt) = &item.modified_time {
        ensure!(
            parse_rfc3339(mt).is_some(),
            "invalid Google Drive modifiedTime"
        );
    }
    for (hash, len) in [(&item.sha256_checksum, 64), (&item.md5_checksum, 32)] {
        if let Some(value) = hash {
            ensure!(
                value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid Google Drive file checksum"
            );
        }
    }
    if !item.folder() && !item.unsupported() {
        ensure!(
            item.size.is_some() && (item.sha256_checksum.is_some() || item.md5_checksum.is_some()),
            "missing Google Drive file size or checksum"
        );
    }
    Ok(())
}

impl Client {
    pub(super) fn check_listing(&self, scope: &Scope) -> Result<()> {
        self.children(scope, &scope.root_id).map(|_| ())
    }

    pub(super) fn account_id(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct About {
            user: User,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct User {
            permission_id: String,
        }
        let response = self.send_with_retry(RetryPolicy::Read, || {
            Ok(self
                .request(Method::GET, "/drive/v3/about")?
                .query(&[("fields", "user(permissionId)")]))
        })?;
        let about: About = json(response)?;
        ensure!(
            valid_id(&about.user.permission_id),
            "invalid Google Drive account identity"
        );
        Ok(about.user.permission_id)
    }

    pub(super) fn storage_usage(&self, is_shared_drive: bool) -> Result<QuotaUsage> {
        if is_shared_drive {
            // Google Drive's /drive/v3/about?fields=storageQuota only reflects
            // the user's personal My Drive quota, never a Shared Drive's quota.
            return Ok(QuotaUsage {
                total_bytes: None,
                used_bytes: None,
                free_bytes: None,
                drive_used_bytes: None,
                trash_bytes: None,
                is_shared_drive: true,
            });
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct About {
            storage_quota: RawStorageQuota,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawStorageQuota {
            limit: Option<String>,
            usage: Option<String>,
            usage_in_drive: Option<String>,
            usage_in_drive_trash: Option<String>,
        }
        let response = self.get_with_refresh("/drive/v3/about", &[("fields", "storageQuota")])?;
        let about: About = json(response)?;
        let raw = about.storage_quota;
        let used = parse_quota_bytes(
            raw.usage
                .as_deref()
                .context("missing Google Drive storage usage")?,
        )?;
        let drive_used_bytes = raw
            .usage_in_drive
            .as_deref()
            .map(parse_quota_bytes)
            .transpose()?;
        let trash_bytes = raw
            .usage_in_drive_trash
            .as_deref()
            .map(parse_quota_bytes)
            .transpose()?;
        let limit = raw
            .limit
            .as_deref()
            .map(parse_quota_bytes)
            .transpose()?
            .filter(|&v| v > 0);
        // Compute free_bytes from total account `usage` (not `usageInDrive`)
        // using saturating subtraction so over-quota accounts yield 0 free and
        // always satisfy `free == total.saturating_sub(used)`.
        let (total_bytes, free_bytes) = match limit {
            Some(total) => (Some(total), Some(total.saturating_sub(used))),
            None => (None, None),
        };
        Ok(QuotaUsage {
            total_bytes,
            used_bytes: Some(used),
            free_bytes,
            drive_used_bytes,
            trash_bytes,
            is_shared_drive: false,
        })
    }

    // The caller may also be checking a trash receipt, so return trashed
    // metadata here. The live listing below explicitly rejects it.
    pub(super) fn get(&self, id: &str) -> Result<Item> {
        ensure!(valid_id(id), "invalid Google Drive file ID");
        let route = format!("/drive/v3/files/{id}");
        let response = self.send_with_retry(RetryPolicy::Read, || {
            Ok(self
                .request(Method::GET, &route)?
                .query(&[("supportsAllDrives", "true"), ("fields", FIELDS)]))
        })?;
        Self::read_item_metadata(id, response)
    }

    /// Like `get`, with `None` for a file that no longer exists.
    pub(super) fn find(&self, id: &str) -> Result<Option<Item>> {
        ensure!(valid_id(id), "invalid Google Drive file ID");
        let route = format!("/drive/v3/files/{id}");
        self.send_optional_read(|| {
            Ok(self
                .request(Method::GET, &route)?
                .query(&[("supportsAllDrives", "true"), ("fields", FIELDS)]))
        })?
        .map(|response| Self::read_item_metadata(id, response))
        .transpose()
    }

    fn read_item_metadata(id: &str, response: Response) -> Result<Item> {
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .filter(|tag| {
                tag.len() >= 2
                    && tag.len() <= 512
                    && tag.starts_with('"')
                    && tag.ends_with('"')
                    && tag.bytes().all(|b| b.is_ascii_graphic())
                    && !tag[1..tag.len() - 1].contains('"')
            })
            .map(str::to_owned);
        let mut item: Item = json(response)?;
        validate_metadata(&item)?;
        ensure!(
            id == "root" || item.id == id,
            "Google Drive file ID changed"
        );
        item.etag = etag;
        Ok(item)
    }

    /// Returns `Ok(false)` only when Google Drive explicitly returns HTTP 404.
    pub(super) fn exists_id(&self, id: &str) -> Result<bool> {
        ensure!(valid_id(id) && id != "root", "invalid Google Drive file ID");
        let route = format!("/drive/v3/files/{id}");
        let Some(response) = self.send_optional_read(|| {
            Ok(self
                .request(Method::GET, &route)?
                .query(&[("supportsAllDrives", "true"), ("fields", "id")]))
        })?
        else {
            return Ok(false);
        };
        #[derive(Deserialize)]
        struct IdOnly {
            id: String,
        }
        let observed: IdOnly = json(response)?;
        ensure!(observed.id == id, "Google Drive file ID changed");
        Ok(true)
    }

    pub(super) fn children(&self, scope: &Scope, parent: &str) -> Result<Vec<Item>> {
        ensure!(valid_id(parent), "invalid Google Drive parent ID");
        let q = format!(
            "'{}' in parents and trashed = false",
            escape_query_literal(parent)?
        );
        let fields = format!("nextPageToken,incompleteSearch,files({FIELDS})");
        let mut page_token: Option<String> = None;
        let mut tokens = HashSet::new();
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        let mut children = Vec::new();
        for _ in 0..MAX_LIST_PAGES {
            let response = self.send_with_retry(RetryPolicy::Read, || {
                let mut request = self.request(Method::GET, "/drive/v3/files")?.query(&[
                    ("q", q.as_str()),
                    ("fields", fields.as_str()),
                    ("pageSize", "1000"),
                    ("spaces", "drive"),
                    ("supportsAllDrives", "true"),
                    ("includeItemsFromAllDrives", "true"),
                ]);
                request = match scope.drive_id.as_deref() {
                    Some(id) => request.query(&[("corpora", "drive"), ("driveId", id)]),
                    None => request.query(&[("corpora", "user")]),
                };
                if let Some(token) = &page_token {
                    request = request.query(&[("pageToken", token)]);
                }
                Ok(request)
            })?;
            let page: Page = json(response)?;
            ensure!(!page.incomplete_search, "incomplete Google Drive listing");
            for item in page.files {
                validate_metadata(&item)?;
                ensure!(
                    !item.trashed
                        && item.drive_id == scope.drive_id
                        && item.parents.len() == 1
                        && item.parents[0] == parent
                        && item.id != parent,
                    "Google Drive child outside the selected folder"
                );
                ensure!(
                    !item.name.contains('/') && cloudsync_base::model::valid_path(&item.name),
                    "Google Drive name cannot be represented locally"
                );
                ensure!(
                    ids.insert(item.id.clone()) && names.insert(item.name.to_lowercase()),
                    "ambiguous Google Drive listing: duplicate ID or name"
                );
                children.push(item);
            }
            // Drive may return a partial or empty intermediate page.
            let Some(token) = page.next_page_token else {
                return Ok(children);
            };
            ensure!(
                !token.is_empty()
                    && token.len() <= 4096
                    && token.bytes().all(|b| b.is_ascii_graphic())
                    && tokens.insert(token.clone()),
                "invalid or repeated Google Drive page token"
            );
            page_token = Some(token);
        }
        bail!("Google Drive listing page limit exceeded")
    }

    pub(super) fn child(&self, scope: &Scope, parent: &str, name: &str) -> Result<Option<Item>> {
        let folded = name.to_lowercase();
        Ok(self
            .children(scope, parent)?
            .into_iter()
            .find(|item| item.name.to_lowercase() == folded))
    }

    pub(super) fn list_tree(&self, scope: &Scope) -> Result<Tree> {
        let root = self.get(&scope.root_id)?;
        ensure!(
            root.folder() && !root.trashed && root.drive_id == scope.drive_id,
            "Google Drive root is unavailable or belongs to a different drive"
        );
        let mut ids = HashSet::from([root.id.clone()]);
        let mut pending = vec![(String::new(), root.id, 0usize)];
        let mut tree = Tree::new();
        while let Some((prefix, parent, depth)) = pending.pop() {
            ensure!(
                depth <= MAX_TREE_DEPTH,
                "Google Drive folder depth limit exceeded"
            );
            for item in self.children(scope, &parent)? {
                ensure!(
                    ids.insert(item.id.clone()),
                    "cycle or repeated ID in Google Drive tree"
                );
                let path = format!("{prefix}{}", item.name);
                ensure!(cloudsync_base::model::valid_path(&path), "invalid Google Drive path");
                if item.folder() {
                    pending.push((format!("{path}/"), item.id.clone(), depth + 1));
                }
                // Keep shortcuts and Docs in the namespace to prevent uploads
                // to their paths. Never follow their targets.
                tree.insert(path, item);
            }
        }
        Ok(tree)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_objects_can_lack_checksums_but_blobs_cannot() {
        let mut item: Item = serde_json::from_value(serde_json::json!({
            "id":"id", "name":"a", "version":"1", "trashed":false,
            "mimeType":"application/vnd.google-apps.shortcut"
        }))
        .unwrap();
        assert!(validate_metadata(&item).is_ok());
        item.mime_type = "text/plain".into();
        assert!(validate_metadata(&item).is_err());
        item.size = Some("0".into());
        item.md5_checksum = Some("0".repeat(32));
        assert!(validate_metadata(&item).is_ok());
        item.sha256_checksum = Some("X".repeat(64));
        assert!(validate_metadata(&item).is_err());
        item.sha256_checksum = None;
        item.version = "-1".into();
        assert!(validate_metadata(&item).is_err());
        item.version = "1".into();
        item.modified_time = Some("2026-01-02T03:04:05.678Z".into());
        assert!(validate_metadata(&item).is_ok());
        item.modified_time = Some("not-a-timestamp".into());
        assert!(validate_metadata(&item).is_err());
    }

    #[test]
    fn missing_page_data_is_not_empty() {
        assert!(serde_json::from_str::<Page>(r#"{"incompleteSearch":false}"#).is_err());
        assert!(serde_json::from_str::<Page>(r#"{"files":[]}"#).is_err());
    }

    #[test]
    fn escape_query_literal_escapes_quotes_backslashes_and_rejects_controls() {
        assert_eq!(escape_query_literal("plain-id_1").unwrap(), "plain-id_1");
        assert_eq!(
            escape_query_literal(r"o'reilly\path\'x").unwrap(),
            r"o\'reilly\\path\\\'x"
        );
        assert!(escape_query_literal("bad\nid").is_err());
        assert!(escape_query_literal("bad\0id").is_err());
    }

    #[test]
    fn rejects_header_injection_mime_type_and_noncanonical_size() {
        let mut item: Item = serde_json::from_value(serde_json::json!({
            "id":"id", "name":"a", "version":"1", "trashed":false,
            "mimeType":"text/plain\r\nX-Inject: 1", "size":"0",
            "md5Checksum":"0".repeat(32)
        }))
        .unwrap();
        assert!(validate_metadata(&item).is_err());
        item.mime_type = "text/plain".into();
        item.size = Some("01".into());
        assert!(validate_metadata(&item).is_err());
        item.size = Some("1".into());
        assert!(validate_metadata(&item).is_ok());
    }
}
