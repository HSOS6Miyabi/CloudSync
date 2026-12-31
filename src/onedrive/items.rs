//! Address every child relative to its observed parent. Never interpret a
//! relative key as a path from the drive root or follow shortcuts as folders.
use super::{http, parse_item, segment, validate_name, Drive, Item};
use anyhow::{ensure, Context, Result};
use cloudsync_transfer_io::http::Response;
use reqwest::{header::IF_MATCH, Method, StatusCode};
use serde_json::{json, Value};
use std::collections::HashSet;

const MAX_PAGES: usize = 10_000;

fn metadata_json(response: Response) -> Result<Value> {
    // Neither the URL of a failed continuation nor service-provided content
    // (which may contain temporary download URLs) belongs in diagnostics.
    http::read_json_bounded(
        response,
        http::MAX_META_JSON,
        "Invalid or incomplete OneDrive metadata",
    )
}

fn page_json(response: Response) -> Result<Value> {
    http::read_json_bounded(
        response,
        http::MAX_PAGE_JSON,
        "Invalid or incomplete OneDrive metadata",
    )
}

fn components(path: &str) -> Result<impl Iterator<Item = &str>> {
    // Validate the *whole* path before creating any intermediate directories.
    if !path.is_empty() {
        for part in path.split('/') {
            validate_name(part)?;
        }
    }
    Ok(path.split('/').filter(|s| !s.is_empty()))
}

impl Drive {
    /// Graph may return a sparse mutation receipt. Recover the metadata by
    /// ID. Without a returned eTag the current bytes still need verification.
    pub(super) fn receipt(&self, value: Value) -> Result<(Item, bool)> {
        if value["eTag"].is_string()
            && value["parentReference"]["id"].is_string()
            && value["name"].is_string()
            && (value["folder"].is_object() || value["file"].is_object() && value["size"].is_u64())
        {
            return Ok((parse_item(value)?, false));
        }
        let item = self
            .get(&super::id(&value["id"])?)?
            .context("OneDrive mutation could not be confirmed")?;
        let tag = value["eTag"].as_str();
        ensure!(
            tag.is_none_or(|t| t == item.etag),
            "OneDrive version changed after mutation"
        );
        Ok((item, tag.is_none()))
    }

    fn read_metadata(&self, url: &str) -> Result<Option<Item>> {
        let response = self.http.request(Method::GET, url, |r| r)?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure!(
            status == StatusCode::OK,
            "OneDrive metadata failed ({status})"
        );
        Ok(Some(parse_item(metadata_json(response)?)?))
    }

    pub(super) fn get(&self, id: &str) -> Result<Option<Item>> {
        let item = self.read_metadata(&self.item_url(id))?;
        if let Some(found) = &item {
            ensure!(found.id == id, "OneDrive returned a different item ID");
        }
        Ok(item)
    }

    fn child(&self, parent: &str, name: &str) -> Result<Option<Item>> {
        let url = format!("{}:/{}", self.item_url(parent), segment(name));
        let item = self.read_metadata(&url)?;
        if let Some(found) = &item {
            ensure!(
                found.parent_id == parent && found.id != parent,
                "OneDrive returned a child outside its expected parent"
            );
        }
        Ok(item)
    }

    fn walk(&self, root: &str, path: &str, create: bool) -> Result<Option<Item>> {
        if path.is_empty() {
            return self.get(root);
        }
        let mut current: Option<Item> = None;
        for name in components(path)? {
            let parent = match &current {
                Some(item) => {
                    ensure!(item.folder, "OneDrive path crosses a file");
                    item.id.as_str()
                }
                None => root,
            };
            let child = match self.child(parent, name)? {
                Some(item) => item,
                None if create => self.create_folder(parent, name)?,
                None => return Ok(None),
            };
            // OneDrive is case insensitive. An alias must not silently address
            // another local key during a write or deletion.
            ensure!(
                child.name == name,
                "OneDrive path spelling differs from requested name"
            );
            current = Some(child);
        }
        Ok(current)
    }

    pub(super) fn resolve_root(&self, path: &str) -> Result<Item> {
        let root = self
            .walk(&self.drive_root_id, path, false)?
            .context("OneDrive configured root does not exist")?;
        ensure!(root.folder, "OneDrive root must be a folder");
        Ok(root)
    }

    pub(super) fn lookup(&self, path: &str) -> Result<Option<Item>> {
        self.walk(&self.root_id, path, false)
    }

    pub(super) fn mkdir(&self, path: &str) -> Result<Item> {
        let folder = self
            .walk(&self.root_id, path, true)?
            .context("OneDrive root no longer exists")?;
        ensure!(folder.folder, "OneDrive folder path occupied by a file");
        Ok(folder)
    }

    fn create_folder(&self, parent: &str, name: &str) -> Result<Item> {
        let url = format!("{}/children", self.item_url(parent));
        let body = json!({
            "name": name,
            "folder": {},
            "@microsoft.graph.conflictBehavior": "fail"
        });
        let response = self.http.request(Method::POST, &url, |r| r.json(&body))?;
        let status = response.status();
        ensure!(
            status == StatusCode::CREATED,
            "OneDrive folder creation failed ({status})"
        );
        let (created, _) = self.receipt(metadata_json(response)?)?;
        ensure!(
            created.folder
                && created.parent_id == parent
                && created.id != parent
                && created.name == name,
            "OneDrive did not confirm the requested folder"
        );
        Ok(created)
    }

    pub(super) fn children(&self, parent_id: &str) -> Result<Vec<Item>> {
        let mut url = format!("{}/children", self.item_url(parent_id));
        let mut pages = HashSet::new();
        let mut ids = HashSet::new();
        let mut children = Vec::new();
        loop {
            let response = self.http.request(Method::GET, &url, |r| r)?;
            let status = response.status();
            ensure!(
                status == StatusCode::OK,
                "OneDrive list children failed ({status})"
            );
            let mut page = page_json(response)?;
            let entries = page
                .get_mut("value")
                .and_then(Value::as_array_mut)
                .context("OneDrive children array missing")?;
            for entry in entries.drain(..) {
                let child = parse_item(entry)?;
                ensure!(
                    child.parent_id == parent_id
                        && child.id != parent_id
                        && ids.insert(child.id.clone()),
                    "Inconsistent OneDrive child listing"
                );
                children.push(child);
            }
            let Some(next) = page.get("@odata.nextLink") else {
                return Ok(children);
            };
            let link = next
                .as_str()
                .context("Invalid OneDrive child continuation")?;
            self.http.validate_link(link)?;
            ensure!(
                pages.len() < MAX_PAGES && pages.insert(link.to_owned()),
                "OneDrive child pagination limit or cycle"
            );
            url = link.to_owned();
        }
    }

    fn check_mutation(&self, item: &Item) -> Result<()> {
        ensure!(
            item.id != self.drive_root_id && item.id != self.root_id,
            "Cannot move or delete the OneDrive root"
        );
        ensure!(
            !item.etag.trim().is_empty() && item.etag.trim() != "*",
            "OneDrive mutation requires a concrete eTag"
        );
        Ok(())
    }

    pub(super) fn delete(&self, item: &Item) -> Result<()> {
        self.check_mutation(item)?;
        if item.folder {
            ensure!(
                self.children(&item.id)?.is_empty(),
                "OneDrive folder is not empty"
            );
        }
        // Graph DELETE moves the item to the recycle bin. Do not bypass
        // coauthoring locks or fall back to an unconditional delete.
        let response = self
            .http
            .request(Method::DELETE, &self.item_url(&item.id), |r| {
                r.header(IF_MATCH, &item.etag)
            })?;
        let status = response.status();
        ensure!(
            status == StatusCode::NO_CONTENT,
            "OneDrive delete failed ({status})"
        );
        Ok(())
    }

    pub(super) fn move_item(
        &self,
        item: &Item,
        parent_id: &str,
        name: &str,
    ) -> Result<(Item, bool)> {
        self.check_mutation(item)?;
        validate_name(name)?;
        ensure!(
            parent_id != item.id,
            "Cannot move a OneDrive folder into itself"
        );
        if let Some(target) = self.child(parent_id, name)? {
            // Case-only renames can already resolve to the source.
            ensure!(target.id == item.id, "OneDrive move target already exists");
        }
        let body = json!({
            "parentReference": { "id": parent_id },
            "name": name,
            "@microsoft.graph.conflictBehavior": "fail"
        });
        let response = self
            .http
            .request(Method::PATCH, &self.item_url(&item.id), |r| {
                r.header(IF_MATCH, &item.etag).json(&body)
            })?;
        let status = response.status();
        ensure!(status == StatusCode::OK, "OneDrive move failed ({status})");
        let (moved, verify) = self.receipt(metadata_json(response)?)?;
        ensure!(
            moved.id == item.id
                && moved.parent_id == parent_id
                && moved.name == name
                && moved.folder == item.folder
                && (item.folder || moved.size == item.size),
            "OneDrive did not confirm the requested move"
        );
        Ok((moved, verify))
    }

    /// Update native `fileSystemInfo.lastModifiedDateTime` via conditional PATCH.
    pub(super) fn set_modified(&self, item: &Item, modified_rfc3339: &str) -> Result<(Item, bool)> {
        self.check_mutation(item)?;
        let body = json!({
            "fileSystemInfo": {
                "lastModifiedDateTime": modified_rfc3339
            }
        });
        let response = self
            .http
            .request(Method::PATCH, &self.item_url(&item.id), |r| {
                r.header(IF_MATCH, &item.etag).json(&body)
            })?;
        let status = response.status();
        ensure!(
            status == StatusCode::OK,
            "OneDrive fileSystemInfo update failed ({status})"
        );
        let (updated, verify) = self.receipt(metadata_json(response)?)?;
        ensure!(
            updated.id == item.id
                && updated.parent_id == item.parent_id
                && updated.name == item.name
                && updated.folder == item.folder
                && (item.folder || updated.size == item.size),
            "OneDrive did not confirm the requested timestamp update"
        );
        Ok((updated, verify))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_before_walking_any_component() {
        assert_eq!(components("").unwrap().count(), 0);
        assert_eq!(
            components("dir/文 档").unwrap().collect::<Vec<_>>(),
            ["dir", "文 档"]
        );
        for invalid in ["/a", "a/", "a//b", "a/.", "a/../b", "a/b\\c", "a/b:c"] {
            assert!(components(invalid).is_err(), "{invalid}");
        }
    }
}
