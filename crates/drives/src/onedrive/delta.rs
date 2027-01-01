//! Graph returns changes to drive items, not a list of path operations.
//! A parent rename may be the only event for an entire subtree.
use super::{http, parse_item, segment, validate_name, Drive, Item};
use anyhow::{bail, ensure, Context, Result};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_DELTA_PAGES: usize = 200_000;

/// Only the chosen subtree is persisted. The cursor and item table form a unit.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Snapshot {
    pub(super) cursor: String,
    pub(super) items: BTreeMap<String, Item>,
    // Physical Graph names remain in items. Store only confirmed aliases.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) logical_names: BTreeMap<String,String>,
    #[serde(default)]
    pub(super) resync_upload: bool,
    /// Baseline paths deleted remotely while `delete_local == false` and
    /// retained without resurrecting them back to OneDrive.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) retained_remote_missing: BTreeSet<String>,
    // Delta inventory advances while a review is pending. Keep the last
    // paired cloud version separate so the next scan cannot mistake an
    // unaccepted remote edit for the baseline and upload over it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) review_base: BTreeMap<String, Item>,
}

impl Snapshot {
    pub(super) fn map_file_names(&mut self, prior:Option<&Snapshot>)->Result<()> {
        for item in self.items.values().filter(|v| !v.folder) {
            let previous = prior.and_then(|old| old.items.get(&item.id)
                .filter(|p| !p.folder && p.name==item.name)
                .map(|p|old.logical_names.get(&p.id).unwrap_or(&p.name).as_str()));
            let logical=cloudsync_base::extension_rules::project_leaf(&item.name,false,previous)?;
            if logical!=item.name { self.logical_names.insert(item.id.clone(),logical.to_owned()); }
        }
        Ok(())
    }

    pub(super) fn paths(&self, root_id: &str) -> Result<BTreeMap<String, Item>> {
        let mut children: HashMap<&str, Vec<&Item>> = HashMap::new();
        for (id, item) in &self.items {
            ensure!(
                !id.is_empty() && id == &item.id && id != root_id,
                "invalid OneDrive index identity"
            );
            validate_name(&item.name)?;
            children.entry(&item.parent_id).or_default().push(item);
        }
        let mut paths = BTreeMap::new();
        let mut stack = vec![(root_id, String::new())];
        while let Some((id, prefix)) = stack.pop() {
            let mut names = HashSet::new();
            for child in children.remove(id).into_iter().flatten() {
                let name=self.logical_names.get(&child.id).unwrap_or(&child.name);
                validate_name(name)?;
                ensure!(cloudsync_base::extension_rules::bound_leaf(name,&child.name,child.folder),
                    "invalid OneDrive filename binding");
                ensure!(
                    names.insert(name.to_lowercase()),
                    "OneDrive name collision"
                );
                let path = format!("{prefix}{name}");
                if child.folder {
                    stack.push((&child.id, format!("{path}/")));
                }
                paths.insert(path, child.clone());
            }
        }
        ensure!(
            paths.len() == self.items.len(),
            "disconnected or cyclic OneDrive tree"
        );
        Ok(paths)
    }
}

#[derive(Deserialize)]
struct Page {
    value: Vec<Value>,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
    #[serde(rename = "@odata.deltaLink")]
    delta: Option<String>,
}

#[derive(Default)]
struct Changes(HashMap<String, Value>);

impl Changes {
    fn add(&mut self, records: Vec<Value>) -> Result<()> {
        for mut record in records {
            // Keep only synchronization metadata while accumulating pages.
            // In particular discard share links, temporary download URLs and
            // user details, even for records outside the selected subtree.
            if let Some(object) = record.as_object_mut() {
                object.retain(|key, _| {
                    matches!(
                        key.as_str(),
                        "id" | "parentReference"
                            | "deleted"
                            | "root"
                            | "folder"
                            | "file"
                            | "fileSystemInfo"
                            | "package"
                            | "remoteItem"
                            | "name"
                            | "eTag"
                            | "cTag"
                            | "size"
                            | "lastModifiedDateTime"
                    )
                });
            }
            let id = record["id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .context("missing OneDrive delta item ID")?;
            self.0.insert(id.to_owned(), record);
        }
        Ok(())
    }

    /// A folder entering the scope may carry descendants which did not
    /// change. None asks the caller to enumerate the entire drive again.
    fn project(
        mut self,
        previous: Option<&Snapshot>,
        drive_id: &str,
        drive_root: &str,
        root: &str,
    ) -> Result<Option<BTreeMap<String, Item>>> {
        #[derive(Clone, Copy, PartialEq)]
        enum Scope {
            Inside,
            Outside,
            Unknown,
            Visiting,
        }
        let mut scopes = HashMap::new();
        let mut parents = HashMap::new();
        scopes.insert(drive_root, Scope::Outside);
        scopes.insert(root, Scope::Inside);
        if let Some(old) = previous {
            for (id, item) in &old.items {
                parents.insert(id.as_str(), item.parent_id.as_str());
            }
        } else {
            ensure!(
                root == drive_root || self.0.contains_key(root),
                "OneDrive sync folder missing from delta enumeration"
            );
        }
        for (id, record) in &self.0 {
            let id = id.as_str();
            if !record["deleted"].is_null() {
                ensure!(record["deleted"].is_object(), "invalid OneDrive tombstone");
                ensure!(
                    id != drive_root && id != root,
                    "OneDrive sync root was deleted"
                );
                parents.remove(id);
                scopes.insert(id, Scope::Outside);
                continue;
            }
            if id == drive_root || id == root {
                ensure!(
                    record["folder"].is_object()
                        && record["remoteItem"].is_null()
                        && record["package"].is_null()
                        && record["file"].is_null(),
                    "OneDrive sync root is not a folder"
                );
                continue;
            }
            let parent = &record["parentReference"];
            if let Some(drive) = parent["driveId"].as_str() {
                ensure!(drive == drive_id, "unexpected OneDrive delta drive ID");
            }
            let parent_id = parent["id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .context("missing OneDrive delta parent")?;
            parents.insert(id, parent_id);
        }

        // Resolve the final ancestry iteratively. Unchanged children of a
        // tombstoned folder disappear, but a child moved out survives.
        let mut chain = Vec::new();
        for &id in parents.keys() {
            let mut current = id;
            let scope = loop {
                match scopes.get(current).copied() {
                    Some(Scope::Visiting) => bail!("cyclic OneDrive parent relationship"),
                    Some(scope) => break scope,
                    None => {
                        let Some(&parent) = parents.get(current) else {
                            ensure!(
                                previous.is_some() && root != drive_root,
                                "incomplete OneDrive delta hierarchy"
                            );
                            break Scope::Unknown;
                        };
                        scopes.insert(current, Scope::Visiting);
                        chain.push(current);
                        current = parent;
                    }
                }
            };
            for item in chain.drain(..) {
                scopes.insert(item, scope);
            }
        }
        let mut selected = Vec::new();
        for &id in parents.keys() {
            let known = previous.and_then(|old| old.items.get(id)).is_some();
            match scopes[id] {
                Scope::Inside => {
                    if previous.is_some() && root != drive_root && !known {
                        let folder = &self.0[id]["folder"];
                        if folder.is_object() && folder["childCount"].as_u64() != Some(0) {
                            return Ok(None);
                        }
                    }
                    selected.push(id.to_owned());
                }
                // A move to an unseen parent needs confirmation before we
                // can interpret it as a removal from the selected subtree.
                Scope::Unknown if known => return Ok(None),
                _ => {}
            }
        }
        let mut items = BTreeMap::new();
        for id in selected {
            let item = match self.0.remove(&id) {
                Some(record) => parse_item(record)?,
                None => previous
                    .and_then(|old| old.items.get(&id))
                    .cloned()
                    .context("missing OneDrive delta item")?,
            };
            items.insert(id, item);
        }
        Ok(Some(items))
    }
}

fn is_apply_differences(body: &Value) -> bool {
    let mut current = &body["error"];
    while current.is_object() {
        if current["code"] == "resyncChangesApplyDifferences" {
            return true;
        }
        current = &current["innerError"];
    }
    false
}

impl Drive {
    pub(super) fn delta(&self, mut previous: Option<&Snapshot>) -> Result<Snapshot> {
        let mut resync_upload = previous.is_some_and(|old| old.resync_upload);
        'enumerate: loop {
            let mut link = if let Some(old) = previous {
                self.http.validate_link(&old.cursor)?;
                old.cursor.clone()
            } else {
                format!("/drives/{}/root/delta", segment(&self.drive_id))
            };
            let mut seen = HashSet::new();
            let mut changes = Changes::default();
            let cursor = loop {
                ensure!(
                    seen.len() < MAX_DELTA_PAGES && seen.insert(link.clone()),
                    "repeated or excessive OneDrive delta pages"
                );
                let response = self.http.request(Method::GET, &link, |r| r)?;
                let status = response.status();
                if status == StatusCode::GONE && previous.is_some() {
                    // Discard all partial changes. A fresh root listing does
                    // not need to trust a Location supplied in an error.
                    // Only an explicit ApplyDifferences response authorizes
                    // normal baseline comparisons after cursor expiration.
                    resync_upload |= !http::read_json_bounded::<Value>(
                        response,
                        http::MAX_META_JSON,
                        "invalid OneDrive delta error response",
                    )
                    .is_ok_and(|body| is_apply_differences(&body));
                    previous = None;
                    continue 'enumerate;
                }
                ensure!(status == StatusCode::OK, "OneDrive delta failed ({status})");
                let page: Page = http::read_json_bounded(
                    response,
                    http::MAX_PAGE_JSON,
                    "invalid OneDrive delta response",
                )?;
                changes.add(page.value)?;
                match (page.next, page.delta) {
                    (Some(next), None) => {
                        self.http.validate_link(&next)?;
                        link = next;
                    }
                    (None, Some(cursor)) => {
                        self.http.validate_link(&cursor)?;
                        break cursor;
                    }
                    _ => bail!("expected one OneDrive delta continuation"),
                }
            };
            if let Some(items) =
                changes.project(previous, &self.drive_id, &self.drive_root_id, &self.root_id)?
            {
                return Ok(Snapshot {
                    cursor,
                    items,
                    resync_upload,
                    retained_remote_missing: BTreeSet::new(),
                    review_base: BTreeMap::new(),
                    logical_names: BTreeMap::new(),
                });
            }
            ensure!(previous.is_some(), "incomplete OneDrive enumeration");
            previous = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn folder(id: &str, parent: &str, name: &str) -> Value {
        json!({"id":id, "parentReference":{"id":parent, "driveId":"drive"},
            "folder":{}, "name":name, "size":0, "eTag":"\"folder-1\""})
    }

    fn file(id: &str, parent: &str, name: &str) -> Value {
        json!({"id":id, "parentReference":{"id":parent, "driveId":"drive"},
            "file":{}, "name":name, "size":7, "eTag":"\"file-1\""})
    }

    fn build(records: Vec<Value>, old: Option<&Snapshot>, root: &str) -> Result<Snapshot> {
        let mut changes = Changes::default();
        changes.add(records)?;
        Ok(Snapshot {
            cursor: "cursor".to_owned(),
            items: changes
                .project(old, "drive", "root", root)?
                .context("needs full listing")?,
            resync_upload: false,
            retained_remote_missing: BTreeSet::new(),
                    review_base: BTreeMap::new(),
                    logical_names: BTreeMap::new(),
        })
    }

    #[test]
    fn rename_keeps_unreported_descendants_and_last_record_wins() -> Result<()> {
        let previous = build(
            vec![
                file("child", "dir", "child.txt"),
                folder("dir", "root", "old"),
            ],
            None,
            "root",
        )?;
        let mut changes = Changes::default();
        changes.add(vec![json!({"id":"dir","deleted":{}})])?;
        changes.add(vec![folder("dir", "root", "new")])?;
        let mut snapshot = previous.clone();
        snapshot.items = changes
            .project(Some(&previous), "drive", "root", "root")?
            .unwrap();
        assert_eq!(snapshot.paths("root")?["new/child.txt"].id, "child");
        assert_eq!(previous.paths("root")?["old/child.txt"].id, "child");
        Ok(())
    }

    #[test]
    fn deleting_folder_preserves_child_moved_out_in_same_delta() -> Result<()> {
        let previous = build(
            vec![
                folder("dir", "root", "old"),
                file("saved", "dir", "saved"),
                file("gone", "dir", "gone"),
            ],
            None,
            "root",
        )?;
        let snapshot = build(
            vec![
                json!({"id":"dir","deleted":{"state":"deleted"}}),
                file("saved", "root", "new"),
            ],
            Some(&previous),
            "root",
        )?;
        assert_eq!(snapshot.items.len(), 1);
        assert_eq!(snapshot.paths("root")?["new"].id, "saved");
        Ok(())
    }

    #[test]
    fn subfolder_keeps_only_selected_tree_and_refetches_moved_in_folder() -> Result<()> {
        let previous = build(
            vec![
                json!({"id":"external", "parentReference":{"id":"root"}, "remoteItem":{}}),
                folder("dir", "root", "scope"),
                file("child", "dir", "inside"),
            ],
            None,
            "dir",
        )?;
        assert_eq!(previous.items.len(), 1);
        assert_eq!(previous.paths("dir")?["inside"].id, "child");
        let mut changes = Changes::default();
        changes.add(vec![folder("externalFolder", "dir", "new")])?;
        assert!(changes
            .project(Some(&previous), "drive", "root", "dir")?
            .is_none());
        let moved = build(
            vec![file("child", "root", "outside")],
            Some(&previous),
            "dir",
        )?;
        assert!(moved.items.is_empty());
        assert!(build(
            vec![json!({"id":"dir","deleted":{}})],
            Some(&previous),
            "dir"
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn reject_ambiguous_or_broken_hierarchy() -> Result<()> {
        assert!(build(vec![file("x", "absent", "a")], None, "root").is_err());
        assert!(build(
            vec![folder("x", "y", "a"), folder("y", "x", "b")],
            None,
            "root"
        )
        .is_err());
        let collisions = build(
            vec![file("x", "root", "Name"), file("y", "root", "name")],
            None,
            "root",
        )?;
        assert!(collisions.paths("root").is_err());
        let wrong_parent = build(
            vec![file("x", "root", "a"), file("y", "x", "b")],
            None,
            "root",
        )?;
        assert!(wrong_parent.paths("root").is_err());
        Ok(())
    }

    #[test]
    fn resync_error_recognizes_flat_and_nested_graph_codes() {
        assert!(is_apply_differences(&json!({
            "error": {"code": "resyncChangesApplyDifferences"}
        })));
        assert!(is_apply_differences(&json!({
            "error": {
                "code": "resyncRequired",
                "innerError": {"code": "resyncChangesApplyDifferences"}
            }
        })));
        assert!(!is_apply_differences(&json!({
            "error": {
                "code": "resyncRequired",
                "innerError": {"code": "resyncChangesUploadDifferences"}
            }
        })));
        assert!(!is_apply_differences(&json!({
            "error": {"code": "resyncTokenInvalid"}
        })));
    }
}
