//! Read-only account/tree inspection and a consent-bounded connection test.
//! These functions back `cloudsync wps-inspect` and `storage-test` for the WPS
//! setup wizard. Inspection never refreshes or rotates the session so a cookie
//! entered in the wizard remains usable when the saved configuration starts.

use super::client::{parse_folders, WpsClient, WpsFile};
use crate::config::WpsConfig;
use crate::model;
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;

fn safe_label(name: &str, id: i64) -> String {
    let mut out: String = name
        .trim()
        .chars()
        .map(|c| if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') { '_' } else { c })
        .collect();
    out = out.trim().trim_end_matches('.').trim().to_owned();
    if out.is_empty() {
        out = format!("WPS item {id}");
    }
    if out.len() > 170 {
        let mut end = 170;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

fn client_for<C: WpsConfig + ?Sized>(config: &C) -> Result<WpsClient> {
    WpsClient::from_config(config, None)
}

/// Return account identity and a bounded folder tree for the setup wizard.
/// `folders` is flat and pre-order; every entry is a selectable folder.
///
/// `max_depth` is relative to the spaces: `1` lists only spaces and their
/// direct children (the shallow root used by the lazy setup wizard), while `8`
/// eagerly walks the whole bounded tree. The setup wizard now calls this with
/// `max_depth = 1` and expands folders with [`inspect_children`] on demand.
pub fn inspect<C: WpsConfig + ?Sized>(config: &C, max_depth: usize, max_nodes: usize) -> Result<Value> {
    ensure!(config.backend() == "wps", "wps-inspect requires backend 'wps'");
    ensure!((1..=32).contains(&max_depth), "max-depth must be between 1 and 32");
    ensure!((1..=10_000).contains(&max_nodes), "max-nodes must be between 1 and 10000");
    let client = client_for(config)?;
    let info = client.login_info().context("verify WPS sign-in")?;
    let spaces = client.list_spaces().context("list WPS spaces")?;
    let mut folders: Vec<Value> = Vec::new();
    let mut space_rows: Vec<Value> = Vec::new();
    let mut truncated = false;
    for space in &spaces {
        let display = safe_label(&space.name, space.group_id);
        space_rows.push(json!({
            "kind": space.kind,
            "group_id": space.group_id,
            "group_id_decimal": space.group_id.to_string(),
            "company_id": space.company_id,
            "company_id_decimal": space.company_id.to_string(),
            "name": space.name,
        }));
        if folders.len() >= max_nodes {
            truncated = true;
            break;
        }
        folders.push(json!({
            "kind": "space",
            "root_kind": space.kind,
            "group_id": space.group_id,
            "group_id_decimal": space.group_id.to_string(),
            "file_id": 0,
            "file_id_decimal": "0",
            "parent_id": 0,
            "parent_id_decimal": "0",
            "depth": 0,
            "name": display,
            "path": display,
        }));
        let mut stack: Vec<(i64, String, usize)> = vec![(0, display, 0)];
        while let Some((parent_id, parent_path, depth)) = stack.pop() {
            if depth >= max_depth {
                continue;
            }
            let mut children = client.list_children(space.group_id, parent_id).with_context(|| format!("list WPS folder {} under {}", parent_id, space.name))?;
            children.sort_by(|a, b| a.fname.to_lowercase().cmp(&b.fname.to_lowercase()).then(a.id.cmp(&b.id)));
            let mut child_folders = Vec::new();
            for child in children.into_iter().filter(|f| f.is_folder()) {
                let label = safe_label(&child.fname, child.id);
                let path = format!("{parent_path}/{label}");
                child_folders.push((child.id, path.clone(), depth + 1));
                if folders.len() >= max_nodes {
                    truncated = true;
                    break;
                }
                folders.push(json!({
                    "kind": "folder",
                    "root_kind": space.kind,
                    "group_id": space.group_id,
                    "group_id_decimal": space.group_id.to_string(),
                    "file_id": child.id,
                    "file_id_decimal": child.id.to_string(),
                    "parent_id": parent_id,
                    "parent_id_decimal": parent_id.to_string(),
                    "depth": depth + 1,
                    "name": child.fname,
                    "path": path,
                }));
            }
            if truncated {
                break;
            }
            // Reverse push so the pre-order traversal follows the sorted order.
            for item in child_folders.into_iter().rev() {
                stack.push(item);
            }
        }
        if truncated {
            break;
        }
    }
    Ok(json!({
        "version": 1,
        "account": {
            "userid": info.userid,
            "userid_decimal": info.userid.to_string(),
            "companyid": info.companyid,
            "companyid_decimal": info.companyid.to_string(),
            "is_company_account": info.is_company_account,
            "is_plus": info.is_plus,
            "loginmode": info.loginmode,
        },
        "spaces": space_rows,
        "folders": folders,
        "truncated": truncated,
    }))
}

fn account_json(info: &crate::client::LoginInfo) -> Value {
    json!({
        "userid": info.userid,
        "userid_decimal": info.userid.to_string(),
        "companyid": info.companyid,
        "companyid_decimal": info.companyid.to_string(),
        "is_company_account": info.is_company_account,
        "is_plus": info.is_plus,
        "loginmode": info.loginmode,
    })
}

fn space_rows(spaces: &[crate::client::WpsSpace]) -> Vec<Value> {
    spaces
        .iter()
        .map(|space| {
            json!({
                "kind": space.kind,
                "group_id": space.group_id,
                "group_id_decimal": space.group_id.to_string(),
                "company_id": space.company_id,
                "company_id_decimal": space.company_id.to_string(),
                "name": space.name,
            })
        })
        .collect()
}

/// Return only the child folders below one WPS parent, for lazy expansion in
/// the setup wizard. This never walks unrelated spaces or ancestors: each
/// visited parent is listed with `WpsClient::list_children`, starting at
/// `parent_id` under `group_id`.
///
/// The JSON keeps the same shape as [`inspect`] (`version`, `account`,
/// `spaces`, `folders`, `truncated`) so the UI can share one parser. `folders`
/// holds only the requested parent's descendants; `depth` is relative to the
/// parent (direct children are depth 1) and `path` is prefixed with
/// `parent_path`. Labels use the same [`safe_label`] rules as [`inspect`].
///
/// `max_depth = 1` performs a single `list_children` call and returns the
/// direct children only; larger values walk the parent's subtree breadth-
/// first up to `max_depth` levels and stop once `max_nodes` folders were
/// collected (`truncated = true`). `parent_id == 0` denotes the space root;
/// `parent_path` may be empty for that root, in which case the sanitized space
/// name is used.
pub fn inspect_children<C: WpsConfig + ?Sized>(
    config: &C,
    group_id: i64,
    parent_id: i64,
    parent_path: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Value> {
    ensure!(config.backend() == "wps", "wps-inspect requires backend 'wps'");
    ensure!((1..=32).contains(&max_depth), "max-depth must be between 1 and 32");
    ensure!((1..=10_000).contains(&max_nodes), "max-nodes must be between 1 and 10000");
    ensure!(group_id > 0, "parent-group must be a positive WPS group id");
    ensure!(parent_id >= 0, "parent-id must be zero or a positive WPS file id");
    let client = client_for(config)?;
    let info = client.login_info().context("verify WPS sign-in")?;
    let spaces = client.list_spaces().context("list WPS spaces")?;
    let space = spaces
        .iter()
        .find(|space| space.group_id == group_id)
        .with_context(|| format!("WPS group {group_id} is not accessible with this sign-in"))?;
    // Re-sanitize the display path segment by segment so a caller can never
    // inject separators or control characters through --parent-path. Empty
    // segments are dropped; a missing path falls back to the space name for
    // the root or a stable placeholder for a nested parent.
    let mut base = parent_path
        .split('/')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| safe_label(part, group_id))
        .collect::<Vec<_>>()
        .join("/");
    if base.is_empty() {
        base = if parent_id == 0 { safe_label(&space.name, space.group_id) } else { format!("WPS item {parent_id}") };
    }
    let mut folders: Vec<Value> = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<(i64, String, usize)> = vec![(parent_id, base, 0)];
    while let Some((current_parent, current_path, depth)) = stack.pop() {
        if depth >= max_depth {
            continue;
        }
        let mut children = client
            .list_children(group_id, current_parent)
            .with_context(|| format!("list WPS child folders of {group_id}/{current_parent}"))?;
        children.sort_by(|a, b| a.fname.to_lowercase().cmp(&b.fname.to_lowercase()).then(a.id.cmp(&b.id)));
        let mut next: Vec<(i64, String, usize)> = Vec::new();
        for child in children.into_iter().filter(|file| file.is_folder()) {
            if folders.len() >= max_nodes {
                truncated = true;
                break;
            }
            let label = safe_label(&child.fname, child.id);
            let path = format!("{current_path}/{label}");
            next.push((child.id, path.clone(), depth + 1));
            folders.push(json!({
                "kind": "folder",
                "root_kind": space.kind,
                "group_id": group_id,
                "group_id_decimal": group_id.to_string(),
                "file_id": child.id,
                "file_id_decimal": child.id.to_string(),
                "parent_id": current_parent,
                "parent_id_decimal": current_parent.to_string(),
                "depth": depth + 1,
                "name": child.fname,
                "path": path,
            }));
        }
        if truncated {
            break;
        }
        // Reverse push so the pre-order walk keeps the sorted child order.
        for item in next.into_iter().rev() {
            stack.push(item);
        }
    }
    Ok(json!({
        "version": 1,
        "account": account_json(&info),
        "spaces": space_rows(&spaces),
        "folders": folders,
        "truncated": truncated,
    }))
}

fn choose_write_target<C: WpsConfig + ?Sized>(client: &WpsClient, config: &C) -> Result<(i64, i64, String)> {
    let spaces = client.list_spaces()?;
    let scope = config.option("scope").unwrap_or("drive");
    if scope == "folders" {
        let selections = parse_folders(config.option("folders").unwrap_or(""))?;
        let (group_id, file_id) = selections.first().copied().context("no selected WPS folder")?;
        if file_id == 0 {
            let space = spaces.iter().find(|s| s.group_id == group_id).with_context(|| format!("WPS group {group_id} is not accessible"))?;
            return Ok((space.group_id, 0, space.name.clone()));
        }
        let folder = client.resolve_folder(group_id, file_id)?;
        return Ok((folder.group_id, file_id, folder.name));
    }
    // Prefer an ordinary team space over special private spaces (for example
    // Auto Backup), which may have restricted upload semantics.
    let space = spaces.iter().find(|s| s.kind == "team").or_else(|| spaces.first()).context("no WPS space is available for a write test")?;
    Ok((space.group_id, 0, space.name.clone()))
}

fn find_child(client: &WpsClient, group_id: i64, parent_id: i64, name: &str) -> Result<Option<WpsFile>> {
    for attempt in 0..12 {
        let found = client.list_children(group_id, parent_id)?.into_iter().find(|f| f.fname == name);
        if found.is_some() {
            return Ok(found);
        }
        if attempt < 11 {
            std::thread::sleep(Duration::from_millis(250 * (attempt as u64 + 1).min(4)));
        }
    }
    Ok(None)
}

/// Verify sign-in and listing. With `write`, upload and read back one uniquely
/// named temporary file, then delete it. A cleanup failure is reported explicitly
/// with the temporary item name; it is never silently treated as success.
pub fn connection_test<C: WpsConfig + ?Sized>(config: &C, write: bool) -> Result<()> {
    let client = client_for(config)?;
    let _info = client.login_info().context("verify WPS sign-in")?;
    let spaces = client.list_spaces().context("list WPS spaces")?;
    ensure!(!spaces.is_empty(), "WPS account returned no accessible spaces");
    let (group_id, parent_id, scope_name) = if write { choose_write_target(&client, config)? } else { (spaces[0].group_id, 0, spaces[0].name.clone()) };
    let before = client.list_children(group_id, parent_id).with_context(|| format!("list WPS folder in {scope_name}"))?;
    if !write {
        println!("Storage connection test passed (read-only WPS listing, {} items in {scope_name})", before.len());
        return Ok(());
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    let name = format!("cloudsync-connection-test-{}.txt", &id[..16]);
    let payload = b"CloudSync WPS storage connection test\n";
    client.upload_bytes(group_id, parent_id, &name, payload).with_context(|| format!("upload WPS test object {name} in {scope_name}"))?;
    let uploaded = match find_child(&client, group_id, parent_id, &name) {
        Ok(Some(file)) => file,
        Ok(None) => bail!("WPS upload test committed but {name} was not listed"),
        Err(error) => return Err(error).with_context(|| format!("resolve WPS test object {name}")),
    };
    let directory = tempfile::tempdir()?;
    let verify = (|| -> Result<()> {
        let download = client.download_to(group_id, uploaded.id, directory.path()).with_context(|| format!("download WPS test object {name}"))?;
        ensure!(download.size == payload.len() as u64 && download.hash == model::digest(payload), "WPS test object read-back differs from uploaded content");
        Ok(())
    })();
    let cleanup = client.delete_node(group_id, uploaded.id).with_context(|| format!("delete WPS test object {name} (id {}) from {scope_name}", uploaded.id));
    verify?;
    if let Err(error) = cleanup {
        return Err(anyhow!(
            "{error:#}; cleanup may be incomplete—the temporary item {name} (id {}) could remain in WPS",
            uploaded.id
        ));
    }
    // Verify cleanup by listing; an async delete may need a short settle.
    let mut still_listed = true;
    for _ in 0..8 {
        still_listed = client.list_children(group_id, parent_id)?.iter().any(|f| f.id == uploaded.id || f.fname == name);
        if !still_listed {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    ensure!(!still_listed, "WPS test object {name} (id {}) still appears after deletion; cleanup is incomplete", uploaded.id);
    println!("Storage connection test passed (WPS sign-in, listing, upload, read-back, deletion in {scope_name})");
    Ok(())
}
