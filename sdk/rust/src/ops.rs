//! Read-only account/tree inspection and a consent-bounded connection test.
//! These functions back `cloudsync wps-inspect` and `storage-test` for the WPS
//! setup wizard. Inspection never refreshes or rotates the session so a cookie
//! entered in the wizard remains usable when the saved configuration starts.

use super::client::{connection_test_upload_fault,parse_folders, CommitMetadataObservation, ConnectionTestUploadObservation, WpsClient, WpsFile};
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

fn selected_write_target(scope:Option<&str>, folders:Option<&str>) -> Result<(i64,i64)> {
    const MESSAGE:&str="WPS write test requires exactly one selected non-root folder";
    ensure!(scope==Some("folders"),MESSAGE);
    let raw=folders.context(MESSAGE)?;
    ensure!(!raw.contains(','),MESSAGE);
    let selections=parse_folders(raw).map_err(|_|anyhow!(MESSAGE))?;
    let &[(group,parent)]=selections.as_slice() else {return Err(anyhow!(MESSAGE));};
    ensure!(parent>0,MESSAGE);
    Ok((group,parent))
}

/// Observe only the selected directory. Never fetch content or renew a session.
pub fn connection_test_status<C: WpsConfig + ?Sized>(config: &C, name: &str) -> Result<&'static str> {
    ensure!(name.strip_prefix("cloudsync-connection-test-").and_then(|x|x.strip_suffix(".txt")).is_some_and(|id|id.len()==16&&id.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))), "Unsupported WPS test name");
    ensure!(config.backend() == "wps" && config.option("scope") == Some("folders"),
        "WPS test status requires selected folders");
    let folders = parse_folders(config.option("folders").unwrap_or(""))
        .map_err(|_| anyhow!("Invalid WPS folder selection"))?;
    let &[(group, parent)] = folders.as_slice() else {
        anyhow::bail!("WPS test status requires one selected folder");
    };
    // A selected space root is valid for this metadata-only lookup, never for implicit writes.
    // Ephemeral mode disables session cache access. No block transfers use the state path.
    let observation = WpsClient::from_config_seed_only_ephemeral(config, std::path::Path::new("."))
        .and_then(|client| client.observe_directory_readonly(group, parent))
        .map_err(|_| anyhow!("WPS test status unknown (directory unverified)"))?;
    let mut matches = observation.files.iter().filter(|file| file.fname == name);
    match (matches.next(), matches.next()) {
        (None, None) => Ok("absent"),
        (Some(file), None) if file.ftype == "file" => Ok("present"),
        _ => Ok("conflict"),
    }
}

fn find_child(client: &WpsClient, group_id: i64, parent_id: i64, name: &str) -> Result<Option<WpsFile>> {
    for attempt in 0..12 {
        let mut matching = client.list_children(group_id, parent_id)?.into_iter().filter(|f| f.fname == name);
        if let Some(found) = matching.next() {
            ensure!(matching.next().is_none(), "WPS temporary test item name is ambiguous");
            return Ok(Some(found));
        }
        if attempt < 11 {
            cloudsync_transfer_io::sleep(Duration::from_millis(250 * (attempt as u64 + 1).min(4)));
        }
    }
    Ok(None)
}

fn connection_test_payload(nonce: &str) -> Result<Vec<u8>> {
    ensure!(nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "WPS connection test nonce unavailable");
    Ok(format!("CloudSync WPS storage connection test\nnonce={nonce}\n").into_bytes())
}

fn verify_connection_test_metadata(meta:&CommitMetadataObservation,observation:&ConnectionTestUploadObservation,group:i64,parent:i64,name:&str)->Result<()> {
    ensure!(meta.file_id==observation.commit.file_id&&meta.version==observation.commit.version&&meta.group_id==group&&
        meta.parent_id==Some(parent)&&meta.name.as_deref()==Some(name)&&meta.size==Some(observation.stored_size)&&
        meta.kind.as_deref()==Some("file")&&meta.deleted==Some(false)&&meta.mtime.is_some()&&
        meta.sha1.as_deref().is_none_or(|v|v.is_empty()||v.eq_ignore_ascii_case(&observation.stored_sha1)),
        "WPS connection test exact metadata differs or is incomplete");
    Ok(())
}

/// Normal saved-card verification never selects an inferred upload target or
/// lists an arbitrary first directory. It proves sign-in and space listing,
/// not file content permission or a successful write.
#[doc(hidden)]
pub fn saved_card_readonly_connection_test<C: WpsConfig + ?Sized>(config:&C)->Result<()>{
    let client=client_for(config).map_err(|_|anyhow!("WPS saved-card setup could not be verified"))?;
    // list_spaces starts by checking islogin itself and then chooses the
    // documented personal or enterprise listing. Do not repeat islogin here.
    saved_card_space_listing_once(||client.list_spaces())?;
    println!("WPS saved-card read-only verification passed");
    Ok(())
}
fn saved_card_space_listing_once<T>(list:impl FnOnce()->Result<Vec<T>>)->Result<()>{
    let spaces=list().map_err(|_|anyhow!("WPS saved-card sign-in or space listing could not be verified"))?;
    ensure!(!spaces.is_empty(),"WPS account returned no accessible spaces");
    Ok(())
}
#[cfg(test)]
mod saved_card_listing_tests{
    use super::*;
    #[test]
    fn saved_card_uses_one_listing_operation_and_redacts_errors(){
        let mut count=0;
        saved_card_space_listing_once(||{count+=1;Ok(vec![()])}).unwrap();
        assert_eq!(count,1);
        let error=saved_card_space_listing_once(||Err::<Vec<()>,_>(anyhow!("synthetic provider detail"))).unwrap_err();
        assert_eq!(error.to_string(),"WPS saved-card sign-in or space listing could not be verified");
        assert!(saved_card_space_listing_once(||Ok(Vec::<()>::new())).is_err());
    }
}

/// Verify sign-in and listing. With `write`, upload and read back one uniquely
/// named temporary file, then delete it. A cleanup failure is reported explicitly
/// with the temporary item name; it is never silently treated as success.
pub fn connection_test<C: WpsConfig + ?Sized>(config: &C, write: bool) -> Result<()> {
    let selection=if write {
        Some(selected_write_target(config.option("scope"),config.option("folders"))?)
    }else{None};
    let client = client_for(config)?;
    let _info = client.login_info().context("verify WPS sign-in")?;
    let spaces = client.list_spaces().context("list WPS spaces")?;
    ensure!(!spaces.is_empty(), "WPS account returned no accessible spaces");
    let (group_id, parent_id, scope_name) = if let Some((group,parent))=selection {
        let folder=client.resolve_folder(group,parent)?;
        ensure!(folder.group_id==group && folder.root_folder_id==parent,"WPS test folder identity differs");
        (group,parent,folder.name)
    } else { (spaces[0].group_id, 0, spaces[0].name.clone()) };
    let before = client.list_children(group_id, parent_id).with_context(|| format!("list WPS folder in {scope_name}"))?;
    if !write {
        println!("Storage connection test passed (read-only WPS listing, {} items in {scope_name})", before.len());
        return Ok(());
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    connection_test_write(&client,group_id,parent_id,&scope_name,&before,&id).map(|_| ())
}

#[cfg(debug_assertions)]
fn diagnostic_parent(selected: &[(i64, i64)], folder: &str) -> Result<(i64, i64)> {
    let &[(group, parent)] = selected else { return Err(anyhow!("stage=scope")); };
    ensure!(group > 0 && parent >= 0, "stage=scope");
    // For a selected subfolder, only a distinct, random acceptance child is eligible.
    if parent != 0 {
        ensure!(folder.strip_prefix("CloudSync-Acceptance-").is_some_and(|id|
            id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())), "stage=scope");
    }
    Ok((group, parent))
}

#[cfg(all(test, debug_assertions))]
#[test]
fn diagnostic_parent_retains_selected_folder_and_rejects_ambiguous_scope() {
    let child = "CloudSync-Acceptance-0123456789abcdef0123456789abcdef";
    assert_eq!(diagnostic_parent(&[(7, 23)], child).unwrap(), (7, 23));
    assert_eq!(diagnostic_parent(&[(7, 0)], "CloudSync-Existing").unwrap(), (7, 0));
    assert!(diagnostic_parent(&[(7, 23)], "CloudSync-Existing").is_err());
    assert!(diagnostic_parent(&[(7, 23), (7, 0)], child).is_err());
    assert!(diagnostic_parent(&[(7, -1)], child).is_err());
    assert!(diagnostic_parent(&[], child).is_err());
}
/// Explicit debug-only space probe. Never fall back to another group or a team.
/// The caller changes only its in-memory probe config, never the saved selection.
#[cfg(debug_assertions)]
pub fn personal_probe_group<C: WpsConfig + ?Sized>(config: &C, folder: &str) -> Result<i64> {
    ensure!(config.backend() == "wps" && config.option("scope") == Some("folders")
        && folder.strip_prefix("CloudSync-Acceptance-").is_some_and(|nonce|
            nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit())), "stage=scope");
    let selected = parse_folders(config.option("folders").unwrap_or("")).map_err(|_| anyhow!("stage=scope"))?;
    let (group, _) = diagnostic_parent(&selected, folder)?;
    let client = client_for(config).map_err(|_| anyhow!("stage=setup"))?;
    client.authenticate_for_bound_sync().map_err(|_| anyhow!("stage=setup"))?;
    let spaces = client.list_spaces().map_err(|_| anyhow!("stage=listing"))?;
    client.check_bound_sync_session().map_err(|_| anyhow!("stage=setup"))?;
    let mut matches = spaces.iter().filter(|space| space.group_id == group);
    let space = matches.next().context("stage=scope")?;
    ensure!(matches.next().is_none() && space.root_folder_id == 0
        && matches!(space.kind.as_str(), "private" | "personal"), "stage=scope");
    Ok(group)
}
/// Explicit diagnostic on one empty test directory below a selected space or folder.
/// Never upload into the space itself. Only provision explicitly named random test folders.
#[cfg(debug_assertions)]
pub fn resolve_empty_probe<C: WpsConfig + ?Sized>(config:&C, folder:&str, write:bool)->Result<(i64,i64)> {
    ensure!(config.backend()=="wps" && config.option("scope")==Some("folders") &&
        folder.starts_with("CloudSync-") && folder.len()<=80 &&
        folder.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'), "stage=scope");
    let selected=parse_folders(config.option("folders").unwrap_or("")).map_err(|_|anyhow!("stage=scope"))?;
    let (group, container) = diagnostic_parent(&selected, folder)?;
    let client=client_for(config).map_err(|_|anyhow!("stage=setup"))?;
    if container != 0 {
        client.authenticate_for_bound_sync().map_err(|_|anyhow!("stage=setup"))?;
        let bound = client.resolve_folder(group, container).map_err(|error| {
            use super::client::FolderResolutionError::*;
            let reason = match error.downcast_ref::<super::client::FolderResolutionError>() {
                Some(InvalidMetadata) => "metadata",
                Some(InvalidIdentity) => "identity",
                Some(DifferentGroup) => "group",
                Some(NotFolder) => error.downcast_ref::<super::client::FolderMetadataType>().map(|t| t.key()).unwrap_or("type"),
                Some(TypeUnconfirmed) => "unconfirmed",
                Some(ParentMissing) => "parent",
                None => "unavailable",
            };
            anyhow!("stage=scope stage=pair-container-{reason}")
        })?;
        client.check_bound_sync_session().map_err(|_|anyhow!("stage=setup"))?;
        ensure!(bound.group_id == group && bound.root_folder_id == container, "stage=scope");
    }
    let mut parent=client.observe_directory_readonly(group,container).map_err(|_|anyhow!("stage=listing"))?;
    let mut created=None;
    if write && folder.strip_prefix("CloudSync-Acceptance-").is_some_and(|s|s.len()==32&&s.bytes().all(|b|b.is_ascii_hexdigit())) &&
        !parent.files.iter().any(|f|f.fname.eq_ignore_ascii_case(folder)) {
        let new=client.create_folder(group,container,folder).map_err(|_|anyhow!("stage=folder-create"))?;
        created=Some(new.id);
        parent=client.observe_directory_readonly(group,container).map_err(|_|anyhow!("stage=listing"))?;
    }
    let mut matching=parent.files.iter().filter(|f|f.fname.eq_ignore_ascii_case(folder));
    let target=matching.next().context("stage=folder-missing")?;
    ensure!(matching.next().is_none() && target.is_folder() && target.id>0 &&
        created.is_none_or(|id|id==target.id) && target.fname==folder && target.parentid==container && target.groupid==group && !target.deleted,"stage=scope stage=pair-child-identity");
    let before=client.observe_directory_readonly(group,target.id).map_err(|_|anyhow!("stage=listing"))?;
    ensure!(before.files.is_empty(),"stage=not-empty");
    Ok((group,target.id))
}

#[cfg(debug_assertions)]
pub fn probe_empty_folder<C: WpsConfig + ?Sized>(config:&C, folder:&str, write:bool)->Result<()> {
    let (group,parent)=resolve_empty_probe(config,folder,write)?;
    if !write {println!("WPS PROBE EMPTY");return Ok(());}
    let client=client_for(config)?;
    let before=client.observe_directory_readonly(group,parent)?;
    ensure!(before.files.is_empty(),"stage=not-empty");
    let nonce=uuid::Uuid::new_v4().simple().to_string();
    let mut payload=connection_test_payload(&nonce)?;
    let repeat=config.option("enable_rapid_upload")==Some("true");
    if repeat {
        // Use identical synthetic content under a different name while the
        // verified original is still live. A provider may ignore small files.
        payload.resize(5*1024*1024, b'x');
    }
    connection_test_with_payload(&client,group,parent,"isolated folder",&before.files,&nonce,&payload,repeat)?;
    ensure!(client.observe_directory_readonly(group,parent)?.files.is_empty(),"stage=cleanup-listing");
    Ok(())
}

fn connection_test_failure(name:&str,stage:&'static str,detail:Option<String>)->anyhow::Error{
    // Only the closed diagnostic from connection_test_upload_fault is accepted here.
    // A block ticket can fail after earlier parts have already been sent.
    if stage=="upload-or-commit" {
        if let Some(fault)=detail.as_deref().filter(|s|s.starts_with("WPS upload ticket header rejected: phase=direct-put ")) {
            return anyhow!("WPS connection test incomplete: stage=pre-upload; storage PUT and commit were not attempted; {fault}");
        }
    }
    // Name is generated locally from a validated nonce. No provider ID,
    // signed URL, response text, credential, or folder path is emitted.
    let detail=detail.map(|value|format!("; {value}")).unwrap_or_default();
    anyhow!("WPS connection test incomplete: stage={stage}; temporary item {name} may remain; verify cleanup before another test{detail}")
}

fn connection_test_write(client:&WpsClient,group_id:i64,parent_id:i64,scope_name:&str,before:&[WpsFile],id:&str)->Result<&'static str> {
    // Validate before slicing; deterministic fixture nonce is still index-safe.
    let payload = connection_test_payload(id)?;
    connection_test_with_payload(client,group_id,parent_id,scope_name,before,id,&payload,false)
}

fn connection_test_with_payload(client:&WpsClient,group_id:i64,parent_id:i64,scope_name:&str,before:&[WpsFile],id:&str,payload:&[u8],repeat:bool)->Result<&'static str> {
    let name = format!("cloudsync-connection-test-{}.txt", &id[..16]);
    ensure!(!before.iter().any(|file| file.fname == name), "WPS temporary test item already exists");
    // A unique name alone does not defeat content-hash rapid upload.
    let observation=client.upload_connection_test_observed(group_id,parent_id,&name,&payload)
        .map_err(|error|connection_test_failure(&name,"upload-or-commit",connection_test_upload_fault(&error)))?;
    let uploaded = match find_child(client, group_id, parent_id, &name) {
        Ok(Some(file)) => file,
        Ok(None)|Err(_) => return Err(connection_test_failure(&name,"committed-listing",None)),
    };
    if uploaded.id!=observation.commit.file_id||uploaded.fver!=observation.commit.version{return Err(connection_test_failure(&name,"committed-listing-identity",None));}
    let metadata=client.observe_commit_metadata_exact(group_id,uploaded.id)
        .map_err(|_|connection_test_failure(&name,"committed-metadata",None))?;
    verify_connection_test_metadata(&metadata,&observation,group_id,parent_id,&name).map_err(|_|connection_test_failure(&name,"committed-metadata",None))?;
    let directory = tempfile::tempdir().map_err(|_|connection_test_failure(&name,"readback",None))?;
    let verify = (|| -> Result<()> {
        let download = client.download_to_for_path(group_id, uploaded.id, &name, directory.path()).with_context(|| format!("download WPS test object {name}"))?;
        ensure!(download.size == payload.len() as u64 && download.hash == model::digest(&payload), "WPS test object read-back differs from uploaded content");
        Ok(())
    })();
    // A failed or differing read-back does not authorize cleanup of this listing entry.
    verify.map_err(|_|connection_test_failure(&name,"readback",None))?;
    let duplicate=if repeat {
        // Bound the wait for the provider to index the first new object.
        cloudsync_transfer_io::sleep(Duration::from_secs(8));
        let second=uuid::Uuid::new_v4().simple().to_string();
        let snapshot=client.observe_directory_readonly(group_id,parent_id)?;
        ensure!(snapshot.files.len()==1 && snapshot.files[0].id==uploaded.id &&
            snapshot.files[0].fver==uploaded.fver,"stage=committed-listing-identity");
        Some(connection_test_with_payload(client,group_id,parent_id,scope_name,&snapshot.files,&second,payload,false))
    }else{None};
    let current=client.observe_commit_metadata_exact(group_id,uploaded.id)
        .map_err(|_|connection_test_failure(&name,"predelete-recheck",None))?;
    if current!=metadata{return Err(connection_test_failure(&name,"predelete-recheck",None));}
    // Single acknowledged mutation; the provider does not offer a remote CAS.
    client.delete_node_once_acknowledged(group_id,uploaded.id)
        .map_err(|_|connection_test_failure(&name,"delete-ack",None))?;
    // Verify cleanup by listing; an async delete may need a short settle.
    let mut still_listed = true;
    for _ in 0..8 {
        still_listed = client.list_children(group_id, parent_id).map_err(|_|connection_test_failure(&name,"cleanup-listing",None))?.iter().any(|f| f.id == uploaded.id || f.fname == name);
        if !still_listed {
            break;
        }
        cloudsync_transfer_io::sleep(Duration::from_millis(300));
    }
    if still_listed{return Err(connection_test_failure(&name,"cleanup-listing",None));}
    if let Some(result)=duplicate{result?;}
    println!("WPS CONNECTION TEST TRANSFER {}",observation.transfer.label());
    println!("Storage connection test passed (WPS sign-in, listing, upload, read-back, deletion in {scope_name})");
    Ok(observation.transfer.label())
}

// This temporary deterministic nonce injection is only compiled into the
// retained-listener synthetic test feature, never the normal application.
#[cfg(feature="owned-wps-loopback-fixture")]
#[doc(hidden)]
pub fn owned_loopback_connection_test_write(listener:&std::net::TcpListener,group_id:i64,parent_id:i64,nonce:&str)->Result<&'static str>{
    owned_loopback_connection_test_write_with_rapid(listener,group_id,parent_id,nonce,true)
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[doc(hidden)]
pub fn owned_loopback_connection_test_write_with_rapid(listener:&std::net::TcpListener,group_id:i64,parent_id:i64,nonce:&str,enable_rapid_upload:bool)->Result<&'static str>{
    let client=WpsClient::from_owned_loopback_fixture_with_rapid(listener,enable_rapid_upload)?;
    ensure!(client.is_owned_loopback_fixture()&&group_id>0&&parent_id>0,"WPS connection test fixture scope unavailable");
    let before=client.list_children(group_id,parent_id)?;
    connection_test_write(&client,group_id,parent_id,"owned-loopback-fixture",&before,nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_probe_rejects_implicit_roots_and_ambiguous_selections() {
        assert_eq!(selected_write_target(Some("folders"),Some("7:8")).unwrap(),(7,8));
        for raw in ["","7:0","0:8","7:-1","7:8,","7:8,7:8","7:8,7:9","invalid"] {
            assert!(selected_write_target(Some("folders"),Some(raw)).is_err());
        }
        for mode in [None,Some("drive"),Some("team")] {
            assert!(selected_write_target(mode,Some("7:8")).is_err());
        }
    }
    #[test]
    fn direct_ticket_rejection_precedes_storage_write() {
        let fault="WPS upload ticket header rejected: phase=direct-put store=ks3 reason=unknown-header";
        let message=connection_test_failure("temp.txt","upload-or-commit",Some(fault.into())).to_string();
        assert!(message.contains("stage=pre-upload") && message.contains(fault));
        assert!(!message.contains("may remain") && !message.contains("temp.txt"));
        for detail in [None,Some(fault.replace("direct-put","block-part"))] {
            assert!(connection_test_failure("temp.txt","upload-or-commit",detail).to_string().contains("temp.txt may remain"));
        }
    }

    #[test]
    fn connection_test_branch_label_requires_exact_own_commit_metadata() {
        use super::super::client::{CommitIdentityHint,ConnectionTestTransfer};
        let hash="0123456789abcdef0123456789abcdef01234567".to_owned();
        let observation=ConnectionTestUploadObservation{
            transfer:ConnectionTestTransfer::RapidHit,
            commit:CommitIdentityHint{file_id:7,version:2,group_id:Some(3),parent_id:Some(5),name:Some("own.txt".into()),size:Some(9),sha1:Some(hash.clone())},
            stored_size:9,stored_sha1:hash.clone(),
        };
        let meta=CommitMetadataObservation{file_id:7,version:2,group_id:3,parent_id:Some(5),name:Some("own.txt".into()),
            size:Some(9),sha1:Some(hash),mtime:Some(1),kind:Some("file".into()),deleted:Some(false)};
        assert!(verify_connection_test_metadata(&meta,&observation,3,5,"own.txt").is_ok());
        assert_eq!(observation.transfer.label(),"rapid-hit");
        assert_eq!(ConnectionTestTransfer::RawPut.label(),"raw-put");
        let mut changed=meta.clone();changed.version=3;
        assert!(verify_connection_test_metadata(&changed,&observation,3,5,"own.txt").is_err());
        let mut changed=meta.clone();changed.parent_id=None;
        assert!(verify_connection_test_metadata(&changed,&observation,3,5,"own.txt").is_err());
        let mut changed=meta.clone();changed.deleted=None;
        assert!(verify_connection_test_metadata(&changed,&observation,3,5,"own.txt").is_err());
        let mut changed=meta.clone();changed.sha1=Some("different".into());
        assert!(verify_connection_test_metadata(&changed,&observation,3,5,"own.txt").is_err());
    }

    #[test]
    fn connection_test_payload_nonce_changes_content_without_affecting_identity_check() {
        let first = connection_test_payload("0123456789abcdef0000000000000001").unwrap();
        let second = connection_test_payload("0123456789abcdef0000000000000002").unwrap();
        assert_eq!(first.len(), second.len());
        assert_ne!(first, second);
        assert_ne!(model::digest(&first), model::digest(&second));
        assert_eq!(first, connection_test_payload("0123456789abcdef0000000000000001").unwrap());
        for invalid in ["", "synthetic-not-a-nonce", "0123456789abcdef000000000000000g"] {
            assert!(connection_test_payload(invalid).is_err());
        }
    }
}
