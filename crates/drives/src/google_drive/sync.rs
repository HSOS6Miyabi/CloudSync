//! Reconcile stable Drive objects and local file identities before comparing
//! paths. Uses persisted `startPageToken` + native `changes.list` for
//! steady-state incremental sync, falling back fail-closed to full `files.list`
//! inventory whenever a token is absent/expired, a folder structure changes,
//! or periodic verification is due.
use super::{
    changes::Change, format_rfc3339, http::Client, index::Index, listing::validate_metadata, media,
    valid_id, Item, Record, Scope, Tree,
};
use cloudsync_base::{
    exclusions::Rules,
    model::{self, Apply, Entries, Entry, Workspace},
    reconcile, rename,
    reconcile::under,
    sync_protocol::{self, ItemKind},
    sync_decision::{Choice, Item as ReviewItem, MissingChoice, Review},
    sync_runtime::{classify_missing_side, MissingSideAction, ThreeWayDeletePolicy},
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

type Baseline = BTreeMap<String, Record>;

/// Force a full-tree verification scan periodically even when incremental
/// changes succeed cleanly.
const MAX_INCREMENTAL_PASSES: u64 = 64;

/// Apply a Drive v3 `changes.list` batch to the cached remote tree.
/// Returns `None` (triggering fail-closed fallback to full `list_tree`)
/// whenever any change affects folder structure, root identity, ambiguous
/// naming, invalid metadata, or non-file drive state.
fn apply_changes_to_tree(scope: &Scope, mut tree: Tree, changes: Vec<Change>) -> Option<Tree> {
    let mut id_to_path: HashMap<String, String> = tree
        .iter()
        .map(|(p, item)| (item.id.clone(), p.clone()))
        .collect();
    let mut folder_ids: HashSet<String> = tree
        .values()
        .filter(|item| item.folder())
        .map(|item| item.id.clone())
        .collect();
    folder_ids.insert(scope.root_id.clone());
    let mut folded_paths: HashMap<String, String> = tree
        .iter()
        .map(|(p, item)| (p.to_lowercase(), item.id.clone()))
        .collect();

    for change in changes {
        if change.change_type.as_deref().is_some_and(|t| t != "file") {
            return None;
        }
        let file_id = change.file_id.as_deref().filter(|id| valid_id(id))?;
        if file_id == scope.root_id {
            return None;
        }
        let was_in_scope = id_to_path.get(file_id).cloned();

        if change.removed {
            if let Some(old_path) = was_in_scope {
                if tree.get(&old_path).is_some_and(Item::folder) {
                    return None;
                }
                tree.remove(&old_path);
                id_to_path.remove(file_id);
                folded_paths.remove(&old_path.to_lowercase());
            }
            continue;
        }

        let raw = change.file?;
        let raw_parents_in_scope = raw
            .get("parents")
            .and_then(|p| p.as_array())
            .is_some_and(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .any(|p| folder_ids.contains(p))
            });

        if was_in_scope.is_none() && !raw_parents_in_scope {
            // Unrelated Drive item outside our bound folder scope.
            continue;
        }

        let item: Item = serde_json::from_value(raw).ok()?;
        if item.id != file_id {
            return None;
        }

        let leaving_scope =
            item.trashed || item.drive_id != scope.drive_id || !raw_parents_in_scope;
        if leaving_scope {
            if let Some(old_path) = was_in_scope {
                if tree.get(&old_path).is_some_and(Item::folder) {
                    return None;
                }
                tree.remove(&old_path);
                id_to_path.remove(file_id);
                folded_paths.remove(&old_path.to_lowercase());
            }
            continue;
        }

        if validate_metadata(&item).is_err() || item.parents.len() != 1 {
            return None;
        }

        // Folder metadata-only echo (unchanged name & parent) is safe to update
        // in place; any new, renamed, moved, or type-changed folder falls back
        // fail-closed to a full tree scan (since Drive does not emit changes for
        // pre-existing children of a folder moved into scope).
        if item.folder() {
            let old_path = was_in_scope?;
            let existing = tree.get(&old_path)?;
            if existing.folder()
                && existing.name == item.name
                && existing.parents == item.parents
                && existing.drive_id == item.drive_id
            {
                tree.insert(old_path, item);
                continue;
            }
            return None;
        }
        if was_in_scope
            .as_ref()
            .is_some_and(|p| tree.get(p).is_some_and(Item::folder))
        {
            return None;
        }

        if item.name.contains('/') || !model::valid_path(&item.name) {
            return None;
        }
        let parent_id = &item.parents[0];
        let new_path = if parent_id == &scope.root_id {
            item.name.clone()
        } else {
            let parent_path = id_to_path.get(parent_id)?;
            format!("{parent_path}/{}", item.name)
        };
        if !model::valid_path(&new_path) {
            return None;
        }

        if let Some(old_path) = was_in_scope {
            tree.remove(&old_path);
            folded_paths.remove(&old_path.to_lowercase());
        }
        let folded = new_path.to_lowercase();
        if folded_paths
            .get(&folded)
            .is_some_and(|other| other != &item.id)
        {
            return None;
        }
        id_to_path.insert(item.id.clone(), new_path.clone());
        folded_paths.insert(folded, item.id.clone());
        tree.insert(new_path, item);
    }

    Some(tree)
}

fn project_tree(raw:Tree,base:&Baseline)->Result<Tree> {
    let mut by_id=std::collections::HashMap::new();
    for (path,row) in base {
        by_id.insert(&row.remote.id,(leaf(path),&row.remote.name));
    }
    let mut result=Tree::new();
    let mut seen=std::collections::HashSet::new();
    for (path,item) in raw {
        let prior=by_id.get(&item.id).filter(|(_,name)|*name==&item.name).map(|(s,_)|*s);
        let local=cloudsync_base::extension_rules::project_leaf(&item.name,item.folder(),prior)?;
        let key=format!("{}{}", &path[..path.len()-leaf(&path).len()],local);
        ensure!(model::valid_path(&key) && seen.insert(key.to_lowercase()),
            "Google Drive extension rule collision");
        result.insert(key,item);
    }
    Ok(result)
}

// The change cursor must continue to describe Google's physical namespace.
fn wire_tree(logical:&Tree)->Result<Tree> {
    let mut raw=Tree::new();
    for (path,item) in logical {
        let key=format!("{}{}", &path[..path.len()-leaf(path).len()],item.name);
        ensure!(raw.insert(key,item.clone()).is_none(),"Drive wire path collision");
    }
    Ok(raw)
}

fn upload_name<'a>(path:&'a str,existing:Option<&'a Item>)->Result<std::borrow::Cow<'a,str>> {
    match existing {
        Some(item)=>Ok(std::borrow::Cow::Borrowed(&item.name)),
        None=>cloudsync_base::extension_rules::plain_file(leaf(path)),
    }
}

fn load_remote_tree(
    client: &Client,
    scope: &Scope,
    index: &Index,
) -> Result<(Tree, Option<String>, u64)> {
    if let Some((saved_token, inc_passes, cached_tree)) = index.load_change_state()? {
        if inc_passes < MAX_INCREMENTAL_PASSES {
            let root = client.get(&scope.root_id)?;
            ensure!(
                root.folder() && !root.trashed && root.drive_id == scope.drive_id,
                "Google Drive root is unavailable or belongs to a different drive"
            );
            match client.list_changes(scope, &saved_token) {
                Ok(batch) => {
                    if let Some(updated) = apply_changes_to_tree(scope, cached_tree, batch.changes)
                    {
                        return Ok((
                            updated,
                            Some(batch.new_start_page_token),
                            inc_passes + 1,
                        ));
                    }
                }
                Err(_) => {
                    // Expired, invalid, or malformed change cursor: drop stale
                    // state and fall back fail-closed to a full tree scan.
                    let _ = index.clear_change_state();
                }
            }
        }
    }
    // Capture startPageToken BEFORE crawling the tree so no concurrent remote
    // change during list_tree can ever be skipped by the next incremental pass.
    let token_before = client.start_token(scope).ok();
    let remote = client.list_tree(scope)?;
    Ok((remote, token_before, 0))
}

#[cfg(test)]
pub(super) fn sync_once(
    client: &Client, w: &Workspace, scope: &Scope, account: &str,
    delete_local: bool, delete_remote: bool,
) -> Result<()> {
    sync_with_review_and_transforms(client, w, scope, account, None, delete_local, delete_remote, &mut Review::default())
}

#[cfg(test)]
pub(super) fn sync_with_review(
    client: &Client,
    w: &Workspace,
    scope: &Scope,
    account: &str,
    delete_local: bool,
    delete_remote: bool,
    review: &mut Review,
) -> Result<()> {
    sync_with_review_and_transforms(client, w, scope, account, None, delete_local, delete_remote, review)
}

pub(super) fn sync_with_review_and_transforms(
    client: &Client,
    w: &Workspace,
    scope: &Scope,
    account: &str,
    transforms: Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    delete_local: bool,
    delete_remote: bool,
    review: &mut Review,
) -> Result<()> {
    sync_with_review_and_transforms_mode(client,w,scope,account,transforms,delete_local,delete_remote,review,false)
}
pub(super) fn sync_with_review_and_transforms_mode(
    client:&Client,w:&Workspace,scope:&Scope,account:&str,
    transforms:Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    delete_local:bool,delete_remote:bool,review:&mut Review,registered:bool,
)->Result<()>{
    let mut empty_file_guard = cloudsync_base::empty_file_policy::EmptyFileUploadGuard::new();
    sync_with_review_and_transforms_guarded(
        client,w,scope,account,transforms,delete_local,delete_remote,review,registered,&mut empty_file_guard,
    )
}
pub(super) fn sync_with_review_and_transforms_guarded(
    client:&Client,w:&Workspace,scope:&Scope,account:&str,
    transforms:Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    delete_local:bool,delete_remote:bool,review:&mut Review,registered:bool,
    empty_file_guard:&mut cloudsync_base::empty_file_policy::EmptyFileUploadGuard,
)->Result<()>{
    let index = Index::open_for_sync(w, scope, account,registered)?;
    #[cfg(windows)]
    let native_scope=index.native_replacement_scope(w)?;
    let rules = Rules::read(&w.state)?;
    use cloudsync_base::transfer::{Capabilities,Method};
    Capabilities{files:true,upload:Method::OrderedSession,download:Method::VerifiedRanges}.publish();
    let _shell_results=rules.publish_shell_scope(&w.state,None);
    index.recover_apply(w)?;
    let (remote, next_token, next_inc_passes) = load_remote_tree(client, scope, &index)?;
    let remote=project_tree(remote,&index.load()?)?;
    #[allow(unused_mut)]
    let mut native_held_paths=BTreeSet::new();
    #[cfg(windows)]
    let mut native_old_keys=BTreeSet::new();
    #[cfg(windows)]
    {
        // Recover only exact selected remote revision; no body re-fetch.
        // An unresolved unsealed or superseded revision protects its own
        // target and identity aliases, not unrelated healthy files.
        let view=RemoteView{client,scope,remote:&remote,transforms};
        let mut remote_held_ids=BTreeSet::new();
        for active in super::native_replace::active_downloads(w,scope,&native_scope)?{
            if active.phase>=0&&remote.get(&active.target).is_some_and(|item|item.same(&active.item)){
                let recovered=super::native_replace::recover_one(w,&index,scope,&active.op,&active.target,
                    &|path,item|view.check_child(path,Some(item)).map(|_|()))?;
                if recovered.is_some(){continue;}
                // Exact scoped native/file-local Busy or selected revision
                // changed after inventory. Keep its actual aliases held.
            }
            native_held_paths.insert(active.target);
            native_old_keys.insert(active.old_key);
            if let Some(key)=active.candidate_key{native_old_keys.insert(key);}
            remote_held_ids.insert(active.item.id);
        }
        if !remote_held_ids.is_empty(){
            // One pass only when there are real unresolved operations, not
            // a full inventory walk per pending object.
            for(path,item)in &remote{
                if remote_held_ids.contains(&item.id){native_held_paths.insert(path.clone());}
            }
        }
    }
    let due_reconcile_jobs =
        cloudsync_base::storage_transforms::PreprocessorReconcileQueue::due_jobs(&w.state)
            .unwrap_or_default();
    let (local, scan_deferred) = scan_with_native(w,
        #[cfg(windows)] Some(native_scope.as_str()),
        #[cfg(not(windows))] None)?;
    #[cfg(windows)]
    if !native_old_keys.is_empty(){
        for(path,entry)in &local{
            if native_old_keys.contains(&entry.file_key){native_held_paths.insert(path.clone());}
        }
    }
    let native_holds=cloudsync_base::deferred_scan_paths::DeferredScanPaths::from_paths(native_held_paths.iter());
    let scan_incomplete = !scan_deferred.is_empty();
    let mut scan_holds = cloudsync_base::deferred_scan_paths::DeferredScanPaths::from_paths(scan_deferred.keys());
    let mut first_scan_deferred = scan_deferred.into_values().next().map(anyhow::Error::from);
    if !native_held_paths.is_empty(){
        for path in &native_held_paths{scan_holds.insert(path);}
        #[cfg(windows)]
        if first_scan_deferred.is_none(){
            first_scan_deferred=Some(cloudsync_base::native_replacement_journal::PendingReplacementOverlap.into());
        }
    }
    if !scan_incomplete {
        empty_file_guard.prune_absent(|rel| local.contains_key(rel));
    }
    let mut pass = Pass {
        review,
        w,
        client,
        scope,
        transforms,
        index,
        #[cfg(windows)]
        native_scope,
        rules,
        delete_local,
        delete_remote,
        remote,
        local,
        pending: BTreeMap::new(),
        due_reconcile_jobs,
        empty_file_guard,
    };
    // Folder moves change all descendant paths. Re-read the durable baseline
    // after each move, so a crash on either side is also an ordinary restart.
    loop {
        let base = pass.index.load()?;
        pass.pending = pass.index.pending()?;
        if !scan_incomplete { pass.prune_uncreated_reservations(&native_holds)?; }
        if scan_incomplete {
            let prior_ids: HashMap<_,_> = base.iter().map(|(p,row)|(row.remote.id.as_str(),p.as_str())).collect();
            if pass.remote.iter().any(|(p,item)| prior_ids.get(item.id.as_str()).is_some_and(|old| *old != p.as_str())) {
                return Err(first_scan_deferred.take().expect("scan is incomplete"));
            }
            let prior_keys: HashMap<_,_> = base.iter().filter(|(_,row)| !row.local.file_key.is_empty())
                .map(|(p,row)|(row.local.file_key.as_str(),p.as_str())).collect();
            for (path, entry) in &pass.local {
                if let Some(&prior_path) = prior_keys.get(entry.file_key.as_str()) {
                    if prior_path != path.as_str() {
                        scan_holds.insert(path); scan_holds.insert(prior_path);
                    }
                }
            }
            for path in base.keys() {
                if !pass.local.contains_key(path) || !pass.remote.contains_key(path) { scan_holds.insert(path); }
            }
            for (path, entry) in &pass.local {
                if entry.kind == "dir" && !pass.remote.contains_key(path) && scan_holds.related(path) { scan_holds.insert(path); }
            }
            for (path, item) in &pass.remote {
                if item.folder() && !pass.local.contains_key(path) && scan_holds.related(path) { scan_holds.insert(path); }
            }
        }
        let held_by_scan = |path: &str| scan_holds.related(path);
        let paths = pass.names(&base)?;
        if !scan_incomplete && pass.relocate_one(&base,&native_holds)? {
            continue;
        }
        let policy = ThreeWayDeletePolicy {
            delete_remote: pass.delete_remote,
            delete_local: pass.delete_local,
            delete_empty_dirs: true,
        };
        let mut retained = Vec::<String>::new();
        let mut reupload_roots = Vec::<String>::new();
        let mut queue=paths.into_iter().peekable();
        let mut pool=cloudsync_base::transfer::FileBatches::default();
        let limit=cloudsync_base::transfer::limits().files;
        let mut first_deferred: Option<anyhow::Error> = first_scan_deferred.take();
        while let Some(path)=queue.next(){
            if held_by_scan(&path) { continue; }
            let independent=|p:&str|{
                if held_by_scan(p) { return None; }
                if pass.rules.excludes(p)||retained.iter().any(|folder|under(p,folder))
                    ||reupload_roots.iter().any(|root|under(p,root)){return None;}
                pass.ordinary_direction(p,base.get(p))
            };
            if let Some(upload)=independent(&path).filter(|_|limit>1){
                let mut batch=vec![(path,upload)];
                while batch.len()<limit{
                    let Some(direction)=queue.peek().and_then(|p|independent(p)) else{break};
                    batch.push((queue.next().expect("peeked file"),direction));
                }
                if let Some(error) = pass.transfer_batch(batch,&mut pool)? {
                    if first_deferred.is_none() { first_deferred = Some(error); }
                }
                continue;
            }
            if pass.rules.excludes(&path) || retained.iter().any(|p| under(&path, p)) {
                continue;
            }
            let row = base.get(&path);
            if reupload_roots.iter().any(|root| under(&path, root))
                && pass.local.contains_key(&path)
                && !pass.remote.contains_key(&path)
            {
                if row.is_some() {
                    pass.index.remove(&path)?;
                }
                pass.reconcile(&path, None)
                    .with_context(|| format!("Google Drive re-upload retained item at {path}"))?;
                continue;
            }
            if pass.review.active() && !pass.local.contains_key(&path) {
                if let (Some(prior), Some(item)) = (row, pass.remote.get(&path)) {
                    ensure!(prior.remote.id == item.id && prior.remote.folder() == item.folder()
                        && !item.unsupported(), "Drive object changed during review");
                    let prefix = format!("{path}/");
                    let children = if item.folder() {
                        pass.remote.range(prefix.clone()..).take_while(|(p,_)| p.starts_with(&prefix)).count()
                    } else { 0 };
                    let blocked = if !prior.remote.same(item) { "changed" }
                        else if children != 0 { "nonempty" } else { "" };
                    match pass.review.missing(&path, &(item,prior), !item.folder(), children, blocked, pass.delete_remote)? {
                        MissingChoice::Hold => {
                            if item.folder() { retained.push(path); }
                            continue;
                        }
                        MissingChoice::Restore => {
                            // Pull current content into an absent path. Never
                            // turn a restore into an overwrite or a trash.
                            pass.check_child(&path, Some(item))?;
                            pass.reconcile(&path, None)?;
                            continue;
                        }
                        MissingChoice::Remove => {
                            let allow = pass.delete_remote;
                            pass.delete_remote = true;
                            let result = if item.folder() { pass.remove_empty_folder(&path, prior) }
                                else { pass.reconcile(&path, row) };
                            pass.delete_remote = allow;
                            result?;
                            continue;
                        }
                    }
                }
            }
            if let Some(record) = row.filter(|r| r.remote.folder()) {
                let has_local = pass.local.contains_key(&path);
                let has_remote = pass.remote.contains_key(&path);
                if !has_local || !has_remote {
                    let is_empty_dir = !pass.local.keys().any(|p| p != &path && under(p, &path))
                        && !pass.remote.keys().any(|p| p != &path && under(p, &path))
                        && !base.keys().any(|p| p != &path && under(p, &path));
                    match classify_missing_side(
                        true,
                        has_local,
                        has_remote,
                        true,
                        is_empty_dir,
                        policy,
                    ) {
                        Some(MissingSideAction::ClearBothMissingBaseline) => {
                            pass.index.remove(&path)?;
                            continue;
                        }
                        Some(MissingSideAction::PropagateDelete) => {
                            pass.remove_empty_folder(&path, record)
                                .with_context(|| format!("Google Drive folder delete at {path}"))?;
                            continue;
                        }
                        _ => {
                            if has_local && !has_remote && !is_empty_dir && pass.review.active() {
                                if let Ok(full) = w.path(&path) {
                                    let (children, has_special) = cloudsync_base::sync_decision::count_local_dir_children(&full);
                                    let blocked = if has_special { "reparse-or-symlink" } else { "" };
                                    let file_key = pass.local.get(&path).map(|e| e.file_key.as_str()).unwrap_or("");
                                    if let Ok(info) = cloudsync_base::sync_decision::LocalRetainedInfo::capture(
                                        &(path.as_str(), file_key, &record.remote.id),
                                        children,
                                        false,
                                        blocked,
                                    ) {
                                        if let Ok(choice) = pass.review.local_retained(&path, info) {
                                            match choice {
                                                cloudsync_base::sync_decision::LocalRetainedChoice::KeepAndUpload => {
                                                    #[cfg(windows)]
                                                    cloudsync_base::platform::publish_file_feedback(&full, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                                    pass.index.remove(&path)?;
                                                    reupload_roots.push(path.clone());
                                                    pass.reconcile(&path, None)
                                                        .with_context(|| format!("Google Drive recreate retained folder at {path}"))?;
                                                    continue;
                                                }
                                                cloudsync_base::sync_decision::LocalRetainedChoice::ExcludeLocal => {
                                                    cloudsync_base::sync_decision::exclude_local_dir(&w.state, &path)?;
                                                    #[cfg(windows)]
                                                    cloudsync_base::platform::publish_file_feedback(&full, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                                    for p in base.keys().filter(|p| under(p, &path)) {
                                                        pass.index.remove(p)?;
                                                    }
                                                    retained.push(path);
                                                    continue;
                                                }
                                                cloudsync_base::sync_decision::LocalRetainedChoice::RecycleLocal => {
                                                    if cloudsync_base::sync_decision::move_dir_to_recycle_bin(&w.root, &path, file_key).is_ok() {
                                                        #[cfg(windows)]
                                                        cloudsync_base::platform::publish_file_feedback(&full, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                                        for p in base.keys().filter(|p| under(p, &path)) {
                                                            pass.index.remove(p)?;
                                                        }
                                                        retained.push(path);
                                                        continue;
                                                    }
                                                }
                                                cloudsync_base::sync_decision::LocalRetainedChoice::Hold => {}
                                            }
                                        }
                                    }
                                }
                            }
                            // Never derive recursive deletion from a missing non-empty folder,
                            // and never resurrect when deletion propagation is disabled.
                            retained.push(path);
                            continue;
                        }
                    }
                }
            }
            match pass.reconcile(&path, row).with_context(|| format!("Google Drive sync at {path}")) {
                Ok(()) => {},
                Err(e) if cloudsync_base::upload_source::is_deferred(e.as_ref()) => {
                    if first_deferred.is_none() { first_deferred = Some(e); }
                }
                Err(e) => return Err(e),
            }
        }
        w.verify()?;
        // Per-file successful writes already own durable index receipts. Do
        // not advance the delta cursor or finish transform jobs while an
        // unresolved source still needs its old baseline on the next pass.
        if let Some(error) = first_deferred { return Err(error); }
        if let Some(token) = next_token {
            pass.index
                .save_change_state(&token, next_inc_passes, &wire_tree(&pass.remote)?)?;
        }
        let (summary_files, summary_bytes) = pass
            .local
            .iter()
            .filter(|(p, e)| !pass.rules.excludes(p) && e.kind == "file")
            .fold((0u64, 0u64), |(f, b), (_, e)| {
                (f + 1, b.saturating_add(e.size))
            });
        if !pass.due_reconcile_jobs.is_empty() {
            let _ = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::complete_jobs(
                &pass.w.state,
                &pass.due_reconcile_jobs,
            );
        }
        pass.review.summary(summary_files, summary_bytes, None);
        return Ok(());
    }
}

#[cfg(test)]
#[test]
fn a_file_with_a_foreign_hard_link_is_deferred_not_absent() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("root");
    fs::create_dir(&root)?;
    let w = Workspace::open(&root, &temp.path().join("state"))?;
    fs::write(root.join("healthy.bin"), b"healthy")?;
    fs::write(root.join("linked.bin"), b"linked")?;
    fs::hard_link(root.join("linked.bin"), temp.path().join("outside"))?;
    let (entries, deferred) = scan(&w)?;
    assert!(entries.contains_key("healthy.bin") && !entries.contains_key("linked.bin"));
    assert!(matches!(deferred.get("linked.bin"), Some(cloudsync_base::upload_source::UploadSourceError::Linked)));
    fs::remove_file(temp.path().join("outside"))?;
    assert!(scan(&w)?.0.contains_key("linked.bin"));
    Ok(())
}
#[cfg(all(test,windows))]
#[test]
fn occupied_scan_leaf_is_explicitly_deferred_not_absent() -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("root");
    fs::create_dir(&root)?;
    let w = Workspace::open(&root, &temp.path().join("state"))?;
    fs::write(root.join("healthy.bin"), b"healthy")?;
    let occupied = root.join("occupied.bin");
    fs::write(&occupied, b"occupied")?;
    let lock = fs::OpenOptions::new().read(true).share_mode(0).open(&occupied)?;
    let (entries, deferred) = scan(&w)?;
    assert!(entries.contains_key("healthy.bin"));
    assert!(!entries.contains_key("occupied.bin"));
    assert!(matches!(deferred.get("occupied.bin"), Some(cloudsync_base::upload_source::UploadSourceError::Busy)));
    drop(lock);
    assert!(scan(&w)?.0.contains_key("occupied.bin"));
    Ok(())
}

#[cfg(test)]
fn scan(w:&Workspace)->Result<(Entries,BTreeMap<String,cloudsync_base::upload_source::UploadSourceError>)>{
    scan_with_native(w,None)
}
fn scan_with_native(w: &Workspace,native_scope:Option<&str>) -> Result<(Entries, BTreeMap<String, cloudsync_base::upload_source::UploadSourceError>)> {
    #[cfg(not(windows))]
    let _=native_scope;
    w.verify()?;
    // Every file is read below, which proves all but the fresh ones.
    w.begin_scan(None);
    let mut entries = Entries::new();
    let mut deferred = BTreeMap::new();
    let mut stack = vec![w.root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let full = entry.path();
            let name = entry.file_name();
            if dir == w.root && name.to_string_lossy().eq_ignore_ascii_case(model::WORK) {
                continue;
            }
            let path = full
                .strip_prefix(&w.root)?
                .to_str()
                .context("non-UTF8 Google Drive path")?
                .replace(std::path::MAIN_SEPARATOR, "/");
            #[cfg(windows)]
            if cloudsync_base::native_replacement::is_target_parent_candidate_name(&full){
                use cloudsync_base::native_replacement::NativeCandidateProvenance;
                if let Some(scope)=native_scope{
                    match cloudsync_base::native_replacement::inspect_existing_target_parent_candidate(w,scope,&full)?{
                        NativeCandidateProvenance::OwnedActive=>continue,
                        NativeCandidateProvenance::UnqualifiedRetain=>{
                            deferred.insert(path,cloudsync_base::upload_source::UploadSourceError::Unknown(
                                "Drive native transaction name lacks exact owner proof; retain".into()));
                            continue
                        }
                        NativeCandidateProvenance::NotTransactionName=>{}
                    }
                }else{
                    deferred.insert(path,cloudsync_base::upload_source::UploadSourceError::Unknown(
                        "Drive native transaction scope unavailable; retain".into()));
                    continue
                }
            }
            ensure!(
                model::valid_path(&path),
                "unsupported local Google Drive path"
            );
            let md = match fs::symlink_metadata(&full) {
                Ok(metadata) => metadata,
                Err(error) if entry.file_type().ok().is_some_and(|kind| kind.is_file()) => {
                    match cloudsync_base::upload_source::scan_deferred(&full, &error) {
                        Some(waiting) => { deferred.insert(path, waiting); continue; }
                        None => return Err(error.into()),
                    }
                }
                Err(error) => return Err(error.into()),
            };
            if md.file_type().is_symlink() {
                if let Some((strm_rel, _bytes, strm_entry)) =
                    cloudsync_base::links::inspect_symlink_as_strm(&full, &path, &w.root)?
                {
                    ensure!(
                        !entries.contains_key(&strm_rel),
                        "Google Drive symlink projection collision at {strm_rel}"
                    );
                    entries.insert(strm_rel, strm_entry);
                    continue;
                }
            }
            let approved_junction = cloudsync_base::links::is_approved_junction(&full, &w.root);
            let approved_hardlink = !approved_junction && cloudsync_base::links::is_approved_hardlink(&full, &w.root);
            if approved_junction {
                let target_md = fs::metadata(&full)?;
                entries.insert(
                    path,
                    Entry {
                        kind: "dir".into(),
                        file_key: model::file_key(&full, &target_md),
                        ..Entry::default()
                    },
                );
                stack.push(full);
                continue;
            }
            ensure!(
                !md.file_type().is_symlink() && (md.is_file() || md.is_dir()),
                "unsupported link or special file at {path}"
            );
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(
                    md.file_attributes() & 0x400 == 0,
                    "Google Drive requires ordinary files and directories at {path}"
                );
            }
            if approved_hardlink {
                let result = (|| -> Result<Entry> {
                    let f = fs::File::open(&full)?;
                    let target_md = f.metadata()?;
                    let mut reader = cloudsync_transfer_io::file::Reader::new(&f, 0)?;
                    let id = match cloudsync_base::ordinary_file::copy_checked(&mut reader, &mut std::io::sink(), target_md.len()) {
                        Ok(id) => id,
                        Err(error) => {
                            if f.metadata().ok().is_some_and(|after| after.len() != target_md.len()
                                || after.modified().ok() != target_md.modified().ok()) {
                                return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
                            }
                            return Err(error);
                        }
                    };
                    let after = f.metadata()?;
                    if after.len() != id.size || target_md.modified()? != after.modified()? {
                        return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
                    }
                    let modified = target_md.modified()?.duration_since(UNIX_EPOCH).ok()
                        .map(|d|d.as_nanos().min(u64::MAX as u128) as u64).unwrap_or_default();
                    Ok(Entry {
                        kind: "file".into(),
                        size: id.size,
                        hash: id.digest,
                        modified,
                        file_key: model::file_key(&full, &target_md),
                        ..Entry::default()
                    })
                })();
                match result {
                    Ok(entry) => { entries.insert(path, entry); }
                    Err(error) => match cloudsync_base::upload_source::scan_deferred(&full, error.as_ref()) {
                        Some(waiting) => { deferred.insert(path, waiting); }
                        None => return Err(error),
                    }
                }
                continue;
            }
            let item = match w.inspect(&path, None, true) {
                Ok(item) => item,
                Err(error) if md.is_file() => match cloudsync_base::upload_source::scan_deferred(&full, error.as_ref()) {
                    Some(waiting) => { deferred.insert(path, waiting); continue; }
                    None => return Err(error),
                },
                Err(error) => return Err(error),
            };
            if md.is_file() && (!item.exists() || item.file_key.is_empty()) {
                deferred.insert(path, cloudsync_base::upload_source::UploadSourceError::Changed);
                continue;
            }
            ensure!(
                item.exists() && !item.file_key.is_empty(),
                "local entry changed during scan"
            );
            if md.is_dir() {
                stack.push(full);
            } else {
                cloudsync_base::upload_source::scan_resolved(&full, &item.file_key, item.size);
            }
            entries.insert(path, item);
        }
    }
    w.verify()?;
    Ok((entries, deferred))
}

/// Terminal, authenticated parent inventory contains the exact selected
/// child identity/name but a different version. This is a scoped stale
/// revision, never proof of a missing object or a provider-wide outage.
#[derive(Debug)]
pub(super) struct SelectedChildVersionChanged;
impl std::fmt::Display for SelectedChildVersionChanged{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("Google Drive path changed during sync")
    }
}
impl std::error::Error for SelectedChildVersionChanged{}

struct RemoteView<'a>{
    client:&'a Client,
    scope:&'a Scope,
    remote:&'a Tree,
    transforms:Option<&'a cloudsync_base::storage_transforms::WorkspaceTransforms>,
}
enum Delivery{
    Upload,
    Legacy(media::DownloadStage),
    #[cfg(windows)]
    NativeUnchanged,
    #[cfg(windows)]
    Native(super::native_replace::PendingDownload),
}
type Transferred=(Entry,Item,Option<String>,Delivery,cloudsync_base::transfer::FileProgress);

impl RemoteView<'_>{
    // Resolve every ancestor again by ID before a write. A still-accessible
    // folder may have been moved out of the selected tree since files.list.
    fn parent(&self, path: &str) -> Result<String> {
        let mut at = path;
        let mut parent = None;
        while let Some((prefix, _)) = at.rsplit_once('/') {
            let known = self.remote.get(prefix).context("unknown Drive parent")?;
            let live = self.client.get(&known.id)?;
            ensure!(
                live.folder()
                    && !live.trashed
                    && live.name == known.name
                    && live.parents == known.parents
                    && live.drive_id == self.scope.drive_id,
                "Google Drive parent moved or changed"
            );
            parent.get_or_insert(live.id);
            at = prefix;
        }
        let root = self.client.get(&self.scope.root_id)?;
        ensure!(
            root.folder() && !root.trashed && root.drive_id == self.scope.drive_id,
            "Google Drive root unavailable"
        );
        Ok(parent.unwrap_or(root.id))
    }

    fn check_child(&self, path: &str, expected: Option<&Item>) -> Result<String> {
        self.check_named_child(path, expected, &upload_name(path, expected)?)
    }

    fn check_named_child(&self, path:&str, expected:Option<&Item>, wire:&str) -> Result<String> {
        let parent = self.parent(path)?;
        let prefix = &path[..path.len()-leaf(path).len()];
        let target = leaf(path).to_lowercase();
        let folded = wire.to_lowercase();
        let mut matched = false;
        // Use one complete physical listing for both checks. A literal
        // x.exe.csy and the encoded x.exe may coexist as distinct siblings.
        for child in self.client.children(self.scope, &parent)? {
            if child.name.to_lowercase() == folded {
                if expected.is_some_and(|item|child.id==item.id&&child.name==item.name
                    &&child.parents==item.parents&&child.drive_id==item.drive_id
                    &&child.mime_type==item.mime_type&&!child.trashed&&!item.trashed
                    &&child.version!=item.version){
                    return Err(SelectedChildVersionChanged.into());
                }
                ensure!(expected.is_some_and(|item| child.same(item)),
                    "Google Drive path changed during sync");
                matched = true;
                continue;
            }
            let known = |name:&str| self.remote.get(&format!("{prefix}{name}"))
                .is_some_and(|old| old.id == child.id && old.name == child.name);
            let prior = if known(&child.name) { Some(child.name.as_str()) }
                else { child.name.rsplit_once('.').map(|(base,_)|base).filter(|s| known(s)) };
            let projected = cloudsync_base::extension_rules::project_leaf(&child.name, child.folder(), prior)?;
            ensure!(projected.to_lowercase() != target, "Google Drive logical name collision");
        }
        ensure!(matched == expected.is_some(), "Google Drive path changed during sync");
        Ok(parent)
    }

    fn transfer(&self,w:&Workspace,path:&str,local:Entry,upload_id:Option<String>,recorded_codec:Option<String>,
        #[cfg(windows)] native:Option<(&str,Option<String>)>)
        -> Result<Transferred> {
        let existing=self.remote.get(path);
        if let Some(id)=upload_id{
            let mut source=media::snapshot(w,path,&local)?;
            let mut upload_size=local.size;
            let mut stored_codec=None;
            if let Some(tx)=self.transforms{
                if let Some((enc,wire_size,codec))=media::encode_snapshot(w,tx,path,&source,local.size)?{
                    source=enc;
                    upload_size=wire_size;
                    stored_codec=Some(codec.to_string());
                }
            }
            let parent=self.check_child(path,existing)?;
            source.verify_held()?;
            if source.projection().is_some() {
                ensure!(w.inspect(path,None,true)?==local,"local projection changed before upload");
            }
            let modified=format_rfc3339(local.modified);
            let mut progress=cloudsync_base::transfer::FileProgress::start(&w.root,path,true,upload_size,Some(&local.file_key));
            let result=self.client.upload_observed(&id,&parent,&upload_name(path,existing)?,existing,source,upload_size,modified.as_deref(),
                &mut |done|progress.position(done))?;
            self.check_child(path,Some(&result))?;
            Ok((local,result,stored_codec,Delivery::Upload,progress))
        }else{
            let item=existing.context("Drive download object missing")?;
            ensure!(w.inspect(path,Some(&local),false)?==local,"Drive destination changed before download");
            #[cfg(windows)]
            if local.kind=="file"{
                let(scope_binding,prior)=native.context("Drive existing native download selection missing")?;
                let(received,new,stored_codec,progress)=super::native_replace::receive_existing(
                    self.client,w,self.scope,scope_binding,path,&local,item,prior.as_deref(),
                    self.transforms,recorded_codec.as_deref(),&||self.check_child(path,Some(item)).map(|_|()))?;
                let delivery=match received{
                    super::native_replace::Received::Unchanged(_)=>Delivery::NativeUnchanged,
                    super::native_replace::Received::Pending(pending)=>Delivery::Native(pending),
                };
                return Ok((new,item.clone(),stored_codec,delivery,progress))
            }
            let (stage,new,detected,progress)=media::download_decoded(
                self.client,w,item,path,path,&local,self.transforms,recorded_codec.as_deref())?;
            let stored_codec=(detected!="plain").then(||detected.to_owned());
            self.check_child(path,Some(item))?;
            Ok((new,item.clone(),stored_codec,Delivery::Legacy(stage),progress))
        }
    }
}

struct Pass<'a> {
    review: &'a mut Review,
    w: &'a Workspace,
    client: &'a Client,
    scope: &'a Scope,
    transforms: Option<&'a cloudsync_base::storage_transforms::WorkspaceTransforms>,
    index: Index,
    #[cfg(windows)]
    native_scope:String,
    rules: Rules,
    delete_local: bool,
    delete_remote: bool,
    local: Entries,
    remote: Tree,
    pending: BTreeMap<String, String>,
    due_reconcile_jobs: Vec<cloudsync_base::storage_transforms::ReconcileJob>,
    empty_file_guard: &'a mut cloudsync_base::empty_file_policy::EmptyFileUploadGuard,
}

impl Pass<'_> {
    fn try_upload(
        &mut self,
        path: &str,
        local: &Entry,
        existing: Option<&Item>,
    ) -> Result<Option<(Item, Option<String>)>> {
        let is_file = local.kind == "file";
        let wire_size = if !is_file || self.transforms.is_some_and(|tx| tx.active_for_path(path).unwrap_or(true)) {
            1
        } else {
            local.size
        };
        let fp = self.w.path(path)?;
        if is_file
            && self.empty_file_guard.should_skip_zero_byte_upload(
                path,
                &fp,
                &local.file_key,
                wire_size,
                cloudsync_base::empty_file_policy::EmptyFileUploadSupport::Supported,
            )
        {
            return Ok(None);
        }
        match self.upload(path, local, existing) {
            Ok(uploaded) => {
                if is_file {
                    self.empty_file_guard.clear_on_success(path, &fp);
                }
                Ok(Some(uploaded))
            }
            Err(e)
                if is_file
                    && self.empty_file_guard.handle_upload_error(
                        path,
                        &fp,
                        &local.file_key,
                        wire_size,
                        &e,
                    ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
    fn prune_uncreated_reservations(&mut self,held:&cloudsync_base::deferred_scan_paths::DeferredScanPaths) -> Result<()> {
        let candidates: Vec<(String, String)> = self
            .pending
            .iter()
            .filter(|(path, id)|!held.related(path) && {
                self.remote.get(*path).is_some_and(|r| r.id != **id)
                    || (!self.local.contains_key(*path) && !self.remote.contains_key(*path))
            })
            .map(|(p, id)| (p.clone(), id.clone()))
            .collect();
        for (path, id) in candidates {
            if !self.client.exists_id(&id)? {
                self.index.unreserve(&path, &id)?;
                self.pending.remove(&path);
            }
        }
        Ok(())
    }

    fn names(&self, base: &Baseline) -> Result<BTreeSet<String>> {
        let mut paths = BTreeSet::new();
        let mut folded = BTreeSet::new();
        for p in self
            .local
            .keys()
            .chain(self.remote.keys())
            .chain(base.keys())
            .chain(self.pending.keys())
        {
            if paths.insert(p.clone()) {
                ensure!(
                    folded.insert(p.to_lowercase()),
                    "Google Drive name collision at {p}"
                );
            }
        }
        for (path, id) in &self.pending {
            ensure!(
                self.remote.get(path).is_none_or(|r| r.id == *id)
                    && !self.remote.iter().any(|(p, r)| r.id == *id && p != path),
                "unresolved Drive creation changed identity or location at {path}"
            );
        }
        for (path, row) in base {
            if row.remote.folder() && !self.rules.excludes(path) {
                ensure!(
                    self.local
                        .get(path)
                        .is_none_or(|v| v.file_key == row.local.file_key)
                        && self.remote.get(path).is_none_or(|v| v.id == row.remote.id),
                    "synchronized folder was replaced at {path}"
                );
            }
        }
        Ok(paths)
    }

    fn view(&self)->RemoteView<'_>{
        RemoteView{client:self.client,scope:self.scope,remote:&self.remote,transforms:self.transforms}
    }

    fn parent(&self,path:&str)->Result<String>{ self.view().parent(path) }
    fn check_child(&self,path:&str,item:Option<&Item>)->Result<String>{
        self.view().check_child(path,item)
    }

    fn reserve_id(&self,path:&str,existing:Option<&Item>)->Result<String>{
        let id = if let Some(item) = existing {
            item.id.clone()
        } else if let Some(id) = self.pending.get(path) {
            id.clone()
        } else {
            let id = self.client.generate_id()?;
            self.index.reserve(path, &id)?;
            id
        };
        Ok(id)
    }

    // Only a one-sided file change can skip the serial decision path.
    // No directory moves, deletes, missing baselines or conflict choices.
    fn ordinary_direction(&self,path:&str,base:Option<&Record>)->Option<bool>{
        let left=self.local.get(path);
        let right=self.remote.get(path);
        if left.is_some_and(|e|e.kind!="file") ||
            right.is_some_and(|r|r.folder()||r.unsupported()) {return None;}
        match (left,right,base) {
            (Some(_),None,None)=>Some(true),
            (None,Some(_),None)=>Some(false),
            (Some(entry),Some(item),Some(prior))
                if !prior.remote.folder() && prior.remote.id==item.id => {
                if entry.same(&prior.local) {
                    (!prior.remote.same_content(item)).then_some(false)
                } else {
                    prior.remote.same(item).then_some(true)
                }
            }
            _=>None,
        }
    }

    fn transfer_batch(&mut self,batch:Vec<(String,bool)>,pool:&mut cloudsync_base::transfer::FileBatches)->Result<Option<anyhow::Error>>{
        let at=|path:&str|format!("Google Drive sync at {path}");
        let mut jobs=Vec::with_capacity(batch.len());
        #[cfg(windows)]
        let native_scope=self.native_scope.as_str();
        for (path,upload) in batch{
            let id=if upload{Some(self.reserve_id(&path,self.remote.get(&path)).with_context(||at(&path))?)}else{None};
            let local=self.local.get(&path).cloned().unwrap_or_default();
            // O(1) point lookup per batch item instead of loading all 10M rows!
            let codec=self.index.get(&path)?.and_then(|r|r.stored_codec);
            #[cfg(windows)]
            let prior=if !upload&&local.kind=="file"{Some(self.index.native_prior_raw(&path)?)}else{None};
            jobs.push((path,local,id,codec,
                #[cfg(windows)] prior));
        }
        let view=self.view();
        let w=self.w;
        let results=pool.run(jobs,|job|{
            #[cfg(windows)]
            let (path,e,id,codec,prior)=job;
            #[cfg(not(windows))]
            let (path,e,id,codec)=job;
            let done=view.transfer(w,&path,e,id,codec,
                #[cfg(windows)] prior.map(|raw|(native_scope,raw))).with_context(||at(&path))?;
            Ok((path,done))
        })?;
        let mut first_deferred = None;
        for result in results{
            let (path,done)=match result {
                Ok(value)=>value,
                Err(e) if cloudsync_base::upload_source::is_deferred(e.as_ref())=>{
                    if first_deferred.is_none(){first_deferred=Some(e);}
                    continue;
                }
                Err(e)=>return Err(e),
            };
            let (local,item)=self.settle_transfer(&path,done).with_context(||at(&path))?;
            self.local.insert(path.clone(),local);
            self.remote.insert(path,item);
        }
        Ok(first_deferred)
    }

    fn settle_transfer(&self,path:&str,(entry,item,stored_codec,delivery,progress):Transferred)->Result<(Entry,Item)>{
        let (local,kind,projected)=match delivery{
            Delivery::Upload=>(entry,"upload",false),
            Delivery::Legacy(stage)=>{
                let old=self.local.get(path).cloned().unwrap_or_default();
                self.check_child(path,Some(&item))?;
                let local=self.apply(path,&old,entry.clone(),Some(stage))?;
                ensure!(local.same(&entry),"local destination changed after download");
                (local,"download",false)
            }
            #[cfg(windows)]
            Delivery::NativeUnchanged=>{
                self.check_child(path,Some(&item))?;
                ensure!(self.w.inspect(path,None,true)?==entry,"Drive same-content destination changed");
                (entry,"download",false)
            }
            #[cfg(windows)]
            Delivery::Native(pending)=>{
                let local=pending.project(self.w,&self.index,self.scope,&item,&||self.check_child(path,Some(&item)).map(|_|()))?;
                ensure!(local.hash==entry.hash&&local.size==entry.size&&local.file_key==entry.file_key,
                    "Drive native projected entry differs");
                (local,"download",true)
            }
        };
        if !projected{
            self.index.put(path,&Record{local:local.clone(),remote:item.clone(),stored_codec})?;
        }
        progress.complete();
        sync_protocol::emit_activity(path,kind,ItemKind::File,local.size,now_unix_secs());
        Ok((local,item))
    }

    fn apply(
        &self,
        path: &str,
        old: &Entry,
        new: Entry,
        stage: Option<media::DownloadStage>,
    ) -> Result<Entry> {
        // Don't create a restart intent for a stale download or deletion.
        ensure!(
            self.w.inspect(path, None, true)? == *old,
            "local destination changed during Google Drive transfer"
        );
        let apply = Apply {
            path: path.into(),
            old: old.clone(),
            new,
            stage: stage.as_ref().map(|s| s.name.clone()).unwrap_or_default(),
            backup: format!("drive-backup-{}", model::new_id()),
        };
        self.index.set_apply(&apply)?;
        if let Some(mut stage) = stage {
            stage.journaled = true;
        }
        self.index.recover_apply(self.w)?;
        self.w.inspect(path, None, true)
    }

    fn remove_empty_folder(&mut self, path: &str, b: &Record) -> Result<()> {
        let local = self.local.get(path).cloned();
        let remote = self.remote.get(path).cloned();
        match (local, remote) {
            (None, Some(item)) if self.delete_remote => {
                ensure!(
                    item.folder() && b.remote.same(&item),
                    "local folder deletion conflicts with remote change"
                );
                self.check_child(path, Some(&item))?;
                ensure!(
                    !self.w.inspect(path, None, true)?.exists(),
                    "local folder reappeared"
                );
                self.client.trash_empty_folder(self.scope, &item)?;
                let after = self.client.get(&item.id)?;
                ensure!(
                    after.trashed && after.same_content(&item),
                    "Drive folder trash not confirmed"
                );
                self.index.remove(path)?;
                self.remote.remove(path);
                sync_protocol::emit_activity(path, "delete", ItemKind::Dir, 0, now_unix_secs());
            }
            (Some(local), None) if self.delete_local => {
                ensure!(
                    local.kind == "dir"
                        && local.same(&b.local)
                        && local.file_key == b.local.file_key,
                    "remote folder removal conflicts with local change"
                );
                let full = self.w.path(path)?;
                ensure!(
                    fs::read_dir(&full)?.next().transpose()?.is_none(),
                    "refusing to delete non-empty local folder"
                );
                self.view().check_named_child(path, None, &b.remote.name)?;
                let current = self.client.get(&b.remote.id)?;
                ensure!(
                    current.trashed
                        && current.folder()
                        && current.parents == b.remote.parents
                        && current.name == b.remote.name
                        && current.drive_id == self.scope.drive_id,
                    "Drive folder absence is not a confirmed trash event"
                );
                self.apply(path, &local, Entry::default(), None)?;
                self.index.remove(path)?;
                self.local.remove(path);
                sync_protocol::emit_activity(path, "delete", ItemKind::Dir, 0, now_unix_secs());
            }
            _ => {}
        }
        Ok(())
    }

    fn upload(&self, path: &str, local: &Entry, existing: Option<&Item>) -> Result<(Item, Option<String>)> {
        let mut stored_codec = None;
        let snapshot = if local.kind == "file" {
            let mut source = media::snapshot(self.w, path, local)?;
            let mut upload_size = local.size;
            if let Some(tx) = self.transforms {
                if let Some((enc, wire_size, codec)) =
                    media::encode_snapshot(self.w, tx, path, &source, local.size)?
                {
                    source = enc;
                    upload_size = wire_size;
                    stored_codec = Some(codec.to_string());
                }
            }
            Some((source, upload_size))
        } else {
            None
        };
        let id = self.reserve_id(path, existing)?;
        let parent = if local.kind == "dir" {
            self.view().check_named_child(path, existing, leaf(path))?
        } else {
            self.check_child(path, existing)?
        };
        if let Some((source, _)) = &snapshot {
            source.verify_held()?;
            if source.projection().is_some() {
                ensure!(self.w.inspect(path, None, true)? == *local, "local projection changed before upload");
            }
        } else {
            ensure!(self.w.inspect(path, None, true)? == *local, "local directory changed before upload");
        }
        let mut progress = None;
        let result = if let Some((source, upload_size)) = snapshot {
            let modified_time = format_rfc3339(local.modified);
            let mut transfer = cloudsync_base::transfer::FileProgress::start(
                &self.w.root, path, true, upload_size, Some(&local.file_key),
            );
            let uploaded = self.client.upload_observed(
                &id,
                &parent,
                &upload_name(path,existing)?,
                existing,
                source,
                upload_size,
                modified_time.as_deref(),
                &mut |done| transfer.position(done),
            )?;
            progress = Some(transfer);
            uploaded
        } else {
            ensure!(existing.is_none(), "cannot replace Drive folder");
            self.client.create_folder(&id, &parent, leaf(path))?
        };
        self.check_child(path, Some(&result))?;
        if let Some(progress) = progress { progress.complete(); }
        if local.kind == "file" {
            sync_protocol::emit_activity(
                path,
                "upload",
                ItemKind::File,
                local.size,
                now_unix_secs(),
            );
        } else {
            sync_protocol::emit_activity(path, "create", ItemKind::Dir, 0, now_unix_secs());
        }
        Ok((result, stored_codec))
    }

    fn pull(&self, path: &str, old: &Entry, item: &Item, recorded_codec: Option<&str>) -> Result<(Entry, Option<String>,bool)> {
        #[cfg(windows)]
        if old.kind=="file"&&!item.folder(){
            let prior=self.index.native_prior_raw(path)?;
            let(received,_entry,codec,progress)=super::native_replace::receive_existing(
                self.client,self.w,self.scope,&self.native_scope,path,old,item,prior.as_deref(),
                self.transforms,recorded_codec,&||self.check_child(path,Some(item)).map(|_|()))?;
            let(local,projected)=match received{
                super::native_replace::Received::Unchanged(local)=>{
                    self.check_child(path,Some(item))?;
                    ensure!(self.w.inspect(path,None,true)?==local,"Drive same-content destination changed");
                    (local,false)
                }
                super::native_replace::Received::Pending(pending)=>{
                    let local=pending.project(self.w,&self.index,self.scope,item,&||self.check_child(path,Some(item)).map(|_|()))?;
                    (local,true)
                }
            };
            progress.complete();
            sync_protocol::emit_activity(path,"download",ItemKind::File,local.size,now_unix_secs());
            return Ok((local,codec,projected))
        }
        let mut stored_codec = None;
        let (stage, new, transfer) = if item.folder() {
            ensure!(
                item.same(&self.client.get(&item.id)?),
                "Google Drive folder changed"
            );
            (None, Entry::directory(), None)
        } else {
            ensure!(
                self.w.inspect(path, Some(old), false)? == *old,
                "local destination changed before Google Drive transfer"
            );
            let (stage,new,detected,transfer)=media::download_decoded(
                self.client,self.w,item,path,path,old,self.transforms,recorded_codec)?;
            if detected!="plain"{stored_codec=Some(detected.to_owned());}
            (Some(stage), new, Some(transfer))
        };
        self.check_child(path, Some(item))?;
        let local = self.apply(path, old, new.clone(), stage)?;
        ensure!(local.same(&new), "local destination changed after download");
        if let Some(transfer) = transfer { transfer.complete(); }
        if item.folder() {
            sync_protocol::emit_activity(path, "create", ItemKind::Dir, 0, now_unix_secs());
        } else {
            sync_protocol::emit_activity(
                path,
                "download",
                ItemKind::File,
                local.size,
                now_unix_secs(),
            );
        }
        Ok((local, stored_codec,false))
    }

    // Publish the verified remote bytes at a fresh sibling before replacing
    // the primary. A crash leaves the sibling as an ordinary local addition.
    fn preserve_remote_copy(&mut self, path: &str, item: &Item, recorded_codec: Option<&str>) -> Result<()> {
        let copy = cloudsync_base::sync_decision::sibling(path)?;
        ensure!(!self.rules.excludes(&copy) && !self.local.contains_key(&copy)
            && !self.remote.contains_key(&copy), "conflict copy unavailable");
        self.check_child(&copy, None)?;
        // Selected codec belongs to the original path; only progress and
        // publication use the new conflict destination.
        let (stage,new,_,progress)=media::download_decoded(
            self.client,self.w,item,&copy,path,&Entry::default(),self.transforms,recorded_codec)?;
        self.check_child(path, Some(item))?;
        let saved = self.apply(&copy, &Entry::default(), new.clone(), Some(stage))?;
        ensure!(saved.same(&new), "local conflict copy changed");
        progress.complete();
        sync_protocol::emit_activity(&copy,"conflict",ItemKind::File,saved.size,now_unix_secs());
        self.local.insert(copy, saved);
        Ok(())
    }

    fn reconcile(&mut self, path: &str, base: Option<&Record>) -> Result<()> {
        let mut local = self.local.get(path).cloned().unwrap_or_default();
        let mut remote = self.remote.get(path).cloned();
        if let Some(item) = &remote {
            if item.unsupported() {
                ensure!(
                    !local.exists() && base.is_none(),
                    "unsupported native Google object collides with a synchronized path"
                );
                return Ok(());
            }
            ensure!(
                base.is_none_or(|b| b.remote.id == item.id && b.remote.folder() == item.folder()),
                "Google Drive identity or type changed"
            );
            ensure!(
                !local.exists() || item.folder() == (local.kind == "dir"),
                "file and directory conflict"
            );
        }
        let mut stored_codec = base.and_then(|b| b.stored_codec.clone());
        let mut projected=false;
        match (local.exists(), remote.as_ref(), base) {
            (false, None, None) => {
                if let Some(id) = self.pending.get(path).cloned() {
                    if !self.client.exists_id(&id)? {
                        self.index.unreserve(path, &id)?;
                        self.pending.remove(path);
                    }
                }
                return Ok(());
            }
            (false, None, Some(_)) => return self.index.remove(path),
            (true, None, None) => {
                let Some((item, codec)) = self.try_upload(path, &local, None)? else {
                    return Ok(());
                };
                remote = Some(item);
                stored_codec = codec;
            }
            (false, Some(item), None) => {
                let (entry, codec,settled) = self.pull(path, &local, item, stored_codec.as_deref())?;
                projected=settled;
                local = entry;
                stored_codec = codec;
            }
            (false, Some(item), Some(b)) => {
                ensure!(
                    b.remote.same(item),
                    "local deletion conflicts with remote change"
                );
                if self.delete_remote {
                    self.check_child(path, Some(item))?;
                    ensure!(
                        !self.w.inspect(path, None, true)?.exists(),
                        "local file reappeared"
                    );
                    self.client.trash(item)?;
                    let after = self.client.get(&item.id)?;
                    ensure!(
                        after.trashed && after.same_content(item),
                        "Drive trash not confirmed"
                    );
                    self.index.remove(path)?;
                    self.remote.remove(path);
                    let size = item
                        .size
                        .as_deref()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    sync_protocol::emit_activity(
                        path,
                        "delete",
                        if item.folder() {
                            ItemKind::Dir
                        } else {
                            ItemKind::File
                        },
                        size,
                        now_unix_secs(),
                    );
                }
                return Ok(());
            }
            (true, None, Some(b)) => {
                ensure!(
                    local.same(&b.local),
                    "remote removal conflicts with local change"
                );
                if self.delete_local {
                    ensure!(
                        local.file_key == b.local.file_key,
                        "local object was replaced"
                    );
                    self.view().check_named_child(path, None, &b.remote.name)?;
                    let current = self.client.get(&b.remote.id)?;
                    ensure!(
                        current.trashed
                            && current.same_content(&b.remote)
                            && current.parents == b.remote.parents
                            && current.name == b.remote.name
                            && current.drive_id == self.scope.drive_id,
                        "Drive absence is not a confirmed trash event"
                    );
                    self.apply(path, &local, Entry::default(), None)?;
                    self.index.remove(path)?;
                    self.local.remove(path);
                    sync_protocol::emit_activity(
                        path,
                        "delete",
                        if local.kind == "dir" {
                            ItemKind::Dir
                        } else {
                            ItemKind::File
                        },
                        local.size,
                        now_unix_secs(),
                    );
                }
                return Ok(());
            }
            (true, Some(item), old) => {
                if !item.folder() {
                    let unchanged = old.is_some_and(|b| b.local.same(&local));
                    let same_remote = old.is_some_and(|b| b.remote.same_content(item));
                    let reconcile_now = !self.due_reconcile_jobs.is_empty() && {
                        let desired = self
                            .transforms
                            .and_then(|t| t.codec_tag_for_path(path).ok())
                            .unwrap_or("plain");
                        self.due_reconcile_jobs
                            .iter()
                            .any(|j| cloudsync_base::storage_transforms::job_matches_file(j, path))
                            && cloudsync_base::storage_transforms::codec_mismatch(
                                stored_codec.as_deref(),
                                desired,
                            )
                    };
                    if !unchanged || !same_remote || reconcile_now {
                        if reconcile_now && unchanged && same_remote && old.is_some_and(|b| b.remote.same(item)) {
                            let Some((uploaded, codec)) = self.try_upload(path, &local, Some(item))? else {
                                return Ok(());
                            };
                            remote = Some(uploaded);
                            stored_codec = codec;
                        } else if unchanged {
                            let (entry, codec,settled) = self.pull(path, &local, item, stored_codec.as_deref())?;
                projected=settled;
                            local = entry;
                            stored_codec = codec;
                        } else if same_remote && old.is_some_and(|b| b.remote.same(item)) {
                            let Some((uploaded, codec)) = self.try_upload(path, &local, Some(item))? else {
                                return Ok(());
                            };
                            remote = Some(uploaded);
                            stored_codec = codec;
                        } else {
                            let same = stored_codec.as_deref().is_none_or(|c| c.is_empty() || c == "plain")
                                && !self.transforms.is_some_and(|tx| tx.active_for_path(path).unwrap_or(true))
                                && media::matches_local(self.w,path,&local,item)?;
                            if !same {
                                let fp = self.w.root.join(path);
                                cloudsync_base::platform::publish_file_feedback(&fp, cloudsync_base::platform::FileFeedback::Conflict);
                                cloudsync_base::platform::refresh_file(&fp);
                            }
                            if !same {
                                ensure!(self.review.active(), "content conflict, both versions retained");
                                let remote_time = item.modified_time.as_deref()
                                    .and_then(super::parse_rfc3339)
                                    .and_then(|v| v.duration_since(UNIX_EPOCH).ok())
                                    .map_or(0, |d| d.as_secs() as i64);
                                let metadata = ReviewItem::capture(&(&local,item,old),
                                    local.modified / 1_000_000_000, remote_time, local.size,
                                    item.size.as_deref().and_then(|s|s.parse().ok()).unwrap_or(0))?;
                                let Some(choice) = self.review.file(path,metadata)? else { return Ok(()) };
                                match choice {
                                    Choice::Remote => {
                                        let (entry, codec,settled) = self.pull(path, &local, item, stored_codec.as_deref())?;
                projected=settled;
                                        local = entry;
                                        stored_codec = codec;
                                    }
                                    Choice::Both | Choice::Local => {
                                        if choice == Choice::Both {
                                            self.preserve_remote_copy(path, item, stored_codec.as_deref())?;
                                        }
                                        let Some((uploaded, codec)) = self.try_upload(path, &local, Some(item))? else {
                                            return Ok(());
                                        };
                                        remote = Some(uploaded);
                                        stored_codec = codec;
                                    }
                                    Choice::Latest => unreachable!(),
                                }
                                let fp = self.w.path(path)?;
                                cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                cloudsync_base::platform::refresh_file(&fp);
                            }
                        }
                    }
                }
            }
        }
        let remote = remote.context("missing Google Drive result")?;
        if !projected&&base.is_none_or(|b| b.local != local || !b.remote.same(&remote) || b.stored_codec != stored_codec) {
            self.index.put(
                path,
                &Record {
                    local: local.clone(),
                    remote: remote.clone(),
                    stored_codec,
                },
            )?;
        }
        self.local.insert(path.into(), local);
        self.remote.insert(path.into(), remote);
        Ok(())
    }

    fn relocate_one(&mut self, base: &Baseline,held:&cloudsync_base::deferred_scan_paths::DeferredScanPaths) -> Result<bool> {
        let by_id: HashMap<_, _> = self
            .remote
            .iter()
            .map(|(p, r)| (r.id.clone(), p.clone()))
            .collect();
        let mut by_key: HashMap<&str, Vec<&String>> = HashMap::new();
        for (p, e) in &self.local {
            by_key.entry(&e.file_key).or_default().push(p);
        }
        for (old, row) in base {
            let remote = by_id.get(&row.remote.id);
            let local_paths=by_key.get(row.local.file_key.as_str());
            if held.related(old)||remote.is_some_and(|path|held.related(path))
                ||local_paths.is_some_and(|paths|paths.iter().any(|path|held.related(path))){continue;}
            // A rename over another tracked file, swap, or rename followed
            // by reusing the old path must never degrade to upload + trash.
            let local = match by_key.get(row.local.file_key.as_str()).map(Vec::as_slice) {
                Some([path]) if *path != old => {
                    ensure!(
                        !base.contains_key(*path) && !self.local.contains_key(old),
                        "occupied or reused local Drive move path at {old}"
                    );
                    Some(*path)
                }
                Some(paths) if paths.len() > 1 => bail!("ambiguous local Drive move at {old}"),
                _ => self.local.contains_key(old).then_some(old),
            };
            let new = match (local, remote) {
                (Some(a), Some(b)) if a != old || b != old => {
                    ensure!(
                        a == old || b == old || a == b,
                        "conflicting Google Drive moves at {old}"
                    );
                    if a == old {
                        b
                    } else {
                        a
                    }
                }
                (None, Some(p)) | (Some(p), None) if p != old => {
                    bail!("Google Drive removal conflicts with move at {old}")
                }
                _ => continue,
            }
            .clone();
            let from_local = local == Some(old);
            let from_remote = remote == Some(old);
            reconcile::validate_paths(old, &new)?;
            ensure!(
                !base.contains_key(&new)
                    && !self.pending.keys().any(|path| under(path, &new))
                    && !self.rules.intersects(old)
                    && !self.rules.intersects(&new),
                "Drive move overlaps an existing or excluded path at {old}"
            );
            for path in self
                .local
                .keys()
                .chain(self.remote.keys())
                .chain(base.keys())
            {
                if under(path, old) || under(path, &new) {
                    let suffix = path
                        .strip_prefix(old)
                        .filter(|s| s.is_empty() || s.starts_with('/'))
                        .unwrap_or_else(|| &path[new.len()..]);
                    ensure!(
                        !self.rules.excludes(&format!("{old}{suffix}"))
                            && !self.rules.excludes(&format!("{new}{suffix}")),
                        "Drive move includes an excluded path"
                    );
                }
            }
            let local_path = if from_local { old } else { &new };
            let remote_path = if from_remote { old } else { &new };
            let entry = self.local[local_path].clone();
            let item = self.remote[remote_path].clone();
            ensure!(
                entry.file_key == row.local.file_key
                    && entry.same(&row.local)
                    && item.same_content(&row.remote),
                "Google Drive move conflicts with an edit at {old}"
            );
            ensure!(
                !self.local.contains_key(if from_local { &new } else { old })
                    && !self
                        .remote
                        .contains_key(if from_remote { &new } else { old }),
                "occupied Drive move destination at {new}"
            );
            // A user can create the destination folder and move a file into
            // it between scans. Create only new, unambiguous ancestors first.
            for (i, _) in new.match_indices('/') {
                let parent = &new[..i];
                if !self.local.contains_key(parent) || !self.remote.contains_key(parent) {
                    ensure!(
                        !base.contains_key(parent)
                            && !base.values().any(|b| self
                                .local
                                .get(parent)
                                .is_some_and(|l| l.file_key == b.local.file_key)
                                || self.remote.get(parent).is_some_and(|r| r.id == b.remote.id)),
                        "Drive destination parent also moved"
                    );
                    self.reconcile(parent, None)?;
                }
            }
            self.check_child(remote_path, Some(&item))?;
            ensure!(
                self.w.inspect(local_path, None, true)? == entry,
                "local object changed during move"
            );
            let moved = if from_remote {
                ensure!(row.remote.same(&item), "Drive revision changed before move");
                let wire = if item.folder() {std::borrow::Cow::Borrowed(leaf(&new))}
                    else if leaf(old)==leaf(&new) {std::borrow::Cow::Borrowed(item.name.as_str())}
                    else {cloudsync_base::extension_rules::plain_file(leaf(&new))?};
                let parent = self.view().check_named_child(&new, None, &wire)?;
                let result = self.client.move_item(&item, &parent, &wire)?;
                self.check_child(&new, Some(&result))?;
                result
            } else {
                ensure!(
                    item.same(&self.client.get(&item.id)?),
                    "Drive object changed during move"
                );
                if from_local {
                    rename::rename_no_replace(&self.w.path(old)?, &self.w.path(&new)?)?;
                }
                item
            };
            ensure!(
                self.w.inspect(&new, None, true)? == entry,
                "moved file no longer matches"
            );
            self.index.relocate(old, &new, &moved)?;
            let kind = if entry.kind == "dir" {
                ItemKind::Dir
            } else {
                ItemKind::File
            };
            let size = entry.size;
            if from_local {
                rekey(&mut self.local, old, &new);
            }
            if from_remote {
                rekey(&mut self.remote, old, &new);
                self.remote.insert(new.clone(), moved);
            }
            sync_protocol::emit_activity(&new, "move", kind, size, now_unix_secs());
            return Ok(true);
        }
        Ok(false)
    }
}

fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap()
}
fn rekey<T>(entries: &mut BTreeMap<String, T>, old: &str, new: &str) {
    let paths = entries
        .keys()
        .filter(|p| under(p, old))
        .cloned()
        .collect::<Vec<_>>();
    for path in paths {
        let value = entries.remove(&path).unwrap();
        entries.insert(format!("{}{}", new, &path[old.len()..]), value);
    }
}
