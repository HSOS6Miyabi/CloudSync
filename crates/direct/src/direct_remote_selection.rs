//! Scoped Direct selective-sync directory browser, search, single-use
//! pagination (`continuation`), and revision-checked policy editor across
//! Local, S3, WebDAV, and SFTP destinations (merging local + remote folders).

use crate::remote_store::OpenDirectStore;
use cloudsync_base::allow_roots::{Binding, LocalPolicyStore, Outcome, Policy, Proposal, Selection};
use cloudsync_base::model::{self, Workspace};
use crate::remote_store::{Config, Store};
use anyhow::{ensure, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;

pub const DEFAULT_PAGE_SIZE: usize = 256;
const MAX_NODES: usize = 100_000;
const MAX_DEPTH: usize = 128;
const MAX_PENDING: usize = 128;
const SEARCH_DIR_BUDGET: usize = 512;
const MAX_FRAME_BYTES: u64 = 1024 * 1024 + 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectFolderNode {
    pub cursor: String,
    pub relative: String,
    pub label: String,
    pub has_children: bool,
    pub presence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectFolderQuery {
    pub parent_cursor: String,
    #[serde(default)]
    pub continuation: String,
    #[serde(default)]
    pub search: String,
    #[serde(default)]
    pub page_size: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectFolderPage {
    pub binding: Binding,
    pub parent_cursor: String,
    pub search: String,
    pub entries: Vec<DirectFolderNode>,
    pub continuation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectSelectionPreview {
    pub expected_revision: u64,
    pub default_include: bool,
    pub added_or_changed: usize,
    pub removed: usize,
}

struct NodeRecord {
    node: DirectFolderNode,
    parent: Option<String>,
    local_rel: String,
    remote_rel: String,
    has_local: bool,
    has_remote: bool,
    depth: usize,
}

struct SearchState {
    queue: VecDeque<String>,
    matches: VecDeque<String>,
}

enum PendingWork {
    Children { ordered: Vec<String>, offset: usize },
    Search(SearchState),
}

struct PendingStream {
    parent_cursor: String,
    search: String,
    page_size: usize,
    work: PendingWork,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReviewedProposal {
    expected: u64,
    selection: Selection,
}

fn random_token() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("random token unavailable"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn selection_entries(selection: &Selection) -> BTreeMap<String, bool> {
    match selection {
        Selection::All => BTreeMap::new(),
        Selection::Only(roots) => roots.iter().cloned().map(|p| (p, true)).collect(),
        Selection::Overrides { prefix, .. } => prefix.iter().cloned().collect(),
    }
}

fn selection_default_include(selection: &Selection) -> bool {
    match selection {
        Selection::All => true,
        Selection::Only(_) => false,
        Selection::Overrides {
            default_include, ..
        } => *default_include,
    }
}

pub struct DirectRemoteSelectionSession {
    w: Workspace,
    store: Option<Store>,
    policy_store: LocalPolicyStore,
    binding: Binding,
    root_cursor: String,
    nodes: BTreeMap<String, NodeRecord>,
    by_folded: BTreeMap<String, String>,
    pending: BTreeMap<String, PendingStream>,
    reviewed: Option<ReviewedProposal>,
    name_cipher: Option<(
        wps365_sdk::RcloneNameCipher,
        wps365_sdk::NameEncryptionMode,
        wps365_sdk::NameEncoding,
    )>,
    closed: bool,
}

impl DirectRemoteSelectionSession {
    /// Open an authorized disconnected Direct workspace (holding exclusive instance locks)
    /// and optionally attach its verified Direct storage backend to merge remote folders.
    pub fn open(root: &Path, state: &Path, config: Option<&Config>) -> Result<Self> {
        let preflight = crate::direct::Direct::preflight_index(root, state, false)?;
        ensure!(
            !preflight.is_fresh(),
            "Direct workspace must be initialized before editing selective sync"
        );
        let w = Workspace::open(root, state)?;
        // Reject retained WAL/SHM/journal sidecars on disconnected index before reading binding
        for suffix in ["direct.db-wal", "direct.db-shm", "direct.db-journal"] {
            ensure!(
                !w.state.join(suffix).exists(),
                "Direct index has recovery sidecars; run normal synchronization/recovery first"
            );
        }
        let snap = tempfile::Builder::new()
            .prefix("cs-direct-select-meta-")
            .tempdir()?;
        fs::copy(w.state.join("direct.db"), snap.path().join("direct.db"))?;
        let db = Connection::open_with_flags(
            snap.path().join("direct.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
        let meta = |key: &str| -> Result<String> {
            Ok(db.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))?)
        };
        ensure!(
            meta("root")? == w.root.to_string_lossy(),
            "Direct index belongs to another workspace root"
        );
        let epoch = meta("epoch")?;
        let destination = meta("direct_destination")?;
        let owner = serde_json::to_vec(&json!({"version": 1, "workspace": epoch}))?;
        drop(db);

        let store = if let Some(cfg) = config {
            ensure!(
                cfg.destination_fingerprint()? == destination,
                "storage configuration does not match Direct workspace destination binding"
            );
            let s = cfg.open_direct()?;
            s.check_disjoint(&w.root, &w.state)?;
            ensure!(
                s.direct_owner_marker_matches(".cloudsync-direct/owner.json", &owner)?,
                "remote storage owner does not match Direct workspace"
            );
            Some(s)
        } else {
            None
        };

        let root_identity =
            model::digest(format!("{}\0{destination}", w.root.display()).as_bytes());
        let binding = Binding::new("direct", &epoch, &root_identity)
            .map_err(|e| anyhow::anyhow!("invalid Direct selection binding: {e:?}"))?;
        let policy_store = LocalPolicyStore::open(w.state.clone(), binding.clone())
            .map_err(|e| anyhow::anyhow!("open Direct selection policy store: {e:?}"))?;
        let root_cursor = random_token()?;
        let label = w
            .root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Workspace")
            .to_owned();
        let root_node = DirectFolderNode {
            cursor: root_cursor.clone(),
            relative: String::new(),
            label,
            has_children: true,
            presence: if store.is_some() {
                "both".into()
            } else {
                "local".into()
            },
        };
        let mut nodes = BTreeMap::new();
        nodes.insert(
            root_cursor.clone(),
            NodeRecord {
                node: root_node,
                parent: None,
                local_rel: String::new(),
                remote_rel: String::new(),
                has_local: true,
                has_remote: store.is_some(),
                depth: 0,
            },
        );
        let by_folded = BTreeMap::from([(String::new(), root_cursor.clone())]);
        Ok(Self {
            w,
            store,
            policy_store,
            binding,
            root_cursor,
            nodes,
            by_folded,
            pending: BTreeMap::new(),
            reviewed: None,
            name_cipher: None,
            closed: false,
        })
    }

    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    pub fn root_node(&self) -> &DirectFolderNode {
        &self.nodes[&self.root_cursor].node
    }

    /// Configure or clear an optional transient `rclone` / `OpenList` directory-name
    /// decryption key used during directory search. Passing an empty `password` or
    /// `mode = "off"` clears the active cipher and reverts to raw-name matching only.
    pub fn set_name_decryption(
        &mut self,
        binding: &Binding,
        password: &str,
        password2: Option<&str>,
        mode_spec: &str,
    ) -> Result<bool> {
        self.check_active(binding)?;
        self.pending.retain(|_, p| p.search.is_empty());
        if password.is_empty() {
            self.name_cipher = None;
            return Ok(false);
        }
        let (mode, encoding) = wps365_sdk::NameEncryptionMode::parse_mode_and_encoding(mode_spec)?;
        if mode == wps365_sdk::NameEncryptionMode::Off {
            self.name_cipher = None;
            return Ok(false);
        }
        let cipher = wps365_sdk::RcloneNameCipher::new(
            password,
            password2.filter(|s| !s.is_empty()),
        )?;
        self.name_cipher = Some((cipher, mode, encoding));
        Ok(true)
    }

    pub fn policy(&self) -> Result<Policy> {
        ensure!(!self.closed, "selection session closed");
        let p = self
            .policy_store
            .load()
            .map_err(|e| anyhow::anyhow!("load selection policy: {e:?}"))?;
        ensure!(p.binding() == &self.binding, "selection policy binding mismatch");
        Ok(p)
    }

    fn fresh_token(&self) -> Result<String> {
        for _ in 0..8 {
            let t = random_token()?;
            if !self.nodes.contains_key(&t) && !self.pending.contains_key(&t) {
                return Ok(t);
            }
        }
        anyhow::bail!("unable to allocate unique cursor token")
    }

    fn check_active(&self, binding: &Binding) -> Result<()> {
        ensure!(!self.closed, "selection session is stale/closed");
        ensure!(binding == &self.binding, "selection binding wrong scope");
        self.w.verify()?;
        Ok(())
    }

    fn enumerate_direct_children(&mut self, cursor: &str) -> Result<Vec<String>> {
        let rec = self
            .nodes
            .get(cursor)
            .context("unknown parent folder cursor")?;
        ensure!(rec.depth < MAX_DEPTH, "directory tree depth limit exceeded");
        let depth = rec.depth + 1;
        let parent_folded = rec.node.relative.clone();
        let parent_local_rel = rec.local_rel.clone();
        let parent_remote_rel = rec.remote_rel.clone();
        let check_local = rec.has_local;
        let check_remote = rec.has_remote;

        // folded_leaf -> (label, local_leaf, remote_leaf, has_local, has_remote)
        let mut merged = BTreeMap::<String, (String, String, String, bool, bool)>::new();

        if check_local {
            let dir_path = if parent_local_rel.is_empty() {
                self.w.root.clone()
            } else {
                self.w.path(&parent_local_rel)?
            };
            if let Ok(iter) = fs::read_dir(&dir_path) {
                for entry in iter {
                    let entry = entry?;
                    let meta = fs::symlink_metadata(entry.path())?;
                    if !meta.is_dir() || meta.file_type().is_symlink() {
                        continue;
                    }
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        if meta.file_attributes() & 0x400 != 0 {
                            continue;
                        }
                    }
                    let Ok(name) = entry.file_name().into_string() else {
                        continue;
                    };
                    if name == "."
                        || name == ".."
                        || name.eq_ignore_ascii_case(model::WORK)
                        || name.contains('/')
                        || !model::valid_path(&name)
                    {
                        continue;
                    }
                    let folded = name.to_lowercase();
                    ensure!(
                        !merged.contains_key(&folded),
                        "ambiguous case-colliding local directory: {name}"
                    );
                    merged.insert(folded, (name.clone(), name, String::new(), true, false));
                }
            }
        }

        if check_remote {
            if let Some(store) = &self.store {
                let remote_dir = if parent_remote_rel.is_empty() {
                    "files".to_owned()
                } else {
                    format!("files/{parent_remote_rel}")
                };
                for (child, is_dir) in store.direct_list_children(&remote_dir)? {
                    if !is_dir {
                        continue;
                    }
                    let prefix = format!("{remote_dir}/");
                    let Some(leaf) = child.strip_prefix(&prefix) else {
                        continue;
                    };
                    if leaf.is_empty()
                        || leaf.contains('/')
                        || leaf.eq_ignore_ascii_case(model::WORK)
                        || leaf.to_ascii_lowercase().starts_with(".cloudsync-upload-")
                        || !model::valid_path(leaf)
                    {
                        continue;
                    }
                    let folded = leaf.to_lowercase();
                    if let Some(existing) = merged.get_mut(&folded) {
                        ensure!(
                            !existing.4,
                            "ambiguous case-colliding remote directory: {leaf}"
                        );
                        existing.2 = leaf.to_owned();
                        existing.4 = true;
                    } else {
                        merged.insert(
                            folded,
                            (
                                leaf.to_owned(),
                                leaf.to_owned(),
                                leaf.to_owned(),
                                false,
                                true,
                            ),
                        );
                    }
                }
            }
        }

        let mut keys = Vec::with_capacity(merged.len());
        for (folded_leaf, (label, local_leaf, remote_leaf, has_l, has_r)) in merged {
            let rel_folded = if parent_folded.is_empty() {
                folded_leaf
            } else {
                format!("{parent_folded}/{folded_leaf}")
            };
            ensure!(model::valid_path(&rel_folded), "invalid folder path");
            let local_rel = if parent_local_rel.is_empty() {
                local_leaf.clone()
            } else {
                format!("{parent_local_rel}/{local_leaf}")
            };
            let remote_leaf_eff = if remote_leaf.is_empty() {
                &local_leaf
            } else {
                &remote_leaf
            };
            let remote_rel = if parent_remote_rel.is_empty() {
                remote_leaf_eff.clone()
            } else {
                format!("{parent_remote_rel}/{remote_leaf_eff}")
            };
            let presence = match (has_l, has_r) {
                (true, true) => "both",
                (true, false) => "local",
                (false, true) => "remote",
                (false, false) => unreachable!(),
            }
            .to_owned();

            if let Some(existing_key) = self.by_folded.get(&rel_folded).cloned() {
                if let Some(rec) = self.nodes.get_mut(&existing_key) {
                    rec.has_local = has_l;
                    rec.has_remote = has_r;
                    rec.local_rel = local_rel;
                    rec.remote_rel = remote_rel;
                    rec.node.presence = presence;
                }
                keys.push(existing_key);
                continue;
            }
            ensure!(self.nodes.len() < MAX_NODES, "directory count exceeds limit");
            let key = self.fresh_token()?;
            let node = DirectFolderNode {
                cursor: key.clone(),
                relative: rel_folded.clone(),
                label,
                has_children: true,
                presence,
            };
            self.by_folded.insert(rel_folded, key.clone());
            self.nodes.insert(
                key.clone(),
                NodeRecord {
                    node,
                    parent: Some(cursor.to_owned()),
                    local_rel,
                    remote_rel,
                    has_local: has_l,
                    has_remote: has_r,
                    depth,
                },
            );
            keys.push(key);
        }
        keys.sort_by(|a, b| self.nodes[a].node.relative.cmp(&self.nodes[b].node.relative));
        Ok(keys)
    }

    pub fn load(&mut self, binding: &Binding, query: DirectFolderQuery) -> Result<DirectFolderPage> {
        self.check_active(binding)?;
        let page_size = query.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
        ensure!(
            (1..=DEFAULT_PAGE_SIZE).contains(&page_size),
            "invalid page_size (must be 1..=256)"
        );
        ensure!(
            query.search.len() <= 1024
                && !query.search.chars().any(char::is_control)
                && self.nodes.contains_key(&query.parent_cursor),
            "invalid directory search or unknown parent_cursor"
        );
        ensure!(
            query.search.is_empty() || query.parent_cursor == self.root_cursor,
            "directory search must target root_cursor"
        );

        let mut work = if query.continuation.is_empty() {
            self.pending.retain(|_, p| {
                if query.search.is_empty() {
                    !p.search.is_empty() || p.parent_cursor != query.parent_cursor
                } else {
                    p.search.is_empty()
                }
            });
            if query.search.is_empty() {
                PendingWork::Children {
                    ordered: self.enumerate_direct_children(&query.parent_cursor)?,
                    offset: 0,
                }
            } else {
                PendingWork::Search(SearchState {
                    queue: VecDeque::from([self.root_cursor.clone()]),
                    matches: VecDeque::new(),
                })
            }
        } else {
            // Single-use continuation token: consume immediately before checking query match
            let stream = self
                .pending
                .remove(&query.continuation)
                .context("stale or already-consumed continuation token")?;
            ensure!(
                stream.parent_cursor == query.parent_cursor
                    && stream.search == query.search
                    && stream.page_size == page_size,
                "continuation token scope/query mismatch"
            );
            stream.work
        };

        let mut out_keys = Vec::new();
        let has_more = match &mut work {
            PendingWork::Children { ordered, offset } => {
                let end = ordered.len().min(offset.saturating_add(page_size));
                out_keys.extend_from_slice(&ordered[*offset..end]);
                *offset = end;
                end < ordered.len()
            }
            PendingWork::Search(search) => {
                let needle = query.search.to_lowercase();
                let mut visited = 0usize;
                while search.matches.len() < page_size && visited < SEARCH_DIR_BUDGET {
                    let Some(parent) = search.queue.pop_front() else {
                        break;
                    };
                    let children = self.enumerate_direct_children(&parent)?;
                    for key in children {
                        let rec = &self.nodes[&key];
                        let n = &rec.node;
                        let mut matched = n.relative.contains(&needle)
                            || n.label.to_lowercase().contains(&needle);
                        if !matched {
                            if let Some((cipher, mode, encoding)) = &self.name_cipher {
                                let exact_rel = if rec.has_remote && !rec.remote_rel.is_empty() {
                                    &rec.remote_rel
                                } else if !rec.local_rel.is_empty() {
                                    &rec.local_rel
                                } else {
                                    &n.relative
                                };
                                let dec_label =
                                    cipher.decrypt_segment_lossy(&n.label, *mode, *encoding);
                                let dec_rel =
                                    cipher.decrypt_path_lossy(exact_rel, *mode, *encoding);
                                matched = dec_label.to_lowercase().contains(&needle)
                                    || dec_rel.to_lowercase().contains(&needle);
                            }
                        }
                        if matched {
                            search.matches.push_back(key.clone());
                        }
                        search.queue.push_back(key);
                    }
                    visited += 1;
                }
                for _ in 0..page_size {
                    if let Some(k) = search.matches.pop_front() {
                        out_keys.push(k);
                    } else {
                        break;
                    }
                }
                !search.matches.is_empty() || !search.queue.is_empty()
            }
        };

        let continuation = if has_more {
            ensure!(self.pending.len() < MAX_PENDING, "too many pending streams");
            let token = self.fresh_token()?;
            self.pending.insert(
                token.clone(),
                PendingStream {
                    parent_cursor: query.parent_cursor.clone(),
                    search: query.search.clone(),
                    page_size,
                    work,
                },
            );
            token
        } else {
            String::new()
        };

        let entries = out_keys
            .into_iter()
            .map(|k| self.nodes[&k].node.clone())
            .collect();
        Ok(DirectFolderPage {
            binding: self.binding.clone(),
            parent_cursor: query.parent_cursor,
            search: query.search,
            entries,
            continuation,
        })
    }

    /// Ensure a slash-separated relative folder path exists locally or remotely
    /// by walking its ancestors if not yet discovered in `self.by_folded`.
    pub fn resolve_known_folder(&mut self, relative_path: &str) -> Result<String> {
        let folded = relative_path.to_lowercase();
        ensure!(model::valid_path(&folded), "invalid selection folder path");
        if let Some(cursor) = self.by_folded.get(&folded) {
            return Ok(cursor.clone());
        }
        let mut current = self.root_cursor.clone();
        let mut prefix = String::new();
        for part in folded.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if let Some(c) = self.by_folded.get(&prefix) {
                current = c.clone();
                continue;
            }
            let _ = self.enumerate_direct_children(&current)?;
            current = self
                .by_folded
                .get(&prefix)
                .cloned()
                .with_context(|| format!("folder does not exist locally or remotely: {prefix}"))?;
        }
        Ok(current)
    }

    fn validate_proposal(
        &mut self,
        binding: &Binding,
        expected_revision: u64,
        selection: Selection,
    ) -> Result<(Policy, Selection)> {
        self.check_active(binding)?;
        let current = self.policy()?;
        ensure!(
            current.revision() == expected_revision,
            "selection policy revision conflict (expected {expected_revision}, actual {})",
            current.revision()
        );
        let checked = selection
            .checked()
            .map_err(|e| anyhow::anyhow!("invalid selection proposal: {e:?}"))?;
        let old = selection_entries(current.selection());
        for (path, include) in selection_entries(&checked) {
            if old.get(&path) == Some(&include) {
                continue;
            }
            self.resolve_known_folder(&path)?;
        }
        Ok((current, checked))
    }

    pub fn preview(
        &mut self,
        binding: &Binding,
        expected_revision: u64,
        selection: Selection,
    ) -> Result<DirectSelectionPreview> {
        self.reviewed = None;
        let (current, checked) =
            self.validate_proposal(binding, expected_revision, selection)?;
        let old = selection_entries(current.selection());
        let next = selection_entries(&checked);
        let added_or_changed = next
            .iter()
            .filter(|(k, v)| old.get(*k) != Some(*v))
            .count();
        let removed = old.keys().filter(|k| !next.contains_key(*k)).count();
        self.reviewed = Some(ReviewedProposal {
            expected: expected_revision,
            selection: checked.clone(),
        });
        Ok(DirectSelectionPreview {
            expected_revision,
            default_include: selection_default_include(&checked),
            added_or_changed,
            removed,
        })
    }

    pub fn commit(
        &mut self,
        binding: &Binding,
        expected_revision: u64,
        selection: Selection,
    ) -> Result<Outcome> {
        self.check_active(binding)?;
        let checked = selection
            .checked()
            .map_err(|e| anyhow::anyhow!("invalid selection proposal: {e:?}"))?;
        let reviewed = self
            .reviewed
            .take()
            .context("selection proposal must be previewed before commit")?;
        ensure!(
            reviewed.expected == expected_revision && reviewed.selection == checked,
            "commit selection differs from previewed proposal"
        );
        let (_, validated) =
            self.validate_proposal(binding, expected_revision, checked)?;
        self.policy_store
            .apply(expected_revision, binding, Proposal::Replace(validated))
            .map_err(|e| anyhow::anyhow!("commit selection policy: {e:?}"))
    }

    pub fn cancel(&mut self) -> Outcome {
        self.closed = true;
        self.pending.clear();
        self.reviewed = None;
        self.name_cipher = None;
        Outcome::Cancelled
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum PipeRequest {
    Hello {},
    Load {
        binding: Binding,
        query: DirectFolderQuery,
    },
    Preview {
        binding: Binding,
        expected_revision: String,
        selection: Selection,
    },
    Commit {
        binding: Binding,
        expected_revision: String,
        selection: Selection,
    },
    SetNameCipher {
        binding: Binding,
        password: String,
        #[serde(default)]
        password2: String,
        #[serde(default)]
        mode: String,
    },
    Cancel {},
}

pub fn serve_pipe(
    mut session: DirectRemoteSelectionSession,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<()> {
    use std::io::Read;
    loop {
        let mut line = Vec::new();
        let n = (&mut input)
            .take(MAX_FRAME_BYTES + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        ensure!(
            n as u64 <= MAX_FRAME_BYTES && line.last() == Some(&b'\n'),
            "invalid selector frame"
        );
        let parsed = serde_json::from_slice::<PipeRequest>(&line).map_err(anyhow::Error::from);
        zeroize::Zeroize::zeroize(&mut line);
        let response = parsed.and_then(|req| match req {
                PipeRequest::SetNameCipher {
                    binding,
                    mut password,
                    mut password2,
                    mode,
                } => {
                    let res = session.set_name_decryption(
                        &binding,
                        &password,
                        Some(password2.as_str()),
                        &mode,
                    );
                    zeroize::Zeroize::zeroize(&mut password);
                    zeroize::Zeroize::zeroize(&mut password2);
                    let active = res?;
                    Ok((json!({"active": active}), false))
                }
                PipeRequest::Cancel {} => {
                    session.cancel();
                    Ok((json!({"result": "cancelled"}), true))
                }
                PipeRequest::Hello {} => {
                    let p = session.policy()?;
                    Ok((
                        json!({
                            "binding": session.binding().clone(),
                            "root": session.root_node().clone(),
                            "revision": p.revision().to_string(),
                            "selection": p.selection(),
                        }),
                        false,
                    ))
                }
                PipeRequest::Load { binding, query } => {
                    let page = session.load(&binding, query)?;
                    Ok((serde_json::to_value(page)?, false))
                }
                PipeRequest::Preview {
                    binding,
                    expected_revision,
                    selection,
                } => {
                    let p = session.preview(&binding, expected_revision.parse()?, selection)?;
                    Ok((
                        json!({
                            "expected_revision": p.expected_revision.to_string(),
                            "default_include": p.default_include,
                            "added_or_changed": p.added_or_changed,
                            "removed": p.removed,
                        }),
                        false,
                    ))
                }
                PipeRequest::Commit {
                    binding,
                    expected_revision,
                    selection,
                } => {
                    let out = session.commit(&binding, expected_revision.parse()?, selection)?;
                    let (res, rev) = match out {
                        Outcome::Committed(r) => ("committed", r),
                        Outcome::Unchanged(r) => ("unchanged", r),
                        Outcome::Cancelled => anyhow::bail!("unexpected cancel"),
                    };
                    Ok((
                        json!({"result": res, "revision": rev.to_string()}),
                        true,
                    ))
                }
            });
        let (msg, finish) = match response {
            Ok((val, done)) => (json!({"ok": true, "value": val}), done),
            Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
        };
        serde_json::to_writer(&mut output, &msg)?;
        output.write_all(b"\n")?;
        output.flush()?;
        if finish {
            break;
        }
    }
    session.cancel();
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::{BidirectionalOptions, Direct};

    fn local_cfg(peer: &Path) -> Config {
        let mut options = BTreeMap::new();
        options.insert("root".into(), peer.to_string_lossy().into_owned());
        Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options,
            credentials: BTreeMap::new(),
        }
    }

    #[test]
    fn remote_selection_owner_marker_mismatch_refuses_before_remote_folder_load() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for path in [&root, &state, &peer] { fs::create_dir_all(path)?; }
        fs::write(root.join("sentinel"), b"ordinary selected fixture")?;
        let cfg = local_cfg(&peer);
        {
            let pre = Direct::preflight_index(&root, &state, true)?;
            let mut d = Direct::open_bidirectional(&root, &state, &cfg, true, BidirectionalOptions::default(), pre)?;
            d.sync(true)?;
        }
        let marker = peer.join(".cloudsync-direct/owner.json");
        let original = fs::read(&marker)?;
        assert!(!original.is_empty());
        // Owner mismatch occurs before the policy store and first folder load.
        let mut wrong = original.clone(); wrong[0] ^= 1;
        let mut large = original.clone(); large.resize(original.len() + 1024*1024, 0x35);
        for value in [wrong, large] {
            fs::write(&marker, &value)?;
            let e = DirectRemoteSelectionSession::open(&root, &state, Some(&cfg)).err()
                .context("wrong Direct remote owner admitted")?;
            assert!(e.to_string().contains("remote storage owner does not match Direct workspace"));
            assert_eq!(fs::read(&marker)?, value);
            assert_eq!(fs::read(root.join("sentinel"))?, b"ordinary selected fixture");
            // No remote configuration: local-only picker keeps its old route.
            drop(DirectRemoteSelectionSession::open(&root, &state, None)?);
        }
        fs::write(&marker, &original)?;
        let session = DirectRemoteSelectionSession::open(&root, &state, Some(&cfg))?;
        assert!(!session.root_node().cursor.is_empty());
        drop(session);
        assert_eq!(fs::read(&marker)?, original);
        assert_eq!(fs::read(root.join("sentinel"))?, b"ordinary selected fixture");
        Ok(())
    }

    #[test]
    fn remote_selection_merges_local_and_remote_paginates_256_and_searches_unicode() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);

        // Initialize workspace
        {
            let pre = Direct::preflight_index(&root, &state, true)?;
            let mut d = Direct::open_bidirectional(
                &root,
                &state,
                &cfg,
                true,
                BidirectionalOptions::default(),
                pre,
            )?;
            d.sync(true)?;
        }

        // Create 180 local-only dirs, 120 remote-only dirs, 20 shared dirs (total 300 top-level dirs > 256!)
        for i in 0..180 {
            fs::create_dir_all(root.join(format!("dir_{i:03}")))?;
        }
        for i in 160..300 {
            fs::create_dir_all(peer.join(format!("files/dir_{i:03}")))?;
        }
        fs::create_dir_all(root.join("dir_010/财务报表_2026"))?;
        fs::create_dir_all(peer.join("files/dir_250/远程归档_Alpha"))?;

        let mut sess = DirectRemoteSelectionSession::open(&root, &state, Some(&cfg))?;
        let binding = sess.binding().clone();
        let root_cursor = sess.root_node().cursor.clone();

        // Default page size = 256
        let p1 = sess.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor.clone(),
                continuation: String::new(),
                search: String::new(),
                page_size: None,
            },
        )?;
        assert_eq!(p1.entries.len(), 256);
        assert!(!p1.continuation.is_empty());

        let token = p1.continuation.clone();
        let p2 = sess.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor.clone(),
                continuation: token.clone(),
                search: String::new(),
                page_size: None,
            },
        )?;
        assert_eq!(p2.entries.len(), 44); // 300 - 256 = 44
        assert!(p2.continuation.is_empty());

        // Single-use continuation replay MUST fail closed
        assert!(sess
            .load(
                &binding,
                DirectFolderQuery {
                    parent_cursor: root_cursor.clone(),
                    continuation: token,
                    search: String::new(),
                    page_size: None,
                },
            )
            .is_err());

        // Verify presence merging: dir_000 is local, dir_170 is both, dir_290 is remote
        let all_entries: BTreeMap<String, String> = p1
            .entries
            .into_iter()
            .chain(p2.entries)
            .map(|e| (e.relative, e.presence))
            .collect();
        assert_eq!(all_entries.get("dir_000").map(String::as_str), Some("local"));
        assert_eq!(all_entries.get("dir_170").map(String::as_str), Some("both"));
        assert_eq!(all_entries.get("dir_290").map(String::as_str), Some("remote"));

        // Case-insensitive & Unicode nested search across local + remote trees
        let mut search_hits = Vec::new();
        let mut cont = String::new();
        loop {
            let sp = sess.load(
                &binding,
                DirectFolderQuery {
                    parent_cursor: root_cursor.clone(),
                    continuation: cont,
                    search: "alpha".into(),
                    page_size: Some(4),
                },
            )?;
            search_hits.extend(sp.entries);
            if sp.continuation.is_empty() {
                break;
            }
            cont = sp.continuation;
        }
        assert_eq!(search_hits.len(), 1);
        assert_eq!(search_hits[0].relative, "dir_250/远程归档_alpha");
        assert_eq!(search_hits[0].presence, "remote");

        // Unicode Chinese search
        let mut zh_hits = Vec::new();
        let mut cont = String::new();
        loop {
            let sp = sess.load(
                &binding,
                DirectFolderQuery {
                    parent_cursor: root_cursor.clone(),
                    continuation: cont,
                    search: "财务报表".into(),
                    page_size: Some(8),
                },
            )?;
            zh_hits.extend(sp.entries);
            if sp.continuation.is_empty() {
                break;
            }
            cont = sp.continuation;
        }
        assert_eq!(zh_hits.len(), 1);
        assert_eq!(zh_hits[0].relative, "dir_010/财务报表_2026");

        // Preview + Commit + Revision conflict check
        let rev = sess.policy()?.revision();
        let sel = Selection::Only(["dir_010".to_string(), "dir_250".to_string()].into());
        let prev = sess.preview(&binding, rev, sel.clone())?;
        assert!(!prev.default_include);
        assert_eq!(prev.added_or_changed, 2);
        let out = sess.commit(&binding, rev, sel.clone())?;
        assert_eq!(out, Outcome::Committed(rev + 1));
        // Stale revision rejected
        assert!(sess.preview(&binding, rev, sel).is_err());
        Ok(())
    }

    #[test]
    fn remote_selection_serve_pipe_and_bidirectional_policy_enforcement() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(root.join("keep_local"))?;
        fs::create_dir_all(root.join("skip_local"))?;
        fs::write(root.join("keep_local/a.txt"), b"L-keep")?;
        fs::write(root.join("skip_local/b.txt"), b"L-skip")?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);

        // Init workspace without syncing excluded paths yet: put remote folders after init
        {
            let pre = Direct::preflight_index(&root, &state, true)?;
            let _d = Direct::open_bidirectional(
                &root,
                &state,
                &cfg,
                true,
                BidirectionalOptions::default(),
                pre,
            )?;
        }
        fs::create_dir_all(peer.join("files/keep_remote"))?;
        fs::create_dir_all(peer.join("files/skip_remote"))?;
        fs::write(peer.join("files/keep_remote/c.txt"), b"R-keep")?;
        fs::write(peer.join("files/skip_remote/d.txt"), b"R-skip")?;

        // Drive serve_pipe: Hello -> Preview -> Commit Only(["keep_local", "keep_remote"])
        let sess = DirectRemoteSelectionSession::open(&root, &state, Some(&cfg))?;
        let binding_json = serde_json::to_value(sess.binding())?;
        let rev_str = sess.policy()?.revision().to_string();
        let reqs = format!(
            "{}\n{}\n{}\n",
            json!({"op": "hello"}),
            json!({
                "op": "preview",
                "binding": binding_json,
                "expected_revision": rev_str,
                "selection": {"mode": "only", "value": ["keep_local", "keep_remote"]}
            }),
            json!({
                "op": "commit",
                "binding": binding_json,
                "expected_revision": rev_str,
                "selection": {"mode": "only", "value": ["keep_local", "keep_remote"]}
            }),
        );
        let mut out_buf = Vec::new();
        serve_pipe(sess, std::io::Cursor::new(reqs.into_bytes()), &mut out_buf)?;
        let lines: Vec<serde_json::Value> = String::from_utf8(out_buf)?
            .lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<_, _>>()?;
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["ok"], true);
        assert_eq!(lines[1]["ok"], true);
        assert_eq!(lines[2]["value"]["result"], "committed");

        // Run bidirectional sync: only keep_local and keep_remote must sync!
        {
            let pre = Direct::preflight_index(&root, &state, false)?;
            let mut d = Direct::open_bidirectional(
                &root,
                &state,
                &cfg,
                false,
                BidirectionalOptions {
                    delete_local: true,
                    delete_remote: true,
                    conflict_copy: false,
                },
                pre,
            )?;
            d.sync(true)?;
        }
        assert_eq!(fs::read(peer.join("files/keep_local/a.txt"))?, b"L-keep");
        assert!(!peer.join("files/skip_local/b.txt").exists());
        assert_eq!(fs::read(root.join("keep_remote/c.txt"))?, b"R-keep");
        assert!(!root.join("skip_remote/d.txt").exists());
        // Excluded files remain untouched on their origin sides
        assert_eq!(fs::read(root.join("skip_local/b.txt"))?, b"L-skip");
        assert_eq!(fs::read(peer.join("files/skip_remote/d.txt"))?, b"R-skip");
        Ok(())
    }

    #[test]
    fn remote_selection_over_300_dirs_single_page_chinese_search_and_same_name_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);

        {
            let pre = Direct::preflight_index(&root, &state, true)?;
            let _d = Direct::open_bidirectional(
                &root,
                &state,
                &cfg,
                true,
                BidirectionalOptions::default(),
                pre,
            )?;
        }

        // 320 merged top-level directories (> 300) + same-named files alongside directories
        for i in 0..190 {
            fs::create_dir_all(root.join(format!("cat_{i:03}")))?;
        }
        for i in 170..320 {
            fs::create_dir_all(peer.join(format!("files/cat_{i:03}")))?;
        }
        fs::create_dir_all(root.join("cat_015/财务报表_2026"))?;
        fs::create_dir_all(peer.join("files/cat_295/研发归档_中文"))?;
        // Same-named files on local vs remote directories must not break directory enumeration
        fs::write(root.join("same_leaf_collision"), b"local-file")?;
        fs::create_dir_all(peer.join("files/same_leaf_collision/子目录_远端"))?;

        let mut sess = DirectRemoteSelectionSession::open(&root, &state, Some(&cfg))?;
        let binding = sess.binding().clone();
        let root_cursor = sess.root_node().cursor.clone();

        let p1 = sess.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor.clone(),
                continuation: String::new(),
                search: String::new(),
                page_size: None,
            },
        )?;
        assert_eq!(p1.entries.len(), 256);
        assert!(!p1.continuation.is_empty());
        let p2 = sess.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor.clone(),
                continuation: p1.continuation,
                search: String::new(),
                page_size: None,
            },
        )?;
        assert_eq!(p2.entries.len(), 65); // 320 cat_* + 1 same_leaf_collision = 321; 321 - 256 = 65
        assert!(p2.continuation.is_empty());

        // Single default-page search across >300 directories must directly locate cat_295/研发归档_中文
        let zh_page = sess.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor,
                continuation: String::new(),
                search: "研发归档".into(),
                page_size: None,
            },
        )?;
        assert_eq!(zh_page.entries.len(), 1);
        assert_eq!(zh_page.entries[0].relative, "cat_295/研发归档_中文");
        assert_eq!(zh_page.entries[0].presence, "remote");
        Ok(())
    }

    #[test]
    fn remote_selection_optional_name_cipher_searches_decrypted_mixed_folders_and_commits_canonical_scope(
    ) -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;

        let cfg = local_cfg(&peer);
        {
            let pre = Direct::preflight_index(&root, &state, true)?;
            let _d = Direct::open_bidirectional(
                &root,
                &state,
                &cfg,
                true,
                BidirectionalOptions::default(),
                pre,
            )?;
        }

        let enc_parent = "b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg";
        let enc_child = "74.kMJEzxON";
        fs::create_dir_all(peer.join("files").join("PublicPlain"))?;
        fs::create_dir_all(peer.join("files").join(enc_parent).join(enc_child))?;

        let mut session = DirectRemoteSelectionSession::open(&root, &state, Some(&cfg))?;
        let binding = session.binding().clone();
        let root_cursor = session.root_node().cursor.clone();

        let root_page = session.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor.clone(),
                continuation: String::new(),
                search: String::new(),
                page_size: Some(64),
            },
        )?;
        let labels: Vec<&str> = root_page.entries.iter().map(|e| e.label.as_str()).collect();
        assert!(labels.contains(&"PublicPlain"));
        assert!(labels.contains(&enc_parent));

        let no_key_search = session.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor.clone(),
                continuation: String::new(),
                search: "科研财务".into(),
                page_size: Some(64),
            },
        )?;
        assert!(no_key_search.entries.is_empty());

        assert!(session.set_name_decryption(&binding, "my-secret-key-2026", None, "auto")?);
        let found_cjk = session.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor.clone(),
                continuation: String::new(),
                search: "科研财务".into(),
                page_size: Some(64),
            },
        )?;
        assert_eq!(found_cjk.entries.len(), 2);
        assert_eq!(found_cjk.entries[0].relative, enc_parent);

        let found_nested = session.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor.clone(),
                continuation: String::new(),
                search: "projects".into(),
                page_size: Some(64),
            },
        )?;
        assert_eq!(found_nested.entries.len(), 1);
        let expected_canonical = format!("{enc_parent}/{}", enc_child.to_lowercase());
        assert_eq!(found_nested.entries[0].relative, expected_canonical);

        let sel = Selection::Only(vec![expected_canonical.clone()]);
        let prev = session.preview(&binding, 0, sel.clone())?;
        assert_eq!(prev.added_or_changed, 1);
        let out = session.commit(&binding, 0, sel.clone())?;
        assert_eq!(out, Outcome::Committed(1));
        assert_eq!(session.policy()?.selection(), &sel);

        assert!(!session.set_name_decryption(&binding, "", None, "auto")?);
        let cleared_search = session.load(
            &binding,
            DirectFolderQuery {
                parent_cursor: root_cursor,
                continuation: String::new(),
                search: "科研财务".into(),
                page_size: Some(64),
            },
        )?;
        assert!(cleared_search.entries.is_empty());
        Ok(())
    }
}
