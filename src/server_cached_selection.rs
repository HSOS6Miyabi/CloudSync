//! Standalone read-only projection of a committed, already registered Server
//! cache. Not connected to the product or filesystem. A future bridge must
//! obtain both the pin and rows through one consistent local read transaction;
//! a committed local generation is NOT evidence of a complete live server tree.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

const MAX_ENTRIES: usize = 100_000;
const MAX_DIRECTORIES: usize = 100_000;
const MAX_DEPTH: usize = 64;
pub const MAX_PAGE: usize = 256;

#[derive(Clone, PartialEq, Eq)]
pub struct ServerRegistration {
    pub workspace_epoch: String,
    pub root_id: String,
    pub state_id: String,
    pub server_id: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SnapshotPin {
    pub registration: ServerRegistration,
    pub remote_epoch: String,
    pub remote_sequence: u64,
    pub remote_checkpoint: String,
}

#[derive(Clone, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
}

pub struct CachedEntry {
    pub relative_path: String,
    pub kind: EntryKind,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CacheError {
    InvalidBinding,
    DifferentBinding,
    IncompleteCache,
    InvalidPath,
    ConflictingPaths,
    UnknownDirectory,
    InvalidPageSize,
    WrongCursor,
    TooLarge,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Directory {
    pub relative_path: String,
    pub label: String,
    pub has_cached_children: bool,
}

/// Internal fields are private: an IPC/UI bridge cannot treat a raw offset
/// from its caller as one of these in-process cursor handles.
#[derive(Clone)]
pub struct Cursor {
    generation: Arc<()>,
    parent: Option<String>,
    page_size: usize,
    offset: usize,
}

pub struct Page {
    pub directories: Vec<Directory>,
    pub next: Option<Cursor>,
    pub scope: CatalogScope,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CatalogScope {
    CachedDirectoriesOnly,
}

pub struct CachedTree {
    pin: SnapshotPin,
    generation: Arc<()>,
    children: BTreeMap<Option<String>, Vec<String>>,
}

impl fmt::Debug for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Names and binding values should not appear in generic log output.
        f.debug_struct("Page")
            .field("count", &self.directories.len())
            .field("has_next", &self.next.is_some())
            .field("scope", &self.scope)
            .finish()
    }
}

fn valid_pin(pin: &SnapshotPin) -> bool {
    [
        &pin.registration.workspace_epoch,
        &pin.registration.root_id,
        &pin.registration.state_id,
        &pin.registration.server_id,
        &pin.remote_epoch,
        &pin.remote_checkpoint,
    ]
    .iter()
    .all(|s| {
        !s.is_empty()
            && s.len() <= 512
            && s.trim() == s.as_str()
            && !s.chars().any(char::is_control)
    })
}

/// Windows selector subset. Invalid entries fail closed rather than quietly
/// disappearing from an otherwise apparently complete local view.
fn valid_component(s: &str) -> bool {
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.len() > 255
        || s.trim() != s
        || s.ends_with('.')
        || s.chars().any(|c| c.is_control() || "\\:*?\"<>|".contains(c))
    {
        return false;
    }
    let base = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return false;
    }
    !base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
        .is_some_and(|d| matches!(d, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
}

fn valid_path(path: &str) -> bool {
    path.len() <= 1024
        && path.split('/').count() <= MAX_DEPTH
        && path.split('/').all(valid_component)
}

impl CachedTree {
    pub fn from_registered_cache(
        expected: &SnapshotPin,
        stored: SnapshotPin,
        committed_generation: bool,
        entries: impl IntoIterator<Item = CachedEntry>,
    ) -> Result<Self, CacheError> {
        if !valid_pin(expected) || !valid_pin(&stored) {
            return Err(CacheError::InvalidBinding);
        }
        if expected != &stored {
            return Err(CacheError::DifferentBinding);
        }
        if !committed_generation {
            return Err(CacheError::IncompleteCache);
        }

        // Preserve original spelling, while rejecting ambiguous folded paths
        // including implied ancestor names. Nothing here opens these paths.
        let mut spellings = BTreeMap::<String, String>::new();
        let mut actual = BTreeMap::<String, EntryKind>::new();
        let mut dirs = BTreeSet::<String>::new();

        for (index, entry) in entries.into_iter().enumerate() {
            if index >= MAX_ENTRIES {
                return Err(CacheError::TooLarge);
            }
            let path = entry.relative_path;
            if !valid_path(&path) {
                return Err(CacheError::InvalidPath);
            }
            let kind = entry.kind;
            if actual.insert(path.clone(), kind.clone()).is_some() {
                return Err(CacheError::ConflictingPaths);
            }
            let mut prefix = String::new();
            let mut parts = path.split('/').peekable();
            while let Some(part) = parts.next() {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                let folded = prefix.to_lowercase();
                if let Some(known) = spellings.get(&folded) {
                    if known != &prefix {
                        return Err(CacheError::ConflictingPaths);
                    }
                } else {
                    spellings.insert(folded, prefix.clone());
                }
                if parts.peek().is_some() || kind == EntryKind::Directory {
                    dirs.insert(prefix.clone());
                    if dirs.len() > MAX_DIRECTORIES {
                        return Err(CacheError::TooLarge);
                    }
                }
            }
        }

        let mut children = BTreeMap::<Option<String>, Vec<String>>::new();
        children.insert(None, Vec::new());
        for path in dirs {
            if matches!(actual.get(&path), Some(EntryKind::File)) {
                return Err(CacheError::ConflictingPaths);
            }
            let parent = path.rsplit_once('/').map(|(p, _)| p.to_owned());
            children.entry(parent).or_default().push(path.clone());
            children.entry(Some(path)).or_default();
        }
        Ok(Self { pin: stored, generation: Arc::new(()), children })
    }

    /// expected is the current local registered pin after checking it afresh,
    /// not the snapshot captured when the user originally opened the editor.
    pub fn list(
        &self,
        expected: &SnapshotPin,
        parent: Option<&str>,
        page_size: usize,
        cursor: Option<&Cursor>,
    ) -> Result<Page, CacheError> {
        if !valid_pin(expected) {
            return Err(CacheError::InvalidBinding);
        }
        if &self.pin != expected {
            return Err(CacheError::DifferentBinding);
        }
        if !(1..=MAX_PAGE).contains(&page_size) {
            return Err(CacheError::InvalidPageSize);
        }
        if parent.is_some_and(|p| !valid_path(p)) {
            return Err(CacheError::InvalidPath);
        }
        let key = parent.map(str::to_owned);
        let children = self.children.get(&key).ok_or(CacheError::UnknownDirectory)?;
        let offset = match cursor {
            Some(c) if Arc::ptr_eq(&self.generation, &c.generation)
                && key == c.parent
                && page_size == c.page_size
                && c.offset > 0
                && c.offset < children.len() => c.offset,
            Some(_) => return Err(CacheError::WrongCursor),
            None => 0,
        };
        let end = (offset + page_size).min(children.len());
        let directories = children[offset..end]
            .iter()
            .map(|path| Directory {
                relative_path: path.clone(),
                label: path.rsplit('/').next().unwrap_or_default().to_owned(),
                has_cached_children: self.children.get(&Some(path.clone())).is_some_and(|v| !v.is_empty()),
            })
            .collect();
        let next = (end < children.len()).then(|| Cursor {
            generation: self.generation.clone(), parent: key, page_size, offset: end,
        });
        Ok(Page { directories, next, scope: CatalogScope::CachedDirectoriesOnly })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin() -> SnapshotPin {
        SnapshotPin {
            registration: ServerRegistration {
                workspace_epoch: "fixture-workspace".into(),
                root_id: "fixture-root".into(),
                state_id: "fixture-state".into(),
                server_id: "fixture-server".into(),
            },
            remote_epoch: "remote-epoch-A".into(),
            remote_sequence: 17,
            remote_checkpoint: "committed-checkpoint-A".into(),
        }
    }

    fn entry(path: &str, kind: EntryKind) -> CachedEntry {
        CachedEntry { relative_path: path.to_owned(), kind }
    }

    fn dataset() -> Vec<CachedEntry> {
        vec![
            entry("Zeta/child/file.txt", EntryKind::File),
            entry("Alpha", EntryKind::Directory),
            entry("Empty", EntryKind::Directory),
            entry("top-file.txt", EntryKind::File),
            entry("Zeta/another", EntryKind::Directory),
        ]
    }

    #[test]
    fn deterministic_directory_only_pages_and_implied_parents() {
        let p = pin();
        let t = CachedTree::from_registered_cache(&p, p.clone(), true, dataset()).unwrap();
        let first = t.list(&p, None, 2, None).unwrap();
        assert_eq!(first.scope, CatalogScope::CachedDirectoriesOnly);
        let paths = |page: &Page| page.directories.iter().map(|d| d.relative_path.clone()).collect::<Vec<_>>();
        assert_eq!(paths(&first), vec!["Alpha".to_owned(), "Empty".to_owned()]);
        assert!(!first.directories[1].has_cached_children);
        let second = t.list(&p, None, 2, first.next.as_ref()).unwrap();
        assert_eq!(paths(&second), vec!["Zeta".to_owned()]);
        assert!(second.directories[0].has_cached_children && second.next.is_none());
        assert_eq!(paths(&t.list(&p, Some("Zeta"), 2, None).unwrap()), vec!["Zeta/another".to_owned(), "Zeta/child".to_owned()]);
        assert!(t.list(&p, Some("Zeta/child"), 2, None).unwrap().directories.is_empty());
        assert_eq!(t.list(&p, Some("top-file.txt"), 2, None).unwrap_err(), CacheError::UnknownDirectory);
    }

    #[test]
    fn binding_and_checkpoint_must_match_on_open_and_page() {
        let p = pin();
        let t = CachedTree::from_registered_cache(&p, p.clone(), true, dataset()).unwrap();
        let mut other_server = p.clone();
        other_server.registration.server_id = "another-server".into();
        let mut other_root = p.clone();
        other_root.registration.root_id = "another-root".into();
        let mut other_state = p.clone();
        other_state.registration.state_id = "another-state".into();
        let mut other_workspace = p.clone();
        other_workspace.registration.workspace_epoch = "another-workspace".into();
        let mut other_epoch = p.clone();
        other_epoch.remote_epoch = "remote-epoch-B".into();
        let mut other_sequence = p.clone();
        other_sequence.remote_sequence += 1;
        let mut other_checkpoint = p.clone();
        other_checkpoint.remote_checkpoint = "committed-checkpoint-B".into();
        for q in [other_server,other_root,other_state,other_workspace,other_epoch,other_sequence,other_checkpoint] {
            assert_eq!(CachedTree::from_registered_cache(&p,q.clone(),true,dataset()).err(),Some(CacheError::DifferentBinding));
            assert_eq!(t.list(&q,None,2,None).unwrap_err(),CacheError::DifferentBinding);
        }
    }

    #[test]
    fn cursor_cannot_cross_catalog_generation_parent_or_page_size() {
        let p = pin();
        let a = CachedTree::from_registered_cache(&p, p.clone(), true, dataset()).unwrap();
        let b = CachedTree::from_registered_cache(&p, p.clone(), true, dataset()).unwrap();
        let first = a.list(&p,None,1,None).unwrap();
        let c = first.next.as_ref();
        assert_eq!(b.list(&p,None,1,c).unwrap_err(),CacheError::WrongCursor);
        assert_eq!(a.list(&p,Some("Zeta"),1,c).unwrap_err(),CacheError::WrongCursor);
        assert_eq!(a.list(&p,None,2,c).unwrap_err(),CacheError::WrongCursor);
        assert_eq!(a.list(&p,None,0,None).unwrap_err(),CacheError::InvalidPageSize);
        assert_eq!(a.list(&p,None,MAX_PAGE+1,None).unwrap_err(),CacheError::InvalidPageSize);
    }

    #[test]
    fn rejects_uncommitted_ambiguous_or_invalid_cache_instead_of_partial_listing() {
        let p = pin();
        assert_eq!(CachedTree::from_registered_cache(&p,p.clone(),false,dataset()).err(),Some(CacheError::IncompleteCache));
        for path in ["", "/root", "..", "safe/../other", "safe//other", "safe/other/", "back\\slash", "bad.", "safe/CON.txt", "name\nnewline"] {
            assert_eq!(CachedTree::from_registered_cache(&p,p.clone(),true,[entry(path,EntryKind::File)]).err(),Some(CacheError::InvalidPath));
        }
        for rows in [
            vec![entry("alpha",EntryKind::File),entry("alpha/child",EntryKind::Directory)],
            vec![entry("Alpha/a",EntryKind::File),entry("alpha/b",EntryKind::File)],
            vec![entry("alpha",EntryKind::Directory),entry("alpha",EntryKind::Directory)],
        ] {
            assert_eq!(CachedTree::from_registered_cache(&p,p.clone(),true,rows).err(),Some(CacheError::ConflictingPaths));
        }
        let t = CachedTree::from_registered_cache(&p,p.clone(),true,[]).unwrap();
        assert_eq!(t.list(&p,Some("../foreign"),1,None).unwrap_err(),CacheError::InvalidPath);
        assert_eq!(t.list(&p,Some("uncached"),1,None).unwrap_err(),CacheError::UnknownDirectory);
        assert!(t.list(&p,None,1,None).unwrap().directories.is_empty());
    }
}
