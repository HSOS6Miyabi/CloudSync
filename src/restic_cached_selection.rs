//! Standalone read-only directory projection for one attached Restic snapshot.
//!
//! Not wired into the product or the Server cache adapter. A future bridge
//! must obtain the exact attached head and already available verified rows
//! without changing HEAD, pins, history, worktree, or repository contents.
//! A local cache list is neither a fresh repository listing nor a hydration
//! plan. restic_files references and staged partial deltas are not, by
//! themselves, proof that a row belongs to the currently attached snapshot.
use std::{collections::{BTreeMap, BTreeSet}, fmt, sync::Arc};

const MAX_ROWS: usize = 100_000;
const MAX_DIRECTORIES: usize = 100_000;
const MAX_PAGE: usize = 256;

#[derive(Clone, PartialEq, Eq)]
pub struct AttachedHead {
    pub workspace_epoch: String,
    pub workspace_root_id: String,
    pub workspace_state_id: String,
    pub repository_id: String,
    pub snapshot_id: String,
    /// Canonical unrooted repository path; empty only for a genuinely
    /// registered snapshot-root workspace.
    pub attached_root: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ItemKind { File, Directory }

pub struct PinnedRow {
    pub repository_id: String,
    pub snapshot_id: String,
    pub repository_path: String,
    pub kind: ItemKind,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProjectionError {
    InvalidHead,
    DifferentHead,
    MissingCommittedCache,
    ForeignRow,
    OutsideAttachedRoot,
    InvalidRelativePath,
    ConflictingPaths,
    UnknownDirectory,
    InvalidPageSize,
    WrongCursor,
    TooLarge,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CachedDirectory {
    pub relative_path: String,
    pub label: String,
    pub has_cached_children: bool,
}

#[derive(Clone)]
pub struct Cursor {
    generation: Arc<()>,
    parent: Option<String>,
    size: usize,
    offset: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CatalogScope { AttachedSnapshotCacheOnly }

pub struct Page {
    pub directories: Vec<CachedDirectory>,
    pub next: Option<Cursor>,
    pub scope: CatalogScope,
}

impl fmt::Debug for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No repository path, workspace identity, or folder names in logs.
        f.debug_struct("Page")
            .field("count", &self.directories.len())
            .field("has_next", &self.next.is_some())
            .field("scope", &self.scope)
            .finish()
    }
}

pub struct AttachedCache {
    head: AttachedHead,
    generation: Arc<()>,
    children: BTreeMap<Option<String>, Vec<String>>,
}

fn valid_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_identity(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && s.trim() == s && !s.chars().any(char::is_control)
}

fn repository_path(s: &str, allow_root: bool) -> bool {
    (allow_root && s.is_empty()) || (s.len() <= 8192
        && s.split('/').all(|p| !p.is_empty() && p != "." && p != ".."
            && !p.chars().any(|c| c.is_control() || c == '\\')))
}

fn valid_head(head: &AttachedHead) -> bool {
    valid_identity(&head.workspace_epoch)
        && valid_identity(&head.workspace_root_id)
        && valid_identity(&head.workspace_state_id)
        && valid_id(&head.repository_id)
        && valid_id(&head.snapshot_id)
        && repository_path(&head.attached_root, true)
}

fn valid_relative(path: &str) -> bool {
    fn component(p: &str) -> bool {
        if p.len() > 255 || p.trim() != p || p.ends_with('.')
            || p.chars().any(|c| ":*?\"<>|".contains(c)) {
            return false;
        }
        let base = p.split('.').next().unwrap_or_default().to_ascii_uppercase();
        if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
            return false;
        }
        !base.strip_prefix("COM").or_else(|| base.strip_prefix("LPT"))
            .is_some_and(|suffix| matches!(suffix, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
    }
    repository_path(path,false)
        && path.len() <= 1024 && path.split('/').count() <= 64
        && path.split('/').all(component)
}

impl AttachedCache {
    pub fn from_attached_cache(
        expected: &AttachedHead,
        stored: AttachedHead,
        committed_generation: bool,
        rows: impl IntoIterator<Item = PinnedRow>,
    ) -> Result<Self, ProjectionError> {
        if !valid_head(expected) || !valid_head(&stored) {
            return Err(ProjectionError::InvalidHead);
        }
        if expected != &stored {
            return Err(ProjectionError::DifferentHead);
        }
        if !committed_generation {
            return Err(ProjectionError::MissingCommittedCache);
        }

        let mut present = BTreeMap::<String, ItemKind>::new();
        let mut aliases = BTreeMap::<String, String>::new();
        let mut directories = BTreeSet::<String>::new();
        let mut root_seen = false;
        let prefix = if stored.attached_root.is_empty() { String::new() } else { format!("{}/", stored.attached_root) };

        for (index, row) in rows.into_iter().enumerate() {
            if index >= MAX_ROWS {
                return Err(ProjectionError::TooLarge);
            }
            if row.repository_id != stored.repository_id || row.snapshot_id != stored.snapshot_id {
                return Err(ProjectionError::ForeignRow);
            }
            if !repository_path(&row.repository_path, true) {
                return Err(ProjectionError::InvalidRelativePath);
            }
            if row.repository_path == stored.attached_root {
                if root_seen || row.kind != ItemKind::Directory {
                    return Err(ProjectionError::ConflictingPaths);
                }
                root_seen = true; // optional known root marker, never a child
                continue;
            }
            let path = row.repository_path.strip_prefix(&prefix).ok_or(ProjectionError::OutsideAttachedRoot)?;
            if !valid_relative(path) {
                return Err(ProjectionError::InvalidRelativePath);
            }
            if present.insert(path.to_owned(), row.kind).is_some() {
                return Err(ProjectionError::ConflictingPaths);
            }
            let mut ancestor = String::new();
            let mut parts = path.split('/').peekable();
            while let Some(segment) = parts.next() {
                if !ancestor.is_empty() { ancestor.push('/'); }
                ancestor.push_str(segment);
                match aliases.entry(ancestor.to_lowercase()) {
                    std::collections::btree_map::Entry::Occupied(old) if old.get() != &ancestor =>
                        return Err(ProjectionError::ConflictingPaths),
                    std::collections::btree_map::Entry::Vacant(new) => { new.insert(ancestor.clone()); },
                    _ => {},
                }
                if parts.peek().is_some() || row.kind == ItemKind::Directory {
                    directories.insert(ancestor.clone());
                    if directories.len() > MAX_DIRECTORIES { return Err(ProjectionError::TooLarge); }
                }
            }
        }

        let mut children = BTreeMap::<Option<String>, Vec<String>>::new();
        children.insert(None,Vec::new());
        for relative in directories {
            if matches!(present.get(&relative), Some(ItemKind::File)) {
                return Err(ProjectionError::ConflictingPaths);
            }
            let parent = relative.rsplit_once('/').map(|(p,_)| p.to_owned());
            children.entry(parent).or_default().push(relative.clone());
            children.entry(Some(relative)).or_default();
        }
        Ok(Self { head: stored, generation: Arc::new(()), children })
    }

    /// The caller must freshly compare current attachment metadata before each
    /// request. Values cached at window creation do not authorize a later page.
    pub fn list(
        &self,
        expected: &AttachedHead,
        parent: Option<&str>,
        size: usize,
        cursor: Option<&Cursor>,
    ) -> Result<Page, ProjectionError> {
        if !valid_head(expected) { return Err(ProjectionError::InvalidHead); }
        if expected != &self.head { return Err(ProjectionError::DifferentHead); }
        if !(1..=MAX_PAGE).contains(&size) { return Err(ProjectionError::InvalidPageSize); }
        if parent.is_some_and(|path| !valid_relative(path)) {
            return Err(ProjectionError::InvalidRelativePath);
        }
        let key = parent.map(str::to_owned);
        let rows = self.children.get(&key).ok_or(ProjectionError::UnknownDirectory)?;
        let start = match cursor {
            Some(c) if Arc::ptr_eq(&self.generation,&c.generation) && c.parent == key
                && c.size == size && c.offset > 0 && c.offset < rows.len() => c.offset,
            Some(_) => return Err(ProjectionError::WrongCursor),
            None => 0,
        };
        let end = (start+size).min(rows.len());
        let directories = rows[start..end].iter().map(|path| CachedDirectory {
            relative_path: path.clone(),
            label: path.rsplit('/').next().unwrap_or_default().to_owned(),
            has_cached_children: self.children.get(&Some(path.clone())).is_some_and(|v|!v.is_empty()),
        }).collect();
        let next = (end < rows.len()).then(|| Cursor {generation:self.generation.clone(),parent:key,size,offset:end});
        Ok(Page { directories, next, scope: CatalogScope::AttachedSnapshotCacheOnly })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head() -> AttachedHead {
        AttachedHead { workspace_epoch:"fixture-workspace".into(),
            workspace_root_id:"fixture-root".into(), workspace_state_id:"fixture-state".into(),
            repository_id:"a".repeat(64), snapshot_id:"b".repeat(64), attached_root:"backup/home".into() }
    }

    fn row(h:&AttachedHead, path:&str, kind:ItemKind) -> PinnedRow {
        PinnedRow {repository_id:h.repository_id.clone(),snapshot_id:h.snapshot_id.clone(),repository_path:path.into(),kind}
    }

    fn data(h:&AttachedHead) -> Vec<PinnedRow> {
        vec![
            row(h,"backup/home",ItemKind::Directory),
            row(h,"backup/home/Zeta/child/no-file-exposure.txt",ItemKind::File),
            row(h,"backup/home/Alpha",ItemKind::Directory),
            row(h,"backup/home/root-file.txt",ItemKind::File),
            row(h,"backup/home/Empty",ItemKind::Directory),
        ]
    }

    #[test]
    fn committed_snapshot_lists_only_cached_directories_under_attached_root() {
        let h=head();
        let view=AttachedCache::from_attached_cache(&h,h.clone(),true,data(&h)).unwrap();
        let one=view.list(&h,None,2,None).unwrap();
        assert_eq!(one.scope,CatalogScope::AttachedSnapshotCacheOnly);
        assert_eq!(one.directories.iter().map(|d|d.relative_path.as_str()).collect::<Vec<_>>(),["Alpha","Empty"]);
        let two=view.list(&h,None,2,one.next.as_ref()).unwrap();
        assert_eq!(two.directories[0].relative_path,"Zeta");
        assert!(two.directories[0].has_cached_children && two.next.is_none());
        let sub=view.list(&h,Some("Zeta"),2,None).unwrap();
        assert_eq!(sub.directories[0].relative_path,"Zeta/child");
        assert!(view.list(&h,Some("Zeta/child"),2,None).unwrap().directories.is_empty());
        assert_eq!(view.list(&h,Some("root-file.txt"),2,None).unwrap_err(),ProjectionError::UnknownDirectory);
    }

    #[test]
    fn foreign_repository_old_snapshot_and_sibling_prefix_are_not_projected() {
        let h=head();
        for (repo,snapshot) in [("c","b"),("a","c")] {
            let mut inside=row(&h,"backup/home/In",ItemKind::Directory);
            inside.repository_id=repo.repeat(64);inside.snapshot_id=snapshot.repeat(64);
            assert_eq!(AttachedCache::from_attached_cache(&h,h.clone(),true,[inside]).err(),Some(ProjectionError::ForeignRow));
        }
        for path in ["backup/home2/In","backup/Home/In","backup","other/home/In",""] {
            assert_eq!(AttachedCache::from_attached_cache(&h,h.clone(),true,[row(&h,path,ItemKind::Directory)]).err(),Some(ProjectionError::OutsideAttachedRoot));
        }
    }

    #[test]
    fn attached_head_and_cursor_identity_are_checked_on_every_page() {
        let h=head();let a=AttachedCache::from_attached_cache(&h,h.clone(),true,data(&h)).unwrap();
        let b=AttachedCache::from_attached_cache(&h,h.clone(),true,data(&h)).unwrap();
        let mut changed=h.clone();changed.repository_id="c".repeat(64);
        let mut snapshot=h.clone();snapshot.snapshot_id="d".repeat(64);
        let mut root=h.clone();root.attached_root="backup/home2".into();
        let mut epoch=h.clone();epoch.workspace_epoch="different-workspace".into();
        let mut state=h.clone();state.workspace_state_id="different-state".into();
        let mut local=h.clone();local.workspace_root_id="different-root".into();
        for q in [changed,snapshot,root,epoch,state,local]{
            assert_eq!(AttachedCache::from_attached_cache(&h,q.clone(),true,data(&h)).err(),Some(ProjectionError::DifferentHead));
            assert_eq!(a.list(&q,None,2,None).unwrap_err(),ProjectionError::DifferentHead);
        }
        let first=a.list(&h,None,1,None).unwrap();
        assert_eq!(b.list(&h,None,1,first.next.as_ref()).unwrap_err(),ProjectionError::WrongCursor);
        assert_eq!(a.list(&h,Some("Zeta"),1,first.next.as_ref()).unwrap_err(),ProjectionError::WrongCursor);
        assert_eq!(a.list(&h,None,2,first.next.as_ref()).unwrap_err(),ProjectionError::WrongCursor);
        assert_eq!(a.list(&h,None,0,None).unwrap_err(),ProjectionError::InvalidPageSize);
    }

    #[test]
    fn rejects_uncommitted_aliases_invalid_path_and_unknown_child() {
        let h=head();
        assert_eq!(AttachedCache::from_attached_cache(&h,h.clone(),false,data(&h)).err(),Some(ProjectionError::MissingCommittedCache));
        for p in ["backup/home/AUX.txt","backup/home/a/../b","backup/home//bad","backup/home/ends.","backup/home/bad\\child"] {
            assert_eq!(AttachedCache::from_attached_cache(&h,h.clone(),true,[row(&h,p,ItemKind::File)]).err(),Some(ProjectionError::InvalidRelativePath));
        }
        for (x,y) in [("backup/home/a","backup/home/a/b"),("backup/home/Alpha/a","backup/home/alpha/b")] {
            assert_eq!(AttachedCache::from_attached_cache(&h,h.clone(),true,[row(&h,x,ItemKind::File),row(&h,y,ItemKind::File)]).err(),Some(ProjectionError::ConflictingPaths));
        }
        let empty=AttachedCache::from_attached_cache(&h,h.clone(),true,[]).unwrap();
        assert_eq!(empty.list(&h,Some("missing"),1,None).unwrap_err(),ProjectionError::UnknownDirectory);
        assert_eq!(empty.list(&h,Some("../other"),1,None).unwrap_err(),ProjectionError::InvalidRelativePath);
        assert!(empty.list(&h,None,1,None).unwrap().directories.is_empty());
    }

    #[test]
    fn explicitly_attached_snapshot_root_is_valid_but_does_not_show_files() {
        let mut h=head();h.attached_root.clear();
        let rows=[row(&h,"",ItemKind::Directory),row(&h,"top.txt",ItemKind::File),row(&h,"Folder",ItemKind::Directory)];
        let view=AttachedCache::from_attached_cache(&h,h.clone(),true,rows).unwrap();
        assert_eq!(view.list(&h,None,2,None).unwrap().directories[0].relative_path,"Folder");
    }
}