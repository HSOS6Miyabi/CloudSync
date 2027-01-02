//! Show items beside selected roots without admitting them to the sync
//! plan. No recursion, content opens, remote requests or manual exclusions.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::os::windows::fs::MetadataExt;
use std::time::Instant;

struct Seen {
    id: String,
    write: u64,
    size: u64,
    recheck: Instant,
}

#[derive(Default)]
pub(super) struct OutsideScope {
    shown: BTreeMap<String, Seen>,
    moved: BTreeSet<String>,
}
fn prefixes(selected: &[String]) -> BTreeSet<String> {
    selected.iter().map(|s| s.split('/').next().unwrap_or("").to_lowercase()).collect()
}
fn candidate(name: &str, selected: &BTreeSet<String>) -> bool {
    !selected.is_empty() && !selected.contains("") && !name.contains('/')
        && valid_path(name) && !cloudsync_base::model::is_reserved_dot_segment(name) && !selected.contains(&name.to_lowercase())
}
fn shell_link(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
        ["lnk", "url", "wsh"].iter().any(|suffix| ext.eq_ignore_ascii_case(suffix))
    })
}

// StorageFile cannot represent a Shell shortcut. Check the primary status
// using a fresh Shell item and never ask the shortcut for its target.
fn confirmed(path: &Path) -> bool {
    let Ok(item) = shell_read_item_properties(path) else { return false };
    item.sync_transfer_status.is_some_and(|flags| flags & 0x127 == 0x100)
        && item.transfer_progress.is_none()
        && !matches!(item.provider_state, Some(4 | 5 | 6 | 10))
        && item.custom_states.iter().any(|v| {
            v.id == 9001 && v.value == "未在同步范围内"
        })
}
pub(super) fn show(root: &Path, path: &Path, id: &str) -> bool {
    let Some((volume, number)) = id.split_once(':') else { return false };
    let (Ok(volume), Ok(number)) = (u64::from_str_radix(volume,16), u64::from_str_radix(number,16))
        else { return false };
    // Set only the reversible local exclusion marker. The native check is
    // against the same handle that receives the pin and cannot recall data.
    let marked = unsafe { cs_mark_local_outside(wide(root).as_ptr(),wide(path).as_ptr(),volume,number) };
    if file_id(path).ok().as_deref() != Some(id) { return false; }
    if marked < 0 && std::env::var_os("CLOUDSYNC_CFAPI_TEST").is_some() {
        eprintln!("outside exclusion marker HRESULT=0x{:08X}",marked as u32);
    }
    let status = unsafe {
        cs_shell_sync_status(wide(path).as_ptr(), crate::cloud::ShellFeedbackState::OutsideScope.native_code())
    };
    status >= 0 && confirmed(path)
}

impl OutsideScope {
    fn forget(&mut self, folded: &str) {
        if let Some(previous) = self.shown.remove(folded) {
            if self.moved.len() < 8192 { self.moved.insert(previous.id); }
        }
    }

    fn observe(&mut self, root: &Path, name: &str, structural: bool) {
        cloudsync_base::exclusions::observed::outside(name);
        let path = root.join(name);
        let folded = name.to_lowercase();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(error) => {
                if error.kind() == std::io::ErrorKind::NotFound { self.forget(&folded); }
                return;
            }
        };
        if meta.file_type().is_symlink() || (meta.file_attributes() & 0x400 != 0 && !is_placeholder(&path)) {
            self.forget(&folded);
            return;
        }
        let Ok(id) = file_id(&path) else { return };
        let now = Instant::now();
        if let Some(previous) = self.shown.get(&folded) {
            if previous.id != id {
                self.forget(&folded);
            } else if !structural && previous.write == meta.last_write_time()
                && previous.size == meta.file_size() && now < previous.recheck {
                return;
            }
        }
        // A create may arrive while the application still holds the file.
        if file_id(&path).ok().as_ref() != Some(&id) { return; }
        let verified = (self.shown.contains_key(&folded) && confirmed(&path)) || show(root,&path,&id);
        self.shown.insert(folded, Seen {
            id, write: meta.last_write_time(), size: meta.file_size(),
            recheck: now + Duration::from_secs(if verified { 60 } else { 1 }),
        });
    }

    pub(super) fn refresh(&mut self, root: &Path, selected: &[String]) {
        let selected = prefixes(selected);
        if selected.is_empty() || selected.contains("") { return; }
        let Ok(entries) = std::fs::read_dir(root) else { return };
        let mut missing = self.shown.keys().cloned().collect::<BTreeSet<_>>();
        for entry in entries {
            let Ok(entry) = entry else { return };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
            if candidate(&name, &selected) {
                missing.remove(&name.to_lowercase());
                self.observe(root, &name, false);
            }
        }
        for old in missing { self.forget(&old); }
    }

    pub(super) fn publish_cached(&self) {
        for name in self.shown.keys() {
            cloudsync_base::exclusions::observed::outside(name);
        }
    }

    pub(super) fn changed(
        &mut self, root: &Path, selected: &[String], changes: &BTreeMap<String, bool>,
    ) {
        let selected = prefixes(selected);
        for (name, structural) in changes {
            if candidate(name, &selected) { self.observe(root, name, *structural); }
        }
    }

    // Scan results already include physical identities. A moved shortcut
    // may carry STS_EXCLUDED but has no WinRT 9001 vector to identify it.
    pub(super) fn finish_moves(
        &mut self,
        workspace: &cloudsync_base::model::Workspace,
        entries: &cloudsync_base::model::Entries,
    ) {
        if self.moved.is_empty() { return; }
        for (name, entry) in entries {
            if !self.moved.contains(&entry.file_key) { continue; }
            let Ok(path) = workspace.path(name) else { continue };
            if file_id(&path).ok().as_ref() == Some(&entry.file_key) {
                clear_after_move(&path);
            }
        }
        self.moved.clear();
    }
}

// Only called for an item independently verified as included. Metadata
// from a previous process may follow a shortcut into a selected folder.
pub(super) fn clear_after_move(path: &Path) {
    let ours = unsafe { cs_shell_outside_badge(wide(path).as_ptr()) } == 0;
    if (ours || (shell_link(path) && matches!(shell_read_sync_flags(path),Ok(Some(v)) if v&0x100!=0)))
        && matches!(joint_scope_pin_observation(path), Ok(None | Some(false)))
    {
        publish_inclusion(path, false);
    }
}
