//! Verified folder convergence, separately from child transfer success.
use super::{cs_mark_synced_directory, cs_shell_sync_status, hr, notify_sync_result, wide};
use crate::cloud_native::ShellFeedbackState;
use anyhow::{Context, Result};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Mutex, OnceLock},
};

// One worker normally owns one workspace. Identical relative paths in a
// second workspace conservatively defer a refresh until the next pass.
// Never hold this lock over filesystem, COM or network calls.
fn active() -> &'static Mutex<HashMap<String, usize>> {
    static ACTIVE: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    ACTIVE.get_or_init(Mutex::default)
}

pub struct DirectoryActivity(Vec<String>);

impl DirectoryActivity {
    #[doc(hidden)] pub fn begin(file: &str) -> Self {
        let mut parents = Vec::new();
        let mut child = file;
        while let Some((parent, _)) = child.rsplit_once('/') {
            parents.push(parent.to_lowercase());
            child = parent;
        }
        let mut map = active().lock().unwrap_or_else(|e| e.into_inner());
        for parent in &parents {
            *map.entry(parent.clone()).or_default() += 1;
        }
        Self(parents)
    }

    fn busy(name: &str) -> bool {
        let key = name.to_lowercase();
        active().lock().unwrap_or_else(|e| e.into_inner()).contains_key(&key)
    }
}

impl Drop for DirectoryActivity {
    fn drop(&mut self) {
        let mut map = active().lock().unwrap_or_else(|e| e.into_inner());
        for name in &self.0 {
            if let Some(count) = map.get_mut(name) {
                *count -= 1;
                if *count == 0 {
                    map.remove(name);
                }
            }
        }
    }
}

// Session-local only. Reconnect must recheck even a directory whose CF state
// was already current: Explorer can retain a previous worker's byte tuple.
#[derive(Default)]
pub struct DirectoryFeedback {
    refreshed: Mutex<HashSet<(u64, u64)>>,
}

impl DirectoryFeedback {
    #[doc(hidden)] pub fn settle(&self, name: &str, path: &Path, key: &str) -> Result<()> {
        if DirectoryActivity::busy(name) {
            return Ok(());
        }
        let (v, id) = key.split_once(':').context("missing directory identity")?;
        let physical = (u64::from_str_radix(v, 16)?, u64::from_str_radix(id, 16)?);
        let mut verified = 0;
        let p = wide(path);
        let result = hr(unsafe {
            cs_mark_synced_directory(p.as_ptr(), physical.0, physical.1, &mut verified)
        })?;
        if verified == 0 {
            return Ok(());
        }
        let already_refreshed = self.refreshed.lock().unwrap_or_else(|e| e.into_inner())
            .contains(&physical);
        if (result != 0 && already_refreshed) || DirectoryActivity::busy(name) {
            return Ok(());
        }
        let code = ShellFeedbackState::VerifiedDirectory.native_code();
        if unsafe { cs_shell_sync_status(p.as_ptr(), code) } >= 0 {
            self.refreshed.lock().unwrap_or_else(|e| e.into_inner()).insert(physical);
        } else {
            self.refreshed.lock().unwrap_or_else(|e| e.into_inner()).remove(&physical);
            notify_sync_result(path);
        }
        Ok(())
    }

    #[doc(hidden)] pub fn force_settle(&self, name: &str, path: &Path, key: &str) -> Result<()> {
        if let Some((v, id)) = key.split_once(':') {
            if let (Ok(v), Ok(id)) = (u64::from_str_radix(v, 16), u64::from_str_radix(id, 16)) {
                self.refreshed.lock().unwrap_or_else(|e| e.into_inner()).remove(&(v, id));
            }
        }
        self.settle(name, path, key)
    }
}

#[cfg(test)]
mod tests {
    use super::DirectoryActivity as Work;

    #[test]
    fn active_siblings_hold_only_their_ancestors_until_both_finish() {
        let a = Work::begin("ScopedRoot/a/inner/file");
        let b = Work::begin("ScopedRoot/b/file");
        assert!(Work::busy("ScopedRoot/a/inner"));
        assert!(!Work::busy("ScopedRoot/ab"));
        assert!(Work::busy("ScopedRoot"));
        drop(a);
        assert!(!Work::busy("ScopedRoot/a"));
        assert!(Work::busy("scopedroot/b"));
        assert!(Work::busy("ScopedRoot"));
        drop(b);
        assert!(!Work::busy("ScopedRoot"));
    }
}
