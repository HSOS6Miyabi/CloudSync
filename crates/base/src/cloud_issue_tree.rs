//! Advisory, identity-bound propagation. Derive from the completed problem
//! list, never by enumerating children. Only claims written by this projector
//! may be released. Real CF in-sync/pin state is deliberately untouched.
use super::*;
use std::collections::BTreeMap;
const WARNING: u32 = 0x80;
const ERROR: u32 = 0x10;
const EXCLUDED: u32 = 0x100;

#[derive(Default, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[doc(hidden)] pub struct Claim {
    file: String,
    owned: u32,
    shown: u32,
}

#[derive(Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssueTree {
    folders: BTreeMap<String, Claim>,
    #[serde(skip)]
    refreshed: bool,
}

fn aggregate<'a>(issues: impl Iterator<Item = (&'a str, bool)>) -> BTreeMap<String, u32> {
    let mut levels = BTreeMap::new();
    for (path, severe) in issues {
        if !valid_path(path) {
            continue;
        }
        let mut parent = path;
        let bit = if severe { ERROR } else { WARNING };
        while !parent.is_empty() {
            parent = parent.rsplit_once('/').map_or("", |(prefix, _)| prefix);
            let prior = levels.entry(parent.to_owned()).or_insert(0);
            if *prior & bit != 0 {
                break;
            }
            *prior |= bit;
        }
    }
    levels
}

fn identity(root: &Path, name: &str) -> Option<(std::path::PathBuf, String)> {
    use std::os::windows::fs::MetadataExt;
    if !name.is_empty() && !valid_path(name) {
        return None;
    }
    let mut target = root.to_owned();
    for part in name.split('/').filter(|x| !x.is_empty()) {
        target.push(part);
        let meta = std::fs::symlink_metadata(&target).ok()?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || (meta.file_attributes() & 0x400 != 0 && !is_placeholder(&target))
        {
            return None;
        }
    }
    let key = file_id(&target).ok()?;
    (!key.is_empty()).then_some((target, key))
}

impl IssueTree {
    #[doc(hidden)] pub fn project<'a>(
        &mut self,
        root: &Path,
        issues: impl Iterator<Item = (&'a str, bool)>,
        complete: bool,
    ) -> bool {
        use crate::cloud_native::{ShellFeedbackState as Feedback, ShellSyncState as Legacy};
        let mut wanted = aggregate(issues);
        if self.folders.is_empty() && wanted.is_empty() {
            return false;
        }
        if !owned_root(root).unwrap_or(false) {
            return false;
        }
        for (name, claim) in &self.folders {
            let bits = wanted.entry(name.clone()).or_default();
            // A failed scan is not proof of resolution.
            if !complete {
                *bits |= claim.shown;
            }
        }
        let mut changed = false;
        for (name, bits) in wanted {
            let prior = self.folders.get(&name).cloned().unwrap_or_default();
            let Some((target, file)) = identity(root, &name) else {
                continue;
            };
            if self.refreshed && prior.file == file && prior.shown == bits {
                continue;
            }
            let mut claim = if prior.file == file {
                prior.clone()
            } else {
                Claim {
                    file,
                    ..Default::default()
                }
            };
            let Ok(current) = shell_read_sync_flags(&target) else {
                continue;
            };
            let flags = current.unwrap_or(0);
            if flags & EXCLUDED != 0 || file_id(&target).ok().as_ref() != Some(&claim.file) {
                continue;
            }
            let release = claim.owned & !bits;
            if release != 0 {
                let state = match release {
                    ERROR => Feedback::ResolvedError,
                    WARNING => Feedback::ResolvedWarning,
                    n if n == (WARNING | ERROR) => Feedback::ResolvedBoth,
                    _ => continue,
                };
                shell_feedback_status(&target, state);
            }
            for (bit, state) in [(WARNING, Legacy::Conflict), (ERROR, Legacy::PermanentError)] {
                if bits & bit != 0 && (flags & bit == 0 || claim.owned & bit != 0) {
                    shell_sync_status(&target, state);
                    claim.owned |= bit;
                }
            }
            let Ok(after) = shell_read_sync_flags(&target) else {
                continue;
            };
            let after = after.unwrap_or(0);
            claim.owned &= after;
            claim.shown = after & (bits | claim.owned);
            if claim == prior {
                continue;
            }
            if claim.shown == 0 {
                self.folders.remove(&name);
            } else {
                self.folders.insert(name, claim);
            }
            changed = true;
        }
        self.refreshed = true;
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn siblings_keep_warning_after_error_resolves() {
        let input = [
            ("Team/Sub/a", false),
            ("Team/Sub/b", false),
            ("Team/other/c", true),
        ];
        let all = aggregate(input.into_iter());
        assert_eq!(all["Team"], WARNING | ERROR);
        assert_eq!(all["Team/Sub"], WARNING);
        assert_eq!(all["Team/other"], ERROR);
        assert_eq!(all[""], WARNING | ERROR);
        let rest = aggregate(input[1..2].iter().copied());
        assert_eq!(rest["Team"], WARNING);
        assert!(!rest.contains_key("Team/other"));
        assert!(aggregate([("../invalid", true)].into_iter()).is_empty());
    }
}
