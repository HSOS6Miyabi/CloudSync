//! Read-only projection of the decisions already made by the local scanner.
//! Never feed these hints back into authorization, indexing or transfer logic.
use super::{Matcher, Rules};
use crate::{allow_roots::Scope, sync_protocol as ipc};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Arc;

const MAX_HINTS: usize = 32_768;
const INCLUDED_LIMIT: usize = 24_576;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Decision {
    Included,
    Excluded,
    Outside,
}

struct Batch {
    epoch: blake3::Hash,
    matcher: Arc<Matcher>,
    revision: Option<u64>,
    rows: BTreeMap<u64, Decision>,
}
thread_local! {
    static ACTIVE: RefCell<Option<Batch>> = const {RefCell::new(None)};
    static LAST_SENT: RefCell<Option<blake3::Hash>> = const {RefCell::new(None)};
}

// Match the shell snapshot's case-folded relative UTF-16 path hash. A miss on
// an uncommon case mapping is harmless: the menu retains its bounded fallback.
fn path_hash(name: &str) -> u64 {
    let mut hash = 14695981039346656037u64;
    for c in name.chars().flat_map(char::to_lowercase) {
        for ch in c.encode_utf16(&mut [0; 2]) {
            hash = (hash ^ u64::from(*ch)).wrapping_mul(1099511628211);
        }
    }
    hash
}

impl Batch {
    fn push(&mut self, name: &str, decision: Decision) {
        if self.rows.len() >= MAX_HINTS
            || (decision == Decision::Included && self.rows.len() >= INCLUDED_LIMIT)
        {
            return;
        }
        let key = path_hash(name);
        self.rows
            .entry(key)
            .and_modify(|prior| {
                // The narrower selection carried by the provider wins over the
                // generic "in scope" result for the same path.
                if decision == Decision::Outside || *prior == Decision::Included {
                    *prior = decision;
                }
            })
            .or_insert(decision);
    }
    fn packed(&self) -> String {
        // Fixed-width ASCII keeps a 32K-entry event below 550 KiB. No raw
        // file names, identities, handles, or provider secrets are included.
        let mut packed = String::with_capacity(self.rows.len() * 17);
        for (key, decision) in &self.rows {
            packed.push(match decision {
                Decision::Included => 'i',
                Decision::Excluded => 'e',
                Decision::Outside => 'o',
            });
            let _ = write!(packed, "{key:016x}");
        }
        packed
    }
}

// Only the coordinating scanner thread contributes. Remote worker threads
// never contend on this list, and distinct Rules on the same thread are ignored.
#[doc(hidden)] pub struct Capture {
    previous: Option<Batch>,
    _local: std::marker::PhantomData<std::rc::Rc<()>>,
}
#[doc(hidden)] pub fn start(rules: &Rules, epoch: blake3::Hash, changed: bool) -> Capture {
    if changed {
        LAST_SENT.set(None);
    }
    let previous = ACTIVE.replace(Some(Batch {
        epoch,
        matcher: rules.matcher.clone(),
        revision: rules.allow_scope.as_ref().map(|v| v.0),
        rows: BTreeMap::new(),
    }));
    Capture {
        previous,
        _local: std::marker::PhantomData,
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let Some(batch) = ACTIVE.replace(self.previous.take()) else {
            return;
        };
        if batch.rows.is_empty() || std::thread::panicking() || !ipc::is_event_pipe_connected() {
            return;
        }
        let items = batch.packed();
        let mut digest = blake3::Hasher::new();
        digest.update(batch.epoch.as_bytes());
        digest.update(items.as_bytes());
        let key = digest.finalize();
        if LAST_SENT.replace(Some(key)) == Some(key) {
            return;
        }
        ipc::emit_provider_notice(
            "cloudsync",
            "shell-items-v1",
            &serde_json::json!({"epoch":batch.epoch.to_hex().to_string(),"items":items}),
        );
    }
}

#[doc(hidden)] pub fn observe(rules: &Rules, path: &str, scope: Scope) {
    ACTIVE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(batch) = slot.as_mut() else { return };
        if Arc::ptr_eq(&rules.matcher, &batch.matcher)
            && rules.allow_scope.as_ref().map(|v| v.0) == batch.revision
        {
            batch.push(
                path,
                match scope {
                    Scope::Include => Decision::Included,
                    Scope::TraverseOnly => Decision::Outside,
                    Scope::Exclude => Decision::Excluded,
                },
            );
        }
    });
}

#[cfg(windows)]
#[doc(hidden)] pub fn outside(path: &str) {
    ACTIVE.with(|slot| {
        if let Some(batch) = slot.borrow_mut().as_mut() {
            batch.push(path, Decision::Outside);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_results_reuse_scanner_and_separate_rule_scopes() {
        let rules = Rules::parse("glob:folder/**/n?st*.txt\npath:manual").unwrap();
        let foreign = Rules::parse("").unwrap();
        let guard = start(&rules, blake3::hash(b"one"), true);
        assert!(rules.excludes("Folder/sub/nested.txt"));
        assert!(!rules.excludes("Folder/ok.bin"));
        assert!(rules.excludes("manual/file"));
        assert!(!foreign.excludes("other"));
        ACTIVE.with(|slot| {
            let mut slot = slot.borrow_mut();
            let batch = slot.as_mut().unwrap();
            assert_eq!(batch.rows.len(), 3);
            assert_eq!(
                batch.rows[&path_hash("folder/sub/NESTED.txt")],
                Decision::Excluded
            );
            assert_eq!(batch.rows[&path_hash("folder/ok.bin")], Decision::Included);
            batch.push("outside", Decision::Outside);
            batch.push("outside", Decision::Included);
            assert_eq!(batch.rows[&path_hash("outside")], Decision::Outside);
            assert_eq!(batch.packed().len(), 4 * 17);
        });
        drop(guard);
        assert!(ACTIVE.with(|slot| slot.borrow().is_none()));
    }
}
