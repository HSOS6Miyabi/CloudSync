//! Explicit hold set for incomplete local file censuses. A deferred leaf is
//! not absence. Protect that path, its ancestors, and its descendants from
//! structural reconciliation without holding unrelated siblings.
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct DeferredScanPaths(BTreeSet<String>);

impl DeferredScanPaths {
    pub(crate) fn from_paths<'a>(paths: impl IntoIterator<Item = &'a String>) -> Self {
        Self(paths.into_iter().map(|p| p.to_lowercase()).collect())
    }

    pub(crate) fn insert(&mut self, path: &str) {
        self.0.insert(path.to_lowercase());
    }

    /// O(depth * log(number of held paths)), plus one ordered range lookup.
    pub(crate) fn related(&self, path: &str) -> bool {
        if self.0.is_empty() { return false; }
        let path = path.to_lowercase();
        if path.is_empty() || self.0.contains(&path) { return true; }
        let mut ancestor = path.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            if self.0.contains(parent) { return true; }
            ancestor = parent;
        }
        let prefix = format!("{path}/");
        self.0.range(prefix.clone()..).next().is_some_and(|held| held.starts_with(&prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_only_related_namespace_with_case_fold_and_component_boundaries() {
        let source = vec!["Docs/Work/a.txt".to_string()];
        let mut paths = DeferredScanPaths::from_paths(&source);
        for p in ["", "docs", "DOCS/WORK", "docs/work/A.TXT", "docs/work/a.txt/child"] {
            assert!(paths.related(p), "{p}");
        }
        for p in ["doc", "docs2", "docs/workspace", "docs/other", "docs/work/b.txt", "other", "docs/work/a.txt2"] {
            assert!(!paths.related(p), "{p}");
        }
        paths.insert("Moved/New");
        assert!(paths.related("moved"));
        assert!(paths.related("moved/new/x"));
        assert!(!paths.related("moved/other"));
        assert!(!DeferredScanPaths::default().related(""));
    }
}
