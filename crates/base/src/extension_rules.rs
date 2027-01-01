//! Reversible filename-only preprocessing at the ordinary object boundary.
//! Sync keys, digests, conflict policies and exclusions use logical paths.
use crate::processor_policy::NameMode;
use anyhow::{ensure, Result};
use std::{borrow::Cow, collections::BTreeMap, sync::OnceLock};

pub const DEFAULT_SUFFIX: &str = "clsy";
pub const DOTFILE_COMPAT_PREFIX: &str = "_csdot_";

/// Leading-dot regular filenames (e.g. `.config`, `.jpg`, `.gitignore`) are
/// rejected by some storage backends (WPS returns HTTP 403) and hidden/denied
/// on Apache WebDAV/FTP. Escape them by default with a reversible prefix, and
/// escape literal names that already start with `DOTFILE_COMPAT_PREFIX` so the
/// mapping is injective and collision-free.
pub fn needs_dotfile_compat(leaf: &str) -> bool {
    (leaf.starts_with('.') && leaf.len() > 1 && leaf != "..")
        || leaf.starts_with(DOTFILE_COMPAT_PREFIX)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuffixRules {
    suffixes: BTreeMap<String, String>,
}

static WORKER: OnceLock<SuffixRules> = OnceLock::new();

pub fn configure(raw: &str) -> Result<()> {
    let rules = SuffixRules::parse(raw)?;
    ensure!(
        WORKER.set(rules.clone()).is_ok() || worker() == &rules,
        "extension rules already initialized for this worker"
    );
    Ok(())
}

#[doc(hidden)] pub fn worker() -> &'static SuffixRules {
    WORKER.get_or_init(SuffixRules::default)
}

fn token(x: &str) -> Result<String> {
    let x = x.trim();
    let x = x.strip_prefix('.').unwrap_or(x);
    ensure!(
        (1..=24).contains(&x.len())
            && x.as_bytes()[0].is_ascii_alphanumeric()
            && x.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
        "extension rule must contain a simple file extension and suffix"
    );
    Ok(x.to_owned())
}

impl SuffixRules {
    pub fn parse(raw: &str) -> Result<Self> {
        ensure!(raw.len() <= 4096, "extension rules too long");
        let mut suffixes = BTreeMap::new();
        for row in raw
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (from, to) = match row.split_once('=') {
                Some((from, to)) => (token(from)?.to_ascii_lowercase(), token(to)?),
                None => (token(row)?.to_ascii_lowercase(), DEFAULT_SUFFIX.to_owned()),
            };
            ensure!(
                suffixes.insert(from, to).is_none(),
                "duplicate extension rule"
            );
            ensure!(suffixes.len() <= 32, "too many extension rules");
        }
        ensure!(
            !suffixes
                .values()
                .any(|s| suffixes.contains_key(&s.to_ascii_lowercase())),
            "a suffix cannot also be a source extension"
        );
        Ok(Self { suffixes })
    }

    pub fn active(&self) -> bool {
        !self.suffixes.is_empty()
    }

    fn suffix(&self, leaf: &str) -> Option<&str> {
        if !self.active() {
            return None;
        }
        let (mut stem, last) = leaf.rsplit_once('.')?;
        if stem.is_empty() {
            return None;
        }
        if let Some(tag) = self.suffixes.get(&last.to_ascii_lowercase()) {
            return Some(tag);
        }
        // Escape literal names (a.exe.bin -> a.exe.bin.bin) once.
        while let Some((head, next)) = stem.rsplit_once('.') {
            if head.is_empty() {
                break;
            }
            if let Some(tag) = self.suffixes.get(&next.to_ascii_lowercase()) {
                return tag.eq_ignore_ascii_case(last).then_some(tag);
            }
            if !next.eq_ignore_ascii_case(last) {
                break;
            }
            stem = head;
        }
        None
    }

    /// Call only for files. Content-only encryption leaves the name visible.
    /// Leading-dot / extension-only filenames are always escaped by default
    /// (even when no custom extension suffix rule is configured) so backends
    /// like WPS, WebDAV, and FTP accept them transparently.
    pub fn stored<'a>(&self, leaf: &'a str, naming: NameMode) -> Result<Cow<'a, str>> {
        if naming != NameMode::Plain {
            return Ok(Cow::Borrowed(leaf));
        }
        let dot_escaped = needs_dotfile_compat(leaf);
        let base: Cow<'a, str> = if dot_escaped {
            ensure!(safe_leaf(leaf), "invalid logical file name");
            Cow::Owned(format!("{DOTFILE_COMPAT_PREFIX}{leaf}"))
        } else {
            Cow::Borrowed(leaf)
        };
        let stored: Cow<'a, str> = if let Some(tag) = self.suffix(&base) {
            ensure!(safe_leaf(leaf), "invalid logical file name");
            Cow::Owned(format!("{base}.{tag}"))
        } else if base
            .rsplit_once('.')
            .is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case(DEFAULT_SUFFIX))
        {
            // Because `.clsy` is unconditionally stripped on decode across all
            // devices, literal `*.clsy` filenames must always be escaped once.
            ensure!(safe_leaf(leaf), "invalid logical file name");
            Cow::Owned(format!("{base}.{DEFAULT_SUFFIX}"))
        } else {
            base
        };
        if matches!(stored, Cow::Owned(_)) {
            ensure!(
                stored.encode_utf16().count() <= 255 && stored.len() <= 255,
                "extension suffix would make the stored name too long"
            );
        }
        Ok(stored)
    }

    /// Keep names from an exact prior binding across configuration changes.
    /// Only accept a literal, one dotfile compat prefix, or one extra suffix,
    /// never arbitrary aliases.
    pub fn logical<'a>(
        &self,
        stored: &'a str,
        naming: NameMode,
        prior: Option<&str>,
    ) -> Result<&'a str> {
        if naming != NameMode::Plain || prior == Some(stored) {
            return Ok(stored);
        }
        let mut candidate = stored;
        if let Some((base, tag)) = stored.rsplit_once('.') {
            let unescaped_base = base
                .strip_prefix(DOTFILE_COMPAT_PREFIX)
                .filter(|rest| needs_dotfile_compat(rest));
            let prior_matches = (prior == Some(base) || (unescaped_base.is_some() && prior == unescaped_base))
                && token(tag).is_ok_and(|canonical| canonical == tag);
            let default_clsy_matches =
                !base.is_empty() && tag.eq_ignore_ascii_case(DEFAULT_SUFFIX);
            let rule_matches = self
                .suffix(base)
                .is_some_and(|s| s.eq_ignore_ascii_case(tag));
            if prior_matches || rule_matches || default_clsy_matches {
                let logical_check = unescaped_base.unwrap_or(base);
                ensure!(
                    safe_leaf(logical_check),
                    "unsafe file name after removing extension suffix"
                );
                candidate = base;
            }
        }
        if let Some(rest) = candidate.strip_prefix(DOTFILE_COMPAT_PREFIX) {
            if needs_dotfile_compat(rest) && safe_leaf(rest) {
                return Ok(rest);
            }
        }
        Ok(candidate)
    }
}

fn safe_leaf(leaf: &str) -> bool {
    !leaf.contains(['/', '\\'])
        && crate::model::valid_path(leaf)
        && !leaf.eq_ignore_ascii_case(crate::model::WORK)
}

/// Existing ordinary live-object layout shared with management. This maps
/// names only; catalog/identity proof is needed to establish one object.
#[inline]
#[doc(hidden)] pub fn ordinary_files_namespace_path(p:&str)->Result<String>{
    let (parent,leaf)=match p.rsplit_once('/'){Some((d,f))=>(d,f),None=>("",p)};
    let stored=plain_file(leaf)?;
    Ok(if parent.is_empty(){format!("files/{stored}")}else{format!("files/{parent}/{stored}")})
}

#[doc(hidden)] pub fn plain_file(leaf: &str) -> Result<Cow<'_, str>> {
    worker().stored(leaf, NameMode::Plain)
}

/// Validate a pair recorded by an ID-based drive. Directories are literal.
/// A changed rule never authorizes moving or deleting a sibling of this item.
#[doc(hidden)] pub fn bound_leaf(logical: &str, physical: &str, directory: bool) -> bool {
    if logical == physical {
        return true;
    }
    if directory || !safe_leaf(logical) {
        return false;
    }
    let suffix_match = |base: &str, cand: &str| {
        cand == base
            || cand
                .strip_prefix(base)
                .and_then(|s| s.strip_prefix('.'))
                .is_some_and(|s| token(s).is_ok_and(|t| t == s))
    };
    if suffix_match(logical, physical) {
        return true;
    }
    if needs_dotfile_compat(logical) {
        if let Some(after_prefix) = physical.strip_prefix(DOTFILE_COMPAT_PREFIX) {
            if suffix_match(logical, after_prefix) {
                return true;
            }
        }
    }
    false
}

#[doc(hidden)] pub fn project_leaf<'a>(
    physical: &'a str,
    directory: bool,
    prior: Option<&str>,
) -> Result<&'a str> {
    if directory {
        Ok(physical)
    } else {
        worker().logical(physical, NameMode::Plain, prior)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn visible_names_roundtrip_and_encrypted_names_bypass() {
        let rules = SuffixRules::parse(" .exe = .bin ; MSI=attachment\n docx=bin").unwrap();
        for (plain, wire) in [
            ("x.EXE", "x.EXE.bin"),
            ("x.msi", "x.msi.attachment"),
            ("abc.exe.bin", "abc.exe.bin.bin"),
            ("a.exe.bin.bin", "a.exe.bin.bin.bin"),
            ("版本.最终.docx", "版本.最终.docx.bin"),
            (".exe", "_csdot_.exe.bin"),
            (".config", "_csdot_.config"),
            (".jpg", "_csdot_.jpg"),
            (".gitignore", "_csdot_.gitignore"),
            (".env.local", "_csdot_.env.local"),
            ("_csdot_.jpg", "_csdot__csdot_.jpg"),
            ("a.bin", "a.bin"),
        ] {
            assert_eq!(rules.stored(plain, NameMode::Plain).unwrap(), wire);
            assert_eq!(rules.logical(wire, NameMode::Plain, None).unwrap(), plain);
            for crypt in [NameMode::StandardBase32, NameMode::StandardBase64] {
                assert_eq!(rules.stored(plain, crypt).unwrap(), plain);
                assert_eq!(rules.logical(wire, crypt, None).unwrap(), wire);
            }
        }
        // Default (empty) rules still apply reversible dotfile compat AND
        // unconditionally strip `.clsy` / escape literal `.clsy`.
        let default_rules = SuffixRules::default();
        for (plain, wire) in [
            (".config", "_csdot_.config"),
            (".jpg", "_csdot_.jpg"),
            ("_csdot_.config", "_csdot__csdot_.config"),
            ("notes.clsy", "notes.clsy.clsy"),
            (".clsy", "_csdot_.clsy.clsy"),
            ("normal.txt", "normal.txt"),
        ] {
            assert_eq!(default_rules.stored(plain, NameMode::Plain).unwrap(), wire);
            assert_eq!(default_rules.logical(wire, NameMode::Plain, None).unwrap(), plain);
            if plain != wire {
                assert!(bound_leaf(plain, wire, false));
                assert!(!bound_leaf(plain, wire, true));
            }
        }
        // Unconditional `.clsy` stripping works even with ZERO rules configured.
        for (wire, expected) in [
            ("tool.EXE.clsy", "tool.EXE"),
            ("installer.msi.CLSY", "installer.msi"),
            ("_csdot_.exe.clsy", ".exe"),
            ("notes.clsy.clsy", "notes.clsy"),
            ("literal.clsy", "literal"),
        ] {
            assert_eq!(default_rules.logical(wire, NameMode::Plain, None).unwrap(), expected);
        }
        // Existing remote dotfiles without prefix pass through untouched.
        assert_eq!(default_rules.logical(".gitignore", NameMode::Plain, None).unwrap(), ".gitignore");
        assert_eq!(default_rules.logical("_csdot_.config.clsy", NameMode::Plain, Some(".config")).unwrap(), ".config");
        assert!(bound_leaf(".config", "_csdot_.config.clsy", false));
        assert!(!bound_leaf(".config", "_csdot_.config.clsy", true));
        assert_eq!(
            rules
                .logical("x.exe.bin", NameMode::Plain, Some("x.exe.bin"))
                .unwrap(),
            "x.exe.bin"
        );
        assert_eq!(
            SuffixRules::default()
                .logical("x.exe.bin", NameMode::Plain, Some("x.exe"))
                .unwrap(),
            "x.exe"
        );
    }
    #[test]
    fn prior_binding_and_mixed_case_escapes_are_exact() {
        let rules = SuffixRules::parse("exe=clsy").unwrap();
        for name in ["x.ExE.CLSY", "x.eXe.Clsy.clsy", "x.exe.clsy.CLSY.clsy"] {
            let stored = rules.stored(name, NameMode::Plain).unwrap();
            assert_eq!(stored, format!("{name}.clsy"));
            assert_eq!(rules.logical(&stored, NameMode::Plain, None).unwrap(), name);
            assert_eq!(
                rules
                    .logical(&stored, NameMode::Plain, Some(&stored))
                    .unwrap(),
                stored
            );
            assert!(bound_leaf(name, &stored, false));
            assert!(!bound_leaf(name, &stored, true));
        }
        for raw in ["x.exe. clsy", "x.exe.clsy ", "x.exe..clsy "] {
            assert_eq!(
                rules.logical(raw, NameMode::Plain, Some("x.exe")).unwrap(),
                raw
            );
        }
        // Shorthand omits "=suffix" and defaults to DEFAULT_SUFFIX ("clsy").
        let short = SuffixRules::parse("exe, .MSI; doc=dat").unwrap();
        assert_eq!(short.stored("a.EXE", NameMode::Plain).unwrap(), "a.EXE.clsy");
        assert_eq!(short.stored("b.msi", NameMode::Plain).unwrap(), "b.msi.clsy");
        assert_eq!(short.stored("c.doc", NameMode::Plain).unwrap(), "c.doc.dat");
        assert_eq!(short.logical("a.EXE.clsy", NameMode::Plain, None).unwrap(), "a.EXE");
        // Legacy explicit "=csy" configs remain supported.
        let legacy = SuffixRules::parse("exe=csy").unwrap();
        assert_eq!(legacy.stored("x.EXE", NameMode::Plain).unwrap(), "x.EXE.csy");
    }
    #[test]
    fn rejects_ambiguous_unsafe_or_oversize_names() {
        for bad in [
            "exe=", "=clsy", "clsy", "exe,clsy=bin", "exe=exe", "x=y,y=z", "X=a,x=b", "x=../z", "x=.", "x=:a", "x=..x", "x=s/a",
        ] {
            assert!(SuffixRules::parse(bad).is_err(), "{bad}");
        }
        let rules = SuffixRules::parse("exe=bin").unwrap();
        assert!(rules
            .stored(&format!("{}.exe", "x".repeat(249)), NameMode::Plain)
            .is_err());
        assert!(rules.stored("../x.exe", NameMode::Plain).is_err());
    }
}

#[cfg(test)]
#[test]
fn ordinary_files_layout_reuses_plain_leaf_projection()->Result<()>{
 for logical in ["ordinary.txt","folder/.gitignore","_csdot_literal","a/b.txt"]{
  let (parent,leaf)=logical.rsplit_once('/').unwrap_or(("",logical));
  let stored=plain_file(leaf)?;
  let expected=if parent.is_empty(){format!("files/{stored}")}else{format!("files/{parent}/{stored}")};
  assert_eq!(ordinary_files_namespace_path(logical)?,expected);
 }
 Ok(())
}
