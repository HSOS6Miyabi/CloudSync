//! Reversible filename-only preprocessing at the ordinary object boundary.
//! Sync keys, digests, conflict policies and exclusions use logical paths.
use crate::processor_policy::NameMode;
use anyhow::{ensure, Result};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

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

#[derive(Debug, Default, PartialEq, Eq)]
struct CompiledSuffixRules {
    len_mask: u32,
    first_byte_mask: u64,
    entries: Box<[(Box<str>, Box<str>)]>,
    rewrite_all_suffix: Option<Box<str>>,
}

#[inline]
fn first_byte_bit(b: u8) -> Option<u64> {
    let idx = match b {
        b'0'..=b'9' => (b - b'0') as u32,
        b'a'..=b'z' => (b - b'a' + 10) as u32,
        b'A'..=b'Z' => (b - b'A' + 10) as u32,
        _ => return None,
    };
    Some(1u64 << idx)
}

impl CompiledSuffixRules {
    #[inline]
    fn lookup(&self, raw_ext: &str) -> Option<&str> {
        let bytes = raw_ext.as_bytes();
        let len = bytes.len();
        if len == 0 || len > 24 || (self.len_mask & (1u32 << len)) == 0 {
            return None;
        }
        let bit = first_byte_bit(bytes[0])?;
        if (self.first_byte_mask & bit) == 0 {
            return None;
        }
        let mut buf = [0u8; 24];
        for (dst, &src) in buf[..len].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        let key = &buf[..len];
        self.entries
            .binary_search_by(|(from, _)| {
                from.len()
                    .cmp(&len)
                    .then_with(|| from.as_bytes().cmp(key))
            })
            .ok()
            .map(|idx| self.entries[idx].1.as_ref())
    }
}

/// Pre-compiled extension rewrite ruleset. Rules are parsed and compiled once
/// at load/save time (`parse`), so hot-path lookups perform zero text parsing
/// and zero heap allocations on non-matching paths.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuffixRules {
    compiled: Option<Arc<CompiledSuffixRules>>,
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
        let mut rewrite_all_suffix = None;
        for row in raw
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match row.split_once('=') {
                Some((from, to)) if from.trim() == "*" => {
                    let to = token(to)?;
                    ensure!(
                        rewrite_all_suffix.replace(to).is_none(),
                        "duplicate extension rule"
                    );
                }
                Some((from, to)) => {
                    let from = token(from)?.to_ascii_lowercase();
                    let to = token(to)?;
                    ensure!(
                        suffixes.insert(from, to).is_none(),
                        "duplicate extension rule"
                    );
                }
                None if row == "*" => {
                    ensure!(
                        rewrite_all_suffix
                            .replace(DEFAULT_SUFFIX.to_owned())
                            .is_none(),
                        "duplicate extension rule"
                    );
                }
                None => {
                    let from = token(row)?.to_ascii_lowercase();
                    ensure!(
                        suffixes.insert(from, DEFAULT_SUFFIX.to_owned()).is_none(),
                        "duplicate extension rule"
                    );
                }
            }
            ensure!(
                suffixes.len() + usize::from(rewrite_all_suffix.is_some()) <= 32,
                "too many extension rules"
            );
        }
        ensure!(
            !suffixes
                .values()
                .any(|s| suffixes.contains_key(&s.to_ascii_lowercase()))
                && !rewrite_all_suffix
                    .as_deref()
                    .is_some_and(|s| suffixes.contains_key(&s.to_ascii_lowercase())),
            "a suffix cannot also be a source extension"
        );
        if suffixes.is_empty() && rewrite_all_suffix.is_none() {
            return Ok(Self { compiled: None });
        }
        let mut len_mask = 0u32;
        let mut first_byte_mask = 0u64;
        let mut entries: Vec<(Box<str>, Box<str>)> = Vec::with_capacity(suffixes.len());
        for (from, to) in suffixes {
            len_mask |= 1u32 << from.len();
            if let Some(bit) = first_byte_bit(from.as_bytes()[0]) {
                first_byte_mask |= bit;
            }
            entries.push((from.into_boxed_str(), to.into_boxed_str()));
        }
        entries.sort_unstable_by(|(a, _), (b, _)| {
            a.len()
                .cmp(&b.len())
                .then_with(|| a.as_bytes().cmp(b.as_bytes()))
        });
        Ok(Self {
            compiled: Some(Arc::new(CompiledSuffixRules {
                len_mask,
                first_byte_mask,
                entries: entries.into_boxed_slice(),
                rewrite_all_suffix: rewrite_all_suffix.map(String::into_boxed_str),
            })),
        })
    }

    #[inline]
    pub fn active(&self) -> bool {
        self.compiled.is_some()
    }

    #[inline]
    pub fn rewrite_all_suffix(&self) -> Option<&str> {
        self.compiled
            .as_deref()
            .and_then(|c| c.rewrite_all_suffix.as_deref())
    }

    fn suffix(&self, leaf: &str) -> Option<&str> {
        let compiled = self.compiled.as_deref()?;
        if compiled.entries.is_empty() {
            return None;
        }
        let (mut stem, last) = leaf.rsplit_once('.')?;
        if stem.is_empty() {
            return None;
        }
        if let Some(tag) = compiled.lookup(last) {
            return Some(tag);
        }
        // Escape literal names (a.exe.bin -> a.exe.bin.bin) once.
        while let Some((head, next)) = stem.rsplit_once('.') {
            if head.is_empty() {
                break;
            }
            if let Some(tag) = compiled.lookup(next) {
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
        } else if let Some(all_tag) = self.rewrite_all_suffix() {
            ensure!(safe_leaf(leaf), "invalid logical file name");
            Cow::Owned(format!("{base}.{all_tag}"))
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

    /// Rewrite only the final file leaf of a relative wire path, never any
    /// directory segments (e.g. `[openlist_chunk]movie.mkv/0.part` ->
    /// `[openlist_chunk]movie.mkv/0.part.dat`).
    pub fn stored_wire_relative(&self, rel_path: &str, naming: NameMode) -> Result<String> {
        let (parent, leaf) = match rel_path.rsplit_once('/') {
            Some((dir, file)) => (dir, file),
            None => ("", rel_path),
        };
        let mapped = self.stored(leaf, naming)?;
        Ok(if parent.is_empty() {
            mapped.into_owned()
        } else {
            format!("{parent}/{mapped}")
        })
    }

    /// Reverse-project only the final file leaf of a relative wire path,
    /// leaving directory segments untouched.
    pub fn logical_wire_relative(
        &self,
        rel_path: &str,
        naming: NameMode,
        prior_leaf: Option<&str>,
    ) -> Result<String> {
        let (parent, leaf) = match rel_path.rsplit_once('/') {
            Some((dir, file)) => (dir, file),
            None => ("", rel_path),
        };
        let mapped = self.logical(leaf, naming, prior_leaf)?;
        Ok(if parent.is_empty() {
            mapped.to_owned()
        } else {
            format!("{parent}/{mapped}")
        })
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
            let rewrite_all_matches = !base.is_empty()
                && self
                    .rewrite_all_suffix()
                    .is_some_and(|s| s.eq_ignore_ascii_case(tag))
                && self.suffix(base).is_none();
            if prior_matches || rule_matches || rewrite_all_matches || default_clsy_matches {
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

    #[test]
    fn wildcard_rewrite_all_roundtrip_overrides_and_rejections() {
        let all_dat = SuffixRules::parse("*=dat").unwrap();
        assert!(all_dat.active());
        assert_eq!(all_dat.rewrite_all_suffix(), Some("dat"));
        for (plain, wire) in [
            ("report.pdf", "report.pdf.dat"),
            ("README", "README.dat"),
            ("backup.dat", "backup.dat.dat"),
            ("backup.dat.dat", "backup.dat.dat.dat"),
            ("notes.clsy", "notes.clsy.dat"),
            (".config", "_csdot_.config.dat"),
            (".clsy", "_csdot_.clsy.dat"),
            ("_csdot_.jpg", "_csdot__csdot_.jpg.dat"),
            ("合同.docx", "合同.docx.dat"),
        ] {
            assert_eq!(all_dat.stored(plain, NameMode::Plain).unwrap(), wire);
            assert_eq!(all_dat.logical(wire, NameMode::Plain, None).unwrap(), plain);
            assert!(bound_leaf(plain, wire, false));
            assert!(!bound_leaf(plain, wire, true));
            for crypt in [NameMode::StandardBase32, NameMode::StandardBase64] {
                assert_eq!(all_dat.stored(plain, crypt).unwrap(), plain);
                assert_eq!(all_dat.logical(wire, crypt, None).unwrap(), wire);
            }
        }
        // Unconditional `.clsy` decode remains active when `*=dat` is configured.
        assert_eq!(
            all_dat.logical("tool.exe.clsy", NameMode::Plain, None).unwrap(),
            "tool.exe"
        );

        // Bare `*` defaults to `DEFAULT_SUFFIX` ("clsy").
        let all_default = SuffixRules::parse("*").unwrap();
        assert!(all_default.active());
        assert_eq!(all_default.rewrite_all_suffix(), Some(DEFAULT_SUFFIX));
        assert_eq!(all_default.stored("README", NameMode::Plain).unwrap(), "README.clsy");
        assert_eq!(all_default.logical("README.clsy", NameMode::Plain, None).unwrap(), "README");
        assert_eq!(
            all_default.stored("notes.clsy", NameMode::Plain).unwrap(),
            "notes.clsy.clsy"
        );
        assert_eq!(
            all_default.logical("notes.clsy.clsy", NameMode::Plain, None).unwrap(),
            "notes.clsy"
        );

        // Combined wildcard + distinct explicit override: `*=dat,exe=bin`.
        let mixed = SuffixRules::parse("*=dat,exe=bin").unwrap();
        assert_eq!(mixed.rewrite_all_suffix(), Some("dat"));
        for (plain, wire) in [
            ("app.exe", "app.exe.bin"),
            ("app.exe.bin", "app.exe.bin.bin"),
            ("app.exe.dat", "app.exe.dat.dat"),
            ("README", "README.dat"),
            ("doc.pdf", "doc.pdf.dat"),
        ] {
            assert_eq!(mixed.stored(plain, NameMode::Plain).unwrap(), wire);
            assert_eq!(mixed.logical(wire, NameMode::Plain, None).unwrap(), plain);
            assert!(bound_leaf(plain, wire, false));
        }
        // A literal remote `app.exe.dat` (not produced by us) must NOT be mis-decoded into `app.exe`.
        assert_eq!(
            mixed.logical("app.exe.dat", NameMode::Plain, None).unwrap(),
            "app.exe.dat"
        );

        // Combined wildcard + same suffix explicit rule: `*=dat,exe=dat`.
        let same = SuffixRules::parse("*=dat,exe=dat").unwrap();
        for (plain, wire) in [
            ("app.exe", "app.exe.dat"),
            ("app.exe.dat", "app.exe.dat.dat"),
            ("README", "README.dat"),
        ] {
            assert_eq!(same.stored(plain, NameMode::Plain).unwrap(), wire);
            assert_eq!(same.logical(wire, NameMode::Plain, None).unwrap(), plain);
        }

        // Reject duplicate wildcards, invalid wildcard suffixes, and source/suffix collisions.
        for bad in [
            "*,*=bin",
            "*=a,*=b",
            "*=",
            "*=*",
            "*=dat,dat=bin",
            "*=.",
            "*=/x",
        ] {
            assert!(SuffixRules::parse(bad).is_err(), "{bad}");
        }
        assert!(all_dat
            .stored(&"x".repeat(252), NameMode::Plain)
            .is_err());
    }

    #[test]
    fn compiled_engine_equivalence_and_throughput() {
        assert_eq!(SuffixRules::parse("").unwrap(), SuffixRules::default());
        assert_eq!(SuffixRules::parse(" , ;\n ").unwrap(), SuffixRules::default());

        let rules = SuffixRules::parse("exe=bin,msi=dat,bat,ps1=txt,7z=arc,0day=safe").unwrap();
        let cloned = rules.clone();
        assert_eq!(rules, cloned);

        // Non-matching fast path must return Cow::Borrowed with zero heap allocations.
        for plain in ["report.pdf", "README", "archive.tar.gz", "photo.JPEG", "合同.docx"] {
            let out = rules.stored(plain, NameMode::Plain).unwrap();
            assert!(matches!(out, Cow::Borrowed(s) if s == plain), "{plain}");
        }

        // Exact equivalence against a reference BTreeMap lookup across mixed cases.
        let ref_map: BTreeMap<&str, &str> = [
            ("exe", "bin"),
            ("msi", "dat"),
            ("bat", DEFAULT_SUFFIX),
            ("ps1", "txt"),
            ("7z", "arc"),
            ("0day", "safe"),
        ]
        .into_iter()
        .collect();
        let samples = [
            "setup.EXE",
            "installer.MsI",
            "run.BaT",
            "script.Ps1",
            "bundle.7Z",
            "poc.0DaY",
            "report.pdf",
            "README",
            "photo.JPEG",
            "archive.tar.gz",
            "very_long_extension.abcdefghijklmnopqrstuvwxy",
            "bad_first.-exe",
        ];
        for sample in samples {
            let ext = sample.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
            let expected = ref_map.get(ext.to_ascii_lowercase().as_str()).copied();
            assert_eq!(rules.suffix(sample), expected, "{sample}");
        }

        // Throughput check: 200,000 mixed-case matching, non-matching, and wildcard lookups.
        let wildcard = SuffixRules::parse("*=dat,exe=bin,msi=arc").unwrap();
        let start = std::time::Instant::now();
        let mut hits = 0usize;
        for i in 0..200_000usize {
            let name = samples[i % samples.len()];
            if rules.suffix(name).is_some() {
                hits += 1;
            }
            if wildcard.suffix(name).is_some() || wildcard.rewrite_all_suffix().is_some() {
                hits += 1;
            }
        }
        let elapsed = start.elapsed();
        eprintln!(
            "compiled SuffixRules throughput: 200,000 x2 lookups (hits={hits}) in {:.2} ms",
            elapsed.as_secs_f64() * 1000.0
        );
        assert!(hits > 200_000);
    }

    #[test]
    fn post_crypt_and_chunk_wire_relative_paths_rewrite_only_file_leaves() {
        let bin_dat = SuffixRules::parse("bin=dat").unwrap();
        let part_dat = SuffixRules::parse("part=dat").unwrap();
        let all_dat = SuffixRules::parse("*=dat").unwrap();
        let rclone_001 = SuffixRules::parse("001=dat").unwrap();
        let exe_only = SuffixRules::parse("exe=clsy").unwrap();
        let bin_part = SuffixRules::parse("bin=clsy,part=clsy").unwrap();
        let all_clsy = SuffixRules::parse("*=clsy").unwrap();

        // Encrypted `.bin` leaf rewritten by `bin=dat` and `*=dat`.
        for rules in [&bin_dat, &all_dat] {
            let wire = rules
                .stored_wire_relative("dir/movie.mkv.bin", NameMode::Plain)
                .unwrap();
            assert_eq!(wire, "dir/movie.mkv.bin.dat");
            assert_eq!(
                rules
                    .logical_wire_relative(&wire, NameMode::Plain, None)
                    .unwrap(),
                "dir/movie.mkv.bin"
            );
        }

        // OpenList chunk folder untouched; inner `0.part` leaf rewritten by `part=dat` and `*=dat`.
        for rules in [&part_dat, &all_dat] {
            let wire = rules
                .stored_wire_relative("[openlist_chunk]movie.mkv/0.part", NameMode::Plain)
                .unwrap();
            assert_eq!(wire, "[openlist_chunk]movie.mkv/0.part.dat");
            assert_eq!(
                rules
                    .logical_wire_relative(&wire, NameMode::Plain, None)
                    .unwrap(),
                "[openlist_chunk]movie.mkv/0.part"
            );
        }

        // Rclone chunk leaf rewritten by `*=dat` and `001=dat`.
        for rules in [&all_dat, &rclone_001] {
            let wire = rules
                .stored_wire_relative("movie.mkv.bin.rclone_chunk.001", NameMode::Plain)
                .unwrap();
            assert_eq!(wire, "movie.mkv.bin.rclone_chunk.001.dat");
            assert_eq!(
                rules
                    .logical_wire_relative(&wire, NameMode::Plain, None)
                    .unwrap(),
                "movie.mkv.bin.rclone_chunk.001"
            );
        }

        // `exe=clsy` does NOT rewrite `tool.exe.bin` or `0.part`, while `bin=clsy,part=clsy` and `*=clsy` DO.
        assert_eq!(
            exe_only
                .stored_wire_relative("tool.exe.bin", NameMode::Plain)
                .unwrap(),
            "tool.exe.bin"
        );
        assert_eq!(
            exe_only
                .stored_wire_relative("[openlist_chunk]tool.exe/0.part", NameMode::Plain)
                .unwrap(),
            "[openlist_chunk]tool.exe/0.part"
        );
        for rules in [&bin_part, &all_clsy] {
            assert_eq!(
                rules
                    .stored_wire_relative("tool.exe.bin", NameMode::Plain)
                    .unwrap(),
                "tool.exe.bin.clsy"
            );
            assert_eq!(
                rules
                    .stored_wire_relative("[openlist_chunk]tool.exe/0.part", NameMode::Plain)
                    .unwrap(),
                "[openlist_chunk]tool.exe/0.part.clsy"
            );
        }

        // Encrypted filenames still bypass extension rewriting.
        for crypt in [NameMode::StandardBase32, NameMode::StandardBase64] {
            assert_eq!(
                all_dat
                    .stored_wire_relative("[openlist_chunk]movie.mkv/0.part", crypt)
                    .unwrap(),
                "[openlist_chunk]movie.mkv/0.part"
            );
            assert_eq!(
                all_dat
                    .logical_wire_relative("movie.mkv.bin.dat", crypt, None)
                    .unwrap(),
                "movie.mkv.bin.dat"
            );
        }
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
