//! Shared workspace and state directory path normalization and overlap validation.
//!
//! Provides a single source of truth for:
//! - stripping Windows verbatim path prefixes (`\\?\UNC\` and `\\?\`),
//! - OS-aware component-level overlap detection in both directions, and
//! - validating ordinary workspace/state layouts (disjoint external state or the
//!   exact reserved `<root>/.cloudsync-work/index` directory).

use crate::model::{INTERNAL_INDEX, WORK};
use anyhow::{bail, ensure, Result};
use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

/// Strip Windows verbatim path prefixes (`\\?\UNC\` -> `\\` and `\\?\` -> ``).
///
/// Leaves ordinary paths, relative paths, and non-verbatim UNC paths unchanged.
/// Works consistently on all platforms for UTF-8 paths and preserves non-UTF-8
/// UTF-16 code units on Windows.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    if let Some(raw) = path.to_str() {
        if let Some(rest) = strip_verbatim_str(raw) {
            return PathBuf::from(rest);
        }
        return path.to_path_buf();
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        if wide.starts_with(&VERBATIM) {
            if wide.len() >= 8
                && (wide[4] == b'U' as u16 || wide[4] == b'u' as u16)
                && (wide[5] == b'N' as u16 || wide[5] == b'n' as u16)
                && (wide[6] == b'C' as u16 || wide[6] == b'c' as u16)
                && wide[7] == b'\\' as u16
            {
                let mut out = Vec::with_capacity(wide.len() - 6);
                out.push(b'\\' as u16);
                out.push(b'\\' as u16);
                out.extend_from_slice(&wide[8..]);
                return PathBuf::from(OsString::from_wide(&out));
            }
            return PathBuf::from(OsString::from_wide(&wide[4..]));
        }
    }

    path.to_path_buf()
}

fn strip_verbatim_str(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix(r"\\?\")?;
    // Only inspect a complete UTF-8 prefix; a non-UNC suffix need not have an
    // ASCII character boundary at byte four (for example an unusual Unicode path).
    if rest
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
    {
        Some(format!(r"\\{}", &rest[4..]))
    } else {
        Some(rest.to_owned())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum NormComponent {
    Prefix(String),
    RootDir,
    ParentDir,
    Normal(OsString),
}

fn normalize_components(path: &Path, case_insensitive: bool) -> Vec<NormComponent> {
    let cleaned = strip_verbatim_prefix(path);
    let mut out = Vec::new();
    for component in cleaned.components() {
        match component {
            Component::Prefix(prefix) => {
                let raw = prefix.as_os_str().to_string_lossy().replace('/', "\\");
                let key = if case_insensitive {
                    raw.to_lowercase()
                } else {
                    raw
                };
                out.push(NormComponent::Prefix(key));
            }
            Component::RootDir => out.push(NormComponent::RootDir),
            Component::CurDir => {}
            Component::ParentDir => match out.last() {
                Some(NormComponent::Normal(_)) => {
                    out.pop();
                }
                Some(NormComponent::RootDir) | Some(NormComponent::Prefix(_)) => {
                    // Cannot ascend above filesystem root or prefix.
                }
                Some(NormComponent::ParentDir) | None => {
                    out.push(NormComponent::ParentDir);
                }
            },
            Component::Normal(part) => {
                let norm = if case_insensitive {
                    match part.to_str() {
                        Some(s) => OsString::from(s.to_lowercase()),
                        None => part.to_os_string(),
                    }
                } else {
                    part.to_os_string()
                };
                out.push(NormComponent::Normal(norm));
            }
        }
    }
    out
}

fn components_is_prefix(prefix: &[NormComponent], candidate: &[NormComponent]) -> bool {
    !prefix.is_empty() && candidate.starts_with(prefix)
}

fn paths_overlap_with(a: &Path, b: &Path, case_insensitive: bool) -> bool {
    let ca = normalize_components(a, case_insensitive);
    let cb = normalize_components(b, case_insensitive);
    components_is_prefix(&ca, &cb) || components_is_prefix(&cb, &ca)
}

/// Check whether two paths overlap in either direction (`a == b`, `a` inside
/// `b`, or `b` inside `a`).
///
/// This is a lexical relationship check, not a filesystem identity proof.
/// Callers admitting actual state/workspace directories must resolve and validate
/// the paths at that boundary; this helper never follows links or opens files.
///
/// Comparison is OS-aware and component-based:
/// - On Windows, verbatim prefixes (`\\?\` / `\\?\UNC\`) are normalized away
///   and components are compared case-insensitively.
/// - On Unix, components are compared exactly (case-sensitively).
pub fn paths_overlap(a: &Path, b: &Path) -> bool {
    paths_overlap_with(a, b, cfg!(windows))
}

fn is_reserved_internal_index_with(
    root_canon: &Path,
    state_abs: &Path,
    case_insensitive: bool,
) -> bool {
    let root_comps = normalize_components(root_canon, case_insensitive);
    if root_comps.is_empty() {
        return false;
    }
    let expected = root_canon.join(WORK).join(INTERNAL_INDEX);
    let expected_comps = normalize_components(&expected, case_insensitive);
    let state_comps = normalize_components(state_abs, case_insensitive);
    !state_comps.is_empty() && expected_comps == state_comps
}

/// Return `true` iff `state_abs` is the exact reserved internal index path
/// `<root_canon>/.cloudsync-work/index`.
pub fn is_reserved_internal_index(root_canon: &Path, state_abs: &Path) -> bool {
    is_reserved_internal_index_with(root_canon, state_abs, cfg!(windows))
}

/// Validated relationship between an ordinary workspace root and its state directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateLayout {
    /// State directory is completely disjoint from the workspace root.
    External(PathBuf),
    /// State directory is the exact reserved `<root>/.cloudsync-work/index` path.
    ReservedInternal(PathBuf),
}

impl StateLayout {
    /// Borrow the validated state path.
    pub fn path(&self) -> &Path {
        match self {
            Self::External(p) | Self::ReservedInternal(p) => p.as_path(),
        }
    }

    /// Return `true` if this layout uses the reserved internal index directory.
    pub fn is_internal(&self) -> bool {
        matches!(self, Self::ReservedInternal(_))
    }
}

fn validate_ordinary_state_layout_with(
    root_canon: &Path,
    state_abs: &Path,
    case_insensitive: bool,
) -> Result<StateLayout> {
    let root_comps = normalize_components(root_canon, case_insensitive);
    let state_comps = normalize_components(state_abs, case_insensitive);
    ensure!(!root_comps.is_empty(), "workspace root path must not be empty");
    ensure!(!state_comps.is_empty(), "state directory path must not be empty");

    if is_reserved_internal_index_with(root_canon, state_abs, case_insensitive) {
        return Ok(StateLayout::ReservedInternal(state_abs.to_path_buf()));
    }

    if root_comps == state_comps {
        bail!("workspace root and state directory must not be identical");
    }
    if components_is_prefix(&state_comps, &root_comps) {
        bail!("workspace root must not be inside state directory");
    }
    if components_is_prefix(&root_comps, &state_comps) {
        bail!(
            "state directory must be outside workspace root or at the reserved {WORK}/{INTERNAL_INDEX} directory"
        );
    }

    Ok(StateLayout::External(state_abs.to_path_buf()))
}

/// Validate that `state_abs` is either disjoint from `root_canon` or is the
/// exact reserved `<root_canon>/.cloudsync-work/index` directory.
///
/// Rejects `root == state`, `root` nested inside `state`, and any arbitrary
/// nested subdirectory of `root` (including `<root>/.cloudsync-work` itself or
/// subdirectories under `<root>/.cloudsync-work/index`).
pub fn validate_ordinary_state_layout(root_canon: &Path, state_abs: &Path) -> Result<StateLayout> {
    validate_ordinary_state_layout_with(root_canon, state_abs, cfg!(windows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_verbatim_handles_local_unc_and_plain_paths() {
        // Non-UNC suffixes need not have a UTF-8 character boundary at byte 4.
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\卷名\目录")),
            PathBuf::from(r"卷名\目录")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Users\Alice\Sync")),
            PathBuf::from(r"C:\Users\Alice\Sync")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\fileserver\share\Team")),
            PathBuf::from(r"\\fileserver\share\Team")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\unc\fileserver\share\Team")),
            PathBuf::from(r"\\fileserver\share\Team")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\Users\Alice\Sync")),
            PathBuf::from(r"C:\Users\Alice\Sync")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new("/var/lib/cloudsync/state")),
            PathBuf::from("/var/lib/cloudsync/state")
        );
    }

    #[test]
    fn overlap_detects_both_directions_and_avoids_string_prefix_false_positives() {
        // Disjoint sibling with shared string prefix.
        assert!(!paths_overlap_with(
            Path::new("/sync/work"),
            Path::new("/sync/work2"),
            false
        ));
        assert!(!paths_overlap_with(
            Path::new("/sync/work"),
            Path::new("/sync/work-state"),
            true
        ));

        // Identical and nested in both directions.
        assert!(paths_overlap_with(
            Path::new("/sync/work"),
            Path::new("/sync/work"),
            false
        ));
        assert!(paths_overlap_with(
            Path::new("/sync/work"),
            Path::new("/sync/work/sub/dir"),
            false
        ));
        assert!(paths_overlap_with(
            Path::new("/sync/work/sub/dir"),
            Path::new("/sync/work"),
            false
        ));

        // Trailing slashes and `.` / `..` components.
        assert!(paths_overlap_with(
            Path::new("/sync/work/"),
            Path::new("/sync/work/./sub/.."),
            false
        ));
        assert!(!paths_overlap_with(
            Path::new("/sync/work"),
            Path::new("/sync/work/../other"),
            false
        ));

        // Empty paths never overlap.
        assert!(!paths_overlap_with(
            Path::new(""),
            Path::new("/sync/work"),
            false
        ));
        assert!(!paths_overlap_with(
            Path::new("/sync/work"),
            Path::new(""),
            true
        ));
    }

    #[test]
    fn overlap_respects_os_case_sensitivity_and_verbatim_prefixes() {
        // Case-sensitive (Unix) distinguishes casing; case-insensitive (Windows) folds it.
        assert!(!paths_overlap_with(
            Path::new("/srv/Work"),
            Path::new("/srv/work/sub"),
            false
        ));
        assert!(paths_overlap_with(
            Path::new("/srv/Work"),
            Path::new("/srv/work/sub"),
            true
        ));

        #[cfg(windows)]
        {
            assert!(paths_overlap(
                Path::new(r"\\?\C:\Sync\Work"),
                Path::new(r"c:\sync\work\nested")
            ));
            assert!(paths_overlap(
                Path::new(r"C:\Sync\Work\Nested"),
                Path::new(r"\\?\c:\sync\work")
            ));
            assert!(paths_overlap(
                Path::new(r"\\?\UNC\Nas01\Share\Root"),
                Path::new(r"\\nas01\share\root\sub")
            ));
            assert!(!paths_overlap(
                Path::new(r"C:\Sync\Work"),
                Path::new(r"D:\Sync\Work")
            ));
            assert!(!paths_overlap(
                Path::new(r"\\?\C:\Sync\Work"),
                Path::new(r"C:\Sync\Work2")
            ));
        }
    }

    #[test]
    fn reserved_internal_index_matches_only_exact_path() {
        let root = Path::new("/data/workspace");
        assert!(is_reserved_internal_index_with(
            root,
            &root.join(WORK).join(INTERNAL_INDEX),
            false
        ));
        assert!(!is_reserved_internal_index_with(
            root,
            &root.join(WORK),
            false
        ));
        assert!(!is_reserved_internal_index_with(
            root,
            &root.join(WORK).join(INTERNAL_INDEX).join("extra"),
            false
        ));
        assert!(!is_reserved_internal_index_with(
            root,
            &root.join("index"),
            false
        ));
        assert!(!is_reserved_internal_index_with(
            root,
            Path::new("/data/state"),
            false
        ));

        // Case-folded check (Windows behavior) matches uppercase reserved segments.
        assert!(is_reserved_internal_index_with(
            root,
            Path::new("/DATA/WORKSPACE/.CLOUDSYNC-WORK/INDEX"),
            true
        ));
        assert!(!is_reserved_internal_index_with(
            root,
            Path::new("/DATA/WORKSPACE/.CLOUDSYNC-WORK/INDEX"),
            false
        ));

        #[cfg(windows)]
        {
            assert!(is_reserved_internal_index(
                Path::new(r"\\?\C:\Users\Test\Drive"),
                Path::new(r"c:\users\test\drive\.cloudsync-work\index")
            ));
        }
    }

    #[test]
    fn validate_ordinary_state_layout_accepts_disjoint_and_reserved_only() {
        let root = Path::new("/data/workspace");
        let external = Path::new("/data/state");
        let reserved = root.join(WORK).join(INTERNAL_INDEX);

        let ext = validate_ordinary_state_layout_with(root, external, false).unwrap();
        assert_eq!(ext, StateLayout::External(external.to_path_buf()));
        assert!(!ext.is_internal());
        assert_eq!(ext.path(), external);

        let internal = validate_ordinary_state_layout_with(root, &reserved, false).unwrap();
        assert_eq!(internal, StateLayout::ReservedInternal(reserved.clone()));
        assert!(internal.is_internal());
        assert_eq!(internal.path(), reserved.as_path());

        // Reject root == state.
        assert!(validate_ordinary_state_layout_with(root, root, false).is_err());

        // Reject root inside state (state is ancestor of root).
        assert!(validate_ordinary_state_layout_with(root, Path::new("/data"), false).is_err());

        // Reject arbitrary nested subdirs inside root.
        assert!(validate_ordinary_state_layout_with(root, &root.join("state"), false).is_err());
        assert!(validate_ordinary_state_layout_with(root, &root.join(WORK), false).is_err());
        assert!(validate_ordinary_state_layout_with(
            root,
            &reserved.join("nested"),
            false
        )
        .is_err());

        // Reject empty paths.
        assert!(validate_ordinary_state_layout_with(Path::new(""), external, false).is_err());
        assert!(validate_ordinary_state_layout_with(root, Path::new(""), false).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn validate_ordinary_state_layout_windows_verbatim_and_case_folding() {
        let root = Path::new(r"\\?\C:\Sync\Root");
        assert!(matches!(
            validate_ordinary_state_layout(root, Path::new(r"C:\Sync\State")).unwrap(),
            StateLayout::External(_)
        ));
        assert!(matches!(
            validate_ordinary_state_layout(root, Path::new(r"c:\sync\root\.cloudsync-work\index"))
                .unwrap(),
            StateLayout::ReservedInternal(_)
        ));
        assert!(validate_ordinary_state_layout(root, Path::new(r"c:\sync\root")).is_err());
        assert!(validate_ordinary_state_layout(root, Path::new(r"C:\Sync")).is_err());
        assert!(
            validate_ordinary_state_layout(root, Path::new(r"C:\Sync\Root\SubState")).is_err()
        );
    }
}
