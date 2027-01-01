//! Shared directory-junction, hard-link, and `.strm` / `.strma`
//! symbolic-link support across CloudSync storage drivers, `serve`, and `mount`.
//!
//! Security model:
//! - Untagged/unapproved reparse points and hard links ALWAYS remain rejected.
//! - Only targets explicitly tagged by CloudSync with NTFS extended attribute
//!   `CS.LINK` (or the per-user fallback registry when the volume does not
//!   support EAs) AND bound to the active workspace root are admitted.
//! - `.cloudsync-work`, index, state, lock, and config paths are NEVER relaxed.
//! - Symbolic links are NOT uploaded as target bytes; they are projected as
//!   relative .strm or native absolute .strma text, never a file URI.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const EA_NAME: &str = "CS.LINK";
pub const STRM_EXT: &str = ".strm";
pub const STRMA_EXT: &str = ".strma";
pub const MAX_STRM_BYTES: u64 = 16 * 1024;
pub const MAX_STRM_HOPS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StrmTarget {
    Url(String),
    SyncRootRelative(String),
    ParentRelative(String),
    AbsolutePath(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkTag {
    pub workspace_id: String,
    pub entity_id: String,
    pub rel_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingLink {
    pub tag: LinkTag,
    pub link_path: Option<PathBuf>,
}

/// Case-insensitive `.strm` extension check (UTF-8 safe, zero-panic).
pub fn is_strm_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() > STRM_EXT.len()
        && bytes[bytes.len() - STRM_EXT.len()..].eq_ignore_ascii_case(STRM_EXT.as_bytes())
}

pub fn is_strma_name(name: &str) -> bool {
    name.as_bytes().get(name.len().saturating_sub(STRMA_EXT.len())..)
        .is_some_and(|tail| name.len() > STRMA_EXT.len() && tail.eq_ignore_ascii_case(STRMA_EXT.as_bytes()))
}

/// Both forms are link metadata, but only .strm is eligible for server resolution.
pub fn strm_logical_name(name: &str) -> Option<&str> {
    let ext = if is_strma_name(name) { STRMA_EXT } else if is_strm_name(name) { STRM_EXT } else { return None };
    let stem = &name[..name.len() - ext.len()];
    (!matches!(stem.rsplit('/').next()?, "" | "." | "..")).then_some(stem)
}

fn strip_extended_prefix(raw: &str) -> String {
    // Use the same verbatim spelling rules as workspace/state comparison.
    // A mixed-case UNC prefix must retain both leading separators; simply
    // removing the four-character extended prefix would turn it into a
    // relative path, changing the target exported in a .strm file.
    crate::workspace_paths::strip_verbatim_prefix(Path::new(raw))
        .to_string_lossy()
        .into_owned()
}

fn to_forward_slashes(path: &Path) -> String {
    strip_extended_prefix(&path.to_string_lossy()).replace('\\', "/")
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let cleaned = strip_extended_prefix(&path.to_string_lossy());
    let mut out = PathBuf::new();
    for comp in Path::new(&cleaned).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().last(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn same_path_prefix<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    let r = root.trim_end_matches('/');
    if r.is_empty() {
        return None;
    }
    let matches = if cfg!(windows) {
        path.len() >= r.len()
            && path.as_bytes()[..r.len()].eq_ignore_ascii_case(r.as_bytes())
    } else {
        path.starts_with(r)
    };
    if !matches || !path.is_char_boundary(r.len()) {
        return None;
    }
    let rest = &path[r.len()..];
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix('/')
    }
}

fn validate_rel_segments(rel: &str) -> Result<()> {
    ensure!(!rel.is_empty(), "empty .strm relative path");
    ensure!(!rel.contains('\0'), ".strm path contains NUL");
    for seg in rel.split('/') {
        ensure!(
            !seg.contains(':') && !seg.is_empty() && seg != "." && seg != "..",
            "invalid .strm path segment in {rel:?}"
        );
    }
    Ok(())
}

/// Decide the suffix and payload together. A leading slash alone cannot
/// distinguish an OpenList root from a POSIX filesystem root.
fn project_target(link_path: &Path, raw_target: &Path, sync_root: &Path) -> Result<(&'static str, String)> {
    let parent = link_path.parent().context("symlink has no parent directory")?;
    raw_target.to_str().context("non-UTF-8 symbolic link target")?;
    let resolved = normalize_lexical(&parent.join(raw_target));
    let root = normalize_lexical(sync_root);
    let parent = normalize_lexical(parent);
    let native = resolved.to_str().context("non-UTF-8 symbolic link path")?;
    ensure!(!native.chars().any(char::is_control), "invalid link target");
    let relative = |base: &Path| -> Option<&str> {
        #[cfg(windows)]
        {
            let prefix = base.to_str()?.trim_end_matches('\\');
            let head = native.get(..prefix.len())?;
            if !head.eq_ignore_ascii_case(prefix) { return None; }
            let tail = &native[prefix.len()..];
            if tail.is_empty() { Some("") } else { tail.strip_prefix('\\') }
        }
        #[cfg(not(windows))]
        { resolved.strip_prefix(base).ok()?.to_str() }
    };
    if let Some(root_rel) = relative(&root) {
        let text = match relative(&parent).filter(|p| !p.is_empty()) {
            Some(rel) => rel.to_owned(),
            None => format!("/{root_rel}"),
        };
        return Ok((STRM_EXT, text.replace('\\', "/")));
    }
    ensure!(resolved.is_absolute(), "expected native absolute symlink target");
    Ok((STRMA_EXT, native.to_owned()))
}

pub fn format_strm_target(link_path: &Path, raw_target: &Path, sync_root: &Path) -> Result<String> {
    Ok(project_target(link_path, raw_target, sync_root)?.1)
}

/// Only local materialization may interpret an absolute link. Never trim
/// spaces, decode percent sequences or rewrite native separators here.
pub fn parse_link_target(name: &str, content: &str) -> Result<StrmTarget> {
    if is_strm_name(name) { return parse_strm_target(content); }
    ensure!(is_strma_name(name), "unknown symlink extension");
    let text = content.strip_suffix("\r\n").or_else(|| content.strip_suffix('\n')).unwrap_or(content);
    ensure!(!text.chars().any(char::is_control) && Path::new(text).is_absolute(), "invalid native absolute link");
    #[cfg(windows)]
    ensure!(!text.contains('/'), "non-native absolute link");
    Ok(StrmTarget::AbsolutePath(PathBuf::from(text)))
}

/// Parse OpenList-compatible `.strm` content (UTF-8, optional BOM, first non-empty line).
pub fn parse_strm_target(content: &str) -> Result<StrmTarget> {
    let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
    let line = stripped
        .lines()
        .find(|l| !l.trim().is_empty())
        .context("empty .strm content")?;
    ensure!(
        !line.contains('\0') && !line.bytes().any(|b| b < 0x20 || b == 0x7f),
        "control character in .strm target"
    );
    if line.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || line.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        // CloudSync-generated .strm files never include a URL prefix.
        // For OpenList/third-party URLs (any scheme http/https, any host/port),
        // reject raw `..` segments BEFORE `Url::parse` normalizes them away,
        // then strip the origin and optional `/d/` or `/p/` prefix and percent-decode.
        let scheme_end = line.find("://").map(|i| i + 3).unwrap_or(0);
        let after_scheme = &line[scheme_end..];
        let raw_url_path = after_scheme
            .find(['/', '?', '#'])
            .map(|i| &after_scheme[i..])
            .unwrap_or("");
        let raw_path_only = raw_url_path
            .split(['?', '#'])
            .next()
            .unwrap_or("");
        let raw_has_traversal = raw_path_only
            .split(['/', '\\'])
            .any(|seg| seg == ".." || seg.eq_ignore_ascii_case("%2e%2e") || seg.eq_ignore_ascii_case(".%2e") || seg.eq_ignore_ascii_case("%2e."));
        if !raw_has_traversal {
            if let Ok(url) = reqwest::Url::parse(line) {
                let raw_path = url.path();
                let stripped_prefix = raw_path
                    .strip_prefix("/d/")
                    .or_else(|| raw_path.strip_prefix("/p/"))
                    .unwrap_or_else(|| raw_path.trim_start_matches('/'));
                if let Ok(decoded) = percent_encoding::percent_decode_str(stripped_prefix).decode_utf8() {
                    let norm = decoded.replace('\\', "/");
                    let trimmed = norm.trim_matches('/');
                    if !trimmed.is_empty()
                        && !trimmed.contains('\0')
                        && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
                        && validate_rel_segments(trimmed).is_ok()
                    {
                        return Ok(StrmTarget::SyncRootRelative(trimmed.to_owned()));
                    }
                }
            }
        }
        return Ok(StrmTarget::Url(line.to_owned()));
    }
    let normalized = line.replace('\\', "/");
    ensure!(!normalized.starts_with("//") && !line.starts_with('\\'), "invalid .strm root");
    if normalized == "/" { return Ok(StrmTarget::SyncRootRelative(String::new())); }
    // Leading `/` ALWAYS means sync-root-relative, never OS filesystem root.
    if let Some(rest) = normalized.strip_prefix('/') {
        let trimmed = rest.trim_matches('/');
        validate_rel_segments(trimmed)?;
        return Ok(StrmTarget::SyncRootRelative(trimmed.to_owned()));
    }
    let trimmed = normalized.trim_end_matches('/');
    validate_rel_segments(trimmed)?;
    Ok(StrmTarget::ParentRelative(trimmed.to_owned()))
}

/// Resolve an in-root `StrmTarget` relative to the root (for `serve` / `mount` / sync).
/// Returns `None` for `Url` and `AbsolutePath` (strict root confinement).
pub fn resolve_strm_rel_in_root(strm_rel_path: &str, target: &StrmTarget) -> Option<String> {
    match target {
        StrmTarget::SyncRootRelative(rel) => Some(rel.clone()),
        StrmTarget::ParentRelative(rel) => {
            let parent = strm_rel_path
                .rsplit_once('/')
                .map(|(p, _)| p)
                .unwrap_or("");
            let mut parts: Vec<&str> = if parent.is_empty() {
                Vec::new()
            } else {
                parent.split('/').filter(|s| !s.is_empty()).collect()
            };
            for seg in rel.split('/') {
                match seg {
                    "" | "." => {}
                    ".." => {
                        parts.pop()?;
                    }
                    other => parts.push(other),
                }
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join("/"))
            }
        }
        StrmTarget::Url(_) | StrmTarget::AbsolutePath(_) => None,
    }
}

/// Serve needs only the text. Do not compute a transfer digest or open the target.
pub(crate) fn project_link_text(full: &Path, rel: &str, root: &Path) -> Result<(String, Vec<u8>)> {
    let target = fs::read_link(full).with_context(|| format!("read symlink {}", full.display()))?;
    let (ext, mut text) = project_target(full, &target, root)?;
    text.push('\n');
    ensure!(text.len() as u64 <= MAX_STRM_BYTES, "link text too long");
    Ok((format!("{rel}{ext}"), text.into_bytes()))
}

/// Inspect a local symbolic link and project it as `(strm_rel_path, strm_bytes, Entry)`.
/// Returns `Ok(None)` if `full_path` is not a symbolic link.
pub fn inspect_symlink_as_strm(
    full_path: &Path,
    rel_path: &str,
    sync_root: &Path,
) -> Result<Option<(String, Vec<u8>, crate::model::Entry)>> {
    let meta = fs::symlink_metadata(full_path)?;
    if !meta.file_type().is_symlink() {
        return Ok(None);
    }
    inspect_link_metadata(full_path, rel_path, sync_root, meta)
}

fn inspect_link_metadata(
    full_path: &Path, rel_path: &str, sync_root: &Path, meta: fs::Metadata,
) -> Result<Option<(String, Vec<u8>, crate::model::Entry)>> {
    let (name, bytes) = project_link_text(full_path, rel_path, sync_root)?;
    match fs::symlink_metadata(sync_root.join(&name)) {
        Ok(_) => bail!("symbolic link projection conflicts with {name}"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    let entry = crate::model::Entry {
        kind: "file".into(),
        size: bytes.len() as u64,
        hash: crate::model::digest(&bytes),
        modified,
        file_key: crate::model::file_key(full_path, &meta),
        ..crate::model::Entry::default()
    };
    Ok(Some((name, bytes, entry)))
}

/// Revalidate the suffix after reading the link: a retarget can change its format.
pub fn read_symlink_strm_for_rel(
    root: &Path,
    rel_path: &str,
) -> Result<Option<(PathBuf, Vec<u8>, crate::model::Entry)>> {
    let Some(stem) = strm_logical_name(rel_path) else { return Ok(None); };
    match fs::symlink_metadata(root.join(rel_path)) {
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let stem_path = root.join(stem);
    let meta = match fs::symlink_metadata(&stem_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_symlink() {
        return Ok(None);
    }
    let Some((projected, bytes, entry)) = inspect_link_metadata(&stem_path, stem, root, meta)? else {
        return Ok(None);
    };
    if !projected.eq_ignore_ascii_case(rel_path) { return Ok(None); }
    Ok(Some((stem_path, bytes, entry)))
}

// ---------------------------------------------------------------------------
// Tag serialization & fallback registry (for non-EA filesystems)
// ---------------------------------------------------------------------------

impl LinkTag {
    pub fn encode(&self) -> String {
        format!("v1|{}|{}|{}", self.workspace_id, self.entity_id, self.rel_path)
    }

    pub fn decode(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().splitn(4, '|');
        if parts.next()? != "v1" {
            return None;
        }
        let workspace_id = parts.next()?.to_owned();
        let entity_id = parts.next()?.to_owned();
        let rel_path = parts.next()?.to_owned();
        if workspace_id.is_empty() || entity_id.is_empty() {
            return None;
        }
        Some(Self {
            workspace_id,
            entity_id,
            rel_path,
        })
    }
}

/// Must match `shell_links::workspace_id_for_root` in `windows/shell_links.h` bit-for-bit.
pub fn workspace_id_for_root(workspace_root: &Path) -> Result<String> {
    let mut norm = to_forward_slashes(&normalize_lexical(workspace_root)).to_lowercase();
    while norm.len() > 3 && norm.ends_with('/') {
        norm.pop();
    }
    let meta = fs::metadata(workspace_root)?;
    let key = crate::model::file_key(workspace_root, &meta);
    let combined = format!("{norm}|{key}");
    let mut h1: u64 = 14695981039346656037;
    for b in combined.bytes() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(1099511628211);
    }
    Ok(format!("ws{h1:016x}"))
}

pub fn entity_id_for_path(path: &Path) -> Result<String> {
    let meta = fs::metadata(path)?;
    let key = crate::model::file_key(path, &meta);
    ensure!(!key.is_empty(), "cannot determine filesystem entity identity for {}", path.display());
    Ok(key)
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct FallbackRegistry {
    // key = entity_id
    entries: BTreeMap<String, FallbackEntry>,
}

#[derive(Clone, Serialize, Deserialize)]
struct FallbackEntry {
    tag: LinkTag,
    link_path: String,
}

fn fallback_registry_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")?;
        return Some(PathBuf::from(base).join("CloudSync").join("linked-entities-v1.json"));
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
        Some(base.join("cloudsync").join("linked-entities-v1.json"))
    }
}

fn load_fallback_registry() -> FallbackRegistry {
    let Some(p) = fallback_registry_path() else {
        return FallbackRegistry::default();
    };
    let Ok(meta) = fs::metadata(&p) else {
        return FallbackRegistry::default();
    };
    let stamp = (meta.modified().ok(), meta.len());
    static CACHE: std::sync::Mutex<Option<((Option<std::time::SystemTime>, u64), FallbackRegistry)>> =
        std::sync::Mutex::new(None);
    if let Ok(guard) = CACHE.lock() {
        if let Some((cached_stamp, reg)) = guard.as_ref() {
            if *cached_stamp == stamp {
                return reg.clone();
            }
        }
    }
    let Ok(data) = fs::File::open(&p).and_then(|f| {
        use std::io::Read;
        let mut buf = Vec::new();
        f.take(4 * 1024 * 1024 + 1).read_to_end(&mut buf)?;
        Ok(buf)
    }) else {
        return FallbackRegistry::default();
    };
    let reg: FallbackRegistry = serde_json::from_slice(&data).unwrap_or_default();
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((stamp, reg.clone()));
    }
    reg
}

fn save_fallback_registry(reg: &FallbackRegistry) -> Result<()> {
    let Some(p) = fallback_registry_path() else {
        return Ok(());
    };
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = tempfile::NamedTempFile::new_in(p.parent().unwrap_or_else(|| Path::new(".")))?;
    fs::write(tmp.path(), serde_json::to_vec_pretty(reg)?)?;
    tmp.persist(&p).map_err(|e| e.error)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows NTFS EA (CS.LINK), junction, hardlink, Developer Mode & symlink
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_ea {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    #[repr(C)]
    struct IoStatusBlock {
        status: i32,
        information: usize,
    }

    #[repr(C)]
    struct FileGetEaInformation {
        next_entry_offset: u32,
        ea_name_length: u8,
        ea_name: [u8; 1],
    }

    #[repr(C)]
    struct FileFullEaInformation {
        next_entry_offset: u32,
        flags: u8,
        ea_name_length: u8,
        ea_value_length: u16,
        ea_name: [u8; 1],
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryEaFile(
            file_handle: *mut c_void,
            io_status_block: *mut IoStatusBlock,
            buffer: *mut c_void,
            length: u32,
            return_single_entry: u8,
            ea_list: *mut c_void,
            ea_list_length: u32,
            ea_index: *mut u32,
            restart_scan: u8,
        ) -> i32;
        fn NtSetEaFile(
            file_handle: *mut c_void,
            io_status_block: *mut IoStatusBlock,
            buffer: *mut c_void,
            length: u32,
        ) -> i32;
    }

    const STATUS_NO_EAS_ON_FILE: i32 = 0xC0000052u32 as i32;
    const STATUS_NONEXISTENT_EA_ENTRY: i32 = 0xC0000051u32 as i32;
    const STATUS_EAS_NOT_SUPPORTED: i32 = 0xC000004Fu32 as i32;
    const FILE_READ_EA: u32 = 0x0008;
    const FILE_WRITE_EA: u32 = 0x0010;

    fn open_for_ea(path: &Path, access: u32) -> Result<fs::File> {
        fs::OpenOptions::new()
            .access_mode(access)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .with_context(|| format!("open for EA {}", path.display()))
    }

    pub fn read_ea(path: &Path) -> Result<Option<String>> {
        let f = open_for_ea(path, FILE_READ_EA)?;
        let name = EA_NAME.as_bytes();
        let mut get_buf = vec![0u8; 4 + 1 + name.len() + 1];
        get_buf[4] = name.len() as u8;
        get_buf[5..5 + name.len()].copy_from_slice(name);
        let mut out_buf = vec![0u8; 4096];
        let mut iosb = IoStatusBlock { status: 0, information: 0 };
        let status = unsafe {
            NtQueryEaFile(
                f.as_raw_handle() as *mut c_void,
                &mut iosb,
                out_buf.as_mut_ptr() as *mut c_void,
                out_buf.len() as u32,
                1,
                get_buf.as_mut_ptr() as *mut c_void,
                get_buf.len() as u32,
                std::ptr::null_mut(),
                1,
            )
        };
        if status == STATUS_NO_EAS_ON_FILE
            || status == STATUS_NONEXISTENT_EA_ENTRY
            || status == STATUS_EAS_NOT_SUPPORTED
        {
            return Ok(None);
        }
        ensure!(status >= 0, "NtQueryEaFile failed with NTSTATUS 0x{:08x}", status as u32);
        let info = unsafe { &*(out_buf.as_ptr() as *const FileFullEaInformation) };
        let val_len = info.ea_value_length as usize;
        let name_len = info.ea_name_length as usize;
        if val_len == 0 {
            return Ok(None);
        }
        let val_start = 8 + name_len + 1;
        ensure!(val_start + val_len <= out_buf.len(), "corrupt EA buffer");
        let text = String::from_utf8(out_buf[val_start..val_start + val_len].to_vec())
            .context("invalid UTF-8 in CS.LINK EA")?;
        Ok(Some(text))
    }

    pub fn write_ea(path: &Path, value: &str) -> Result<bool> {
        let f = open_for_ea(path, FILE_WRITE_EA)?;
        let name = EA_NAME.as_bytes();
        let val = value.as_bytes();
        ensure!(val.len() <= 2048, "CS.LINK EA value too large");
        let total = 8 + name.len() + 1 + val.len();
        let mut buf = vec![0u8; total];
        buf[5] = name.len() as u8;
        let val_len_bytes = (val.len() as u16).to_le_bytes();
        buf[6] = val_len_bytes[0];
        buf[7] = val_len_bytes[1];
        buf[8..8 + name.len()].copy_from_slice(name);
        buf[8 + name.len() + 1..total].copy_from_slice(val);
        let mut iosb = IoStatusBlock { status: 0, information: 0 };
        let status = unsafe {
            NtSetEaFile(
                f.as_raw_handle() as *mut c_void,
                &mut iosb,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
            )
        };
        if status == STATUS_EAS_NOT_SUPPORTED {
            return Ok(false);
        }
        ensure!(status >= 0, "NtSetEaFile failed with NTSTATUS 0x{:08x}", status as u32);
        Ok(true)
    }

    pub fn clear_ea(path: &Path) -> Result<()> {
        let _ = write_ea(path, "")?;
        Ok(())
    }

    pub fn reparse_tag(path: &Path) -> Option<u32> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FindClose, FindFirstFileW, WIN32_FIND_DATAW,
        };
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        let h = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
        if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        unsafe { FindClose(h) };
        if data.dwFileAttributes & 0x400 != 0 {
            Some(data.dwReserved0)
        } else {
            None
        }
    }

    pub fn create_junction_ntfs(link_path: &Path, target_dir: &Path) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        const FSCTL_SET_REPARSE_POINT: u32 = 0x000900A4;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA0000003;

        let target_clean = strip_extended_prefix(&target_dir.canonicalize()?.to_string_lossy());
        let print_name = target_clean;
        let sub_name = format!(r"\??\{print_name}");
        let sub_w: Vec<u16> = std::ffi::OsStr::new(&sub_name).encode_wide().collect();
        let print_w: Vec<u16> = std::ffi::OsStr::new(&print_name).encode_wide().collect();
        let sub_bytes = (sub_w.len() * 2) as u16;
        let print_bytes = (print_w.len() * 2) as u16;
        let data_len = 8 + sub_bytes as usize + 2 + print_bytes as usize + 2;
        ensure!(data_len <= 16 * 1024, "junction target path too long");

        let mut buf = vec![0u8; 8 + data_len];
        buf[0..4].copy_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buf[4..6].copy_from_slice(&(data_len as u16).to_le_bytes());
        // SubstituteNameOffset = 0, SubstituteNameLength
        buf[10..12].copy_from_slice(&sub_bytes.to_le_bytes());
        // PrintNameOffset = sub_bytes + 2, PrintNameLength
        buf[12..14].copy_from_slice(&(sub_bytes + 2).to_le_bytes());
        buf[14..16].copy_from_slice(&print_bytes.to_le_bytes());
        let mut off = 16;
        for ch in sub_w {
            buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
            off += 2;
        }
        off += 2; // null terminator
        for ch in print_w {
            buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
            off += 2;
        }

        fs::create_dir(link_path).with_context(|| format!("create junction dir {}", link_path.display()))?;
        let handle = fs::OpenOptions::new()
            .access_mode(0x40000000) // GENERIC_WRITE
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | 0x00200000) // FILE_FLAG_OPEN_REPARSE_POINT
            .open(link_path);
        let f = match handle {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_dir(link_path);
                return Err(e.into());
            }
        };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                f.as_raw_handle() as *mut c_void,
                FSCTL_SET_REPARSE_POINT,
                buf.as_ptr() as *mut c_void,
                buf.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            drop(f);
            let _ = fs::remove_dir(link_path);
            return Err(err).context("FSCTL_SET_REPARSE_POINT for directory junction failed");
        }
        Ok(())
    }

    pub fn create_hardlink_win(link_path: &Path, target_file: &Path) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::CreateHardLinkW;
        let mut link_w: Vec<u16> = link_path.as_os_str().encode_wide().collect();
        link_w.push(0);
        let mut target_w: Vec<u16> = target_file.as_os_str().encode_wide().collect();
        target_w.push(0);
        let ok = unsafe { CreateHardLinkW(link_w.as_ptr(), target_w.as_ptr(), std::ptr::null_mut()) };
        ensure!(ok != 0, "CreateHardLinkW failed: {}", std::io::Error::last_os_error());
        Ok(())
    }

    pub fn developer_mode_enabled() -> bool {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_READ,
        };
        let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock\0"
            .encode_utf16()
            .collect();
        let valname: Vec<u16> = "AllowDevelopmentWithoutDevLicense\0".encode_utf16().collect();
        let mut hkey = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
            return false;
        }
        let mut data = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut typ = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                valname.as_ptr(),
                std::ptr::null_mut(),
                &mut typ,
                &mut data as *mut u32 as *mut u8,
                &mut size,
            )
        };
        unsafe { RegCloseKey(hkey) };
        rc == 0 && data == 1
    }

    pub fn create_symlink_win(link_path: &Path, target: &Path, is_dir: bool) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateSymbolicLinkW, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE,
            SYMBOLIC_LINK_FLAG_DIRECTORY,
        };
        let mut link_w: Vec<u16> = link_path.as_os_str().encode_wide().collect();
        link_w.push(0);
        let mut target_w: Vec<u16> = target.as_os_str().encode_wide().collect();
        target_w.push(0);
        let mut flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
        if is_dir {
            flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
        }
        let ok = unsafe { CreateSymbolicLinkW(link_w.as_ptr(), target_w.as_ptr(), flags) };
        ensure!(ok != 0, "CreateSymbolicLinkW failed: {}", std::io::Error::last_os_error());
        Ok(())
    }
}

pub fn read_link_tag(path: &Path) -> Result<Option<LinkTag>> {
    #[cfg(windows)]
    {
        if let Some(raw) = win_ea::read_ea(path)? {
            if let Some(tag) = LinkTag::decode(&raw) {
                return Ok(Some(tag));
            }
        }
    }
    if let Ok(eid) = entity_id_for_path(path) {
        let reg = load_fallback_registry();
        if let Some(entry) = reg.entries.get(&eid) {
            return Ok(Some(entry.tag.clone()));
        }
    }
    Ok(None)
}

pub fn write_link_tag(path: &Path, tag: &LinkTag, link_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let stored_ea = win_ea::write_ea(path, &tag.encode())?;
        if !stored_ea {
            let mut reg = load_fallback_registry();
            reg.entries.insert(
                tag.entity_id.clone(),
                FallbackEntry {
                    tag: tag.clone(),
                    link_path: to_forward_slashes(link_path),
                },
            );
            save_fallback_registry(&reg)?;
            return Ok(());
        }
    }
    let mut reg = load_fallback_registry();
    reg.entries.insert(
        tag.entity_id.clone(),
        FallbackEntry {
            tag: tag.clone(),
            link_path: to_forward_slashes(link_path),
        },
    );
    let _ = save_fallback_registry(&reg);
    Ok(())
}

/// Follow a chain of in-root `.strm` files (max `MAX_STRM_HOPS`, cycle-safe).
/// Returns `Some(resolved_rel)` if `rel_path` is a `.strm` file whose target
/// resolves inside the root (including OpenList `http(s)://<host>/d/...` URLs
/// auto-stripped and percent-decoded). Returns `None` if not a `.strm` file,
/// if it points outside the root, or if a cycle / hop limit is hit.
pub fn resolve_strm_chain<F>(rel_path: &str, mut read_strm_utf8: F) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    if !is_strm_name(rel_path) {
        return None;
    }
    let mut visited = std::collections::HashSet::new();
    let mut current = rel_path.trim_matches('/').to_owned();
    let mut last_resolved: Option<String>;
    for _ in 0..MAX_STRM_HOPS {
        if !visited.insert(current.to_ascii_lowercase()) {
            return None; // cycle detected
        }
        let content = read_strm_utf8(&current)?;
        let target = parse_strm_target(&content).ok()?;
        let next = resolve_strm_rel_in_root(&current, &target)?;
        last_resolved = Some(next.clone());
        if !is_strm_name(&next) {
            return last_resolved;
        }
        current = next;
    }
    None // hop limit exceeded
}

pub fn clear_link_tag(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = win_ea::clear_ea(path);
    }
    if let Ok(eid) = entity_id_for_path(path) {
        let mut reg = load_fallback_registry();
        if reg.entries.remove(&eid).is_some() {
            let _ = save_fallback_registry(&reg);
        }
    }
    Ok(())
}

pub fn check_existing_entity_link(target: &Path) -> Result<Option<ExistingLink>> {
    let Ok(eid) = entity_id_for_path(target) else {
        return Ok(None);
    };
    let Some(tag) = read_link_tag(target)? else {
        return Ok(None);
    };
    let reg = load_fallback_registry();
    let link_path = reg.entries.get(&eid).map(|e| PathBuf::from(&e.link_path));
    if let Some(lp) = &link_path {
        // Resolve junctions/reparse points to their target entity before comparing
        // file IDs, because `crate::cloud::file_id` opens with OPEN_REPARSE_POINT.
        if let Ok(resolved_lp) = fs::canonicalize(lp) {
            if let Ok(link_eid) = entity_id_for_path(&resolved_lp) {
                if link_eid == eid {
                    return Ok(Some(ExistingLink { tag, link_path: Some(lp.clone()) }));
                }
            }
        }
        // Stale link: auto-clear tag so user can re-link cleanly.
        let _ = clear_link_tag(target);
        return Ok(None);
    }
    Ok(Some(ExistingLink { tag, link_path: None }))
}

/// Returns true ONLY for CloudSync-approved NTFS directory junctions
/// carrying a valid `CS.LINK` tag bound to `workspace_root` (cycle-safe).
pub fn is_approved_junction(path: &Path, workspace_root: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Fast-path: ordinary non-reparse files/dirs avoid FindFirstFileW +
        // canonicalize + NtQueryEaFile completely (huge win at 10M files).
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_attributes() & 0x400 == 0 {
            return false;
        }
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA0000003;
        if win_ea::reparse_tag(path) != Some(IO_REPARSE_TAG_MOUNT_POINT) {
            return false;
        }
        let Ok(target_canon) = fs::canonicalize(path) else {
            return false;
        };
        let Ok(root_canon) = fs::canonicalize(workspace_root) else {
            return false;
        };
        // Prevent infinite recursion cycles (junction pointing to ancestor of sync root).
        let target_s = to_forward_slashes(&target_canon);
        let root_s = to_forward_slashes(&root_canon);
        if same_path_prefix(&root_s, &target_s).is_some() {
            return false;
        }
        let Ok(ws_id) = workspace_id_for_root(workspace_root) else {
            return false;
        };
        matches!(read_link_tag(path), Ok(Some(tag)) if tag.workspace_id == ws_id)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, workspace_root);
        false
    }
}

/// Returns true ONLY for hard-linked ordinary files carrying a valid `CS.LINK`
/// tag bound to `workspace_root`, and for a file whose single other name is the
/// private stage CloudSync itself published it from.
pub fn is_approved_hardlink(path: &Path, workspace_root: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    // Fast-path: single-link ordinary files cannot be approved hardlinks.
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
        if let Ok(f) = fs::File::open(path) {
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) };
            if ok != 0 && info.nNumberOfLinks <= 1 {
                return false;
            }
        } else {
            return false;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() <= 1 {
            return false;
        }
    }
    let tagged = workspace_id_for_root(workspace_root)
        .is_ok_and(|ws_id| matches!(read_link_tag(path), Ok(Some(tag)) if tag.workspace_id == ws_id));
    tagged || crate::model::is_own_published_file(path, workspace_root)
}

pub fn create_directory_junction(
    link_path: &Path,
    target_dir: &Path,
    workspace_root: &Path,
) -> Result<()> {
    let target_canon = target_dir.canonicalize().context("junction target missing")?;
    ensure!(target_canon.is_dir(), "junction target must be a directory");
    let root_canon = workspace_root.canonicalize().context("workspace root missing")?;
    let target_s = to_forward_slashes(&target_canon);
    let root_s = to_forward_slashes(&root_canon);
    ensure!(
        same_path_prefix(&root_s, &target_s).is_none(),
        "cannot create directory junction pointing to workspace root or its ancestor"
    );
    if let Some(existing) = check_existing_entity_link(&target_canon)? {
        bail!(
            "directory is already linked into CloudSync ({})",
            existing.link_path.map(|p| p.display().to_string()).unwrap_or(existing.tag.rel_path)
        );
    }
    let rel_path = link_path
        .strip_prefix(workspace_root)
        .map(to_forward_slashes)
        .unwrap_or_else(|_| to_forward_slashes(link_path));
    #[cfg(windows)]
    win_ea::create_junction_ntfs(link_path, &target_canon)?;
    #[cfg(not(windows))]
    bail!("NTFS directory junctions are only supported on Windows");
    let tag = LinkTag {
        workspace_id: workspace_id_for_root(workspace_root)?,
        entity_id: entity_id_for_path(&target_canon)?,
        rel_path,
    };
    write_link_tag(&target_canon, &tag, link_path)?;
    Ok(())
}

pub fn create_file_hardlink(
    link_path: &Path,
    target_file: &Path,
    workspace_root: &Path,
) -> Result<()> {
    let target_canon = target_file.canonicalize().context("hardlink target missing")?;
    ensure!(target_canon.is_file(), "hardlink target must be a regular file");
    if let Some(existing) = check_existing_entity_link(&target_canon)? {
        bail!(
            "file is already linked into CloudSync ({})",
            existing.link_path.map(|p| p.display().to_string()).unwrap_or(existing.tag.rel_path)
        );
    }
    let rel_path = link_path
        .strip_prefix(workspace_root)
        .map(to_forward_slashes)
        .unwrap_or_else(|_| to_forward_slashes(link_path));
    #[cfg(windows)]
    win_ea::create_hardlink_win(link_path, &target_canon)?;
    #[cfg(not(windows))]
    fs::hard_link(&target_canon, link_path)?;
    let tag = LinkTag {
        workspace_id: workspace_id_for_root(workspace_root)?,
        entity_id: entity_id_for_path(&target_canon)?,
        rel_path,
    };
    write_link_tag(&target_canon, &tag, link_path)?;
    Ok(())
}

pub fn windows_developer_mode_enabled() -> bool {
    #[cfg(windows)]
    {
        win_ea::developer_mode_enabled()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

pub fn can_create_unprivileged_symlink() -> bool {
    windows_developer_mode_enabled()
}

/// Create a symbolic link at `link_path` targeting `target_path`, returning the
/// projected .strm or .strma text.
pub fn create_symlink_relativized(
    link_path: &Path,
    target_path: &Path,
    sync_root: &Path,
) -> Result<String> {
    let is_dir = fs::metadata(target_path)?.is_dir();
    let strm = format_strm_target(link_path, target_path, sync_root)?;
    #[cfg(windows)]
    win_ea::create_symlink_win(link_path, target_path, is_dir)?;
    #[cfg(not(windows))]
    std::os::unix::fs::symlink(target_path, link_path)?;
    Ok(strm)
}

/// Best-effort materialization of a downloaded .strm or .strma file into a local OS
/// symlink when it encodes a local target AND Developer Mode / privilege permits.
/// Returns `Ok(true)` if materialized as a symlink, `Ok(false)` if kept as text.
pub fn materialize_strm_as_symlink(
    strm_dest: &Path,
    content: &str,
    sync_root: &Path,
) -> Result<bool> {
    if !can_create_unprivileged_symlink() {
        return Ok(false);
    }
    let Some(name) = strm_dest.file_name().and_then(|n| n.to_str()) else { return Ok(false); };
    let Ok(target) = parse_link_target(name, content) else {
        return Ok(false);
    };
    let resolved_target = match target {
        StrmTarget::Url(_) => return Ok(false),
        StrmTarget::SyncRootRelative(rel) => sync_root.join(rel),
        StrmTarget::ParentRelative(rel) => {
            let Some(parent) = strm_dest.parent() else { return Ok(false); };
            parent.join(rel)
        }
        StrmTarget::AbsolutePath(abs) => abs,
    };
    if !resolved_target.exists() {
        return Ok(false);
    }
    let Some(stem) = strm_logical_name(name) else {
        return Ok(false);
    };
    let link_path = strm_dest.with_file_name(stem);
    if fs::symlink_metadata(&link_path).is_ok() {
        return Ok(false);
    }
    let is_dir = fs::metadata(&resolved_target).is_ok_and(|m| m.is_dir());
    #[cfg(windows)]
    let res = win_ea::create_symlink_win(&link_path, &resolved_target, is_dir);
    #[cfg(not(windows))]
    let res = std::os::unix::fs::symlink(&resolved_target, &link_path);
    Ok(res.is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strm_lexical_prefix_uses_shared_verbatim_spelling() {
        for spelling in ["UNC", "unc", "UnC"] {
            let raw = format!(r"\\?\{spelling}\server\share\目录");
            assert_eq!(strip_extended_prefix(&raw), r"\\server\share\目录");
            assert_eq!(
                to_forward_slashes(Path::new(&raw)),
                "//server/share/目录"
            );
        }
        assert_eq!(
            strip_extended_prefix(r"\\?\D:\目录"),
            r"D:\目录"
        );
        assert_eq!(strip_extended_prefix(r"目录\文件"), r"目录\文件");
        assert_eq!(strip_extended_prefix(r"\\?\卷名\目录"), r"卷名\目录");
    }

    #[test]
    fn strma_projection_preserves_native_text_and_literal_percent() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        fs::create_dir(&root)?;
        let link = root.join("video");
        let outside = temp.path().join("电影 %20%2F#1");
        let (ext, text) = project_target(&link, &outside, &root)?;
        assert_eq!(ext, ".strma");
        assert_eq!(text, outside.to_str().unwrap());
        let parsed = parse_link_target("video.STRMA", &format!("{text}\n"))?;
        assert_eq!(parsed, StrmTarget::AbsolutePath(outside.clone()));
        assert_eq!(resolve_strm_rel_in_root("video.strma", &parsed), None);
        assert!(resolve_strm_chain("video.strma", |_| panic!("absolute link followed")).is_none());
        assert!(parse_link_target("video.strma", "relative").is_err());
        assert!(parse_link_target("video.strma", "https://example.org/video").is_err());
        assert!(parse_link_target("video.strma", &format!("{text}\nextra")).is_err());
        let literal = "电影 %20%2F#1";
        let (ext, rel) = project_target(&link, &root.join(literal), &root)?;
        assert_eq!(ext, ".strm");
        assert_eq!(rel, literal);
        assert_eq!(parse_strm_target(&rel)?, StrmTarget::ParentRelative(literal.into()));
        assert_eq!(parse_strm_target("https://example.org/d/one%20two%2520")?,
            StrmTarget::SyncRootRelative("one two%20".into()));
        #[cfg(windows)]
        for native in [r"Z:\My Docs\100%20", r"\\server\share\100%20"] {
            let (ext, text) = project_target(&link, Path::new(native), &root)?;
            assert_eq!((ext, text.as_str()), (STRMA_EXT, native));
        }
        #[cfg(unix)]
        assert_eq!(project_target(&link, Path::new(r"/data/a\b%20"), &root)?.1, r"/data/a\b%20");
        Ok(())
    }

    #[test]
    fn strma_scan_and_reread_agree_on_suffix() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("ws");
        fs::create_dir(&root)?;
        let target = tmp.path().join("external %20");
        fs::write(&target, b"never read target bytes")?;
        let path = root.join("clip");
        #[cfg(windows)]
        if let Err(e) = std::os::windows::fs::symlink_file(&target, &path) {
            if e.raw_os_error() == Some(1314) { return Ok(()); }
            return Err(e.into());
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &path)?;
        let (name, bytes, entry) = inspect_symlink_as_strm(&path, "clip", &root)?.unwrap();
        assert_eq!(name, "clip.strma");
        assert_eq!(bytes, format!("{}\n", target.display()).as_bytes());
        let (_, again, observed) = read_symlink_strm_for_rel(&root, &name)?.unwrap();
        assert_eq!(again, bytes);
        assert_eq!(entry.hash, observed.hash);
        assert!(read_symlink_strm_for_rel(&root, "clip.strm")?.is_none());
        let ws = crate::model::Workspace::open(&root, &tmp.path().join("state"))?;
        let mut manifests = Vec::new();
        let scan = ws.scan_content(&Default::default(), true, true, &mut |m| { manifests.push(m); Ok(()) })?;
        assert_eq!(scan[&name].hash, entry.hash);
        assert!(!scan.contains_key("clip"));
        assert_eq!(manifests, [crate::model::manifest(bytes.as_slice())?]);
        assert!(ws.inspect("clip", None, true).is_err());
        let db = crate::index::Index::open(&ws.state.join("index.db"), &ws.root)?;
        crate::clientdb::configure_rules(&db, &Default::default())?;
        crate::clientdb::observe(&ws, &db, crate::observer::Scan::Full(true))?;
        assert_eq!(crate::clientdb::entry(&db.db, 2, &name)?.hash, entry.hash);
        fs::remove_file(&path)?;
        crate::clientdb::observe(&ws, &db, crate::observer::Scan::Paths(BTreeMap::from([("clip".into(), true)])))?;
        assert!(!crate::clientdb::entry(&db.db, 2, &name)?.exists());
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &path)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &path)?;
        fs::write(root.join(&name), b"literal")?;
        assert!(read_symlink_strm_for_rel(&root, &name)?.is_none());
        assert!(ws.scan(&Default::default(), true).is_err());
        Ok(())
    }

    #[test]
    fn strm_format_and_parse_cover_all_three_examples_and_url() -> Result<()> {
        let native_root = if cfg!(windows) { PathBuf::from(r"F:\CloudSync") } else { PathBuf::from("/CloudSync") }; let root = native_root.as_path();
        // 1. Inside sync root, outside link parent -> /kuake_open/Video
        let s1 = format_strm_target(
            &root.join("Links/Video.strm"),
            &root.join("kuake_open/Video"),
            root,
        )?;
        assert_eq!(s1, "/kuake_open/Video");
        assert_eq!(parse_strm_target(&s1)?, StrmTarget::SyncRootRelative("kuake_open/Video".into()));
        assert_eq!(
            resolve_strm_rel_in_root("Links/Video.strm", &parse_strm_target(&s1)?),
            Some("kuake_open/Video".into())
        );

        // 2. Inside link parent -> Video (even when supplied as an absolute path!)
        let s2 = format_strm_target(
            &root.join("Media/Video.strm"),
            Path::new("Video"),
            root,
        )?;
        assert_eq!(s2, "Video");
        let s2_from_abs = format_strm_target(
            &root.join("Media/Video.strm"),
            &root.join("Media/Video"),
            root,
        )?;
        assert_eq!(s2_from_abs, "Video");
        assert_eq!(parse_strm_target(&s2)?, StrmTarget::ParentRelative("Video".into()));
        assert_eq!(
            resolve_strm_rel_in_root("Media/Video.strm", &parse_strm_target(&s2)?),
            Some("Media/Video".into())
        );

        for invalid in [r"F:\Videos", "F:/Videos", "//host/share/video", r"\\host\share\video", "other://host/video", "file:///F:/Videos", "file://host/share/video"] {
            assert!(parse_strm_target(invalid).is_err());
        }
        assert_eq!(parse_strm_target("/")?, StrmTarget::SyncRootRelative(String::new()));

        // 4. OpenList HTTP/HTTPS URL auto-stripping & percent-decoding (any host/port)
        assert_eq!(
            parse_strm_target("http://localhost:5244/d/kuake_open/Video/%E7%94%B5%E5%BD%B1%2001.mkv?sign=abc")?,
            StrmTarget::SyncRootRelative("kuake_open/Video/电影 01.mkv".into())
        );
        assert_eq!(
            parse_strm_target("https://pan.example.com:8443/d/115_open/Video/中文.mp4")?,
            StrmTarget::SyncRootRelative("115_open/Video/中文.mp4".into())
        );
        assert_eq!(
            parse_strm_target("https://nas.home/p/Media/sub%20dir/clip.mp4")?,
            StrmTarget::SyncRootRelative("Media/sub dir/clip.mp4".into())
        );
        assert_eq!(
            parse_strm_target("https://files.example.org/kuake_open/Video")?,
            StrmTarget::SyncRootRelative("kuake_open/Video".into())
        );
        // Non-path or traversal URL falls back safely to Url (never traverses root)
        assert!(matches!(
            parse_strm_target("https://files.example.org/d/../secret")?,
            StrmTarget::Url(_)
        ));
        assert_eq!(
            resolve_strm_rel_in_root("movie.strm", &StrmTarget::Url("https://files.example.org/".into())),
            None
        );

        // 5. Chained resolution & cycle protection
        let map: BTreeMap<&str, &str> = BTreeMap::from([
            ("links/a.strm", "https://pan.example.com/d/links/b.strm"),
            ("links/b.strm", "/kuake_open/Video/movie.mkv"),
            ("links/c1.strm", "c2.strm"),
            ("links/c2.strm", "c1.strm"),
        ]);
        assert_eq!(
            resolve_strm_chain("links/a.strm", |p| map.get(p).map(|s| (*s).to_owned())),
            Some("kuake_open/Video/movie.mkv".into())
        );
        assert_eq!(
            resolve_strm_chain("links/c1.strm", |p| map.get(p).map(|s| (*s).to_owned())),
            None
        );

        // 6. Reject traversal escapes
        assert!(parse_strm_target("/../secret").is_err());
        assert_eq!(
            resolve_strm_rel_in_root("a/b.strm", &StrmTarget::ParentRelative("../../secret".into())),
            None
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_junction_hardlink_ea_uniqueness_and_cycle_guard() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let ext_dir = tmp.path().join("external_dir");
        let ext_file = tmp.path().join("external.txt");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&ext_dir)?;
        fs::write(ext_dir.join("inside.txt"), b"hello junction")?;
        fs::write(&ext_file, b"hello hardlink")?;

        // Untagged junction must NOT be admitted.
        let j1 = root.join("j1");
        win_ea::create_junction_ntfs(&j1, &ext_dir)?;
        assert!(!is_approved_junction(&j1, &root));
        fs::remove_dir(&j1)?;

        // Tagged junction IS admitted and blocks duplicates.
        create_directory_junction(&j1, &ext_dir, &root)?;
        assert!(is_approved_junction(&j1, &root));
        assert!(check_existing_entity_link(&ext_dir)?.is_some());
        assert!(create_directory_junction(&root.join("j2"), &ext_dir, &root).is_err());

        // Removing the junction self-heals the stale EA so re-linking works.
        fs::remove_dir(&j1)?;
        assert!(check_existing_entity_link(&ext_dir)?.is_none());

        // Ancestor cycle rejected.
        assert!(create_directory_junction(&root.join("cycle"), tmp.path(), &root).is_err());

        // Hardlink tagging + duplicate refusal.
        let h1 = root.join("h1.txt");
        create_file_hardlink(&h1, &ext_file, &root)?;
        assert!(is_approved_hardlink(&h1, &root));
        assert!(create_file_hardlink(&root.join("h2.txt"), &ext_file, &root).is_err());
        fs::remove_file(&h1)?;
        assert!(check_existing_entity_link(&ext_file)?.is_none());
        Ok(())
    }

    #[test]
    fn same_path_prefix_and_format_strm_handle_utf8_boundaries() -> Result<()> {
        assert_eq!(same_path_prefix("D:/新建文件夹/a.txt", "D:/新建文"), None);
        assert_eq!(same_path_prefix("D:/新建文件夹/a.txt", "D:/新建文件夹"), Some("a.txt"));
        assert_eq!(same_path_prefix("D:/中文目录/子目录/video.mkv", "D:/中文目录"), Some("子目录/video.mkv"));
        assert_eq!(same_path_prefix("D:/中文目录/a", "D:/中"), None);

        let strm_rel = format_strm_target(
            Path::new("/同步根/新建文件夹/Video.strm"),
            Path::new("/同步根/新建文件夹/Video"),
            Path::new("/同步根"),
        )?;
        assert_eq!(strm_rel, "Video");

        let strm_root = format_strm_target(
            Path::new("/同步根/新建文件夹/Video.strm"),
            Path::new("/同步根/中文目录/子目录"),
            Path::new("/同步根"),
        )?;
        assert_eq!(strm_root, "/中文目录/子目录");

        assert!(is_strm_name("中文.strm"));
        assert!(!is_strm_name("新建文件夹"));
        assert!(!is_strm_name("新建"));
        Ok(())
    }
}
