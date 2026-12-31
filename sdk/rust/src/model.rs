//! Small content-identity helpers shared by the client and the sync engine.
//!
//! The SDK deliberately does not depend on CloudSync's storage/index model:
//! only the file [`Entry`] shape and the path/hash validation rules are kept
//! here so that existing consumers can reuse the SDK types directly.

use serde::{Deserialize, Serialize};

/// Local work/state directory name reserved inside a synchronized root.
pub const WORK: &str = ".cloudsync-work";

/// Content identity of one local file or directory.
///
/// `kind` is `"file"` or `"dir"`; files carry a 64-character lowercase
/// BLAKE3 hex digest in `hash`; directories have an empty hash and size 0.
/// `modified` is the local modification time in nanoseconds since the Unix
/// epoch. `file_key` is an optional host-specific file identity cache key.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub kind: String,
    pub hash: String,
    pub size: u64,
    pub revision: u64,
    #[serde(default)]
    pub modified: u64,
    #[serde(default)]
    pub object_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file_key: String,
}

impl Entry {
    pub fn directory() -> Self {
        Self { kind: "dir".into(), ..Self::default() }
    }
    pub fn same(&self, other: &Self) -> bool {
        self.kind == other.kind && self.hash == other.hash && self.size == other.size
    }
    pub fn exists(&self) -> bool {
        !self.kind.is_empty()
    }
    pub fn wire(&self) -> Self {
        let mut copy = self.clone();
        copy.file_key.clear();
        copy
    }
    pub fn valid(&self) -> bool {
        match self.kind.as_str() {
            "" | "dir" => self.size == 0 && self.hash.is_empty(),
            "file" => valid_hash(&self.hash),
            _ => false,
        }
    }
}

/// BLAKE3 content digest as lowercase hex.
pub fn digest(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Whether `value` is a 64-character lowercase BLAKE3 hex digest.
pub fn valid_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Whether a single path segment is a reserved dot or CloudSync internal name.
///
/// Ordinary user dotfiles such as `.config`, `.jpg`, or `.gitignore` are valid
/// sync items and must return `false`.
pub fn is_reserved_dot_segment(segment: &str) -> bool {
    let b = segment.as_bytes();
    if b.first() != Some(&b'.') {
        return false;
    }
    segment == "."
        || segment == ".."
        || segment.eq_ignore_ascii_case(WORK)
        || (b.len() >= 10 && b[..10].eq_ignore_ascii_case(b".cloudsync"))
        || (b.len() >= 18 && b[..18].eq_ignore_ascii_case(b".wps-sdk-download-"))
}

/// Whether any `/`-separated segment of `path` is a reserved dot or internal name.
pub fn has_reserved_dot_segment(path: &str) -> bool {
    path.split('/').any(is_reserved_dot_segment)
}

/// Whether a relative `/`-separated path is safe on Windows and portable.
///
/// Mirrors the validation CloudSync applies to remote WPS names: no empty,
/// dot or reserved segments, no control or Windows-invalid characters, no
/// trailing spaces/dots, and no traversal.
pub fn valid_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8192
        && !value.contains(['\\', ':', '\0'])
        && value.split('/').all(|part| {
            let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.eq_ignore_ascii_case(WORK)
                && !part.ends_with([' ', '.'])
                && !part.chars().any(|c| c.is_control() || "<>\"|?*".contains(c))
                && !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
                && !(stem.len() == 4
                    && (stem.starts_with("COM") || stem.starts_with("LPT"))
                    && matches!(stem.as_bytes()[3], b'1'..=b'9'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_dot_segment_is_utf8_safe_for_cjk_and_emoji() {
        for ordinary in [
            "新建文件夹",
            "29_2022级研究生新生入学同意报到通知.pdf",
            "39. (CVPR 2024) FADC频率自适应扩张.pdf",
            "WebCodex Revo 隧道.lnk",
            ".新建文件夹测试中文名称超过十八字节",
            "😀😀😀😀😀😀",
            ".config",
            ".jpg",
            ".gitignore",
            "plain.txt",
        ] {
            assert!(!is_reserved_dot_segment(ordinary), "{ordinary:?} should not be reserved");
            assert!(!has_reserved_dot_segment(ordinary), "{ordinary:?} path should not be reserved");
        }
        for reserved in [
            ".",
            "..",
            ".cloudsync-work",
            ".CLOUDSYNC-work",
            ".cloudsync-tmp",
            ".CLOUDSYNC-tmp",
            ".wps-sdk-download-abc",
            ".WPS-SDK-DOWNLOAD-123",
        ] {
            assert!(is_reserved_dot_segment(reserved), "{reserved:?} should be reserved");
            assert!(has_reserved_dot_segment(&format!("新建文件夹/{reserved}")), "{reserved:?} nested should be reserved");
        }
        assert!(has_reserved_dot_segment("MoeTeam/.cloudsync-tmp/新建文件夹"));
        assert!(!has_reserved_dot_segment("MoeTeam/新建文件夹/.config"));
    }
}
