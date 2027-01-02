//! Pure, bounded large-file chunk layout codec. No storage publication,
//! filesystem paths, provider mutation, or sync/baseline authority here.
//! The input is the complete post-compression/post-Crypt wire object.
//! Rclone and OpenList use different physical namespaces.
use anyhow::{bail, ensure, Context, Result};
use protocol_digest::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use protocol_digest::Sha1;
use protocol_digest::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
};

pub const RCLONE_META_READ_MAX: usize = 1023;
pub const RCLONE_META_WRITE_MAX: usize = 255;
const MAX_PARTS: u64 = 65_536; // bounded CS plan, not rclone's own maximum
const READ_BUFFER: usize = 64 * 1024;
const MAX_PLAN_PATH_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_object_bytes: u64,
    pub max_part_bytes: u64,
    pub max_parts: u32,
    pub max_name_bytes: usize,
}
impl Limits {
    fn check(self, part: u64, total: u64) -> Result<u64> {
        ensure!(
            part > 0
                && part <= self.max_part_bytes
                && part <= i64::MAX as u64
                && total <= self.max_object_bytes
                && total <= i64::MAX as u64
                && self.max_parts > 0
                && u64::from(self.max_parts) <= MAX_PARTS
                && self.max_name_bytes > 0
                && self.max_name_bytes <= 4096,
            "chunk limits"
        );
        let n = if total == 0 {
            1
        } else {
            1 + (total - 1) / part
        };
        ensure!(n <= u64::from(self.max_parts), "chunk count limit");
        Ok(n)
    }
    // Windows-portable wire leaves. Unsupported POSIX-only names remain
    // explicit HOLD rather than being lossy-normalized or mapped to devices.
    #[doc(hidden)] pub fn leaf(self, name: &str) -> Result<()> {
        ensure!(
            (1..=4096).contains(&self.max_name_bytes)
                && !name.is_empty()
                && name.len() <= self.max_name_bytes
                && name.encode_utf16().count() <= 255,
            "chunk leaf length"
        );
        let base = name
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        let win_device = matches!(
            base.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].into_iter().any(|p| {
            base.strip_prefix(p).is_some_and(|n| {
                matches!(
                    n,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        });
        ensure!(
            !name.is_empty()
                && !win_device
                && (1..=4096).contains(&self.max_name_bytes)
                && name.len() <= self.max_name_bytes
                && name != "."
                && name != ".."
                && !name.ends_with(['.', ' '])
                && !name.chars().any(|c| c.is_control()
                    || matches!(c, '/' | '\\' | ':' | '?' | '*' | '"' | '<' | '>' | '|')),
            "unsafe chunk leaf"
        );
        Ok(())
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireHashes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}
fn valid_hash(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit())
}
impl WireHashes {
    fn check(&self) -> Result<()> {
        ensure!(
            self.md5.as_deref().is_none_or(|s| valid_hash(s, 32))
                && self.sha1.as_deref().is_none_or(|s| valid_hash(s, 40))
                && self.sha256.as_deref().is_none_or(|s| valid_hash(s, 64)),
            "invalid wire hash"
        );
        Ok(())
    }
    /// Native consumers may verify a selected external digest, but never
    /// implicitly compute the historical all-digest layout.
    #[doc(hidden)] pub fn require_single_legacy(&self)->Result<()>{
        ensure!(u8::from(self.md5.is_some())+u8::from(self.sha1.is_some())+u8::from(self.sha256.is_some())<=1,
            "ambiguous legacy multi-checksum layout requires explicit migration");
        Ok(())
    }
    fn any(&self) -> bool {
        self.md5.is_some() || self.sha1.is_some() || self.sha256.is_some()
    }
    #[doc(hidden)] pub fn matches(&self, actual: &Self) -> bool {
        [
            (&self.md5, &actual.md5),
            (&self.sha1, &actual.sha1),
            (&self.sha256, &actual.sha256),
        ]
        .into_iter()
        .all(|(a, b)| {
            a.as_ref()
                .is_none_or(|s| b.as_ref().is_some_and(|t| s.eq_ignore_ascii_case(t)))
        })
    }
}

/// Compatibility checksums for a single ordered byte stream. Content identity
/// (BLAKE3) is always verified separately. Select before the first byte, since
/// late requests would otherwise require reopening a possibly changed source.
#[derive(Default)]
#[doc(hidden)] pub struct WireHashers {
    md5: Option<Md5>,
    sha1: Option<Sha1>,
    sha256: Option<Sha256>,
}

impl WireHashers {
    pub fn declared(hashes: &WireHashes) -> Self {
        Self::select(hashes.md5.is_some(), hashes.sha1.is_some(), hashes.sha256.is_some())
    }

    pub fn select(md5: bool, sha1: bool, sha256: bool) -> Self {
        Self {
            md5: md5.then(Md5::new),
            sha1: sha1.then(Sha1::new),
            sha256: sha256.then(Sha256::new),
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        if let Some(h) = &mut self.md5 { h.update(bytes); }
        if let Some(h) = &mut self.sha1 { h.update(bytes); }
        if let Some(h) = &mut self.sha256 { h.update(bytes); }
    }

    pub fn finish(self) -> WireHashes {
        WireHashes {
            md5: self.md5.map(|h| ::hex::encode(h.finalize())),
            sha1: self.sha1.map(|h| ::hex::encode(h.finalize())),
            sha256: self.sha256.map(|h| ::hex::encode(h.finalize())),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RcloneMetadata {
    pub ver: u8,
    pub size: u64,
    pub nchunks: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present_blake3")]
    pub blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txn: Option<String>,
}
// Missing is valid for older markers. Explicit null is not a digest.
fn present_blake3<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
fn valid_txn(s: &str) -> bool {
    (4..=9).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}
impl RcloneMetadata {
    fn hashes(&self) -> WireHashes {
        WireHashes {
            md5: self.md5.clone(),
            sha1: self.sha1.clone(),
            sha256: None,
        }
    }
    fn check(&self) -> Result<()> {
        ensure!(
            self.nchunks > 0
                && u64::from(self.nchunks) <= MAX_PARTS
                && self.size <= i64::MAX as u64,
            "invalid rclone count"
        );
        ensure!(
            matches!((self.ver, self.txn.as_deref()), (1, None) | (2, Some(_)))
                && self.txn.as_deref().is_none_or(valid_txn),
            "unsupported rclone metadata version/transaction"
        );
        ensure!(self.blake3.as_deref().is_none_or(|s| valid_hash(s, 64)), "invalid rclone BLAKE3");
        self.hashes().check()
    }
    pub fn parse(data: &[u8]) -> Result<Self> {
        ensure!(
            (1..=RCLONE_META_READ_MAX).contains(&data.len()),
            "rclone metadata size"
        );
        let m: Self = serde_json::from_slice(data)?;
        m.check()?;
        Ok(m)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let v = serde_json::to_vec(self)?;
        ensure!(
            v.len() <= RCLONE_META_WRITE_MAX,
            "rclone metadata write bound"
        );
        Ok(v)
    }
}
/// A small ordinary JSON payload resembling chunker metadata must be wrapped
/// rather than silently interpreted as a metadata object by the peer.
pub fn rclone_small_needs_wrapper(data: &[u8]) -> bool {
    if data.len() > RCLONE_META_READ_MAX {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
        return false;
    };
    v.as_object().is_some_and(|o| {
        o.contains_key("ver") && o.contains_key("size") && o.contains_key("nchunks")
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcloneFormat {
    pub pattern: String,
    pub start_from: u8,
}
impl Default for RcloneFormat {
    fn default() -> Self {
        Self {
            pattern: "*.rclone_chunk.###".into(),
            start_from: 1,
        }
    }
}
impl RcloneFormat {
    fn check(&self, l: Limits) -> Result<(usize, usize)> {
        ensure!(
            self.start_from <= 1
                && self.pattern.len() <= 128
                && self.pattern.matches('*').count() == 1
                && self.pattern.starts_with('*'),
            "unsupported rclone pattern"
        );
        let start = self
            .pattern
            .find('#')
            .context("missing chunk index placeholder")?;
        let width = self.pattern[start..]
            .bytes()
            .take_while(|b| *b == b'#')
            .count();
        ensure!(
            width <= 16 && !self.pattern[start + width..].contains('#'),
            "invalid index placeholder"
        );
        let example = self
            .pattern
            .replace('*', "file")
            .replace(&"#".repeat(width), "1");
        l.leaf(&example)?;
        Ok((start, width))
    }
    // A logical base that itself looks like an active/control/temporary
    // component is ambiguous to the upstream listing. Never claim a wire
    // group for it; provider-wide collision qualification is still separate.
    fn reserved_base(&self, name: &str, l: Limits) -> Result<bool> {
        let (start, width) = self.check(l)?;
        let infix = &self.pattern[1..start];
        let suffix = &self.pattern[start + width..];
        let mut candidates = vec![name];
        if let Some((base, txn)) = name.rsplit_once('_') {
            if valid_txn(txn) {
                candidates.push(base)
            }
        }
        if let Some((base, txn)) = name.rsplit_once("..tmp_") {
            if (10..=13).contains(&txn.len()) && txn.bytes().all(|b| b.is_ascii_digit()) {
                candidates.push(base)
            }
        }
        fn valid_index(s: &str, width: usize) -> bool {
            if s.len() >= width && s.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
            s.strip_prefix('_').is_some_and(|x| {
                (3..=7).contains(&x.len())
                    && x.as_bytes()[0].is_ascii_lowercase()
                    && x.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
        }
        for n in candidates {
            let Some(stem) = n.strip_suffix(suffix) else {
                continue;
            };
            if !infix.is_empty() {
                if stem
                    .match_indices(infix)
                    .any(|(i, _)| i > 0 && valid_index(&stem[i + infix.len()..], width))
                {
                    return Ok(true);
                }
            } else if stem
                .char_indices()
                .any(|(i, _)| i > 0 && valid_index(&stem[i..], width))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn part_name(&self, name: &str, index: u64, txn: Option<&str>, l: Limits) -> Result<String> {
        let (_, width) = self.check(l)?;
        let n = index
            .checked_add(u64::from(self.start_from))
            .context("chunk index overflow")?;
        // Replace the number placeholder before inserting the original leaf.
        let number = format!("{n:0width$}");
        let mut p = self
            .pattern
            .replace(&"#".repeat(width), &number)
            .replace('*', name);
        if let Some(t) = txn {
            ensure!(valid_txn(t), "invalid transaction suffix");
            p.push('_');
            p.push_str(t)
        }
        l.leaf(&p)?;
        Ok(p)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenListFormat {
    pub prefix: String,
    pub suffix: String,
    pub large_only: bool,
}
impl Default for OpenListFormat {
    fn default() -> Self {
        Self {
            prefix: "[openlist_chunk]".into(),
            suffix: String::new(),
            large_only: true,
        }
    }
}
impl OpenListFormat {
    fn check(&self, l: Limits) -> Result<()> {
        ensure!(
            !self.prefix.is_empty() && self.prefix.len() <= 128 && self.suffix.len() <= 64,
            "invalid OpenList prefix/suffix"
        );
        l.leaf(&format!("{}file", self.prefix))?;
        l.leaf(&format!("0{}", self.suffix))?;
        Ok(())
    }
    fn folder(&self, name: &str, l: Limits) -> Result<String> {
        self.check(l)?;
        let f = format!("{}{name}", self.prefix);
        l.leaf(&f)?;
        Ok(f)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extent {
    Plain,
    DeclaredMetadata,
    TrustedExpectedSize,
    InferredOnly,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub path: String,
    pub offset: u64,
    pub size: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marker {
    pub path: String,
    pub bytes: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkRange {
    pub path: String,
    pub offset_in_part: u64,
    pub size: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub path: String,
    pub size: u64,
    pub is_file: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    parts: Vec<Part>,
    markers: Vec<Marker>,
    total: u64,
    hashes: WireHashes,
    declared_blake3: Option<[u8; 32]>,
    extent: Extent,
}
impl Plan {
    /// Requalify an already prepared plan under the current caller's limits.
    /// A plain object is not a chunk, so its single part need not fit the
    /// chunk-part cap; the logical object cap still applies.
    #[doc(hidden)] pub fn validate_under(&self, l: Limits) -> Result<()> {
        ensure!(
            l.max_part_bytes > 0
                && l.max_part_bytes <= i64::MAX as u64
                && l.max_parts > 0
                && u64::from(l.max_parts) <= MAX_PARTS
                && (1..=4096).contains(&l.max_name_bytes),
            "current chunk limits"
        );
        ensure!(
            self.total <= l.max_object_bytes
                && self.total <= i64::MAX as u64
                && !self.parts.is_empty()
                && self.parts.len() <= l.max_parts as usize,
            "current object/part count limit"
        );
        if self.extent == Extent::Plain {
            ensure!(
                self.parts.len() == 1 && self.markers.is_empty(),
                "invalid plain plan"
            )
        }
        let mut offset = 0u64;
        let mut path_bytes = 0usize;
        for p in &self.parts {
            ensure!(
                p.offset == offset && (self.extent == Extent::Plain || p.size <= l.max_part_bytes),
                "current chunk extent/size bound"
            );
            offset = offset
                .checked_add(p.size)
                .context("current chunk extent overflow")?;
            path_bytes = path_bytes
                .checked_add(p.path.len())
                .context("current chunk path overflow")?;
            let mut n = 0;
            for leaf in p.path.split('/') {
                l.leaf(leaf)?;
                n += 1;
            }
            ensure!((1..=2).contains(&n), "current chunk path depth");
        }
        for m in &self.markers {
            path_bytes = path_bytes
                .checked_add(m.path.len())
                .context("current marker path overflow")?;
            let mut n = 0;
            for leaf in m.path.split('/') {
                l.leaf(leaf)?;
                n += 1;
            }
            ensure!((1..=2).contains(&n), "current marker path depth");
        }
        ensure!(
            offset == self.total && path_bytes <= MAX_PLAN_PATH_BYTES,
            "current chunk plan bound"
        );
        Ok(())
    }
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }
    pub fn markers(&self) -> &[Marker] {
        &self.markers
    }
    pub fn total(&self) -> u64 {
        self.total
    }
    pub fn extent(&self) -> Extent {
        self.extent
    }
    pub fn hashes(&self) -> &WireHashes {
        &self.hashes
    }
    /// A marker declaration is not an independent trusted digest.
    #[doc(hidden)] pub fn declared_blake3(&self) -> Option<[u8; 32]> {
        self.declared_blake3
    }
    /// Map a previously qualified logical wire range to exact component ranges.
    /// This is a read plan only: provenance/verified bytes remain caller checks.
    pub fn range(&self, offset: u64, len: u64) -> Result<Vec<ChunkRange>> {
        let end = offset.checked_add(len).context("range overflow")?;
        ensure!(end <= self.total, "range outside wire object");
        let mut out = Vec::new();
        if len == 0 {
            return Ok(out);
        }
        for p in &self.parts {
            let pe = p
                .offset
                .checked_add(p.size)
                .context("part range overflow")?;
            let start = offset.max(p.offset);
            let stop = end.min(pe);
            if start < stop {
                out.push(ChunkRange {
                    path: p.path.clone(),
                    offset_in_part: start - p.offset,
                    size: stop - start,
                });
            }
        }
        ensure!(
            out.iter()
                .try_fold(0u64, |n, x| n.checked_add(x.size))
                .context("range total overflow")?
                == len,
            "incomplete range plan"
        );
        Ok(out)
    }
    /// Exact expected member census, not a directory-wide scan. Caller must supply
    /// all members belonging to this candidate group plus its competing shadows.
    pub fn verify_members(&self, members: &[Member]) -> Result<()> {
        let mut expected = BTreeMap::new();
        for p in &self.parts {
            ensure!(
                expected.insert(p.path.as_str(), p.size).is_none(),
                "duplicate component"
            )
        }
        for m in &self.markers {
            ensure!(
                expected
                    .insert(m.path.as_str(), m.bytes.len() as u64)
                    .is_none(),
                "duplicate marker"
            )
        }
        ensure!(
            members.len() == expected.len(),
            "incomplete or ambiguous component census"
        );
        let mut seen = BTreeSet::new();
        for m in members {
            ensure!(
                m.is_file
                    && seen.insert(m.path.as_str())
                    && expected.get(m.path.as_str()) == Some(&m.size),
                "wrong component identity/size"
            )
        }
        Ok(())
    }
    /// Private verification only. Always require the pinned BLAKE3 in addition
    /// to every advertised digest.
    #[cfg(any(windows, test))]
    #[doc(hidden)] pub fn verify_into<R: Read, W: Write, F: FnMut(&str) -> Result<R>>(
        &self,
        open: F,
        sink: &mut W,
        expected_blake3: [u8; 32],
    ) -> Result<[u8; 32]> {
        let verified = self.reassemble(open, sink, Some(expected_blake3))?;
        Ok(verified.blake3)
    }

    /// Read only exact listed paths into a PRIVATE staging sink. No publication
    /// or delete authority: a failure can leave partial bytes in this sink.
    /// Returned BLAKE3 is authoritative only with an independently pinned value.
    /// Compatibility checksums are computed only when declared by the plan.
    pub fn reassemble<R: Read, W: Write, F: FnMut(&str) -> Result<R>>(
        &self,
        mut open: F,
        sink: &mut W,
        expected_blake3: Option<[u8; 32]>,
    ) -> Result<Reassembled> {
        let mut wire = WireHashers::declared(&self.hashes);
        for m in &self.markers {
            let mut r = open(&m.path)?;
            let mut b = vec![0; m.bytes.len()];
            r.read_exact(&mut b)?;
            let mut extra = [0; 1];
            ensure!(
                b == m.bytes && r.read(&mut extra)? == 0,
                "marker bytes changed"
            );
        }
        let mut blake = blake3::Hasher::new();
        let mut buf = [0u8; READ_BUFFER];
        let mut total = 0u64;
        for p in &self.parts {
            ensure!(p.offset == total, "noncontiguous chunk plan");
            let mut r = open(&p.path)?;
            let mut remaining = p.size;
            while remaining > 0 {
                let cap = remaining.min(buf.len() as u64) as usize;
                let n = r.read(&mut buf[..cap])?;
                ensure!(n > 0, "short chunk");
                sink.write_all(&buf[..n])?;
                blake.update(&buf[..n]);
                wire.update(&buf[..n]);
                remaining -= n as u64;
                total = total.checked_add(n as u64).context("reassembly overflow")?;
            }
            let mut extra = [0; 1];
            ensure!(r.read(&mut extra)? == 0, "oversized chunk");
        }
        let digest = *blake.finalize().as_bytes();
        let actual = wire.finish();
        ensure!(
            total == self.total
                && self.hashes.matches(&actual)
                && self.declared_blake3().is_none_or(|d| d == digest)
                && expected_blake3.is_none_or(|d| d == digest),
            "reassembled wire digest/size mismatch"
        );
        sink.flush()?;
        Ok(Reassembled {
            bytes: total,
            blake3: digest,
            hashes: actual,
            extent: self.extent,
            declared_hash_verified: self.declared_blake3.is_some() || self.hashes.any(),
            trusted_digest_verified: expected_blake3.is_some(),
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reassembled {
    pub bytes: u64,
    pub blake3: [u8; 32],
    pub hashes: WireHashes,
    pub extent: Extent,
    pub declared_hash_verified: bool,
    pub trusted_digest_verified: bool,
}
fn plain(name: &str, total: u64, hashes: WireHashes, l: Limits) -> Result<Plan> {
    l.leaf(name)?;
    ensure!(
        total <= l.max_object_bytes && total <= i64::MAX as u64,
        "object limit"
    );
    hashes.check()?;
    Ok(Plan {
        parts: vec![Part {
            path: name.into(),
            offset: 0,
            size: total,
        }],
        markers: vec![],
        total,
        hashes,
        declared_blake3: None,
        extent: Extent::Plain,
    })
}
fn parts(
    total: u64,
    part: u64,
    l: Limits,
    mut name: impl FnMut(u64) -> Result<String>,
) -> Result<Vec<Part>> {
    let n = l.check(part, total)?;
    let mut result = Vec::with_capacity(n as usize);
    let mut seen = BTreeSet::new();
    let mut off = 0;
    let mut path_bytes = 0usize;
    for i in 0..n {
        let path = name(i)?;
        path_bytes = path_bytes
            .checked_add(path.len())
            .context("chunk path plan overflow")?;
        ensure!(path_bytes <= MAX_PLAN_PATH_BYTES, "chunk path plan bound");
        ensure!(seen.insert(path.to_lowercase()), "case/shadow collision");
        let size = (total - off).min(part);
        result.push(Part {
            path,
            offset: off,
            size,
        });
        off += size;
    }
    ensure!(off == total, "chunk extent");
    Ok(result)
}
/// Rclone default rename metadata v1; optional explicit v2 txn layout is
/// supported as a format plan, not proof of atomic remote publication.
/// If metadata is disabled, caller cannot infer missing last chunk.
pub fn plan_rclone(
    name: &str,
    total: u64,
    part: u64,
    format: &RcloneFormat,
    with_meta: bool,
    force_small: bool,
    txn: Option<&str>,
    hashes: WireHashes,
    l: Limits,
) -> Result<Plan> {
    l.leaf(name)?;
    format.check(l)?;
    ensure!(
        !format.reserved_base(name, l)?,
        "rclone logical leaf overlaps chunk namespace"
    );
    hashes.check()?;
    l.check(part, total)?;
    ensure!(
        hashes.sha256.is_none()
            && (!hashes.any() || with_meta)
            && (txn.is_none() || with_meta)
            && txn.is_none_or(valid_txn),
        "rclone metadata/hash combination"
    );
    if total <= part && !force_small {
        return plain(name, total, hashes, l);
    }
    ensure!(
        with_meta || !force_small,
        "no-metadata forced small wrapper unsupported"
    );
    let ps = parts(total, part, l, |i| format.part_name(name, i, txn, l))?;
    ensure!(
        !ps.iter().any(|p| p.path.eq_ignore_ascii_case(name)),
        "rclone metadata shadow"
    );
    let mut m = vec![];
    if with_meta {
        let meta = RcloneMetadata {
            ver: if txn.is_some() { 2 } else { 1 },
            size: total,
            nchunks: ps.len() as u32,
            blake3: None,
            md5: hashes.md5.clone(),
            sha1: hashes.sha1.clone(),
            txn: txn.map(str::to_owned),
        };
        m.push(Marker {
            path: name.into(),
            bytes: meta.encode()?,
        });
    }
    Ok(Plan {
        parts: ps,
        markers: m,
        total,
        hashes,
        declared_blake3: None,
        extent: if with_meta {
            Extent::DeclaredMetadata
        } else {
            Extent::InferredOnly
        },
    })
}
/// Decode exact metadata bytes rather than regenerating them from JSON; foreign
/// encoders need not use the same whitespace or field ordering.
pub fn read_rclone(
    name: &str,
    part: u64,
    format: &RcloneFormat,
    metadata: &[u8],
    members: &[Member],
    l: Limits,
) -> Result<Plan> {
    let m = RcloneMetadata::parse(metadata)?;
    ensure!(
        l.check(part, m.size)? == u64::from(m.nchunks),
        "rclone part count differs"
    );
    let mut p = plan_rclone(
        name,
        m.size,
        part,
        format,
        true,
        true,
        m.txn.as_deref(),
        m.hashes(),
        l,
    )?;
    p.declared_blake3 = m.blake3.as_deref().map(blake3::Hash::from_hex)
        .transpose()?.map(|h| *h.as_bytes());
    p.markers[0].bytes = metadata.to_vec();
    p.verify_members(members)?;
    Ok(p)
}
/// Plain-file handling is explicit; never fall back from a malformed group to
/// a plain object (that could turn uncertainty into a false sync deletion).
pub fn read_plain(
    name: &str,
    size: u64,
    hashes: WireHashes,
    member: &Member,
    l: Limits,
) -> Result<Plan> {
    let p = plain(name, size, hashes, l)?;
    p.verify_members(std::slice::from_ref(member))?;
    Ok(p)
}
/// Legacy rclone meta_format=none, no active txn suffix. The inventory can
/// establish a contiguous prefix but cannot detect an absent last chunk unless
/// an independent expected extent is supplied. No deletion authority.
pub fn read_rclone_no_metadata(
    name: &str,
    part: u64,
    format: &RcloneFormat,
    members: &[Member],
    expected_size: Option<u64>,
    l: Limits,
) -> Result<Plan> {
    l.leaf(name)?;
    format.check(l)?;
    ensure!(
        !format.reserved_base(name, l)?,
        "rclone logical leaf overlaps chunk namespace"
    );
    l.check(part, 0)?;
    ensure!(
        !members.is_empty() && members.len() <= l.max_parts as usize,
        "rclone component count"
    );
    let mut map = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut path_bytes = 0usize;
    for m in members {
        l.leaf(&m.path)?;
        path_bytes = path_bytes
            .checked_add(m.path.len())
            .context("observed path bytes overflow")?;
        ensure!(
            path_bytes <= MAX_PLAN_PATH_BYTES,
            "observed path bytes bound"
        );
        ensure!(
            m.is_file
                && seen.insert(m.path.to_lowercase())
                && map.insert(m.path.as_str(), m.size).is_none(),
            "duplicate/nonfile member"
        )
    }
    let mut total = 0u64;
    for i in 0..members.len() {
        let path = format.part_name(name, i as u64, None, l)?;
        let size = *map.get(path.as_str()).context("missing rclone chunk")?;
        ensure!(
            size <= part
                && (i + 1 == members.len() || size == part)
                && (members.len() == 1 || size > 0),
            "invalid rclone part size"
        );
        total = total.checked_add(size).context("rclone size overflow")?;
    }
    ensure!(
        expected_size.is_none_or(|n| n == total) && l.check(part, total)? == members.len() as u64,
        "rclone extent differs"
    );
    let ps = parts(total, part, l, |i| format.part_name(name, i, None, l))?;
    let p = Plan {
        parts: ps,
        markers: vec![],
        total,
        hashes: WireHashes::default(),
        declared_blake3: None,
        extent: if expected_size.is_some() {
            Extent::TrustedExpectedSize
        } else {
            Extent::InferredOnly
        },
    };
    p.verify_members(members)?;
    Ok(p)
}
pub fn plan_openlist(
    name: &str,
    total: u64,
    part: u64,
    format: &OpenListFormat,
    hashes: WireHashes,
    l: Limits,
) -> Result<Plan> {
    l.leaf(name)?;
    format.check(l)?;
    hashes.check()?;
    l.check(part, total)?;
    if format.large_only && total <= part {
        return plain(name, total, hashes, l);
    }
    let folder = format.folder(name, l)?;
    let ps = parts(total, part, l, |i| {
        let leaf = format!("{i}{}", format.suffix);
        l.leaf(&leaf)?;
        Ok(format!("{folder}/{leaf}"))
    })?;
    let mut markers = vec![];
    for (kind, hash) in [
        ("md5", &hashes.md5),
        ("sha1", &hashes.sha1),
        ("sha256", &hashes.sha256),
    ] {
        if let Some(h) = hash {
            let leaf = format!("hash_{kind}_{}{}", h.to_ascii_lowercase(), format.suffix);
            l.leaf(&leaf)?;
            markers.push(Marker {
                path: format!("{folder}/{leaf}"),
                bytes: vec![0],
            })
        }
    }
    Ok(Plan {
        parts: ps,
        markers,
        total,
        hashes,
        declared_blake3: None,
        extent: Extent::TrustedExpectedSize,
    })
}
/// OpenList lacks a count/total manifest. An inferred last chunk is not proof
/// that a tail is present; caller may provide independent expected wire size.
/// Unknown/duplicate members are rejected rather than ignored.
pub fn read_openlist(
    name: &str,
    part: u64,
    format: &OpenListFormat,
    members: &[Member],
    expected_size: Option<u64>,
    l: Limits,
) -> Result<Plan> {
    l.leaf(name)?;
    let folder = format.folder(name, l)?;
    l.check(part, 0)?;
    ensure!(
        members.len() <= l.max_parts as usize + 3,
        "OpenList member count"
    );
    let mut sizes = BTreeMap::new();
    let mut hashes = WireHashes::default();
    let mut markers = vec![];
    let mut seen = BTreeSet::new();
    let mut path_bytes = 0usize;
    for m in members {
        ensure!(
            m.path.len() <= folder.len() + 1 + l.max_name_bytes,
            "OpenList member path bound"
        );
        path_bytes = path_bytes
            .checked_add(m.path.len())
            .context("observed path bytes overflow")?;
        ensure!(
            path_bytes <= MAX_PLAN_PATH_BYTES,
            "observed path bytes bound"
        );
        ensure!(
            m.is_file && seen.insert(m.path.to_lowercase()),
            "ambiguous OpenList member"
        );
        let leaf = m
            .path
            .strip_prefix(&format!("{folder}/"))
            .context("wrong OpenList folder")?;
        l.leaf(leaf)?;
        let base = leaf
            .strip_suffix(&format.suffix)
            .context("wrong OpenList suffix")?;
        if let Some(h) = base.strip_prefix("hash_") {
            let (kind, value) = h.split_once('_').context("hash marker syntax")?;
            let field = match kind {
                "md5" => &mut hashes.md5,
                "sha1" => &mut hashes.sha1,
                "sha256" => &mut hashes.sha256,
                _ => bail!("unsupported hash marker"),
            };
            ensure!(field.is_none() && m.size == 1, "duplicate/bad hash marker");
            *field = Some(value.into());
            markers.push(Marker {
                path: m.path.clone(),
                bytes: vec![0],
            });
        } else {
            ensure!(
                !base.is_empty() && base.bytes().all(|b| b.is_ascii_digit()),
                "bad chunk index"
            );
            let i: u64 = base.parse()?;
            ensure!(
                i < u64::from(l.max_parts)
                    && i.to_string() == base
                    && sizes.insert(i, m.size).is_none(),
                "noncanonical/duplicate chunk index"
            );
        }
    }
    hashes.check()?;
    ensure!(!sizes.is_empty(), "missing chunk zero");
    let mut total = 0u64;
    for (i, (&idx, &len)) in sizes.iter().enumerate() {
        ensure!(
            idx == i as u64
                && len <= part
                && (i + 1 == sizes.len() || len == part)
                && (sizes.len() == 1 || len > 0),
            "missing/invalid OpenList part"
        );
        total = total.checked_add(len).context("OpenList size overflow")?;
    }
    ensure!(
        expected_size.is_none_or(|s| s == total) && l.check(part, total)? == sizes.len() as u64,
        "OpenList extent differs"
    );
    let mut cfg = format.clone();
    cfg.large_only = false;
    let mut p = plan_openlist(name, total, part, &cfg, hashes, l)?;
    p.markers = markers;
    p.extent = if expected_size.is_some() {
        Extent::TrustedExpectedSize
    } else {
        Extent::InferredOnly
    };
    p.verify_members(members)?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    fn limits() -> Limits {
        Limits {
            max_object_bytes: 16 * 1024 * 1024,
            max_part_bytes: 1024 * 1024,
            max_parts: 65_536,
            max_name_bytes: 255,
        }
    }
    fn members(p: &Plan) -> Vec<Member> {
        p.parts
            .iter()
            .map(|x| Member {
                path: x.path.clone(),
                size: x.size,
                is_file: true,
            })
            .chain(p.markers.iter().map(|x| Member {
                path: x.path.clone(),
                size: x.bytes.len() as u64,
                is_file: true,
            }))
            .collect()
    }
    fn files(p: &Plan, data: &[u8]) -> BTreeMap<String, Vec<u8>> {
        p.parts
            .iter()
            .map(|x| {
                (
                    x.path.clone(),
                    data[x.offset as usize..(x.offset + x.size) as usize].to_vec(),
                )
            })
            .chain(p.markers.iter().map(|x| (x.path.clone(), x.bytes.clone())))
            .collect()
    }
    fn hashes(data: &[u8]) -> WireHashes {
        WireHashes {
            md5: Some(::hex::encode(Md5::digest(data))),
            sha1: Some(::hex::encode(Sha1::digest(data))),
            sha256: None,
        }
    }
    #[test]
    fn only_advertised_wire_hashes_are_computed() {
        let bytes = b"split the stream at arbitrary offsets";
        for mask in 0..8 {
            let expected = WireHashes {
                md5: (mask & 1 != 0).then(|| ::hex::encode(Md5::digest(bytes))),
                sha1: (mask & 2 != 0).then(|| ::hex::encode(Sha1::digest(bytes))),
                sha256: (mask & 4 != 0).then(|| ::hex::encode(Sha256::digest(bytes))),
            };
            let mut wire = WireHashers::declared(&expected);
            assert_eq!(wire.md5.is_some(), mask & 1 != 0);
            assert_eq!(wire.sha1.is_some(), mask & 2 != 0);
            assert_eq!(wire.sha256.is_some(), mask & 4 != 0);
            for part in bytes.chunks(3) {
                wire.update(part);
            }
            assert_eq!(wire.finish(), expected);
        }
    }

    #[test]
    fn declared_blake3_is_checked_without_granting_trust_or_extra_hashes() -> Result<()> {
        let bytes = [42u8; 145];
        let format = RcloneFormat::default();
        let mut basis = plan_rclone(
            "file", 145, 64, &format, true, false, None, WireHashes::default(), limits(),
        )?;
        let digest = blake3::hash(&bytes);
        let mut meta = RcloneMetadata::parse(&basis.markers[0].bytes)?;
        meta.blake3 = Some(digest.to_hex().to_string());
        basis.markers[0].bytes = meta.encode()?;
        let plan = read_rclone(
            "file", 64, &format, &basis.markers[0].bytes, &members(&basis), limits(),
        )?;
        assert_eq!(plan.declared_blake3(), Some(*digest.as_bytes()));
        let mut stored = files(&plan, &bytes);
        let open = |path: &str| Ok(Cursor::new(stored[path].clone()));
        let verified = plan.reassemble(open, &mut Vec::new(), None)?;
        assert!(verified.declared_hash_verified);
        assert!(!verified.trusted_digest_verified);
        assert_eq!(verified.hashes, WireHashes::default());
        assert!(plan.verify_into(open, &mut Vec::new(), [0; 32]).is_err());

        // Even a separately supplied matching digest cannot override a bad marker.
        let mut changed = bytes;
        changed[0] ^= 1;
        stored.get_mut(&plan.parts[0].path).unwrap()[0] ^= 1;
        let open = |path: &str| Ok(Cursor::new(stored[path].clone()));
        assert!(plan.reassemble(open, &mut Vec::new(), None).is_err());
        assert!(plan.verify_into(open, &mut Vec::new(), *blake3::hash(&changed).as_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn rclone_boundaries_and_actual_reassembly() {
        let f = RcloneFormat::default();
        for n in [0, 1, 63, 64, 65, 128, 145] {
            let data: Vec<_> = (0..n).map(|i| (i % 251) as u8).collect();
            let p = plan_rclone(
                "test.bin",
                n as u64,
                64,
                &f,
                true,
                false,
                None,
                hashes(&data),
                limits(),
            )
            .unwrap();
            if n <= 64 {
                assert_eq!(p.extent(), Extent::Plain);
                assert_eq!(p.parts()[0].path, "test.bin")
            } else {
                assert_eq!(p.parts()[0].path, "test.bin.rclone_chunk.001");
                let parsed = read_rclone(
                    "test.bin",
                    64,
                    &f,
                    &p.markers()[0].bytes,
                    &members(&p),
                    limits(),
                )
                .unwrap();
                assert_eq!(parsed, p)
            }
            let stored = files(&p, &data);
            let mut got = vec![];
            let verified = p
                .reassemble(
                    |path| Ok(Cursor::new(stored.get(path).context("missing")?.clone())),
                    &mut got,
                    Some(*blake3::hash(&data).as_bytes()),
                )
                .unwrap();
            assert_eq!(got, data);
            assert!(verified.trusted_digest_verified && verified.declared_hash_verified);
            assert_eq!(verified.hashes, hashes(&data));
            let open = |path: &str| Ok(Cursor::new(stored.get(path).context("missing")?.clone()));
            let mut out = Vec::new();
            assert_eq!(p.verify_into(open, &mut out, verified.blake3).unwrap(), verified.blake3);
            assert_eq!(out, data);
            assert!(p.verify_into(open, &mut Vec::new(), [0; 32]).is_err());
            let mut wrong = p.clone();
            wrong.hashes.md5 = Some("0".repeat(32));
            assert!(wrong.verify_into(open, &mut Vec::new(), verified.blake3).is_err());
        }
    }
    #[test]
    fn rclone_metadata_versions_bounds_and_shadows() {
        assert!(RcloneFormat {
            pattern: "big_*-##.part".into(),
            start_from: 0
        }
        .check(limits())
        .is_err());
        assert!(plan_rclone(
            "file.rclone_chunk.001",
            1,
            64,
            &RcloneFormat::default(),
            true,
            false,
            None,
            WireHashes::default(),
            limits()
        )
        .is_err());
        assert!(plan_rclone(
            "file.rclone_chunk.001_abc123",
            1,
            64,
            &RcloneFormat::default(),
            true,
            false,
            None,
            WireHashes::default(),
            limits()
        )
        .is_err());
        let f = RcloneFormat {
            pattern: "*-##.part".into(),
            start_from: 0,
        };
        let data = b"{\"ver\":1,\"size\":1,\"nchunks\":1}";
        assert!(rclone_small_needs_wrapper(data));
        let p = plan_rclone(
            "name",
            data.len() as u64,
            64,
            &f,
            true,
            true,
            Some("abc123"),
            hashes(data),
            limits(),
        )
        .unwrap();
        assert_eq!(p.parts()[0].path, "name-00.part_abc123");
        assert_eq!(RcloneMetadata::parse(&p.markers()[0].bytes).unwrap().ver, 2);
        let mut m = members(&p);
        m[0].size += 1;
        assert!(read_rclone("name", 64, &f, &p.markers()[0].bytes, &m, limits()).is_err());
        for b in [
            br#"{"ver":1,"size":1,"nchunks":1,"blake3":null}"#.as_slice(),
            br#"{"ver":1,"size":1,"nchunks":1,"blake3":"bad"}"#,
            b"{\"ver\":3,\"size\":1,\"nchunks\":1}".as_slice(),
            b"{\"ver\":1,\"size\":1,\"nchunks\":1,\"txn\":\"abcd\"}",
            b"{\"ver\":2,\"size\":1,\"nchunks\":1}",
            b"{\"ver\":1,\"size\":1,\"nchunks\":0}",
            b"{\"ver\":1,\"ver\":1,\"size\":1,\"nchunks\":1}",
        ] {
            assert!(RcloneMetadata::parse(b).is_err())
        }
        assert!(plan_rclone(
            "../bad",
            65,
            64,
            &f,
            true,
            false,
            None,
            WireHashes::default(),
            limits()
        )
        .is_err());
        assert!(RcloneMetadata::parse(&vec![b' '; 1024]).is_err());
        let long = plan_rclone(
            "x",
            1001,
            1,
            &RcloneFormat::default(),
            true,
            false,
            None,
            WireHashes::default(),
            limits(),
        )
        .unwrap();
        assert_eq!(long.parts()[1000].path, "x.rclone_chunk.1001");
    }
    #[test]
    fn openlist_exact_layout_empty_tail_and_integrity() {
        let f = OpenListFormat {
            suffix: ".jpg".into(),
            large_only: false,
            ..Default::default()
        };
        let data: Vec<_> = (0..145).map(|i| i as u8).collect();
        let p = plan_openlist("a.bin", 145, 64, &f, hashes(&data), limits()).unwrap();
        assert_eq!(p.parts()[0].path, "[openlist_chunk]a.bin/0.jpg");
        assert_eq!(p.parts()[2].size, 17);
        let m = members(&p);
        assert_eq!(
            read_openlist("a.bin", 64, &f, &m, None, limits())
                .unwrap()
                .extent(),
            Extent::InferredOnly
        );
        let read = read_openlist("a.bin", 64, &f, &m, Some(145), limits()).unwrap();
        let stored = files(&p, &data);
        let mut out = vec![];
        assert!(
            read.reassemble(
                |path| Ok(Cursor::new(stored.get(path).context("missing")?.clone())),
                &mut out,
                Some(*blake3::hash(&data).as_bytes())
            )
            .unwrap()
            .trusted_digest_verified
        );
        assert_eq!(out, data);
        let mut missing = m.clone();
        missing.remove(1);
        assert!(read_openlist("a.bin", 64, &f, &missing, Some(145), limits()).is_err());
        let mut tail = m.clone();
        tail.remove(2);
        assert!(read_openlist("a.bin", 64, &f, &tail, Some(145), limits()).is_err());
        let mut shadow = m.clone();
        shadow.push(Member {
            path: "[openlist_chunk]a.bin/00.jpg".into(),
            size: 64,
            is_file: true,
        });
        assert!(read_openlist("a.bin", 64, &f, &shadow, None, limits()).is_err());
        let zero = plan_openlist("empty", 0, 64, &f, WireHashes::default(), limits()).unwrap();
        assert_eq!(zero.parts()[0].size, 0);
        assert!(read_openlist("empty", 64, &f, &members(&zero), Some(0), limits()).is_ok());
        let mut bad = stored.clone();
        bad.get_mut(&p.parts()[1].path).unwrap()[0] ^= 1;
        assert!(read
            .reassemble(
                |path| Ok(Cursor::new(bad.get(path).context("missing")?.clone())),
                &mut vec![],
                None
            )
            .is_err());
    }
    #[test]
    fn legacy_no_meta_range_and_plain_admission() {
        let f = RcloneFormat::default();
        let p = plan_rclone(
            "x",
            129,
            64,
            &f,
            false,
            false,
            None,
            WireHashes::default(),
            limits(),
        )
        .unwrap();
        let mut m = members(&p);
        let read = read_rclone_no_metadata("x", 64, &f, &m, Some(129), limits()).unwrap();
        assert_eq!(read.extent(), Extent::TrustedExpectedSize);
        let range = read.range(62, 5).unwrap();
        assert_eq!(
            (
                range[0].offset_in_part,
                range[0].size,
                range[1].offset_in_part,
                range[1].size
            ),
            (62, 2, 0, 3)
        );
        assert!(read.range(129, 1).is_err());
        assert!(read.range(u64::MAX, 2).is_err());
        m.pop();
        assert_eq!(
            read_rclone_no_metadata("x", 64, &f, &m, None, limits())
                .unwrap()
                .extent(),
            Extent::InferredOnly
        );
        assert!(read_rclone_no_metadata("x", 64, &f, &m, Some(129), limits()).is_err());
        let p = plan_openlist(
            "small",
            64,
            64,
            &OpenListFormat::default(),
            WireHashes::default(),
            limits(),
        )
        .unwrap();
        assert_eq!(p.extent(), Extent::Plain);
        assert!(read_plain(
            "small",
            64,
            WireHashes::default(),
            &members(&p)[0],
            limits()
        )
        .is_ok());
    }
    #[test]
    fn short_oversize_chunk_and_plan_bounds_hold() {
        let mut wide = limits();
        wide.max_name_bytes = 4096;
        assert!(wide.leaf(&"a".repeat(4097)).is_err());
        assert!(wide.leaf(&"界".repeat(256)).is_err());
        for bad in ["CON", "nul.txt", "LPT1.bin", "COM¹.txt", "x.", "../name"] {
            assert!(plan_rclone(
                bad,
                129,
                64,
                &RcloneFormat::default(),
                true,
                false,
                None,
                WireHashes::default(),
                limits()
            )
            .is_err());
        }
        let data = vec![7; 129];
        let p = plan_rclone(
            "x",
            129,
            64,
            &RcloneFormat::default(),
            true,
            false,
            None,
            hashes(&data),
            limits(),
        )
        .unwrap();
        let mut s = files(&p, &data);
        s.get_mut(&p.parts()[0].path).unwrap().pop();
        assert!(p
            .reassemble(
                |path| Ok(Cursor::new(s.get(path).context("missing")?.clone())),
                &mut vec![],
                None
            )
            .is_err());
        let mut s = files(&p, &data);
        s.get_mut(&p.parts()[0].path).unwrap().push(0);
        assert!(p
            .reassemble(
                |path| Ok(Cursor::new(s.get(path).context("missing")?.clone())),
                &mut vec![],
                None
            )
            .is_err());
        let mut l = limits();
        l.max_parts = 2;
        assert!(plan_rclone(
            "x",
            129,
            64,
            &RcloneFormat::default(),
            true,
            false,
            None,
            WireHashes::default(),
            l
        )
        .is_err());
    }
}

/// Optional external checksum interoperability, never the authoritative BLAKE3.
 #[derive(Clone,Copy,Debug,Default,Serialize,Deserialize,PartialEq,Eq)]
 pub enum ExternalHashCompatibility{
   #[default] #[serde(rename="off")] Off,
   #[serde(rename="rclone_md5_open_list_sha256")] RcloneMd5OpenListSha256,
   #[serde(rename="rclone_sha1_open_list_sha256")] RcloneSha1OpenListSha256,
 }
 impl ExternalHashCompatibility{pub fn is_off(&self)->bool{*self==Self::Off}}
