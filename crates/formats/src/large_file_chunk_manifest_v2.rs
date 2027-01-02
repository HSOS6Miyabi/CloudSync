//! Additive sealed V2 split-component format for future Managed use.
//! No existing V1 record/codec is modified, no catalog/store/activation path
//! calls this module. Structural validation is not a current grant, actual
//! immutable readback, logical decode, or proof of external namespace atomicity.
use cloudsync_base::{allow_roots::Binding,large_file_chunk as chunk,logical_object::{recorded_content_key_version_valid, Layout, ObjectRef, PlainNaming, Record},model::valid_path};
use crate::repository_key_codec::{pack_binding, PublicParameters};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io::Write};
use wps365_sdk::transform::{self, RcloneCrypt};

pub const MANIFEST_V2_MAX: usize = 48 * 1024;
pub const SEALED_V2_MAX: usize = MANIFEST_V2_MAX + 1024;
const MEMBERS_MAX: usize = 128;
const CURRENT_LOGICAL_MAX: u64 = 1024 * 1024 * 1024;
const CURRENT_WIRE_MAX: u64 = CURRENT_LOGICAL_MAX + 64 * 1024 * 1024;
const SIDECAR_MAX: u64 = 256 * 1024 + 1024;
const PHYSICAL_MAX: u64 = CURRENT_WIRE_MAX + SIDECAR_MAX + 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestLimitsV2 {
    pub max_logical: u64,
    pub max_wire_object: u64,
    pub max_part: u64,
    pub max_members: usize,
    pub max_physical_bytes: u64,
    pub max_name_bytes: usize,
}
impl ManifestLimitsV2 {
    pub fn current() -> Self {
        Self {
            max_logical: CURRENT_LOGICAL_MAX,
            max_wire_object: CURRENT_WIRE_MAX,
            max_part: CURRENT_WIRE_MAX,
            max_members: MEMBERS_MAX,
            max_physical_bytes: PHYSICAL_MAX,
            max_name_bytes: 255,
        }
    }
    pub(crate) fn checked(self) -> Result<Self> {
        ensure!(
            self.max_logical <= CURRENT_LOGICAL_MAX
                && self.max_wire_object > 0
                && self.max_wire_object <= CURRENT_WIRE_MAX
                && self.max_part > 0
                && self.max_part <= self.max_wire_object
                && (1..=MEMBERS_MAX).contains(&self.max_members)
                && self.max_physical_bytes > 0
                && self.max_physical_bytes <= PHYSICAL_MAX
                && (1..=4096).contains(&self.max_name_bytes),
            "split manifest limits"
        );
        Ok(self)
    }
    fn chunk(self) -> chunk::Limits {
        chunk::Limits {
            max_object_bytes: self.max_wire_object,
            max_part_bytes: self.max_part,
            max_parts: self.max_members as u32,
            max_name_bytes: self.max_name_bytes,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestContextV2 {
    pub binding: Binding,
    pub repo_id: String,
    pub logical_id: String,
    pub proposal_id: String,
    pub logical_path: String,
    /// Proposal's expected catalog generation, not evidence of its current head.
    pub expected_catalog_generation: u64,
    pub object_generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireRoleV2 {
    Data,
    Sidecar,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireRecipeV2 {
    Plain,
    RcloneSimpleJson {
        part_bytes: u64,
        pattern: String,
        start_from: u8,
        txn: Option<String>,
        small_wrapper: bool,
        hashes: chunk::WireHashes,
    },
    OpenListFolder {
        part_bytes: u64,
        prefix: String,
        suffix: String,
        large_only: bool,
        hashes: chunk::WireHashes,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPartV2 {
    pub path: String,
    pub offset: u64,
    pub bytes: u64,
    /// Content-addressed BLAKE3 of this immutable physical member.
    pub id: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkerRefV2 {
    pub path: String,
    pub bytes: u64,
    pub id: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGroupV2 {
    pub role: WireRoleV2,
    /// Independent complete original post-transform wire digest and extent.
    /// Must exactly equal the embedded V1 recipe's role-specific ObjectRef.
    pub original: ObjectRef,
    pub recipe: WireRecipeV2,
    pub parts: Vec<DataPartV2>,
    pub markers: Vec<MarkerRefV2>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkManifestV2 {
    pub version: u32,
    pub seal_key_version: u32,
    pub context: ManifestContextV2,
    /// Unchanged V1 transform description and original logical identity.
    /// V2 wraps it; existing readers never consume this V2 envelope.
    pub base: Record,
    /// Canonical order: Data, then Sidecar iff present.
    pub groups: Vec<WireGroupV2>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StructuralLayoutV2 {
    pub data_nonempty_parts: usize,
    pub sidecar_nonempty_parts: usize,
    pub physical_members: usize,
    pub physical_bytes: u64,
}
impl StructuralLayoutV2 {
    /// Structural only. A one-part wrapper is not split. Never use this
    /// result as a committed layout receipt or Explorer glyph authority.
    pub fn data_split_candidate(self) -> bool {
        self.data_nonempty_parts >= 2
    }
    pub fn any_wire_split_candidate(self) -> bool {
        self.data_nonempty_parts >= 2 || self.sidecar_nonempty_parts >= 2
    }
}

fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hash(b: &[u8]) -> String {
    blake3::hash(b).to_hex().to_string()
}
struct Bounded(Vec<u8>, usize);
impl Write for Bounded {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.0.len().checked_add(b.len()).is_none_or(|n| n > self.1) {
            return Err(std::io::Error::other("split manifest bound"));
        }
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn encode_bounded<T: Serialize>(value: &T, cap: usize) -> Result<Vec<u8>> {
    let mut out = Bounded(Vec::new(), cap);
    serde_json::to_writer(&mut out, value)?;
    Ok(out.0)
}
fn validate_binding(b: &Binding) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BindingWire {
        backend: String,
        instance: String,
        root: String,
    }
    let encoded = encode_bounded(b, 1024)?;
    let wire: BindingWire = serde_json::from_slice(&encoded)?;
    let valid = Binding::new(&wire.backend, &wire.instance, &wire.root)
        .map_err(|_| anyhow::anyhow!("invalid split manifest binding"))?;
    ensure!(valid == *b, "split manifest binding differs");
    Ok(())
}
impl ManifestContextV2 {
    fn checked(&self) -> Result<()> {
        validate_binding(&self.binding)?;
        ensure!(
            lower_hex(&self.repo_id, 64)
                && lower_hex(&self.logical_id, 64)
                && lower_hex(&self.proposal_id, 64)
                && valid_path(&self.logical_path)
                && self.logical_path.len() <= 4096
                && self.object_generation > 0
                && self.expected_catalog_generation.checked_add(1).is_some(),
            "invalid split manifest context"
        );
        Ok(())
    }
}
fn wire_name(name: &str, naming: PlainNaming) -> String {
    if naming == PlainNaming::RcloneBinSuffix {
        format!("{name}.bin")
    } else {
        name.to_owned()
    }
}
fn validate_base(r: &Record, ctx: &ManifestContextV2, l: ManifestLimitsV2) -> Result<()> {
    ensure!(
        r.version == 1
            && r.binding == ctx.binding
            && r.logical_path == ctx.logical_path
            && valid_path(&r.logical_path)
            && r.logical_path.rsplit('/').next() == Some(r.logical_name.as_str())
            && r.logical_size <= l.max_logical
            && lower_hex(&r.logical_digest, 64)
            && (r.logical_size != 0 || r.logical_digest == hash(&[]))
            && (r.content_crypt || r.naming != PlainNaming::RcloneBinSuffix)
            && recorded_content_key_version_valid(r)
            && (!r.content_crypt || r.key_version.is_some()),
        "invalid split base transform record"
    );
    l.chunk().leaf(&r.logical_name)?;
    let check_wire = |o: &ObjectRef, cap: u64| -> Result<()> {
        l.chunk().leaf(&o.wire_name)?;
        ensure!(
            lower_hex(&o.id, 64) && o.size <= cap && o.size <= l.max_wire_object,
            "invalid original wire reference"
        );
        Ok(())
    };
    check_wire(&r.data, l.max_wire_object)?;
    // Unencrypted raw/single layout has no transform between the original
    // logical bytes and wire object. Both extent and digest are already
    // structurally knowable; do not defer a contradiction to later decode.
    if !r.content_crypt
        && matches!(
            r.layout,
            Layout::LegacySingle {
                mode: cloudsync_base::logical_object::StreamMode::Raw
            } | Layout::CompatibleSingle
        )
    {
        ensure!(
            r.data.size == r.logical_size && r.data.id == r.logical_digest,
            "raw logical and wire identity differ"
        );
    }
    match r.layout {
        Layout::LegacySingle { .. } => ensure!(
            r.naming == PlainNaming::LegacyOriginal
                && r.sidecar.is_none()
                && r.data.wire_name == r.logical_name,
            "legacy split descriptor mismatch"
        ),
        Layout::CompatibleSingle => ensure!(
            r.naming != PlainNaming::LegacyOriginal
                && r.sidecar.is_none()
                && r.data.wire_name == wire_name(&r.logical_name, r.naming),
            "single split descriptor mismatch"
        ),
        Layout::CompatiblePair { actual_mode } => {
            let side = r.sidecar.as_ref().context("split pair missing sidecar")?;
            check_wire(side, SIDECAR_MAX)?;
            ensure!(
                r.naming != PlainNaming::LegacyOriginal
                    && side.wire_name == wire_name(&format!("{}.json", r.logical_name), r.naming)
                    && r.data.wire_name
                        == wire_name(
                            &transform::rclone_compress_data_name(
                                &r.logical_name,
                                r.logical_size,
                                actual_mode
                            )?,
                            r.naming
                        )
                    && side.wire_name.to_lowercase() != r.data.wire_name.to_lowercase(),
                "pair split descriptor mismatch"
            );
        }
    }
    Ok(())
}
fn check_hashes(h: &chunk::WireHashes) -> Result<()> {
    ensure!(
        h.md5.as_deref().is_none_or(|s| lower_hex(s, 32))
            && h.sha1.as_deref().is_none_or(|s| lower_hex(s, 40))
            && h.sha256.as_deref().is_none_or(|s| lower_hex(s, 64)),
        "noncanonical wire hash"
    );
    Ok(())
}
impl WireGroupV2 {
    pub(crate) fn plan(&self, l: ManifestLimitsV2) -> Result<chunk::Plan> {
        let o = &self.original;
        let limits = l.chunk();
        let plan = match &self.recipe {
            WireRecipeV2::Plain => chunk::read_plain(
                &o.wire_name,
                o.size,
                chunk::WireHashes::default(),
                &chunk::Member {
                    path: o.wire_name.clone(),
                    size: o.size,
                    is_file: true,
                },
                limits,
            )?,
            WireRecipeV2::RcloneSimpleJson {
                part_bytes,
                pattern,
                start_from,
                txn,
                small_wrapper,
                hashes,
            } => {
                check_hashes(hashes)?;
                ensure!(
                    !*small_wrapper
                        || (o.size <= chunk::RCLONE_META_READ_MAX as u64 && o.size <= *part_bytes),
                    "invalid small wrapper extent"
                );
                ensure!(pattern.len() <= 128, "split pattern bound");
                let format = chunk::RcloneFormat {
                    pattern: pattern.clone(),
                    start_from: *start_from,
                };
                chunk::plan_rclone(
                    &o.wire_name,
                    o.size,
                    *part_bytes,
                    &format,
                    true,
                    *small_wrapper,
                    txn.as_deref(),
                    hashes.clone(),
                    limits,
                )?
            }
            WireRecipeV2::OpenListFolder {
                part_bytes,
                prefix,
                suffix,
                large_only,
                hashes,
            } => {
                check_hashes(hashes)?;
                ensure!(
                    prefix.len() <= 128 && suffix.len() <= 64,
                    "split OpenList spelling bound"
                );
                let format = chunk::OpenListFormat {
                    prefix: prefix.clone(),
                    suffix: suffix.clone(),
                    large_only: *large_only,
                };
                chunk::plan_openlist(
                    &o.wire_name,
                    o.size,
                    *part_bytes,
                    &format,
                    hashes.clone(),
                    limits,
                )?
            }
        };
        plan.validate_under(limits)?;
        // A configured preprocessor which passed the wire object through is
        // represented as Plain, not a fabricated split or wrapper receipt.
        ensure!(
            (plan.extent() == chunk::Extent::Plain) == matches!(&self.recipe, WireRecipeV2::Plain),
            "noncanonical passthrough recipe"
        );
        Ok(plan)
    }
    fn validate(
        &self,
        expected: &ObjectRef,
        l: ManifestLimitsV2,
        names: &mut BTreeSet<String>,
    ) -> Result<(usize, usize, u64)> {
        ensure!(
            &self.original == expected,
            "wire role original reference mismatch"
        );
        ensure!(
            self.parts
                .len()
                .checked_add(self.markers.len())
                .is_some_and(|n| n <= l.max_members),
            "wire member bound"
        );
        let plan = self.plan(l)?;
        ensure!(
            self.parts.len() == plan.parts().len() && self.markers.len() == plan.markers().len(),
            "split member count differs"
        );
        let mut total = 0u64;
        let mut nonempty = 0usize;
        let mut offer = |name: &str, bytes: u64| -> Result<()> {
            let folded = name.to_lowercase();
            ensure!(names.insert(folded), "split member case alias or duplicate");
            total = total
                .checked_add(bytes)
                .context("split physical extent overflow")?;
            Ok(())
        };
        for (part, want) in self.parts.iter().zip(plan.parts()) {
            ensure!(
                part.path == want.path
                    && part.offset == want.offset
                    && part.bytes == want.size
                    && lower_hex(&part.id, 64),
                "ordered split member differs"
            );
            offer(&part.path, part.bytes)?;
            if part.bytes > 0 {
                nonempty += 1;
            }
        }
        for (marker, want) in self.markers.iter().zip(plan.markers()) {
            ensure!(
                marker.path == want.path
                    && marker.bytes == want.bytes.len() as u64
                    && marker.id == hash(&want.bytes),
                "split marker differs"
            );
            offer(&marker.path, marker.bytes)?;
        }
        // A sole part spans the complete original wire for every recipe,
        // including metadata wrappers. Its exact digest is not inferential.
        if self.parts.len() == 1 {
            ensure!(
                self.parts[0].id == self.original.id,
                "single-span original digest differs"
            );
        }
        if self.original.size == 0 {
            ensure!(
                self.original.id == hash(&[]),
                "empty original wire digest differs"
            );
        }
        // For two or more parts the whole digest cannot be derived from the
        // individual hashes; actual verified reassembly remains mandatory.
        Ok((nonempty, self.parts.len() + self.markers.len(), total))
    }
}
impl ChunkManifestV2 {
    pub fn validate(
        &self,
        expected: &ManifestContextV2,
        limits: ManifestLimitsV2,
    ) -> Result<StructuralLayoutV2> {
        let l = limits.checked()?;
        expected.checked()?;
        ensure!(
            self.version == 2 && self.seal_key_version > 0 && self.context == *expected,
            "wrong split manifest version/context"
        );
        validate_base(&self.base, expected, l)?;
        ensure!(
            self.groups.len() == 1 + usize::from(self.base.sidecar.is_some())
                && self.groups[0].role == WireRoleV2::Data,
            "split group role/order"
        );
        let mut names = BTreeSet::new();
        let (data, mut members, mut bytes) =
            self.groups[0].validate(&self.base.data, l, &mut names)?;
        let mut side = 0;
        if let Some(original) = &self.base.sidecar {
            ensure!(
                self.groups[1].role == WireRoleV2::Sidecar,
                "split sidecar role"
            );
            let (s, n, b) = self.groups[1].validate(original, l, &mut names)?;
            side = s;
            members = members
                .checked_add(n)
                .context("split member count overflow")?;
            bytes = bytes
                .checked_add(b)
                .context("split physical total overflow")?;
        }
        ensure!(
            members <= l.max_members && bytes <= l.max_physical_bytes,
            "split manifest total quota"
        );
        for path in &names {
            let prefix = format!("{path}/");
            ensure!(
                !names
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|p| p.starts_with(&prefix)),
                "split file/directory alias"
            );
        }
        Ok(StructuralLayoutV2 {
            data_nonempty_parts: data,
            sidecar_nonempty_parts: side,
            physical_members: members,
            physical_bytes: bytes,
        })
    }
}

/// New domain, separate from existing V1 logical/catalog/preview manifest keys.
pub struct ChunkManifestCodecV2 {
    binding: Binding,
    repo_id: String,
    key_version: u32,
    key: RcloneCrypt,
}
impl ChunkManifestCodecV2 {
    pub fn new(
        master: &str,
        params: &PublicParameters,
        binding: &Binding,
        repo_id: &str,
    ) -> Result<Self> {
        validate_binding(binding)?;
        ensure!(
            !master.is_empty()
                && master.len() <= 1024
                && params.scheme == 1
                && params.salt != [0; 32]
                && params.key_version > 0
                && lower_hex(repo_id, 64),
            "invalid split manifest key parameters"
        );
        let salt = blake3::Hash::from_bytes(params.salt).to_hex();
        let bind = pack_binding(binding)?;
        let domain=format!("CloudSync/internal-kdf/v1/salt/{salt}/repository/{bind}/local-repository/{repo_id}/key/{}/purpose/manifest/logical-split-v2",params.key_version);
        Ok(Self {
            binding: binding.clone(),
            repo_id: repo_id.into(),
            key_version: params.key_version,
            key: RcloneCrypt::new(master, Some(&domain))?,
        })
    }
    fn check_context(&self, expected: &ManifestContextV2) -> Result<()> {
        expected.checked()?;
        ensure!(
            expected.binding == self.binding && expected.repo_id == self.repo_id,
            "wrong split codec domain"
        );
        Ok(())
    }
    // Structural/encoded-size preflight only; no ciphertext or reference is
    // exposed for a prospective group before actual member readback.
    pub(crate) fn preflight_unsealed_structure(&self, manifest: &ChunkManifestV2, expected: &ManifestContextV2, limits: ManifestLimitsV2) -> Result<()> {
        self.check_context(expected)?;
        ensure!(manifest.seal_key_version == self.key_version, "split key version differs");
        manifest.validate(expected, limits)?;
        encode_bounded(manifest, MANIFEST_V2_MAX)?;
        Ok(())
    }
    pub fn seal(
        &self,
        manifest: &ChunkManifestV2,
        expected: &ManifestContextV2,
        limits: ManifestLimitsV2,
    ) -> Result<Vec<u8>> {
        self.check_context(expected)?;
        ensure!(
            manifest.seal_key_version == self.key_version,
            "split key version differs"
        );
        manifest.validate(expected, limits)?;
        let plain = encode_bounded(manifest, MANIFEST_V2_MAX)?;
        let mut wire = Bounded(Vec::new(), SEALED_V2_MAX);
        self.key.encrypt(&plain[..], &mut wire)?;
        Ok(wire.0)
    }
    pub fn open(
        &self,
        wire: &[u8],
        expected: &ManifestContextV2,
        limits: ManifestLimitsV2,
    ) -> Result<ChunkManifestV2> {
        self.check_context(expected)?;
        ensure!(
            !wire.is_empty() && wire.len() <= SEALED_V2_MAX,
            "sealed split manifest bound"
        );
        let mut plain = Bounded(Vec::new(), MANIFEST_V2_MAX);
        self.key.decrypt(wire, &mut plain)?;
        let manifest: ChunkManifestV2 = serde_json::from_slice(&plain.0)?;
        ensure!(
            manifest.seal_key_version == self.key_version,
            "split key version differs"
        );
        manifest.validate(expected, limits)?;
        // Only our exact canonical encoding is admitted: no duplicate or
        // ignored nested V1 fields, trailing bytes, or alternate version shape.
        ensure!(
            encode_bounded(&manifest, MANIFEST_V2_MAX)? == plain.0,
            "noncanonical split manifest encoding"
        );
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_base::logical_object::StreamMode;
    use protocol_digest::Digest as _;
    fn context() -> ManifestContextV2 {
        ManifestContextV2 {
            binding: Binding::new("managed-local", "fixture", "fixture-root").unwrap(),
            repo_id: "1".repeat(64),
            logical_id: "2".repeat(64),
            proposal_id: "3".repeat(64),
            logical_path: "docs/payload.bin".into(),
            expected_catalog_generation: 7,
            object_generation: 1,
        }
    }
    fn params() -> PublicParameters {
        PublicParameters {
            scheme: 1,
            salt: [9; 32],
            key_version: 2,
        }
    }
    fn limits() -> ManifestLimitsV2 {
        ManifestLimitsV2 {
            max_logical: 4096,
            max_wire_object: 4096,
            max_part: 64,
            max_members: 16,
            max_physical_bytes: 8192,
            max_name_bytes: 255,
        }
    }
    fn original(name: &str, bytes: &[u8]) -> ObjectRef {
        ObjectRef {
            wire_name: name.into(),
            id: hash(bytes),
            size: bytes.len() as u64,
        }
    }
    fn record(ctx: &ManifestContextV2, bytes: &[u8]) -> Record {
        Record {
            version: 1,
            binding: ctx.binding.clone(),
            logical_path: ctx.logical_path.clone(),
            logical_name: "payload.bin".into(),
            policy_revision: 5,
            logical_size: bytes.len() as u64,
            logical_digest: hash(bytes),
            layout: Layout::LegacySingle {
                mode: StreamMode::Raw,
            },
            naming: PlainNaming::LegacyOriginal,
            content_crypt: false,
            key_version: None,
            data: original("payload.bin", bytes),
            sidecar: None,
        }
    }
    fn group(
        role: WireRoleV2,
        original: ObjectRef,
        recipe: WireRecipeV2,
        bytes: &[u8],
    ) -> Result<WireGroupV2> {
        let mut group = WireGroupV2 {
            role,
            original,
            recipe,
            parts: vec![],
            markers: vec![],
        };
        let plan = group.plan(limits())?;
        for p in plan.parts() {
            let start = usize::try_from(p.offset)?;
            let end = start
                .checked_add(usize::try_from(p.size)?)
                .context("test extent")?;
            group.parts.push(DataPartV2 {
                path: p.path.clone(),
                offset: p.offset,
                bytes: p.size,
                id: hash(bytes.get(start..end).context("test source")?),
            });
        }
        for m in plan.markers() {
            group.markers.push(MarkerRefV2 {
                path: m.path.clone(),
                bytes: m.bytes.len() as u64,
                id: hash(&m.bytes),
            });
        }
        Ok(group)
    }
    fn rclone_recipe(bytes: &[u8], small_wrapper: bool) -> WireRecipeV2 {
        WireRecipeV2::RcloneSimpleJson {
            part_bytes: 64,
            pattern: "*.rclone_chunk.###".into(),
            start_from: 1,
            txn: Some("abcd1234".into()),
            small_wrapper,
            hashes: chunk::WireHashes {
                md5: Some(::hex::encode(protocol_digest::Md5::digest(bytes))),
                ..Default::default()
            },
        }
    }
    fn fixture() -> Result<ChunkManifestV2> {
        let c = context();
        let bytes: Vec<u8> = (0..145).map(|i| (i % 251) as u8).collect();
        let base = record(&c, &bytes);
        let group = group(
            WireRoleV2::Data,
            base.data.clone(),
            rclone_recipe(&bytes, false),
            &bytes,
        )?;
        Ok(ChunkManifestV2 {
            version: 2,
            seal_key_version: 2,
            context: c,
            base,
            groups: vec![group],
        })
    }
    fn seal_test_plain(key: &ChunkManifestCodecV2, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut wire = vec![];
        key.key.encrypt(bytes, &mut wire)?;
        Ok(wire)
    }
    #[test]
    fn sealed_split_manifest_v2_roundtrip_domain_and_canonical_rejections() -> Result<()> {
        let m = fixture()?;
        let c = m.context.clone();
        let key = ChunkManifestCodecV2::new(
            "synthetic manifest master",
            &params(),
            &c.binding,
            &c.repo_id,
        )?;
        let original_v1 = serde_json::to_vec(&m.base)?;
        let wire = key.seal(&m, &c, limits())?;
        assert_ne!(wire, encode_bounded(&m, MANIFEST_V2_MAX)?);
        assert_eq!(key.open(&wire, &c, limits())?, m);
        assert_eq!(serde_json::to_vec(&m.base)?, original_v1);
        let layout = m.validate(&c, limits())?;
        assert!(layout.data_split_candidate());
        assert_eq!(layout.physical_members, 4);
        let mut tampered = wire.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(key.open(&tampered, &c, limits()).is_err());
        let wrong_key =
            ChunkManifestCodecV2::new("other synthetic master", &params(), &c.binding, &c.repo_id)?;
        assert!(wrong_key.open(&wire, &c, limits()).is_err());
        let mut wrong = c.clone();
        wrong.proposal_id = "4".repeat(64);
        assert!(key.open(&wire, &wrong, limits()).is_err());
        wrong = c.clone();
        wrong.expected_catalog_generation += 1;
        assert!(key.open(&wire, &wrong, limits()).is_err());
        wrong = c.clone();
        wrong.repo_id = "5".repeat(64);
        assert!(key.open(&wire, &wrong, limits()).is_err());
        wrong = c.clone();
        wrong.binding = Binding::new("managed-local", "other", "fixture-root").unwrap();
        assert!(key.open(&wire, &wrong, limits()).is_err());
        let mut invalid = m.clone();
        invalid.version = 3;
        assert!(key.seal(&invalid, &c, limits()).is_err());
        invalid = m.clone();
        invalid.seal_key_version = 1;
        assert!(key.seal(&invalid, &c, limits()).is_err());
        let mut raw = serde_json::to_value(&m)?;
        raw["unexpected"] = serde_json::json!(true);
        assert!(key
            .open(
                &seal_test_plain(&key, &serde_json::to_vec(&raw)?)?,
                &c,
                limits()
            )
            .is_err());
        let mut raw = encode_bounded(&m, MANIFEST_V2_MAX)?;
        raw.push(b' ');
        assert!(key
            .open(&seal_test_plain(&key, &raw)?, &c, limits())
            .is_err());
        assert!(key.open(&vec![0; SEALED_V2_MAX + 1], &c, limits()).is_err());
        // A nested V1 enum may deserialize unknown members; canonical V2
        // re-encoding rejects that shape without altering legacy serde.
        let mut raw = serde_json::to_value(&m)?;
        raw["base"]["layout"]["LegacySingle"]["extra"] = serde_json::json!(1);
        assert!(key
            .open(
                &seal_test_plain(&key, &serde_json::to_vec(&raw)?)?,
                &c,
                limits()
            )
            .is_err());
        Ok(())
    }
    #[test]
    fn split_manifest_v2_rejects_wrong_role_order_extent_marker_and_quota() -> Result<()> {
        let m = fixture()?;
        let c = m.context.clone();
        let mut bad = m.clone();
        bad.base.logical_digest = "e".repeat(64);
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.base.logical_size -= 1;
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].role = WireRoleV2::Sidecar;
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].original.id = "a".repeat(64);
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].parts.swap(0, 1);
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].parts[1].offset -= 1;
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].parts[1].bytes -= 1;
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].parts[0].path = bad.groups[0].parts[0].path.to_ascii_uppercase();
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].parts[0].id = "A".repeat(64);
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].markers[0].id = "b".repeat(64);
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        bad.groups[0].parts.pop();
        assert!(bad.validate(&c, limits()).is_err());
        bad = m.clone();
        let duplicate = bad.groups[0].parts[0].clone();
        bad.groups[0].parts.push(duplicate);
        assert!(bad.validate(&c, limits()).is_err());
        let mut l = limits();
        l.max_members = 3;
        assert!(m.validate(&c, l).is_err());
        l = limits();
        l.max_part = 32;
        assert!(m.validate(&c, l).is_err());
        l = limits();
        l.max_physical_bytes = 145;
        assert!(m.validate(&c, l).is_err());
        // Unknown typed recipe or role cannot be accepted on V2 decode.
        let mut raw = serde_json::to_value(&m)?;
        raw["groups"][0]["recipe"]["format"] = serde_json::json!("unknown");
        assert!(serde_json::from_value::<ChunkManifestV2>(raw).is_err());
        let mut raw = serde_json::to_value(&m)?;
        raw["groups"][0]["role"] = serde_json::json!("unknown");
        assert!(serde_json::from_value::<ChunkManifestV2>(raw).is_err());
        Ok(())
    }
    #[test]
    fn split_manifest_v2_wrappers_plain_and_pair_roles_remain_distinct() -> Result<()> {
        let c = context();
        let small = br#"{"ver":1,"size":1,"nchunks":1}"#;
        let base = record(&c, small);
        let wrapped = group(
            WireRoleV2::Data,
            base.data.clone(),
            rclone_recipe(small, true),
            small,
        )?;
        let mut m = ChunkManifestV2 {
            version: 2,
            seal_key_version: 2,
            context: c.clone(),
            base,
            groups: vec![wrapped],
        };
        let summary = m.validate(&c, limits())?;
        assert_eq!(summary.data_nonempty_parts, 1);
        assert_eq!(summary.physical_members, 2);
        assert!(!summary.any_wire_split_candidate());
        let mut wrong_wrapper = m.clone();
        wrong_wrapper.groups[0].parts[0].id = "a".repeat(64);
        assert!(wrong_wrapper.validate(&c, limits()).is_err());
        m.groups[0] = group(
            WireRoleV2::Data,
            m.base.data.clone(),
            WireRecipeV2::Plain,
            small,
        )?;
        assert_eq!(m.validate(&c, limits())?.physical_members, 1);
        m.groups[0].parts[0].id = "f".repeat(64);
        assert!(m.validate(&c, limits()).is_err());
        let zero = Vec::new();
        let base = record(&c, &zero);
        let wrapped = group(
            WireRoleV2::Data,
            base.data.clone(),
            WireRecipeV2::OpenListFolder {
                part_bytes: 64,
                prefix: "[openlist_chunk]".into(),
                suffix: "".into(),
                large_only: false,
                hashes: chunk::WireHashes::default(),
            },
            &zero,
        )?;
        let empty = ChunkManifestV2 {
            version: 2,
            seal_key_version: 2,
            context: c.clone(),
            base,
            groups: vec![wrapped],
        };
        assert!(!empty.validate(&c, limits())?.any_wire_split_candidate());
        let mut wrong_empty = empty.clone();
        wrong_empty.base.data.id = "a".repeat(64);
        wrong_empty.groups[0].original.id = "a".repeat(64);
        wrong_empty.groups[0].parts[0].id = "a".repeat(64);
        assert!(wrong_empty.validate(&c, limits()).is_err());
        // Structural compatible pair only; does not assert these synthetic
        // wire bytes are actually a decodable compressed rendition.
        let mut pair = fixture()?;
        let wire_bytes = vec![7; 145];
        let side_bytes = vec![8; 20];
        pair.base.layout = Layout::CompatiblePair {
            actual_mode: transform::RCLONE_COMPRESS_MODE_GZIP,
        };
        pair.base.naming = PlainNaming::RcloneNoSuffix;
        let data_name = transform::rclone_compress_data_name(
            "payload.bin",
            pair.base.logical_size,
            transform::RCLONE_COMPRESS_MODE_GZIP,
        )?;
        pair.base.data = original(&data_name, &wire_bytes);
        pair.base.sidecar = Some(original("payload.bin.json", &side_bytes));
        pair.groups = vec![
            group(
                WireRoleV2::Data,
                pair.base.data.clone(),
                rclone_recipe(&wire_bytes, false),
                &wire_bytes,
            )?,
            group(
                WireRoleV2::Sidecar,
                pair.base.sidecar.clone().unwrap(),
                WireRecipeV2::Plain,
                &side_bytes,
            )?,
        ];
        let summary = pair.validate(&c, limits())?;
        assert_eq!(summary.data_nonempty_parts, 3);
        assert_eq!(summary.sidecar_nonempty_parts, 1);
        pair.groups.swap(0, 1);
        assert!(pair.validate(&c, limits()).is_err());
        Ok(())
    }
}
