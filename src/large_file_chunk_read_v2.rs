//! Internal verified wire reconstruction for the prospective sealed V2
//! manifest. No production caller, catalog/activation, immutable writes,
//! V1 decoder changes, provider mutation, or external physical path lookup.
use crate::{
    large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ManifestContextV2, ManifestLimitsV2, WireRoleV2,
    },
    logical_object::ObjectRef,
    streaming_object::StreamingObjectStore,
};
use anyhow::{ensure, Context, Result};
use std::io::{self, Write};

/// A successful actual immutable read proves only one original wire object's
/// complete bytes. It is not decoded logical integrity or publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedWireV2 {
    role: WireRoleV2,
    size: u64,
    digest: String,
}
impl VerifiedWireV2 {
    pub(crate) fn role(&self) -> WireRoleV2 {
        self.role
    }
    pub(crate) fn size(&self) -> u64 {
        self.size
    }
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }
}
/// Sticky bounded forwarding writer. The provider must stream through Write,
/// enforce complete EOF, and return the true count. Independently check all
/// actual bytes and reject swallowed sink errors.
struct DigestBounded<W> {
    out: W,
    cap: u64,
    count: u64,
    hash: blake3::Hasher,
    failed: bool,
}
impl<W: Write> DigestBounded<W> {
    fn new(out: W, cap: u64) -> Self {
        Self {
            out,
            cap,
            count: 0,
            hash: blake3::Hasher::new(),
            failed: false,
        }
    }
    fn fail(&mut self, kind: io::ErrorKind, message: &'static str) -> io::Error {
        self.failed = true;
        io::Error::new(kind, message)
    }
    fn finish(self, expected: u64, digest: &str) -> Result<W> {
        ensure!(
            !self.failed
                && self.count == expected
                && self.hash.finalize().to_hex().as_str() == digest,
            "split immutable extent/digest or writer differs"
        );
        Ok(self.out)
    }
}
impl<W: Write> Write for DigestBounded<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("split writer already failed"));
        }
        if self
            .count
            .checked_add(b.len() as u64)
            .is_none_or(|n| n > self.cap)
        {
            return Err(self.fail(
                io::ErrorKind::InvalidData,
                "split writer exceeded admitted extent",
            ));
        }
        if b.is_empty() {
            return Ok(0);
        }
        let n = match self.out.write(b) {
            Ok(n) => n,
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        };
        if n == 0 {
            return Err(self.fail(io::ErrorKind::WriteZero, "split writer made no progress"));
        }
        if n > b.len() {
            return Err(self.fail(io::ErrorKind::InvalidData, "invalid split sink count"));
        }
        self.hash.update(&b[..n]);
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("split writer already failed"));
        }
        match self.out.flush() {
            Ok(()) => Ok(()),
            Err(e) => {
                self.failed = true;
                Err(e)
            }
        }
    }
}
fn opaque_ref(id: &str, size: u64) -> ObjectRef {
    // Storage uses the immutable content ID. Standard external component
    // names (including OpenList nested paths) remain manifest metadata only.
    ObjectRef {
        wire_name: id.to_owned(),
        id: id.to_owned(),
        size,
    }
}
fn permit(store: &impl StreamingObjectStore, ctx: &ManifestContextV2) -> Result<()> {
    ensure!(
        store.permits(&ctx.binding, &ctx.logical_path),
        "split immutable scope denied or revoked"
    );
    Ok(())
}

/// The private_unclaimed_sink must be a private stage owned by the caller,
/// never a visible destination. An error may leave partial bytes in it;
/// discard/retain it privately according to the caller's recovery protocol.
/// Only a successful result proves complete wire bytes; no logical decoder
/// or catalog publication is authorized. No production code uses this yet.
pub(crate) fn read_verified_wire(
    store: &impl StreamingObjectStore,
    codec: &ChunkManifestCodecV2,
    sealed: &[u8],
    expected: &ManifestContextV2,
    role: WireRoleV2,
    limits: ManifestLimitsV2,
    private_unclaimed_sink: &mut dyn Write,
) -> Result<VerifiedWireV2> {
    permit(store, expected)?;
    let manifest = codec.open(sealed, expected, limits)?;
    let group = manifest
        .groups
        .iter()
        .find(|g| g.role == role)
        .context("requested split wire role absent")?;
    let plan = group.plan(limits)?;
    // Verify actual metadata/hash markers before forwarding original wire.
    for (marker, want) in group.markers.iter().zip(plan.markers()) {
        permit(store, expected)?;
        let reference = opaque_ref(&marker.id, marker.bytes);
        let mut bytes = DigestBounded::new(Vec::new(), marker.bytes);
        let reported = store.read_immutable(&reference, &mut bytes)?;
        ensure!(
            reported == marker.bytes,
            "split marker reported extent differs"
        );
        let actual = bytes.finish(marker.bytes, &marker.id)?;
        ensure!(actual == want.bytes, "split marker actual bytes differ");
        permit(store, expected)?;
    }
    let mut whole = DigestBounded::new(private_unclaimed_sink, group.original.size);
    for part in &group.parts {
        permit(store, expected)?;
        ensure!(
            whole.count == part.offset,
            "split immutable part order differs"
        );
        let reference = opaque_ref(&part.id, part.bytes);
        let mut bounded = DigestBounded::new(&mut whole, part.bytes);
        let reported = store.read_immutable(&reference, &mut bounded)?;
        ensure!(reported == part.bytes, "split part reported extent differs");
        bounded.finish(part.bytes, &part.id)?;
        permit(store, expected)?;
    }
    whole.flush()?;
    whole.finish(group.original.size, &group.original.id)?;
    permit(store, expected)?;
    Ok(VerifiedWireV2 {
        role,
        size: group.original.size,
        digest: group.original.id.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        allow_roots::Binding,
        large_file_chunk as chunk,
        large_file_chunk_manifest_v2::{
            ChunkManifestV2, DataPartV2, MarkerRefV2, WireGroupV2, WireRecipeV2,
        },
        logical_object::{Layout, PlainNaming, Record, StreamMode},
        repository_key_codec::PublicParameters,
    };
    use std::{
        cell::Cell,
        collections::BTreeMap,
        fs::{self, File, OpenOptions},
        path::Path,
    };
    fn hash(b: &[u8]) -> String {
        blake3::hash(b).to_hex().to_string()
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
    fn context() -> ManifestContextV2 {
        ManifestContextV2 {
            binding: Binding::new("managed-local", "fixture", "fixture-root").unwrap(),
            repo_id: "1".repeat(64),
            logical_id: "2".repeat(64),
            proposal_id: "3".repeat(64),
            logical_path: "payload.bin".into(),
            expected_catalog_generation: 7,
            object_generation: 1,
        }
    }
    fn codec(ctx: &ManifestContextV2) -> Result<ChunkManifestCodecV2> {
        ChunkManifestCodecV2::new(
            "synthetic verified wire master",
            &PublicParameters {
                scheme: 1,
                salt: [7; 32],
                key_version: 1,
            },
            &ctx.binding,
            &ctx.repo_id,
        )
    }
    fn fixture(
        bytes: &[u8],
        recipe: WireRecipeV2,
    ) -> Result<(ChunkManifestV2, BTreeMap<String, Vec<u8>>)> {
        let ctx = context();
        let original = ObjectRef {
            wire_name: "payload.bin".into(),
            id: hash(bytes),
            size: bytes.len() as u64,
        };
        let base = Record {
            version: 1,
            binding: ctx.binding.clone(),
            logical_path: ctx.logical_path.clone(),
            logical_name: "payload.bin".into(),
            policy_revision: 1,
            logical_size: bytes.len() as u64,
            logical_digest: hash(bytes),
            layout: Layout::LegacySingle {
                mode: StreamMode::Raw,
            },
            naming: PlainNaming::LegacyOriginal,
            content_crypt: false,
            key_version: None,
            data: original.clone(),
            sidecar: None,
        };
        let mut group = WireGroupV2 {
            role: WireRoleV2::Data,
            original,
            recipe,
            parts: vec![],
            markers: vec![],
        };
        let plan = group.plan(limits())?;
        let mut objects = BTreeMap::new();
        for part in plan.parts() {
            let start = usize::try_from(part.offset)?;
            let end = start
                .checked_add(usize::try_from(part.size)?)
                .context("fixture extent")?;
            let data = bytes.get(start..end).context("fixture source")?.to_vec();
            let id = hash(&data);
            if let Some(old) = objects.insert(id.clone(), data.clone()) {
                ensure!(old == data, "fixture content ID collision");
            }
            group.parts.push(DataPartV2 {
                path: part.path.clone(),
                offset: part.offset,
                bytes: part.size,
                id,
            });
        }
        for marker in plan.markers() {
            let id = hash(&marker.bytes);
            if let Some(old) = objects.insert(id.clone(), marker.bytes.clone()) {
                ensure!(old == marker.bytes, "fixture marker collision");
            }
            group.markers.push(MarkerRefV2 {
                path: marker.path.clone(),
                bytes: marker.bytes.len() as u64,
                id,
            });
        }
        let manifest = ChunkManifestV2 {
            version: 2,
            seal_key_version: 1,
            context: ctx,
            base,
            groups: vec![group],
        };
        manifest.validate(&manifest.context, limits())?;
        Ok((manifest, objects))
    }
    #[derive(Clone)]
    enum Fault {
        None,
        SwallowOverrun(String),
        WrongCount(String),
        RevokeAfterRead,
    }
    /// Actual owned immutable-like files; no real provider/account. This
    /// deliberately permits a bad test object under a named expected ID so
    /// the independent adapter must detect wrong/short/long bytes.
    struct FixtureStore {
        root: tempfile::TempDir,
        ctx: ManifestContextV2,
        fault: Fault,
        granted: Cell<bool>,
        calls: Cell<usize>,
    }
    impl FixtureStore {
        fn new(
            ctx: &ManifestContextV2,
            objects: &BTreeMap<String, Vec<u8>>,
            fault: Fault,
        ) -> Result<Self> {
            let root = tempfile::tempdir()?;
            for (id, bytes) in objects {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(root.path().join(id))?;
                file.write_all(bytes)?;
                file.sync_all()?;
            }
            Ok(Self {
                root,
                ctx: ctx.clone(),
                fault,
                granted: Cell::new(true),
                calls: Cell::new(0),
            })
        }
    }
    impl StreamingObjectStore for FixtureStore {
        fn permits(&self, b: &Binding, p: &str) -> bool {
            self.granted.get() && *b == self.ctx.binding && p == self.ctx.logical_path
        }
        fn create_immutable_file(&self, _: &ObjectRef, _: &Path) -> Result<()> {
            anyhow::bail!("fixture adapter must not write immutable data")
        }
        fn read_immutable(&self, r: &ObjectRef, out: &mut dyn Write) -> Result<u64> {
            ensure!(
                r.wire_name == r.id && r.id.len() == 64,
                "adapter attempted standard path lookup"
            );
            self.calls.set(self.calls.get() + 1);
            let mut file = File::open(self.root.path().join(&r.id))?;
            let n = io::copy(&mut file, out)?;
            match &self.fault {
                Fault::SwallowOverrun(id) if id == &r.id => {
                    let _ = out.write_all(&[1]);
                }
                Fault::WrongCount(id) if id == &r.id => return Ok(n + 1),
                Fault::RevokeAfterRead => self.granted.set(false),
                _ => {}
            }
            Ok(n)
        }
        fn read_generation(&self, _: u64, _: usize) -> Result<Vec<u8>> {
            anyhow::bail!("fixture adapter must not read catalog generation")
        }
        fn publish_generation(&self, _: u64, _: &[u8]) -> Result<()> {
            anyhow::bail!("fixture adapter must not publish")
        }
    }
    fn read_owned_stage(
        store: &FixtureStore,
        key: &ChunkManifestCodecV2,
        manifest: &ChunkManifestV2,
    ) -> Result<(Result<VerifiedWireV2>, Vec<u8>)> {
        let sealed = key.seal(manifest, &manifest.context, limits())?;
        let stage = tempfile::tempdir()?;
        let p = stage.path().join("unclaimed-wire");
        let mut out = OpenOptions::new().write(true).create_new(true).open(&p)?;
        let result = read_verified_wire(
            store,
            key,
            &sealed,
            &manifest.context,
            WireRoleV2::Data,
            limits(),
            &mut out,
        );
        out.sync_all()?;
        drop(out);
        // This file is strictly synthetic and never a published destination.
        Ok((result, fs::read(&p)?))
    }
    fn rclone_recipe(small: bool) -> WireRecipeV2 {
        WireRecipeV2::RcloneSimpleJson {
            part_bytes: 64,
            pattern: "*.rclone_chunk.###".into(),
            start_from: 1,
            txn: Some("abcd1234".into()),
            small_wrapper: small,
            hashes: chunk::WireHashes::default(),
        }
    }
    #[test]
    fn verified_wire_v2_reads_actual_owned_raw_wrapper_split_and_empty() -> Result<()> {
        let data: Vec<u8> = (0..145).map(|i| (i % 251) as u8).collect();
        let cases = [
            (vec![1, 2, 3], WireRecipeV2::Plain),
            (
                br#"{"ver":1,"size":2,"nchunks":1}"#.to_vec(),
                rclone_recipe(true),
            ),
            (data, rclone_recipe(false)),
            (
                vec![],
                WireRecipeV2::OpenListFolder {
                    part_bytes: 64,
                    prefix: "[openlist_chunk]".into(),
                    suffix: ".jpg".into(),
                    large_only: false,
                    hashes: chunk::WireHashes::default(),
                },
            ),
        ];
        for (bytes, recipe) in cases {
            let (m, objects) = fixture(&bytes, recipe)?;
            let key = codec(&m.context)?;
            let store = FixtureStore::new(&m.context, &objects, Fault::None)?;
            let (verified, actual) = read_owned_stage(&store, &key, &m)?;
            let verified = verified?;
            assert_eq!(verified.role(), WireRoleV2::Data);
            assert_eq!(verified.size(), bytes.len() as u64);
            assert_eq!(verified.digest(), hash(&bytes));
            assert_eq!(actual, bytes);
            assert_eq!(
                store.calls.get(),
                m.groups[0].parts.len() + m.groups[0].markers.len()
            );
        }
        Ok(())
    }
    #[test]
    fn verified_wire_v2_rejects_bad_actual_member_marker_counts_and_revocation() -> Result<()> {
        let bytes: Vec<u8> = (0..145).map(|i| (i % 251) as u8).collect();
        let (m, objects) = fixture(&bytes, rclone_recipe(false))?;
        let key = codec(&m.context)?;
        let part = m.groups[0].parts[0].id.clone();
        let marker = m.groups[0].markers[0].id.clone();
        let mut wrong_marker = objects.clone();
        wrong_marker.get_mut(&marker).unwrap()[0] ^= 1;
        let store = FixtureStore::new(&m.context, &wrong_marker, Fault::None)?;
        let (result, stage) = read_owned_stage(&store, &key, &m)?;
        assert!(result.is_err());
        assert!(stage.is_empty());
        for mode in 0..3 {
            let mut wrong = objects.clone();
            let member = wrong.get_mut(&part).unwrap();
            match mode {
                0 => member[0] ^= 1,
                1 => {
                    member.pop();
                }
                _ => member.push(1),
            }
            let store = FixtureStore::new(&m.context, &wrong, Fault::None)?;
            assert!(read_owned_stage(&store, &key, &m)?.0.is_err());
        }
        for fault in [
            Fault::SwallowOverrun(part.clone()),
            Fault::WrongCount(part.clone()),
            Fault::RevokeAfterRead,
        ] {
            let store = FixtureStore::new(&m.context, &objects, fault)?;
            assert!(read_owned_stage(&store, &key, &m)?.0.is_err());
        }
        let mut bad_whole = m.clone();
        bad_whole.base.logical_digest = "a".repeat(64);
        bad_whole.base.data.id = "a".repeat(64);
        bad_whole.groups[0].original.id = "a".repeat(64);
        let store = FixtureStore::new(&m.context, &objects, Fault::None)?;
        let (result, stage) = read_owned_stage(&store, &key, &bad_whole)?;
        assert!(result.is_err());
        assert_eq!(stage, bytes);
        // A partial or even full failed private stage is never verified.
        Ok(())
    }
}
