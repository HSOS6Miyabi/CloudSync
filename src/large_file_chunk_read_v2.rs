//! Internal verified wire reconstruction for the prospective sealed V2
//! manifest. No production caller, catalog/activation, immutable writes,
//! V1 decoder changes, provider mutation, or external physical path lookup.
use crate::{
    large_file_chunk as chunk,
    large_file_chunk_local::RootLease,
    large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ManifestContextV2, ManifestLimitsV2, WireRoleV2,
    },
    logical_object::ObjectRef,
    managed_local_security as security,
    streaming_object::StreamingObjectStore,
};
use anyhow::{ensure, Context, Result};
#[cfg(test)]
use protocol_digest::{Digest as _, Md5, Sha1, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

/// A successful actual immutable read proves only one original wire object's
/// complete bytes. It is not decoded logical integrity or publication.
pub(crate) struct VerifiedWireV2<'a> {
    store: &'a dyn StreamingObjectStore,
    context: ManifestContextV2,
    failed: bool,
    role: WireRoleV2,
    size: u64,
    digest: String,
    root: RootLease,
    path: PathBuf,
    id: String,
    file: File,
}
impl VerifiedWireV2<'_> {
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
impl VerifiedWireV2<'_> {
    /// The explicitly Raw logical adapter can promote only a complete actual
    /// held-file readback to its logical identity. Rewind is not exposed to the
    /// consumer, and any read/guard/extent failure permanently retires this
    /// capability. This does no second disk copy or immutable reconstruction.
    pub(crate) fn verify_readback_and_rewind(
        &mut self,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        let result = (|| -> Result<()> {
            ensure!(!self.failed, "verified wire reader retired");
            current()?;
            self.check_read()?;
            self.file.seek(SeekFrom::Start(0))?;
            self.check_read()?;
            current()?;
            let mut hash=blake3::Hasher::new();
            let mut count=0u64;
            let mut block=[0u8;64*1024];
            loop {
                current()?;
                let n=self.read(&mut block)?;
                current()?;
                if n==0 {break;}
                count=count.checked_add(n as u64).context("verified wire readback overflow")?;
                ensure!(count<=self.size,"verified wire readback exceeds extent");
                hash.update(&block[..n]);
            }
            ensure!(count==self.size && hash.finalize().to_hex().as_str()==self.digest,
                "verified wire independent held readback differs");
            current()?;
            self.check_read()?;
            self.file.seek(SeekFrom::Start(0))?;
            self.check_read()?;
            current()
        })();
        if result.is_err(){self.failed=true;}
        result
    }

    fn check_read(&self) -> Result<()> {
        self.root.verify()?;
        permit(self.store, &self.context)?;
        security::private_file_locked(&self.file)?;
        ensure!(
            security::locked_id(&self.file)? == self.id && self.file.metadata()?.len() == self.size,
            "verified wire stage changed"
        );
        security::locked_path_matches(&self.file, &self.path)
    }
}
impl Read for VerifiedWireV2<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("verified wire reader retired"));
        }
        // Do not copy any bytes into the caller until the actual read and
        // current grant/physical checks both succeed. Persistent revocation or
        // identity failure permanently retires this result, even after regrant.
        let result = (|| -> Result<usize> {
            self.check_read()?;
            let mut private = [0u8; 64 * 1024];
            let take = out.len().min(private.len());
            let n = self.file.read(&mut private[..take])?;
            self.check_read()?;
            out[..n].copy_from_slice(&private[..n]);
            Ok(n)
        })();
        match result {
            Ok(n) => Ok(n),
            Err(_) => {
                self.failed = true;
                Err(io::Error::other(
                    "verified wire reader unavailable or revoked",
                ))
            }
        }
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
    advertised: Option<(chunk::WireHashers, chunk::WireHashes)>,
}
impl<W: Write> DigestBounded<W> {
    fn new(out: W, cap: u64) -> Self {
        Self {
            out,
            cap,
            count: 0,
            hash: blake3::Hasher::new(),
            failed: false,
            advertised: None,
        }
    }
    fn with_advertised(mut self, expected: &chunk::WireHashes) -> Self {
        if expected.md5.is_some() || expected.sha1.is_some() || expected.sha256.is_some() {
            self.advertised = Some((chunk::WireHashers::declared(expected), expected.clone()));
        }
        self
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
        if let Some((wire, expected)) = self.advertised {
            ensure!(
                wire.finish() == expected,
                "advertised split wire hash differs"
            );
        }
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
        if let Some((wire, _)) = self.advertised.as_mut() {
            wire.update(&b[..n]);
        }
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
fn permit(store: &dyn StreamingObjectStore, ctx: &ManifestContextV2) -> Result<()> {
    ensure!(
        store.permits(&ctx.binding, &ctx.logical_path),
        "split immutable scope denied or revoked"
    );
    Ok(())
}

/// Independently verify actual immutable marker and ordered part bytes directly
/// into a bounded hash sink, without a reconstructed logical or wire file.
pub(crate) fn verify_wire_to_sink(
    store: &impl StreamingObjectStore,
    codec: &ChunkManifestCodecV2,
    sealed: &[u8],
    expected: &ManifestContextV2,
    role: WireRoleV2,
    limits: ManifestLimitsV2,
    private_stage_root: &Path,
) -> Result<()> {
    permit(store, expected)?;
    let manifest = codec.open(sealed, expected, limits)?;
    let group = manifest.groups.iter().find(|g| g.role == role)
        .context("requested split wire role absent")?;
    let root = RootLease::open(private_stage_root)?;
    let plan = group.plan(limits)?;
    plan.hashes().require_single_legacy()?;
    let out = io::sink();
    // Verify actual metadata/hash markers before forwarding original wire.
    for (marker, want) in group.markers.iter().zip(plan.markers()) {
        root.verify()?;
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
    let mut whole =
        DigestBounded::new(out, group.original.size).with_advertised(plan.hashes());
    for part in &group.parts {
        root.verify()?;
        permit(store, expected)?;
        ensure!(
            whole.count == part.offset,
            "split immutable part order differs"
        );
        let reference = opaque_ref(&part.id, part.bytes);
        if group.parts.len() == 1 {
            ensure!(part.bytes == group.original.size && part.id == group.original.id,
                    "split single member differs from original");
            let reported = store.read_immutable(&reference, &mut whole)?;
            ensure!(reported == part.bytes, "split part reported extent differs");
        } else {
            let mut bounded = DigestBounded::new(&mut whole, part.bytes);
            let reported = store.read_immutable(&reference, &mut bounded)?;
            ensure!(reported == part.bytes, "split part reported extent differs");
            bounded.finish(part.bytes, &part.id)?;
        }
        permit(store, expected)?;
    }
    whole.flush()?;
    whole.finish(group.original.size, &group.original.id)?;
    ensure!(plan.declared_blake3().is_none_or(|hash| blake3::Hash::from(hash).to_hex().as_str() == group.original.id),
        "V2 split marker BLAKE3 differs from verified original");
    root.verify()?;
    permit(store, expected)
}

/// Complete authenticated part/marker readback, then replay the same internal
/// immutable handles. Neither the preflight nor consumer reconstructs a disk file.
/// Exact internal immutable bodies, detachable only after full manifest proof.
/// The detached worker owns the same native handles and private root, while
/// the consumer thread must continue checking live authority before/after
/// every delivered byte. A decoder never needs to create a reassembled file.
pub(crate) struct HeldDirectWireBodyV2{
    root:RootLease,parts:Vec<(File,String,String,u64)>,index:usize,failed:bool,
}
impl HeldDirectWireBodyV2{
 fn rewind(&mut self)->Result<()>{
  ensure!(!self.failed,"direct wire retired");self.root.verify()?;
  for(f,id,full,len)in &mut self.parts{security::private_file_locked(f)?;
   ensure!(security::locked_id(f)?==*id&&security::full_file_identity_handle(f)?==*full&&f.metadata()?.len()==*len,"direct immutable replay part changed");
   f.seek(SeekFrom::Start(0))?;
  }self.index=0;self.root.verify()
 }
}
impl Read for HeldDirectWireBodyV2{
 fn read(&mut self,out:&mut[u8])->io::Result<usize>{
  if self.failed{return Err(io::Error::other("direct wire retired"))}if out.is_empty(){return Ok(0)}
  let result=(||->Result<usize>{loop{
   self.root.verify()?;
   let Some((f,id,full,len))=self.parts.get_mut(self.index)else{return Ok(0)};
   let check=|f:&File|->Result<()>{security::private_file_locked(f)?;
     ensure!(security::locked_id(f)?==*id&&security::full_file_identity_handle(f)?==*full&&f.metadata()?.len()==*len,"direct immutable part changed");Ok(())};
   check(f)?;let mut private=[0u8;64*1024];let cap=out.len().min(private.len());let n=f.read(&mut private[..cap])?;
   check(f)?;self.root.verify()?;if n==0{self.index+=1;continue}
   out[..n].copy_from_slice(&private[..n]);return Ok(n)
  }})();match result{Ok(n)=>Ok(n),Err(e)=>{self.failed=true;Err(io::Error::other(e))}}
 }
}
pub(crate) struct VerifiedDirectWireV2<'a>{store:&'a dyn StreamingObjectStore,ctx:ManifestContextV2,body:HeldDirectWireBodyV2,failed:bool}
impl VerifiedDirectWireV2<'_>{
 /// Only after the caller's actual EOF preverification. The detached body
 /// carries no publishing authority; consumer uses its original live gate.
 pub(crate) fn into_rewound_body(mut self)->Result<HeldDirectWireBodyV2>{
  ensure!(self.read(&mut [0u8;1])?==0,"direct logical preverification did not consume full wire");
  permit(self.store,&self.ctx)?;self.body.rewind()?;permit(self.store,&self.ctx)?;Ok(self.body)
 }
}
impl Read for VerifiedDirectWireV2<'_>{
 fn read(&mut self,out:&mut[u8])->io::Result<usize>{
  if self.failed{return Err(io::Error::other("direct wire retired"))}if out.is_empty(){return Ok(0)}
  let result=(||->Result<usize>{permit(self.store,&self.ctx)?;let mut private=[0u8;64*1024];let cap=out.len().min(private.len());
   let n=self.body.read(&mut private[..cap])?;permit(self.store,&self.ctx)?;out[..n].copy_from_slice(&private[..n]);Ok(n)})();
  match result{Ok(n)=>Ok(n),Err(e)=>{self.failed=true;Err(io::Error::other(e))}}
 }
}
pub(crate) fn read_verified_direct_wire_v2<'a>(
    store:&'a impl StreamingObjectStore,codec:&ChunkManifestCodecV2,sealed:&[u8],
    expected:&ManifestContextV2,role:WireRoleV2,limits:ManifestLimitsV2,private_root:&Path,
    current:&dyn Fn()->Result<()>,
)->Result<VerifiedDirectWireV2<'a>>{
    ensure!(store.supports_held_immutable_read(),"direct immutable proof unavailable");
    current()?;permit(store,expected)?;
    let manifest=codec.open(sealed,expected,limits)?;
    let group=manifest.groups.iter().find(|g|g.role==role).context("split wire role absent")?;
    let root=RootLease::open(private_root)?;let plan=group.plan(limits)?;plan.hashes().require_single_legacy()?;
    // Same exact marker and DigestBounded part/whole proof as staged adapter.
    for (marker,want) in group.markers.iter().zip(plan.markers()){
        current()?;root.verify()?;permit(store,expected)?;
        let mut bytes=DigestBounded::new(Vec::new(),marker.bytes);
        ensure!(store.read_immutable(&opaque_ref(&marker.id,marker.bytes),&mut bytes)?==marker.bytes,"direct marker extent");
        ensure!(bytes.finish(marker.bytes,&marker.id)?==want.bytes,"direct marker differs");
    }
    let mut whole=DigestBounded::new(io::sink(),group.original.size).with_advertised(plan.hashes());
    let mut parts=Vec::with_capacity(group.parts.len());
    for part in &group.parts{
        current()?;root.verify()?;permit(store,expected)?;
        ensure!(whole.count==part.offset,"direct part offset");
        let mut f=store.open_held_immutable_read(&opaque_ref(&part.id,part.bytes))?;
        let id=security::locked_id(&f)?;let full=security::full_file_identity_handle(&f)?;
        let mut bounded=DigestBounded::new(&mut whole,part.bytes);
        ensure!(io::copy(&mut f,&mut bounded)?==part.bytes,"direct part extent");
        bounded.finish(part.bytes,&part.id)?;
        ensure!(security::locked_id(&f)?==id&&security::full_file_identity_handle(&f)?==full&&f.metadata()?.len()==part.bytes,"direct part changed");
        f.seek(SeekFrom::Start(0))?;parts.push((f,id,full,part.bytes));current()?;
    }
    whole.finish(group.original.size,&group.original.id)?;
    ensure!(plan.declared_blake3().is_none_or(|hash|blake3::Hash::from(hash).to_hex().as_str()==group.original.id),"direct marker digest differs");
    root.verify()?;permit(store,expected)?;current()?;
    Ok(VerifiedDirectWireV2{store,ctx:expected.clone(),body:HeldDirectWireBodyV2{root,parts,index:0,failed:false},failed:false})
}

/// Windows-only first adapter: create the private unclaimed file internally
/// under an exact canonical private NTFS stage root held through readback.
/// Failures return no handle; an incomplete owned private file may remain.
/// Successful result exposes Read only, not a path or writable handle. No
/// production logical decoder/catalog publication or cleanup authority.
pub(crate) fn read_verified_wire<'a>(
    store: &'a impl StreamingObjectStore,
    codec: &ChunkManifestCodecV2,
    sealed: &[u8],
    expected: &ManifestContextV2,
    role: WireRoleV2,
    limits: ManifestLimitsV2,
    private_stage_root: &Path,
) -> Result<VerifiedWireV2<'a>> {
    permit(store, expected)?;
    let manifest = codec.open(sealed, expected, limits)?;
    let group = manifest
        .groups
        .iter()
        .find(|g| g.role == role)
        .context("requested split wire role absent")?;
    let plan = group.plan(limits)?;
    plan.hashes().require_single_legacy()?;
    // Qualify the actual private root and available extent before any read;
    // keep the full ancestry throughout all marker/part observations.
    let root = RootLease::open(private_stage_root)?;
    root.verify()?;
    ensure!(
        fs2::available_space(private_stage_root)? >= group.original.size,
        "private wire stage space unavailable"
    );
    // Verify actual metadata/hash markers before forwarding original wire.
    for (marker, want) in group.markers.iter().zip(plan.markers()) {
        root.verify()?;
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
    root.verify()?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("unclaimed stage randomness: {e}"))?;
    let name = nonce.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let path = private_stage_root.join(format!(".cloudsync-v2-unclaimed-{name}"));
    let mut file = security::open_move_locked(&path, true)?;
    security::private_file_locked(&file)?;
    let id = security::locked_id(&file)?;
    let mut whole =
        DigestBounded::new(&mut file, group.original.size).with_advertised(plan.hashes());
    for part in &group.parts {
        root.verify()?;
        permit(store, expected)?;
        ensure!(
            whole.count == part.offset,
            "split immutable part order differs"
        );
        let reference = opaque_ref(&part.id, part.bytes);
        if group.parts.len() == 1 {
            ensure!(part.bytes == group.original.size && part.id == group.original.id,
                    "split single member differs from original");
            let reported = store.read_immutable(&reference, &mut whole)?;
            ensure!(reported == part.bytes, "split part reported extent differs");
        } else {
            let mut bounded = DigestBounded::new(&mut whole, part.bytes);
            let reported = store.read_immutable(&reference, &mut bounded)?;
            ensure!(reported == part.bytes, "split part reported extent differs");
            bounded.finish(part.bytes, &part.id)?;
        }
        permit(store, expected)?;
    }
    whole.flush()?;
    whole.finish(group.original.size, &group.original.id)?;
    ensure!(plan.declared_blake3().is_none_or(|hash| blake3::Hash::from(hash).to_hex().as_str() == group.original.id),
        "V2 split marker BLAKE3 differs from verified original");
    file.sync_all()?;
    root.verify()?;
    security::private_file_locked(&file)?;
    ensure!(
        security::locked_id(&file)? == id && file.metadata()?.len() == group.original.size,
        "private verified stage changed"
    );
    security::locked_path_matches(&file, &path)?;
    file.seek(SeekFrom::Start(0))?;
    permit(store, expected)?;
    Ok(VerifiedWireV2 {
        store,
        context: expected.clone(),
        failed: false,
        role,
        size: group.original.size,
        digest: group.original.id.clone(),
        root,
        path,
        id,
        file,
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
        permit_checks_remaining: Cell<Option<usize>>,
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
                permit_checks_remaining: Cell::new(None),
                calls: Cell::new(0),
            })
        }
    }
    impl StreamingObjectStore for FixtureStore {
        fn permits(&self, b: &Binding, p: &str) -> bool {
            if let Some(n) = self.permit_checks_remaining.get() {
                if n == 0 {
                    return false;
                }
                self.permit_checks_remaining.set(Some(n - 1));
            }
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
    ) -> Result<(Result<(WireRoleV2, u64, String)>, Vec<u8>)> {
        let sealed = key.seal(manifest, &manifest.context, limits())?;
        let owned = tempfile::tempdir()?;
        let private = owned.path().join("private-unclaimed");
        security::create_private(&private)?;
        let root = private.canonicalize()?;
        let result = read_verified_wire(
            store,
            key,
            &sealed,
            &manifest.context,
            WireRoleV2::Data,
            limits(),
            &root,
        );
        match result {
            Ok(mut wire) => {
                let proof = (wire.role(), wire.size(), wire.digest().to_owned());
                let mut bytes = Vec::new();
                wire.read_to_end(&mut bytes)?;
                drop(wire);
                Ok((Ok(proof), bytes))
            }
            Err(error) => {
                // Inspect only this newly-created synthetic fixture's private
                // retained file after the failed adapter returned no handle.
                let entries = fs::read_dir(&root)?.collect::<io::Result<Vec<_>>>()?;
                ensure!(entries.len() <= 1, "unexpected synthetic stage census");
                let bytes = if let Some(entry) = entries.first() {
                    ensure!(
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with(".cloudsync-v2-unclaimed-"),
                        "foreign fixture stage"
                    );
                    fs::read(entry.path())?
                } else {
                    Vec::new()
                };
                Ok((Err(error), bytes))
            }
        }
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
    fn verified_wire_raw_promotion_rejects_actual_held_stage_corruption() -> Result<()> {
        let bytes:Vec<u8>=(0..145).map(|i|(i%251) as u8).collect();
        let (m,objects)=fixture(&bytes,rclone_recipe(false))?;
        let key=codec(&m.context)?;
        let store=FixtureStore::new(&m.context,&objects,Fault::None)?;
        let sealed=key.seal(&m,&m.context,limits())?;
        let owned=tempfile::tempdir()?;let private=owned.path().join("raw-promotion");
        security::create_private(&private)?;let root=private.canonicalize()?;
        let mut actual=read_verified_wire(&store,&key,&sealed,&m.context,WireRoleV2::Data,limits(),&root)?;
        // Own fixture's exact held file only: corrupt one existing byte after
        // original reconstruction, retaining the physical identity/extent.
        actual.file.seek(SeekFrom::Start(0))?;
        actual.file.write_all(&[bytes[0]^0xff])?;actual.file.sync_all()?;
        assert_eq!(actual.file.metadata()?.len(),bytes.len() as u64);
        assert!(actual.verify_readback_and_rewind(&||Ok(())).is_err());
        let mut untouched=[0x7au8;64];
        assert!(actual.read(&mut untouched).is_err());assert_eq!(untouched,[0x7au8;64]);
        assert!(actual.verify_readback_and_rewind(&||Ok(())).is_err());
        Ok(())
    }
    #[test]
    fn verified_wire_v2_reads_actual_owned_raw_wrapper_split_and_empty() -> Result<()> {
        let data: Vec<u8> = (0..145).map(|i| (i % 251) as u8).collect();
        let hash_data = data.clone();
        let hashes = chunk::WireHashes {
            md5: Some(::hex::encode(Md5::digest(&hash_data))),
            sha1: Some(::hex::encode(Sha1::digest(&hash_data))),
            sha256: Some(::hex::encode(Sha256::digest(&hash_data))),
        };
        let cases = [
            (
                hash_data,
                WireRecipeV2::OpenListFolder {
                    part_bytes: 64,
                    prefix: "[openlist_chunk]".into(),
                    suffix: ".jpg".into(),
                    large_only: true,
                    hashes,
                },
            ),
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
            assert_eq!(verified.0, WireRoleV2::Data);
            assert_eq!(verified.1, bytes.len() as u64);
            assert_eq!(verified.2, hash(&bytes));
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
        // Matching planned/actual marker bytes are not evidence that their
        // advertised whole-wire hashes are true; independently hash data.
        for kind in 0..3 {
            let mut hashes = chunk::WireHashes::default();
            match kind {
                0 => hashes.md5 = Some("a".repeat(32)),
                1 => hashes.sha1 = Some("b".repeat(40)),
                _ => hashes.sha256 = Some("c".repeat(64)),
            }
            let recipe = WireRecipeV2::OpenListFolder {
                part_bytes: 64,
                prefix: "[openlist_chunk]".into(),
                suffix: "".into(),
                large_only: false,
                hashes,
            };
            let (manifest, objects) = fixture(&bytes, recipe)?;
            let store = FixtureStore::new(&manifest.context, &objects, Fault::None)?;
            let (result, stage) = read_owned_stage(&store, &key, &manifest)?;
            assert!(result.is_err());
            assert_eq!(stage, bytes);
        }
        // A partial or even full failed private stage is never verified.
        Ok(())
    }
    #[test]
    fn verified_wire_v2_retires_read_handle_after_current_grant_revocation() -> Result<()> {
        let bytes = vec![11u8; 145];
        let (m, objects) = fixture(&bytes, rclone_recipe(false))?;
        let key = codec(&m.context)?;
        let store = FixtureStore::new(&m.context, &objects, Fault::None)?;
        let sealed = key.seal(&m, &m.context, limits())?;
        let owned = tempfile::tempdir()?;
        let path = owned.path().join("private-revocation");
        security::create_private(&path)?;
        let private = path.canonicalize()?;
        let mut wire = read_verified_wire(
            &store,
            &key,
            &sealed,
            &m.context,
            WireRoleV2::Data,
            limits(),
            &private,
        )?;
        let mut out = [0x5au8; 16];
        store.granted.set(false);
        assert!(wire.read(&mut out).is_err());
        assert_eq!(out, [0x5a; 16]);
        store.granted.set(true);
        assert!(wire.read(&mut out).is_err());
        assert_eq!(out, [0x5a; 16]);
        drop(wire);
        let mut wire = read_verified_wire(
            &store,
            &key,
            &sealed,
            &m.context,
            WireRoleV2::Data,
            limits(),
            &private,
        )?;
        // Permit the pre-read check once, then reject the post-read check.
        // The actual file read may already have occurred, but no bytes are
        // copied to the caller's buffer and the capability is retired.
        store.permit_checks_remaining.set(Some(1));
        assert!(wire.read(&mut out).is_err());
        assert_eq!(out, [0x5a; 16]);
        store.permit_checks_remaining.set(None);
        assert!(wire.read(&mut out).is_err());
        assert_eq!(out, [0x5a; 16]);
        drop(wire);
        Ok(())
    }
}
