//! Internal direct logical decode over authenticated V2 wire groups. No
//! new catalog authority, namespace publication, or V1/SDK
//! public contract changes. The only successful result is a live-grant-bound
//! private Read capability, not a path or a write/rename handle.
use crate::{
    large_file_chunk_local::RootLease,
    large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ChunkManifestV2, ManifestContextV2, ManifestLimitsV2, WireRoleV2,
    },
    large_file_chunk_read_v2::{read_verified_wire, VerifiedWireV2},
    logical_object::{Layout, ObjectRef, PlainNaming, Record},
    managed_local_security as security,
    streaming_object::{self, StreamingObjectStore},
};
use anyhow::{ensure, Context, Result};
use std::{
    cell::Cell,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use wps365_sdk::transform::RcloneCrypt;

const META_MAX: usize = 256 * 1024;
// Explicit ordinary operation bound with the unchanged 1GiB V2 manifest cap.
// Future greater-than-1GiB and inter-operation reservation are separate work.
const PRIVATE_OPERATION_MAX: u64 = 8 * 1024 * 1024 * 1024;
const PRIVATE_BUFFER: usize = 64 * 1024;

fn allowed(store: &dyn StreamingObjectStore, ctx: &ManifestContextV2) -> Result<()> {
    ensure!(
        store.permits(&ctx.binding, &ctx.logical_path),
        "private V2 logical scope unavailable or revoked"
    );
    Ok(())
}

#[cfg(test)]
struct ExactWireBridge<'a, S> {
    store: &'a S,
    codec: &'a ChunkManifestCodecV2,
    sealed: &'a [u8],
    ctx: &'a ManifestContextV2,
    record: &'a Record,
    limits: ManifestLimitsV2,
    stage: &'a Path,
    failed: Cell<bool>,
    data_read: Cell<bool>,
    sidecar_read: Cell<bool>,
}
#[cfg(test)]
impl<S: StreamingObjectStore> ExactWireBridge<'_, S> {
    fn check(&self) -> Result<()> {
        ensure!(!self.failed.get(), "private V2 decode bridge retired");
        if let Err(e) = allowed(self.store, self.ctx) {
            self.failed.set(true);
            return Err(e);
        }
        Ok(())
    }
    fn complete(&self) -> Result<()> {
        self.check()?;
        ensure!(
            self.data_read.get() && self.sidecar_read.get() == self.record.sidecar.is_some(),
            "V2 decoder did not consume the exact roles"
        );
        Ok(())
    }
}
#[cfg(test)]
impl<S: StreamingObjectStore> StreamingObjectStore for ExactWireBridge<'_, S> {
    fn permits(&self, b: &crate::allow_roots::Binding, p: &str) -> bool {
        if *b != self.ctx.binding || p != self.ctx.logical_path {
            self.failed.set(true);
            return false;
        }
        self.check().is_ok()
    }
    fn create_immutable_file(&self, _: &ObjectRef, _: &Path) -> Result<()> {
        self.failed.set(true);
        anyhow::bail!("private V2 decode bridge cannot write")
    }
    fn read_immutable(&self, reference: &ObjectRef, out: &mut dyn Write) -> Result<u64> {
        let result = (|| -> Result<u64> {
            self.check()?;
            // V1 decoder requests exact original refs, never individual part
            // paths. Name/id/size must match the sealed role descriptor.
            let (role, seen) = if *reference == self.record.data {
                (WireRoleV2::Data, &self.data_read)
            } else if self.record.sidecar.as_ref() == Some(reference) {
                (WireRoleV2::Sidecar, &self.sidecar_read)
            } else {
                anyhow::bail!("V2 decode requested an unrelated wire reference");
            };
            ensure!(!seen.replace(true), "duplicate V2 decode wire request");
            let mut verified = read_verified_wire(
                self.store,
                self.codec,
                self.sealed,
                self.ctx,
                role,
                self.limits,
                self.stage,
            )?;
            ensure!(
                verified.role() == role
                    && verified.size() == reference.size
                    && verified.digest() == reference.id,
                "V2 decoded role identity mismatch"
            );
            let n = io::copy(&mut verified, out)?;
            self.check()?;
            ensure!(n == reference.size, "V2 decode bridge extent changed");
            Ok(n)
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
    fn read_generation(&self, _: u64, _: usize) -> Result<Vec<u8>> {
        self.failed.set(true);
        anyhow::bail!("private V2 decode bridge cannot read a generation")
    }
    fn publish_generation(&self, _: u64, _: &[u8]) -> Result<()> {
        self.failed.set(true);
        anyhow::bail!("private V2 decode bridge cannot publish")
    }
}

/// Actual sealed logical identity, independently copied to an exclusive
/// current-user stage. No path or write authority is exposed.
#[cfg(test)]
pub(crate) struct VerifiedLogicalV2<'a> {
    store: &'a dyn StreamingObjectStore,
    ctx: ManifestContextV2,
    root: RootLease,
    path: PathBuf,
    id: String,
    file: File,
    len: u64,
    digest: [u8; 32],
    failed: bool,
}
#[cfg(test)]
impl VerifiedLogicalV2<'_> {
    pub(crate) fn len(&self) -> u64 {
        self.len
    }
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }
    fn check(&self) -> Result<()> {
        self.root.verify()?;
        allowed(self.store, &self.ctx)?;
        security::private_file_locked(&self.file)?;
        ensure!(
            security::locked_id(&self.file)? == self.id && self.file.metadata()?.len() == self.len,
            "private V2 logical stage identity changed"
        );
        security::locked_path_matches(&self.file, &self.path)
    }
}
#[cfg(test)]
impl Read for VerifiedLogicalV2<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("private V2 logical reader retired"));
        }
        let result = (|| -> Result<usize> {
            self.check()?;
            let mut private = [0u8; PRIVATE_BUFFER];
            let take = out.len().min(private.len());
            let n = self.file.read(&mut private[..take])?;
            self.check()?;
            out[..n].copy_from_slice(&private[..n]);
            Ok(n)
        })();
        match result {
            Ok(n) => Ok(n),
            Err(_) => {
                self.failed = true;
                Err(io::Error::other("private V2 logical reader unavailable"))
            }
        }
    }
}

/// Authenticated V3 split Raw CompatibleSingle can use the fastest direct held
/// wire capability. Supported Legacy, crypt and compression/sidecar modes
/// use the same authenticated bounded decoder; unknown layouts HOLD.
pub(crate) fn v3_direct_raw_eligible(manifest: &ChunkManifestV2) -> bool {
    let r=&manifest.base;
    let [data]=manifest.groups.as_slice() else {return false;};
    r.version==1
        && matches!(&r.layout,Layout::CompatibleSingle)
        && r.naming==PlainNaming::RcloneNoSuffix
        && !r.content_crypt && r.key_version.is_none() && r.sidecar.is_none()
        && r.logical_size>0 && r.logical_size==r.data.size
        && r.logical_digest==r.data.id && r.logical_name==r.data.wire_name
        && data.role==WireRoleV2::Data && data.original==r.data
        && data.parts.len()>=2 && data.parts.iter().all(|p| p.bytes>0)
}
enum RawWireRead<'a>{#[cfg(test)] Staged(VerifiedWireV2<'a>),Direct(crate::large_file_chunk_read_v2::VerifiedDirectWireV2<'a>)}
pub(crate) struct VerifiedRawLogicalV2<'a> {
    wire: RawWireRead<'a>,
    len: u64,
    digest: [u8;32],
}
impl Read for VerifiedRawLogicalV2<'_> {
    fn read(&mut self, out:&mut[u8])->io::Result<usize>{match &mut self.wire{#[cfg(test)] RawWireRead::Staged(r)=>r.read(out),RawWireRead::Direct(r)=>r.read(out)}}
}
/// Private V3 live logical capability. The transformed stream is first
/// verified to a digest sink over actual held immutable parts, then decoded
/// again from those same held handles by a bounded producer.
pub(crate) struct VerifiedStreamedLogicalV2{body:Box<dyn Read+Send>,len:u64,digest:[u8;32]}
pub(crate) enum VerifiedV3LogicalRead<'a>{
    Raw(VerifiedRawLogicalV2<'a>),
    Streamed(VerifiedStreamedLogicalV2),
}
impl VerifiedV3LogicalRead<'_>{
    pub(crate) fn len(&self)->u64{match self{Self::Raw(r)=>r.len,Self::Streamed(r)=>r.len}}
    pub(crate) fn digest(&self)->[u8;32]{match self{Self::Raw(r)=>r.digest,Self::Streamed(r)=>r.digest}}
}
impl Read for VerifiedV3LogicalRead<'_>{
    fn read(&mut self,out:&mut[u8])->io::Result<usize>{match self{Self::Raw(r)=>r.read(out),Self::Streamed(r)=>r.body.read(out)}}
}
struct CurrentWireRead<'a,R>{input:R,current:&'a dyn Fn()->Result<()>}
impl<R:Read> Read for CurrentWireRead<'_,R>{
 fn read(&mut self,out:&mut[u8])->io::Result<usize>{
  if out.is_empty(){return Ok(0)}
  (||->Result<usize>{(self.current)()?;let mut private=[0u8;PRIVATE_BUFFER];let cap=out.len().min(private.len());
   let n=self.input.read(&mut private[..cap])?;(self.current)()?;out[..n].copy_from_slice(&private[..n]);Ok(n)
  })().map_err(io::Error::other)
 }
}
fn versioned_key<'a>(record:&Record,key:Option<(u32,&'a RcloneCrypt)>)->Result<Option<&'a RcloneCrypt>>{
 match(record.content_crypt,record.key_version,key){
  (true,Some(want),Some((got,key))) if want!=0&&want==got=>Ok(Some(key)),
  (false,None,None)=>Ok(None),_=>anyhow::bail!("V2 direct logical content key version mismatch"),
 }
}
fn decode_direct_roles<R:Read,S:Read>(record:&Record,data:R,side:Option<S>,key:Option<&RcloneCrypt>,limits:ManifestLimitsV2,out:&mut dyn Write)->Result<()>{
 let stream_limits=streaming_object::Limits{max_logical:limits.max_logical,max_stored:limits.max_wire_object,max_metadata:META_MAX};
 match record.layout{
  Layout::CompatibleSingle=>{ensure!(side.is_none(),"direct single has sidecar");streaming_object::verify_single_wire_reader_to(data,record,key,stream_limits,out)},
  Layout::CompatiblePair{..}=>streaming_object::verify_pair_wire_readers_to(data,side.context("direct sidecar absent")?,record,key,stream_limits,out),
  Layout::LegacySingle{..}=>{ensure!(side.is_none(),"direct legacy has sidecar");streaming_object::verify_legacy_wire_reader_to(data,record,key,stream_limits,out)},
 }
}
fn direct_budget(private_stage_root:&Path,sealed_len:usize,quota:u64)->Result<()>{
 let need=128*1024u64+u64::try_from(sealed_len)?;
 ensure!(quota>0&&quota<=PRIVATE_OPERATION_MAX&&need<=quota,"V2 direct logical quota unavailable");
 RootLease::open(private_stage_root)?.verify()
}
/// Actual attached/prospective local candidate logical verification; writes
/// only into caller's explicit sink, never an internal operation body.
pub(crate) fn verify_direct_v2_logical_to(
 store:&impl StreamingObjectStore,codec:&ChunkManifestCodecV2,sealed:&[u8],
 expected:&ManifestContextV2,content_key:Option<(u32,&RcloneCrypt)>,limits:ManifestLimitsV2,
 private_stage_root:&Path,quota:u64,current:&dyn Fn()->Result<()>,out:&mut dyn Write,
)->Result<(u64,[u8;32])>{
 current()?;direct_budget(private_stage_root,sealed.len(),quota)?;
 let m=codec.open(sealed,expected,limits)?;let r=&m.base;let key=versioned_key(r,content_key)?;
 let data=crate::large_file_chunk_read_v2::read_verified_direct_wire_v2(store,codec,sealed,expected,WireRoleV2::Data,limits,private_stage_root,current)?;
 let side=if r.sidecar.is_some(){Some(crate::large_file_chunk_read_v2::read_verified_direct_wire_v2(store,codec,sealed,expected,WireRoleV2::Sidecar,limits,private_stage_root,current)?)}else{None};
 decode_direct_roles(r,CurrentWireRead{input:data,current},side.map(|input|CurrentWireRead{input,current}),key,limits,out)?;
 current()?;allowed(store,expected)?;Ok((r.logical_size,*blake3::Hash::from_hex(&r.logical_digest)?.as_bytes()))
}
/// Full proof before granting a logical Read consumer. Same held part handles
/// are rewound/detached only after actual EOF. The caller MUST gate every
/// delivery with its original object and catalog authority; producer's
/// private bounded queue has no scope publication authority.
pub(crate) fn read_verified_v3_transformed_logical<'a>(
 store:&'a impl StreamingObjectStore,codec:&ChunkManifestCodecV2,sealed:&[u8],
 expected:&ManifestContextV2,content_key:Option<(u32,&RcloneCrypt)>,limits:ManifestLimitsV2,
 private_stage_root:&Path,quota:u64,current:&dyn Fn()->Result<()>,
)->Result<VerifiedV3LogicalRead<'a>>{
 current()?;direct_budget(private_stage_root,sealed.len(),quota)?;
 let m=codec.open(sealed,expected,limits)?;let r=m.base;let key=versioned_key(&r,content_key)?;
 let mut data=crate::large_file_chunk_read_v2::read_verified_direct_wire_v2(store,codec,sealed,expected,WireRoleV2::Data,limits,private_stage_root,current)?;
 let mut side=if r.sidecar.is_some(){Some(crate::large_file_chunk_read_v2::read_verified_direct_wire_v2(store,codec,sealed,expected,WireRoleV2::Sidecar,limits,private_stage_root,current)?)}else{None};
 decode_direct_roles(&r,CurrentWireRead{input:&mut data,current},side.as_mut().map(|input|CurrentWireRead{input,current}),key,limits,&mut io::sink())?;
 current()?;allowed(store,expected)?;
 let data=data.into_rewound_body()?;let side=side.map(|s|s.into_rewound_body()).transpose()?;
 current()?;allowed(store,expected)?;
 let len=r.logical_size;let digest=*blake3::Hash::from_hex(&r.logical_digest)?.as_bytes();let key=key.cloned();
 let body=wps365_sdk::bounded_producer::start(len,blake3::Hash::from_bytes(digest),move|out|{
  decode_direct_roles(&r,data,side,key.as_ref(),limits,out)
 })?;
 Ok(VerifiedV3LogicalRead::Streamed(VerifiedStreamedLogicalV2{body:Box::new(body),len,digest}))
}
/// Authenticate exactly one held wire group and independently read its bytes
/// before returning a Read-only logical capability. No reconstructed stage. This is
/// safe only when authenticated logical and Raw wire identities are identical.
/// The existing V2 manifest cap and 8GiB private-operation ceiling remain.
pub(crate) fn read_verified_v3_raw_logical<'a>(
    store:&'a impl StreamingObjectStore,codec:&ChunkManifestCodecV2,sealed:&[u8],
    expected:&ManifestContextV2,limits:ManifestLimitsV2,private_stage_root:&Path,
    max_private_operation_bytes:u64,current:&dyn Fn()->Result<()>,
)->Result<VerifiedRawLogicalV2<'a>>{
    current()?;allowed(store,expected)?;
    let manifest=codec.open(sealed,expected,limits)?;
    ensure!(v3_direct_raw_eligible(&manifest),"V3 direct Raw layout not admitted");
    ensure!(store.supports_held_immutable_read(),"V3 direct Raw held read unavailable; no reconstruction stage");
    let r=&manifest.base;direct_budget(private_stage_root,sealed.len(),max_private_operation_bytes)?;
    let wire=crate::large_file_chunk_read_v2::read_verified_direct_wire_v2(store,codec,sealed,expected,WireRoleV2::Data,limits,private_stage_root,current)?;
    Ok(VerifiedRawLogicalV2{wire:RawWireRead::Direct(wire),len:r.logical_size,digest:*blake3::Hash::from_hex(&r.logical_digest)?.as_bytes()})
}

// Old synthetic provider fixtures intentionally exercise staged reconstruction
// as a historical compatibility decoder. No production fallback calls this.
#[cfg(test)]
fn fixture_read_v3_raw_legacy_stage<'a>(
    store:&'a impl StreamingObjectStore,
    codec:&ChunkManifestCodecV2,
    sealed:&[u8],
    expected:&ManifestContextV2,
    limits:ManifestLimitsV2,
    private_stage_root:&Path,
    max_private_operation_bytes:u64,
    current:&dyn Fn()->Result<()>,
)->Result<VerifiedRawLogicalV2<'a>>{
    current()?;
    allowed(store,expected)?;
    let manifest=codec.open(sealed,expected,limits)?;
    ensure!(v3_direct_raw_eligible(&manifest),"V3 direct Raw layout not admitted");
    let r=&manifest.base;
    if store.supports_held_immutable_read(){
        let need=128u64.checked_mul(1024).and_then(|n|n.checked_add(sealed.len() as u64)).context("direct private quota overflow")?;
        ensure!(max_private_operation_bytes>0&&max_private_operation_bytes<=PRIVATE_OPERATION_MAX&&need<=max_private_operation_bytes,"direct private quota unavailable");
        let wire=crate::large_file_chunk_read_v2::read_verified_direct_wire_v2(store,codec,sealed,expected,WireRoleV2::Data,limits,private_stage_root,current)?;
        let digest=*blake3::Hash::from_hex(&r.logical_digest)?.as_bytes();
        return Ok(VerifiedRawLogicalV2{wire:RawWireRead::Direct(wire),len:r.logical_size,digest});
    }
    let need=r.logical_size.checked_add(128*1024)
        .and_then(|n|n.checked_add(u64::try_from(sealed.len()).ok()?))
        .context("V3 direct Raw private quota overflow")?;
    ensure!(max_private_operation_bytes>0
        && max_private_operation_bytes<=PRIVATE_OPERATION_MAX
        && need<=max_private_operation_bytes,"V3 direct Raw private quota unavailable");
    let parent=RootLease::open(private_stage_root)?;
    ensure!(fs2::available_space(private_stage_root)? >= need,"V3 direct Raw private stage space");
    current()?;
    allowed(store,expected)?;
    let (stage,root)=fresh_operation(private_stage_root,&parent,store,expected)?;
    root.verify()?;current()?;
    let mut wire=read_verified_wire(store,codec,sealed,expected,WireRoleV2::Data,limits,&stage)?;
    ensure!(wire.role()==WireRoleV2::Data && wire.size()==r.logical_size
        && wire.digest()==r.logical_digest,"V3 direct Raw wire/logical identity differs");
    current()?;
    wire.verify_readback_and_rewind(current)?;
    root.verify()?;parent.verify()?;allowed(store,expected)?;current()?;
    let digest=*blake3::Hash::from_hex(&r.logical_digest)?.as_bytes();
    Ok(VerifiedRawLogicalV2{wire:RawWireRead::Staged(wire),len:r.logical_size,digest})
}

#[cfg(test)]
fn nonce() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("decode stage randomness: {e}"))?;
    Ok(b.iter().map(|v| format!("{v:02x}")).collect())
}

// Create a fresh individually owned operation directory. The exact generated
// stage/operation-*/private shape permits the existing restricted native
// decoder-input owner check, including the known Windows default-owner case.
// No old stage is reused, no path is removed, no false claim of orphan cleanup.
#[cfg(test)]
fn fresh_operation(
    parent: &Path,
    parent_lease: &RootLease,
    store: &dyn StreamingObjectStore,
    ctx: &ManifestContextV2,
) -> Result<(PathBuf, RootLease)> {
    let mut p = parent.to_owned();
    let mut lease = None;
    let names = [
        format!(".cloudsync-v2-decode-{}", nonce()?),
        "stage".into(),
        format!("operation-{}", nonce()?),
        "private".into(),
    ];
    for name in names {
        allowed(store, ctx)?;
        parent_lease.verify()?;
        if let Some(held) = &lease {
            RootLease::verify(held)?;
        }
        p.push(name);
        security::create_private(&p)?;
        let child = RootLease::open(&p)?;
        child.verify()?;
        allowed(store, ctx)?;
        lease = Some(child);
    }
    Ok((p, lease.context("missing private V2 operation lease")?))
}
#[cfg(test)]
fn private_requirement(record: &Record, sealed_len: usize) -> Result<u64> {
    let wire = record
        .data
        .size
        .checked_add(record.sidecar.as_ref().map_or(0, |r| r.size))
        .context("V2 wire size overflow")?;
    // Reconstructed wire retained in this operation, V1 fetch and unseal
    // stages, then decoder output and final independent private copy.
    wire.checked_mul(3)
        .and_then(|n| n.checked_add(record.logical_size.checked_mul(2)?))
        .and_then(|n| n.checked_add(128 * 1024)) // bounded group marker allowance
        .and_then(|n| n.checked_add(u64::try_from(sealed_len).ok()?))
        .context("V2 private read stage quota overflow")
}

/// Verify the complete V2 wire and decode the unmodified embedded V1 record.
/// The optional content key is explicitly version-bound; a manifest key is
/// not itself content authorization. The operation root must be canonical,
/// private NTFS. The independent quota is a conservative per-operation check,
/// not an atomic disk reservation or a retained-stage cleanup policy.
#[cfg(test)]
pub(crate) fn read_verified_logical<'a>(
    store: &'a impl StreamingObjectStore,
    codec: &ChunkManifestCodecV2,
    sealed: &[u8],
    expected: &ManifestContextV2,
    content_key: Option<(u32, &RcloneCrypt)>,
    limits: ManifestLimitsV2,
    private_stage_root: &Path,
    max_private_operation_bytes: u64,
) -> Result<VerifiedLogicalV2<'a>> {
    allowed(store, expected)?;
    let manifest = codec.open(sealed, expected, limits)?;
    let r = &manifest.base;
    let key = match (r.content_crypt, r.key_version, content_key) {
        (true, Some(want), Some((got, key))) if want != 0 && want == got => Some(key),
        (false, None, None) => None,
        _ => anyhow::bail!("V2 logical content key version mismatch"),
    };
    let need = private_requirement(r, sealed.len())?;
    ensure!(
        max_private_operation_bytes > 0
            && max_private_operation_bytes <= PRIVATE_OPERATION_MAX
            && need <= max_private_operation_bytes,
        "V2 private read operation quota unavailable"
    );
    let parent = RootLease::open(private_stage_root)?;
    ensure!(
        fs2::available_space(private_stage_root)? >= need,
        "V2 private read operation free space"
    );
    allowed(store, expected)?;
    let (stage, root) = fresh_operation(private_stage_root, &parent, store, expected)?;
    root.verify()?;
    let bridge = ExactWireBridge {
        store,
        codec,
        sealed,
        ctx: expected,
        record: r,
        limits,
        stage: &stage,
        failed: Cell::new(false),
        data_read: Cell::new(false),
        sidecar_read: Cell::new(false),
    };
    let decoded = streaming_object::decode_record(
        &bridge,
        r,
        key,
        streaming_object::Limits {
            max_logical: limits.max_logical,
            max_stored: limits.max_wire_object,
            max_metadata: META_MAX,
        },
        &stage,
    )?;
    bridge.complete()?;
    let digest = *blake3::Hash::from_hex(&r.logical_digest)?.as_bytes();
    ensure!(
        decoded.len() == r.logical_size && decoded.digest() == digest,
        "V2 embedded decoder returned a different logical identity"
    );
    // Existing SDK private decoder stage may have the Windows current
    // default owner. Only the exact own operation and existing restricted
    // owner/DACL qualification are accepted, never change its ACL/owner.
    let source = decoded.path();
    ensure!(
        source.parent() == Some(stage.as_path()),
        "V2 decoded source escaped operation"
    );
    root.verify()?;
    let mut input = security::open_regular_read(source)?;
    let input_id = security::locked_id(&input)?;
    let check_input = |f: &File| -> Result<()> {
        root.verify()?;
        allowed(store, expected)?;
        security::managed_decoded_input_owner(f, source)?;
        ensure!(
            security::locked_id(f)? == input_id && f.metadata()?.len() == r.logical_size,
            "V2 decoded input identity changed"
        );
        security::locked_path_matches(f, source)
    };
    check_input(&input)?;
    let path = stage.join(format!(".cloudsync-v2-logical-unclaimed-{}", nonce()?));
    let mut file = security::open_move_locked(&path, true)?;
    security::private_file_locked(&file)?;
    let id = security::locked_id(&file)?;
    let mut h = blake3::Hasher::new();
    let mut n = 0u64;
    let mut buf = [0u8; PRIVATE_BUFFER];
    loop {
        check_input(&input)?;
        let k = input.read(&mut buf)?;
        check_input(&input)?;
        if k == 0 {
            break;
        }
        n = n
            .checked_add(k as u64)
            .context("V2 logical copy overflow")?;
        ensure!(
            n <= r.logical_size,
            "V2 logical copy exceeds authenticated extent"
        );
        file.write_all(&buf[..k])?;
        h.update(&buf[..k]);
        allowed(store, expected)?;
    }
    ensure!(
        n == r.logical_size && h.finalize().as_bytes() == &digest,
        "private V2 logical copy digest or extent differs"
    );
    file.sync_all()?;
    check_input(&input)?;
    drop(input);
    drop(decoded);
    // Independently read back the final held new file, not the SDK path.
    file.seek(SeekFrom::Start(0))?;
    let mut actual = blake3::Hasher::new();
    let mut count = 0u64;
    loop {
        root.verify()?;
        allowed(store, expected)?;
        let k = file.read(&mut buf)?;
        allowed(store, expected)?;
        if k == 0 {
            break;
        }
        count = count
            .checked_add(k as u64)
            .context("V2 logical readback overflow")?;
        ensure!(count <= n, "V2 logical readback exceeded extent");
        actual.update(&buf[..k]);
    }
    ensure!(
        count == n && actual.finalize().as_bytes() == &digest,
        "private V2 logical stage readback differs"
    );
    file.seek(SeekFrom::Start(0))?;
    let verified = VerifiedLogicalV2 {
        store,
        ctx: expected.clone(),
        root,
        path,
        id,
        file,
        len: n,
        digest,
        failed: false,
    };
    verified.check()?;
    Ok(verified)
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
        logical_object::{Layout, PlainNaming, StreamMode},
        repository_key_codec::PublicParameters,
    };
    use std::{
        collections::BTreeMap,
        fs::{self, OpenOptions},
        io::Cursor,
    };
    use wps365_sdk::transform::{self, ExpectedLogical};

    const OP_QUOTA: u64 = 8 * 1024 * 1024;
    fn limits() -> ManifestLimitsV2 {
        ManifestLimitsV2 {
            max_logical: 256 * 1024,
            max_wire_object: 512 * 1024,
            max_part: 4096,
            max_members: 128,
            max_physical_bytes: 1024 * 1024,
            max_name_bytes: 255,
        }
    }
    fn ctx() -> ManifestContextV2 {
        ManifestContextV2 {
            binding: Binding::new("managed-local", "synthetic-decode", "synthetic-root").unwrap(),
            repo_id: "1".repeat(64),
            logical_id: "2".repeat(64),
            proposal_id: "3".repeat(64),
            logical_path: "payload.bin".into(),
            expected_catalog_generation: 3,
            object_generation: 1,
        }
    }
    fn codec(c: &ManifestContextV2) -> Result<ChunkManifestCodecV2> {
        ChunkManifestCodecV2::new(
            "synthetic-manifest-master",
            &PublicParameters {
                scheme: 1,
                salt: [7; 32],
                key_version: 1,
            },
            &c.binding,
            &c.repo_id,
        )
    }
    fn hash(b: &[u8]) -> String {
        blake3::hash(b).to_hex().to_string()
    }
    fn private_fixture(parent: &Path, name: &str) -> Result<PathBuf> {
        let p = parent.join(name);
        security::create_private(&p)?;
        Ok(p.canonicalize()?)
    }
    fn actual_encoded(
        c: &ManifestContextV2,
        input: &[u8],
        mode: StreamMode,
        key: Option<&RcloneCrypt>,
        dir: &Path,
    ) -> Result<(Record, Vec<(ObjectRef, Vec<u8>)>)> {
        let prepared = streaming_object::prepare_stream(
            c.binding.clone(),
            &c.logical_path,
            Cursor::new(input),
            ExpectedLogical {
                len: input.len() as u64,
                blake3: *blake3::hash(input).as_bytes(),
            },
            mode,
            if key.is_some() {
                PlainNaming::RcloneBinSuffix
            } else {
                PlainNaming::RcloneNoSuffix
            },
            key.is_some(),
            key,
            key.map(|_| 1),
            1,
            streaming_object::Limits {
                max_logical: limits().max_logical,
                max_stored: limits().max_wire_object,
                max_metadata: META_MAX,
            },
            dir,
        )?;
        let record = prepared.record().clone();
        let wires = streaming_object::fixture_prepared_wire_v2(&prepared)?;
        Ok((record, wires))
    }
    fn make_manifest(
        c: &ManifestContextV2,
        base: Record,
        wires: &[(ObjectRef, Vec<u8>)],
    ) -> Result<(ChunkManifestV2, BTreeMap<String, Vec<u8>>)> {
        let mut groups = Vec::new();
        let mut objects = BTreeMap::new();
        let mut add = |b: &[u8]| -> Result<String> {
            let id = hash(b);
            if let Some(old) = objects.insert(id.clone(), b.to_vec()) {
                ensure!(old == b, "fixture immutable ID collision");
            }
            Ok(id)
        };
        for (index, (reference, bytes)) in wires.iter().enumerate() {
            ensure!(
                reference.size == bytes.len() as u64 && reference.id == hash(bytes),
                "fixture encoded wire mismatch"
            );
            // Rclone split for substantive data and ordinary exact sidecar.
            // This is authenticated internal grouping, no external publication.
            let recipe = if index == 0 && reference.size > 4096 {
                WireRecipeV2::RcloneSimpleJson {
                    part_bytes: 4096,
                    pattern: "*.rclone_chunk.###".into(),
                    start_from: 1,
                    txn: Some("abcd1234".into()),
                    small_wrapper: false,
                    hashes: chunk::WireHashes::default(),
                }
            } else {
                WireRecipeV2::Plain
            };
            let mut group = WireGroupV2 {
                role: if index == 0 {
                    WireRoleV2::Data
                } else {
                    WireRoleV2::Sidecar
                },
                original: reference.clone(),
                recipe,
                parts: Vec::new(),
                markers: Vec::new(),
            };
            let plan = group.plan(limits())?;
            for part in plan.parts() {
                let start = usize::try_from(part.offset)?;
                let end = start
                    .checked_add(usize::try_from(part.size)?)
                    .context("fixture extent")?;
                let id = add(bytes.get(start..end).context("fixture wire extent")?)?;
                group.parts.push(DataPartV2 {
                    path: part.path.clone(),
                    offset: part.offset,
                    bytes: part.size,
                    id,
                });
            }
            for marker in plan.markers() {
                let id = add(&marker.bytes)?;
                group.markers.push(MarkerRefV2 {
                    path: marker.path.clone(),
                    bytes: marker.bytes.len() as u64,
                    id,
                });
            }
            groups.push(group);
        }
        let m = ChunkManifestV2 {
            version: 2,
            seal_key_version: 1,
            context: c.clone(),
            base,
            groups,
        };
        m.validate(c, limits())?;
        Ok((m, objects))
    }
    struct TestStore {
        dir: tempfile::TempDir,
        ctx: ManifestContextV2,
        grant: Cell<bool>,
        remaining: Cell<Option<usize>>,
        reads: Cell<usize>,
    }
    impl TestStore {
        fn new(c: &ManifestContextV2, data: &BTreeMap<String, Vec<u8>>) -> Result<Self> {
            let dir = tempfile::tempdir()?;
            for (id, bytes) in data {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dir.path().join(id))?;
                f.write_all(bytes)?;
                f.sync_all()?;
            }
            Ok(Self {
                dir,
                ctx: c.clone(),
                grant: Cell::new(true),
                remaining: Cell::new(None),
                reads: Cell::new(0),
            })
        }
    }
    impl StreamingObjectStore for TestStore {
        fn permits(&self, b: &Binding, p: &str) -> bool {
            if let Some(n) = self.remaining.get() {
                if n == 0 {
                    return false;
                }
                self.remaining.set(Some(n - 1));
            }
            self.grant.get() && *b == self.ctx.binding && p == self.ctx.logical_path
        }
        fn create_immutable_file(&self, _: &ObjectRef, _: &Path) -> Result<()> {
            anyhow::bail!("synthetic decode must not write immutable objects")
        }
        fn read_immutable(&self, r: &ObjectRef, w: &mut dyn Write) -> Result<u64> {
            ensure!(
                r.wire_name == r.id && r.id.len() == 64,
                "unexpected nonopaque store lookup"
            );
            self.reads.set(self.reads.get() + 1);
            Ok(io::copy(&mut File::open(self.dir.path().join(&r.id))?, w)?)
        }
        fn read_generation(&self, _: u64, _: usize) -> Result<Vec<u8>> {
            anyhow::bail!("synthetic decode must not read generation")
        }
        fn publish_generation(&self, _: u64, _: &[u8]) -> Result<()> {
            anyhow::bail!("synthetic decode must not publish generation")
        }
    }
    fn source_data() -> Vec<u8> {
        // An approximately 4KiB nontrivial repeated block; compression is
        // useful but each mode still consumes actual SDK encoder output.
        let mut x = 0x1234_5678u32;
        let block: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        block.repeat(16)
    }
    fn retained_stage_files(root:&Path)->Result<Vec<(String,u64)>>{
        let mut stack=vec![root.to_owned()];let mut files=Vec::new();
        while let Some(dir)=stack.pop(){
            for entry in fs::read_dir(dir)?{
                let entry=entry?;
                if entry.file_type()?.is_dir(){stack.push(entry.path());}
                else{
                    ensure!(entry.file_type()?.is_file(),"unexpected private fixture stage");
                    files.push((entry.file_name().into_string().map_err(|_|anyhow::anyhow!("fixture stage name"))?,entry.metadata()?.len()));
                }
            }
        }
        Ok(files)
    }
    #[test]
    fn private_v3_raw_uses_one_held_wire_stage_without_decoder_copy() -> Result<()> {
        let owned=tempfile::tempdir()?;
        let encode=private_fixture(owned.path(),"encode")?;
        let out=private_fixture(owned.path(),"raw-one-stage")?;
        let c=ctx();let mk=codec(&c)?;let data=source_data();
        let (base,wires)=actual_encoded(&c,&data,StreamMode::Raw,None,&encode)?;
        let (manifest,objects)=make_manifest(&c,base,&wires)?;
        assert!(v3_direct_raw_eligible(&manifest));
        let sealed=mk.seal(&manifest,&c,limits())?;
        let store=TestStore::new(&c,&objects)?;
        let quota=manifest.base.logical_size+128*1024+sealed.len() as u64;
        assert!(private_requirement(&manifest.base,sealed.len())?>quota);
        let checks=Cell::new(0usize);
        let guard=||{checks.set(checks.get()+1);Ok(())};
        assert!(read_verified_v3_raw_logical(&store,&mk,&sealed,&c,limits(),&out,quota,&guard).is_err());
        assert!(fs::read_dir(&out)?.next().is_none());
        let raw=fixture_read_v3_raw_legacy_stage(&store,&mk,&sealed,&c,limits(),&out,quota,&guard)?;
        let mut reader=VerifiedV3LogicalRead::Raw(raw);
        assert_eq!(reader.len(),data.len() as u64);
        assert_eq!(reader.digest(),*blake3::hash(&data).as_bytes());
        let reads=manifest.groups[0].parts.len()+manifest.groups[0].markers.len();
        assert_eq!(store.reads.get(),reads);
        let files=retained_stage_files(&out)?;
        assert_eq!(files.len(),1);
        assert!(files[0].0.starts_with(".cloudsync-v2-unclaimed-"));
        assert_eq!(files[0].1,data.len() as u64);
        assert!(checks.get()>5); // independent actual held readback was fenced
        let mut actual=Vec::new();reader.read_to_end(&mut actual)?;
        assert_eq!(actual,data);
        assert_eq!(store.reads.get(),reads); // no decoder bridge reconstruction
        assert_eq!(retained_stage_files(&out)?,files);
        Ok(())
    }

    #[test]
    fn private_v3_raw_direct_rejects_transform_quota_and_current_drift() -> Result<()> {
        let owned=tempfile::tempdir()?;
        let encode=private_fixture(owned.path(),"encode")?;
        let out=private_fixture(owned.path(),"raw-held-denied")?;
        let c=ctx();let mk=codec(&c)?;let data=source_data();
        let key=RcloneCrypt::new("synthetic-direct-raw-exclusion",None)?;
        for (mode,crypt) in [(StreamMode::Raw,true),(StreamMode::Gzip,false)]{
            let (base,wires)=actual_encoded(&c,&data,mode,crypt.then_some(&key),&encode)?;
            let (manifest,objects)=make_manifest(&c,base,&wires)?;
            assert!(!v3_direct_raw_eligible(&manifest));
            let sealed=mk.seal(&manifest,&c,limits())?;let store=TestStore::new(&c,&objects)?;
            assert!(fixture_read_v3_raw_legacy_stage(&store,&mk,&sealed,&c,limits(),&out,OP_QUOTA,&||Ok(())).is_err());
            assert_eq!(store.reads.get(),0);
        }
        assert!(fs::read_dir(&out)?.next().is_none());
        let (base,wires)=actual_encoded(&c,&data,StreamMode::Raw,None,&encode)?;
        let (manifest,objects)=make_manifest(&c,base,&wires)?;
        let sealed=mk.seal(&manifest,&c,limits())?;let store=TestStore::new(&c,&objects)?;
        let quota=manifest.base.logical_size+128*1024+sealed.len() as u64;
        assert!(fixture_read_v3_raw_legacy_stage(&store,&mk,&sealed,&c,limits(),&out,quota-1,&||Ok(())).is_err());
        assert_eq!(store.reads.get(),0);assert!(fs::read_dir(&out)?.next().is_none());
        // Drift after actual immutable reconstruction but before the held raw
        // file's independent readback must never expose a logical capability.
        let calls=Cell::new(0usize);
        let current=||->Result<()>{let n=calls.get()+1;calls.set(n);ensure!(n<5,"synthetic current catalog drift");Ok(())};
        assert!(fixture_read_v3_raw_legacy_stage(&store,&mk,&sealed,&c,limits(),&out,quota,&current).is_err());
        assert_eq!(store.reads.get(),manifest.groups[0].parts.len()+manifest.groups[0].markers.len());
        assert_eq!(retained_stage_files(&out)?.len(),1);
        let live=private_fixture(owned.path(),"raw-held-live")?;
        let mut actual=fixture_read_v3_raw_legacy_stage(&store,&mk,&sealed,&c,limits(),&live,quota,&||Ok(()))?;
        let mut first=[0u8;1];actual.read_exact(&mut first)?;assert_eq!(first,[data[0]]);
        store.grant.set(false);let mut next=[0x7au8;64];
        assert!(actual.read(&mut next).is_err());assert_eq!(next,[0x7au8;64]);
        store.grant.set(true);assert!(actual.read(&mut next).is_err());assert_eq!(next,[0x7au8;64]);
        Ok(())
    }
    #[test]
    fn private_v2_logical_decodes_actual_raw_crypt_gzip_zstd_and_empty() -> Result<()> {
        let owned = tempfile::tempdir()?;
        let encode = private_fixture(owned.path(), "encode")?;
        let out = private_fixture(owned.path(), "unclaimed")?;
        let c = ctx();
        let mk = codec(&c)?;
        let key = RcloneCrypt::new("synthetic-content-key", None)?;
        let data = source_data();
        for (input, mode, crypt) in [
            (data.as_slice(), StreamMode::Raw, false),
            (data.as_slice(), StreamMode::Raw, true),
            (data.as_slice(), StreamMode::Gzip, false),
            (data.as_slice(), StreamMode::Zstd, true),
            (&[][..], StreamMode::Raw, false),
        ] {
            let (base, wires) = actual_encoded(&c, input, mode, crypt.then_some(&key), &encode)?;
            match mode {
                StreamMode::Raw => assert_eq!(base.layout, Layout::CompatibleSingle),
                StreamMode::Gzip => assert_eq!(
                    base.layout,
                    Layout::CompatiblePair {
                        actual_mode: transform::RCLONE_COMPRESS_MODE_GZIP
                    }
                ),
                StreamMode::Zstd => assert_eq!(
                    base.layout,
                    Layout::CompatiblePair {
                        actual_mode: transform::RCLONE_COMPRESS_MODE_ZSTD
                    }
                ),
            }
            let (m, objects) = make_manifest(&c, base, &wires)?;
            let sealed = mk.seal(&m, &c, limits())?;
            let store = TestStore::new(&c, &objects)?;
            let mut result = read_verified_logical(
                &store,
                &mk,
                &sealed,
                &c,
                crypt.then_some((1, &key)),
                limits(),
                &out,
                OP_QUOTA,
            )?;
            assert_eq!(result.len(), input.len() as u64);
            assert_eq!(result.digest(), *blake3::hash(input).as_bytes());
            let mut bytes = Vec::new();
            result.read_to_end(&mut bytes)?;
            assert_eq!(bytes, input);
            assert!(store.reads.get() > 0);
        }
        Ok(())
    }
    #[test]
    fn private_v2_logical_rejects_wrong_key_sidecar_digest_quota_and_revocation() -> Result<()> {
        let owned = tempfile::tempdir()?;
        let encode = private_fixture(owned.path(), "encode")?;
        let out = private_fixture(owned.path(), "unclaimed")?;
        let c = ctx();
        let mk = codec(&c)?;
        let key = RcloneCrypt::new("synthetic-content-key", None)?;
        let wrong = RcloneCrypt::new("synthetic-wrong-key", None)?;
        let data = source_data();
        let (base, wires) = actual_encoded(&c, &data, StreamMode::Raw, Some(&key), &encode)?;
        let (m, objects) = make_manifest(&c, base, &wires)?;
        let sealed = mk.seal(&m, &c, limits())?;
        let store = TestStore::new(&c, &objects)?;
        let root_count = fs::read_dir(&out)?.count();
        assert!(
            read_verified_logical(&store, &mk, &sealed, &c, None, limits(), &out, OP_QUOTA)
                .is_err()
        );
        assert!(read_verified_logical(
            &store,
            &mk,
            &sealed,
            &c,
            Some((2, &key)),
            limits(),
            &out,
            OP_QUOTA
        )
        .is_err());
        assert!(read_verified_logical(
            &store,
            &mk,
            &sealed,
            &c,
            Some((1, &key)),
            limits(),
            &out,
            1
        )
        .is_err());
        assert_eq!(store.reads.get(), 0);
        assert_eq!(fs::read_dir(&out)?.count(), root_count);
        assert!(read_verified_logical(
            &store,
            &mk,
            &sealed,
            &c,
            Some((1, &wrong)),
            limits(),
            &out,
            OP_QUOTA
        )
        .is_err());

        let (mut base, mut wires) = actual_encoded(&c, &data, StreamMode::Gzip, None, &encode)?;
        assert_eq!(
            base.layout,
            Layout::CompatiblePair {
                actual_mode: transform::RCLONE_COMPRESS_MODE_GZIP
            }
        );
        let mut bad_digest = base.clone();
        bad_digest.logical_digest = hash(b"wrong logical digest");
        let (m, objects) = make_manifest(&c, bad_digest, &wires)?;
        let sealed_bad = mk.seal(&m, &c, limits())?;
        let bad = TestStore::new(&c, &objects)?;
        assert!(
            read_verified_logical(&bad, &mk, &sealed_bad, &c, None, limits(), &out, OP_QUOTA)
                .is_err()
        );
        // Actual immutable member and complete wire digest are consistent,
        // but the authenticated sidecar content disagrees with logical mode.
        let mut metadata: transform::RcloneObjectMetadata = serde_json::from_slice(&wires[1].1)?;
        assert_eq!(metadata.size, i64::try_from(data.len())?);
        metadata.size = metadata
            .size
            .checked_add(1)
            .context("synthetic sidecar size")?;
        wires[1].1 = serde_json::to_vec(&metadata)?;
        let wrong: transform::RcloneObjectMetadata = serde_json::from_slice(&wires[1].1)?;
        assert_eq!(wrong.size, i64::try_from(data.len())? + 1);
        let side_id = hash(&wires[1].1);
        let side_size = wires[1].1.len() as u64;
        wires[1].0.id = side_id;
        wires[1].0.size = side_size;
        base.sidecar = Some(wires[1].0.clone());
        let (m, objects) = make_manifest(&c, base, &wires)?;
        let sealed_bad = mk.seal(&m, &c, limits())?;
        let bad = TestStore::new(&c, &objects)?;
        assert!(
            read_verified_logical(&bad, &mk, &sealed_bad, &c, None, limits(), &out, OP_QUOTA)
                .is_err()
        );

        let mut result = read_verified_logical(
            &store,
            &mk,
            &sealed,
            &c,
            Some((1, &key)),
            limits(),
            &out,
            OP_QUOTA,
        )?;
        store.grant.set(false);
        let mut caller = [0xaa; 32];
        assert!(result.read(&mut caller).is_err());
        assert_eq!(caller, [0xaa; 32]);
        store.grant.set(true);
        assert!(result.read(&mut caller).is_err());
        drop(result);
        let mut result = read_verified_logical(
            &store,
            &mk,
            &sealed,
            &c,
            Some((1, &key)),
            limits(),
            &out,
            OP_QUOTA,
        )?;
        store.remaining.set(Some(1)); // before read allowed, post-read denied.
        assert!(result.read(&mut caller).is_err());
        assert_eq!(caller, [0xaa; 32]);
        store.remaining.set(None);
        assert!(result.read(&mut caller).is_err());
        assert_eq!(caller, [0xaa; 32]);
        Ok(())
    }
}
