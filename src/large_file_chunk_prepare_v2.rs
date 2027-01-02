//! Internal private wire-component preparation. The prepared V1 transform
//! remains unchanged; this module only validates and stages a prospective V2
//! immutable group. No provider mutation, catalog activation, physical
//! namespace publication, overwrite, public path or writable handle.
#[cfg(test)]
use crate::allow_roots::Binding;
use crate::{
    large_file_chunk::{Plan, WireHashers, WireHashes},
    large_file_chunk_local::RootLease,
    large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ChunkManifestV2, DataPartV2, ManifestContextV2, ManifestLimitsV2,
        MarkerRefV2, WireGroupV2, WireRecipeV2, WireRoleV2, SEALED_V2_MAX,
    },
    logical_object::ObjectRef,
    managed_local_security as security,
    streaming_object::{PreparedStream, PreparedWireSourceV2, StreamingObjectStore},
};
use anyhow::{ensure, Context, Result};
#[cfg(test)]
use protocol_digest::{Digest as _, Md5, Sha1, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const BUFFER: usize = 64 * 1024;

fn permit(store: &dyn StreamingObjectStore, ctx: &ManifestContextV2) -> Result<()> {
    ensure!(
        store.permits(&ctx.binding, &ctx.logical_path),
        "V2 preparation scope denied or revoked"
    );
    Ok(())
}
fn nonce() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("V2 stage randomness: {e}"))?;
    Ok(b.iter().map(|v| format!("{v:02x}")).collect())
}
fn hash(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
struct WholeHash {
    strong: blake3::Hasher,
    wire: WireHashers,
}
impl WholeHash {
    fn new(expected: &WireHashes) -> Self {
        Self {
            strong: blake3::Hasher::new(),
            wire: WireHashers::declared(expected),
        }
    }
    fn update(&mut self, b: &[u8]) {
        self.strong.update(b);
        self.wire.update(b);
    }
    fn finish(self, expected: &WireHashes, original: &ObjectRef) -> Result<()> {
        ensure!(
            self.strong.finalize().to_hex().as_str() == original.id
                && self.wire.finish() == *expected,
            "V2 original or advertised wire digest differs"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreparedMemberKindV2 {
    DataPart,
    Marker,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreparedMemberKeyV2 {
    pub(crate) role: WireRoleV2,
    pub(crate) kind: PreparedMemberKindV2,
    pub(crate) index: usize,
}
struct GeneratedMarker{path:PathBuf,id:String,file:File}
impl GeneratedMarker{
 fn check(&self,reference:&ObjectRef,root:&RootLease)->Result<()>{root.verify()?;security::private_file_locked(&self.file)?;
  ensure!(security::locked_id(&self.file)?==self.id&&self.file.metadata()?.len()==reference.size,"V2 generated marker changed");
  security::locked_path_matches(&self.file,&self.path)
 }
}
impl Drop for GeneratedMarker{fn drop(&mut self){
 if security::locked_id(&self.file).is_ok_and(|id|id==self.id)&&security::locked_path_matches(&self.file,&self.path).is_ok(){let _=security::delete_locked(&self.file);}
}}
enum MemberBacking{Range{role_index:usize,offset:u64},Marker(GeneratedMarker)}
struct Member{key:PreparedMemberKeyV2,reference:ObjectRef,backing:MemberBacking}
impl Member{
 fn check(&self,root:&RootLease,originals:&[HeldOriginal<'_>])->Result<()> {
  root.verify()?;
  match &self.backing{
   MemberBacking::Range{role_index,offset}=>{let original=originals.get(*role_index).context("V2 original role unavailable")?;
    original.input.check()?;ensure!(offset.checked_add(self.reference.size).is_some_and(|end|end<=original.input.reference().size),"V2 original member extent changed");Ok(())},
   MemberBacking::Marker(marker)=>marker.check(&self.reference,root),
  }
 }
}
fn member_file(root: &Path) -> Result<(PathBuf, File, String)> {
    let path = root.join(format!(".cloudsync-v2-member-{}", nonce()?));
    let file = security::open_move_locked(&path, true)?;
    let checked=(||->Result<String>{security::private_file_locked(&file)?;let id=security::locked_id(&file)?;security::locked_path_matches(&file,&path)?;Ok(id)})();
    let id=match checked{Ok(id)=>id,Err(e)=>{let _=security::delete_locked(&file);return Err(e)}};
    Ok((path, file, id))
}
struct StageDirCleanup{path:PathBuf,id:String}
impl Drop for StageDirCleanup{fn drop(&mut self){if security::identity(&self.path,true).is_ok_and(|x|x==self.id){let _=std::fs::remove_dir(&self.path);}}}
struct HeldOriginal<'a> {
    input: PreparedWireSourceV2<'a>,
}
fn verify_marker_bytes(
 marker:&mut GeneratedMarker,reference:&ObjectRef,root:&RootLease,
 store:&dyn StreamingObjectStore,ctx:&ManifestContextV2,
)->Result<()> {
 marker.check(reference,root)?;permit(store,ctx)?;
 marker.file.seek(SeekFrom::Start(0))?;
 let mut h=blake3::Hasher::new();let mut n=0u64;let mut buf=[0u8;BUFFER];
 loop{permit(store,ctx)?;let count=marker.file.read(&mut buf)?;permit(store,ctx)?;if count==0{break}
  n=n.checked_add(count as u64).context("V2 marker readback overflow")?;ensure!(n<=reference.size,"V2 marker readback extent");h.update(&buf[..count]);}
 ensure!(n==reference.size&&h.finalize().to_hex().as_str()==reference.id,"V2 generated marker actual readback differs");
 marker.file.seek(SeekFrom::Start(0))?;marker.check(reference,root)?;permit(store,ctx)
}
fn opaque(id: String, size: u64) -> ObjectRef {
    ObjectRef {
        wire_name: id.clone(),
        id,
        size,
    }
}

// This structural placeholder is never sealed, exposed, or used as an
// immutable member reference. Every DataPart ID is replaced from actual
// staged bytes and verified readback before final sealing.
fn prospective_group(
    role: WireRoleV2,
    original: &ObjectRef,
    recipe: WireRecipeV2,
    limits: ManifestLimitsV2,
) -> Result<(WireGroupV2, Plan)> {
    let mut group = WireGroupV2 {
        role,
        original: original.clone(),
        recipe,
        parts: Vec::new(),
        markers: Vec::new(),
    };
    let plan = group.plan(limits)?;
    for p in plan.parts() {
        group.parts.push(DataPartV2 {
            path: p.path.clone(),
            offset: p.offset,
            bytes: p.size,
            id: original.id.clone(),
        });
    }
    for marker in plan.markers() {
        group.markers.push(MarkerRefV2 {
            path: marker.path.clone(),
            bytes: marker.bytes.len() as u64,
            id: hash(&marker.bytes),
        });
    }
    Ok((group, plan))
}

fn prepare_group<'a>(
    prepared: &PreparedStream,
    group: &mut WireGroupV2,
    role_index:usize,
    plan: &Plan,
    source_path: &Path,
    source: &RootLease,
    stage_path: &Path,
    stage: &RootLease,
    store: &'a dyn StreamingObjectStore,
    ctx: &ManifestContextV2,
    members: &mut Vec<Member>,
) -> Result<HeldOriginal<'a>> {
    let mut input = prepared.open_wire_source_v2(group.role, source_path, store, ctx)?;
    let reference = input.reference().clone();
    ensure!(
        reference == group.original,
        "V2 original prepared wire reference differs"
    );
    let role = group.role;
    let check = |input: &PreparedWireSourceV2<'_>| -> Result<()> {
        permit(store, ctx)?;
        source.verify()?;
        input.check()
    };
    check(&input)?;
    input.verify_available()?;
    let mut total = 0u64;
    plan.hashes().require_single_legacy()?;
    let mut whole = WholeHash::new(plan.hashes());
    let mut buf = [0u8; BUFFER];
    let single_part = group.parts.len() == 1;
    // Complete actual wire observation calculates per-part refs. Data parts
    // retain only range descriptors, never destination preparation files.
    for (index,part) in group.parts.iter_mut().enumerate(){
        check(&input)?;stage.verify()?;
        ensure!(part.offset==total,"V2 physical member order");
        let mut h=(!single_part).then(blake3::Hasher::new);let mut remaining=part.bytes;
        while remaining>0{
            check(&input)?;let take=usize::try_from(remaining.min(BUFFER as u64))?;
            input.read_exact(&mut buf[..take])?;check(&input)?;
            whole.update(&buf[..take]);if let Some(part_hash)=&mut h{part_hash.update(&buf[..take]);}
            remaining-=take as u64;total=total.checked_add(take as u64).context("V2 prepared wire overflow")?;permit(store,ctx)?;
        }
        let id=match h{Some(h)=>h.finalize().to_hex().to_string(),None=>{ensure!(part.bytes==reference.size,"V2 single member extent differs");reference.id.clone()}};
        part.id=id.clone();
        members.push(Member{key:PreparedMemberKeyV2{role,kind:PreparedMemberKindV2::DataPart,index},
            reference:opaque(id,part.bytes),backing:MemberBacking::Range{role_index,offset:part.offset}});
    }
    check(&input)?;
    let mut eof = [0u8; 1];
    ensure!(
        input.read(&mut eof)? == 0 && total == reference.size,
        "V2 original wire not exact EOF"
    );
    check(&input)?;
    whole.finish(plan.hashes(), &reference)?;
    ensure!(plan.declared_blake3().is_none_or(|hash| blake3::Hash::from(hash).to_hex().as_str() == reference.id),
        "V2 split marker BLAKE3 differs from verified original");
    // Actual metadata bytes are generated from the typed Plan. Stage them
    // only after the complete original wire and all advertised hashes match.
    for (index, (marker, exact)) in group.markers.iter().zip(plan.markers()).enumerate() {
        check(&input)?;
        stage.verify()?;
        // prospective_group already hashed these immutable marker bytes.
        // verify_member_bytes independently checks the file after sync_all.
        ensure!(marker.path == exact.path && marker.bytes == exact.bytes.len() as u64,
                "V2 marker name or extent differs");
        let (path, file, id) = member_file(stage_path)?;
        let mut generated=GeneratedMarker{path,id,file};
        let reference=opaque(marker.id.clone(),marker.bytes);
        permit(store,ctx)?;generated.file.write_all(&exact.bytes)?;generated.file.sync_all()?;
        verify_marker_bytes(&mut generated,&reference,stage,store,ctx)?;
        members.push(Member{key:PreparedMemberKeyV2{role,kind:PreparedMemberKindV2::Marker,index},reference,backing:MemberBacking::Marker(generated)});
    }
    input.verify_available()?;check(&input)?;
    Ok(HeldOriginal { input })
}

/// Complete candidate immutable group, not publication. Metadata is a sealed
/// snapshot; member byte capability is live-grant-bound and read-only.
pub(crate) struct PreparedChunkV2<'a> {
    store: &'a dyn StreamingObjectStore,
    ctx: ManifestContextV2,
    manifest: ChunkManifestV2,
    sealed: Vec<u8>,
    // Destruction order matters: owned members first, held directory root
    // second, exact empty directory cleanup last, never recursive cleanup.
    members: Vec<Member>,
    originals: Vec<HeldOriginal<'a>>,
    member_consumed:Vec<bool>,
    role_eof_verified:Vec<bool>,
    root: RootLease,
    _cleanup:StageDirCleanup,
    failed: bool,
}
impl PreparedChunkV2<'_> {
    fn retire(&mut self){self.failed=true;for original in &mut self.originals{original.input.retire();}}
    fn check(&self) -> Result<()> {
        ensure!(!self.failed, "V2 preparation capability retired");
        self.root.verify()?;
        permit(self.store, &self.ctx)
    }
    fn check_member(&self, index: usize) -> Result<()> {
        self.check()?;
        self.members
            .get(index)
            .context("V2 member not prepared")?
            .check(&self.root,&self.originals)
    }
    /// Publication only: every immutable member must have been consumed by
    /// the actual sink, including exact producer EOF for each wire role.
    pub(crate) fn verify_consumed(&mut self)->Result<()>{
        self.check()?;ensure!(self.member_consumed.iter().all(|x|*x)&&self.role_eof_verified.iter().all(|x|*x),"prepared bytes not fully consumed/settled");
        for original in &self.originals{original.input.verify_available()?;}self.check()
    }
    pub(crate) fn manifest_snapshot(&mut self) -> Result<(ChunkManifestV2, Vec<u8>)> {
        let result = (|| -> Result<_> {
            self.check()?;
            for original in &self.originals{original.input.verify_available()?;}
            for m in &self.members {
                m.check(&self.root,&self.originals)?;
            }
            let out = (self.manifest.clone(), self.sealed.clone());
            self.check()?;
            Ok(out)
        })();
        if result.is_err() {
            self.retire();
        }
        result
    }
}
pub(crate) struct PreparedMemberReadV2<'p, 'a> {
    owner: &'p mut PreparedChunkV2<'a>,
    index: usize,
    consumed:u64,
    hash:blake3::Hasher,
    complete:bool,
}
impl<'a> PreparedChunkV2<'a> {
    pub(crate) fn open_member(
        &mut self,
        key: PreparedMemberKeyV2,
    ) -> Result<PreparedMemberReadV2<'_, 'a>> {
        let result = (|| -> Result<usize> {
            self.check()?;
            let index = self
                .members
                .iter()
                .position(|m| m.key == key)
                .context("V2 unknown prepared member")?;
            self.check_member(index)?;
            match &mut self.members[index].backing{
                MemberBacking::Range{role_index,offset}=>{let original=&mut self.originals[*role_index].input;original.verify_available()?;original.move_to(*offset)?;},
                MemberBacking::Marker(marker)=>{marker.file.seek(SeekFrom::Start(0))?;},
            }

            self.member_consumed[index]=false;
            self.check_member(index)?;
            Ok(index)
        })();
        match result {
            Ok(index) => Ok(PreparedMemberReadV2 { owner: self, index,consumed:0,hash:blake3::Hasher::new(),complete:false }),
            Err(e) => {
                self.retire();
                Err(e)
            }
        }
    }
}
impl PreparedMemberReadV2<'_, '_> {
    pub(crate) fn reference(&mut self) -> Result<ObjectRef> {
        if let Err(e) = self.owner.check_member(self.index) {
            self.owner.retire();
            return Err(e);
        }
        let reference = self.owner.members[self.index].reference.clone();
        if let Err(e) = self.owner.check_member(self.index) {
            self.owner.retire();
            return Err(e);
        }
        Ok(reference)
    }
}
impl Read for PreparedMemberReadV2<'_, '_>{
 fn read(&mut self,out:&mut[u8])->io::Result<usize>{
  if out.is_empty(){return Ok(0)}
  let result=(||->Result<usize>{
   self.owner.check_member(self.index)?;
   if self.complete{return Ok(0)}
   let member=&mut self.owner.members[self.index];let size=member.reference.size;
   let mut private=[0u8;BUFFER];let remaining=size.checked_sub(self.consumed).context("V2 member extent")?;
   let take=out.len().min(private.len()).min(usize::try_from(remaining).unwrap_or(usize::MAX));
   let n=if take==0{0}else{match &mut member.backing{
    MemberBacking::Range{role_index,offset}=>{let input=&mut self.owner.originals[*role_index].input;
     ensure!(input.position()==offset.checked_add(self.consumed).context("V2 range position overflow")?,"V2 range position changed");
     input.read(&mut private[..take])?},
    MemberBacking::Marker(marker)=>marker.file.read(&mut private[..take])?,
   }};
   ensure!(n>0||remaining==0,"V2 short member");
   self.consumed=self.consumed.checked_add(n as u64).context("member cursor overflow")?;
   self.hash.update(&private[..n]);
   if self.consumed==size{
    ensure!(self.hash.finalize().to_hex().as_str()==member.reference.id,"V2 final member actual BLAKE3 differs");
    if let MemberBacking::Range{role_index,..}=&member.backing{
     let input=&mut self.owner.originals[*role_index].input;
     // Last part must obtain the producer's real successful EOF, which
     // settles its full wire/logical proof before any visibility ACK.
     if input.position()==input.reference().size{let mut end=[0u8;1];ensure!(input.read(&mut end)?==0,"V2 final role did not settle exact EOF");self.owner.role_eof_verified[*role_index]=true;}
     input.verify_available()?;
    }
    self.complete=true;self.owner.member_consumed[self.index]=true;
   }
   self.owner.check_member(self.index)?;out[..n].copy_from_slice(&private[..n]);Ok(n)
  })();match result{Ok(n)=>Ok(n),Err(e)=>{self.owner.retire();Err(io::Error::other(e))}}
 }
}
impl Drop for PreparedMemberReadV2<'_, '_>{
 fn drop(&mut self){if !self.complete{self.owner.retire();}}
}
/// Preflight both plans and complete structural/byte bounds before creating
/// any destination stage. Original PreparedStream, exact generated private
/// source root and separate canonical private destination remain independent.
/// Only exact operation-owned temporary members are cleaned on ordinary drop;
/// no generated candidate/remote receipt or foreign path is deleted.
pub(crate) fn prepare_verified_chunks<'a>(
    store: &'a impl StreamingObjectStore,
    prepared: &PreparedStream,
    codec: &ChunkManifestCodecV2,
    ctx: &ManifestContextV2,
    seal_key_version: u32,
    data_recipe: WireRecipeV2,
    sidecar_recipe: Option<WireRecipeV2>,
    limits: ManifestLimitsV2,
    source_root: &Path,
    private_stage_root: &Path,
    max_private_bytes: u64,
) -> Result<PreparedChunkV2<'a>> {
    permit(store, ctx)?;
    let limits = limits.checked()?;
    let record = prepared.record();
    let (data, data_plan) = prospective_group(WireRoleV2::Data, &record.data, data_recipe, limits)?;
    let (mut groups, mut plans) = (vec![data], vec![data_plan]);
    match (&record.sidecar, sidecar_recipe) {
        (Some(reference), Some(recipe)) => {
            let (g, p) = prospective_group(WireRoleV2::Sidecar, reference, recipe, limits)?;
            groups.push(g);
            plans.push(p);
        }
        (None, None) => {}
        _ => anyhow::bail!("V2 explicit sidecar recipe mismatch"),
    }
    let mut manifest = ChunkManifestV2 {
        version: 2,
        seal_key_version,
        context: ctx.clone(),
        base: record.clone(),
        groups,
    };
    codec.preflight_unsealed_structure(&manifest, ctx, limits)?;
    let total = manifest.groups.iter().try_fold(0u64, |sum, group| {
        group
            .parts
            .iter()
            .map(|_p| 0u64)
            .chain(group.markers.iter().map(|m| m.bytes))
            .try_fold(sum, |n, b| {
                n.checked_add(b)
                    .context("V2 physical stage extent overflow")
            })
    })?;
    let budget = total
        .checked_add(SEALED_V2_MAX as u64)
        .context("V2 preparation quota overflow")?;
    ensure!(
        max_private_bytes > 0 && budget <= max_private_bytes,
        "V2 private preparation quota"
    );
    ensure!(
        !source_root.starts_with(private_stage_root)
            && !private_stage_root.starts_with(source_root),
        "V2 source and destination stage must be separate"
    );
    let source = RootLease::open(source_root)?;
    let destination = RootLease::open(private_stage_root)?;
    ensure!(
        fs2::available_space(private_stage_root)? >= budget,
        "V2 preparation free space"
    );
    source.verify()?;
    destination.verify()?;
    permit(store, ctx)?;
    let stage_path = private_stage_root.join(format!(".cloudsync-v2-group-{}", nonce()?));
    security::create_private(&stage_path)?;
    let cleanup=StageDirCleanup{path:stage_path.clone(),id:security::identity(&stage_path,true)?};
    let stage = RootLease::open(&stage_path)?;
    let mut members = Vec::new();
    let mut originals = Vec::new();
    for (role_index,(group, plan)) in manifest.groups.iter_mut().zip(&plans).enumerate() {
        originals.push(prepare_group(
            prepared,
            group,
            role_index,
            plan,
            source_root,
            &source,
            &stage_path,
            &stage,
            store,
            ctx,
            &mut members,
        )?);
    }
    // Full actual refs only. Every wire role was read to proven EOF and
    // marker bytes independently read back; final publication replays exact ranges.
    source.verify()?;
    destination.verify()?;
    stage.verify()?;
    permit(store, ctx)?;
    for m in &members {
        m.check(&stage,&originals)?;
    }
    for original in &mut originals {
        original.input.verify_available()?;
    }
    let sealed = codec.seal(&manifest, ctx, limits)?;
    ensure!(
        codec.open(&sealed, ctx, limits)? == manifest,
        "V2 prepared manifest readback mismatch"
    );
    source.verify()?;
    destination.verify()?;
    stage.verify()?;
    for m in &members {
        m.check(&stage,&originals)?;
    }
    permit(store, ctx)?;
    let member_consumed=vec![false;members.len()];let role_eof_verified=vec![false;originals.len()];
    Ok(PreparedChunkV2 {
        store,
        ctx: ctx.clone(),
        root: stage,
        manifest,
        sealed,
        members,
        originals,
        member_consumed,role_eof_verified,
        _cleanup:cleanup,
        failed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        logical_object::{Layout, PlainNaming, StreamMode},
        repository_key_codec::PublicParameters,
        streaming_object,
    };
    use std::{cell::Cell, fs, io::Cursor};
    use wps365_sdk::transform::{ExpectedLogical, RcloneCrypt, RCLONE_COMPRESS_MODE_GZIP};

    const QUOTA: u64 = 1024 * 1024;
    fn limits() -> ManifestLimitsV2 {
        ManifestLimitsV2 {
            max_logical: 128 * 1024,
            max_wire_object: 256 * 1024,
            max_part: 4096,
            max_members: 128,
            max_physical_bytes: 512 * 1024,
            max_name_bytes: 255,
        }
    }
    fn context() -> ManifestContextV2 {
        ManifestContextV2 {
            binding: Binding::new("managed-local", "synthetic-prepare", "synthetic-root").unwrap(),
            repo_id: "1".repeat(64),
            logical_id: "2".repeat(64),
            proposal_id: "3".repeat(64),
            logical_path: "item.bin".into(),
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
    fn private(p: &Path) -> Result<PathBuf> {
        security::create_private(p)?;
        Ok(p.canonicalize()?)
    }
    fn roots(owned: &Path) -> Result<(PathBuf, PathBuf)> {
        let p = private(&owned.join("stage"))?;
        let p = private(&p.join("operation-synthetic"))?;
        let source = private(&p.join("private"))?;
        let target = private(&owned.join("unclaimed-target"))?;
        Ok((source, target))
    }
    fn bytes() -> Vec<u8> {
        let mut x = 0x12345678u32;
        let b: Vec<_> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        b.repeat(8)
    }
    fn prepared(
        c: &ManifestContextV2,
        source: &Path,
        mode: StreamMode,
        key: Option<&RcloneCrypt>,
    ) -> Result<PreparedStream> {
        let input = bytes();
        streaming_object::prepare_stream(
            c.binding.clone(),
            &c.logical_path,
            Cursor::new(&input),
            ExpectedLogical {
                len: input.len() as u64,
                blake3: *blake3::hash(&input).as_bytes(),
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
                max_metadata: 256 * 1024,
            },
            source,
        )
    }
    fn rclone(hashes: WireHashes) -> WireRecipeV2 {
        WireRecipeV2::RcloneSimpleJson {
            part_bytes: 1024,
            pattern: "*.rclone_chunk.###".into(),
            start_from: 1,
            txn: Some("abcd1234".into()),
            small_wrapper: false,
            hashes,
        }
    }
    struct Grant {
        ctx: ManifestContextV2,
        allowed: Cell<bool>,
        remaining: Cell<Option<usize>>,
        revoke_on_member_in: Option<PathBuf>,
    }
    impl Grant {
        fn new(ctx: &ManifestContextV2) -> Self {
            Self {
                ctx: ctx.clone(),
                allowed: Cell::new(true),
                remaining: Cell::new(None),
                revoke_on_member_in: None,
            }
        }
    }
    impl StreamingObjectStore for Grant {
        fn permits(&self, b: &Binding, p: &str) -> bool {
            if let Some(n) = self.remaining.get() {
                if n == 0 {
                    return false;
                }
                self.remaining.set(Some(n - 1));
            }
            if let Some(path) = &self.revoke_on_member_in {
                // Synthetic test only: observe an actual first fresh private
                // member then revoke. No provider I/O or writes in this hook.
                if fs::read_dir(path).ok().is_some_and(|mut dirs| {
                    dirs.any(|d| {
                        d.ok().is_some_and(|d| {
                            fs::read_dir(d.path())
                                .ok()
                                .is_some_and(|mut files| files.next().is_some())
                        })
                    })
                }) {
                    self.allowed.set(false);
                }
            }
            self.allowed.get() && *b == self.ctx.binding && p == self.ctx.logical_path
        }
        fn create_immutable_file(&self, _: &ObjectRef, _: &Path) -> Result<()> {
            anyhow::bail!("prepare must not create immutable data")
        }
        fn read_immutable(&self, _: &ObjectRef, _: &mut dyn Write) -> Result<u64> {
            anyhow::bail!("prepare must not read provider data")
        }
        fn read_generation(&self, _: u64, _: usize) -> Result<Vec<u8>> {
            anyhow::bail!("prepare must not read generation")
        }
        fn publish_generation(&self, _: u64, _: &[u8]) -> Result<()> {
            anyhow::bail!("prepare must not publish")
        }
    }
    fn actual_wire(
        prepared: &PreparedStream,
        role: WireRoleV2,
        source: &Path,
        store: &Grant,
        ctx: &ManifestContextV2,
    ) -> Result<Vec<u8>> {
        let mut input = prepared.open_wire_source_v2(role, source, store, ctx)?;
        let reference = input.reference().clone();
        let mut bytes = Vec::new();
        input
            .by_ref()
            .take(reference.size + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == reference.size && hash(&bytes) == reference.id,
            "small original fixture changed"
        );
        Ok(bytes)
    }
    #[test]
    fn private_v2_prepares_actual_split_data_and_sidecar_without_publication() -> Result<()> {
        let owned = tempfile::tempdir()?;
        let (source, target) = roots(owned.path())?;
        let c = context();
        let mk = codec(&c)?;
        let grant = Grant::new(&c);
        let key = RcloneCrypt::new("synthetic-content-key", None)?;
        for (mode, crypt) in [(StreamMode::Raw, false), (StreamMode::Gzip, true)] {
            let p = prepared(&c, &source, mode, crypt.then_some(&key))?;
            if mode == StreamMode::Gzip {
                assert_eq!(
                    p.record().layout,
                    Layout::CompatiblePair {
                        actual_mode: RCLONE_COMPRESS_MODE_GZIP
                    }
                );
            }
            let original = actual_wire(&p, WireRoleV2::Data, &source, &grant, &c)?;
            let hashes = WireHashes {
                md5: Some(::hex::encode(Md5::digest(&original))),
                sha1: Some(::hex::encode(Sha1::digest(&original))),
                sha256: Some(::hex::encode(Sha256::digest(&original))),
            };
            let sidecar = p.record().sidecar.as_ref().map(|_| WireRecipeV2::Plain);
            // Standard simplejson does not support SHA256. Preserve the
            // exact prior incompatible combination as a pre-stage rejection,
            // then exercise actual supported standard formats independently.
            let census = fs::read_dir(&target)?.count();
            assert!(prepare_verified_chunks(
                &grant,
                &p,
                &mk,
                &c,
                1,
                rclone(hashes.clone()),
                sidecar.clone(),
                limits(),
                &source,
                &target,
                QUOTA
            )
            .is_err());
            assert_eq!(fs::read_dir(&target)?.count(), census);
            let recipe = if mode == StreamMode::Raw {
                rclone(WireHashes {
                    sha256: None,
                    ..hashes
                })
            } else {
                WireRecipeV2::OpenListFolder {
                    part_bytes: 1024,
                    prefix: "[openlist_chunk]".into(),
                    suffix: ".jpg".into(),
                    large_only: false,
                    hashes,
                }
            };
            let mut staged = prepare_verified_chunks(
                &grant,
                &p,
                &mk,
                &c,
                1,
                recipe,
                sidecar,
                limits(),
                &source,
                &target,
                QUOTA,
            )?;
            let (manifest, sealed) = staged.manifest_snapshot()?;
            assert_eq!(mk.open(&sealed, &c, limits())?, manifest);
            assert_eq!(manifest.base, *p.record());
            assert!(manifest.groups[0].parts.len() >= 2);
            for group in &manifest.groups {
                let role = group.role;
                let plan = group.plan(limits())?;
                let mut reconstructed = Vec::new();
                for (index, part) in group.parts.iter().enumerate() {
                    let mut reader = staged.open_member(PreparedMemberKeyV2 {
                        role,
                        kind: PreparedMemberKindV2::DataPart,
                        index,
                    })?;
                    let reference = reader.reference()?;
                    assert_eq!(reference.wire_name, part.id);
                    assert_eq!(reference.id, part.id);
                    assert_eq!(reference.size, part.bytes);
                    let mut bytes = Vec::new();
                    reader.read_to_end(&mut bytes)?;
                    assert_eq!(hash(&bytes), part.id);
                    reconstructed.extend(bytes);
                }
                assert_eq!(
                    reconstructed,
                    actual_wire(&p, group.role, &source, &grant, &c)?
                );
                for (index, exact) in plan.markers().iter().enumerate() {
                    let mut reader = staged.open_member(PreparedMemberKeyV2 {
                        role,
                        kind: PreparedMemberKindV2::Marker,
                        index,
                    })?;
                    let mut bytes = Vec::new();
                    reader.read_to_end(&mut bytes)?;
                    assert_eq!(bytes, exact.bytes);
                }
            }
            // No provider call or visible target. Existing original source
            // remains unchanged, and the output has only private group dirs.
            assert_eq!(
                actual_wire(&p, WireRoleV2::Data, &source, &grant, &c)?,
                original
            );
            assert!(fs::read_dir(&target)?.all(|e| e.is_ok_and(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with(".cloudsync-v2-group-"))));
        }
        Ok(())
    }
    #[test]
    fn private_v2_owned_stage_cleanup_retains_unknown_leaf_or_reoccupied_dir()->Result<()>{
        let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;
        let group=private(&root.join("owned-group"))?;let id=security::identity(&group,true)?;
        let cleanup=StageDirCleanup{path:group.clone(),id};
        let unknown=group.join("unknown-external-leaf");fs::write(&unknown,b"fixture sentinel")?;
        drop(cleanup);assert_eq!(fs::read(&unknown)?,b"fixture sentinel");
        let old=private(&root.join("old-group"))?;let id=security::identity(&old,true)?;
        let cleanup=StageDirCleanup{path:old.clone(),id:id.clone()};
        let retained=root.join("retained-old-group");fs::rename(&old,&retained)?;
        security::create_private(&old)?;let new_id=security::identity(&old,true)?;assert_ne!(new_id,id);
        drop(cleanup);assert_eq!(security::identity(&old,true)?,new_id);assert_eq!(security::identity(&retained,true)?,id);
        Ok(())
    }
    #[test]
    fn v2_managed_transformed_replay_owns_only_metadata_and_exact_sequential_ranges()->Result<()> {
        let owned=tempfile::tempdir()?;let(source_stage,target)=roots(owned.path())?;
        let original=owned.path().join("origin.bin");let input=bytes();fs::write(&original,&input)?;
        let c=context();let mk=codec(&c)?;let grant=Grant::new(&c);
        let key=RcloneCrypt::new("synthetic-replay-manifest",Some("owned-fixture"))?;
        let stable=crate::upload_source::StableUploadSource::open(&original)?;
        let p=streaming_object::prepare_stream_from_stable_source(c.binding.clone(),&c.logical_path,stable,
            ExpectedLogical{len:input.len() as u64,blake3:*blake3::hash(&input).as_bytes()},
            StreamMode::Gzip,PlainNaming::RcloneBinSuffix,true,Some(&key),Some(1),1,
            streaming_object::Limits{max_logical:limits().max_logical,max_stored:limits().max_wire_object,max_metadata:256*1024},
            &source_stage,0)?;
        assert_eq!(fs::read_dir(&source_stage)?.count(),0,"stable transformed source must not spool any wire file");
        assert!(matches!(p.record().layout,Layout::CompatiblePair{actual_mode} if actual_mode==RCLONE_COMPRESS_MODE_GZIP));
        let mut chunks=prepare_verified_chunks(&grant,&p,&mk,&c,1,rclone(WireHashes::default()),Some(WireRecipeV2::Plain),limits(),&source_stage,&target,QUOTA)?;
        let(m,sealed)=chunks.manifest_snapshot()?;assert_eq!(mk.open(&sealed,&c,limits())?,m);
        assert!(m.groups[0].parts.len()>1);
        let marker_bytes:u64=m.groups.iter().flat_map(|g|g.markers.iter()).map(|m|m.bytes).sum();
        let marker_count:usize=m.groups.iter().map(|g|g.markers.len()).sum();
        let mut actual_bytes=0u64;let mut actual_count=0usize;
        for d in fs::read_dir(&target)?{for f in fs::read_dir(d?.path())?{actual_bytes+=f?.metadata()?.len();actual_count+=1;}}
        assert_eq!((actual_count,actual_bytes),(marker_count,marker_bytes),"chunk prep owns only bounded generated marker bytes");
        drop(p); // Live PreparedChunk retains the exact source/replay owner.
        for group in &m.groups{
            let mut whole=blake3::Hasher::new();let mut total=0u64;
            for(index,part)in group.parts.iter().enumerate(){
                let mut reader=chunks.open_member(PreparedMemberKeyV2{role:group.role,kind:PreparedMemberKindV2::DataPart,index})?;
                assert_eq!(reader.reference()?.id,part.id);
                let mut h=blake3::Hasher::new();let mut n=0u64;let mut buf=[0u8;1024];
                loop{let k=reader.read(&mut buf)?;if k==0{break}h.update(&buf[..k]);whole.update(&buf[..k]);n+=k as u64;total+=k as u64;}
                assert_eq!((n,h.finalize().to_hex().to_string()),(part.bytes,part.id.clone()));
            }
            assert_eq!((total,whole.finalize().to_hex().to_string()),(group.original.size,group.original.id.clone()));
            for(index,marker)in group.markers.iter().enumerate(){let mut reader=chunks.open_member(PreparedMemberKeyV2{role:group.role,kind:PreparedMemberKindV2::Marker,index})?;let mut out=Vec::new();reader.read_to_end(&mut out)?;assert_eq!(blake3::hash(&out).to_hex().as_str(),marker.id);}
        }
        chunks.verify_consumed()?;assert!(chunks.manifest_snapshot().is_ok());
        assert_eq!(fs::read_dir(&source_stage)?.count(),0);
        drop(chunks);assert_eq!(fs::read_dir(&target)?.count(),0);
        assert_eq!(fs::read(&original)?,input);
        println!("V2_MANAGED_REPLAY_REAL roles={} data_parts={} marker_files={} marker_bytes={} full_wire_stage=0",m.groups.len(),m.groups[0].parts.len(),marker_count,marker_bytes);
        Ok(())
    }
    #[test]
    fn private_v2_preparation_rejects_quota_mismatch_partial_and_live_revocation() -> Result<()> {
        let owned = tempfile::tempdir()?;
        let (source, target) = roots(owned.path())?;
        let c = context();
        let mk = codec(&c)?;
        let grant = Grant::new(&c);
        let p = prepared(&c, &source, StreamMode::Raw, None)?;
        assert!(prepare_verified_chunks(
            &grant,
            &p,
            &mk,
            &c,
            1,
            rclone(WireHashes::default()),
            None,
            limits(),
            &source,
            &target,
            1
        )
        .is_err());
        assert_eq!(fs::read_dir(&target)?.count(), 0);
        // A wrong advertised digest can have structurally valid marker bytes,
        // but must not result in a complete/staged manifest capability.
        let bad = WireHashes {
            md5: Some("0".repeat(32)),
            ..WireHashes::default()
        };
        assert!(prepare_verified_chunks(
            &grant,
            &p,
            &mk,
            &c,
            1,
            rclone(bad),
            None,
            limits(),
            &source,
            &target,
            QUOTA
        )
        .is_err());
        // All failed members in this exact fresh operation are owned and must be cleaned.
        assert_eq!(fs::read_dir(&target)?.count(), 0);
        let partial_target = private(&owned.path().join("partial-target"))?;
        let partial = Grant {
            revoke_on_member_in: Some(partial_target.clone()),
            ..Grant::new(&c)
        };
        assert!(prepare_verified_chunks(
            &partial,
            &p,
            &mk,
            &c,
            1,
            rclone(WireHashes::default()),
            None,
            limits(),
            &source,
            &partial_target,
            QUOTA
        )
        .is_err());
        assert!(!partial.allowed.get());
        let entries = fs::read_dir(&partial_target)?.collect::<io::Result<Vec<_>>>()?;
        assert!(entries.is_empty(),"revoked owned partial member must not leak a stage");
        // Intentionally mutate only our generated synthetic source after
        // preparation; exact original recorded digest must no longer admit it.
        let corrupt = prepared(&c, &source, StreamMode::Raw, None)?;
        corrupt.fixture_corrupt_first_wire_byte_v2(WireRoleV2::Data, &source, &grant, &c)?;
        assert!(prepare_verified_chunks(
            &grant,
            &corrupt,
            &mk,
            &c,
            1,
            rclone(WireHashes::default()),
            None,
            limits(),
            &source,
            &target,
            QUOTA
        )
        .is_err());

        let mut ready = prepare_verified_chunks(
            &grant,
            &p,
            &mk,
            &c,
            1,
            rclone(WireHashes::default()),
            None,
            limits(),
            &source,
            &target,
            QUOTA,
        )?;
        let key = PreparedMemberKeyV2 {
            role: WireRoleV2::Data,
            kind: PreparedMemberKindV2::DataPart,
            index: 0,
        };
        let mut reader = ready.open_member(key)?;
        grant.remaining.set(Some(1)); // first read check allowed, post-read denied
        let mut caller = [0xaa; 32];
        assert!(reader.read(&mut caller).is_err());
        assert_eq!(caller, [0xaa; 32]);
        grant.remaining.set(None);
        assert!(reader.read(&mut caller).is_err());
        drop(reader);
        assert!(ready.manifest_snapshot().is_err());
        Ok(())
    }
    struct FreshObserver {
        root: PathBuf,
        marker: String,
        catalog: u64,
        deny_post_at: Option<u8>,
        post_checks: Cell<u8>,
        allow: Cell<bool>,
    }
    impl crate::large_file_chunk_external_root_v2::ExternalRootObserverV2 for FreshObserver {
        fn observe(&self,r:&crate::large_file_chunk_external_root_v2::ExternalRootRequestV2,
            phase:crate::large_file_chunk_external_root_v2::ExternalFreshBoundaryV2)
            ->Option<crate::large_file_chunk_external_root_v2::ExternalRootObservationV2>{
            use crate::large_file_chunk_external_root_v2::{ExternalFreshBoundaryV2 as B,ExternalRootObservationV2 as O};
            let post_ok=if phase==B::AfterMarker{self.post_checks.set(self.post_checks.get()+1);self.deny_post_at.is_none_or(|n|self.post_checks.get()<n)}else{true};
            Some(O{request:r.clone(),current_profile_token:[8;32],current_catalog_generation:self.catalog,
                explicit_opt_in:self.allow.get(),external_fresh_create_authorized:self.allow.get()&&post_ok,
                dedicated_local:true,replacement:false,actual_standard_logical_absence:matches!(fs::symlink_metadata(self.root.join(&self.marker)),Err(e)if e.kind()==std::io::ErrorKind::NotFound)})
        }
    }
    fn fresh_writer_fixture(deny_post_at:Option<u8>,official:bool)->Result<()> {
        use crate::large_file_chunk_external_root_v2::writer::{FreshLocalPublicationV2 as C,FreshLocalOutcomeV2 as O,publish_fresh_raw_v2};
        use crate::large_file_chunk_local::writer_official_oracle::{Tool,verify_new_writer_group};
        let tool=if official{Some(Tool::open()?)}else{None};
        let owned=tempfile::tempdir()?;
        let fixture_root=owned.path().to_owned();
        // Only the explicit official oracle keeps its fresh fixture for raw
        // evidence inspection. Ordinary unit cases retain previous cleanup.
        let _cleanup=if official{let _=owned.keep();None}else{Some(owned)};
        let (source,target)=roots(&fixture_root)?;
        let root=private(&fixture_root.join("standard-root"))?;
        let journal=private(&fixture_root.join("private-journal"))?;
        let c=context();let mk=codec(&c)?;let grant=Grant::new(&c);
        let l=ManifestLimitsV2::current();let input:Vec<u8>=(0..131089usize).map(|n|((n*17+n/251)%251)as u8).collect();
        let original=streaming_object::prepare_stream(c.binding.clone(),&c.logical_path,Cursor::new(&input),
            ExpectedLogical{len:input.len() as u64,blake3:*blake3::hash(&input).as_bytes()},StreamMode::Raw,
            PlainNaming::RcloneNoSuffix,false,None,None,1,streaming_object::Limits{max_logical:l.max_logical,max_stored:l.max_wire_object,max_metadata:256*1024},&source)?;
        let recipe=WireRecipeV2::RcloneSimpleJson{part_bytes:65536,pattern:"*.rclone_chunk.###".into(),start_from:1,txn:Some("abcd1234".into()),small_wrapper:false,
            hashes:WireHashes{md5:Some(::hex::encode(Md5::digest(&input))),sha1:None,sha256:None}};
        let mut prepared=prepare_verified_chunks(&grant,&original,&mk,&c,1,recipe,None,l,&source,&target,QUOTA)?;
        let (m,_)=prepared.manifest_snapshot()?;
        let observer=FreshObserver{root:root.clone(),marker:m.groups[0].original.wire_name.clone(),catalog:c.expected_catalog_generation,deny_post_at,post_checks:Cell::new(0),allow:Cell::new(true)};
        let cfg=C::Explicit{profile_token:[8;32],root:root.clone(),root_id:security::identity(&root,true)?,journal:journal.clone(),journal_id:security::identity(&journal,true)?,max_bytes:QUOTA,reserve_bytes:0};
        if let Some(tool)=tool.as_ref(){
            // Only one new standard group for this oracle. No earlier
            // collision/late-revoke/pure reader fixture is repeated.
            let result=publish_fresh_raw_v2(&cfg,&mut prepared,&mk,&c,l,&observer)?;
            let O::CommittedRaw{marker_id,wire_digest,wire_bytes}=result else{anyhow::bail!("new writer outcome HOLD")};
            assert_eq!(wire_digest,m.base.logical_digest);assert_eq!(wire_bytes,input.len() as u64);
            let runtime=private(&fixture_root.join("official-runtime"))?;
            return verify_new_writer_group(tool,&root,&journal,&runtime,&m,&marker_id,&input);
        }
        assert!(publish_fresh_raw_v2(&C::default(),&mut prepared,&mk,&c,l,&observer).is_err());
        assert_eq!(fs::read_dir(&root)?.count(),0);assert_eq!(fs::read_dir(&journal)?.count(),0);
        // Existing logical marker is not a fresh target. It remains exact.
        let occupied=private(&fixture_root.join("occupied-root"))?;
        let held_journal=private(&fixture_root.join("occupied-journal"))?;
        let sentinel_old=occupied.join(&observer.marker);fs::write(&sentinel_old,b"owned occupied fixture")?;
        let sentinel_id=security::identity(&sentinel_old,false)?;
        let occupied_observer=FreshObserver{root:occupied.clone(),marker:observer.marker.clone(),catalog:c.expected_catalog_generation,deny_post_at:None,post_checks:Cell::new(0),allow:Cell::new(true)};
        let occupied_cfg=C::Explicit{profile_token:[8;32],root:occupied.clone(),root_id:security::identity(&occupied,true)?,journal:held_journal.clone(),journal_id:security::identity(&held_journal,true)?,max_bytes:QUOTA,reserve_bytes:0};
        assert!(publish_fresh_raw_v2(&occupied_cfg,&mut prepared,&mk,&c,l,&occupied_observer).is_err());
        assert_eq!(security::identity(&sentinel_old,false)?,sentinel_id);assert_eq!(fs::read(&sentinel_old)?,b"owned occupied fixture");assert_eq!(fs::read_dir(&held_journal)?.count(),0);
        let sentinel=root.join(&observer.marker);
        let result=publish_fresh_raw_v2(&cfg,&mut prepared,&mk,&c,l,&observer)?;
        let marker_id=security::identity(&sentinel,false)?;
        if deny_post_at.is_none(){assert_eq!(result,O::CommittedRaw{marker_id:marker_id.clone(),wire_digest:m.base.logical_digest.clone(),wire_bytes:input.len() as u64});assert!(journal.join("candidate-observation-v2.json").is_file());}
        else{assert_eq!(result,O::UncertainAfterAttempt);assert_eq!(journal.join("candidate-observation-v2.json").exists(),deny_post_at==Some(3));}
        if journal.join("candidate-observation-v2.json").exists(){let record:serde_json::Value=serde_json::from_slice(&fs::read(journal.join("candidate-observation-v2.json"))?)?;assert_eq!(record["historical_observation_only"],true);assert_eq!(record["requires_current_requalification"],true);assert_eq!(record["catalog_attached"],false);}
        assert!(journal.join("intent-v2.json").is_file()&&journal.join("attempt-v2.json").is_file());
        // Independent post-return ordinary reader of the exact standard names
        // and actual marker bytes. No private stage or source fallback.
        let mut members=Vec::new();for e in fs::read_dir(&root)?{let e=e?;members.push(crate::large_file_chunk::Member{path:e.file_name().into_string().unwrap(),size:e.metadata()?.len(),is_file:e.file_type()?.is_file()});}
        assert_eq!(members.len(),4);
        let metadata=fs::read(&sentinel)?;
        let p=crate::large_file_chunk::read_rclone(&observer.marker,65536,&crate::large_file_chunk::RcloneFormat::default(),&metadata,&members,
            crate::large_file_chunk::Limits{max_object_bytes:l.max_wire_object,max_part_bytes:l.max_part,max_parts:l.max_members as u32,max_name_bytes:l.max_name_bytes})?;
        let mut actual=Vec::new();p.reassemble(|n|Ok(File::open(root.join(n))?),&mut actual,Some(*blake3::hash(&input).as_bytes()))?;assert_eq!(actual,input);
        // Even an exact retry after a lost observer result must not publish
        // again; retain the same marker and the durable attempt.
        let attempt=fs::read(journal.join("attempt-v2.json"))?;
        assert!(publish_fresh_raw_v2(&cfg,&mut prepared,&mk,&c,l,&observer).is_err());
        assert_eq!(security::identity(&sentinel,false)?,marker_id);assert_eq!(fs::read(&sentinel)?,metadata);assert_eq!(fs::read(journal.join("attempt-v2.json"))?,attempt);assert_eq!(security::identity(&sentinel_old,false)?,sentinel_id);assert_eq!(fs::read(&sentinel_old)?,b"owned occupied fixture");Ok(())
    }
    #[test]
    fn fresh_standard_local_raw_writes_once_and_independent_readback()->Result<()> {fresh_writer_fixture(None,false)}
    #[test]
    fn fresh_standard_local_post_attempt_hold_never_replays()->Result<()> {fresh_writer_fixture(Some(1),false)?;fresh_writer_fixture(Some(3),false)}
    #[test]
    #[ignore="explicit root-authorized pinned official local-only standard reader against new writer"]
    fn fresh_standard_local_official_rclone_reads_new_writer_group()->Result<()> {fresh_writer_fixture(None,true)}
    const LARGE_SYNTHETIC_BYTES:u64=128*1024*1024+17;
    struct LargeFixtureInput<'a>{pos:u64,reads:&'a Cell<u64>,bytes:&'a Cell<u64>}
    impl Read for LargeFixtureInput<'_>{fn read(&mut self,out:&mut[u8])->io::Result<usize>{
        self.reads.set(self.reads.get()+1);let n=(LARGE_SYNTHETIC_BYTES-self.pos).min(out.len() as u64) as usize;
        for(i,b)in out[..n].iter_mut().enumerate(){let offset=self.pos+i as u64;*b=((offset*17+offset/251)%251)as u8;}
        self.pos+=n as u64;self.bytes.set(self.bytes.get()+n as u64);Ok(n)
    }}
    impl Seek for LargeFixtureInput<'_>{fn seek(&mut self,from:SeekFrom)->io::Result<u64>{
        let n=match from{SeekFrom::Start(n)=>n as i128,SeekFrom::Current(n)=>self.pos as i128+n as i128,SeekFrom::End(n)=>LARGE_SYNTHETIC_BYTES as i128+n as i128};
        if !(0..=LARGE_SYNTHETIC_BYTES as i128).contains(&n){return Err(io::Error::other("large synthetic seek outside extent"));}self.pos=n as u64;Ok(self.pos)
    }}
    #[test]
    #[ignore="separate explicit root-authorized 128MiB streaming Local fixture after earlier writer qualification"]
    fn fresh_standard_local_experimental_4mib_128mib_streaming_oracle()->Result<()> {
        use crate::large_file_chunk_external_root_v2::writer::{FreshLocalPublicationV2 as C,FreshLocalOutcomeV2 as O,publish_fresh_raw_v2};
        use crate::large_file_chunk_local::writer_official_oracle::{Tool,verify_large_new_writer_group};
        ensure!(std::env::var("CS_OWN_RCLONE_WRITER_LARGE").ok().as_deref()==Some("EXACT_128MIB_STREAMING_4MIB_LOCAL"),"explicit larger synthetic scope required");
        let tool=Tool::open()?;let owned=tempfile::tempdir()?;let fixture_root=owned.keep();
        ensure!(fs2::available_space(&fixture_root)? >= 1024*1024*1024,"large fixture retained wire quota+reserve");
        let (source,target)=roots(&fixture_root)?;let root=private(&fixture_root.join("standard-root"))?;let journal=private(&fixture_root.join("private-journal"))?;
        let c=context();let mk=codec(&c)?;let grant=Grant::new(&c);let l=ManifestLimitsV2::current();
        let expected_reads=Cell::new(0);let expected_bytes=Cell::new(0);let mut independent=LargeFixtureInput{pos:0,reads:&expected_reads,bytes:&expected_bytes};
        let mut b=[0u8;65536];let mut bh=blake3::Hasher::new();let mut md5=Md5::new();let start=std::time::Instant::now();
        loop{let n=independent.read(&mut b)?;if n==0{break}bh.update(&b[..n]);md5.update(&b[..n]);}ensure!(expected_bytes.get()==LARGE_SYNTHETIC_BYTES,"large expected generator extent");
        let expected=*bh.finalize().as_bytes();let md5=::hex::encode(md5.finalize());let expected_ms=start.elapsed().as_millis() as u64;
        let source_reads=Cell::new(0);let source_bytes=Cell::new(0);let start=std::time::Instant::now();
        let original=streaming_object::prepare_stream(c.binding.clone(),&c.logical_path,LargeFixtureInput{pos:0,reads:&source_reads,bytes:&source_bytes},
            ExpectedLogical{len:LARGE_SYNTHETIC_BYTES,blake3:expected},StreamMode::Raw,PlainNaming::RcloneNoSuffix,false,None,None,1,streaming_object::Limits{max_logical:l.max_logical,max_stored:l.max_wire_object,max_metadata:256*1024},&source)?;let original_ms=start.elapsed().as_millis() as u64;
        let recipe=WireRecipeV2::RcloneSimpleJson{part_bytes:4*1024*1024,pattern:"*.rclone_chunk.###".into(),start_from:1,txn:Some("abcd1234".into()),small_wrapper:false,hashes:WireHashes{md5:Some(md5),sha1:None,sha256:None}};
        let start=std::time::Instant::now();let mut prepared=prepare_verified_chunks(&grant,&original,&mk,&c,1,recipe,None,l,&source,&target,160*1024*1024)?;let prepare_ms=start.elapsed().as_millis() as u64;
        let (m,_)=prepared.manifest_snapshot()?;ensure!(m.groups[0].parts.len()==33&&m.base.logical_size==LARGE_SYNTHETIC_BYTES,"large actual plan extent");
        let observer=FreshObserver{root:root.clone(),marker:m.groups[0].original.wire_name.clone(),catalog:c.expected_catalog_generation,deny_post_at:None,post_checks:Cell::new(0),allow:Cell::new(true)};
        let old=C::Explicit{profile_token:[8;32],root:root.clone(),root_id:security::identity(&root,true)?,journal:journal.clone(),journal_id:security::identity(&journal,true)?,max_bytes:160*1024*1024,reserve_bytes:128*1024*1024};
        ensure!(publish_fresh_raw_v2(&old,&mut prepared,&mk,&c,l,&observer).is_err()&&fs::read_dir(&root)?.next().is_none()&&fs::read_dir(&journal)?.next().is_none(),"64KiB profile admitted larger format");
        let cfg=C::Explicit4MiB{profile_token:[8;32],root:root.clone(),root_id:security::identity(&root,true)?,journal:journal.clone(),journal_id:security::identity(&journal,true)?,max_bytes:160*1024*1024,reserve_bytes:128*1024*1024};
        let start=std::time::Instant::now();let result=publish_fresh_raw_v2(&cfg,&mut prepared,&mk,&c,l,&observer)?;let writer_ms=start.elapsed().as_millis() as u64;
        let O::CommittedRaw{marker_id,wire_digest,wire_bytes}=result else{anyhow::bail!("large synthetic writer HOLD")};ensure!(wire_digest==blake3::Hash::from_bytes(expected).to_hex().as_str()&&wire_bytes==LARGE_SYNTHETIC_BYTES,"large exact writer outcome");
        let runtime=private(&fixture_root.join("official-runtime"))?;let official=verify_large_new_writer_group(&tool,&root,&journal,&runtime,&m,&marker_id)?;
        println!("RCLONE_NEW_LARGE_WRITER_ORACLE {}",serde_json::json!({"official":official,"parts":33,"expected_bytes":expected_bytes.get(),"expected_read_calls":expected_reads.get(),"expected_ms":expected_ms,"actual_source_bytes":source_bytes.get(),"actual_source_read_calls":source_reads.get(),"original_prepare_ms":original_ms,"split_prepare_ms":prepare_ms,"writer_ms":writer_ms,"per_stream_buffer_bytes":65536,"production_route":false}));Ok(())
    }
}
