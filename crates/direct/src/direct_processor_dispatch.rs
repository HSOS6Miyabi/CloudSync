//! Private first-generation Direct S3 dispatch using a durable armed host token.
//! Session construction, exact durable owner/selection/catalog requalification,
//! one-shot attempt arming and local ACK must be provided by the real enrolled
//! host before this can become a production entry. These transport adapters do
//! not create that authority and must never be called on a legacy Direct index.
//! The first execution profile is intentionally raw-content Pack or explicit
//! raw-content V4 split; no implicit ordinary files/ publication or replay.

use cloudsync_base::{allow_roots::{Scope, Selection},managed_local_security as security,model};
use cloudsync_formats::{immutable_pack::{Format, RecordCodec, MAX_RECORD},large_file_chunk_local::RootLease,large_file_streaming_chunk::{CombinedTransformSpec, LargeChunkManifestCodecV4, ExternalChunkFormat, LargeSplitConfig,
        LargeScaleLimits, LargeSplitMode, WireSplitOutcome}};
use crate::remote_store::direct_s3_pack_split::{CommittedPackGenerationReceipt,
        CommittedSplitV4Receipt, DirectS3DataPackSession, DirectS3SplitV4Session,
        LogicalPackInput, PackFaultBoundary, PackPublishOutcome, SplitFaultBoundary,
        SplitPublishOutcome};
use super::direct_processor_catalog::{Armed, Layout};
use cloudsync_formats::large_file_chunk_policy::{ExternalHashCompatibility,LargeFileSplitPolicyV2,SplitFormatV2, SplitSettingV2};
use anyhow::{ensure, Context, Result};
use std::{collections::BTreeSet, fs::{self, File, OpenOptions}, io::{Read, Seek, SeekFrom},
    os::windows::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};

const NO_RECALL: u32 = 0x00100000;
const BAD_ATTRS: u32 = 0x400 | 0x1000 | 0x40000 | 0x400000;
const MAX_SOURCE: u64 = 1024 * 1024 * 1024;
const PACK_TARGET: usize = 8 * 1024 * 1024;
// Small aggregate keeps even full raw records plus footer/seals below the
// accepted target. No partial rollover receipt may clear a whole host batch.
const PACK_PLAIN_MAX: u64 = 4 * 1024 * 1024;

// The explicitly fixed physical-v2 format below accepts only native rclone
// geometry. Never silently discard a future/foreign ON checksum policy when
// reducing its authenticated policy to a SplitSettingV2.
pub(crate) fn require_fixed_native_v2_checksum_off(split:&LargeFileSplitPolicyV2)->Result<()> {
    ensure!(split.checksum_compatibility()==ExternalHashCompatibility::Off,
        "fixed Direct physical-v2 native checksum policy requires Off; retain unsupported compatibility as HOLD");
    Ok(())
}

/// Build `LargeScaleLimits` for split validation. When `forced == true`
/// (mandatory per-directory forced chunking), allow non-4MiB-aligned
/// `driver_max - 4 KiB` part sizes down to `MIN_FORCED_CHUNK_PART_BYTES`
/// without weakening existing unforced minimum/maximum bounds.
pub(super) fn split_scale_limits_for(part_bytes: u64, forced: bool) -> LargeScaleLimits {
    let mut limits = LargeScaleLimits::standard_large();
    if forced
        && part_bytes >= cloudsync_base::storage_capability::MIN_FORCED_CHUNK_PART_BYTES
        && part_bytes < limits.min_part_bytes
    {
        limits.min_part_bytes = part_bytes;
    }
    limits
}

// One predicate for selected ordinary raw route before qualification, before
// durable arm, and at transport. General V2 settings remain broader.
pub(super) fn supported_raw_split_config(setting:SplitSettingV2,size:u64,leaf:&str)->Result<Option<LargeSplitConfig>> {
    supported_raw_split_config_with_forced(setting,size,leaf,false)
}

#[allow(dead_code)]
pub(super) fn supported_raw_split_config_with_forced(setting:SplitSettingV2,size:u64,leaf:&str,forced:bool)->Result<Option<LargeSplitConfig>> {
    let SplitSettingV2::Configured {format:SplitFormatV2::RcloneSimpleJson,threshold_bytes,part_bytes}=setting else{return Ok(None)};
    let limits=split_scale_limits_for(part_bytes,forced);
    if size<=threshold_bytes||size<=part_bytes||size>MAX_SOURCE||part_bytes<limits.min_part_bytes||part_bytes>64*1024*1024||threshold_bytes<part_bytes{return Ok(None)}
    let config=LargeSplitConfig{format:ExternalChunkFormat::rclone_default(None),threshold_bytes,part_bytes};
    config.validate(limits)?;
    // A fixed synthetic hash is used only in the pure external-name/part
    // shape planner, never as source evidence or an authenticated manifest.
    let _=cloudsync_base::large_file_chunk::plan_rclone(leaf,size,part_bytes,&cloudsync_base::large_file_chunk::RcloneFormat::default(),true,false,None,
        cloudsync_base::large_file_chunk::WireHashes::default(),
        cloudsync_base::large_file_chunk::Limits{max_object_bytes:limits.max_wire_bytes,max_part_bytes:limits.max_part_bytes,max_parts:limits.max_data_parts,max_name_bytes:limits.max_name_bytes})?;
    Ok(Some(config))
}

fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn resident(m: &fs::Metadata) -> Result<()> {
    ensure!(m.file_attributes() & BAD_ATTRS == 0 && !m.file_type().is_symlink(), "processor source is not ordinary resident data");
    Ok(())
}

/// A physical source observation, not an enrollment/remote authority. The
/// explicit Zstd qualification uses the shared non-interfering upload source;
/// existing other qualification routes retain their original admission mode.
/// The surrounding host must retain its independently verified owner lock.
pub(super) struct HeldProcessorSource {
    root: PathBuf,
    root_lease: RootLease,
    parents: Vec<(PathBuf, File, String)>,
    file: Option<File>,
    shared_source:Option<cloudsync_base::upload_source::StableUploadSource>,
    full: PathBuf,
    relative: String,
    id: String,
    size: u64,
    hash: String,
}
impl HeldProcessorSource {
    pub(super) fn open(root: &Path, relative: &str, size: u64, hash: &str,
        selection: &Selection, excluded: bool) -> Result<Self> {
        ensure!(size>0&&size<=MAX_SOURCE&&digest(hash), "unbounded processor source expectation");
        let out=Self::capture(root,relative,selection,excluded)?;
        ensure!(out.size==size&&out.hash==hash,"processor source differs from expected bytes");Ok(out)
    }
    pub(super) fn capture(root:&Path,relative:&str,selection:&Selection,excluded:bool)->Result<Self>{
        Self::capture_inner(root,relative,selection,excluded,false)
    }
    pub(super) fn capture_shared(root:&Path,relative:&str,selection:&Selection,excluded:bool)->Result<Self>{
        Self::capture_inner(root,relative,selection,excluded,true)
    }
    fn capture_inner(root:&Path,relative:&str,selection:&Selection,excluded:bool,shared:bool)->Result<Self>{
        ensure!(model::valid_path(relative) && !relative.split('/').any(|p|
            p.to_ascii_lowercase().starts_with(".cloudsync-")) &&
            !cloudsync_base::local_apply_contract::reserved(relative), "reserved processor source path");
        let selection = selection.clone().checked().map_err(|e| anyhow::anyhow!("processor selection: {e:?}"))?;
        ensure!(selection.classify(relative, excluded) == Ok(Scope::Include), "processor source not selected");
        let root_lease = RootLease::open(root)?;
        let parts: Vec<_> = relative.split('/').collect();
        ensure!(parts.len() <= 16, "processor source depth");
        let mut parents = Vec::new();
        let mut full = root.to_owned();
        for part in &parts[..parts.len()-1] {
            full.push(part);
            let m = security::ordinary(&full, true)?; resident(&m)?;
            ensure!(full.canonicalize()? == full, "processor directory spelling or identity changed");
            let id = security::identity(&full, true)?;
            let lease = model::ordinary_directory_lease(&full)?;
            ensure!(model::ordinary_handle_identity(&lease, true)? == id, "processor directory acquired another identity");
            parents.push((full.clone(), lease, id));
        }
        full.push(parts[parts.len()-1]);
        let m = security::ordinary(&full, false)?; resident(&m)?;
        let size=m.len();ensure!(size>0&&size<=MAX_SOURCE&&full.canonicalize()?==full,"processor source path or extent changed");
        let id = security::identity(&full, false)?;
        let (file,shared_source)=if shared{
            let guard=cloudsync_base::upload_source::StableUploadSource::open(&full)?;
            // The common legacy key is unpadded; qualification's existing
            // Win32 ID uses fixed-width hex. Bind the actual reader's full
            // native identity below rather than comparing textual dialects.
            ensure!(guard.len()==size&&guard.cached_ordinary_native_id().is_some(),
                "shared processor source identity or extent changed");
            // The long-lived common guard owns only an attribute handle. A
            // data reader exists only for the actual bounded reads, never the
            // transport wait or metadata/codec qualification outside them.
            (None,Some(guard))
        }else{
            let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|NO_RECALL).open(&full)?;
            (Some(file),None)
        };
        let mut out = Self { root: root.to_owned(), root_lease, parents, file, shared_source, full,
            relative: relative.to_owned(), id, size, hash: String::new() };
        // read_exact_inner already performs both shared generation fences.
        out.hash=out.read_exact_inner(false)?.1;
        if !shared{out.verify()?;}
        Ok(out)
    }
    fn check_identity(&self) -> Result<()> {
        if let Some(guard)=self.shared_source.as_ref(){guard.verify_unchanged()?;}
        self.root_lease.verify()?;
        for (p, f, id) in &self.parents {
            resident(&security::ordinary(p, true)?)?;
            resident(&f.metadata()?)?;
            ensure!(security::identity(p, true)? == *id && model::ordinary_handle_identity(f, true)? == *id,
                "processor source ancestor changed");
        }
        let m = security::ordinary(&self.full, false)?; resident(&m)?;
        ensure!(m.len()==self.size&&self.full.canonicalize()?==self.full&&self.full.starts_with(&self.root)
            &&security::identity(&self.full,false)?==self.id,"processor source identity or extent changed");
        if let Some(file)=self.file.as_ref(){
            let h=file.metadata()?;resident(&h)?;
            ensure!(h.len()==self.size&&security::locked_id(file)?==self.id,"held processor source changed");
            security::locked_path_matches(file,&self.full)?;
        }else{
            self.shared_source.as_ref().context("shared processor source guard missing")?.verify_unchanged()?;
        }
        Ok(())
    }
    fn source_reader(&self)->Result<File>{
        if let Some(guard)=self.shared_source.as_ref(){
            let file=guard.open_reader()?;
            ensure!(guard.cached_ordinary_native_id().as_deref()==Some(security::full_file_identity_handle(&file)?.as_str())
                &&security::locked_id(&file)?==self.id&&file.metadata()?.len()==self.size,"shared processor actual reader identity changed");
            security::locked_path_matches(&file,&self.full)?;Ok(file)
        }else{Ok(self.file.as_ref().context("held processor data handle missing")?.try_clone()?)}
    }
    fn read_exact_inner(&self, collect: bool) -> Result<(Option<Vec<u8>>,String)> {
        self.check_identity()?;
        ensure!(!collect || self.size <= MAX_RECORD as u64, "processor Pack record exceeds bound");
        let mut data = collect.then(|| Vec::with_capacity(self.size as usize));
        let mut file = self.source_reader()?;
        file.seek(SeekFrom::Start(0))?;
        let mut h = blake3::Hasher::new();
        let mut buf = [0u8;64*1024];
        let mut left = self.size;
        while left != 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..want])?;
            ensure!(n > 0, "processor source short read");
            h.update(&buf[..n]);
            if let Some(data) = &mut data { data.extend_from_slice(&buf[..n]); }
            left -= n as u64;
        }
        ensure!(file.read(&mut buf[..1])? == 0,"processor source extent changed");
        self.check_identity()?;
        Ok((data,h.finalize().to_hex().to_string()))
    }
    fn read_exact(&self,collect:bool)->Result<Option<Vec<u8>>>{let(data,hash)=self.read_exact_inner(collect)?;ensure!(hash==self.hash,"processor source full content changed");Ok(data)}
    pub(super) fn verify(&self) -> Result<()> { self.read_exact(false).map(|_| ()) }
    pub(super) fn root(&self)->&Path{&self.root}
    pub(super) fn relative(&self)->&str{&self.relative}
    pub(super) fn physical_id(&self)->&str{&self.id}
    pub(super) fn size(&self)->u64{self.size}
    pub(super) fn hash(&self)->&str{&self.hash}
}

/// Fields stay private to the actual transport module. The session and
/// exact source leases stay live through the host ACK.
pub(super) struct PackTransportCommit<'s> {
    plan_digest:String, receipt:CommittedPackGenerationReceipt,
    session:DirectS3DataPackSession, sources:Vec<&'s HeldProcessorSource>,
}
impl PackTransportCommit<'_> {
    pub(super) fn plan_digest(&self)->&str{&self.plan_digest}
    pub(super) fn receipt(&self)->&CommittedPackGenerationReceipt{&self.receipt}
    pub(super) fn recheck(&self)->Result<()> {
        let (head,wire)=self.session.observe_remote_head_readonly()?.context("Pack committed head missing")?;
        ensure!(head==self.receipt.head&&wire.pack_etags==self.receipt.pack_etags,"Pack current head changed; keep host attempt");
        for s in &self.sources{s.verify()?;}Ok(())
    }
}
pub(super) struct SplitTransportCommit<'s> {
    plan_digest:String,receipt:CommittedSplitV4Receipt,session:DirectS3SplitV4Session,
    source:&'s HeldProcessorSource,cold:HeldProcessorSource,
}
impl SplitTransportCommit<'_> {
    pub(super) fn plan_digest(&self)->&str{&self.plan_digest}
    pub(super) fn receipt(&self)->&CommittedSplitV4Receipt{&self.receipt}
    pub(super) fn recheck(&self)->Result<()> {
        let (etag,head)=self.session.observe_remote_split_head_readonly()?.context("Split committed head missing")?;
        ensure!(etag==self.receipt.head_etag&&head.generation==1&&head.envelope_seal==self.receipt.envelope_seal,
            "Split current head changed; keep host attempt");
        self.cold.verify()?;self.source.verify()?;Ok(())
    }
}

pub(super) fn publish_pack_after_armed<'s>(armed:&Armed<'_>, sources:&[&'s HeldProcessorSource],
    codec:&impl RecordCodec)->Result<PackTransportCommit<'s>> {
    armed.verify()?;
    ensure!(armed.layout()==&Layout::Pack&&(2..=8).contains(&sources.len())&&armed.sources().len()==sources.len(),"Pack exact armed shape");
    let directory_id=armed.directory_id().context("Pack directory identity")?;
    let parent_id=armed.parent_id().context("Pack parent identity")?;
    ensure!(digest(directory_id)&&digest(parent_id)&&armed.policy_revision()>0,"Pack first batch identity");
    let first=sources[0];let parent=first.full.parent().context("Pack parent")?;
    let logical_parent=first.relative.rsplit_once('/').map_or("",|(p,_)|p);
    let mut ids=BTreeSet::new();let mut paths=BTreeSet::new();let mut total=0u64;let mut inputs=Vec::new();
    for (s,candidate) in sources.iter().zip(armed.sources()) {
        ensure!(candidate.source_is(s)&&s.root==first.root&&s.full.parent()==Some(parent)&&digest(candidate.logical_id())&&
            ids.insert(candidate.logical_id())&&paths.insert(s.relative.to_lowercase()),"Pack exact armed source/directory drift");
        total=total.checked_add(s.size).context("Pack batch total overflow")?;
        ensure!(total<=PACK_PLAIN_MAX,"Pack first batch too large");
        let bytes=s.read_exact(true)?.context("Pack source bytes")?;
        inputs.push(LogicalPackInput{relative_path:s.relative.clone(),directory_id:directory_id.to_owned(),parent_id:parent_id.to_owned(),
            logical_id:candidate.logical_id().to_owned(),logical_revision:1,policy_revision:armed.policy_revision(),bytes});
    }
    armed.verify()?;
    ensure!(armed.grant().repository_id("pack",logical_parent)?==armed.repository_id(),"Pack armed namespace drift");
    let session=DirectS3DataPackSession::open_from_active(armed.grant().clone(),logical_parent)?;
    ensure!(session.observe_remote_head_readonly()?.is_none(),"Pack first head already exists; inspect only");
    armed.verify()?;
    let outcome=session.publish_directory_batch(&inputs,Format::Raw,false,None,PACK_TARGET,codec,PackFaultBoundary::None)?;
    let PackPublishOutcome::Committed(receipt)=outcome else {anyhow::bail!("Pack publish not committed; keep host attempt, no replay")};
    ensure!(receipt.generation==1&&receipt.pack_count==1&&receipt.pack_etags.len()==1&&receipt.entry_count==inputs.len()&&receipt.held_singleton_paths.is_empty(),
        "Pack partial or unexpected commit; keep host attempt");
    for input in &inputs {
        let cold=session.cold_read_current_record(&input.logical_id,codec)?;
        ensure!(cold.generation==1&&cold.logical_id==input.logical_id&&receipt.pack_etags.contains_key(&cold.pack_id)&&cold.format==Format::Raw&&!cold.encrypted&&cold.plaintext==input.bytes,
            "Pack cold content mismatch; keep host attempt");
    }
    let proof=PackTransportCommit{plan_digest:armed.plan_digest().to_owned(),receipt,session,sources:sources.to_vec()};
    proof.recheck()?;armed.verify()?;Ok(proof)
}

pub(super) fn publish_split_after_armed<'s>(armed:&Armed<'_>,source:&'s HeldProcessorSource,
    limits:LargeScaleLimits,manifest:&LargeChunkManifestCodecV4)->Result<SplitTransportCommit<'s>> {
    armed.verify()?;
    ensure!(armed.layout()==&Layout::Split&&armed.sources().len()==1&&armed.sources()[0].source_is(source),"Split exact armed source drift");
    ensure!(limits==LargeScaleLimits::standard_large(),"first Direct processor limits changed");
    let setting=armed.split_setting().context("explicit split policy required")?;
    let leaf=source.full.file_name().and_then(|s|s.to_str()).context("split source leaf")?;
    let config=supported_raw_split_config(setting,source.size,leaf)?.context("raw source does not qualify for supported primary split")?;
    ensure!(armed.grant().repository_id("split",source.relative())?==armed.repository_id(),"Split armed namespace drift");
    let mode=LargeSplitMode::Explicit(config);let name=source.full.file_name().and_then(|s|s.to_str()).context("split source leaf")?;
    source.verify()?;armed.verify()?;
    let session=DirectS3SplitV4Session::open_from_active(armed.grant().clone(),source.relative())?;
    let sink_parent=armed.grant().catalog_state()?.join(format!("session-split-{}",armed.repository_id()));
    let sink_lease=RootLease::open(&sink_parent)?;
    ensure!(!sink_parent.starts_with(&source.root)&&!source.root.starts_with(&sink_parent),"cold read sink overlaps workspace");
    let cold_output=sink_parent.join("ordinary-processor-cold.bin");
    match fs::symlink_metadata(&cold_output){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),_=>anyhow::bail!("cold read sink is occupied or unknown")}
    ensure!(session.observe_remote_split_head_readonly()?.is_none(),"Split first head already exists; inspect only");
    armed.verify()?;
    let result=session.publish_large_file_split_v4(&source.full,name,CombinedTransformSpec::raw(),None,&mode,limits,manifest,SplitFaultBoundary::None)?;
    let SplitPublishOutcome::Committed(receipt)=result else{anyhow::bail!("Split publish not committed; keep host attempt, no replay")};
    ensure!(receipt.generation==1&&receipt.logical_name==name&&receipt.logical_bytes==source.size&&receipt.logical_blake3==source.hash&&
        matches!(receipt.outcome,WireSplitOutcome::Split{data_parts} if data_parts>=2&&data_parts as usize==receipt.data_parts_count),"Split receipt mismatch; keep host attempt");
    let (cold,_)=session.cold_read_split_v4_to_path(None,None,manifest,&cold_output,limits)?;
    ensure!(cold.output_path==cold_output&&cold.logical_name==name&&cold.logical_bytes==source.size&&cold.logical_blake3==source.hash&&
        cold.data_parts_count==receipt.data_parts_count,
        "Split cold content mismatch; keep host attempt");
    let held_cold=HeldProcessorSource::open(&sink_parent,"ordinary-processor-cold.bin",source.size,&source.hash,&Selection::All,false)?;
    ensure!(held_cold.physical_id()==cold.output_win32_file_id,"Split cold output identity mismatch");
    sink_lease.verify()?;
    let proof=SplitTransportCommit{plan_digest:armed.plan_digest().to_owned(),receipt,session,source,cold:held_cold};
    proof.recheck()?;armed.verify()?;Ok(proof)
}

#[cfg(test)]
#[test]
fn raw_first_split_admission_uses_actual_standard_limits_before_arm()->Result<()> {
    let make=|format,part_bytes|SplitSettingV2::Configured{format,threshold_bytes:part_bytes,part_bytes};
    let standard=4*1024*1024;
    assert!(supported_raw_split_config(make(SplitFormatV2::RcloneSimpleJson,1024),standard+17,"small-part.bin")?.is_none());
    assert!(supported_raw_split_config(make(SplitFormatV2::RcloneSimpleJson,standard),standard,"threshold.bin")?.is_none());
    assert!(supported_raw_split_config(make(SplitFormatV2::RcloneSimpleJson,standard),standard+17,"owned.bin")?.is_some());
    assert!(supported_raw_split_config(make(SplitFormatV2::OpenListFolder,standard),standard+17,"other.bin")?.is_none());
    Ok(())
}


// V2 only: actual opaque immediate postpublication proof. This is not cold
// restart authority. All selected source leases and actual P6 retained
// physical receipts live until E and the host ACK settle the same operation.
use super::direct_processor_catalog::catalog_v2::{ArmedV2,DispatchArmedV2};
use crate::remote_store::direct_s3_pack_split::P6V2RetainedReceipts;

enum CurrentV2Transport<'s>{
    Pack{session:DirectS3DataPackSession,receipt:CommittedPackGenerationReceipt,sources:Vec<&'s HeldProcessorSource>},
    Split{session:DirectS3SplitV4Session,receipt:CommittedSplitV4Receipt,source:&'s HeldProcessorSource,cold:HeldProcessorSource},
}
pub(crate) struct CurrentV2PublicationProof<'s>{transport:CurrentV2Transport<'s>,retained:P6V2RetainedReceipts,receipt_raw:Vec<u8>}
impl CurrentV2PublicationProof<'_>{
    pub(crate) fn operation(&self)->&str{self.retained.initial().operation()}
    pub(crate) fn plan_digest(&self)->&str{self.retained.initial().plan_digest()}
    pub(crate) fn repository_id(&self)->&str{self.retained.initial().repository_id()}
    pub(crate) fn session_fid(&self)->&str{self.retained.initial().session_fid()}
    pub(crate) fn receipt_raw(&self)->&[u8]{&self.receipt_raw}
    pub(crate) fn retained(&self)->&P6V2RetainedReceipts{&self.retained}
    pub(crate) fn cold_output(&self)->Option<(&str,&str,u64,&str)>{match &self.transport{
        CurrentV2Transport::Pack{..}=>None,
        CurrentV2Transport::Split{cold,..}=>Some(("ordinary-processor-cold.bin",cold.physical_id(),cold.size(),cold.hash()))
    }}
    pub(crate) fn verify_gate(&self,gate:&DispatchArmedV2<'_, '_, '_>)->Result<()>{
        let i=self.retained.initial();gate.verify_intent_reference(i.operation(),i.plan_digest(),i.repository_id(),i.session_fid(),
            i.intent_relative_path(),i.intent_fid(),i.intent_bytes(),i.intent_digest())?;
        self.verify_current()?;gate.verify_for_dispatch()
    }
    /// The full initial remote cold plaintext/primary split reconstruction
    /// occurred inside the private constructor below. Current rechecks bind
    /// the same actual sealed head+ETags and all retained full local bytes;
    /// this is not a claim of another remote byte reconstruction on each call.
    pub(crate) fn verify_current(&self)->Result<()>{
        self.retained.verify_session_census(self.cold_output().is_some())?;
        let actual=match &self.transport{
            CurrentV2Transport::Pack{session,receipt,sources}=>{
                for s in sources{s.verify()?;}
                let(head,wire)=session.observe_remote_head_readonly()?.context("v2 Pack current head missing")?;
                ensure!(head==receipt.head&&wire.reference_schema==receipt.reference_schema&&wire.pack_etags==receipt.pack_etags&&self.retained.baseline()?.digest()==receipt.baseline_digest,
                    "v2 Pack current head/baseline changed; HOLD");
                for s in sources{s.verify()?;}serde_json::to_vec(receipt)?
            }
            CurrentV2Transport::Split{session,receipt,source,cold}=>{
                source.verify()?;cold.verify()?;
                let(etag,head)=session.observe_remote_split_head_readonly()?.context("v2 Split current head missing")?;
                ensure!(etag==receipt.head_etag&&head.generation==1&&head.envelope_seal==receipt.envelope_seal,
                    "v2 Split current head changed; HOLD");
                source.verify()?;cold.verify()?;serde_json::to_vec(receipt)?
            }
        };
        ensure!(!actual.is_empty()&&actual.len()<=128*1024&&actual==self.receipt_raw,"v2 actual canonical receipt drift");
        self.retained.verify_session_census(self.cold_output().is_some())?;Ok(())
    }
}

pub(in crate::direct) fn publish_pack_v2_after_armed<'a,'w,'g,'s>(armed:ArmedV2<'a,'w,'g>,sources:&[&'s HeldProcessorSource],codec:&impl RecordCodec)
    ->Result<(DispatchArmedV2<'a,'w,'g>,CurrentV2PublicationProof<'s>)>{
    armed.verify_held_sources(sources)?;
    ensure!((2..=8).contains(&sources.len()),"v2 Pack exact selected count");
    let mut inputs=Vec::new();let mut total=0u64;
    for s in sources{
        let(directory_id,parent_id,logical_id,revision)=armed.pack_input_identity(s.relative())?;
        total=total.checked_add(s.size()).context("v2 Pack input extent overflow")?;ensure!(total<=PACK_PLAIN_MAX,"v2 Pack input byte bound");
        inputs.push(LogicalPackInput{relative_path:s.relative().to_owned(),directory_id:directory_id.to_owned(),parent_id:parent_id.to_owned(),
            logical_id:logical_id.to_owned(),logical_revision:1,policy_revision:revision,bytes:s.read_exact(true)?.context("v2 held source bytes")?});
    }
    armed.verify_held_sources(sources)?;
    let expected_reference=armed.pack_reference_schema();
    let(session,receipt,gate,retained)=DirectS3DataPackSession::publish_directory_batch_v2(armed,&inputs,codec)?;
    ensure!(receipt.reference_schema==expected_reference,"v2 Pack publication manifest schema differs from durable plan");
    ensure!(receipt.generation==1&&receipt.pack_count==1&&receipt.pack_etags.len()==1&&receipt.entry_count==inputs.len()&&receipt.held_singleton_paths.is_empty(),
        "v2 Pack partial or unexpected actual commit; HOLD");
    gate.verify_for_dispatch()?;retained.verify_session_census(false)?;
    for input in &inputs{
        let cold=if expected_reference==Some(2){session.cold_read_reference_current_record(&input.logical_id,codec)?}else{session.cold_read_current_record(&input.logical_id,codec)?};
        ensure!(cold.generation==1&&cold.logical_id==input.logical_id&&receipt.pack_etags.contains_key(&cold.pack_id)&&cold.format==Format::Raw
            &&!cold.encrypted&&cold.plaintext==input.bytes,"v2 Pack exact cold plaintext mismatch; HOLD");
        gate.verify_for_dispatch()?;
    }
    let receipt_raw=serde_json::to_vec(&receipt)?;
    let proof=CurrentV2PublicationProof{transport:CurrentV2Transport::Pack{session,receipt,sources:sources.to_vec()},retained,receipt_raw};
    proof.verify_gate(&gate)?;Ok((gate,proof))
}

pub(in crate::direct) fn publish_split_v2_after_armed<'a,'w,'g,'s>(armed:ArmedV2<'a,'w,'g>,source:&'s HeldProcessorSource,manifest:&LargeChunkManifestCodecV4)
    ->Result<(DispatchArmedV2<'a,'w,'g>,CurrentV2PublicationProof<'s>)>{
    publish_split_v2_scoped(armed,source,manifest,None,None)
}
pub(in crate::direct) fn publish_crypt_split_v2_after_armed<'a,'w,'g,'s>(armed:ArmedV2<'a,'w,'g>,source:&'s HeldProcessorSource,manifest:&LargeChunkManifestCodecV4,master:&str)
    ->Result<(DispatchArmedV2<'a,'w,'g>,CurrentV2PublicationProof<'s>)>{
    publish_split_v2_scoped(armed,source,manifest,Some(master),None)
}
pub(in crate::direct) fn publish_zstd_split_v2_after_armed<'a,'w,'g,'s>(armed:ArmedV2<'a,'w,'g>,source:&'s HeldProcessorSource,
    manifest:&LargeChunkManifestCodecV4,stage:&HeldZstdSplitStageV2<'_>)
    ->Result<(DispatchArmedV2<'a,'w,'g>,CurrentV2PublicationProof<'s>)>{
    stage.verify_held_source(source)?;publish_split_v2_scoped(armed,source,manifest,None,Some(stage))
}
fn publish_split_v2_scoped<'a,'w,'g,'s>(armed:ArmedV2<'a,'w,'g>,source:&'s HeldProcessorSource,manifest:&LargeChunkManifestCodecV4,master:Option<&str>,zstd:Option<&HeldZstdSplitStageV2<'_>>)
    ->Result<(DispatchArmedV2<'a,'w,'g>,CurrentV2PublicationProof<'s>)>{
    armed.verify_held_sources(&[source])?;ensure!(armed.crypt_split_recipe().is_some()==master.is_some()
        &&armed.zstd_split_recipe()==zstd.map(|s|s.recipe())&&!(master.is_some()&&zstd.is_some()),"v2 Split exact explicit transform mode mismatch");
    let name=source.full.file_name().and_then(|s|s.to_str()).context("v2 Split source leaf")?;
    let setting=armed.split_setting().context("v2 explicit split policy required")?;
    let(recipe_wire,primary_parts)=if let Some(recipe)=armed.crypt_split_recipe(){(recipe.wire_bytes(),recipe.primary_parts())}
        else if let Some(recipe)=armed.zstd_split_recipe(){(recipe.wire_bytes(),recipe.primary_parts())}
        else{let cfg=supported_raw_split_config(setting,source.size(),name)?.context("v2 unsupported raw primary split")?;(source.size(),(1+(source.size()-1)/cfg.part_bytes).try_into()?)};
    let config=if let Some(recipe)=armed.crypt_split_recipe(){recipe.validate_for(setting,source.size(),name)?}
        else if let Some(recipe)=armed.zstd_split_recipe(){recipe.validate_for(setting,source.size(),name)?}
        else{supported_raw_split_config(setting,source.size(),name)?.context("v2 unsupported raw primary split")?};
    let mode=LargeSplitMode::Explicit(config);let limits=LargeScaleLimits::standard_large();
    let sink_parent=armed.created_witness().session_path().to_owned();let sink_lease=RootLease::open(&sink_parent)?;
    ensure!(!sink_parent.starts_with(&source.root)&&!source.root.starts_with(&sink_parent),"v2 cold output overlaps workspace");
    let cold_output=sink_parent.join("ordinary-processor-cold.bin");
    match fs::symlink_metadata(&cold_output){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),_=>anyhow::bail!("v2 cold output occupied or unknown")}
    armed.verify_held_sources(&[source])?;
    let(session,receipt,gate,retained,key)=if let Some(master)=master{
        let(s,r,g,p,k)=DirectS3SplitV4Session::publish_crypt_split_v4_v2(armed,&source.full,name,&mode,manifest,master)?;(s,r,g,p,Some(k))
    }else if let Some(stage)=zstd{
        let(s,r,g,p)=DirectS3SplitV4Session::publish_zstd_split_v4_v2(armed,&source.full,name,&mode,manifest,stage)?;(s,r,g,p,None)
    }else{let(s,r,g,p)=DirectS3SplitV4Session::publish_large_file_split_v4_v2(armed,&source.full,name,&mode,manifest)?;(s,r,g,p,None)};
    ensure!(receipt.generation==1&&receipt.logical_name==name&&receipt.logical_bytes==source.size&&receipt.logical_blake3==source.hash
        &&receipt.wire_bytes==recipe_wire&&receipt.sidecar_present==zstd.is_some()&&matches!(receipt.outcome,WireSplitOutcome::Split{data_parts} if data_parts==primary_parts&&data_parts>=2&&data_parts as usize==receipt.data_parts_count),
        "v2 Split exact primary receipt mismatch; HOLD");
    gate.verify_for_dispatch()?;retained.verify_session_census(false)?;source.verify()?;
    let content=key.as_ref().map(|k|k.material()).transpose()?;
    let(cold,_)=session.cold_read_split_v4_to_path(None,content.as_ref(),manifest,&cold_output,limits)?;
    ensure!(cold.output_path==cold_output&&cold.logical_name==name&&cold.logical_bytes==source.size&&cold.logical_blake3==source.hash
        &&cold.data_parts_count==receipt.data_parts_count
        &&(zstd.is_none()||cold.sidecar_members_count==1),
        "v2 Split exact cold content mismatch; HOLD");
    let held_cold=HeldProcessorSource::open(&sink_parent,"ordinary-processor-cold.bin",source.size,&source.hash,&Selection::All,false)?;
    ensure!(held_cold.physical_id()==cold.output_win32_file_id,"v2 Split cold output identity mismatch");sink_lease.verify()?;
    let receipt_raw=serde_json::to_vec(&receipt)?;
    let proof=CurrentV2PublicationProof{transport:CurrentV2Transport::Split{session,receipt,source,cold:held_cold},retained,receipt_raw};
    proof.verify_gate(&gate)?;Ok((gate,proof))
}

#[path="direct_processor_cold_source_v2.rs"]
mod cold_source_v2;
#[doc(hidden)] pub use cold_source_v2::{ColdV2HeldSelection,ColdV2HeldSource,ColdV2HeldGroup,ColdV2SourceDigests};

#[path="direct_processor_crypt_split_v2.rs"]
mod crypt_split_v2;
pub(crate) use crypt_split_v2::{SplitWireRecipeV2,CryptSplitContentKeyV2,supported_crypt_split_config};

#[path="direct_processor_zstd_split_v2.rs"]
mod zstd_split_v2;
pub(crate) use zstd_split_v2::{HeldZstdSplitStageV2,ZstdSplitWireRecipeV2};

#[cfg(test)]
#[test]
fn fixed_native_physical_v2_checksum_guard_refuses_both_non_native_modes()->Result<()>{
    let binding=cloudsync_base::allow_roots::Binding::new("direct","fixture","fixture-root").map_err(|e|anyhow::anyhow!("fixture binding: {e:?}"))?;
    let setting=SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes:4*1024*1024,part_bytes:4*1024*1024};
    let off=LargeFileSplitPolicyV2::new(binding,1,setting,vec![])?;
    require_fixed_native_v2_checksum_off(&off)?;
    for compatibility in [ExternalHashCompatibility::RcloneMd5OpenListSha256,ExternalHashCompatibility::RcloneSha1OpenListSha256]{
        let selected=off.clone().with_checksum_compatibility_draft(compatibility);
        assert!(require_fixed_native_v2_checksum_off(&selected).unwrap_err().to_string().contains("requires Off"));
        assert_eq!(selected.checksum_compatibility(),compatibility,"rejected policy must not be silently rewritten");
    }
    Ok(())
}
