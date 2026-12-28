//! Private first-generation Direct S3 dispatch using a durable armed host token.
//! Session construction, exact durable owner/selection/catalog requalification,
//! one-shot attempt arming and local ACK must be provided by the real enrolled
//! host before this can become a production entry. These transport adapters do
//! not create that authority and must never be called on a legacy Direct index.
//! The first execution profile is intentionally raw-content Pack or explicit
//! raw-content V4 split; no implicit ordinary files/ publication or replay.

use crate::{
    allow_roots::{Scope, Selection},
    immutable_pack::{Format, RecordCodec, MAX_RECORD},
    large_file_chunk_local::RootLease,
    large_file_streaming_chunk::{CombinedTransformSpec, LargeChunkManifestCodecV4, ExternalChunkFormat, LargeSplitConfig,
        LargeScaleLimits, LargeSplitMode, WireSplitOutcome},
    managed_local_security as security,
    model,
    remote_store::direct_s3_pack_split::{CommittedPackGenerationReceipt,
        CommittedSplitV4Receipt, DirectS3DataPackSession, DirectS3SplitV4Session,
        LogicalPackInput, PackFaultBoundary, PackPublishOutcome, SplitFaultBoundary,
        SplitPublishOutcome},
};
use super::direct_processor_catalog::{Armed, Layout};
use crate::large_file_chunk_policy::{SplitFormatV2, SplitSettingV2};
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

fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn resident(m: &fs::Metadata) -> Result<()> {
    ensure!(m.file_attributes() & BAD_ATTRS == 0 && !m.file_type().is_symlink(), "processor source is not ordinary resident data");
    Ok(())
}

/// A physical source observation, not an enrollment/remote authority. Holds
/// every selected parent and the actual file in deny-write/delete read mode.
/// The surrounding host must retain its independently verified owner lock.
pub(super) struct HeldProcessorSource {
    root: PathBuf,
    root_lease: RootLease,
    parents: Vec<(PathBuf, File, String)>,
    file: File,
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
        ensure!(model::valid_path(relative) && !relative.split('/').any(|p|
            p.to_ascii_lowercase().starts_with(".cloudsync-")) &&
            !crate::local_apply_contract::reserved(relative), "reserved processor source path");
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
        let file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | NO_RECALL).open(&full)?;
        let mut out = Self { root: root.to_owned(), root_lease, parents, file, full,
            relative: relative.to_owned(), id, size, hash: String::new() };
        out.hash=out.read_exact_inner(false)?.1;out.verify()?;
        Ok(out)
    }
    fn check_identity(&self) -> Result<()> {
        self.root_lease.verify()?;
        for (p, f, id) in &self.parents {
            resident(&security::ordinary(p, true)?)?;
            resident(&f.metadata()?)?;
            ensure!(security::identity(p, true)? == *id && model::ordinary_handle_identity(f, true)? == *id,
                "processor source ancestor changed");
        }
        let m = security::ordinary(&self.full, false)?; resident(&m)?;
        let h = self.file.metadata()?; resident(&h)?;
        ensure!(m.len() == self.size && h.len() == self.size && self.full.canonicalize()? == self.full &&
            self.full.starts_with(&self.root) && security::locked_id(&self.file)? == self.id &&
            security::identity(&self.full, false)? == self.id, "processor source identity or extent changed");
        security::locked_path_matches(&self.file, &self.full)?;
        Ok(())
    }
    fn read_exact_inner(&self, collect: bool) -> Result<(Option<Vec<u8>>,String)> {
        self.check_identity()?;
        ensure!(!collect || self.size <= MAX_RECORD as u64, "processor Pack record exceeds bound");
        let mut data = collect.then(|| Vec::with_capacity(self.size as usize));
        let mut file = self.file.try_clone()?;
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
    let Some(SplitSettingV2::Configured{format,threshold_bytes,part_bytes})=armed.split_setting() else{anyhow::bail!("explicit split policy required")};
    let format=match format {
        SplitFormatV2::RcloneSimpleJson=>ExternalChunkFormat::rclone_default(None),
        SplitFormatV2::OpenListFolder=>anyhow::bail!("first Direct processor route supports Rclone split only"),
    };
    let config=LargeSplitConfig{format,threshold_bytes,part_bytes};config.validate(limits)?;
    ensure!(source.size>config.threshold_bytes&&source.size>config.part_bytes&&config.part_bytes<=64*1024*1024,"raw source does not qualify for primary split");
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
        cold.logical_sha256==receipt.logical_sha256&&cold.logical_md5==receipt.logical_md5&&cold.data_parts_count==receipt.data_parts_count,
        "Split cold content mismatch; keep host attempt");
    let held_cold=HeldProcessorSource::open(&sink_parent,"ordinary-processor-cold.bin",source.size,&source.hash,&Selection::All,false)?;
    ensure!(held_cold.physical_id()==cold.output_win32_file_id,"Split cold output identity mismatch");
    sink_lease.verify()?;
    let proof=SplitTransportCommit{plan_digest:armed.plan_digest().to_owned(),receipt,session,source,cold:held_cold};
    proof.recheck()?;armed.verify()?;Ok(proof)
}
