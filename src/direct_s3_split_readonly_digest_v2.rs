//! Actual raw-only V2 current Split digest readback, as P6 private child.
//! The parent independently qualifies exact owner/current head and conditional
//! envelope GET. This helper opens the actual sealed manifest and verifies
//! every declared primary member/commit marker, streams only conditional GETs
//! into bounded digest state, and compares the actual held source. No output
//! file, PUT/delete, replay, fallback, or caller-provided authority.
use super::*;
use crate::direct::direct_processor_catalog::catalog_v2::cold::{LocalV2ColdGroup,LocalV2ReceiptView};
use crate::direct::direct_processor_dispatch::{ColdV2HeldSource,ColdV2SourceDigests,CryptSplitContentKeyV2};
use crate::repository_key_codec::PublicParameters;
use crate::large_file_chunk::{self as chunks,Limits as ChunkLimits,Member as ChunkMember,RcloneFormat,WireHashes};
use crate::large_file_chunk_policy::{SplitFormatV2,SplitSettingV2};
use crate::large_file_streaming_chunk::{ExternalChunkFormat,LargeSplitConfig};
use md5::{Digest as _,Md5};
use sha1::Sha1;

const MAX_RAW_V2_SOURCE:u64=1024*1024*1024;
const MAX_MARKER_V2:u64=64*1024;

struct DigestAccumulator{max:u64,bytes:u64,b3:blake3::Hasher,sha256:Sha256,md5:Md5,sha1:Sha1}
impl DigestAccumulator{
    fn new(max:u64)->Self{Self{max,bytes:0,b3:blake3::Hasher::new(),sha256:Sha256::new(),md5:Md5::new(),sha1:Sha1::new()}}
    fn update(&mut self,b:&[u8])->io::Result<()>{
        let next=self.bytes.checked_add(b.len() as u64).ok_or_else(||io::Error::new(io::ErrorKind::InvalidData,"v2 digest extent overflow"))?;
        if next>self.max{return Err(io::Error::new(io::ErrorKind::InvalidData,"v2 digest exceeds authenticated extent"));}
        self.bytes=next;self.b3.update(b);self.sha256.update(b);self.md5.update(b);self.sha1.update(b);Ok(())
    }
    fn finish(self)->Result<ColdV2SourceDigests>{ensure!(self.bytes==self.max,"v2 digest exact EOF extent");
        Ok(ColdV2SourceDigests{bytes:self.bytes,blake3:self.b3.finalize().to_hex().to_string(),sha256:format!("{:x}",self.sha256.finalize()),
            md5:format!("{:x}",self.md5.finalize()),sha1:format!("{:x}",self.sha1.finalize())})}
}
struct DigestRead<'a,R>{inner:&'a mut R,acc:DigestAccumulator}
impl<R:Read> Read for DigestRead<'_,R>{fn read(&mut self,b:&mut[u8])->io::Result<usize>{let n=self.inner.read(b)?;self.acc.update(&b[..n])?;Ok(n)}}
struct DigestSink{acc:DigestAccumulator}
impl Write for DigestSink{fn write(&mut self,b:&[u8])->io::Result<usize>{self.acc.update(b)?;Ok(b.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}

/// Data-only result for the parent all-group current-head verifier. The private
/// constructor below is not exported as a standalone authorization capability.
pub(super) struct RawSplitV2Readback{
    pub(super) digests:ColdV2SourceDigests,pub(super) member_keys:Vec<String>,
    pub(super) data_parts:usize,pub(super) range_receipts:usize,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_raw_split_readonly_digest(op:&Operator,runtime:&Arc<tokio::runtime::Runtime>,binding:&Binding,
    env:&RemoteSplitGenerationEnvelope,group:&LocalV2ColdGroup,source:&ColdV2HeldSource,codec:&LargeChunkManifestCodecV4,
    receipt:&CommittedSplitV4Receipt)->Result<RawSplitV2Readback>{
    ensure!(group.crypt_split_recipe().is_none()&&group.zstd_split_recipe().is_none(),"v2 cold raw Split recipe mismatch");
    verify_split_readonly_digest(op,runtime,binding,env,group,source,codec,receipt,None)
}
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_crypt_split_readonly_digest(op:&Operator,runtime:&Arc<tokio::runtime::Runtime>,binding:&Binding,
    env:&RemoteSplitGenerationEnvelope,group:&LocalV2ColdGroup,source:&ColdV2HeldSource,codec:&LargeChunkManifestCodecV4,
    receipt:&CommittedSplitV4Receipt,master:&str,params:&PublicParameters)->Result<RawSplitV2Readback>{
    let recipe=group.crypt_split_recipe().context("v2 cold explicit crypt recipe required")?;
    let key=CryptSplitContentKeyV2::derive(master,params,binding,recipe)?;
    verify_split_readonly_digest(op,runtime,binding,env,group,source,codec,receipt,Some(&key))
}
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_zstd_split_readonly_digest(op:&Operator,runtime:&Arc<tokio::runtime::Runtime>,binding:&Binding,
    env:&RemoteSplitGenerationEnvelope,group:&LocalV2ColdGroup,source:&ColdV2HeldSource,codec:&LargeChunkManifestCodecV4,
    receipt:&CommittedSplitV4Receipt)->Result<RawSplitV2Readback>{
    ensure!(group.zstd_split_recipe().is_some()&&group.crypt_split_recipe().is_none(),"v2 cold explicit Zstd recipe required");
    verify_split_readonly_digest(op,runtime,binding,env,group,source,codec,receipt,None)
}
#[allow(clippy::too_many_arguments)]
fn verify_split_readonly_digest(op:&Operator,runtime:&Arc<tokio::runtime::Runtime>,binding:&Binding,
    env:&RemoteSplitGenerationEnvelope,group:&LocalV2ColdGroup,source:&ColdV2HeldSource,codec:&LargeChunkManifestCodecV4,
    receipt:&CommittedSplitV4Receipt,key:Option<&CryptSplitContentKeyV2>)->Result<RawSplitV2Readback>{
    source.verify()?;let binding_id=pack_binding(binding)?;
    ensure!(group.layout_kind()=="split"&&group.sources().len()==1&&group.logical_scope()==source.relative(),"v2 cold Split exact group/source scope");
    let candidate=&group.sources()[0];
    ensure!(candidate.relative()==source.relative()&&candidate.logical_id()==source.logical_id()&&candidate.physical_id()==source.physical_id()
        &&candidate.size()==source.size()&&candidate.hash()==source.hash()&&(1..=MAX_RAW_V2_SOURCE).contains(&source.size()),"v2 cold Split held candidate mismatch");
    let LocalV2ReceiptView::Split(expected_receipt)=group.typed_receipt()? else{bail!("v2 cold Split typed receipt role")};
    ensure!(&expected_receipt==receipt,"v2 cold Split exact SQL receipt mismatch");
    let name=source.relative().rsplit('/').next().context("v2 Split leaf")?;
    let Some(SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes,part_bytes})=group.split_setting() else{bail!("v2 cold raw Rclone split setting required")};
    let limits=LargeScaleLimits::standard_large();
    let recipe=group.crypt_split_recipe();let zstd=group.zstd_split_recipe();ensure!(recipe.is_some()==key.is_some()&&!(recipe.is_some()&&zstd.is_some()),"v2 cold Split key/recipe mismatch");
    let(config,wire_name,wire_bytes,transform)=if let Some(r)=recipe{
        (r.validate_for(group.split_setting().context("v2 Split setting")?,source.size(),name)?,r.wire_name().to_owned(),r.wire_bytes(),CombinedTransformSpec::crypt_only(r.key_version()))
    }else if let Some(r)=zstd{
        (r.validate_for(group.split_setting().context("v2 Zstd Split setting")?,source.size(),name)?,r.wire_name().to_owned(),r.wire_bytes(),
            CombinedTransformSpec::combined(wps365_sdk::transform::CompressModeV2::Zstd,6,false,None))
    }else{let c=LargeSplitConfig{format:ExternalChunkFormat::rclone_default(None),threshold_bytes,part_bytes};c.validate(limits)?;
        (c,name.to_owned(),source.size(),CombinedTransformSpec::raw())};
    ensure!((4*1024*1024..=64*1024*1024).contains(&part_bytes)&&wire_bytes>threshold_bytes&&wire_bytes>part_bytes,
        "v2 cold primary Split transformed threshold/part mismatch");
    let expected_parts=1+(wire_bytes-1)/part_bytes;
    let expected_count:usize=expected_parts.try_into()?;
    ensure!(expected_count>=2&&expected_parts<=u64::from(limits.max_data_parts)&&env.schema==1&&env.domain=="data-split-v4"&&env.repo_id==group.repository_id()
        &&env.binding_id==binding_id&&env.generation==1&&valid_hex64(&env.proposal_id)&&env.proposal_id==receipt.proposal_id
        &&env.logical_name==name&&env.logical_bytes==source.size()&&env.logical_blake3==source.hash()
        &&env.wire_bytes==wire_bytes&&env.outcome==(WireSplitOutcome::Split{data_parts:expected_parts as u32})
        &&receipt.generation==1&&receipt.logical_name==name&&receipt.logical_bytes==source.size()&&receipt.logical_blake3==source.hash()
        &&receipt.wire_bytes==wire_bytes&&receipt.data_parts_count==expected_count&&receipt.sidecar_present==zstd.is_some()&&receipt.outcome==env.outcome,
        "v2 cold actual raw Split envelope/receipt geometry mismatch");
    let m=codec.open(&env.sealed_manifest_v4,limits)?;
    let data=&m.data_group;
    ensure!(&m.binding==binding&&m.repo_id==env.repo_id&&m.proposal_id==env.proposal_id&&m.logical_name==name
        &&m.logical_bytes==source.size()&&m.logical_blake3==source.hash()&&m.logical_sha256==receipt.logical_sha256&&m.logical_md5==receipt.logical_md5
        &&m.transform==transform&&m.actual_compress_mode==zstd.map(|_|wps365_sdk::transform::RCLONE_COMPRESS_MODE_ZSTD)&&m.split_mode==LargeSplitMode::Explicit(config)
        &&m.sidecar_group.is_some()==zstd.is_some()&&data.wire_name==wire_name&&data.wire_bytes==wire_bytes&&data.outcome==env.outcome
        &&(recipe.is_some()||zstd.is_some()||data.wire_blake3==source.hash()&&data.wire_sha256==m.logical_sha256&&data.wire_md5==m.logical_md5),
        "v2 cold authenticated raw Split manifest mismatch");
    // Actual raw Split has exactly N primary chunks and one rclone metadata
    // commit marker. Sidecar/one-part/pass-through does not satisfy this proof.
    let side=m.sidecar_group.as_ref();
    if let Some(r)=zstd{
        let g=side.context("v2 cold Zstd sidecar missing")?;
        ensure!(data.wire_blake3==r.wire_blake3()&&g.wire_name==r.sidecar_name()&&g.wire_bytes==r.sidecar_bytes()
            &&g.wire_blake3==r.sidecar_blake3()&&matches!(g.outcome,WireSplitOutcome::PassThrough)&&g.members.len()==1,
            "v2 cold Zstd authenticated primary/sidecar recipe mismatch");
    }
    ensure!(env.members.len()==expected_count+1+usize::from(zstd.is_some())&&data.members.len()==expected_count+1,
        "v2 cold Split exact member census");
    let cl=ChunkLimits{max_object_bytes:limits.max_wire_bytes,max_part_bytes:limits.max_part_bytes,max_parts:limits.max_data_parts,max_name_bytes:limits.max_name_bytes};
    let shape=chunks::plan_rclone(&wire_name,wire_bytes,part_bytes,&RcloneFormat::default(),true,false,None,
        WireHashes{md5:Some(data.wire_md5.clone()),..Default::default()},cl)?;
    ensure!(shape.parts().len()==expected_count&&shape.markers().len()==1&&shape.total()==wire_bytes,"v2 cold exact rclone primary plan");
    let mut keys=BTreeSet::new();let mut paths=BTreeSet::new();let mut parts=Vec::new();let mut marker=None;
    let mut members=Vec::new();let mut sidecar=None;
    let sealed_members=data.members.iter().chain(side.into_iter().flat_map(|g|g.members.iter()));
    for (i,(remote,sealed)) in env.members.iter().zip(sealed_members).enumerate(){
        ensure!(remote.role==sealed.role&&remote.index==sealed.index&&remote.offset_in_wire==sealed.offset_in_wire
            &&remote.relative_path==sealed.relative_path&&remote.bytes==sealed.bytes&&remote.blake3==sealed.blake3&&remote.sha256==sealed.sha256
            &&remote.bytes>0&&valid_hex64(&remote.blake3)&&valid_hex64(&remote.sha256)&&s3_preview_strong_etag(&remote.etag)
            &&remote.s3_key==format!("data-split/{}/{}/proposals/{}/members/{i:06}-{}",binding_id,env.repo_id,env.proposal_id,remote.blake3)
            &&keys.insert(remote.s3_key.clone())&&paths.insert(remote.relative_path.to_lowercase()),"v2 cold Split actual/authenticated member mismatch");
        if remote.role!=PhysicalMemberRole::SidecarPlain{members.push(ChunkMember{path:remote.relative_path.clone(),size:remote.bytes,is_file:true});}
        match remote.role{
            PhysicalMemberRole::DataChunk=>{ensure!(remote.bytes<=part_bytes&&remote.index.is_some(),"v2 cold primary chunk extent/index");parts.push(remote.clone());},
            PhysicalMemberRole::CommitMarker=>{ensure!(remote.index.is_none()&&remote.offset_in_wire==wire_bytes&&remote.bytes<=MAX_MARKER_V2
                &&marker.replace(remote).is_none(),"v2 cold Split commit marker role");},
            PhysicalMemberRole::SidecarPlain=>{let r=zstd.context("unexpected v2 cold sidecar")?;
                ensure!(remote.index==Some(0)&&remote.offset_in_wire==0&&remote.relative_path==r.sidecar_name()
                    &&remote.bytes==r.sidecar_bytes()&&remote.blake3==r.sidecar_blake3()&&sidecar.replace(remote).is_none(),
                    "v2 cold Zstd exact sidecar member mismatch");},
            _=>bail!("v2 cold Split unexpected nonprimary member")
        }
    }
    parts.sort_by_key(|p|(p.offset_in_wire,p.index));
    ensure!(parts.len()==expected_count,"v2 cold primary chunk count");
    for (i,(part,expected)) in parts.iter().zip(shape.parts()).enumerate(){
        ensure!(part.index==Some(i as u32)&&part.relative_path==expected.path&&part.offset_in_wire==expected.offset&&part.bytes==expected.size,
            "v2 cold primary chunk exact index/path/offset/extent");
    }
    let marker=marker.context("v2 cold Split commit marker absent")?;let expected_marker=&shape.markers()[0];
    ensure!(marker.relative_path==expected_marker.path&&marker.bytes==expected_marker.bytes.len() as u64,"v2 cold Split marker plan mismatch");
    let raw_marker=s3_conditional_get_full_once(op,runtime,&marker.s3_key,&marker.etag,MAX_MARKER_V2,Some(marker.bytes),Some(&marker.blake3))
        .map_err(|e|anyhow::anyhow!("v2 cold Split actual commit marker GET: {e}"))?;
    ensure!(raw_marker==expected_marker.bytes&&sha256_hex(&raw_marker)==marker.sha256,"v2 cold Split actual marker bytes/hash mismatch");
    let decoded=chunks::read_rclone(&wire_name,part_bytes,&RcloneFormat::default(),&raw_marker,&members,cl)?;
    ensure!(decoded.total()==wire_bytes&&decoded.parts()==shape.parts()&&decoded.markers()==shape.markers()&&decoded.hashes()==shape.hashes(),
        "v2 cold actual rclone metadata/part census mismatch");
    let sidecar_bytes=if let Some(r)=zstd{
        let member=sidecar.context("v2 cold Zstd sidecar member absent")?;let descriptor=side.context("v2 cold Zstd sidecar descriptor absent")?;
        let raw=s3_conditional_get_full_once(op,runtime,&member.s3_key,&member.etag,limits.max_sidecar_bytes as u64,Some(member.bytes),Some(&member.blake3))
            .map_err(|e|anyhow::anyhow!("v2 cold Zstd sidecar conditional GET: {e}"))?;
        let mut acc=DigestAccumulator::new(r.sidecar_bytes());acc.update(&raw)?;let got=acc.finish()?;
        ensure!(got.blake3==descriptor.wire_blake3&&got.sha256==descriptor.wire_sha256&&got.md5==descriptor.wire_md5
            &&got.sha1==descriptor.wire_sha1&&got.sha256==member.sha256,"v2 cold Zstd sidecar exact wire digest mismatch");
        let meta:wps365_sdk::transform::RcloneObjectMetadata=serde_json::from_slice(&raw)?;
        ensure!(meta.mode==wps365_sdk::transform::RCLONE_COMPRESS_MODE_ZSTD&&u64::try_from(meta.size)?==source.size()
            &&meta.md5==m.logical_md5&&serde_json::to_vec(&meta)?==raw,"v2 cold actual canonical Zstd sidecar mismatch");
        Some(raw)
    }else{ensure!(sidecar.is_none(),"v2 cold unexpected sidecar");None};
    source.verify()?;let local=source.digests()?;
    let range_receipts=Arc::new(Mutex::new(Vec::new()));
    let mut remote=S3SplitRangeStreamReader{op:op.clone(),runtime:runtime.clone(),parts:parts.clone(),part_idx:0,offset_in_part:0,
        part_b3:blake3::Hasher::new(),part_sha256:Sha256::new(),current_buf:Vec::new(),buf_pos:0,receipts:range_receipts.clone()};
    let mut wire=DigestRead{inner:&mut remote,acc:DigestAccumulator::new(wire_bytes)};
    let mut plain=DigestSink{acc:DigestAccumulator::new(source.size())};
    if let Some(key)=key{
        let n=key.crypt().decrypt(&mut wire,&mut plain)?;ensure!(n==source.size(),"v2 crypt cold decrypted logical extent");
    }else if let Some(metadata)=sidecar_bytes.as_ref(){
        let expected=wps365_sdk::transform::ExpectedLogical{len:source.size(),blake3:*blake3::Hash::from_hex(source.hash())?.as_bytes()};
        let n=wps365_sdk::transform::decode_rclone_pair_streaming(&wire_name,&mut wire,wire_bytes,metadata,expected,
            wps365_sdk::transform::DecodeStageLimits{max_plain:MAX_RAW_V2_SOURCE,max_stored:MAX_RAW_V2_SOURCE+32*1024*1024,
                max_metadata:limits.max_sidecar_bytes},&mut plain)?;
        ensure!(n==source.size(),"v2 Zstd cold decoded logical extent");
    }else{ensure!(io::copy(&mut wire,&mut plain)?==source.size(),"v2 raw cold logical extent");}
    let mut extra=[0u8;1];ensure!(wire.read(&mut extra)?==0,"v2 cold trailing transformed wire bytes");
    let DigestRead{inner:_,acc:wire_acc}=wire;let wire_digests=wire_acc.finish()?;let digests=plain.acc.finish()?;
    ensure!(remote.part_idx==parts.len(),"v2 cold primary stream EOF/member census");
    ensure!(digests==local&&wire_digests.blake3==data.wire_blake3&&wire_digests.sha256==data.wire_sha256&&wire_digests.md5==data.wire_md5&&wire_digests.sha1==data.wire_sha1,
        "v2 cold conditional primary wire/plaintext digest/source mismatch");
    // Existing reader enforces strong conditional 206 and whole-part hashes;
    // additionally pin the full ordered range receipt geometry/ETag/extent.
    let receipts=range_receipts.lock().map_err(|_|anyhow::anyhow!("v2 cold range receipt lock"))?;
    let mut ri=0usize;
    for part in &parts{let mut offset=0u64;while offset<part.bytes{
        let n=(part.bytes-offset).min(SPLIT_STREAM_RANGE_CHUNK_BYTES);let end=offset+n-1;
        let r=receipts.get(ri).context("v2 cold exact range receipt absent")?;
        ensure!(r.http_status==206&&r.etag==part.etag&&r.range_header==format!("bytes={offset}-{end}")&&r.content_range_header==format!("bytes {offset}-{end}/{}",part.bytes)
            &&r.bytes_len==n&&valid_hex64(&r.blake3_digest),"v2 cold conditional range receipt geometry mismatch");offset+=n;ri+=1;
    }}
    ensure!(ri==receipts.len(),"v2 cold unexpected extra primary range receipt");
    drop(receipts);source.verify()?;
    Ok(RawSplitV2Readback{digests,member_keys:keys.into_iter().collect(),data_parts:parts.len(),range_receipts:ri})
}
