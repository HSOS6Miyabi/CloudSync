//! Actual local prequalification stage for explicit compression-only V2 Split.
//! The SDK may choose an uncompressed pair for ordinary callers: this route
//! refuses it. No grant, provider, durable host arm, or default CLI here.
//! Later transport consumes this exact held compressed primary and metadata,
//! never recompresses or derives the Split decision from logical size.
use super::*;
use serde::{Deserialize,Serialize};
use std::io::Write;
use wps365_sdk::transform::{self,CompressModeV2,DecodeStageLimits,ExpectedLogical,
    RcloneObjectMetadata,RCLONE_COMPRESS_MODE_ZSTD,RCLONE_COMPRESS_MIN_RATIO};

const SCHEME:&str="rclone_compress_zstd_primary_v1";
const LEAF:&str="ordinary-processor-zstd-primary-v2.bin";
const LEVEL:u32=6;
const MAX_METADATA:usize=8*1024*1024;
const MAX_STORED:u64=MAX_SOURCE+32*1024*1024;

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ZstdSplitWireRecipeV2{
    scheme:String,level:u32,actual_mode:u8,
    wire_name:String,wire_bytes:u64,wire_blake3:String,primary_parts:u32,
    sidecar_name:String,sidecar_bytes:u64,sidecar_blake3:String,
}
impl ZstdSplitWireRecipeV2{
    pub(crate) fn wire_name(&self)->&str{&self.wire_name}
    pub(crate) fn wire_bytes(&self)->u64{self.wire_bytes}
    pub(crate) fn wire_blake3(&self)->&str{&self.wire_blake3}
    pub(crate) fn primary_parts(&self)->u32{self.primary_parts}
    pub(crate) fn sidecar_name(&self)->&str{&self.sidecar_name}
    pub(crate) fn sidecar_bytes(&self)->u64{self.sidecar_bytes}
    pub(crate) fn sidecar_blake3(&self)->&str{&self.sidecar_blake3}
    pub(crate) fn validate_for(&self,setting:SplitSettingV2,source_bytes:u64,logical_leaf:&str)->Result<LargeSplitConfig>{
        let SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes,part_bytes}=setting
            else{anyhow::bail!("v2 Zstd Split requires explicit rclone setting")};
        let limits=LargeScaleLimits::standard_large();
        ensure!(source_bytes>0&&source_bytes<=MAX_SOURCE&&self.scheme==SCHEME&&self.level==LEVEL
            &&self.actual_mode==RCLONE_COMPRESS_MODE_ZSTD
            &&self.wire_bytes>threshold_bytes&&self.wire_bytes>part_bytes&&self.wire_bytes<=MAX_STORED
            &&source_bytes as f64/self.wire_bytes as f64>RCLONE_COMPRESS_MIN_RATIO
            &&part_bytes>=limits.min_part_bytes&&part_bytes<=64*1024*1024&&threshold_bytes>=part_bytes,
            "v2 Zstd actual compressed primary does not qualify for Split");
        ensure!(model::valid_path(logical_leaf)&&!logical_leaf.contains('/')
            &&self.wire_name==transform::rclone_compress_data_name(logical_leaf,source_bytes,self.actual_mode)?
            &&self.sidecar_name==format!("{logical_leaf}.json")
            &&self.sidecar_bytes>0&&self.sidecar_bytes<=MAX_METADATA as u64
            &&self.sidecar_bytes<=part_bytes&&self.sidecar_bytes<=threshold_bytes
            &&digest(&self.wire_blake3)&&digest(&self.sidecar_blake3),
            "v2 Zstd exact primary/sidecar recipe refused");
        ensure!(model::valid_path(&self.wire_name)&&!self.wire_name.contains('/')
            &&model::valid_path(&self.sidecar_name)&&!self.sidecar_name.contains('/')
            &&self.wire_name.len()<=limits.max_name_bytes&&self.sidecar_name.len()<=limits.max_name_bytes,
            "v2 Zstd external wire names refused");
        let parts:u32=(1+(self.wire_bytes-1)/part_bytes).try_into()?;
        ensure!(self.primary_parts==parts&&(2..=254).contains(&parts)&&parts<=limits.max_data_parts,
            "v2 Zstd exact primary parts plus marker and sidecar exceed bound");
        let config=LargeSplitConfig{format:ExternalChunkFormat::rclone_default(None),threshold_bytes,part_bytes};
        config.validate(limits)?;
        let plan=crate::large_file_chunk::plan_rclone(&self.wire_name,self.wire_bytes,part_bytes,
            &crate::large_file_chunk::RcloneFormat::default(),true,false,None,
            crate::large_file_chunk::WireHashes::default(),
            crate::large_file_chunk::Limits{max_object_bytes:limits.max_wire_bytes,max_part_bytes:limits.max_part_bytes,
                max_parts:limits.max_data_parts,max_name_bytes:limits.max_name_bytes})?;
        ensure!(plan.total()==self.wire_bytes&&plan.parts().len()==parts as usize&&plan.markers().len()==1,
            "v2 Zstd exact primary marker naming shape");
        Ok(config)
    }
}
/// Owns a no-write/no-delete lease over the exact copied SDK output, its
/// enclosing private root and same held logical source. No remote authority.
pub(crate) struct HeldZstdSplitStageV2<'s>{
    source:&'s HeldProcessorSource,root:PathBuf,lease:RootLease,path:PathBuf,file:File,id:String,
    recipe:ZstdSplitWireRecipeV2,metadata:Vec<u8>,
}
fn checked_stage_hash(file:&File,path:&Path,id:&str,bytes:u64)->Result<String>{
    let named=security::ordinary(path,false)?;let held=file.metadata()?;
    resident(&named)?;resident(&held)?;
    security::private_file_locked(file)?;security::locked_path_matches(file,path)?;
    ensure!(bytes>0&&bytes<=MAX_STORED&&named.len()==bytes&&held.len()==bytes
        &&security::identity(path,false)?==id&&security::locked_id(file)?==id,
        "v2 Zstd staged primary identity or extent changed");
    let mut reader=file.try_clone()?;reader.seek(SeekFrom::Start(0))?;
    let mut hash=blake3::Hasher::new();let mut left=bytes;let mut buf=[0u8;64*1024];
    while left>0{let want=left.min(buf.len() as u64) as usize;reader.read_exact(&mut buf[..want])?;
        hash.update(&buf[..want]);left-=want as u64;}
    ensure!(reader.read(&mut buf[..1])?==0&&file.metadata()?.len()==bytes
        &&security::locked_id(file)?==id&&security::identity(path,false)?==id,
        "v2 Zstd staged primary EOF or identity changed");
    security::locked_path_matches(file,path)?;Ok(hash.finalize().to_hex().to_string())
}
impl<'s> HeldZstdSplitStageV2<'s>{
    /// The caller supplies an explicitly fresh, canonical, private, disjoint
    /// scratch directory. All role paths are checked BEFORE encoder staging.
    /// Negative mode/threshold outcomes leave no provider/durable state.
    pub(in crate::direct) fn prepare(source:&'s HeldProcessorSource,root:&Path,excluded:&[&Path],setting:SplitSettingV2)->Result<Self>{
        source.verify()?;
        let canonical=root.canonicalize()?;ensure!(canonical==root,"v2 Zstd stage requires canonical path");
        let lease=RootLease::open(root)?;
        let mut disjoint=vec![source.root()];disjoint.extend_from_slice(excluded);
        let folded=|p:&Path|p.components().map(|c|c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
        let stage_parts=folded(root);
        for role in disjoint{let role=role.canonicalize()?;let role_parts=folded(&role);
            ensure!(!root.starts_with(&role)&&!role.starts_with(root)&&!stage_parts.starts_with(&role_parts)
                &&!role_parts.starts_with(&stage_parts),"v2 Zstd stage overlaps protected role");
            if role.is_dir(){ensure!(security::identity(root,true)?!=security::identity(&role,true)?,"v2 Zstd stage aliases protected role");}
        }
        ensure!(fs::read_dir(root)?.next().is_none(),"v2 Zstd stage must be fresh empty");
        let required=source.size().checked_mul(3).and_then(|n|n.checked_add(96*1024*1024))
            .and_then(|n|n.checked_add(LargeScaleLimits::standard_large().reserve_free_disk_bytes))
            .context("v2 Zstd stage disk budget overflow")?;
        ensure!(fs2::available_space(root)? >= required,"v2 Zstd staging disk budget HOLD");
        let logical_leaf=source.relative().rsplit('/').next().context("v2 Zstd logical leaf")?;
        let mut reader=source.file.try_clone()?;reader.seek(SeekFrom::Start(0))?;
        let expected=ExpectedLogical{len:source.size(),blake3:*blake3::Hash::from_hex(source.hash())?.as_bytes()};
        let bounds=DecodeStageLimits{max_plain:MAX_SOURCE,max_stored:MAX_STORED,max_metadata:MAX_METADATA};
        let pair=transform::encode_rclone_pair_large_to_private_stage(logical_leaf,&mut reader,expected,
            CompressModeV2::Zstd,LEVEL,bounds,root)?;
        source.verify()?;lease.verify()?;
        if pair.metadata_struct.mode!=RCLONE_COMPRESS_MODE_ZSTD{
            // The SDK owns its temporary file. Negative prequalification can
            // use scratch I/O, but no retained stage/provider/durable owner.
            // Never remove an unexpected path or mask failed owned cleanup.
            drop(pair);source.verify()?;lease.verify()?;
            ensure!(fs::read_dir(root)?.next().is_none(),"v2 Zstd prequalification temporary stage cleanup HOLD");
            anyhow::bail!("v2 Zstd encoder selected uncompressed mode; HOLD no raw fallback");
        }
        let SplitSettingV2::Configured{part_bytes,threshold_bytes,..}=setting
            else{anyhow::bail!("v2 Zstd Split requires explicit configuration")};
        if part_bytes==0||pair.data_len<=threshold_bytes||pair.data_len<=part_bytes{
            drop(pair);source.verify()?;lease.verify()?;
            ensure!(fs::read_dir(root)?.next().is_none(),"v2 Zstd prequalification temporary stage cleanup HOLD");
            anyhow::bail!("v2 Zstd measured compressed primary below Split threshold; HOLD");
        }
        let metadata=pair.metadata.clone();
        ensure!(metadata.len()<=MAX_METADATA&&serde_json::to_vec(&pair.metadata_struct)?==metadata
            &&u64::try_from(pair.metadata_struct.size)?==source.size(),"v2 Zstd canonical sidecar mismatch");
        let recipe=ZstdSplitWireRecipeV2{scheme:SCHEME.into(),level:LEVEL,actual_mode:pair.metadata_struct.mode,
            wire_name:pair.data_name.clone(),wire_bytes:pair.data_len,
            wire_blake3:blake3::Hash::from_bytes(pair.data_blake3).to_hex().to_string(),
            primary_parts:(1+(pair.data_len-1)/part_bytes).try_into()?,sidecar_name:pair.metadata_name.clone(),
            sidecar_bytes:metadata.len() as u64,sidecar_blake3:blake3::hash(&metadata).to_hex().to_string()};
        recipe.validate_for(setting,source.size(),logical_leaf)?;
        // SDK owns the RW NamedTempFile. A second read/share-READ lease
        // cannot be assumed compatible while that writer is open on Windows.
        // Copy only its independently sealed output into our exact private
        // CREATE_NEW leaf; lock that physical ID after the writer closes.
        let sdk_path=pair.data_path();ensure!(sdk_path.parent()==Some(root),"v2 Zstd SDK stage escaped");
        let mut it=fs::read_dir(root)?;let sole=it.next().context("v2 Zstd SDK output missing")??;
        ensure!(sole.path()==sdk_path&&it.next().is_none(),"v2 Zstd stage census differs");
        let sdk_meta=security::ordinary(sdk_path,false)?;resident(&sdk_meta)?;
        ensure!(sdk_meta.len()==recipe.wire_bytes,"v2 Zstd SDK output extent changed");
        let sdk_file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|2|4)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|NO_RECALL).open(sdk_path)?;
        security::locked_path_matches(&sdk_file,sdk_path)?;
        let sdk_id=security::locked_id(&sdk_file)?;
        ensure!(sdk_id==security::identity(sdk_path,false)?,"v2 Zstd SDK output identity changed");
        let path=root.join(LEAF);let mut out=security::create_direct_processor_zstd_stage_child(&path)?;
        security::private_file_locked(&out)?;security::locked_path_matches(&out,&path)?;
        let id=security::locked_id(&out)?;
        let mut input=sdk_file;let mut hasher=blake3::Hasher::new();let mut left=recipe.wire_bytes;
        let mut buf=[0u8;64*1024];
        while left>0{let n=left.min(buf.len() as u64) as usize;input.read_exact(&mut buf[..n])?;
            out.write_all(&buf[..n])?;hasher.update(&buf[..n]);left-=n as u64;}
        ensure!(input.read(&mut buf[..1])?==0&&input.metadata()?.len()==recipe.wire_bytes
            &&security::locked_id(&input)?==sdk_id&&security::identity(sdk_path,false)?==sdk_id
            &&hasher.finalize().to_hex().as_str()==recipe.wire_blake3,
            "v2 Zstd copied SDK output failed exact digest/EOF");
        out.sync_all()?;ensure!(out.metadata()?.len()==recipe.wire_bytes&&security::locked_id(&out)?==id,
            "v2 Zstd stage writer identity changed");
        drop(out);drop(input);drop(pair);lease.verify()?;
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|NO_RECALL).open(&path)?;
        let stage=Self{source,root:root.to_owned(),lease,path,file,id,recipe,metadata};
        stage.verify()?;Ok(stage)
    }
    pub(in crate::direct) fn verify_held_source(&self,source:&HeldProcessorSource)->Result<()>{
        ensure!(std::ptr::eq(self.source,source),"v2 Zstd staged held source differs");self.verify()
    }
    pub(crate) fn verify_source(&self,path:&Path,id:&str,bytes:u64,hash:&str)->Result<()>{
        ensure!(self.source.full==path&&self.source.physical_id()==id&&self.source.size()==bytes
            &&self.source.hash()==hash,"v2 Zstd staged source identity/content differs");
        self.verify()
    }
    pub(crate) fn recipe(&self)->&ZstdSplitWireRecipeV2{&self.recipe}
    pub(crate) fn metadata(&self)->&[u8]{&self.metadata}
    pub(crate) fn reader(&self)->Result<File>{
        self.verify()?;let mut f=self.file.try_clone()?;f.seek(SeekFrom::Start(0))?;Ok(f)
    }
    pub(crate) fn verify(&self)->Result<()>{
        self.source.verify()?;self.lease.verify()?;
        let mut it=fs::read_dir(&self.root)?;let sole=it.next().context("v2 Zstd retained output missing")??;
        ensure!(sole.path()==self.path&&it.next().is_none(),"v2 Zstd retained stage census differs");
        ensure!(checked_stage_hash(&self.file,&self.path,&self.id,self.recipe.wire_bytes)?==self.recipe.wire_blake3
            &&self.metadata.len() as u64==self.recipe.sidecar_bytes
            &&blake3::hash(&self.metadata).to_hex().as_str()==self.recipe.sidecar_blake3,
            "v2 Zstd retained exact pair differs");
        let meta:RcloneObjectMetadata=serde_json::from_slice(&self.metadata)?;
        ensure!(meta.mode==RCLONE_COMPRESS_MODE_ZSTD&&u64::try_from(meta.size)?==self.source.size()
            &&serde_json::to_vec(&meta)?==self.metadata,"v2 Zstd retained actual metadata differs");
        self.source.verify()?;self.lease.verify()
    }
}

impl crate::large_file_streaming_chunk::StagedZstdPair for HeldZstdSplitStageV2<'_>{
    fn verify(&self)->Result<()>{self.verify()}
    fn verify_source(&self,path:&Path,id:&str,bytes:u64,hash:&str)->Result<()>{self.verify_source(path,id,bytes,hash)}
    fn reader(&self)->Result<File>{self.reader()}
    fn metadata(&self)->&[u8]{self.metadata()}
    fn primary(&self)->crate::large_file_streaming_chunk::StagedWire<'_>{
        crate::large_file_streaming_chunk::StagedWire{name:&self.recipe.wire_name,bytes:self.recipe.wire_bytes,blake3:&self.recipe.wire_blake3}
    }
    fn sidecar(&self)->crate::large_file_streaming_chunk::StagedWire<'_>{
        crate::large_file_streaming_chunk::StagedWire{name:&self.recipe.sidecar_name,bytes:self.recipe.sidecar_bytes,blake3:&self.recipe.sidecar_blake3}
    }
    fn primary_parts(&self)->u32{self.recipe.primary_parts}
}

#[cfg(test)]
#[test]
fn zstd_v2_recipe_geometry_requires_actual_mode_primary_and_bounded_sidecar()->Result<()>{
    const M:u64=1024*1024;
    let setting=SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes:4*M,part_bytes:4*M};
    let recipe=ZstdSplitWireRecipeV2{scheme:SCHEME.into(),level:LEVEL,actual_mode:RCLONE_COMPRESS_MODE_ZSTD,
        wire_name:transform::rclone_compress_data_name("owned.bin",12*M,RCLONE_COMPRESS_MODE_ZSTD)?,
        wire_bytes:6*M,wire_blake3:"a".repeat(64),primary_parts:2,
        sidecar_name:"owned.bin.json".into(),sidecar_bytes:1024,sidecar_blake3:"b".repeat(64)};
    assert!(recipe.validate_for(setting,12*M,"owned.bin").is_ok());
    for refused in [
        ZstdSplitWireRecipeV2{actual_mode:0,..recipe.clone()},
        ZstdSplitWireRecipeV2{wire_bytes:4*M,..recipe.clone()},
        ZstdSplitWireRecipeV2{primary_parts:1,..recipe.clone()},
        ZstdSplitWireRecipeV2{sidecar_bytes:4*M+1,..recipe.clone()},
        ZstdSplitWireRecipeV2{sidecar_name:"other.json".into(),..recipe.clone()},
        ZstdSplitWireRecipeV2{wire_blake3:"bad".into(),..recipe.clone()},
    ]{assert!(refused.validate_for(setting,12*M,"owned.bin").is_err());}
    assert!(recipe.validate_for(setting,12*M,"other.bin").is_err());
    Ok(())
}
