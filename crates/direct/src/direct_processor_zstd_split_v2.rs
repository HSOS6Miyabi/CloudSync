//! Actual local prequalification stage for explicit compression-only V2 Split.
//! The SDK may choose an uncompressed pair for ordinary callers: this route
//! refuses it. No grant, provider, durable host arm, or default CLI here.
//! Later transport consumes this exact held compressed primary and metadata,
//! never recompresses or derives the Split decision from logical size.
use super::*;
use serde::{Deserialize,Serialize};
#[cfg(test)] use std::io::Write;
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
        self.validate_for_with_forced(setting,source_bytes,logical_leaf,false)
    }
    #[allow(dead_code)]
    pub(crate) fn validate_for_with_forced(&self,setting:SplitSettingV2,source_bytes:u64,logical_leaf:&str,forced:bool)->Result<LargeSplitConfig>{
        let SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes,part_bytes}=setting
            else{anyhow::bail!("v2 Zstd Split requires explicit rclone setting")};
        let limits=split_scale_limits_for(part_bytes,forced);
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
        let plan=cloudsync_base::large_file_chunk::plan_rclone(&self.wire_name,self.wire_bytes,part_bytes,
            &cloudsync_base::large_file_chunk::RcloneFormat::default(),true,false,None,
            cloudsync_base::large_file_chunk::WireHashes::default(),
            cloudsync_base::large_file_chunk::Limits{max_object_bytes:limits.max_wire_bytes,max_part_bytes:limits.max_part_bytes,
                max_parts:limits.max_data_parts,max_name_bytes:limits.max_name_bytes})?;
        ensure!(plan.total()==self.wire_bytes&&plan.parts().len()==parts as usize&&plan.markers().len()==1,
            "v2 Zstd exact primary marker naming shape");
        Ok(config)
    }
}
/// Owns a protected read lease over the exact directly encoded output, its
/// enclosing private root and same held logical source. No remote authority.
pub(crate) struct HeldZstdSplitStageV2<'s>{
    source:&'s HeldProcessorSource,root:PathBuf,lease:RootLease,path:PathBuf,file:File,id:String,full_id:String,
    recipe:ZstdSplitWireRecipeV2,metadata:Vec<u8>,
}
fn checked_stage_identity(file:&File,path:&Path,id:&str,full_id:&str,bytes:u64)->Result<()>{
    let named=security::ordinary(path,false)?;let held=file.metadata()?;
    resident(&named)?;resident(&held)?;
    security::private_file_locked(file)?;security::locked_path_matches(file,path)?;
    ensure!(bytes>0&&bytes<=MAX_STORED&&named.len()==bytes&&held.len()==bytes
        &&security::identity(path,false)?==id&&security::locked_id(file)?==id&&security::full_file_identity_handle(file)?==full_id,
        "v2 Zstd staged primary identity or extent changed");Ok(())
}
fn checked_stage_hash(file:&File,path:&Path,id:&str,full_id:&str,bytes:u64)->Result<String>{
    checked_stage_identity(file,path,id,full_id,bytes)?;
    let mut reader=file.try_clone()?;reader.seek(SeekFrom::Start(0))?;
    let mut hash=blake3::Hasher::new();let mut left=bytes;let mut buf=[0u8;64*1024];
    while left>0{let want=left.min(buf.len() as u64) as usize;reader.read_exact(&mut buf[..want])?;
        hash.update(&buf[..want]);left-=want as u64;}
    ensure!(reader.read(&mut buf[..1])?==0&&file.metadata()?.len()==bytes
        &&security::locked_id(file)?==id&&security::identity(path,false)?==id&&security::full_file_identity_handle(file)?==full_id,
        "v2 Zstd staged primary EOF or identity changed");
    security::locked_path_matches(file,path)?;Ok(hash.finalize().to_hex().to_string())
}
// Cleanup only the exact CREATE_NEW candidate while the original write/delete
// handle is still held. Unknown ownership, root or post-delete state is HOLD.
fn discard_owned_attempt(out:File,path:&Path,id:&str,full_id:&str,lease:&RootLease)->Result<()>{
    lease.verify()?;security::private_file_locked(&out)?;security::locked_path_matches(&out,path)?;
    ensure!(security::locked_id(&out)?==id&&security::full_file_identity_handle(&out)?==full_id,
        "v2 Zstd rejected candidate identity differs; retain");
    security::delete_locked(&out)?;drop(out);lease.verify()?;
    ensure!(fs::symlink_metadata(path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "v2 Zstd rejected candidate cleanup unknown; retain");Ok(())
}
impl<'s> HeldZstdSplitStageV2<'s>{
    /// The caller supplies an explicitly fresh, canonical, private, disjoint
    /// scratch directory. All role paths are checked BEFORE encoder staging.
    /// Negative mode/threshold outcomes leave no provider/durable state.
    pub(in crate::direct) fn prepare(source:&'s HeldProcessorSource,root:&Path,excluded:&[&Path],setting:SplitSettingV2)->Result<Self>{
        // No deny-write/delete source admission for this compressed route.
        // The SDK pins and verifies the logical digest during its only encode.
        ensure!(source.shared_source.is_some(),"v2 Zstd requires shared source admission");
        source.check_identity()?;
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
        let stage_limit=source.size().checked_add(32*1024*1024).context("v2 Zstd stage bound")?.min(MAX_STORED);
        let required=stage_limit.checked_add(96*1024*1024)
            .and_then(|n|n.checked_add(LargeScaleLimits::standard_large().reserve_free_disk_bytes))
            .context("v2 Zstd stage disk budget overflow")?;
        ensure!(fs2::available_space(root)? >= required,"v2 Zstd staging disk budget HOLD");
        let logical_leaf=source.relative().rsplit('/').next().context("v2 Zstd logical leaf")?;
        let SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,part_bytes,threshold_bytes}=setting
            else{anyhow::bail!("v2 Zstd Split requires explicit rclone configuration")};
        ensure!(part_bytes>0&&threshold_bytes>=part_bytes,"v2 Zstd Split configuration refused");

        let expected=ExpectedLogical{len:source.size(),blake3:*blake3::Hash::from_hex(source.hash())?.as_bytes()};
        let bounds=DecodeStageLimits{max_plain:MAX_SOURCE,max_stored:stage_limit,max_metadata:MAX_METADATA};
        // Exactly one private payload inode, qualified before the first byte.
        // The shared SDK encoder writes its actual compressed representation
        // straight here and never builds a NamedTempFile or raw fallback.
        let path=root.join(LEAF);let mut out=security::create_direct_processor_zstd_stage_child(&path)?;
        security::private_file_locked(&out)?;security::locked_path_matches(&out,&path)?;
        let id=security::locked_id(&out)?;
        let full_id=security::full_file_identity_handle(&out)?;
        ensure!(out.metadata()?.len()==0,"v2 Zstd candidate not fresh");
        let encoded=(||->Result<(ZstdSplitWireRecipeV2,Vec<u8>)>{
            let mut reader=source.source_reader()?;
            let pair=transform::encode_rclone_pair_large_qualified_to_writer(logical_leaf,&mut reader,expected,
                CompressModeV2::Zstd,LEVEL,bounds,&mut out)?
                .context("v2 Zstd encoder selected uncompressed/unrepresentable mode; HOLD no raw fallback")?;
            drop(reader); // no data reader across output fsync, verification or transport wait
            source.check_identity()?;lease.verify()?;
            ensure!(pair.metadata_struct.mode==RCLONE_COMPRESS_MODE_ZSTD
                &&pair.data_len>threshold_bytes&&pair.data_len>part_bytes,
                "v2 Zstd measured compressed primary below Split threshold; HOLD");
            let metadata=pair.metadata;
            ensure!(metadata.len()<=MAX_METADATA&&serde_json::to_vec(&pair.metadata_struct)?==metadata
                &&u64::try_from(pair.metadata_struct.size)?==source.size(),"v2 Zstd canonical sidecar mismatch");
            let recipe=ZstdSplitWireRecipeV2{scheme:SCHEME.into(),level:LEVEL,actual_mode:pair.metadata_struct.mode,
                wire_name:pair.data_name,wire_bytes:pair.data_len,
                wire_blake3:blake3::Hash::from_bytes(pair.data_blake3).to_hex().to_string(),
                primary_parts:(1+(pair.data_len-1)/part_bytes).try_into()?,sidecar_name:pair.metadata_name,
                sidecar_bytes:metadata.len() as u64,sidecar_blake3:blake3::hash(&metadata).to_hex().to_string()};
            recipe.validate_for(setting,source.size(),logical_leaf)?;
            out.sync_all()?;security::private_file_locked(&out)?;security::locked_path_matches(&out,&path)?;
            ensure!(out.metadata()?.len()==recipe.wire_bytes&&security::locked_id(&out)?==id
                &&security::full_file_identity_handle(&out)?==full_id,"v2 Zstd writer identity or extent changed");
            source.check_identity()?;lease.verify()?;Ok((recipe,metadata))
        })();
        let(recipe,metadata)=match encoded{
            Ok(pair)=>pair,
            Err(err)=>{
                discard_owned_attempt(out,&path,&id,&full_id,&lease)
                    .with_context(||format!("v2 Zstd refused ({err:#}); exact attempt cleanup HOLD"))?;
                return Err(err)
            }
        };
        // No copy: the same final candidate changes from exclusive writer
        // to a read-only/no-write-delete private lease. Unknown substitution,
        // sharing conflict or first independent B3 mismatch retains evidence.
        drop(out);lease.verify()?;
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|NO_RECALL).open(&path)?;
        let stage=Self{source,root:root.to_owned(),lease,path,file,id,full_id,recipe,metadata};
        stage.verify()?;Ok(stage)
    }
    pub(in crate::direct) fn verify_held_source(&self,source:&HeldProcessorSource)->Result<()>{
        ensure!(std::ptr::eq(self.source,source),"v2 Zstd staged held source differs");self.verify()
    }
    fn require_source_basis(&self,path:&Path,id:&str,bytes:u64,hash:&str)->Result<()>{
        ensure!(self.source.full==path&&self.source.physical_id()==id&&self.source.size()==bytes
            &&self.source.hash()==hash,"v2 Zstd staged source identity/content differs");Ok(())
    }
    pub(crate) fn verify_source(&self,path:&Path,id:&str,bytes:u64,hash:&str)->Result<()>{
        self.require_source_basis(path,id,bytes,hash)?;self.verify()
    }
    /// Original source readback before remote dispatch/visibility, without
    /// duplicating a full-stage hash which remote measurement and every
    /// actual remote member independently perform.
    pub(crate) fn verify_source_for_remote(&self,path:&Path,id:&str,bytes:u64,hash:&str)->Result<()>{
        self.require_source_basis(path,id,bytes,hash)?;self.source.verify()?;self.verify_generation()
    }
    pub(crate) fn recipe(&self)->&ZstdSplitWireRecipeV2{&self.recipe}
    pub(crate) fn metadata(&self)->&[u8]{&self.metadata}
    pub(crate) fn reader(&self)->Result<File>{
        self.verify()?;let mut f=self.file.try_clone()?;f.seek(SeekFrom::Start(0))?;Ok(f)
    }
    pub(crate) fn verify_generation(&self)->Result<()>{
        self.source.check_identity()?;self.lease.verify()?;
        let mut it=fs::read_dir(&self.root)?;let sole=it.next().context("v2 Zstd retained output missing")??;
        ensure!(sole.path()==self.path&&it.next().is_none(),"v2 Zstd retained stage census differs");
        checked_stage_identity(&self.file,&self.path,&self.id,&self.full_id,self.recipe.wire_bytes)
    }
    fn reader_for_remote(&self)->Result<File>{
        self.verify_generation()?;let mut file=self.file.try_clone()?;file.seek(SeekFrom::Start(0))?;Ok(file)
    }
    pub(crate) fn verify(&self)->Result<()>{
        self.source.verify()?;self.verify_generation()?;
        ensure!(checked_stage_hash(&self.file,&self.path,&self.id,&self.full_id,self.recipe.wire_bytes)?==self.recipe.wire_blake3
            &&self.metadata.len() as u64==self.recipe.sidecar_bytes
            &&blake3::hash(&self.metadata).to_hex().as_str()==self.recipe.sidecar_blake3,
            "v2 Zstd retained exact pair differs");
        let meta:RcloneObjectMetadata=serde_json::from_slice(&self.metadata)?;
        ensure!(meta.mode==RCLONE_COMPRESS_MODE_ZSTD&&u64::try_from(meta.size)?==self.source.size()
            &&serde_json::to_vec(&meta)?==self.metadata,"v2 Zstd retained actual metadata differs");
        self.source.verify()?;self.lease.verify()
    }
}

impl cloudsync_formats::large_file_streaming_chunk::StagedZstdPair for HeldZstdSplitStageV2<'_>{
    fn verify(&self)->Result<()>{self.verify()}
    fn verify_source(&self,path:&Path,id:&str,bytes:u64,hash:&str)->Result<()>{self.verify_source(path,id,bytes,hash)}
    fn reader(&self)->Result<File>{self.reader()}
    fn verify_generation(&self)->Result<()>{self.verify_generation()}
    fn reader_for_remote(&self)->Result<File>{self.reader_for_remote()}
    fn metadata(&self)->&[u8]{self.metadata()}
    fn primary(&self)->cloudsync_formats::large_file_streaming_chunk::StagedWire<'_>{
        cloudsync_formats::large_file_streaming_chunk::StagedWire{name:&self.recipe.wire_name,bytes:self.recipe.wire_bytes,blake3:&self.recipe.wire_blake3}
    }
    fn sidecar(&self)->cloudsync_formats::large_file_streaming_chunk::StagedWire<'_>{
        cloudsync_formats::large_file_streaming_chunk::StagedWire{name:&self.recipe.sidecar_name,bytes:self.recipe.sidecar_bytes,blake3:&self.recipe.sidecar_blake3}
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

#[cfg(test)]
fn owned_zstd_fixture_roots()->Result<(tempfile::TempDir,PathBuf,PathBuf)>{
    let base=tempfile::tempdir()?;let canonical=base.path().canonicalize()?;
    let source=canonical.join("source");let stage=canonical.join("stage");
    cloudsync_base::managed_local_security::create_private(&source)?;
    cloudsync_base::managed_local_security::create_private(&stage)?;
    Ok((base,source.canonicalize()?,stage.canonicalize()?))
}
#[cfg(test)]
fn owned_zstd_setting()->SplitSettingV2{
    SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes:4*1024*1024,part_bytes:4*1024*1024}
}
#[cfg(test)]
#[test]
fn zstd_v2_refused_threshold_and_changed_shared_source_do_not_leave_payload()->Result<()>{
    let(_base,root,stage)=owned_zstd_fixture_roots()?;let path=root.join("owned.bin");
    let mut file=File::options().write(true).create_new(true).open(&path)?;
    let block=vec![0u8;1024*1024];for _ in 0..8{file.write_all(&block)?;}file.sync_all()?;drop(file);
    let held=HeldProcessorSource::capture_shared(&root,"owned.bin",&Selection::All,false)?;
    let error=HeldZstdSplitStageV2::prepare(&held,&stage,&[],owned_zstd_setting()).err().context("threshold must HOLD")?;
    ensure!(format!("{error:#}").contains("below Split threshold"),"unexpected strict threshold error: {error:#}");
    assert_eq!(fs::read_dir(&stage)?.count(),0);held.verify()?;
    // A real external writer can open while our shared source is admitted.
    let mut other=OpenOptions::new().write(true).share_mode(0).open(&path)?;other.write_all(b"changed")?;other.sync_all()?;drop(other);
    assert!(HeldZstdSplitStageV2::prepare(&held,&stage,&[],owned_zstd_setting()).is_err());
    assert_eq!(fs::read_dir(&stage)?.count(),0);Ok(())
}
#[cfg(test)]
#[test]
#[ignore="explicit owned 512 MiB native source/output stage profile"]
fn zstd_v2_single_512_mib_owned_primary_identity_and_shared_source()->Result<()>{
    use std::sync::atomic::{AtomicBool,Ordering};
    const M:u64=1024*1024;const N:u64=512*M;
    let(_base,root,stage_root)=owned_zstd_fixture_roots()?;let path=root.join("owned.bin");
    let mut output=File::options().write(true).create_new(true).open(&path)?;
    let mut seed=blake3::Hasher::new();seed.update(b"owned strict Zstd 512 MiB mixed data");let mut random=seed.finalize_xof();
    let mut block=vec![0u8;M as usize];let mut expected=blake3::Hasher::new();
    for _ in 0..N/M{random.fill(&mut block[..M as usize/2]);output.write_all(&block)?;expected.update(&block);}
    output.sync_all()?;drop(output);let expected=*expected.finalize().as_bytes();
    let source=HeldProcessorSource::capture_shared(&root,"owned.bin",&Selection::All,false)?;
    let original=security::full_file_identity_handle(&source.source_reader()?)?;
    assert_eq!(source.hash(),blake3::Hash::from_bytes(expected).to_hex().as_str());
    let stop=AtomicBool::new(false);
    let(stage_result,census)=std::thread::scope(|scope|{
        let sample=scope.spawn(||->Result<(usize,usize,u64)>{
            let(mut samples,mut max_files,mut peak)=(0,0,0);
            loop{
                ensure!(fs::read_dir(&root)?.count()==1,"unexpected additional source object");
                let mut files=0;let mut bytes=0;
                for e in fs::read_dir(&stage_root)?{let e=e?;ensure!(e.file_name()==LEAF,"unexpected SDK/intermediate leaf");
                    let meta=e.metadata()?;ensure!(meta.is_file(),"unexpected stage member");files+=1;bytes+=meta.len();}
                ensure!(files<=1,"multiple complete physical stages");samples+=1;max_files=max_files.max(files);peak=peak.max(bytes);
                if stop.load(Ordering::Acquire){break}std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok((samples,max_files,peak))
        });
        let stage=HeldZstdSplitStageV2::prepare(&source,&stage_root,&[],owned_zstd_setting());
        stop.store(true,Ordering::Release);(stage,sample.join())
    });
    let stage=stage_result?;let(samples,max_files,peak)=census.map_err(|_|anyhow::anyhow!("stage census thread failed"))??;
    assert!(samples>=2&&max_files==1&&peak>=stage.recipe.wire_bytes());
    assert_eq!(security::full_file_identity_handle(&stage.file)?,stage.full_id);
    assert_eq!(security::full_file_identity_handle(&source.source_reader()?)?,original);
    assert_ne!(stage.full_id,original);assert_eq!(fs::read_dir(&stage_root)?.count(),1);
    let verified=transform::decode_native_blake3_pair_streaming(stage.recipe.wire_name(),stage.reader()?,stage.recipe.wire_bytes(),
        stage.metadata(),ExpectedLogical{len:N,blake3:expected},DecodeStageLimits{max_plain:N,max_stored:MAX_STORED,max_metadata:MAX_METADATA},std::io::sink())?;
    assert_eq!(verified,(N,expected));
    // The actual remote-only shared planner and member reader consume the
    // same physical primary. No local part files or re-encoding authority.
    let binding=cloudsync_base::allow_roots::Binding::new("direct","owned-zstd","fixture-root").map_err(|e|anyhow::anyhow!("fixture binding: {e:?}"))?;
    let repo="a".repeat(64);let params=cloudsync_formats::repository_key_codec::PublicParameters::generate(1)?;
    let codec=LargeChunkManifestCodecV4::new("owned-zstd-fixture-password",&params,&binding,&repo)?;
    let mode=LargeSplitMode::Explicit(stage.recipe.validate_for(owned_zstd_setting(),N,"owned.bin")?);
    let limits=LargeScaleLimits::standard_large();let prepared=cloudsync_formats::large_file_streaming_chunk::prepare_remote_staged_zstd_split_v4(
        &path,source.physical_id(),"owned.bin",ExpectedLogical{len:N,blake3:expected},&mode,limits,&binding,&repo,&codec,&stage)?;
    let manifest=prepared.manifest();let side=manifest.sidecar_group.as_ref().context("staged remote sidecar")?;
    let mut replay=prepared.start(&stage)?;let mut members=0usize;let mut wire_count=0u64;
    for member in manifest.data_group.members.iter().chain(side.members.iter()){
        ensure!(member.win32_file_id.is_empty(),"remote member must not fabricate a local staged inode");
        stage.verify_generation()?;let body=replay.read_member(member,64*M)?;assert_eq!(body.len()as u64,member.bytes);
        wire_count+=member.bytes;members+=1;
        assert_eq!(fs::read_dir(&stage_root)?.count(),1);assert_eq!(fs::read_dir(&root)?.count(),1);
    }
    replay.finish()?;drop(replay);
    assert_eq!(security::full_file_identity_handle(&stage.file)?,stage.full_id);
    assert!(members>stage.recipe.primary_parts() as usize&&wire_count>stage.recipe.wire_bytes());
    eprintln!("owned 512 MiB logical={N} stored={} source_full_id={} receiving_and_final_full_id={} peak_owned_stage_bytes={peak} census_samples={samples} peak_stage_files={max_files} real_remote_replay_members={members} replay_local_part_files=0",stage.recipe.wire_bytes(),original,stage.full_id);
    // Source is never deny-write/delete locked by the qualification stage.
    // Same-length external edit succeeds and invalidates the exact receipt.
    let mut writer=OpenOptions::new().write(true).share_mode(0).open(&path)?;writer.write_all(b"external edit")?;writer.sync_all()?;drop(writer);
    assert!(stage.verify().is_err());assert_eq!(fs::read_dir(&stage_root)?.count(),1);
    drop(stage);drop(source);Ok(())
}
