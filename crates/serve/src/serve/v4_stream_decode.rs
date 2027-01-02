//! Serve V4 adapter around the bounded verified group reader.
// A sealed manifest supplies true expected member/group/logical BLAKE3.
use cloudsync_formats::large_file_streaming_chunk::{LargeChunkManifestV4,LargeChunkManifestCodecV4,LargeScaleLimits,WireGroupDescriptorV4,PhysicalMemberRole,WireSplitOutcome};
use cloudsync_store::remote_store::{Store,Stat};
use cloudsync_base::store_stream_decode::verified_group::{MemberPin,VerifiedGroupReader,verified_logical_range};
use anyhow::{ensure,Context,Result};
use std::{collections::HashSet,io::{self,Read}};
use wps365_sdk::transform::{self,CompressModeV2,RcloneCrypt,RcloneObjectMetadata,DecodeStageLimits,ExpectedLogical,RCLONE_COMPRESS_MODE_UNCOMPRESSED,RCLONE_COMPRESS_MODE_GZIP,RCLONE_COMPRESS_MODE_ZSTD};

struct Layout{payload:Vec<MemberPin>,markers:Vec<MemberPin>}
fn full_member(parent:&str,relative:&str)->Result<String>{
    ensure!(!relative.is_empty()&&!relative.starts_with('/')&&!relative.ends_with('/')
        &&!relative.contains(['\\',':','\0'])&&!relative.chars().any(char::is_control)
        &&relative.split('/').all(|s|!s.is_empty()&&s!="."&&s!=".."),"invalid V4 authenticated relative member path");
    Ok(if parent.is_empty(){relative.to_owned()}else{format!("{parent}/{relative}")})
}
fn layout(group:&WireGroupDescriptorV4,parent:&str,side:bool,limits:LargeScaleLimits,names:&mut HashSet<String>)->Result<Layout>{
    ensure!(group.wire_bytes<=limits.max_wire_bytes,"V4 wire group exceeds limit");
    let (expected,plain)=match group.outcome{
        WireSplitOutcome::PassThrough=>(1usize,true),
        WireSplitOutcome::OnePartWrapper=>(1,false),
        WireSplitOutcome::Split{data_parts}=>(data_parts as usize,false),
    };
    ensure!(expected>0&&expected<=limits.max_data_parts as usize&&group.members.len()<=expected+3,
        "V4 group member count out of bounds");
    let payload_role=match (side,plain){
        (false,false)=>PhysicalMemberRole::DataChunk,(false,true)=>PhysicalMemberRole::DataPlain,
        (true,false)=>PhysicalMemberRole::SidecarChunk,(true,true)=>PhysicalMemberRole::SidecarPlain,
    };
    let marker_role=if side{PhysicalMemberRole::SidecarCommitMarker}else{PhysicalMemberRole::CommitMarker};
    let mut payload=Vec::new();let mut markers=Vec::new();let mut offset=0u64;
    for member in &group.members{
        let path=full_member(parent,&member.relative_path)?;
        ensure!(names.insert(path.to_lowercase()),"V4 duplicate physical member path");
        let hash=blake3::Hash::from_hex(&member.blake3)?;
        if member.role==payload_role{
            ensure!(markers.is_empty()&&member.index==Some(payload.len() as u32)
                &&member.offset_in_wire==offset&&(!plain||payload.is_empty()),"V4 data members disagree with ordered layout");
            offset=offset.checked_add(member.bytes).context("V4 member extent overflow")?;
            ensure!(offset<=group.wire_bytes,"V4 wire member extent exceeds group");
            payload.push(MemberPin{path,offset:member.offset_in_wire,size:member.bytes,hash});
        }else{
            ensure!(!plain&&member.role==marker_role&&member.index.is_none()&&member.offset_in_wire==group.wire_bytes&&member.bytes<=limits.max_sidecar_bytes as u64,
                "V4 marker role/offset invalid");
            markers.push(MemberPin{path,offset:0,size:member.bytes,hash});
        }
    }
    ensure!(payload.len()==expected&&offset==group.wire_bytes,"V4 manifest group extent/count differs");
    Ok(Layout{payload,markers})
}
fn fetch(store:&Store,path:&str,offset:u64,len:u64)->Result<Vec<u8>>{
    store.check_serve_path(path)?;store.read(path,offset,len)
}
fn stat(store:&Store,path:&str)->Result<Stat>{
    store.check_serve_path(path)?;let stamp=store.stat_dir_or_file(path)?.context("V4 member missing")?;
    ensure!(stamp.file,"V4 member is not a file");Ok(stamp)
}
fn verify_pin(store:&Store,pin:&MemberPin)->Result<()>{
    let mut reader=VerifiedGroupReader::new(std::slice::from_ref(pin),pin.size,pin.hash,
        |p,o,n|fetch(store,p,o,n),|p|stat(store,p))?;
    io::copy(&mut reader,&mut io::sink())?;reader.finish()
}
fn verify_markers(store:&Store,l:&Layout)->Result<()>{
    for m in &l.markers{verify_pin(store,m)?;}Ok(())
}
pub(super) fn decode_v4_range(
    store:&Store,manifest_path:&str,manifest_stat:&Stat,manifest_sealed_hash:blake3::Hash,
    manifest:&LargeChunkManifestV4,codec:&LargeChunkManifestCodecV4,limits:LargeScaleLimits,
    crypt:Option<&RcloneCrypt>,pos:u64,len:u64,
)->Result<Vec<u8>>{
    ensure!(manifest.logical_bytes<=limits.max_logical_bytes,"V4 logical extent exceeds limit");
    let parent=manifest_path.rsplit_once('/').map_or("",|(p,_)|p);
    let mut names=HashSet::new();names.insert(manifest_path.to_lowercase());
    let data=layout(&manifest.data_group,parent,false,limits,&mut names)?;
    let side=manifest.sidecar_group.as_ref().map(|g|layout(g,parent,true,limits,&mut names)).transpose()?;
    let crypt=if manifest.transform.encrypt{Some(crypt.context("V4 encrypted object requires configured key")?)}else{None};
    let plain_name;
    let legacy_single=manifest.transform.compress!=CompressModeV2::Off&&side.is_none()&&manifest.actual_compress_mode.is_none();
    let sidecar_bytes=if legacy_single{
        // Historical V4 single-stream compression has no pair sidecar. Its signed expected codec and logical BLAKE3 still bind the entire result.
        plain_name=manifest.logical_name.clone();None
    }else if manifest.transform.compress==CompressModeV2::Off{
        ensure!(side.is_none()&&manifest.actual_compress_mode.is_none(),"unexpected V4 compression sidecar");
        plain_name=manifest.logical_name.clone();None
    }else{
        let side_group=manifest.sidecar_group.as_ref().context("missing V4 compression sidecar")?;
        let side=side.as_ref().context("missing V4 sidecar layout")?;
        let max=limits.max_sidecar_bytes as u64;
        let wire_cap=if crypt.is_some(){RcloneCrypt::encrypted_size(max)}else{max};
        ensure!(side_group.wire_bytes>0&&side_group.wire_bytes<=wire_cap,"V4 sidecar wire extent out of bounds");
        let mut sr=VerifiedGroupReader::new(&side.payload,side_group.wire_bytes,blake3::Hash::from_hex(&side_group.wire_blake3)?,
            |p,o,n|fetch(store,p,o,n),|p|stat(store,p))?;
        let mut bytes=Vec::new();
        if let Some(key)=crypt{
            let mut decoder=key.decrypt_stream(&mut sr)?;
            (&mut decoder).take(max+1).read_to_end(&mut bytes)?;
            let mut one=[0];ensure!(decoder.read(&mut one)?==0,"V4 sidecar exceeds budget");
        }else{(&mut sr).take(max+1).read_to_end(&mut bytes)?;}
        sr.finish()?;verify_markers(store,side)?;
        ensure!(bytes.len() as u64<=max,"V4 sidecar exceeds bound");
        let meta:RcloneObjectMetadata=serde_json::from_slice(&bytes)?;
        let valid=match manifest.transform.compress{
            CompressModeV2::Off=>false,CompressModeV2::Gzip=>matches!(meta.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED|RCLONE_COMPRESS_MODE_GZIP),
            CompressModeV2::Zstd=>matches!(meta.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED|RCLONE_COMPRESS_MODE_ZSTD),
        };
        ensure!(valid&&manifest.actual_compress_mode==Some(meta.mode)&&u64::try_from(meta.size).ok()==Some(manifest.logical_bytes),"V4 compression sidecar differs from manifest");
        plain_name=transform::rclone_compress_data_name(&manifest.logical_name,manifest.logical_bytes,meta.mode)?;
        Some(bytes)
    };
    let mut reader=VerifiedGroupReader::new(&data.payload,manifest.data_group.wire_bytes,blake3::Hash::from_hex(&manifest.data_group.wire_blake3)?,
        |p,o,n|fetch(store,p,o,n),|p|stat(store,p))?;
    let expected_hash=blake3::Hash::from_hex(&manifest.logical_blake3)?;
    let expected=ExpectedLogical{len:manifest.logical_bytes,blake3:*expected_hash.as_bytes()};
    let stored_len=if crypt.is_some(){RcloneCrypt::plaintext_size(manifest.data_group.wire_bytes)?}else{manifest.data_group.wire_bytes};
    let result=verified_logical_range(manifest.logical_bytes,expected_hash,pos,len,|out|{
        let sdk_limits=DecodeStageLimits{max_plain:limits.max_logical_bytes,max_stored:limits.max_wire_bytes,max_metadata:limits.max_sidecar_bytes};
        if let Some(side)=&sidecar_bytes{
            if let Some(key)=crypt{
                let dec=key.decrypt_stream(&mut reader)?;
                transform::decode_native_blake3_pair_streaming(&plain_name,dec,stored_len,side,expected,sdk_limits,out)?;
            }else{
                transform::decode_native_blake3_pair_streaming(&plain_name,&mut reader,stored_len,side,expected,sdk_limits,out)?;
            }
        }else if legacy_single{
            let codec=transform::TransformEffectiveV2{encrypt:manifest.transform.encrypt,compress:manifest.transform.compress};
            let budget=transform::BoundedDecodeBudget{max_cipher_bytes:limits.max_wire_bytes,max_decoded_bytes:manifest.logical_bytes,max_intermediate_bytes:limits.max_wire_bytes,max_peak_bytes:limits.max_wire_bytes.checked_add(manifest.logical_bytes).context("V4 decode budget overflow")?,max_zstd_window_log:27};
            let (n,tag)=transform::decode_self_describing_reader_bounded(&mut reader,manifest.data_group.wire_bytes,out,crypt,Some(codec),budget)?;
            ensure!(n==manifest.logical_bytes&&tag==codec.codec_tag(),"V4 legacy transform differs from authenticated codec");
        }else{
            ensure!(stored_len==manifest.logical_bytes,"V4 raw logical length differs");
            if let Some(key)=crypt{io::copy(&mut key.decrypt_stream(&mut reader)?,out)?;}else{io::copy(&mut reader,out)?;}
        }
        reader.finish()
    })?;
    verify_markers(store,&data)?;
    // Revalidate the sealed original bytes, not merely an equal stat.
    ensure!(manifest_stat.file&&manifest_stat.size<=RcloneCrypt::encrypted_size(limits.max_manifest_bytes as u64)&&store.stat_dir_or_file(manifest_path)?.as_ref()==Some(manifest_stat),"V4 manifest changed");
    let sealed=store.read(manifest_path,0,manifest_stat.size)?;
    ensure!(blake3::hash(&sealed)==manifest_sealed_hash&&codec.open(&sealed,limits)?==*manifest
        &&store.stat_dir_or_file(manifest_path)?.as_ref()==Some(manifest_stat),"V4 manifest generation changed");
    Ok(result)
}
