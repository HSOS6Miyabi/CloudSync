//! Explicit first content-only rclone crypt then primary Split recipe.
//! No compression, Pack, filename encryption, sidecar, or public SDK changes.
//! The exact ciphertext size is known without reading or staging source bytes;
//! durable plan and later actual P6 manifest must agree on this geometry.
use super::*;
use cloudsync_base::allow_roots::Binding;
use cloudsync_formats::large_file_streaming_chunk::ContentKeyMaterial;
use cloudsync_formats::repository_key_codec::{PublicParameters,pack_binding};
use serde::{Deserialize,Serialize};
use wps365_sdk::transform::RcloneCrypt;

const RECIPE_SCHEME:&str="rclone_content_crypt_v1";
const CONTENT_PURPOSE:&str="CloudSync/direct-physical-v2/content-crypt/v1";

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SplitWireRecipeV2{scheme:String,key_version:u32,wire_name:String,wire_bytes:u64,primary_parts:u32}
impl SplitWireRecipeV2{
    pub(crate) fn wire_name(&self)->&str{&self.wire_name}
    pub(crate) fn wire_bytes(&self)->u64{self.wire_bytes}
    pub(crate) fn primary_parts(&self)->u32{self.primary_parts}
    pub(crate) fn key_version(&self)->u32{self.key_version}
    pub(crate) fn validate_for(&self,setting:SplitSettingV2,source_bytes:u64,leaf:&str)->Result<LargeSplitConfig>{
        let (expected,config)=supported_crypt_split_config(setting,source_bytes,leaf)?.context("v2 unsupported crypt primary Split")?;
        ensure!(*self==expected,"v2 exact crypt Split recipe mismatch");Ok(config)
    }
}

/// Pure prequalification gate. Source size is not the split decision: the
/// rclone crypt header and block authentication overhead determine wire extent.
pub(crate) fn supported_crypt_split_config(setting:SplitSettingV2,source_bytes:u64,leaf:&str)->Result<Option<(SplitWireRecipeV2,LargeSplitConfig)>>{
    supported_crypt_split_config_with_forced(setting,source_bytes,leaf,false)
}

#[allow(dead_code)]
pub(crate) fn supported_crypt_split_config_with_forced(setting:SplitSettingV2,source_bytes:u64,leaf:&str,forced:bool)->Result<Option<(SplitWireRecipeV2,LargeSplitConfig)>>{
    let SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes,part_bytes}=setting else{return Ok(None)};
    let limits=split_scale_limits_for(part_bytes,forced);
    if source_bytes==0||source_bytes>MAX_SOURCE||part_bytes<limits.min_part_bytes||part_bytes>64*1024*1024||threshold_bytes<part_bytes{return Ok(None)}
    ensure!(cloudsync_base::model::valid_path(leaf)&&!leaf.contains('/'),"v2 crypt Split logical leaf refused");
    let wire_bytes=RcloneCrypt::encrypted_size(source_bytes);
    if wire_bytes<=threshold_bytes||wire_bytes<=part_bytes{return Ok(None)}
    let primary_parts:u32=(1+(wire_bytes-1)/part_bytes).try_into()?;
    ensure!(primary_parts>=2&&primary_parts<=limits.max_data_parts,"v2 crypt primary part count bound");
    let wire_name=format!("{leaf}.bin");
    let config=LargeSplitConfig{format:ExternalChunkFormat::rclone_default(None),threshold_bytes,part_bytes};config.validate(limits)?;
    let plan=cloudsync_base::large_file_chunk::plan_rclone(&wire_name,wire_bytes,part_bytes,&cloudsync_base::large_file_chunk::RcloneFormat::default(),true,false,None,
        cloudsync_base::large_file_chunk::WireHashes::default(),
        cloudsync_base::large_file_chunk::Limits{max_object_bytes:limits.max_wire_bytes,max_part_bytes:limits.max_part_bytes,max_parts:limits.max_data_parts,max_name_bytes:limits.max_name_bytes})?;
    ensure!(plan.total()==wire_bytes&&plan.parts().len()==primary_parts as usize&&plan.markers().len()==1,"v2 crypt exact primary naming shape");
    Ok(Some((SplitWireRecipeV2{scheme:RECIPE_SCHEME.to_owned(),key_version:1,wire_name,wire_bytes,primary_parts},config)))
}

/// Process-local fixture key. Public KDF salt is domain and repository-bound;
/// original master is never persisted or emitted. External oracle may derive
/// this same public salt from trusted parameters and actual binding_id, and
/// use rclone filename_encryption=off on materialized wire data only.
pub(crate) struct CryptSplitContentKeyV2{crypt:RcloneCrypt}
impl CryptSplitContentKeyV2{
    pub(crate) fn derive(master:&str,params:&PublicParameters,binding:&Binding,recipe:&SplitWireRecipeV2)->Result<Self>{
        ensure!(!master.is_empty()&&master.len()<=1024&&params.scheme==1&&params.key_version==recipe.key_version&&params.key_version==1
            &&params.salt!=[0;32]&&recipe.scheme==RECIPE_SCHEME,"v2 crypt content key scope refused");
        let salt=format!("{CONTENT_PURPOSE}/salt/{}/binding/{}/key/{}",blake3::Hash::from_bytes(params.salt).to_hex(),pack_binding(binding)?,params.key_version);
        let crypt=RcloneCrypt::new_with_internal_digest_key(master,Some(&salt))?;
        Ok(Self{crypt})
    }
    pub(crate) fn material(&self)->Result<ContentKeyMaterial<'_>>{ContentKeyMaterial::new(1,&self.crypt)}
    pub(crate) fn crypt(&self)->&RcloneCrypt{&self.crypt}
}

#[cfg(test)]
#[test]
fn crypt_v2_threshold_is_actual_ciphertext_not_logical_bytes()->Result<()>{
    let threshold=4*1024*1024;let setting=SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes:threshold,part_bytes:threshold};
    assert!(supported_crypt_split_config(setting,threshold-1056,"owned.bin")?.is_none());
    let(recipe,config)=supported_crypt_split_config(setting,threshold-1024,"owned.bin")?.context("ciphertext crosses threshold")?;
    assert_eq!(recipe.wire_bytes(),threshold+32);assert_eq!(recipe.primary_parts(),2);assert_eq!(recipe.wire_name(),"owned.bin.bin");
    assert_eq!(recipe.validate_for(setting,threshold-1024,"owned.bin")?,config);Ok(())
}
