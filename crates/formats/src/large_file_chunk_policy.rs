 //! Additive V2 large-file splitting *configuration/planning* contract.
 //! Not a persisted V1 policy, enabled backend, storage layout receipt or write
 //! grant. Ordinary managed sync does not read this model. The actual committed
 //! layout, not the requested setting, determines whether a split glyph exists.
 use anyhow::{ensure,Context,Result};
 use serde::{Serialize,Deserialize};
 use std::collections::BTreeSet;
 use cloudsync_base::{allow_roots::Binding,large_file_chunk::{self,Limits},model::valid_path,
   processor_policy::{self,Effective,Kind,Preview}};

 const SCHEMA:u32=2;
 const RULE_COUNT_MAX:usize=4096;
 const RULE_BYTES_MAX:usize=1024*1024;
 const MAX_PARTS:u64=65_536;
 // A standard Rclone metadata-shaped small object may need a single-member
 // wrapper. Keep the configured part >= the maximum small detection extent.
 const MIN_PART_BYTES:u64=1024;

 #[derive(Clone,Copy,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(rename_all="snake_case")]
 pub enum SplitFormatV2{RcloneSimpleJson,OpenListFolder}
 pub use cloudsync_base::large_file_chunk::ExternalHashCompatibility;


 #[cfg(test)]
 #[test] fn checksum_only_revisions_keep_existing_write_compatible_but_shape_changes_do_not()->Result<()>{
    let binding=Binding::new("direct","fixture","fixture-root").map_err(|e|anyhow::anyhow!("fixture binding: {e:?}"))?;
    let original=LargeFileSplitPolicyV2::new(binding.clone(),4,SplitSettingV2::Off,vec![])?;
    let changed=original.checksum_change_draft(ExternalHashCompatibility::RcloneSha1OpenListSha256)?;
    assert_eq!(changed.revision(),5);assert_eq!(changed.compatible_write_revision(4),4);assert_eq!(changed.compatible_write_revision(3),5);
    let next=changed.checksum_change_draft(ExternalHashCompatibility::Off)?;
    assert_eq!(next.revision(),6);assert_eq!(next.compatible_write_revision(4),4);assert_eq!(next.compatible_write_revision(5),5);
    let roundtrip:LargeFileSplitPolicyV2=serde_json::from_slice(&serde_json::to_vec(&next)?)?;
    assert_eq!(roundtrip,next);
    let shape=LargeFileSplitPolicyV2::new(binding,7,SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes:4096,part_bytes:2048},vec![])?;
    assert_eq!(shape.compatible_write_revision(4),7);
    Ok(())
 }

 #[derive(Clone,Copy,Debug,Default,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(tag="mode",rename_all="snake_case",deny_unknown_fields)]
 pub enum SplitSettingV2{
   #[default]
   Off,
   Configured{format:SplitFormatV2,threshold_bytes:u64,part_bytes:u64},
 }
 impl SplitSettingV2{
   // Independent of provider capabilities: validate only the requested format.
   fn checked(self)->Result<Self>{
      if let Self::Configured{threshold_bytes,part_bytes,..}=self{
         ensure!(part_bytes>=MIN_PART_BYTES&&threshold_bytes>=part_bytes&&threshold_bytes<=i64::MAX as u64,"invalid split threshold/part size");
      }
      Ok(self)
   }
   fn valid_limits(self,limits:Limits)->Result<()>{
      if let Self::Configured{threshold_bytes,part_bytes,..}=self{
         ensure!(part_bytes<=limits.max_part_bytes&&threshold_bytes<=limits.max_object_bytes&&limits.max_parts>0&&u64::from(limits.max_parts)<=MAX_PARTS,"split setting exceeds selected codec limits");
      }
      Ok(())
   }
   /// A planned operation on the complete **post-transform wire object**.
   /// For a configured Rclone small object, the caller must supply its exact
   /// complete bytes to disambiguate metadata-shaped data. No read or format
   /// guess is permitted. The caller has not yet selected/verified a provider.
   /// Never call this on an already packed physical container.
   pub fn decide(self,wire_bytes:u64,exact_small_wire:Option<&[u8]>,limits:Limits)->Result<SplitDecisionV2>{
      let setting=self.checked()?;
      let Self::Configured{format,threshold_bytes,part_bytes}=setting else{
         // Off introduces no new limit or behavior into the V1 pipeline.
         return Ok(SplitDecisionV2::PassThrough)
      };
      setting.valid_limits(limits)?;
      if let Some(data)=exact_small_wire{
         ensure!(wire_bytes<=large_file_chunk::RCLONE_META_READ_MAX as u64&&data.len() as u64==wire_bytes,"small wire observation extent mismatch");
      }
      if wire_bytes<=threshold_bytes{
         if format==SplitFormatV2::RcloneSimpleJson&&wire_bytes<=large_file_chunk::RCLONE_META_READ_MAX as u64{
            let data=exact_small_wire.context("exact small Rclone wire observation required")?;
            if large_file_chunk::rclone_small_needs_wrapper(data){
               return Ok(SplitDecisionV2::OnePartWrapper{format,wire_bytes,part_bytes});
            }
         }
         // Existing small-file packing is a separate policy and route. This
         // proposal does not choose whether a pass-through file is packed.
         return Ok(SplitDecisionV2::PassThrough)
      }
      ensure!(wire_bytes<=limits.max_object_bytes&&wire_bytes<=i64::MAX as u64,"post-transform wire exceeds split object limit");
      let data_parts=1+(wire_bytes-1)/part_bytes;
      ensure!(data_parts>=2&&data_parts<=u64::from(limits.max_parts)&&data_parts<=MAX_PARTS,"split data part count limit");
      Ok(SplitDecisionV2::ProposedSplit{format,wire_bytes,part_bytes,data_parts:data_parts as u32})
   }
   /// Preview routing is based on configured preprocessors, not whether this
   /// particular small object happened to pass through. No vendor thumbnail
   /// fallback when split is configured. Shared key availability is separate
   /// from content/name encryption; this does not alter the original V1 fields.
   pub fn preview_route(self,v1:Effective,key_ready:bool)->Result<Preview>{
      self.checked()?;
      Ok(match self{
         Self::Off=>processor_policy::preview(v1,key_ready),
         _ if key_ready=>Preview::EncryptedSelfHosted,
         _=>Preview::UnavailableMissingKey,
      })
   }
   /// Apply a per-directory single-file upload limit to this split setting.
   /// Returns `(effective_setting, forced)`. When `forced == true` and the
   /// user setting was `Off`, implicitly activates `SplitFormatV2::RcloneSimpleJson`
   /// with conservative part size `driver_max_bytes - 4 KiB`.
   pub fn resolve_with_directory_limit(self,file_bytes:u64,driver_max_bytes:u64)->Result<(SplitSettingV2,bool)>{
      self.checked()?;
      let (user_part,user_threshold)=match self{
         Self::Off=>(None,None),
         Self::Configured{threshold_bytes,part_bytes,..}=>(Some(part_bytes),Some(threshold_bytes)),
      };
      let plan=cloudsync_base::storage_capability::resolve_forced_chunk_plan(
         file_bytes,
         driver_max_bytes,
         user_part,
         user_threshold,
      )?;
      let effective=match (self,plan.part_bytes,plan.threshold_bytes){
         (Self::Off,Some(part_bytes),Some(threshold_bytes))=>Self::Configured{
            format:SplitFormatV2::RcloneSimpleJson,
            threshold_bytes,
            part_bytes,
         },
         (Self::Off,_,_)=>Self::Off,
         (Self::Configured{format,..},Some(part_bytes),Some(threshold_bytes))=>Self::Configured{
            format,
            threshold_bytes,
            part_bytes,
         },
         (setting,_,_)=>setting,
      };
      Ok((effective.checked()?,plan.forced))
   }
 }
 #[derive(Clone,Copy,Debug,Serialize,PartialEq,Eq)]
 #[serde(tag="decision",rename_all="snake_case")]
 pub enum SplitDecisionV2{
    PassThrough,
    OnePartWrapper{format:SplitFormatV2,wire_bytes:u64,part_bytes:u64},
    ProposedSplit{format:SplitFormatV2,wire_bytes:u64,part_bytes:u64,data_parts:u32},
 }
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 pub struct SplitRuleV2{pub kind:Kind,pub path:String,pub setting:SplitSettingV2}
 /// A separate schema and local revision; never silently imported into V1.
 /// Absence of a rule is inherited; an explicit Off overrides ancestors.
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(try_from="SplitPolicyWireV2")]
 pub struct LargeFileSplitPolicyV2{
   schema:u32,
   binding:Binding,
   revision:u64,
   default:SplitSettingV2,
   rules:Vec<SplitRuleV2>,
   #[serde(default,skip_serializing_if="ExternalHashCompatibility::is_off")]
   checksum_compatibility:ExternalHashCompatibility,
   #[serde(default,skip_serializing_if="Option::is_none")]
   checksum_only_since:Option<u64>,
 }
 #[derive(Deserialize)]
 #[serde(deny_unknown_fields)]
 struct SplitPolicyWireV2{
   schema:u32,
   binding:Binding,
   revision:u64,
   #[serde(default)]default:SplitSettingV2,
   rules:Vec<SplitRuleV2>,
   #[serde(default)]checksum_compatibility:ExternalHashCompatibility,
   #[serde(default)]checksum_only_since:Option<u64>,
 }
 impl TryFrom<SplitPolicyWireV2> for LargeFileSplitPolicyV2{
   type Error=anyhow::Error;
   fn try_from(w:SplitPolicyWireV2)->Result<Self>{
      Self{schema:w.schema,binding:w.binding,revision:w.revision,default:w.default,rules:w.rules,checksum_compatibility:w.checksum_compatibility,checksum_only_since:w.checksum_only_since}.checked()
   }
 }
 fn normalize(path:&str)->Result<String>{
    ensure!(valid_path(path),"invalid split rule path");
    let path=path.to_lowercase();
    ensure!(valid_path(&path),"invalid normalized split rule path");
    Ok(path)
 }
 fn below(root:&str,path:&str)->bool{
    root==path||path.strip_prefix(root).is_some_and(|s|s.starts_with('/'))
 }
 impl LargeFileSplitPolicyV2{
   /// Whole split payload incl revision and checksum selection. Binding stays
   /// separately verified; no conversion or permission is imparted.
   #[doc(hidden)] pub fn same_projected_policy(&self,other:&Self)->bool{
      let Self{schema,binding:_,revision,default,rules,checksum_compatibility,checksum_only_since}=self;
      *schema==other.schema&&*revision==other.revision&&*default==other.default&&rules==&other.rules&&*checksum_compatibility==other.checksum_compatibility&&*checksum_only_since==other.checksum_only_since
   }

   pub fn off(binding:Binding)->Self{Self{schema:SCHEMA,binding,revision:0,default:SplitSettingV2::Off,rules:vec![],checksum_compatibility:ExternalHashCompatibility::Off,checksum_only_since:None}}
   pub fn new(binding:Binding,revision:u64,default:SplitSettingV2,rules:Vec<SplitRuleV2>)->Result<Self>{
      Self{schema:SCHEMA,binding,revision,default,rules,checksum_compatibility:ExternalHashCompatibility::Off,checksum_only_since:None}.checked()
   }
   pub fn revision(&self)->u64{self.revision}
   pub fn binding(&self)->&Binding{&self.binding}
   pub fn default_setting(&self)->SplitSettingV2{self.default}
   pub fn rules(&self)->&[SplitRuleV2]{&self.rules}
   pub fn checksum_compatibility(&self)->ExternalHashCompatibility{self.checksum_compatibility}
   /// See `Policy::for_owner`.
   #[doc(hidden)] pub fn for_owner(&self,binding:Binding)->Self{let mut own=self.project_for_binding(&binding);own.revision=own.revision.max(1);own}
   /// Draft only: actual owner CAS assigns a new split revision when changed.
   /// Pure route configuration projection to its independently verified
   /// selection/catalog binding. Does not mutate policy authority.
   #[doc(hidden)] pub fn project_for_binding(&self,binding:&Binding)->Self{
      let mut projected=self.clone();projected.binding=binding.clone();projected
   }
   pub fn with_checksum_compatibility_draft(mut self,mode:ExternalHashCompatibility)->Self{self.checksum_compatibility=mode;self}
   /// Explicit owner-only draft of a compatibility checksum change. Existing
   /// committed bytes retain their actual format; new writes use next mode.
   #[doc(hidden)] pub fn checksum_change_draft(&self,mode:ExternalHashCompatibility)->Result<Self>{
      ensure!(self.revision>0&&mode!=self.checksum_compatibility,"actual compatibility change requires existing generation");
      let mut next=self.clone();next.revision=next.revision.checked_add(1).context("split revision exhausted")?;
      next.checksum_compatibility=mode;next.checksum_only_since=Some(self.checksum_only_since.unwrap_or(self.revision));next.checked()
   }
   /// Reuse ONLY unchanged committed records, never pending operations or
   /// new publication receipts, after an explicitly verified checksum-only edit.
   #[inline] #[doc(hidden)] pub fn compatible_write_revision(&self,recorded:u64)->u64{
      if self.checksum_only_since.is_some_and(|first|(first..=self.revision).contains(&recorded)){recorded}else{self.revision}
   }

   fn checked(mut self)->Result<Self>{
      ensure!(self.schema==SCHEMA&&self.rules.len()<=RULE_COUNT_MAX,"unsupported split policy schema/bound");
      ensure!(self.checksum_only_since.is_none_or(|v|v>0&&v<self.revision),"invalid checksum-only revision range");
      self.default.checked()?;
      let mut folded=BTreeSet::new();let mut bytes=0usize;let mut folded_bytes=0usize;
      for rule in &mut self.rules{
         bytes=bytes.checked_add(rule.path.len()).context("split rule length overflow")?;
         ensure!(bytes<=RULE_BYTES_MAX,"split policy rule byte bound");
         rule.path=normalize(&rule.path)?;
         folded_bytes=folded_bytes.checked_add(rule.path.len()).context("normalized split rule length overflow")?;
         ensure!(folded_bytes<=RULE_BYTES_MAX,"normalized split policy rule byte bound");
         rule.setting.checked()?;
         ensure!(folded.insert(rule.path.clone()),"duplicate or conflicting split policy path");
      }
      self.rules.sort_by_key(|r|(r.path.len(),r.path.clone(),r.kind));Ok(self)
   }
   /// Configuration projection only. Do not use this as a current item grant,
   /// storage publication/selection decision, or proof of persisted settings.
   pub fn resolve(&self,binding:&Binding,path:&str)->Result<SplitSettingV2>{
      ensure!(self.binding==*binding,"split policy binding mismatch");
      let path=normalize(path)?;
      let mut result=self.default;
      for rule in &self.rules{
         if match rule.kind{Kind::Directory=>below(&rule.path,&path),Kind::File=>rule.path==path}{
            result=rule.setting;
         }
      }
      Ok(result)
   }
   /// Resolve the effective split setting for an upload of `file_bytes` to `path`,
   /// querying `limit_provider` strictly for the target parent directory (never globally).
   pub fn resolve_for_upload(
      &self,
      binding:&Binding,
      path:&str,
      file_bytes:u64,
      limit_provider:&dyn cloudsync_base::storage_capability::DirectoryUploadLimit,
   )->Result<(SplitSettingV2,bool)>{
      let setting=self.resolve(binding,path)?;
      let rel_dir=cloudsync_base::storage_capability::parent_dir_of_rel_path(path);
      let driver_max=limit_provider.max_single_file_upload_bytes(rel_dir);
      setting.resolve_with_directory_limit(file_bytes,driver_max)
   }
 }

 #[cfg(test)]
 mod tests{
   use super::*;
   use cloudsync_base::processor_policy::{Compression,NameMode,Patch};
   fn binding()->Binding{Binding::new("managed-local","fixture","fixture-root").unwrap()}
   fn limits()->Limits{Limits{max_object_bytes:16*1024,max_part_bytes:4096,max_parts:16,max_name_bytes:255}}
   fn config(format:SplitFormatV2)->SplitSettingV2{SplitSettingV2::Configured{format,threshold_bytes:4096,part_bytes:2048}}
   #[test]
   fn external_hash_compatibility_only_explicit_wire_values_and_off_legacy_default()->Result<()>{
      let b=binding();let policy=LargeFileSplitPolicyV2::new(b,7,config(SplitFormatV2::OpenListFolder),vec![])?;
      let raw=serde_json::to_value(&policy)?;
      assert!(raw.get("checksum_compatibility").is_none());
      assert_eq!(serde_json::from_value::<LargeFileSplitPolicyV2>(raw.clone())?.checksum_compatibility(),ExternalHashCompatibility::Off);
      for(mode,name)in[(ExternalHashCompatibility::RcloneMd5OpenListSha256,"rclone_md5_open_list_sha256"),(ExternalHashCompatibility::RcloneSha1OpenListSha256,"rclone_sha1_open_list_sha256")]{
       let draft=policy.clone().with_checksum_compatibility_draft(mode);
       let wire=serde_json::to_value(&draft)?;
       assert_eq!(wire["checksum_compatibility"],name);
       assert_eq!(serde_json::from_value::<LargeFileSplitPolicyV2>(wire)?,draft);
       assert_eq!(draft.default_setting(),policy.default_setting());assert_eq!(draft.rules(),policy.rules());
      }
      let mut invalid=raw;invalid["checksum_compatibility"]="all_hashes".into();
      assert!(serde_json::from_value::<LargeFileSplitPolicyV2>(invalid).is_err());Ok(())
   }
   #[test]
   fn additive_split_schema_defaults_off_and_keeps_v1_serde_contract()->Result<()>{
      let b=binding();let v1=Effective{content_crypt:true,name:NameMode::Plain,compress:Compression::Zstd,pack:false,self_preview:false};
      let before=serde_json::to_value(v1)?;
      assert_eq!(before,serde_json::json!({"content_crypt":true,"name":"Plain","compress":"Zstd","pack":false,"self_preview":false}));
      let v2=LargeFileSplitPolicyV2::off(b.clone());
      assert_eq!(v2.resolve(&b,"docs/a.txt")?,SplitSettingV2::Off);
      assert_eq!(serde_json::from_value::<LargeFileSplitPolicyV2>(serde_json::to_value(&v2)?)?,v2);
      let explicit=serde_json::json!({"schema":2,"binding":b.clone(),"revision":0,"rules":[]});
      assert_eq!(serde_json::from_value::<LargeFileSplitPolicyV2>(explicit)?.resolve(&b,"docs/a.txt")?,SplitSettingV2::Off);
      assert!(serde_json::from_value::<LargeFileSplitPolicyV2>(before.clone()).is_err());
      let mut extra=before.clone();extra["large_file_split"]=serde_json::json!({"mode":"off"});
      assert!(serde_json::from_value::<Effective>(extra).is_err());
      assert!(serde_json::from_value::<Patch>(serde_json::json!({"large_file_split":true})).is_err());
      assert_eq!(v1.name,NameMode::Plain);assert!(v1.content_crypt);
      assert_eq!(config(SplitFormatV2::RcloneSimpleJson).preview_route(v1,true)?,Preview::EncryptedSelfHosted);
      assert_eq!(config(SplitFormatV2::OpenListFolder).preview_route(Effective::default(),false)?,Preview::UnavailableMissingKey);
      assert_eq!(SplitSettingV2::Off.preview_route(Effective::default(),false)?,Preview::Provider);
      assert_eq!(serde_json::to_value(v1)?,before);
      Ok(())
   }
   #[test]
   fn split_policy_rules_and_post_transform_extent_are_distinct_from_commit()->Result<()>{
      let b=binding();let cfg=config(SplitFormatV2::RcloneSimpleJson);
      let v2=LargeFileSplitPolicyV2::new(b.clone(),7,SplitSettingV2::Off,vec![
        SplitRuleV2{kind:Kind::Directory,path:"资料".into(),setting:cfg},
        SplitRuleV2{kind:Kind::File,path:"资料/plain.txt".into(),setting:SplitSettingV2::Off},
        SplitRuleV2{kind:Kind::Directory,path:"资料/Archive".into(),setting:config(SplitFormatV2::OpenListFolder)}
      ])?;
      assert_eq!(v2.resolve(&b,"资料/plain.txt")?,SplitSettingV2::Off);
      assert_eq!(v2.resolve(&b,"资料/child/file.txt")?,cfg);
      assert_eq!(v2.resolve(&b,"资料-other/file.txt")?,SplitSettingV2::Off);
      assert_eq!(v2.resolve(&b,"资料/archive/child.txt")?,config(SplitFormatV2::OpenListFolder));
      assert!(v2.resolve(&Binding::new("managed-local","other","fixture-root").unwrap(),"资料/file.txt").is_err());
      // Threshold applies to stored bytes after transformations.
      assert_eq!(cfg.decide(4096,None,limits())?,SplitDecisionV2::PassThrough);
      assert_eq!(cfg.decide(4097,None,limits())?,SplitDecisionV2::ProposedSplit{format:SplitFormatV2::RcloneSimpleJson,wire_bytes:4097,part_bytes:2048,data_parts:3});
      assert_eq!(SplitSettingV2::Off.decide(u64::MAX,None,limits())?,SplitDecisionV2::PassThrough);
      let data=br#"{"ver":1,"size":30,"nchunks":2}"#;
      assert_eq!(cfg.decide(data.len() as u64,Some(data),limits())?,SplitDecisionV2::OnePartWrapper{format:SplitFormatV2::RcloneSimpleJson,wire_bytes:data.len() as u64,part_bytes:2048});
      assert!(cfg.decide(data.len() as u64,None,limits()).is_err());
      assert!(cfg.decide(100,Some(data),limits()).is_err());
      assert_eq!(config(SplitFormatV2::OpenListFolder).decide(0,None,limits())?,SplitDecisionV2::PassThrough);
      let invalid=SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes:1024,part_bytes:2048};
      assert!(invalid.decide(4097,None,limits()).is_err());
      assert!(cfg.decide(16*1024+1,None,limits()).is_err());
      let mut small_limit=limits();small_limit.max_parts=2;
      assert!(cfg.decide(4097,None,small_limit).is_err());
      Ok(())
   }
   #[test]
   fn split_policy_limits_normalized_unicode_rule_bytes(){
      // U+0130 lowercases to "i" + U+0307 (3 UTF-8 bytes rather than 2).
      // Each component and whole path remain individually within bounds.
      let prefix=vec!["İ".repeat(100);20].join("/");
      let rules=(0..200).map(|i|SplitRuleV2{kind:Kind::Directory,path:format!("{prefix}/{i}"),setting:SplitSettingV2::Off}).collect::<Vec<_>>();
      assert!(rules.iter().all(|r|valid_path(&r.path)&&valid_path(&r.path.to_lowercase())));
      assert!(rules.iter().map(|r|r.path.len()).sum::<usize>()<RULE_BYTES_MAX);
      assert!(rules.iter().map(|r|r.path.to_lowercase().len()).sum::<usize>()>RULE_BYTES_MAX);
      assert!(LargeFileSplitPolicyV2::new(binding(),0,SplitSettingV2::Off,rules).is_err());
   }
   #[test]
   fn resolve_with_directory_limit_and_for_upload_force_split_even_when_off()->Result<()>{
      use cloudsync_base::storage_capability::{
         DirectoryUploadLimit,FORCED_CHUNK_SAFETY_MARGIN_BYTES,UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
      };
      struct PerDirLimits;
      impl DirectoryUploadLimit for PerDirLimits{
         fn max_single_file_upload_bytes(&self,rel_dir:&str)->u64{
            match rel_dir{
               "limited"=>8*1024,
               _=>UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
            }
         }
      }
      let b=binding();
      let off_policy=LargeFileSplitPolicyV2::off(b.clone());
      let lim=Limits{max_object_bytes:64*1024,max_part_bytes:16*1024,max_parts:32,max_name_bytes:255};

      // Below limit under limited/ stays Off.
      let (s_below,forced_below)=off_policy.resolve_for_upload(&b,"limited/small.bin",8*1024-1,&PerDirLimits)?;
      assert!(!forced_below);
      assert_eq!(s_below,SplitSettingV2::Off);
      assert_eq!(s_below.decide(8*1024-1,None,lim)?,SplitDecisionV2::PassThrough);

      // At limit under limited/ implicitly activates RcloneSimpleJson with part = 8 KiB - 4 KiB = 4 KiB.
      let (s_forced,forced)=off_policy.resolve_for_upload(&b,"limited/big.bin",8*1024,&PerDirLimits)?;
      assert!(forced);
      assert_eq!(s_forced,SplitSettingV2::Configured{
         format:SplitFormatV2::RcloneSimpleJson,
         threshold_bytes:8*1024-1,
         part_bytes:8*1024-FORCED_CHUNK_SAFETY_MARGIN_BYTES,
      });
      assert_eq!(s_forced.decide(8*1024,None,lim)?,SplitDecisionV2::ProposedSplit{
         format:SplitFormatV2::RcloneSimpleJson,
         wire_bytes:8*1024,
         part_bytes:4*1024,
         data_parts:2,
      });

      // Same size under unlimited/ stays Off.
      let (s_unlim,forced_unlim)=off_policy.resolve_for_upload(&b,"unlimited/big.bin",8*1024,&PerDirLimits)?;
      assert!(!forced_unlim);
      assert_eq!(s_unlim,SplitSettingV2::Off);

      // Existing user Configured format is preserved and part_bytes clamped to min(user, max - 4 KiB).
      let user_cfg=SplitSettingV2::Configured{format:SplitFormatV2::OpenListFolder,threshold_bytes:16*1024,part_bytes:16*1024};
      let (clamped,forced_cfg)=user_cfg.resolve_with_directory_limit(8*1024,8*1024)?;
      assert!(forced_cfg);
      assert_eq!(clamped,SplitSettingV2::Configured{
         format:SplitFormatV2::OpenListFolder,
         threshold_bytes:8*1024-1,
         part_bytes:4*1024,
      });
      Ok(())
   }
 }
