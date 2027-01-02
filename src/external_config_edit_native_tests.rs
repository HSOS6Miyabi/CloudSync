//! A test of a new packed route that reopens its catalog with the Direct adapter.
//! The edit itself is in cloudsync-engine.
pub use cloudsync_engine::external_config_edit_native::*;
#[cfg(test)]
mod tests{
    #![allow(unused_imports)]
    use super::*;
    use anyhow::{ensure,Context,Result};
    use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf}};
    use std::os::windows::{fs::{OpenOptionsExt,MetadataExt},io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::*;
    use crate::{external_config_edit::{self as journal,FileSeal,Reservation,Prepared,CONFIG_CAP},model,remote_store::Config,processor_family_gate::VerifiedProcessorFamily};
    use crate::{processor_family::ProcessorFamily,processor_family_gate::RegisteredWorkspaceRoute,workspaces::Registry};
    #[test]
    fn actual_fresh_route_native_metadata_preserves_seed_and_holds_foreign_target()->Result<()>{
        use crate::large_file_chunk_policy::{ExternalHashCompatibility,LargeFileSplitPolicyV2,SplitSettingV2,SplitFormatV2};
        use crate::direct_s3_processor_route::{DirectS3RouteEnableRequest,DirectS3RouteConfig,RouteLimitsConfig};
        use crate::processor_policy::{Policy,Effective};
        for (seed,collision) in [(ExternalHashCompatibility::Off,0),
            (ExternalHashCompatibility::RcloneSha1OpenListSha256,0),(ExternalHashCompatibility::Off,1),
            (ExternalHashCompatibility::Off,2)]{
            let t=tempfile::tempdir()?;let temp=t.path().canonicalize()?;
            let root=temp.join("root");let remote=temp.join("remote");let config_dir=temp.join("config");
            for p in [&root,&remote,&config_dir]{fs::create_dir(p)?;}
            let state=temp.join("state");let registry=Registry::owned_fixture(&t)?;
            let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync",
                "cloudsync_checksum_compatibility_seed":seed,"options":{"root":remote.to_string_lossy()}}))?;
            let storage=config_dir.join("storage.json");fs::write(&storage,serde_json::to_vec(&cfg)?)?;
            let route=RegisteredWorkspaceRoute::preflight_in(registry,"fresh-route-projection",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
            let(w,verified)=route.open(&cfg)?;
            assert!(verified.was_fresh_enrollment());
            let binding=crate::workspace_policy_binding::workspace_explorer_policy_binding(&w.root,&w.state)?;
            let (old,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding)?;
            let old=old.context("fresh fixture policy absent")?;let split=split.context("fresh fixture split absent")?;
            assert_eq!(split.checksum_compatibility(),seed);
            // Metadata-publisher fixture only: real isolated local owner and
            // native file, no claimed S3 transport or remote catalog authority.
            let selection=crate::allow_roots::Binding::new("direct","fixture-epoch","fixture-root")
                .map_err(|e|anyhow::anyhow!("fixture selection binding: {e:?}"))?;
            let requested=Policy::new(selection.clone(),Effective{pack:true,..Default::default()},vec![])?;
            let requested_split=LargeFileSplitPolicyV2::new(selection.clone(),0,SplitSettingV2::Configured{
                format:SplitFormatV2::OpenListFolder,threshold_bytes:16*1024*1024,part_bytes:4*1024*1024},vec![])?;
            let(next,next_split)=crate::workspace_policy_state::draft_fresh_route_projection(&old,&split,&requested,&requested_split,true)?;
            assert_eq!(next_split.checksum_compatibility(),seed);
            let request=DirectS3RouteEnableRequest{expected_selection_revision:0,policy:next.policy.project_for_binding(&selection),
                split:next_split.project_for_binding(&selection),pack_target_bytes:8*1024*1024,limits:RouteLimitsConfig::standard_large(),
                key_params:None,master_key_env:None,master_key_override:None,repo_id:None,owner_incarnation:None,remote_epoch:None};
            let after=request.build_config(&selection,"local-owned-fixture")?;
            let target=DirectS3RouteConfig::config_path(&w.state);
            let native=model::ordinary_directory_full_identity(&remote)?;
            let scoped=b3(&serde_json::to_vec(&("fresh-route-metadata-fixture",native.clone()))?);
            let calls=std::cell::Cell::new(0u32);
            let check=||->Result<String>{
                ensure!(model::ordinary_directory_full_identity(&remote)?==native&&fs::read_dir(&remote)?.next().is_none()
                    &&!present(&w.state.join("direct.db"))?,"fixture prior layout evidence");
                calls.set(calls.get()+1);
                if collision==1&&calls.get()==3{fs::write(&target,b"foreign exact leaf retained")?;}
                if collision==2&&calls.get()==8{
                    let catalog=w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR);
                    fs::create_dir(&catalog)?;
                    fs::write(catalog.join("foreign.txt"),b"foreign directory retained")?;
                }
                Ok(scoped.clone())
            };
            let result=publish_owned_fresh_route(&w,&verified,&storage,&cfg,&scoped,&after,&old,&split,&next,&next_split,check,
                crate::direct_s3_processor_route::P6SessionCatalogAdapter::initial_empty_catalog_bytes);
            if collision!=0{
                assert!(result.is_err());
                let c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("fixture state unavailable")?;
                assert!(journal::require_settled(&c).is_err());
                let (p,s):(Vec<u8>,Vec<u8>)=c.query_row("SELECT policy,split FROM processor_policy_bundle WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
                if collision==1{
                    assert_eq!(fs::read(&target)?,b"foreign exact leaf retained");
                    assert_eq!(p,serde_json::to_vec(&old)?);assert_eq!(s,serde_json::to_vec(&split)?);
                }else{
                    let catalog=w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR);
                    assert_eq!(fs::read(catalog.join("foreign.txt"))?,b"foreign directory retained");
                    assert!(!present(&catalog.join("committed-catalog.json"))?);
                    assert_eq!(p,serde_json::to_vec(&next)?);assert_eq!(s,serde_json::to_vec(&next_split)?);
                    assert!(journal::has_fresh_route_enrollment(&c)?);
                }
                assert!(crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding).is_err());
            }else{
                result?;
                assert_eq!(serde_json::from_slice::<DirectS3RouteConfig>(&fs::read(&target)?)?,after);
                let (p,s)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding)?;
                let p=p.context("fresh committed policy absent")?;let s=s.context("fresh committed split absent")?;
                assert_eq!(p.control_generation,old.control_generation+1);
                assert!(p.policy.default_effective().pack&&s.default_setting()==requested_split.default_setting());
                assert_eq!(s.checksum_compatibility(),seed);
                assert!(after.policy.same_projected_policy(&p.policy)&&after.split.same_projected_policy(&s));
                let c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("fixture state unavailable")?;
                journal::require_settled(&c)?;
                assert_eq!(c.query_row("SELECT COUNT(*) FROM external_config_edit_receipt",[],|r|r.get::<_,i64>(0))?,1);
                let catalog=w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR);
                assert!(catalog.is_dir());
                let initial=catalog.join("committed-catalog.json");
                assert_eq!(fs::read(&initial)?,crate::direct_s3_processor_route::P6SessionCatalogAdapter::initial_empty_catalog_bytes(&after)?);
                require_registered_route_catalog(&w,&after,&scoped)?;
                assert!(require_no_missing_route_enrollment(&w).is_err());
                drop(c);
                // Remove only owned synthetic metadata by exact rename. The
                // same physical root with a lost catalog can never look empty.
                let saved_leaf=temp.join("saved-catalog.json");
                fs::rename(&initial,&saved_leaf)?;
                assert!(require_registered_route_catalog(&w,&after,&scoped).is_err());
                use crate::direct_s3_processor_route::{P6SessionCatalogAdapter,DirectS3DurableCatalogAdapter};
                if let Ok(adapter)=P6SessionCatalogAdapter::reopen_registered_catalog_root(
                    crate::remote_store::Store::Local(remote.clone()),after.clone(),&w.state,None,false){
                    assert!(adapter.list_committed().is_err());
                }
                assert!(!present(&initial)?);
                fs::rename(&saved_leaf,&initial)?;
                require_registered_route_catalog(&w,&after,&scoped)?;
                // A foreign same-bytes directory cannot adopt the receipt.
                let saved_root=temp.join("saved-catalog-root");
                fs::rename(&catalog,&saved_root)?;
                fs::create_dir(&catalog)?;
                fs::write(catalog.join("committed-catalog.json"),fs::read(saved_root.join("committed-catalog.json"))?)?;
                assert!(require_registered_route_catalog(&w,&after,&scoped).is_err());
                fs::rename(&catalog,temp.join("foreign-catalog-root"))?;
                fs::rename(&target,temp.join("saved-route.json"))?;
                assert!(require_no_missing_route_enrollment(&w).is_err());
            }
        }
        Ok(())
    }
}
