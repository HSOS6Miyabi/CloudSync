//! Actual live Direct owner promotion, only at its existing OP11 service
//! boundary. No shell enrollment, no automatic activation, no preview write.
use super::*;
use cloudsync_engine::{owner_control_ipc::{InitialRouteSelection,InitialRoutePromotionEditWire,PolicyEditCommand,PolicyEditWire,PolicyResult,QualificationPreviewSlot},direct_initial_layout::{self,NativeIndexProof}};
use crate::direct_s3_processor_route::{DirectS3RouteConfig,DirectS3RouteEnableRequest,RouteLimitsConfig,DirectS3RouteAttachment,P6SessionCatalogAdapter};
use cloudsync_formats::{large_file_chunk_policy::LargeFileSplitPolicyV2,repository_key_codec::PublicParameters};
use cloudsync_base::processor_policy::{Policy,Effective};

struct InitialRouteObservation{
    original:String,proof:NativeIndexProof,scope:String,selection_revision:u64,selection_digest:[u8;32],revisions:(u64,u64,u64),
    base:Effective,key_env:String,binding:[u8;32],
}
impl Direct{
    /// Only actual current owner and read-only remote namespace census. The
    /// original initialization already created this exact remote owner;
    /// unknown payload, history, catalog or foreign paths forbid promotion.
    fn require_empty_initial_remote(&self,writer:bool)->Result<()>{
        ensure!(self.store.is_s3()&&self.store.direct_owner_marker_matches(OWNER,&self.owner)?,"actual original S3 owner changed");
        ensure!(self.store.list("")?.iter().all(|p|p==".cloudsync-direct"),"original remote destination is not unused");
        let items=self.store.list(".cloudsync-direct")?;
        ensure!(items.iter().any(|p|p==".cloudsync-direct/owner.json")&&items.iter().all(|p|p==".cloudsync-direct/owner.json"||(writer&&p==".cloudsync-direct/write.lock")),"original remote owner namespace contains prior/unknown evidence");
        ensure!(self.store.direct_owner_marker_matches(OWNER,&self.owner)?,"actual original S3 owner changed during census");Ok(())
    }
    fn initial_route_selection_policy(&self)->Result<cloudsync_base::allow_roots::Policy>{
        let sel=cloudsync_base::allow_roots::LocalPolicyStore::open(self.w.state.clone(),self.selection_binding.clone()).map_err(|e|anyhow::anyhow!("Direct current selection: {e:?}"))?;
        sel.load().map_err(|e|anyhow::anyhow!("Direct current selection: {e:?}"))
    }
    fn initial_route_observation(&self,writer:bool)->Result<InitialRouteObservation>{
        ensure!(!self.initial_promotion_hold&&self.mode==DirectMode::OneWay&&self.s3_processor_route.is_none()&&self.promoted_catalog.is_none()&&self.management_requested==Some(false),"not an inactive pristine Direct owner");
        ensure!(self.initial_layout.as_ref().is_some(),"no original never-dispatched layout");
        let actual=self.observe_actual_direct_owner()?;
        ensure!(actual.config().backend=="s3"&&self.transforms.as_ref().is_none_or(|t|!t.policy().any_active()),"initial activation requires inactive ordinary transformations; review them explicitly");
        self.require_empty_initial_remote(writer)?;
        for target in [DirectS3RouteConfig::config_path(&self.w.state),self.w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR)]{
            match fs::symlink_metadata(&target){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>anyhow::bail!("prior route/catalog or unknown state exists; HOLD")}
        }
        ensure!(!self.db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_files) OR EXISTS(SELECT 1 FROM direct_dirty)",[],|r|r.get::<_,bool>(0))?,"ordinary Direct evidence already exists");
        let proof=NativeIndexProof::observe(&self.w,&self.db,actual.config_scope())?;
        let marker=direct_initial_layout::inspect(&self.w,||Ok(proof.clone()))?.context("original marker already consumed")?;
        let original=marker.require_eligible()?.to_owned();
        ensure!(self.initial_layout.as_ref().context("actual original layout absent")?.require_eligible()?==original,"actual original layout changed");
        let owner=Self::s3_policy_owner(&self.w)?;
        let pair=cloudsync_engine::workspace_policy_state::inspect_owned_pair_readonly(&self.w,&owner)?;
        let revisions=(pair.0.as_ref().map_or(0,|p|p.control_generation),pair.0.as_ref().map_or(0,|p|p.policy.revision()),pair.1.as_ref().map_or(0,|s|s.revision()));
        // First production slice is narrowly plain, default selection. Never
        // erase existing custom/crypt/history/recycle settings to activate.
        let base=if let Some(p)=&pair.0{
            ensure!(!p.policy.history_enabled()&&p.policy.recycle_enabled()!=Some(true)&&p.policy.rules().is_empty()&&!p.policy.default_effective().content_crypt,"existing complex processor policy requires explicit migration");
            p.policy.default_effective()
        }else{ensure!(pair.1.is_none(),"split without owned policy");Effective::default()};
        if let Some(split)=&pair.1{ensure!(split.rules().is_empty(),"existing split rules require explicit migration")}
        // Plain Pack still authenticates physical manifests. Reuse only the
        // actual explicitly configured workspace preprocessor key reference,
        // never a provider credential or a generated unrecorded password.
        let key_env=actual.config().credentials.get("transform_crypt_password").context("existing workspace preprocessor key required")?.clone();
        ensure!(!key_env.is_empty()&&key_env.len()<=128&&key_env.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'),"invalid workspace key reference");
        ensure!(!actual.config().credentials.iter().any(|(k,v)|k!="transform_crypt_password"&&v==&key_env),"workspace key reference aliases another credential");
        let key=zeroize::Zeroizing::new(std::env::var(&key_env).context("actual workspace preprocessor key unavailable")?);
        ensure!(!key.is_empty()&&key.len()<=1024,"actual workspace key unavailable");
        let config_seal=cloudsync_engine::external_config_edit_native::observe_qualification_config_seal(actual.storage(),actual.workspace(),actual.verified(),actual.config())?;
        let selection=self.initial_route_selection_policy()?;
        let selection_revision=selection.revision();
        let selection_digest=*blake3::hash(&serde_json::to_vec(&selection)?).as_bytes();
        // This hash is only an in-memory binding for an unpredictable nonce.
        // Raw key/selection/config never appear in UI output or the journal.
        let mut binding=blake3::Hasher::new_derive_key("CS/live-initial-route-preview/v1");
        binding.update(&serde_json::to_vec(&(original.as_str(),actual.config_scope(),config_seal,revisions,&pair,&selection,&key_env))?);
        binding.update(&(key.len()as u64).to_le_bytes());binding.update(key.as_bytes());
        Ok(InitialRouteObservation{original,proof,scope:actual.config_scope().to_owned(),selection_revision,selection_digest,revisions,base,key_env,binding:*binding.finalize().as_bytes()})
    }
    fn initial_route_draft(&self,observed:&InitialRouteObservation,selection:InitialRouteSelection)->Result<DirectS3RouteEnableRequest>{
        selection.validate()?;
        let mut effective=observed.base;effective.pack=selection.pack;
        let policy=Policy::new(self.selection_binding.clone(),effective,vec![])?;
        let split=LargeFileSplitPolicyV2::new(self.selection_binding.clone(),0,selection.split,vec![])?;
        Ok(DirectS3RouteEnableRequest{expected_selection_revision:observed.selection_revision,policy,split,pack_target_bytes:selection.pack_target_bytes,
            limits:RouteLimitsConfig::standard_large(),key_params:None,master_key_env:Some(observed.key_env.clone()),master_key_override:None,
            repo_id:None,owner_incarnation:None,remote_epoch:None})
    }
    pub(super) fn service_initial_route_promotion(&mut self,slot:&mut QualificationPreviewSlot,command:&PolicyEditCommand)->PolicyResult{
        if command.validate_wire().is_err(){slot.invalidate();return PolicyResult::HeldBeforeAttempt}
        let PolicyEditWire::InitialRoutePromotion{request}=&command.edit else{return PolicyResult::HeldBeforeAttempt};
        let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
        match request{
            InitialRoutePromotionEditWire::Observe=>{
                // A failed observation isn't a feature grant or a false empty
                // state. Only an actual eligible existing live owner succeeds.
                match self.initial_route_observation(false){Ok(o)=>PolicyResult::InitialRouteObserved{snapshot:serde_json::json!({
                    "eligible":true,"workspace_key_required":true,"workspace_key_ready":true,"qualification_still_required":true,
                    "experimental_packing":true,"layout_irreversible":true,"expected_control_generation":o.revisions.0,
                    "expected_revision":o.revisions.1,"expected_split_revision":o.revisions.2})},Err(_)=>PolicyResult::HeldBeforeAttempt}
            }
            InitialRoutePromotionEditWire::Preview{selection}=>{
                slot.invalidate();
                let attempt=(||->Result<_>{let o=self.initial_route_observation(false)?;
                    ensure!(o.revisions==revisions,"actual initial route policy changed");
                    self.initial_route_draft(&o,*selection)?;slot.issue_initial_route(command,o.binding)})();
                match attempt{Ok(snapshot)=>PolicyResult::InitialRoutePreviewed{snapshot},Err(_)=>PolicyResult::HeldBeforeAttempt}
            }
            InitialRoutePromotionEditWire::Confirm{..}=>{
                if slot.precheck_initial_route(command).is_err(){return PolicyResult::HeldBeforeAttempt}
                let Ok(writer)=self.store.lock(".cloudsync-direct/write.lock")else{slot.invalidate();return PolicyResult::HeldBeforeAttempt};
                let prepared=(||->Result<_>{writer.verify()?;let observed=self.initial_route_observation(true)?;
                    ensure!(observed.revisions==revisions,"initial route current revisions changed");
                    let selection=slot.consume_initial_route(command,observed.binding)?;
                    let mut request=self.initial_route_draft(&observed,selection)?;
                    request.key_params=Some(PublicParameters::generate(1)?);
                    let route=request.build_config(&self.selection_binding,&self.destination_fingerprint()?)?;
                    Ok((observed,route))})();
                let Ok((observed,mut route))=prepared else{slot.invalidate();return if writer.release().is_ok(){PolicyResult::HeldBeforeAttempt}else{PolicyResult::UnknownAfterAttempt}};
                // After the explicit matching confirmation and writer acquired,
                // any failure may have a durable pending/positive receipt. The
                // current ordinary runtime must not resume even an empty pass.
                self.initial_promotion_hold=true;
                let outcome=(||->Result<_>{
                    let actual=self.observe_actual_direct_owner()?;
                    ensure!(actual.config_scope()==observed.scope,"actual initial route owner changed");
                    let check=||->Result<()>{writer.verify()?;self.w.verify()?;self.require_empty_initial_remote(true)?;
                        let proof=NativeIndexProof::observe(&self.w,&self.db,&observed.scope)?;
                        ensure!(proof==observed.proof,"original native index changed during promotion");
                        let current_selection=self.initial_route_selection_policy()?;
                        ensure!(current_selection.revision()==observed.selection_revision&&*blake3::hash(&serde_json::to_vec(&current_selection)?).as_bytes()==observed.selection_digest,"selection changed during promotion");Ok(())};
                    let(qualification,receipt)=cloudsync_engine::external_config_edit_native::publish_owned_initial_route(actual.workspace(),actual.verified(),actual.storage(),actual.config(),
                        &observed.scope,&observed.original,&mut route,check,||Ok(self.qualify_s3_pack_split_backend("confirmed-live-initial-route")),
                        P6SessionCatalogAdapter::initial_catalog_bytes)?;
                    let key=crate::direct_s3_processor_route::resolve_master_key(&route,None).context("actual route key unavailable")?;
                    let catalog=cloudsync_engine::external_config_edit_native::verify_initial_route_receipt(&self.w,&observed.scope,&route,&receipt)?;
                    let adapter=std::sync::Arc::new(P6SessionCatalogAdapter::open_receipted_route(self.store.clone(),route.clone(),&self.w.state,Some(key.clone()),true,&catalog.0,&catalog.1)?);
                    let rev=receipt.expected.policy.new_revisions;
                    let snapshot=serde_json::json!({"activated":true,"phase":2,"expected_control_generation":rev.0,"expected_revision":rev.1,"expected_split_revision":rev.2,"experimental_packing":route.policy.default_effective().pack});
                    Ok((DirectS3RouteAttachment{config:route,master_key:Some(key),adapter,cached_qualification:Some(qualification),last_report:None},catalog,snapshot))
                })();
                let released=writer.release();
                match(outcome,released){
                    (Ok((attachment,catalog,snapshot)),Ok(()))=>{self.promoted_catalog=Some(catalog);self.initial_layout=None;self.transforms=None;self.s3_processor_route=Some(attachment);self.initial_promotion_hold=false;PolicyResult::InitialRouteApplied{snapshot}},
                    _=>PolicyResult::UnknownAfterAttempt,
                }
            }
        }
    }
}

#[cfg(test)]
mod owned_tests{
 use super::*;
 #[test]
 fn actual_registered_s3_initial_layout_preview_confirm_and_reopen()->Result<()>{
    use cloudsync_base::processor_family::ProcessorFamily;
    use cloudsync_engine::{processor_family_gate::RegisteredWorkspaceRoute,workspaces::Registry};
    use crate::direct_s3_processor_route::runtime::tests::initial_registered_route_fixture;
    let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;
    let root=base.join("root");let state=base.join("state");fs::create_dir(&root)?;
    let(mut config,oracle,_owned_http)=initial_registered_route_fixture()?;
    let mut nonce=[0u8;16];getrandom::fill(&mut nonce).map_err(|e|anyhow::anyhow!("fixture randomness: {e}"))?;
    let key_ref=format!("CS_OWNED_INITIAL_ROUTE_FIXTURE_{}",hex::encode(nonce));
    // Unique fixture-only env key. Windows environment mutation here is
    // isolated to this synthetic reference; no provider or user secret read.
    struct KeyEnv(String);
    impl Drop for KeyEnv{fn drop(&mut self){std::env::remove_var(&self.0)}}
    std::env::set_var(&key_ref,"owned-synthetic-preprocessor-key");let _key=KeyEnv(key_ref.clone());
    config.credentials.insert("transform_crypt_password".into(),key_ref);
    let path=base.join("storage.json");fs::write(&path,serde_json::to_vec(&config)?)?;
    let registry=Registry::owned_fixture(&temp)?;
    let open=|fresh|->Result<Direct>{
        let preflight=Direct::preflight_index(&root,&state,fresh)?;
        let route=RegisteredWorkspaceRoute::preflight_in(registry.clone(),"live-initial-route",&root,&state,"direct",false,ProcessorFamily::CloudSync,&config,fresh)?;
        let mut d=Direct::open_registered_ordinary(route,&config,fresh,false,false,preflight,RegisteredDirectMode::OneWay)?;
        d.load_transforms_from_storage(&path,&config)?;Ok(d)
    };
    let phase=||->Result<i64>{let c=rusqlite::Connection::open_with_flags(state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(c.query_row("SELECT phase FROM direct_initial_layout WHERE id=1",[],|r|r.get(0))?)};
    let counts=||oracle.lock().unwrap().mutation_request_counts();
    let route_path=DirectS3RouteConfig::config_path(&state);
    let catalog=state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR).join("committed-catalog.json");
    let mut d=open(true)?;d.sync(true)?;assert_eq!(phase()?,0);
    let mut slot=QualificationPreviewSlot::default();
    let mut command=PolicyEditCommand{expected_control_generation:0,expected_revision:0,expected_split_revision:0,target:None,
        edit:PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Observe}};
    let before=counts();
    let observed=match d.service_initial_route_promotion(&mut slot,&command){PolicyResult::InitialRouteObserved{snapshot}=>snapshot,_=>anyhow::bail!("actual owned Direct initial observation held")};
    assert_eq!(observed["eligible"],true);
    command.expected_control_generation=observed["expected_control_generation"].as_u64().context("control revision")?;
    command.expected_revision=observed["expected_revision"].as_u64().context("policy revision")?;
    command.expected_split_revision=observed["expected_split_revision"].as_u64().context("split revision")?;
    let selection=InitialRouteSelection{pack:true,split:cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off,pack_target_bytes:8*1024*1024};
    command.edit=PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Preview{selection}};
    let preview=match d.service_initial_route_promotion(&mut slot,&command){PolicyResult::InitialRoutePreviewed{snapshot}=>snapshot,_=>anyhow::bail!("actual initial preview held")};
    assert!(preview["confirmation_required"].as_bool().unwrap());assert_eq!(counts(),before);
    assert!(!route_path.exists()&&!catalog.exists());assert_eq!(phase()?,0);
    let token=preview["preview_token"].as_str().unwrap().to_owned();
    command.edit=PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Confirm{selection,preview_token:token,confirm_layout_activation:false}};
    assert!(matches!(d.service_initial_route_promotion(&mut slot,&command),PolicyResult::HeldBeforeAttempt));assert_eq!(counts(),before);
    command.edit=PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Preview{selection}};
    let preview=match d.service_initial_route_promotion(&mut slot,&command){PolicyResult::InitialRoutePreviewed{snapshot}=>snapshot,_=>anyhow::bail!("actual second preview held")};
    let token=preview["preview_token"].as_str().unwrap().to_owned();
    command.edit=PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Confirm{selection,preview_token:token,confirm_layout_activation:true}};
    let settled=match d.service_initial_route_promotion(&mut slot,&command){PolicyResult::InitialRouteApplied{snapshot}=>snapshot,PolicyResult::UnknownAfterAttempt=>anyhow::bail!("actual confirmed initial promotion outcome unknown"),_=>anyhow::bail!("actual confirmed initial promotion held before attempt")};
    assert_eq!(settled["phase"],2);assert_eq!(settled["activated"],true);assert_eq!(phase()?,2);
    assert!(route_path.exists()&&catalog.exists()&&d.s3_processor_route.is_some()&&d.promoted_catalog.is_some());
    assert!(counts().0>before.0&&counts().1>before.1);
    let after=counts();assert!(matches!(d.service_initial_route_promotion(&mut slot,&command),PolicyResult::HeldBeforeAttempt));assert_eq!(counts(),after);
    let live=d.s3_processor_route.as_ref().unwrap();assert!(!live.config.policy.default_effective().content_crypt&&live.config.policy.default_effective().pack);
    drop(d);let d=open(false)?;assert!(d.s3_processor_route.is_some()&&d.promoted_catalog.is_some()&&d.initial_layout.is_none());assert_eq!(phase()?,2);drop(d);
    let retained=catalog.with_file_name("fixture-retained-catalog.json");fs::rename(&catalog,&retained)?;
    assert!(open(false).is_err());assert!(!catalog.exists()&&retained.exists());assert_eq!(phase()?,2);Ok(())
 }
}
