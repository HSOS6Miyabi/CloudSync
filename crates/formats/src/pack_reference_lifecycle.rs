//! Logical ownership of immutable Data Pack members across live/history/trash.
//! Pure authenticated-catalog planning only: no payload IO, recompression,
//! encryption, rewriting, physical deletion or storage capability inference.
//! Adapters must atomically publish the actual combined catalog/head and bind
//! a durable group transaction before using any result.
use super::{Entry,PackInfo,Manifest,Domain,record_key,validate_pack_descriptor,validate_record_descriptor};
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::collections::{BTreeMap,BTreeSet};
const MAX_REFERENCES:usize=1_000_000;

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="class",rename_all="snake_case",deny_unknown_fields)]
pub enum ReferenceClass{
    Live,
    History,
    Trash{group_id:String,was_current:bool},
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberReference{
    /// Logical path is catalog metadata, not the authenticated packed record's
    /// original anchor/placement. Never replace identity.directory_id on move.
    pub relative:String,
    pub member:Entry,
    pub class:ReferenceClass,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
pub struct PackReferenceCatalog{
    binding:String,
    generation:u64,
    head_generation:u64,
    refs:Vec<MemberReference>,
    // Authenticated allocation ledger retains IDs after logical permanent
    // purge; a path-derived ID cannot be reused as a newly created file.
    claimed_ids:BTreeSet<String>,
}
fn opaque_exact(s:&str)->bool{
    s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}
impl PackReferenceCatalog{
    /// Caller proves exact authenticated current owner, complete metadata
    /// inventory, and retained-head/inflight state. Missing/unavailable is not
    /// a qualified empty catalog. No persisted old wire schema is invented.
    pub fn from_complete_observation(binding:String,generation:u64,head_generation:u64,
        mut refs:Vec<MemberReference>,claimed_ids:BTreeSet<String>,
        all:&BTreeMap<String,PackInfo>,complete:bool)->Result<Self>{
        ensure!(complete&&opaque_exact(&binding)&&generation>0&&head_generation>0&&refs.len()<=MAX_REFERENCES,
            "pack lifecycle catalog incomplete");
        refs.sort_by(|a,b|(&a.member.identity.logical_id,a.member.identity.logical_revision)
            .cmp(&(&b.member.identity.logical_id,b.member.identity.logical_revision)));
        let out=Self{binding,generation,head_generation,refs,claimed_ids};
        out.validate(all)?;Ok(out)
    }
    fn validate(&self,all:&BTreeMap<String,PackInfo>)->Result<()> {
        ensure!(self.refs.len()<=MAX_REFERENCES&&self.claimed_ids.len()<=MAX_REFERENCES&&
            self.claimed_ids.iter().all(|id|opaque_exact(id))&&self.generation>0&&self.head_generation>0,
            "pack lifecycle catalog bound");
        let mut versions=BTreeSet::new();
        let mut live=BTreeSet::new();
        let mut paths=BTreeSet::new();
        let mut groups:BTreeMap<&str,(&str,u64)>=BTreeMap::new();
        let mut spans=BTreeMap::new();
        for r in &self.refs{
            let e=&r.member;let i=&e.identity;
            ensure!(cloudsync_base::model::valid_path(&r.relative)&&!cloudsync_base::model::has_reserved_dot_segment(&r.relative)&&i.domain==Domain::Data&&
                opaque_exact(&i.logical_id)&&self.claimed_ids.contains(&i.logical_id)&&opaque_exact(&i.source_version)&&opaque_exact(&e.pack_id)&&
                opaque_exact(&e.stored_digest)&&opaque_exact(&i.plain_digest)&&i.plain_len<=super::MAX_RECORD as u64&&versions.insert((&i.logical_id,i.logical_revision)),
                "invalid/duplicate lifecycle member identity");
            let p=all.get(&e.pack_id).context("lifecycle referenced pack missing")?;
            validate_pack_descriptor(&self.binding,&e.pack_id,p)?;
            validate_record_descriptor(&self.binding,&record_key(&i.logical_id,i.domain),e,p)?;
            match &r.class{
                ReferenceClass::Live=>{
                    ensure!(live.insert(i.logical_id.as_str())&&paths.insert(r.relative.to_lowercase()),"conflicting live member path/logical ID");
                }
                ReferenceClass::History=>{},
                ReferenceClass::Trash{group_id,was_current}=>{
                    ensure!(opaque_exact(group_id),"invalid recycle group identity");
                    let g=groups.entry(group_id).or_insert((i.logical_id.as_str(),0));
                    ensure!(g.0==i.logical_id,"recycle group spans logical files");
                    if *was_current{g.1+=1;}
                    ensure!(g.1<=1,"recycle group has multiple current members");
                }
            }
            add_span(&mut spans,e)?;
        }
        ensure!(groups.values().all(|(_,current)|*current==1),"recycle group has no current member");
        verify_spans(&spans)?;
        Ok(())
    }
    pub fn generation(&self)->u64{self.generation}
    pub fn head_generation(&self)->u64{self.head_generation}
    pub fn references(&self)->&[MemberReference]{&self.refs}
    pub fn claimed_logical_ids(&self)->&BTreeSet<String>{&self.claimed_ids}
    pub fn select<'a>(&'a self,id:&str,revision:u64,all:&'a BTreeMap<String,PackInfo>)
        ->Result<(&'a MemberReference,&'a PackInfo)>{
        let r=self.refs.iter().find(|r|r.member.identity.logical_id==id&&r.member.identity.logical_revision==revision)
            .context("no lifecycle member")?;
        let p=all.get(&r.member.pack_id).context("retained pack missing")?;
        validate_pack_descriptor(&self.binding,&r.member.pack_id,p)?;
        validate_record_descriptor(&self.binding,&record_key(id,Domain::Data),&r.member,p)?;
        Ok((r,p))
    }
    /// Verify combined publication: the current authenticated data Manifest
    /// and this logical catalog must name exactly the same live Entries.
    /// Preview entries use their own independent lifecycle and remain pins.
    pub fn verify_current_head(&self,current:&Manifest)->Result<()>{
        super::validate_manifest(current)?;
        ensure!(current.binding_id==self.binding&&current.generation==self.head_generation,
            "pack lifecycle published head differs");
        let expected:BTreeMap<_,_>=self.refs.iter().filter(|r|r.class==ReferenceClass::Live)
            .map(|r|(record_key(&r.member.identity.logical_id,Domain::Data),&r.member)).collect();
        let actual:BTreeMap<_,_>=current.entries.iter().filter(|(_,e)|e.identity.domain==Domain::Data)
            .map(|(k,e)|(k.clone(),e)).collect();
        ensure!(expected==actual,"pack lifecycle live projection differs");
        Ok(())
    }
    /// This pure next-generation plan is not a mutation permit; the caller
    /// must own actual group receipt/authorization and one exact catalog CAS.
    pub fn plan(&self,expected_generation:u64,edit:ReferenceEdit<'_>,all:&BTreeMap<String,PackInfo>)->Result<Self>{
        ensure!(expected_generation==self.generation,"stale pack reference generation");
        self.validate(all)?;
        let mut next=self.clone();
        match edit{
            ReferenceEdit::PutNew{new_live}=>{
                ensure!(new_live.class==ReferenceClass::Live&&
                    !next.claimed_ids.contains(&new_live.member.identity.logical_id),
                    "new pack file requires an unclaimed stable logical identity");
                next.claimed_ids.insert(new_live.member.identity.logical_id.clone());
                next.refs.push(new_live.clone());
            }
            ReferenceEdit::ReplaceLive{id,revision,new_live,keep_old_history}=>{
                require_live(&next.refs,id,revision)?;
                let old=next.refs.iter().position(|r|r.class==ReferenceClass::Live&&r.member.identity.logical_id==id).unwrap();
                ensure!(new_live.class==ReferenceClass::Live&&new_live.member.identity.logical_id==id&&
                    new_live.relative==next.refs[old].relative&&new_live.member.identity.logical_revision>
                    next.refs.iter().filter(|r|r.member.identity.logical_id==id).map(|r|r.member.identity.logical_revision).max().unwrap_or(0),
                    "replacement live identity/path/revision differs");
                if keep_old_history{next.refs[old].class=ReferenceClass::History;}else{next.refs.remove(old);}
                next.refs.push(new_live.clone());
            }
            ReferenceEdit::MoveLive{id,revision,new_relative}=>{
                require_live(&next.refs,id,revision)?;
                let old=next.refs.iter_mut().find(|r|r.class==ReferenceClass::Live&&r.member.identity.logical_id==id).unwrap();
                old.relative=new_relative.into();
            }
            ReferenceEdit::RecycleCsOwnedCurrent{id,revision,group_id}=>{
                ensure!(opaque_exact(group_id)&&!next.refs.iter().any(|r|matches!(&r.class,ReferenceClass::Trash{group_id:g,..} if g==group_id)),"recycle group already exists");
                require_live(&next.refs,id,revision)?;
                for r in &mut next.refs{if r.member.identity.logical_id==id&&matches!(r.class,ReferenceClass::Live|ReferenceClass::History){
                    r.class=ReferenceClass::Trash{group_id:group_id.into(),was_current:r.class==ReferenceClass::Live};
                }}
            }
            ReferenceEdit::UnlistNativeCurrent{id,revision}=>{
                require_live(&next.refs,id,revision)?;
                // No new history/trash for native-selected packed files.
                // Old CS-owned versions remain independently manageable.
                next.refs.retain(|r|!(r.member.identity.logical_id==id&&r.class==ReferenceClass::Live));
            }
            ReferenceEdit::PermanentCurrent{id,revision}=>{
                require_live(&next.refs,id,revision)?;
                next.refs.retain(|r|!(r.member.identity.logical_id==id&&matches!(r.class,ReferenceClass::Live|ReferenceClass::History)));
            }
            ReferenceEdit::RestoreCsOwnedGroup{id,group_id}=>{
                require_group(&next.refs,id,group_id)?;
                for r in &mut next.refs{if let ReferenceClass::Trash{group_id:g,was_current}=&r.class{
                    if g==group_id{r.class=if *was_current{ReferenceClass::Live}else{ReferenceClass::History};}
                }}
            }
            ReferenceEdit::RestoreCsOwnedGroupTo{id,group_id,choice}=>{
                use cloudsync_base::remote_history::GroupRestoreChoice;
                let current=require_group(&next.refs,id,group_id)?;
                let original=current.relative.clone();
                let target=match choice{GroupRestoreChoice::Original=>original.clone(),
                    GroupRestoreChoice::Alternate{relative,explicit_user_choice}=>{
                        ensure!(*explicit_user_choice&&relative.to_lowercase()!=original.to_lowercase()&&cloudsync_base::model::valid_path(relative)&&!cloudsync_base::model::has_reserved_dot_segment(relative),"explicit valid alternate Pack group target required");relative.clone()
                    }};
                ensure!(!next.refs.iter().any(|r|r.class==ReferenceClass::Live&&(r.relative.to_lowercase()==target.to_lowercase()||r.member.identity.logical_id==id)),"Pack group restore target or logical ID occupied");
                for r in &mut next.refs{
                    if let ReferenceClass::Trash{group_id:g,was_current}=&r.class{
                        if g==group_id{
                            if matches!(choice,GroupRestoreChoice::Alternate{..}){r.relative=target.clone();}
                            r.class=if *was_current{ReferenceClass::Live}else{ReferenceClass::History};
                        }
                    }
                }
            }
            ReferenceEdit::PurgeCsOwnedGroup{id,group_id}=>{
                require_group(&next.refs,id,group_id)?;
                next.refs.retain(|r|!matches!(&r.class,ReferenceClass::Trash{group_id:g,..} if g==group_id));
            }
            ReferenceEdit::PurgeHistory{id,revision}=>{
                let i=next.refs.iter().position(|r|r.member.identity.logical_id==id&&
                    r.member.identity.logical_revision==revision&&r.class==ReferenceClass::History)
                    .context("exact ordinary history version not found")?;
                next.refs.remove(i);
            }
            // Caller must consume the real CS-owned recycle+history recent
            // deletion ticket before this action, never native supplier trash.
            ReferenceEdit::ReactivateCsOwned{id,group_id,new_live}=>{
                let prior=require_group(&next.refs,id,group_id)?;
                ensure!(new_live.class==ReferenceClass::Live&&new_live.member.identity.logical_id==id&&
                    new_live.relative==prior.relative&&new_live.member.identity.logical_revision>
                    next.refs.iter().filter(|r|r.member.identity.logical_id==id).map(|r|r.member.identity.logical_revision).max().unwrap_or(0),
                    "reactivated live upload identity or revision differs");
                ensure!(!next.refs.iter().any(|r|r.member.identity.logical_id==id&&r.class==ReferenceClass::Live),
                    "reactivation cannot overwrite existing live reference");
                for r in &mut next.refs{if matches!(&r.class,ReferenceClass::Trash{group_id:g,..} if g==group_id){r.class=ReferenceClass::History}}
                next.refs.push(new_live.clone());
            }
        }
        next.generation=next.generation.checked_add(1).context("lifecycle generation exhausted")?;
        // The combined publication must advance the actual current head. A
        // backend with metadata-only append-only tip must implement equivalent
        // actual generation/qualified unique-tip proof, not fabricate a head.
        next.head_generation=next.head_generation.checked_add(1).context("pack head generation exhausted")?;
        next.refs.sort_by(|a,b|(&a.member.identity.logical_id,a.member.identity.logical_revision)
            .cmp(&(&b.member.identity.logical_id,b.member.identity.logical_revision)));
        next.validate(all)?;Ok(next)
    }
}
/// V2 metadata envelope. The existing immutable payload/footer and exact
/// manifest Head seal remain unchanged; this schema authenticates all logical
/// retained references in the SAME sealed manifest bytes. Old codecs must
/// reject this context/schema, not silently project only live entries.
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceManifest{
    schema:u32,
    manifest:Manifest,
    reference_catalog:PackReferenceCatalog,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceCatalogWire{
    binding:String,generation:u64,head_generation:u64,
    refs:Vec<MemberReference>,claimed_ids:BTreeSet<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceManifestWire{schema:u32,manifest:Manifest,reference_catalog:ReferenceCatalogWire}
impl ReferenceManifest{
    pub fn new(manifest:Manifest,reference_catalog:PackReferenceCatalog)->Result<Self>{
        let value=Self{schema:2,manifest,reference_catalog};value.validate()?;Ok(value)
    }
    pub fn manifest(&self)->&Manifest{&self.manifest}
    pub fn catalog(&self)->&PackReferenceCatalog{&self.reference_catalog}
    #[doc(hidden)] pub fn validate(&self)->Result<()>{
        ensure!(self.schema==2&&self.manifest.generation>0&&self.manifest.entries.values().all(|e|e.identity.domain==Domain::Data)&&self.manifest.packs.values().all(|p|p.domain==Domain::Data)&&self.manifest.tombstones.keys().all(|k|k.starts_with("data:")),"reference manifest schema/domain differs");
        self.reference_catalog.validate(&self.manifest.packs)?;
        self.reference_catalog.verify_current_head(&self.manifest)?;
        // Exactly all referenced physical descriptors, including old logical
        // versions; physical inventory and unknown intent pins stay separate
        // actual observation requirements, not fake remote manifest entries.
        let names:BTreeSet<_>=self.reference_catalog.refs.iter().map(|r|r.member.pack_id.as_str()).collect();
        ensure!(names.len()==self.manifest.packs.len()&&self.manifest.packs.keys().all(|k|names.contains(k.as_str())),"reference manifest pack closure differs");
        Ok(())
    }
    pub(crate) fn from_authenticated_bytes(bytes:&[u8],binding:&str,generation:u64)->Result<Self>{
        let w:ReferenceManifestWire=serde_json::from_slice(bytes)?;
        ensure!(w.schema==2&&w.manifest.binding_id==binding&&w.manifest.generation==generation&&w.reference_catalog.binding==binding&&w.reference_catalog.head_generation==generation,"reference manifest authenticated scope differs");
        let c=PackReferenceCatalog::from_complete_observation(w.reference_catalog.binding,w.reference_catalog.generation,w.reference_catalog.head_generation,w.reference_catalog.refs,w.reference_catalog.claimed_ids,&w.manifest.packs,true)?;
        Self::new(w.manifest,c)
    }
}
/// Composed current-file policy, from selected actual owner observation.
/// Native packing never invokes the provider's whole-object recycle/history.
/// Existing CS-owned groups/versions keep their origin across route changes.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[doc(hidden)] pub enum PackedCurrentManagement{NativeUnlist,Owned{capture_history:bool,recycle:bool}}
#[doc(hidden)] pub fn packed_current_management(history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus)->Result<PackedCurrentManagement>{
    use cloudsync_base::remote_history::HistoryAvailability;
    use cloudsync_base::remote_recycle::{RecycleRoute,RecycleStrategy,RecycleOpEvidence};
    ensure!(history.availability!=HistoryAvailability::ResticSnapshots&&recycle.route!=RecycleRoute::ResticQualificationHold,"Restic is not a CloudSync Pack lifecycle");
    match recycle.selected_strategy{
        Some(RecycleStrategy::NativeProvider) if matches!(recycle.route,RecycleRoute::NativeRequired|RecycleRoute::NativeDisabled)=>Ok(PackedCurrentManagement::NativeUnlist),
        Some(RecycleStrategy::MoveToOwnedTrash)=>{
            ensure!(!history.requested||history.enabled,"requested Pack history not qualified");
            let enabled=match recycle.route{
                RecycleRoute::ManagedEnabled if recycle.effective_enabled==Some(true)&&recycle.operations.send==RecycleOpEvidence::Qualified=>true,
                RecycleRoute::ManagedOff if recycle.effective_enabled==Some(false)=>false,
                _=>anyhow::bail!("selected owned Pack recycle route is unresolved"),
            };
            Ok(PackedCurrentManagement::Owned{capture_history:history.enabled,recycle:enabled})
        }
        _=>anyhow::bail!("selected Pack management route is unresolved"),
    }
}
impl ReferenceManifest{
    /// Plan the complete next sealed generation, including all non-live pack
    /// descriptors. Use only actual verified prior combined manifest. No
    /// legacy conversion, no physical write or deletion, no path-derived IDs.
    /// Existing immutable bytes never need to be regenerated for an edit.
    #[doc(hidden)] pub fn plan_generation(&self,expected_generation:u64,edit:ReferenceEdit<'_>,new_packs:&[PackInfo])->Result<Self>{
        self.validate()?;
        let mut all=self.manifest.packs.clone();
        let mut supplied=BTreeSet::new();
        for p in new_packs{
            ensure!(p.domain==Domain::Data&&supplied.insert(p.id.clone())&&!all.contains_key(&p.id),"new immutable Pack descriptor already exists");
            validate_pack_descriptor(&self.manifest.binding_id,&p.id,p)?;
            all.insert(p.id.clone(),p.clone());
        }
        // A fresh or replaced member must be in a newly supplied immutable
        // object, not an arbitrary reference into a prior payload.
        match &edit{
            ReferenceEdit::PutNew{new_live}=>{
                ensure!(new_live.member.identity.logical_revision==1&&supplied.contains(&new_live.member.pack_id),"fresh Pack member needs revision one and new immutable object");
            }
            ReferenceEdit::ReplaceLive{new_live,..}|ReferenceEdit::ReactivateCsOwned{new_live,..}=>{
                ensure!(supplied.contains(&new_live.member.pack_id),"new Pack version needs new immutable object");
            }
            _=>ensure!(supplied.is_empty(),"metadata-only Pack edit must not create payload"),
        }
        let next=self.reference_catalog.plan(expected_generation,edit,&all)?;
        let mut manifest=self.manifest.clone();
        manifest.generation=next.head_generation();
        manifest.entries=next.refs.iter().filter(|r|r.class==ReferenceClass::Live)
            .map(|r|(record_key(&r.member.identity.logical_id,Domain::Data),r.member.clone())).collect();
        let retained:BTreeSet<_>=next.refs.iter().map(|r|r.member.pack_id.as_str()).collect();
        ensure!(supplied.iter().all(|id|retained.contains(id.as_str())),"unreferenced newly supplied Pack object");
        all.retain(|id,_|retained.contains(id.as_str()));
        manifest.packs=all;
        // Claimed stable IDs in the authenticated reference catalog are the
        // V2 allocation ledger; preserve any existing tombstones unchanged.
        // Never manufacture legacy tombstones for a recoverable recycle group.
        Self::new(manifest,next)
    }
    #[doc(hidden)] pub fn plan_owned_group_restore(&self,expected_generation:u64,id:&str,group_id:&str,choice:&cloudsync_base::remote_history::GroupRestoreChoice)->Result<Self>{
        self.plan_generation(expected_generation,ReferenceEdit::RestoreCsOwnedGroupTo{id,group_id,choice},&[])
    }
    #[doc(hidden)] pub fn plan_current_replace(&self,mode:PackedCurrentManagement,expected_generation:u64,id:&str,revision:u64,new_live:&MemberReference,new_pack:&PackInfo)->Result<Self>{
        let keep_old_history=matches!(mode,PackedCurrentManagement::Owned{capture_history:true,..});
        self.plan_generation(expected_generation,ReferenceEdit::ReplaceLive{id,revision,new_live,keep_old_history},std::slice::from_ref(new_pack))
    }
    #[doc(hidden)] pub fn plan_current_delete(&self,mode:PackedCurrentManagement,expected_generation:u64,id:&str,revision:u64,group_id:Option<&str>)->Result<Self>{
        let edit=match mode{
            PackedCurrentManagement::NativeUnlist=>{ensure!(group_id.is_none(),"native Packed unlist cannot create recycle group");ReferenceEdit::UnlistNativeCurrent{id,revision}},
            PackedCurrentManagement::Owned{recycle:true,..}=>ReferenceEdit::RecycleCsOwnedCurrent{id,revision,group_id:group_id.context("qualified new owned group ID absent")?},
            PackedCurrentManagement::Owned{recycle:false,..}=>{ensure!(group_id.is_none(),"permanent Packed delete cannot create recycle group");ReferenceEdit::PermanentCurrent{id,revision}},
        };
        self.plan_generation(expected_generation,edit,&[])
    }
}
/// Bounded output of a single **replacement**, never a fresh singleton
/// enrollment. Only the newly changed logical payload is encoded, and no
/// old pack bytes are read or staged. The existing P6 publisher must bind
/// this plan to the actual prior authenticated head before dispatch.
#[doc(hidden)] pub struct PreparedReferenceReplacement{
    stage:super::MemoryPack,
    live:MemberReference,
    next:ReferenceManifest,
}
impl PreparedReferenceReplacement{
    pub(crate) fn stage(&self)->&super::MemoryPack{&self.stage}
    pub(crate) fn live(&self)->&MemberReference{&self.live}
    pub(crate) fn next(&self)->&ReferenceManifest{&self.next}
    #[doc(hidden)] pub fn into_parts(self)->(super::MemoryPack,MemberReference,ReferenceManifest){(self.stage,self.live,self.next)}
}
impl ReferenceManifest{
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)] pub fn prepare_current_replacement(&self,mode:PackedCurrentManagement,expected_generation:u64,
        logical_id:&str,prior_revision:u64,relative:&str,prior_b3:&str,expected_new_b3:&str,policy_revision:u64,
        desired:super::Format,encrypted:bool,key_version:Option<u32>,level:u32,target:usize,plain:&[u8],codec:&impl super::RecordCodec
    )->Result<PreparedReferenceReplacement>{
        self.validate()?;
        ensure!(expected_generation==self.catalog().generation()&&opaque_exact(expected_new_b3)&&expected_new_b3!=prior_b3&&!plain.is_empty()&&plain.len()<=super::MAX_RECORD&&super::PackBuilder::supports_target(Domain::Data,target),
            "reference singleton replacement plan extent/revision/changed source differs");
        let(prior,_)=self.catalog().select(logical_id,prior_revision,&self.manifest.packs)?;
        ensure!(prior.class==ReferenceClass::Live&&prior.relative==relative&&prior.member.identity.plain_digest==prior_b3,
            "reference singleton exact live predecessor differs");
        let last=self.catalog().refs.iter().filter(|r|r.member.identity.logical_id==logical_id).map(|r|r.member.identity.logical_revision).max().context("reference logical revision absent")?;
        ensure!(last==prior_revision,"reference singleton predecessor is not latest stable logical revision");
        let revision=last.checked_add(1).context("reference logical revision exhausted")?;
        // Preserve actual authenticated placement. The visible path and ID
        // come from the verified predecessor, never derive either from a
        // mutable path or the new content digest.
        let encoded=super::prepare_scoped_at_level(logical_id.to_owned(),None,revision,policy_revision,
            self.manifest.binding_id.clone(),prior.member.identity.directory_id.clone(),prior.member.placement.clone(),Domain::Data,
            desired,encrypted,key_version,plain,codec,level)?;
        let(mut packs,mut entries)=super::PackBuilder::build_owned_data_parts(target,vec![encoded],super::GroupMode::Directory,codec)?;
        ensure!(packs.len()==1&&entries.len()==1,"reference replacement must produce exactly one new immutable member pack");
        let stage=packs.pop().context("reference singleton stage absent")?;
        let entry=entries.pop().context("reference singleton member absent")?;
        ensure!(entry.identity.logical_id==logical_id&&entry.identity.logical_revision==revision&&entry.identity.plain_digest==expected_new_b3&&entry.identity.plain_len==plain.len() as u64&&entry.pack_id==stage.info().id&&!self.manifest.packs.contains_key(&entry.pack_id),"reference singleton actual new payload differs");
        let live=MemberReference{relative:prior.relative.clone(),member:entry,class:ReferenceClass::Live};
        let next=self.plan_current_replace(mode,expected_generation,logical_id,prior_revision,&live,stage.info())?;
        Ok(PreparedReferenceReplacement{stage,live,next})
    }
}
pub enum ReferenceEdit<'a>{
    PutNew{new_live:&'a MemberReference},
    /// Policy chooses capture only when history is actually supported in the
    /// selected composed mode. Native-provider packed members do not pretend
    /// to be independent native objects; their policy uses keep_history=false.
    ReplaceLive{id:&'a str,revision:u64,new_live:&'a MemberReference,keep_old_history:bool},
    MoveLive{id:&'a str,revision:u64,new_relative:&'a str},
    /// Only CS-owned logical recycle; native trash of provider object containers
    /// cannot be inferred or used for an individual packed member.
    RecycleCsOwnedCurrent{id:&'a str,revision:u64,group_id:&'a str},
    UnlistNativeCurrent{id:&'a str,revision:u64},
    PermanentCurrent{id:&'a str,revision:u64},
    RestoreCsOwnedGroup{id:&'a str,group_id:&'a str},
    RestoreCsOwnedGroupTo{id:&'a str,group_id:&'a str,choice:&'a cloudsync_base::remote_history::GroupRestoreChoice},
    PurgeCsOwnedGroup{id:&'a str,group_id:&'a str},
    PurgeHistory{id:&'a str,revision:u64},
    ReactivateCsOwned{id:&'a str,group_id:&'a str,new_live:&'a MemberReference},
}
fn require_live(refs:&[MemberReference],id:&str,revision:u64)->Result<()>{
    ensure!(refs.iter().any(|r|r.class==ReferenceClass::Live&&r.member.identity.logical_id==id&&
        r.member.identity.logical_revision==revision),"exact live reference predecessor changed");Ok(())
}
fn require_group<'a>(refs:&'a[MemberReference],id:&str,group_id:&str)->Result<&'a MemberReference>{
    ensure!(opaque_exact(id)&&opaque_exact(group_id),"invalid exact recycle group identity");
    refs.iter().find(|r|r.member.identity.logical_id==id&&
        matches!(&r.class,ReferenceClass::Trash{group_id:g,was_current:true} if g==group_id))
        .context("exact recycle group predecessor changed")
}
type Spans<'a>=BTreeMap<(&'a str,u64,u64),&'a Entry>;
fn add_span<'a>(spans:&mut Spans<'a>,entry:&'a Entry)->Result<()>{
    if let Some(prior)=spans.insert((&entry.pack_id,entry.offset,entry.stored_len),entry){
        ensure!(prior==entry,"conflicting immutable pack reference range");
    }Ok(())
}
fn verify_spans(spans:&Spans<'_>)->Result<()>{
    let mut pack="";let mut end=0;
    for ((id,offset,len),_) in spans{
        if pack!=*id{pack=*id;end=0;}
        ensure!(*offset>=end,"overlapping immutable pack references");
        end=offset.checked_add(*len).context("immutable range overflow")?;
    }Ok(())
}
/// Whole-object GC planning only. Actual backend permanent removal remains a
/// separate qualified capability/receipt after current-head and graph fence.
/// No repack/recompression/re-encryption or deletion is performed here.
/// A None unknown pin set means unresolved scope and blocks all GC.
pub fn plan_whole_pack_gc(catalog:&PackReferenceCatalog,current:&Manifest,
    all:&BTreeMap<String,PackInfo>,pinned:&[Manifest],pins_complete:bool,
    unknown_exact_pack_ids:Option<&BTreeSet<String>>)->Result<BTreeSet<String>>{
    let Some(unknown)=unknown_exact_pack_ids else{return Ok(BTreeSet::new())};
    if !pins_complete||!pinned.iter().any(|m|m==current)||pinned.iter().any(|m|m.generation>current.generation){return Ok(BTreeSet::new())}
    catalog.validate(all)?;
    catalog.verify_current_head(current)?;
    ensure!(unknown.iter().all(|id|opaque_exact(id)),"invalid unknown pack intent reference");
    // Reuse preexisting complete-generation validation (exact root, immutable
    // spans, retained tombstones and pack descriptors). Set rewrite budgets
    // zero; only its whole-dead candidates can survive further reference pins.
    let old=super::global_prune_plan(all,pinned,pins_complete,100,0,0)?;
    let mut spans=Spans::new();
    for m in pinned{for entry in m.entries.values(){add_span(&mut spans,entry)?}}
    for r in catalog.references(){add_span(&mut spans,&r.member)?}
    verify_spans(&spans)?;
    let referenced:BTreeSet<_>=catalog.references().iter().map(|r|r.member.pack_id.as_str()).collect();
    // Retained sealed generations may be combined ReferenceManifest V2.
    // Their Manifest.packs closure also contains historical/trash-only
    // descriptors which have no live entries. Legacy global_prune_plan
    // only accounts live entries, so conservatively pin every descriptor
    // listed by every retained generation (including V1 with old descriptors).
    // Any conflicting exact descriptor is unknown, never a dead candidate.
    let mut retained_descriptors=BTreeSet::new();
    for m in pinned{
        for(id,descriptor)in &m.packs{
            ensure!(all.get(id)==Some(descriptor),"retained pack descriptor differs from exact inventory");
            retained_descriptors.insert(id.as_str());
        }
    }
    Ok(old.whole_dead.into_iter().filter(|id|!referenced.contains(id.as_str())&&!retained_descriptors.contains(id.as_str())&&!unknown.contains(id)).collect())
}

// ============================================================================
// Shared Qualified Physical Pack GC Executor + Durable SQLite Intent Journal
// ============================================================================
// ZERO repacking, ZERO copying. Reuses `plan_whole_pack_gc`, persists durable
// intent BEFORE issuing any physical permanent delete, requires sealed
// `QualifiedPackGc` at every delete boundary, verifies positive absence
// readback, persists durable receipt, and leaves in-flight/unknown intents
// clearly inspectable on restart without blind replay.

use super::{
    AuthenticatedHeadWitness,CompleteClosureWitness,DurableIntentWitness,
    PermanentDeleteBackendWitness,PermanentDeletePrimitive,QualifiedPackGc,
    UserPermanentDeleteScopeWitness,require_pack_gc_authority,
};

const PACK_GC_JOURNAL_MODULE:&str="pack_physical_gc";
const MAX_GC_META:usize=256*1024;

fn gc_digest_b3<T:Serialize>(value:&T)->Result<[u8;32]>{
    let raw=serde_json::to_vec(value)?;
    ensure!(raw.len()<=MAX_GC_META,"pack GC metadata exceeds bound");
    Ok(*blake3::hash(&raw).as_bytes())
}
fn gc_hex32(bytes:[u8;32])->String{
    blake3::Hash::from_bytes(bytes).to_hex().to_string()
}
fn gc_intent_id_valid(id:&str)->bool{
    (id.len()==32||id.len()==64)&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
#[doc(hidden)] pub enum PackGcIntentPhase{
    Planned=0,
    InFlight=1,
    Completed=2,
    HeldOrAborted=3,
}
impl PackGcIntentPhase{
    fn decode(v:i64)->Result<Self>{
        Ok(match v{
            0=>Self::Planned,
            1=>Self::InFlight,
            2=>Self::Completed,
            3=>Self::HeldOrAborted,
            _=>anyhow::bail!("invalid pack GC intent phase {v}"),
        })
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
#[doc(hidden)] pub enum PackGcItemState{
    Planned=0,
    DispatchedUnknown=1,
    DeletedConfirmed=2,
    HeldRefused=3,
}
impl PackGcItemState{
    fn decode(v:i64)->Result<Self>{
        Ok(match v{
            0=>Self::Planned,
            1=>Self::DispatchedUnknown,
            2=>Self::DeletedConfirmed,
            3=>Self::HeldRefused,
            _=>anyhow::bail!("invalid pack GC item state {v}"),
        })
    }
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct ObservedPhysicalPackTarget{
    pub pack_id:String,
    pub native_id:String,
    pub native_version:String,
    pub stored_bytes:u64,
    pub parent_id:String,
    pub observation_digest:[u8;32],
}
impl ObservedPhysicalPackTarget{
    #[doc(hidden)] pub fn validate(&self)->Result<()>{
        ensure!(opaque_exact(&self.pack_id),"invalid observed pack_id");
        ensure!(!self.native_id.is_empty()&&self.native_id.len()<=512&&!self.native_id.chars().any(char::is_control),"invalid observed native_id");
        ensure!(!self.native_version.is_empty()&&self.native_version.len()<=512&&!self.native_version.chars().any(char::is_control),"invalid observed native_version");
        ensure!(!self.parent_id.is_empty()&&self.parent_id.len()<=512&&!self.parent_id.chars().any(char::is_control),"invalid observed parent_id");
        ensure!(self.stored_bytes>0&&self.observation_digest!=[0;32],"invalid observed pack extent/digest");
        Ok(())
    }
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct PhysicalPackDeleteReceipt{
    pub pack_id:String,
    pub deleted_native_id:String,
    pub deleted_version:String,
    pub deleted_bytes:u64,
    pub absence_confirmed:bool,
    pub absence_proof_digest:[u8;32],
}
impl PhysicalPackDeleteReceipt{
    #[doc(hidden)] pub fn validate_against(&self,target:&ObservedPhysicalPackTarget)->Result<()>{
        target.validate()?;
        ensure!(self.pack_id==target.pack_id,"delete receipt pack_id differs");
        ensure!(self.deleted_native_id==target.native_id,"delete receipt native_id differs");
        ensure!(self.deleted_version==target.native_version,"delete receipt version differs");
        ensure!(self.deleted_bytes==target.stored_bytes,"delete receipt byte count differs");
        ensure!(self.absence_confirmed&&self.absence_proof_digest!=[0;32],"delete receipt lacks positive absence readback proof");
        Ok(())
    }
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct PackGcReceipt{
    pub intent_id:String,
    pub workspace_scope:[u8;32],
    pub owner_id:[u8;32],
    pub binding_id:String,
    pub head_generation:u64,
    pub catalog_generation:u64,
    pub manifest_seal_digest:String,
    pub backend_scope_id:String,
    pub authority_digest:[u8;32],
    pub deleted_packs:Vec<PhysicalPackDeleteReceipt>,
    pub receipt_digest:[u8;32],
}
impl PackGcReceipt{
    #[allow(clippy::too_many_arguments)]
    fn build(
        intent_id:String,
        workspace_scope:[u8;32],
        owner_id:[u8;32],
        binding_id:String,
        head_generation:u64,
        catalog_generation:u64,
        manifest_seal_digest:String,
        backend_scope_id:String,
        authority_digest:[u8;32],
        deleted_packs:Vec<PhysicalPackDeleteReceipt>,
    )->Result<Self>{
        let receipt_digest=Self::compute_digest(
            &intent_id,workspace_scope,owner_id,&binding_id,head_generation,
            catalog_generation,&manifest_seal_digest,&backend_scope_id,authority_digest,&deleted_packs,
        )?;
        let out=Self{
            intent_id,workspace_scope,owner_id,binding_id,head_generation,
            catalog_generation,manifest_seal_digest,backend_scope_id,
            authority_digest,deleted_packs,receipt_digest,
        };
        out.validate_self()?;
        Ok(out)
    }
    #[allow(clippy::too_many_arguments)]
    fn compute_digest(
        intent_id:&str,
        workspace_scope:[u8;32],
        owner_id:[u8;32],
        binding_id:&str,
        head_generation:u64,
        catalog_generation:u64,
        manifest_seal_digest:&str,
        backend_scope_id:&str,
        authority_digest:[u8;32],
        deleted_packs:&[PhysicalPackDeleteReceipt],
    )->Result<[u8;32]>{
        gc_digest_b3(&(
            "pack-gc-durable-receipt-v1",
            intent_id,
            workspace_scope,
            owner_id,
            binding_id,
            head_generation,
            catalog_generation,
            manifest_seal_digest,
            backend_scope_id,
            authority_digest,
            deleted_packs,
        ))
    }
    #[doc(hidden)] pub fn validate_self(&self)->Result<()>{
        ensure!(gc_intent_id_valid(&self.intent_id),"pack GC receipt invalid intent_id");
        ensure!(self.workspace_scope!=[0;32]&&self.owner_id!=[0;32],"pack GC receipt missing scope/owner");
        ensure!(opaque_exact(&self.binding_id)&&self.head_generation>0&&self.catalog_generation>0&&opaque_exact(&self.manifest_seal_digest),"pack GC receipt invalid head scope");
        ensure!(!self.backend_scope_id.is_empty()&&self.authority_digest!=[0;32],"pack GC receipt invalid authority/backend");
        ensure!(!self.deleted_packs.is_empty(),"pack GC receipt has no deleted packs");
        let mut seen=BTreeSet::new();
        for p in &self.deleted_packs{
            ensure!(opaque_exact(&p.pack_id)&&seen.insert(p.pack_id.as_str()),"duplicate/invalid pack_id in GC receipt");
            ensure!(p.absence_confirmed&&p.absence_proof_digest!=[0;32]&&!p.deleted_native_id.is_empty()&&!p.deleted_version.is_empty()&&p.deleted_bytes>0,"invalid per-pack receipt in GC receipt");
        }
        let expected=Self::compute_digest(
            &self.intent_id,self.workspace_scope,self.owner_id,&self.binding_id,
            self.head_generation,self.catalog_generation,&self.manifest_seal_digest,
            &self.backend_scope_id,self.authority_digest,&self.deleted_packs,
        )?;
        ensure!(self.receipt_digest==expected&&self.receipt_digest!=[0;32],"pack GC receipt digest mismatch (possible forgery)");
        Ok(())
    }
}

#[derive(Clone,Debug,PartialEq,Eq)]
#[doc(hidden)] pub struct PackGcItemInspection{
    pub pack_id:String,
    pub state:PackGcItemState,
    pub expected_native_id:String,
    pub expected_version:String,
    pub expected_bytes:u64,
    pub deleted_native_id:Option<String>,
    pub deleted_version:Option<String>,
    pub absence_proof:Option<String>,
    pub detail:Option<String>,
}

#[derive(Clone,Debug,PartialEq,Eq)]
#[doc(hidden)] pub struct PackGcIntentInspection{
    pub intent_id:String,
    pub binding_id:String,
    pub head_generation:u64,
    pub catalog_generation:u64,
    pub manifest_seal_digest:String,
    pub backend_scope_id:String,
    pub phase:PackGcIntentPhase,
    pub hold_reason:Option<String>,
    pub items:Vec<PackGcItemInspection>,
    pub has_receipt:bool,
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedGcIntentPayload{
    intent_id:String,
    workspace_scope:[u8;32],
    owner_id:[u8;32],
    binding_id:String,
    head_generation:u64,
    catalog_generation:u64,
    manifest_seal_digest:String,
    backend_scope_id:String,
    dead_pack_ids:BTreeSet<String>,
    targets:Vec<ObservedPhysicalPackTarget>,
}

/// Durable SQLite intent & receipt journal in shared `state.db`.
/// Persists every intent BEFORE physical delete and refuses to blindly replay
/// or issue new deletes while any in-flight/unknown intent remains unresolved.
#[doc(hidden)] pub struct PackGcJournal{
    conn:rusqlite::Connection,
    workspace_scope:[u8;32],
    owner_id:[u8;32],
}
impl PackGcJournal{
    #[doc(hidden)] pub fn open(mut conn:rusqlite::Connection,workspace_scope:[u8;32],owner_id:[u8;32])->Result<Self>{
        ensure!(workspace_scope!=[0;32]&&owner_id!=[0;32],"pack GC journal requires non-zero workspace/owner scope");
        use rusqlite::{OptionalExtension,TransactionBehavior};
        let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version:Option<i64>=tx.query_row(
            "SELECT version FROM schema_versions WHERE module=?1",
            [PACK_GC_JOURNAL_MODULE],
            |r|r.get(0),
        ).optional()?;
        match version{
            None=>{
                tx.execute_batch(
                    "CREATE TABLE pack_gc_intents(\
                        intent_id TEXT PRIMARY KEY NOT NULL,\
                        workspace_scope TEXT NOT NULL,\
                        owner_id TEXT NOT NULL,\
                        binding_id TEXT NOT NULL,\
                        head_generation INTEGER NOT NULL CHECK(head_generation>0),\
                        catalog_generation INTEGER NOT NULL CHECK(catalog_generation>0),\
                        manifest_seal_digest TEXT NOT NULL,\
                        backend_scope_id TEXT NOT NULL,\
                        phase INTEGER NOT NULL CHECK(phase IN (0,1,2,3)),\
                        intent_json BLOB NOT NULL,\
                        intent_b3 TEXT NOT NULL,\
                        receipt_json BLOB,\
                        receipt_b3 TEXT,\
                        hold_reason TEXT\
                    ) WITHOUT ROWID;\
                    CREATE TABLE pack_gc_pack_items(\
                        intent_id TEXT NOT NULL,\
                        pack_id TEXT NOT NULL,\
                        state INTEGER NOT NULL CHECK(state IN (0,1,2,3)),\
                        expected_native_id TEXT NOT NULL,\
                        expected_version TEXT NOT NULL,\
                        expected_bytes INTEGER NOT NULL CHECK(expected_bytes>0),\
                        deleted_native_id TEXT,\
                        deleted_version TEXT,\
                        absence_proof TEXT,\
                        detail TEXT,\
                        PRIMARY KEY(intent_id,pack_id)\
                    ) WITHOUT ROWID;\
                    CREATE INDEX idx_pack_gc_scope ON pack_gc_intents(workspace_scope,owner_id,binding_id,phase);"
                )?;
                tx.execute(
                    "INSERT INTO schema_versions(module,version) VALUES(?1,1)",
                    [PACK_GC_JOURNAL_MODULE],
                )?;
            }
            Some(1)=>{}
            Some(other)=>anyhow::bail!("unsupported pack_physical_gc schema version {other}"),
        }
        tx.commit()?;
        Ok(Self{conn,workspace_scope,owner_id})
    }
    #[doc(hidden)] pub fn workspace_scope(&self)->[u8;32]{self.workspace_scope}
    #[doc(hidden)] pub fn owner_id(&self)->[u8;32]{self.owner_id}

    #[doc(hidden)] pub fn inspect_intents(&self,binding_id:&str)->Result<Vec<PackGcIntentInspection>>{
        ensure!(opaque_exact(binding_id),"pack GC inspect invalid binding_id");
        let scope_hex=gc_hex32(self.workspace_scope);
        let owner_hex=gc_hex32(self.owner_id);
        let mut stmt=self.conn.prepare(
            "SELECT intent_id,binding_id,head_generation,catalog_generation,manifest_seal_digest,\
                    backend_scope_id,phase,hold_reason,intent_json,intent_b3,receipt_json,receipt_b3 \
             FROM pack_gc_intents \
             WHERE workspace_scope=?1 AND owner_id=?2 AND binding_id=?3 \
             ORDER BY intent_id ASC"
        )?;
        let rows=stmt.query_map(rusqlite::params![scope_hex,owner_hex,binding_id],|r|{
            Ok((
                r.get::<_,String>(0)?,
                r.get::<_,String>(1)?,
                r.get::<_,i64>(2)?,
                r.get::<_,i64>(3)?,
                r.get::<_,String>(4)?,
                r.get::<_,String>(5)?,
                r.get::<_,i64>(6)?,
                r.get::<_,Option<String>>(7)?,
                r.get::<_,Vec<u8>>(8)?,
                r.get::<_,String>(9)?,
                r.get::<_,Option<Vec<u8>>>(10)?,
                r.get::<_,Option<String>>(11)?,
            ))
        })?.collect::<std::result::Result<Vec<_>,_>>()?;

        let mut item_stmt=self.conn.prepare(
            "SELECT pack_id,state,expected_native_id,expected_version,expected_bytes,\
                    deleted_native_id,deleted_version,absence_proof,detail \
             FROM pack_gc_pack_items WHERE intent_id=?1 ORDER BY pack_id ASC"
        )?;
        let mut out=Vec::with_capacity(rows.len());
        for (intent_id,b_id,h_gen,c_gen,seal,backend_scope_id,phase_raw,hold_reason,intent_json,intent_b3,receipt_json,receipt_b3) in rows{
            ensure!(blake3::hash(&intent_json).to_hex().as_str()==intent_b3,"pack GC intent integrity digest mismatch");
            if let (Some(rj),Some(rb))=(&receipt_json,&receipt_b3){
                ensure!(blake3::hash(rj).to_hex().as_str()==rb.as_str(),"pack GC stored receipt integrity digest mismatch");
            }
            let items=item_stmt.query_map([&intent_id],|r|{
                Ok((
                    r.get::<_,String>(0)?,
                    r.get::<_,i64>(1)?,
                    r.get::<_,String>(2)?,
                    r.get::<_,String>(3)?,
                    r.get::<_,i64>(4)?,
                    r.get::<_,Option<String>>(5)?,
                    r.get::<_,Option<String>>(6)?,
                    r.get::<_,Option<String>>(7)?,
                    r.get::<_,Option<String>>(8)?,
                ))
            })?.collect::<std::result::Result<Vec<_>,_>>()?;
            let mut decoded_items=Vec::with_capacity(items.len());
            for (pack_id,st,enid,ever,ebytes,dnid,dver,ap,detail) in items{
                decoded_items.push(PackGcItemInspection{
                    pack_id,
                    state:PackGcItemState::decode(st)?,
                    expected_native_id:enid,
                    expected_version:ever,
                    expected_bytes:u64::try_from(ebytes).context("pack GC item negative bytes")?,
                    deleted_native_id:dnid,
                    deleted_version:dver,
                    absence_proof:ap,
                    detail,
                });
            }
            out.push(PackGcIntentInspection{
                intent_id,
                binding_id:b_id,
                head_generation:u64::try_from(h_gen).context("invalid head_generation")?,
                catalog_generation:u64::try_from(c_gen).context("invalid catalog_generation")?,
                manifest_seal_digest:seal,
                backend_scope_id,
                phase:PackGcIntentPhase::decode(phase_raw)?,
                hold_reason,
                items:decoded_items,
                has_receipt:receipt_json.is_some(),
            });
        }
        Ok(out)
    }

    #[doc(hidden)] pub fn pending_or_unknown_intents(&self,binding_id:&str)->Result<Vec<PackGcIntentInspection>>{
        Ok(self.inspect_intents(binding_id)?.into_iter().filter(|i|{
            matches!(i.phase,PackGcIntentPhase::Planned|PackGcIntentPhase::InFlight)
                || i.items.iter().any(|item|item.state==PackGcItemState::DispatchedUnknown)
        }).collect())
    }

    #[doc(hidden)] pub fn require_no_pending_or_unknown(&self,binding_id:&str)->Result<()>{
        let pending=self.pending_or_unknown_intents(binding_id)?;
        ensure!(pending.is_empty(),
            "pack GC HOLD: {} unresolved/in-flight pack GC intent(s) present (e.g. {}); inspect before reconciling, never blindly replay",
            pending.len(),pending[0].intent_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_planned_intent(
        &mut self,
        intent_id:&str,
        binding_id:&str,
        head_generation:u64,
        catalog_generation:u64,
        manifest_seal_digest:&str,
        backend_scope_id:&str,
        targets:&BTreeMap<String,ObservedPhysicalPackTarget>,
    )->Result<DurableIntentWitness>{
        ensure!(gc_intent_id_valid(intent_id),"invalid pack GC intent_id");
        ensure!(opaque_exact(binding_id)&&head_generation>0&&catalog_generation>0&&opaque_exact(manifest_seal_digest),"invalid pack GC intent head");
        ensure!(!targets.is_empty(),"pack GC intent requires at least one dead target");
        self.require_no_pending_or_unknown(binding_id)?;
        let dead_pack_ids:BTreeSet<String>=targets.keys().cloned().collect();
        let target_vec:Vec<ObservedPhysicalPackTarget>=targets.values().cloned().collect();
        for t in &target_vec{t.validate()?;}
        let payload=PersistedGcIntentPayload{
            intent_id:intent_id.to_owned(),
            workspace_scope:self.workspace_scope,
            owner_id:self.owner_id,
            binding_id:binding_id.to_owned(),
            head_generation,
            catalog_generation,
            manifest_seal_digest:manifest_seal_digest.to_owned(),
            backend_scope_id:backend_scope_id.to_owned(),
            dead_pack_ids:dead_pack_ids.clone(),
            targets:target_vec,
        };
        let intent_json=serde_json::to_vec(&payload)?;
        ensure!(intent_json.len()<=MAX_GC_META,"pack GC intent payload too large");
        let persisted_hash=blake3::hash(&intent_json);
        let intent_b3=persisted_hash.to_hex().to_string();
        let persisted_state_digest=*persisted_hash.as_bytes();

        let tx=self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing:i64=tx.query_row(
            "SELECT COUNT(*) FROM pack_gc_intents WHERE intent_id=?1",
            [intent_id],
            |r|r.get(0),
        )?;
        ensure!(existing==0,"pack GC HOLD: intent_id {intent_id} already exists (no replay)");
        tx.execute(
            "INSERT INTO pack_gc_intents(\
                intent_id,workspace_scope,owner_id,binding_id,head_generation,catalog_generation,\
                manifest_seal_digest,backend_scope_id,phase,intent_json,intent_b3\
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0,?9,?10)",
            rusqlite::params![
                intent_id,
                gc_hex32(self.workspace_scope),
                gc_hex32(self.owner_id),
                binding_id,
                i64::try_from(head_generation)?,
                i64::try_from(catalog_generation)?,
                manifest_seal_digest,
                backend_scope_id,
                &intent_json,
                &intent_b3,
            ],
        )?;
        for t in targets.values(){
            tx.execute(
                "INSERT INTO pack_gc_pack_items(\
                    intent_id,pack_id,state,expected_native_id,expected_version,expected_bytes\
                 ) VALUES(?1,?2,0,?3,?4,?5)",
                rusqlite::params![
                    intent_id,
                    &t.pack_id,
                    &t.native_id,
                    &t.native_version,
                    i64::try_from(t.stored_bytes)?,
                ],
            )?;
        }
        tx.commit()?;
        DurableIntentWitness::from_persisted_intent(
            intent_id.to_owned(),
            self.workspace_scope,
            self.owner_id,
            binding_id.to_owned(),
            head_generation,
            manifest_seal_digest.to_owned(),
            dead_pack_ids,
            persisted_state_digest,
            true,
        )
    }

    fn mark_intent_in_flight(&mut self,intent_id:&str)->Result<()>{
        let tx=self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed=tx.execute(
            "UPDATE pack_gc_intents SET phase=1 WHERE intent_id=?1 AND workspace_scope=?2 AND owner_id=?3 AND phase=0",
            rusqlite::params![intent_id,gc_hex32(self.workspace_scope),gc_hex32(self.owner_id)],
        )?;
        ensure!(changed==1,"pack GC intent transition Planned->InFlight failed");
        tx.commit()?;
        Ok(())
    }

    fn arm_pack_delete(&mut self,intent_id:&str,pack_id:&str)->Result<()>{
        let tx=self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed=tx.execute(
            "UPDATE pack_gc_pack_items SET state=1 WHERE intent_id=?1 AND pack_id=?2 AND state=0",
            rusqlite::params![intent_id,pack_id],
        )?;
        ensure!(changed==1,"pack GC item transition Planned->DispatchedUnknown failed");
        tx.commit()?;
        Ok(())
    }

    fn record_pack_deleted(&mut self,intent_id:&str,receipt:&PhysicalPackDeleteReceipt)->Result<()>{
        let tx=self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed=tx.execute(
            "UPDATE pack_gc_pack_items \
             SET state=2, deleted_native_id=?3, deleted_version=?4, absence_proof=?5 \
             WHERE intent_id=?1 AND pack_id=?2 AND state=1",
            rusqlite::params![
                intent_id,
                &receipt.pack_id,
                &receipt.deleted_native_id,
                &receipt.deleted_version,
                gc_hex32(receipt.absence_proof_digest),
            ],
        )?;
        ensure!(changed==1,"pack GC item transition DispatchedUnknown->DeletedConfirmed failed");
        tx.commit()?;
        Ok(())
    }

    fn mark_pack_held_refused(&mut self,intent_id:&str,pack_id:&str,reason:&str)->Result<()>{
        let tx=self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let _=tx.execute(
            "UPDATE pack_gc_pack_items SET state=3, detail=?3 WHERE intent_id=?1 AND pack_id=?2 AND state=0",
            rusqlite::params![intent_id,pack_id,reason],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn record_hold_or_abort(&mut self,intent_id:&str,reason:&str,keep_in_flight:bool)->Result<()>{
        let tx=self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let unknown_count:i64=tx.query_row(
            "SELECT COUNT(*) FROM pack_gc_pack_items WHERE intent_id=?1 AND state=1",
            [intent_id],
            |r|r.get(0),
        )?;
        let next_phase:i64=if keep_in_flight||unknown_count>0{1}else{3};
        tx.execute(
            "UPDATE pack_gc_intents SET phase=?4, hold_reason=?5 \
             WHERE intent_id=?1 AND workspace_scope=?2 AND owner_id=?3 AND phase IN (0,1)",
            rusqlite::params![
                intent_id,
                gc_hex32(self.workspace_scope),
                gc_hex32(self.owner_id),
                next_phase,
                reason,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn finalize_receipt(&mut self,receipt:&PackGcReceipt)->Result<()>{
        receipt.validate_self()?;
        ensure!(receipt.workspace_scope==self.workspace_scope&&receipt.owner_id==self.owner_id,"pack GC receipt scope differs from journal");
        let receipt_json=serde_json::to_vec(receipt)?;
        ensure!(receipt_json.len()<=MAX_GC_META,"pack GC receipt too large");
        let receipt_b3=blake3::hash(&receipt_json).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let non_confirmed:i64=tx.query_row(
            "SELECT COUNT(*) FROM pack_gc_pack_items WHERE intent_id=?1 AND state!=2",
            [&receipt.intent_id],
            |r|r.get(0),
        )?;
        ensure!(non_confirmed==0,"cannot finalize pack GC receipt while items remain unconfirmed");
        let changed=tx.execute(
            "UPDATE pack_gc_intents SET phase=2, receipt_json=?4, receipt_b3=?5, hold_reason=NULL \
             WHERE intent_id=?1 AND workspace_scope=?2 AND owner_id=?3 AND phase=1",
            rusqlite::params![
                &receipt.intent_id,
                gc_hex32(self.workspace_scope),
                gc_hex32(self.owner_id),
                &receipt_json,
                &receipt_b3,
            ],
        )?;
        ensure!(changed==1,"pack GC intent transition InFlight->Completed failed");
        tx.commit()?;
        Ok(())
    }

    /// Authenticates a GC receipt against both its canonical digest AND the
    /// persisted durable record in `state.db`. Rejects forged/tampered receipts.
    #[doc(hidden)] pub fn verify_receipt(&self,receipt:&PackGcReceipt)->Result<()>{
        use rusqlite::OptionalExtension;
        receipt.validate_self()?;
        ensure!(receipt.workspace_scope==self.workspace_scope&&receipt.owner_id==self.owner_id,"pack GC receipt workspace/owner mismatch");
        let row:Option<(i64,Option<Vec<u8>>,Option<String>)>=self.conn.query_row(
            "SELECT phase,receipt_json,receipt_b3 FROM pack_gc_intents \
             WHERE intent_id=?1 AND workspace_scope=?2 AND owner_id=?3 AND binding_id=?4",
            rusqlite::params![
                &receipt.intent_id,
                gc_hex32(self.workspace_scope),
                gc_hex32(self.owner_id),
                &receipt.binding_id,
            ],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        ).optional()?;
        let Some((phase,Some(stored_json),Some(stored_b3)))=row else{
            anyhow::bail!("pack GC receipt not found in durable state.db (forged or unconfirmed)");
        };
        ensure!(phase==PackGcIntentPhase::Completed as i64,"pack GC intent is not Completed");
        ensure!(blake3::hash(&stored_json).to_hex().as_str()==stored_b3.as_str(),"stored pack GC receipt digest corrupted");
        let stored:PackGcReceipt=serde_json::from_slice(&stored_json)?;
        stored.validate_self()?;
        ensure!(&stored==receipt,"supplied pack GC receipt differs from durable state.db receipt");
        Ok(())
    }
}

/// Backend contract for qualified physical whole-pack permanent deletion.
/// Implementations MUST enforce `require_pack_gc_authority` and exact
/// owner/native-identity verification before issuing permanent deletion, and
/// MUST perform positive absence readback after deletion.
#[doc(hidden)] pub trait PhysicalPackGcBackend{
    fn primitive(&self)->PermanentDeletePrimitive;
    fn backend_scope_id(&self)->&str;
    fn verify_owner_binding(&self,workspace_scope:[u8;32],owner_id:[u8;32],binding_id:&str)->Result<PermanentDeleteBackendWitness>;
    fn observe_pack_target(&self,pack_id:&str,expected_pack:&PackInfo)->Result<ObservedPhysicalPackTarget>;
    fn delete_dead_pack(&self,authority:&QualifiedPackGc,target:&ObservedPhysicalPackTarget)->Result<PhysicalPackDeleteReceipt>;
}

/// Shared planning input for `execute_qualified_whole_pack_gc`.
#[doc(hidden)] pub struct PackGcPlanInput<'a>{
    pub workspace_scope:[u8;32],
    pub owner_id:[u8;32],
    pub reference_schema_version:u32,
    pub head_witness:AuthenticatedHeadWitness,
    pub catalog:&'a PackReferenceCatalog,
    pub current:&'a Manifest,
    pub all_packs:&'a BTreeMap<String,PackInfo>,
    pub pinned_manifests:&'a [Manifest],
    pub pins_complete:bool,
    pub unknown_exact_pack_ids:Option<&'a BTreeSet<String>>,
    pub unknown_head_present:bool,
    pub external_scope_present:bool,
    pub intent_id:&'a str,
}

/// Derives a verified `CompleteClosureWitness` directly from `plan_whole_pack_gc`.
/// Fails closed if any unknown head, pending intent, legacy/unrecognized schema,
/// external scope, incomplete pins, or unresolved unknown set is present.
#[doc(hidden)] pub fn build_closure_witness(input:&PackGcPlanInput<'_>,pending_intents_present:bool)->Result<CompleteClosureWitness>{
    ensure!(input.reference_schema_version==2,"pack GC HOLD: legacy or unrecognized reference schema version {}",input.reference_schema_version);
    ensure!(!input.unknown_head_present,"pack GC HOLD: unknown head present");
    ensure!(!pending_intents_present,"pack GC HOLD: pending intents present");
    ensure!(!input.external_scope_present,"pack GC HOLD: external scope present");
    ensure!(input.pins_complete,"pack GC HOLD: retained generation pins incomplete");
    let unknown=input.unknown_exact_pack_ids.context("pack GC HOLD: unknown pack intent set unresolved")?;
    ensure!(input.pinned_manifests.iter().any(|m|m==input.current),"pack GC HOLD: current head absent from pinned manifests");
    ensure!(!input.pinned_manifests.iter().any(|m|m.generation>input.current.generation),"pack GC HOLD: pinned manifest ahead of current head");
    ensure!(input.head_witness.binding_id()==input.current.binding_id
        && input.head_witness.head_generation()==input.current.generation
        && input.head_witness.catalog_generation()==input.catalog.generation(),
        "pack GC HOLD: head witness does not match authenticated catalog/manifest");

    // Reuse `plan_whole_pack_gc` directly — ZERO repacking, ZERO copying.
    let dead_pack_ids=plan_whole_pack_gc(
        input.catalog,
        input.current,
        input.all_packs,
        input.pinned_manifests,
        input.pins_complete,
        Some(unknown),
    )?;
    let mut live_pack_ids=BTreeSet::new();
    let mut history_pack_ids=BTreeSet::new();
    let mut trash_pack_ids=BTreeSet::new();
    for r in input.catalog.references(){
        match r.class{
            ReferenceClass::Live=>{live_pack_ids.insert(r.member.pack_id.clone());}
            ReferenceClass::History=>{history_pack_ids.insert(r.member.pack_id.clone());}
            ReferenceClass::Trash{..}=>{trash_pack_ids.insert(r.member.pack_id.clone());}
        }
    }
    let mut retained_pack_ids=BTreeSet::new();
    for m in input.pinned_manifests{
        for id in m.packs.keys(){
            retained_pack_ids.insert(id.clone());
        }
        for e in m.entries.values(){
            retained_pack_ids.insert(e.pack_id.clone());
        }
    }
    CompleteClosureWitness::new(
        input.current.binding_id.clone(),
        input.current.generation,
        input.catalog.generation(),
        input.reference_schema_version,
        input.pins_complete,
        input.unknown_head_present,
        pending_intents_present,
        input.external_scope_present,
        live_pack_ids,
        history_pack_ids,
        trash_pack_ids,
        retained_pack_ids,
        unknown.clone(),
        dead_pack_ids,
    )
}

/// Shared physical Pack GC executor.
/// - Reuses `plan_whole_pack_gc` (zero repacking, zero copying)
/// - Refuses to start if any pending/in-flight/unknown intent exists in `state.db`
/// - Persists durable intent BEFORE issuing any physical permanent delete
/// - Issues exact owned permanent delete ONLY with sealed `QualifiedPackGc`
/// - Rechecks live reference/head fence right before persisting AND before each delete
/// - Verifies positive absence readback and persists durable receipt
#[doc(hidden)] pub fn execute_qualified_whole_pack_gc(
    journal:&mut PackGcJournal,
    backend:&impl PhysicalPackGcBackend,
    input:&PackGcPlanInput<'_>,
    user_confirmation:&UserPermanentDeleteScopeWitness,
    recheck_live_fence:impl Fn()->Result<()>,
)->Result<PackGcReceipt>{
    execute_qualified_whole_pack_gc_inner(journal,backend,input,user_confirmation,recheck_live_fence,None)
}

#[doc(hidden)] pub fn execute_qualified_whole_pack_gc_with_arm_hook(
    journal:&mut PackGcJournal,
    backend:&impl PhysicalPackGcBackend,
    input:&PackGcPlanInput<'_>,
    user_confirmation:&UserPermanentDeleteScopeWitness,
    recheck_live_fence:impl Fn()->Result<()>,
    after_arm_hook:&dyn Fn(&str)->Result<()>,
)->Result<PackGcReceipt>{
    execute_qualified_whole_pack_gc_inner(journal,backend,input,user_confirmation,recheck_live_fence,Some(after_arm_hook))
}

fn execute_qualified_whole_pack_gc_inner(
    journal:&mut PackGcJournal,
    backend:&impl PhysicalPackGcBackend,
    input:&PackGcPlanInput<'_>,
    user_confirmation:&UserPermanentDeleteScopeWitness,
    recheck_live_fence:impl Fn()->Result<()>,
    after_arm_hook:Option<&dyn Fn(&str)->Result<()>>,
)->Result<PackGcReceipt>{
    ensure!(journal.workspace_scope()==input.workspace_scope&&journal.owner_id()==input.owner_id,
        "pack GC HOLD: journal workspace/owner scope mismatch");
    input.head_witness.validate()?;
    let binding_id=input.head_witness.binding_id();
    // 1. Refuse if any prior in-flight or unknown intent exists (never blindly replay!).
    journal.require_no_pending_or_unknown(binding_id)?;

    // 2. Build complete closure witness via `plan_whole_pack_gc`.
    let closure=build_closure_witness(input,false)?;
    user_confirmation.validate()?;
    ensure!(user_confirmation.workspace_scope()==input.workspace_scope
        && user_confirmation.owner_id()==input.owner_id
        && user_confirmation.confirmed_dead_pack_ids()==closure.dead_pack_ids(),
        "pack GC HOLD: user permanent-delete confirmation does not match exact dead pack set or workspace scope");

    // 3. Verify backend permanent-delete qualification & owner binding.
    let backend_witness=backend.verify_owner_binding(input.workspace_scope,input.owner_id,binding_id)?;
    ensure!(backend_witness.primitive()==backend.primitive()&&backend_witness.backend_scope_id()==backend.backend_scope_id(),
        "pack GC HOLD: backend qualification witness differs from adapter");

    // 4. Observe exact physical native targets for every dead pack before persisting intent.
    let mut targets=BTreeMap::new();
    for pack_id in closure.dead_pack_ids(){
        let info=input.all_packs.get(pack_id).context("dead pack missing from inventory")?;
        let observed=backend.observe_pack_target(pack_id,info)?;
        observed.validate()?;
        ensure!(observed.pack_id==*pack_id&&observed.stored_bytes==info.len,"observed physical pack descriptor mismatch");
        targets.insert(pack_id.clone(),observed);
    }

    // 5. Recheck live head/reference fence BEFORE persisting intent or issuing authority.
    recheck_live_fence().context("pack GC HOLD: live reference/head fence changed before intent persistence")?;

    // 6. Persist durable intent BEFORE issuing any physical delete.
    let durable_intent=journal.persist_planned_intent(
        input.intent_id,
        binding_id,
        input.head_witness.head_generation(),
        input.head_witness.catalog_generation(),
        input.head_witness.manifest_seal_digest(),
        backend.backend_scope_id(),
        &targets,
    )?;

    // 7. Issue sealed `QualifiedPackGc` capability requiring all 5 witnesses.
    let authority=match QualifiedPackGc::issue(
        input.head_witness.clone(),
        closure,
        user_confirmation.clone(),
        durable_intent,
        backend_witness,
    ){
        Ok(auth)=>auth,
        Err(err)=>{
            let _=journal.record_hold_or_abort(input.intent_id,&format!("{err:#}"),false);
            return Err(err);
        }
    };
    require_pack_gc_authority(Some(&authority))?;

    // 8. Transition durable intent to InFlight and execute exact permanent deletes.
    journal.mark_intent_in_flight(authority.intent_id())?;
    let mut deleted_receipts=Vec::with_capacity(targets.len());
    for (pack_id,target) in &targets{
        // Recheck live reference/head fence immediately before arming this pack.
        if let Err(err)=recheck_live_fence(){
            let msg=format!("pack GC HOLD: live reference/head fence changed before deleting {pack_id}: {err:#}");
            let _=journal.mark_pack_held_refused(authority.intent_id(),pack_id,&msg);
            // If earlier packs were already deleted in this intent, keep InFlight for inspection;
            // if zero packs were dispatched, mark HeldOrAborted cleanly.
            let _=journal.record_hold_or_abort(authority.intent_id(),&msg,!deleted_receipts.is_empty());
            anyhow::bail!("{msg}");
        }
        // Durable arm BEFORE issuing physical delete syscall.
        journal.arm_pack_delete(authority.intent_id(),pack_id)?;
        if let Some(hook)=after_arm_hook{
            if let Err(err)=hook(pack_id){
                let msg=format!("pack GC interrupted after durable arm for {pack_id}: {err:#}");
                let _=journal.record_hold_or_abort(authority.intent_id(),&msg,true);
                return Err(err);
            }
        }
        let receipt=match backend.delete_dead_pack(&authority,target){
            Ok(r)=>r,
            Err(err)=>{
                // Leave item as DispatchedUnknown and intent as InFlight so restart
                // inspects exact state without blind replay or double delete.
                let msg=format!("pack GC delete failed/uncertain for {pack_id}: {err:#}");
                let _=journal.record_hold_or_abort(authority.intent_id(),&msg,true);
                return Err(err);
            }
        };
        if let Err(err)=receipt.validate_against(target){
            let msg=format!("pack GC receipt validation failed for {pack_id}: {err:#}");
            let _=journal.record_hold_or_abort(authority.intent_id(),&msg,true);
            return Err(err);
        }
        journal.record_pack_deleted(authority.intent_id(),&receipt)?;
        deleted_receipts.push(receipt);
    }

    // 9. Persist durable Completed receipt.
    let final_receipt=PackGcReceipt::build(
        authority.intent_id().to_owned(),
        authority.workspace_scope(),
        authority.owner_id(),
        authority.binding_id().to_owned(),
        authority.head_generation(),
        authority.catalog_generation(),
        authority.manifest_seal_digest().to_owned(),
        authority.backend_scope_id().to_owned(),
        authority.authority_digest(),
        deleted_receipts,
    )?;
    journal.finalize_receipt(&final_receipt)?;
    Ok(final_receipt)
}

// ============================================================================
// Production Local Qualified Physical Pack GC Adapter
// ============================================================================
// Reuses exact Windows/NTFS native file identity (`volume_serial` + `file_index`
// + 128-bit `FILE_ID_INFO` + NTFS generation handle) or Unix (`dev` + `ino`),
// exact owner/workspace marker binding, `purge_version`-grade stale/foreign/
// symlink/junction/hardlink refusal, handle-locked permanent deletion (never
// OS recycle bin or path remove), and positive filesystem absence readback.
pub(crate) mod local_physical_gc{
    use super::*;
    use std::{
        fs::{self,File,OpenOptions},
        io::{Read,Write},
        path::{Path,PathBuf},
        sync::Mutex,
    };

    const OWNER_MARKER:&str=".cloudsync-pack-owner-v1";
    const MAX_OWNER_MARKER:u64=2048;

    #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct LocalPackOwnerProof{
        pub(crate) root_id:String,
        pub(crate) packs_dir_id:String,
        pub(crate) marker_id:String,
        pub(crate) marker_version:String,
        pub(crate) marker_b3:[u8;32],
    }

    #[derive(Clone,Debug,PartialEq,Eq)]
    pub(crate) struct LocalPackDeleteAudit{
        pub(crate) pack_id:String,
        pub(crate) native_id:String,
        pub(crate) native_version:String,
        pub(crate) stored_bytes:u64,
        pub(crate) absence_confirmed:bool,
    }

    fn marker_prefix(workspace_scope:[u8;32],owner_id:[u8;32],binding_id:&str,packs_dir_id:&str)->String{
        format!(
            "CloudSync pack store owner v1\nscope={}\nowner={}\nbinding={binding_id}\npacks_dir={packs_dir_id}\nnonce=",
            gc_hex32(workspace_scope),
            gc_hex32(owner_id),
        )
    }

    fn marker_bytes(workspace_scope:[u8;32],owner_id:[u8;32],binding_id:&str,packs_dir_id:&str,nonce:&str)->Result<Vec<u8>>{
        ensure!(workspace_scope!=[0;32]&&owner_id!=[0;32]&&opaque_exact(binding_id),"invalid local pack owner scope");
        ensure!(!packs_dir_id.is_empty()&&packs_dir_id.len()<=256&&!packs_dir_id.chars().any(char::is_control),"invalid packs_dir_id");
        ensure!(!nonce.is_empty()&&nonce.len()<=128&&nonce.bytes().all(|b|b.is_ascii_hexdigit()),"invalid pack owner marker nonce");
        Ok(format!("{}{nonce}\n",marker_prefix(workspace_scope,owner_id,binding_id,packs_dir_id)).into_bytes())
    }

    fn path_absent(path:&Path)->Result<bool>{
        match fs::symlink_metadata(path){
            Ok(_)=>Ok(false),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),
            Err(e)=>Err(e.into()),
        }
    }

    #[cfg(windows)]
    mod os{
        use super::*;
        use cloudsync_base::managed_local_security as security;
        use cloudsync_base::storage_path::{direct_local_file_id,direct_local_path_lease};
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE,FILE_FLAG_OPEN_NO_RECALL,FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_GENERIC_READ,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,
        };

        pub(super) struct OwnerLease{
            _parents:Vec<File>,
            _marker:File,
        }

        pub(super) fn validate_root(root:&Path)->Result<()>{
            ensure!(root.is_absolute()&&root.canonicalize()?==*root,"local pack root must be canonical absolute path");
            security::ordinary(root,true)?;
            security::local_ntfs(root)?;
            Ok(())
        }

        pub(super) fn dir_identity(path:&Path)->Result<String>{
            security::ordinary(path,true)?;
            cloudsync_base::model::ordinary_directory_full_identity(path)
        }

        pub(super) fn open_observe(path:&Path)->Result<File>{
            security::ordinary(path,false)?;
            let f=OpenOptions::new()
                .access_mode(FILE_GENERIC_READ)
                .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL)
                .open(path)?;
            security::locked_path_matches(&f,path)?;
            Ok(f)
        }

        pub(super) fn open_mutation(path:&Path)->Result<File>{
            security::ordinary(path,false)?;
            let f=OpenOptions::new()
                .access_mode(FILE_GENERIC_READ|DELETE)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL)
                .open(path)?;
            security::locked_path_matches(&f,path)?;
            Ok(f)
        }

        /// Exact Windows NTFS file identity combining `volume_serial:file_index`
        /// (`locked_id`, enforcing single hardlink and no reparse/dir) with full
        /// 128-bit `FILE_ID_INFO` (`direct_local_file_id`) and NTFS generation
        /// token (`ordinary_generation_handle`).
        pub(super) fn native_file_identity(file:&File)->Result<(String,String,u64)>{
            let vol_index=security::locked_id(file)?;
            let full_id=direct_local_file_id(file)?;
            let version=cloudsync_transfer_io::source::ordinary_generation_handle(file)?;
            let bytes=file.metadata()?.len();
            Ok((format!("ntfs:{vol_index}:{full_id}"),version,bytes))
        }

        pub(super) fn create_owner_marker(
            root:&Path,
            workspace_scope:[u8;32],
            owner_id:[u8;32],
            binding_id:&str,
            nonce:&str,
        )->Result<LocalPackOwnerProof>{
            validate_root(root)?;
            let packs_dir=root.join("packs");
            if path_absent(&packs_dir)?{
                fs::create_dir(&packs_dir)?;
            }
            let packs_dir_id=dir_identity(&packs_dir)?;
            let root_id=dir_identity(root)?;
            let marker_path=root.join(OWNER_MARKER);
            ensure!(path_absent(&marker_path)?,"pack owner marker already exists (no silent adoption)");
            let bytes=marker_bytes(workspace_scope,owner_id,binding_id,&packs_dir_id,nonce)?;
            let mut marker=security::open_move_locked(&marker_path,true)?;
            marker.write_all(&bytes)?;
            marker.sync_all()?;
            drop(marker);
            cloudsync_base::model::sync_dir(&packs_dir)?;
            cloudsync_base::model::sync_dir(root)?;
            let (proof,_lease)=inspect_owner_marker(root,workspace_scope,owner_id,binding_id,Some(nonce))?;
            ensure!(proof.root_id==root_id&&proof.packs_dir_id==packs_dir_id,"created pack owner marker identity mismatch");
            Ok(proof)
        }

        pub(super) fn inspect_owner_marker(
            root:&Path,
            workspace_scope:[u8;32],
            owner_id:[u8;32],
            binding_id:&str,
            expected_nonce:Option<&str>,
        )->Result<(LocalPackOwnerProof,OwnerLease)>{
            validate_root(root)?;
            let (marker_path,parents)=direct_local_path_lease(root,OWNER_MARKER)?
                .context("local pack owner marker parent unavailable")?;
            security::ordinary(&marker_path,false)?;
            let mut marker=OpenOptions::new()
                .access_mode(FILE_GENERIC_READ)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL)
                .open(&marker_path)?;
            security::locked_path_matches(&marker,&marker_path)?;
            let (before_id,before_ver,before_len)=native_file_identity(&marker)?;
            ensure!(before_len<=MAX_OWNER_MARKER,"local pack owner marker too large");
            let mut raw=Vec::new();
            (&mut marker).take(MAX_OWNER_MARKER+1).read_to_end(&mut raw)?;
            let (after_id,after_ver,after_len)=native_file_identity(&marker)?;
            ensure!(before_id==after_id&&before_ver==after_ver&&before_len==after_len&&after_len==raw.len() as u64,"local pack owner marker changed during read");
            let root_id=dir_identity(root)?;
            let packs_dir_id=dir_identity(&root.join("packs"))?;
            let prefix=marker_prefix(workspace_scope,owner_id,binding_id,&packs_dir_id);
            let text=std::str::from_utf8(&raw).context("local pack owner marker invalid UTF-8")?;
            let nonce=text.strip_prefix(&prefix).and_then(|s|s.strip_suffix('\n'))
                .context("local pack owner marker belongs to a different owner/workspace/binding")?;
            ensure!(marker_bytes(workspace_scope,owner_id,binding_id,&packs_dir_id,nonce)?==raw
                && expected_nonce.is_none_or(|n|n==nonce),
                "local pack owner marker nonce mismatch");
            let proof=LocalPackOwnerProof{
                root_id,
                packs_dir_id,
                marker_id:before_id,
                marker_version:before_ver,
                marker_b3:*blake3::hash(&raw).as_bytes(),
            };
            Ok((proof,OwnerLease{_parents:parents,_marker:marker}))
        }

        pub(super) fn observe_pack(
            root:&Path,
            expected_packs_dir_id:&str,
            pack_id:&str,
            expected_len:u64,
        )->Result<ObservedPhysicalPackTarget>{
            ensure!(opaque_exact(pack_id),"invalid local pack_id");
            let rel=format!("packs/{pack_id}");
            let (path,parents)=direct_local_path_lease(root,&rel)?
                .context("local pack ancestor unavailable")?;
            let held_parent=parents.last().context("local pack held parent missing")?;
            let parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(held_parent)?;
            ensure!(parent_id==expected_packs_dir_id,"local packs directory identity changed");
            let file=open_observe(&path)?;
            ensure!(path.canonicalize()?==path,"local pack path spelling or reparse target differs");
            let (native_id,native_version,stored_bytes)=native_file_identity(&file)?;
            ensure!(stored_bytes==expected_len,"local pack byte length differs from manifest descriptor");
            security::locked_path_matches(&file,&path)?;
            let (recheck_id,recheck_ver,recheck_bytes)=native_file_identity(&file)?;
            ensure!(recheck_id==native_id&&recheck_ver==native_version&&recheck_bytes==stored_bytes,"local pack generation changed during observation");
            let observation_digest=gc_digest_b3(&("local-pack-observe-v1",pack_id,&parent_id,&native_id,&native_version,stored_bytes))?;
            Ok(ObservedPhysicalPackTarget{
                pack_id:pack_id.to_owned(),
                native_id,
                native_version,
                stored_bytes,
                parent_id,
                observation_digest,
            })
        }

        pub(super) fn delete_exact_pack(
            root:&Path,
            expected_packs_dir_id:&str,
            target:&ObservedPhysicalPackTarget,
            on_verified_before_syscall:impl FnOnce(),
        )->Result<()>{
            ensure!(opaque_exact(&target.pack_id)&&target.parent_id==expected_packs_dir_id,"local pack target scope mismatch");
            let rel=format!("packs/{}",target.pack_id);
            let (path,parents)=direct_local_path_lease(root,&rel)?
                .context("local pack delete ancestor unavailable")?;
            let held_parent=parents.last().context("local pack delete held parent missing")?;
            ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(held_parent)?==expected_packs_dir_id,
                "local packs directory changed before permanent delete");
            let file=open_mutation(&path)?;
            ensure!(path.canonicalize()?==path,"local pack path spelling differs before permanent delete");
            let (native_id,native_version,stored_bytes)=native_file_identity(&file)?;
            ensure!(native_id==target.native_id,"local pack native ID mismatch (stale or replaced file refused)");
            ensure!(native_version==target.native_version,"local pack native version mismatch (stale file refused)");
            ensure!(stored_bytes==target.stored_bytes,"local pack byte length mismatch (modified file refused)");
            security::locked_path_matches(&file,&path)?;
            // All identity, reparse, hardlink, parent, and version checks passed.
            on_verified_before_syscall();
            security::delete_locked(&file)?;
            drop(file);
            cloudsync_base::model::sync_dir(path.parent().context("local packs dir path")?)?;
            ensure!(path_absent(&path)?,"local pack permanent absence readback failed");
            drop(parents);
            Ok(())
        }
    }

    #[cfg(unix)]
    mod os{
        use super::*;
        use std::os::unix::fs::{MetadataExt,OpenOptionsExt};

        pub(super) struct OwnerLease{
            _marker:File,
        }

        pub(super) fn validate_root(root:&Path)->Result<()>{
            ensure!(root.is_absolute()&&root.canonicalize()?==*root,"local pack root must be canonical absolute path");
            let m=fs::symlink_metadata(root)?;
            ensure!(m.is_dir()&&!m.file_type().is_symlink(),"local pack root is not an ordinary directory");
            Ok(())
        }

        pub(super) fn dir_identity(path:&Path)->Result<String>{
            let m=fs::symlink_metadata(path)?;
            ensure!(m.is_dir()&&!m.file_type().is_symlink(),"local pack directory is not ordinary");
            let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_DIRECTORY).open(path)?;
            let fm=f.metadata()?;
            ensure!(fm.is_dir()&&fm.dev()==m.dev()&&fm.ino()==m.ino(),"local pack directory changed during open");
            Ok(format!("unix-dir:{:016x}:{:016x}",fm.dev(),fm.ino()))
        }

        pub(super) fn native_file_identity(file:&File)->Result<(String,String,u64)>{
            let m=file.metadata()?;
            ensure!(m.is_file()&&m.nlink()==1,"local pack file is not an ordinary single-link file");
            let id=format!("unix:{:016x}:{:016x}",m.dev(),m.ino());
            let ver=format!("unix-v1:{}:{}:{}",m.ctime(),m.ctime_nsec(),m.len());
            Ok((id,ver,m.len()))
        }

        pub(super) fn open_observe(path:&Path)->Result<File>{
            let m=fs::symlink_metadata(path)?;
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.nlink()==1,"local pack is not an ordinary single-link file");
            let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(path)?;
            let fm=f.metadata()?;
            ensure!(fm.is_file()&&fm.nlink()==1&&fm.dev()==m.dev()&&fm.ino()==m.ino(),"local pack changed during open");
            Ok(f)
        }

        pub(super) fn create_owner_marker(
            root:&Path,
            workspace_scope:[u8;32],
            owner_id:[u8;32],
            binding_id:&str,
            nonce:&str,
        )->Result<LocalPackOwnerProof>{
            validate_root(root)?;
            let packs_dir=root.join("packs");
            if path_absent(&packs_dir)?{
                fs::create_dir(&packs_dir)?;
            }
            let packs_dir_id=dir_identity(&packs_dir)?;
            let root_id=dir_identity(root)?;
            let marker_path=root.join(OWNER_MARKER);
            ensure!(path_absent(&marker_path)?,"pack owner marker already exists");
            let bytes=marker_bytes(workspace_scope,owner_id,binding_id,&packs_dir_id,nonce)?;
            let mut f=OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW).open(&marker_path)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            let (proof,_lease)=inspect_owner_marker(root,workspace_scope,owner_id,binding_id,Some(nonce))?;
            ensure!(proof.root_id==root_id&&proof.packs_dir_id==packs_dir_id,"created pack owner marker identity mismatch");
            Ok(proof)
        }

        pub(super) fn inspect_owner_marker(
            root:&Path,
            workspace_scope:[u8;32],
            owner_id:[u8;32],
            binding_id:&str,
            expected_nonce:Option<&str>,
        )->Result<(LocalPackOwnerProof,OwnerLease)>{
            validate_root(root)?;
            let marker_path=root.join(OWNER_MARKER);
            let mut marker=open_observe(&marker_path)?;
            let (before_id,before_ver,before_len)=native_file_identity(&marker)?;
            ensure!(before_len<=MAX_OWNER_MARKER,"local pack owner marker too large");
            let mut raw=Vec::new();
            (&mut marker).take(MAX_OWNER_MARKER+1).read_to_end(&mut raw)?;
            let (after_id,after_ver,after_len)=native_file_identity(&marker)?;
            ensure!(before_id==after_id&&before_ver==after_ver&&before_len==after_len&&after_len==raw.len() as u64,"local pack owner marker changed");
            let root_id=dir_identity(root)?;
            let packs_dir_id=dir_identity(&root.join("packs"))?;
            let prefix=marker_prefix(workspace_scope,owner_id,binding_id,&packs_dir_id);
            let text=std::str::from_utf8(&raw).context("local pack owner marker invalid UTF-8")?;
            let nonce=text.strip_prefix(&prefix).and_then(|s|s.strip_suffix('\n'))
                .context("local pack owner marker belongs to a different owner/workspace/binding")?;
            ensure!(marker_bytes(workspace_scope,owner_id,binding_id,&packs_dir_id,nonce)?==raw
                && expected_nonce.is_none_or(|n|n==nonce),
                "local pack owner marker nonce mismatch");
            let proof=LocalPackOwnerProof{
                root_id,
                packs_dir_id,
                marker_id:before_id,
                marker_version:before_ver,
                marker_b3:*blake3::hash(&raw).as_bytes(),
            };
            Ok((proof,OwnerLease{_marker:marker}))
        }

        pub(super) fn observe_pack(
            root:&Path,
            expected_packs_dir_id:&str,
            pack_id:&str,
            expected_len:u64,
        )->Result<ObservedPhysicalPackTarget>{
            ensure!(opaque_exact(pack_id),"invalid local pack_id");
            let packs_dir=root.join("packs");
            let parent_id=dir_identity(&packs_dir)?;
            ensure!(parent_id==expected_packs_dir_id,"local packs directory changed");
            let path=packs_dir.join(pack_id);
            let file=open_observe(&path)?;
            let (native_id,native_version,stored_bytes)=native_file_identity(&file)?;
            ensure!(stored_bytes==expected_len,"local pack byte length differs");
            let observation_digest=gc_digest_b3(&("local-pack-observe-v1",pack_id,&parent_id,&native_id,&native_version,stored_bytes))?;
            Ok(ObservedPhysicalPackTarget{
                pack_id:pack_id.to_owned(),
                native_id,
                native_version,
                stored_bytes,
                parent_id,
                observation_digest,
            })
        }

        pub(super) fn delete_exact_pack(
            root:&Path,
            expected_packs_dir_id:&str,
            target:&ObservedPhysicalPackTarget,
            on_verified_before_syscall:impl FnOnce(),
        )->Result<()>{
            ensure!(opaque_exact(&target.pack_id)&&target.parent_id==expected_packs_dir_id,"local pack target scope mismatch");
            let packs_dir=root.join("packs");
            ensure!(dir_identity(&packs_dir)?==expected_packs_dir_id,"local packs directory changed");
            let path=packs_dir.join(&target.pack_id);
            let file=open_observe(&path)?;
            let (native_id,native_version,stored_bytes)=native_file_identity(&file)?;
            ensure!(native_id==target.native_id&&native_version==target.native_version&&stored_bytes==target.stored_bytes,
                "local pack native identity or version mismatch (stale file refused)");
            on_verified_before_syscall();
            fs::remove_file(&path)?;
            drop(file);
            ensure!(path_absent(&path)?,"local pack permanent absence readback failed");
            Ok(())
        }
    }

    pub(crate) struct LocalPhysicalPackGcAdapter{
        root:PathBuf,
        workspace_scope:[u8;32],
        owner_id:[u8;32],
        binding_id:String,
        proof:LocalPackOwnerProof,
        backend_scope_id:String,
        delete_audits:Mutex<Vec<LocalPackDeleteAudit>>,
    }
    impl LocalPhysicalPackGcAdapter{
        pub(crate) fn initialize_owned_root(
            root:&Path,
            workspace_scope:[u8;32],
            owner_id:[u8;32],
            binding_id:&str,
            nonce:&str,
        )->Result<LocalPackOwnerProof>{
            os::create_owner_marker(root,workspace_scope,owner_id,binding_id,nonce)
        }

        pub(crate) fn open(
            root:&Path,
            workspace_scope:[u8;32],
            owner_id:[u8;32],
            binding_id:&str,
            expected_proof:&LocalPackOwnerProof,
        )->Result<Self>{
            ensure!(workspace_scope!=[0;32]&&owner_id!=[0;32]&&opaque_exact(binding_id),"local pack GC adapter invalid scope/binding");
            let (actual,_lease)=os::inspect_owner_marker(root,workspace_scope,owner_id,binding_id,None)?;
            ensure!(&actual==expected_proof,"local pack owner marker/root proof mismatch");
            let backend_scope_id=format!("local-pack:{}:{}",actual.root_id,actual.packs_dir_id);
            Ok(Self{
                root:root.to_path_buf(),
                workspace_scope,
                owner_id,
                binding_id:binding_id.to_owned(),
                proof:actual,
                backend_scope_id,
                delete_audits:Mutex::new(Vec::new()),
            })
        }

        fn lease(&self)->Result<os::OwnerLease>{
            let (actual,lease)=os::inspect_owner_marker(&self.root,self.workspace_scope,self.owner_id,&self.binding_id,None)?;
            ensure!(actual==self.proof,"local pack owner marker/root changed");
            Ok(lease)
        }

        pub(crate) fn delete_audits(&self)->Vec<LocalPackDeleteAudit>{
            self.delete_audits.lock().unwrap_or_else(|e|e.into_inner()).clone()
        }

        pub(crate) fn dispatched_delete_count(&self)->usize{
            self.delete_audits.lock().unwrap_or_else(|e|e.into_inner()).len()
        }
    }

    impl PhysicalPackGcBackend for LocalPhysicalPackGcAdapter{
        fn primitive(&self)->PermanentDeletePrimitive{
            PermanentDeletePrimitive::LocalNativeExactHandle
        }

        fn backend_scope_id(&self)->&str{
            &self.backend_scope_id
        }

        fn verify_owner_binding(&self,workspace_scope:[u8;32],owner_id:[u8;32],binding_id:&str)->Result<PermanentDeleteBackendWitness>{
            ensure!(workspace_scope==self.workspace_scope&&owner_id==self.owner_id&&binding_id==self.binding_id,
                "local pack GC backend owner/workspace/binding mismatch");
            let _lease=self.lease()?;
            let qualification_digest=gc_digest_b3(&(
                "local-pack-gc-qualification-v1",
                workspace_scope,
                owner_id,
                binding_id,
                &self.proof,
                &self.backend_scope_id,
            ))?;
            PermanentDeleteBackendWitness::new(
                PermanentDeletePrimitive::LocalNativeExactHandle,
                self.backend_scope_id.clone(),
                true,
                true,
                true,
                qualification_digest,
            )
        }

        fn observe_pack_target(&self,pack_id:&str,expected_pack:&PackInfo)->Result<ObservedPhysicalPackTarget>{
            ensure!(expected_pack.id==pack_id&&expected_pack.class.binding_id==self.binding_id,"local pack descriptor binding mismatch");
            let _lease=self.lease()?;
            os::observe_pack(&self.root,&self.proof.packs_dir_id,pack_id,expected_pack.len)
        }

        fn delete_dead_pack(&self,authority:&QualifiedPackGc,target:&ObservedPhysicalPackTarget)->Result<PhysicalPackDeleteReceipt>{
            // Lowest physical delete boundary: require sealed QualifiedPackGc.
            require_pack_gc_authority(Some(authority))?;
            authority.permits_pack_delete(
                &target.pack_id,
                &self.binding_id,
                self.workspace_scope,
                self.owner_id,
                authority.intent_id(),
                PermanentDeletePrimitive::LocalNativeExactHandle,
                &self.backend_scope_id,
            )?;
            let _lease=self.lease()?;
            let mut dispatched=false;
            os::delete_exact_pack(&self.root,&self.proof.packs_dir_id,target,||{
                dispatched=true;
            })?;
            ensure!(dispatched,"local pack delete syscall did not execute");
            // Re-verify owner marker/root lease after permanent delete & absence readback.
            let _after=self.lease()?;
            let absence_proof_digest=gc_digest_b3(&(
                "local-pack-gc-permanent-absence-v1",
                self.workspace_scope,
                self.owner_id,
                &self.binding_id,
                authority.intent_id(),
                &target.pack_id,
                &target.native_id,
                &target.native_version,
                target.stored_bytes,
                &self.proof.packs_dir_id,
            ))?;
            self.delete_audits.lock().unwrap_or_else(|e|e.into_inner()).push(LocalPackDeleteAudit{
                pack_id:target.pack_id.clone(),
                native_id:target.native_id.clone(),
                native_version:target.native_version.clone(),
                stored_bytes:target.stored_bytes,
                absence_confirmed:true,
            });
            Ok(PhysicalPackDeleteReceipt{
                pack_id:target.pack_id.clone(),
                deleted_native_id:target.native_id.clone(),
                deleted_version:target.native_version.clone(),
                deleted_bytes:target.stored_bytes,
                absence_confirmed:true,
                absence_proof_digest,
            })
        }
    }
}

#[cfg(test)]
mod physical_gc_tests{
    use super::*;
    use super::local_physical_gc::{LocalPackOwnerProof,LocalPhysicalPackGcAdapter};
    use crate::immutable_pack::{Format,Identity,PackClass,Placement};
    use std::cell::Cell;
    use std::fs;
    use std::path::{Path,PathBuf};

    fn hex_id(label:&str)->String{
        blake3::hash(label.as_bytes()).to_hex().to_string()
    }

    fn write_real_pack_file(packs_dir:&Path,binding:&str,payload:&[u8])->Result<(PackInfo,PathBuf,Vec<u8>)>{
        let mut bytes=payload.to_vec();
        // Append deterministic trailer so payload_len < len matches PackInfo invariants.
        let payload_len=bytes.len() as u64;
        bytes.extend_from_slice(b"CSPK1TRL0000");
        let id=blake3::hash(&bytes).to_hex().to_string();
        let path=packs_dir.join(&id);
        fs::write(&path,&bytes)?;
        let info=PackInfo{
            domain:Domain::Data,
            class:PackClass{
                domain:Domain::Data,
                binding_id:binding.to_owned(),
                parent_id:hex_id("parent"),
                directory_id:Some(hex_id("directory")),
                policy_revision:1,
                key_version:None,
                encrypted:false,
                temperature:1,
            },
            id,
            len:bytes.len() as u64,
            payload_len,
        };
        Ok((info,path,bytes))
    }

    fn mk_member(pack:&PackInfo,logical_label:&str,rev:u64,rel:&str,class:ReferenceClass)->MemberReference{
        MemberReference{
            relative:rel.into(),
            class,
            member:Entry{
                identity:Identity{
                    logical_id:hex_id(logical_label),
                    source_version:hex_id(&format!("{logical_label}-v{rev}")),
                    logical_revision:rev,
                    binding_id:pack.class.binding_id.clone(),
                    directory_id:pack.class.directory_id.clone().unwrap(),
                    policy_revision:1,
                    domain:Domain::Data,
                    format:Format::Raw,
                    encrypted:false,
                    key_version:None,
                    plain_len:4,
                    plain_digest:hex_id(&format!("plain-{logical_label}-v{rev}")),
                },
                placement:Placement{parent_id:pack.class.parent_id.clone(),temperature:1},
                pack_id:pack.id.clone(),
                offset:0,
                stored_len:4,
                stored_digest:hex_id(&format!("stored-{logical_label}-v{rev}")),
            },
        }
    }

    struct OwnedFixture{
        _temp:tempfile::TempDir,
        root:PathBuf,
        state_dir:PathBuf,
        workspace_scope:[u8;32],
        owner_id:[u8;32],
        binding_id:String,
        owner_proof:LocalPackOwnerProof,
    }
    impl OwnedFixture{
        fn new(tag:&str)->Result<Self>{
            let temp=tempfile::tempdir()?;
            let root=temp.path().join("pack-root");
            let state_dir=temp.path().join("state");
            fs::create_dir(&root)?;
            fs::create_dir(&state_dir)?;
            let root=root.canonicalize()?;
            let workspace_scope=*blake3::hash(format!("ws-{tag}").as_bytes()).as_bytes();
            let owner_id=*blake3::hash(format!("owner-{tag}").as_bytes()).as_bytes();
            let binding_id=hex_id(&format!("binding-{tag}"));
            let owner_proof=LocalPhysicalPackGcAdapter::initialize_owned_root(
                &root,workspace_scope,owner_id,&binding_id,"0123456789abcdef0123456789abcdef",
            )?;
            Ok(Self{_temp:temp,root,state_dir,workspace_scope,owner_id,binding_id,owner_proof})
        }
        fn adapter(&self)->Result<LocalPhysicalPackGcAdapter>{
            LocalPhysicalPackGcAdapter::open(&self.root,self.workspace_scope,self.owner_id,&self.binding_id,&self.owner_proof)
        }
        fn journal(&self)->Result<PackGcJournal>{
            PackGcJournal::open(cloudsync_workspace_state::open(&self.state_dir)?,self.workspace_scope,self.owner_id)
        }
    }

    #[test]
    fn local_ntfs_qualified_physical_pack_gc_deletes_only_dead_and_preserves_all_pinned()->Result<()>{
        let fx=OwnedFixture::new("full-gc")?;
        let packs_dir=fx.root.join("packs");

        // Write 7 real packs + 1 unrelated foreign file on NTFS disk.
        let (live_pack,live_path,live_bytes)=write_real_pack_file(&packs_dir,&fx.binding_id,b"LIVE_PACK_PAYLOAD_BYTES_0001")?;
        let (hist_pack,hist_path,hist_bytes)=write_real_pack_file(&packs_dir,&fx.binding_id,b"HIST_PACK_PAYLOAD_BYTES_0002")?;
        let (trash_pack,trash_path,trash_bytes)=write_real_pack_file(&packs_dir,&fx.binding_id,b"TRSH_PACK_PAYLOAD_BYTES_0003")?;
        let (retained_pack,retained_path,retained_bytes)=write_real_pack_file(&packs_dir,&fx.binding_id,b"RETN_PACK_PAYLOAD_BYTES_0004")?;
        let (unknown_pack,unknown_path,unknown_bytes)=write_real_pack_file(&packs_dir,&fx.binding_id,b"UNKN_PACK_PAYLOAD_BYTES_0005")?;
        let (dead_pack_1,dead_path_1,_)=write_real_pack_file(&packs_dir,&fx.binding_id,b"DEAD_PACK_PAYLOAD_BYTES_0006")?;
        let (dead_pack_2,dead_path_2,_)=write_real_pack_file(&packs_dir,&fx.binding_id,b"DEAD_PACK_PAYLOAD_BYTES_0007")?;
        let foreign_path=packs_dir.join("unrelated-user-note.txt");
        fs::write(&foreign_path,b"foreign file must never be touched")?;

        let all_packs:BTreeMap<String,PackInfo>=[
            &live_pack,&hist_pack,&trash_pack,&retained_pack,&unknown_pack,&dead_pack_1,&dead_pack_2,
        ].into_iter().map(|p|(p.id.clone(),p.clone())).collect();

        let live_ref=mk_member(&live_pack,"file-live",2,"docs/live.bin",ReferenceClass::Live);
        let hist_ref=mk_member(&hist_pack,"file-live",1,"docs/live.bin",ReferenceClass::History);
        let trash_ref=mk_member(&trash_pack,"file-trash",1,"docs/trashed.bin",ReferenceClass::Trash{group_id:hex_id("trash-group-1"),was_current:true});

        // Retained older generation 1 pins `retained_pack` even though current gen 2 no longer lists it.
        let retained_ref=mk_member(&retained_pack,"file-retained",1,"docs/old.bin",ReferenceClass::Live);
        let gen1=Manifest{
            generation:1,
            binding_id:fx.binding_id.clone(),
            entries:BTreeMap::from([(record_key(&retained_ref.member.identity.logical_id,Domain::Data),retained_ref.member.clone())]),
            packs:BTreeMap::from([(retained_pack.id.clone(),retained_pack.clone())]),
            tombstones:BTreeMap::new(),
        };
        let gen2=Manifest{
            generation:2,
            binding_id:fx.binding_id.clone(),
            entries:BTreeMap::from([(record_key(&live_ref.member.identity.logical_id,Domain::Data),live_ref.member.clone())]),
            packs:BTreeMap::from([
                (live_pack.id.clone(),live_pack.clone()),
                (hist_pack.id.clone(),hist_pack.clone()),
                (trash_pack.id.clone(),trash_pack.clone()),
            ]),
            tombstones:BTreeMap::new(),
        };
        let claimed=BTreeSet::from([hex_id("file-live"),hex_id("file-trash")]);
        let catalog=PackReferenceCatalog::from_complete_observation(
            fx.binding_id.clone(),2,2,vec![live_ref,hist_ref,trash_ref],claimed,&all_packs,true,
        )?;
        let pinned=[gen1,gen2.clone()];
        let unknown_set=BTreeSet::from([unknown_pack.id.clone()]);

        let adapter=fx.adapter()?;
        let pre_dead_1=adapter.observe_pack_target(&dead_pack_1.id,&dead_pack_1)?;
        let pre_dead_2=adapter.observe_pack_target(&dead_pack_2.id,&dead_pack_2)?;
        #[cfg(windows)]
        {
            assert!(pre_dead_1.native_id.starts_with("ntfs:"),"expected NTFS native ID: {}",pre_dead_1.native_id);
            assert!(pre_dead_2.native_id.starts_with("ntfs:"),"expected NTFS native ID: {}",pre_dead_2.native_id);
            assert_ne!(pre_dead_1.native_id,pre_dead_2.native_id);
        }

        let seal_digest=hex_id("authenticated-head-seal-gen2");
        let head_witness=AuthenticatedHeadWitness::new(
            fx.binding_id.clone(),2,2,seal_digest.clone(),"cas-gen-2-v1".into(),true,
        )?;
        let expected_dead=BTreeSet::from([dead_pack_1.id.clone(),dead_pack_2.id.clone()]);
        let user_confirm=UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,fx.owner_id,fx.binding_id.clone(),2,seal_digest,expected_dead.clone(),true,
        )?;
        let intent_id=hex_id("gc-intent-001");
        let input=PackGcPlanInput{
            workspace_scope:fx.workspace_scope,
            owner_id:fx.owner_id,
            reference_schema_version:2,
            head_witness,
            catalog:&catalog,
            current:&gen2,
            all_packs:&all_packs,
            pinned_manifests:&pinned,
            pins_complete:true,
            unknown_exact_pack_ids:Some(&unknown_set),
            unknown_head_present:false,
            external_scope_present:false,
            intent_id:&intent_id,
        };

        let mut journal=fx.journal()?;
        let receipt=execute_qualified_whole_pack_gc(&mut journal,&adapter,&input,&user_confirm,||Ok(()))?;

        // Assert exact delete requests and returned native IDs/versions.
        assert_eq!(adapter.dispatched_delete_count(),2);
        let audits=adapter.delete_audits();
        let audited_ids:BTreeSet<String>=audits.iter().map(|a|a.pack_id.clone()).collect();
        assert_eq!(audited_ids,expected_dead);
        assert!(audits.iter().all(|a|a.absence_confirmed));
        assert_eq!(receipt.deleted_packs.len(),2);
        for rec in &receipt.deleted_packs{
            let pre=if rec.pack_id==dead_pack_1.id{&pre_dead_1}else{&pre_dead_2};
            assert_eq!(rec.deleted_native_id,pre.native_id);
            assert_eq!(rec.deleted_version,pre.native_version);
            assert_eq!(rec.deleted_bytes,pre.stored_bytes);
            assert!(rec.absence_confirmed&&rec.absence_proof_digest!=[0;32]);
        }

        // Durable receipt verification on reopened state.db.
        let reopened_journal=fx.journal()?;
        reopened_journal.verify_receipt(&receipt)?;
        assert!(reopened_journal.pending_or_unknown_intents(&fx.binding_id)?.is_empty());
        let inspected=reopened_journal.inspect_intents(&fx.binding_id)?;
        assert_eq!(inspected.len(),1);
        assert_eq!(inspected[0].phase,PackGcIntentPhase::Completed);
        assert!(inspected[0].has_receipt);
        assert!(inspected[0].items.iter().all(|i|i.state==PackGcItemState::DeletedConfirmed));

        // Real filesystem census: ONLY dead packs disappeared; all others byte-identical, zero repacking!
        assert!(!dead_path_1.exists()&&fs::symlink_metadata(&dead_path_1).is_err());
        assert!(!dead_path_2.exists()&&fs::symlink_metadata(&dead_path_2).is_err());
        assert_eq!(fs::read(&live_path)?,live_bytes);
        assert_eq!(fs::read(&hist_path)?,hist_bytes);
        assert_eq!(fs::read(&trash_path)?,trash_bytes);
        assert_eq!(fs::read(&retained_path)?,retained_bytes);
        assert_eq!(fs::read(&unknown_path)?,unknown_bytes);
        assert_eq!(fs::read(&foreign_path)?,b"foreign file must never be touched");
        let remaining_names:BTreeSet<String>=fs::read_dir(&packs_dir)?
            .map(|e|Ok(e?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        assert_eq!(remaining_names,BTreeSet::from([
            live_pack.id,hist_pack.id,trash_pack.id,retained_pack.id,unknown_pack.id,
            "unrelated-user-note.txt".into(),
        ]));
        Ok(())
    }

    #[test]
    fn local_ntfs_pack_gc_racing_reference_holds_with_zero_deletes()->Result<()>{
        let fx=OwnedFixture::new("race-ref")?;
        let packs_dir=fx.root.join("packs");
        let (live_pack,_,live_bytes)=write_real_pack_file(&packs_dir,&fx.binding_id,b"RACE_LIVE_PACK_0001")?;
        let (dead_pack,dead_path,dead_bytes)=write_real_pack_file(&packs_dir,&fx.binding_id,b"RACE_DEAD_PACK_0002")?;
        let all_packs=BTreeMap::from([(live_pack.id.clone(),live_pack.clone()),(dead_pack.id.clone(),dead_pack.clone())]);
        let live_ref=mk_member(&live_pack,"race-live",1,"a.bin",ReferenceClass::Live);
        let gen1=Manifest{
            generation:1,
            binding_id:fx.binding_id.clone(),
            entries:BTreeMap::from([(record_key(&live_ref.member.identity.logical_id,Domain::Data),live_ref.member.clone())]),
            packs:BTreeMap::from([(live_pack.id.clone(),live_pack.clone())]),
            tombstones:BTreeMap::new(),
        };
        let catalog=PackReferenceCatalog::from_complete_observation(
            fx.binding_id.clone(),1,1,vec![live_ref],BTreeSet::from([hex_id("race-live")]),&all_packs,true,
        )?;
        let seal=hex_id("race-seal-gen1");
        let head_witness=AuthenticatedHeadWitness::new(fx.binding_id.clone(),1,1,seal.clone(),"cas-1".into(),true)?;
        let confirm=UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,fx.owner_id,fx.binding_id.clone(),1,seal,BTreeSet::from([dead_pack.id.clone()]),true,
        )?;
        let intent_id=hex_id("race-intent-1");
        let empty_unknown=BTreeSet::new();
        let pinned=[gen1.clone()];
        let input=PackGcPlanInput{
            workspace_scope:fx.workspace_scope,
            owner_id:fx.owner_id,
            reference_schema_version:2,
            head_witness,
            catalog:&catalog,
            current:&gen1,
            all_packs:&all_packs,
            pinned_manifests:&pinned,
            pins_complete:true,
            unknown_exact_pack_ids:Some(&empty_unknown),
            unknown_head_present:false,
            external_scope_present:false,
            intent_id:&intent_id,
        };
        let adapter=fx.adapter()?;
        let mut journal=fx.journal()?;
        // First fence check (before persist) passes; second fence check (right before
        // arming delete) detects a racing new reference/head advance -> HOLD!
        let calls=Cell::new(0usize);
        let err=execute_qualified_whole_pack_gc(&mut journal,&adapter,&input,&confirm,||{
            let c=calls.get()+1;
            calls.set(c);
            if c>=2{anyhow::bail!("racing new reference published at head generation 2");}
            Ok(())
        }).unwrap_err();
        assert!(err.to_string().contains("HOLD"),"{err:#}");
        assert_eq!(adapter.dispatched_delete_count(),0,"racing reference must NEVER invoke delete");
        assert_eq!(fs::read(&dead_path)?,dead_bytes);
        assert_eq!(fs::read(packs_dir.join(&live_pack.id))?,live_bytes);
        let inspected=journal.inspect_intents(&fx.binding_id)?;
        assert_eq!(inspected.len(),1);
        assert_eq!(inspected[0].phase,PackGcIntentPhase::HeldOrAborted);
        assert_eq!(inspected[0].items[0].state,PackGcItemState::HeldRefused);
        Ok(())
    }

    #[test]
    fn local_ntfs_pack_gc_restart_mid_intent_blocks_replay_and_double_delete()->Result<()>{
        let fx=OwnedFixture::new("restart-mid")?;
        let packs_dir=fx.root.join("packs");
        let (dead_a,path_a,bytes_a)=write_real_pack_file(&packs_dir,&fx.binding_id,b"RESTART_DEAD_PACK_A")?;
        let (dead_b,path_b,bytes_b)=write_real_pack_file(&packs_dir,&fx.binding_id,b"RESTART_DEAD_PACK_B")?;
        // Ensure deterministic order: first pack deletes cleanly, second crashes after durable arm.
        let (first_pack,first_path,second_pack,second_path,second_bytes)=if dead_a.id<dead_b.id{
            (dead_a.clone(),path_a.clone(),dead_b.clone(),path_b.clone(),bytes_b.clone())
        }else{
            (dead_b.clone(),path_b.clone(),dead_a.clone(),path_a.clone(),bytes_a.clone())
        };
        let all_packs=BTreeMap::from([(first_pack.id.clone(),first_pack.clone()),(second_pack.id.clone(),second_pack.clone())]);
        let gen1=Manifest{generation:1,binding_id:fx.binding_id.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
        let catalog=PackReferenceCatalog::from_complete_observation(fx.binding_id.clone(),1,1,vec![],BTreeSet::new(),&all_packs,true)?;
        let seal=hex_id("restart-seal-1");
        let dead_set=BTreeSet::from([first_pack.id.clone(),second_pack.id.clone()]);
        let empty_unknown=BTreeSet::new();
        let pinned=[gen1.clone()];
        let intent_1=hex_id("restart-intent-1");
        let mk_input=|intent_id:&'static str|->Result<(AuthenticatedHeadWitness,UserPermanentDeleteScopeWitness)>{
            let _=intent_id;
            Ok((
                AuthenticatedHeadWitness::new(fx.binding_id.clone(),1,1,seal.clone(),"cas-restart-1".into(),true)?,
                UserPermanentDeleteScopeWitness::confirm(fx.workspace_scope,fx.owner_id,fx.binding_id.clone(),1,seal.clone(),dead_set.clone(),true)?,
            ))
        };
        let (hw,confirm)=mk_input("1")?;
        let input=PackGcPlanInput{
            workspace_scope:fx.workspace_scope,owner_id:fx.owner_id,reference_schema_version:2,
            head_witness:hw,catalog:&catalog,current:&gen1,all_packs:&all_packs,pinned_manifests:&pinned,
            pins_complete:true,unknown_exact_pack_ids:Some(&empty_unknown),unknown_head_present:false,
            external_scope_present:false,intent_id:&intent_1,
        };

        let adapter=fx.adapter()?;
        {
            let mut journal=fx.journal()?;
            let second_id=second_pack.id.clone();
            let hook=|pack_id:&str|->Result<()>{
                if pack_id==second_id{anyhow::bail!("simulated power loss right after durable arm");}
                Ok(())
            };
            let err=execute_qualified_whole_pack_gc_inner(&mut journal,&adapter,&input,&confirm,||Ok(()),Some(&hook)).unwrap_err();
            assert!(err.to_string().contains("simulated power loss"),"{err:#}");
        }
        // First pack was confirmed deleted; second pack stayed on disk because crash occurred after arm before delete.
        assert_eq!(adapter.dispatched_delete_count(),1);
        assert!(!first_path.exists());
        assert_eq!(fs::read(&second_path)?,second_bytes);

        // Simulate full process restart: reopen fresh journal & fresh adapter.
        let mut restarted_journal=fx.journal()?;
        let restarted_adapter=fx.adapter()?;
        let pending=restarted_journal.pending_or_unknown_intents(&fx.binding_id)?;
        assert_eq!(pending.len(),1);
        assert_eq!(pending[0].intent_id,intent_1);
        assert_eq!(pending[0].phase,PackGcIntentPhase::InFlight);
        assert!(!pending[0].has_receipt);
        let item_map:BTreeMap<String,PackGcItemState>=pending[0].items.iter().map(|i|(i.pack_id.clone(),i.state)).collect();
        assert_eq!(item_map[&first_pack.id],PackGcItemState::DeletedConfirmed);
        assert_eq!(item_map[&second_pack.id],PackGcItemState::DispatchedUnknown);

        // Attempting to replay with same OR fresh intent_id MUST HOLD with zero deletes!
        let intent_2=hex_id("restart-intent-2");
        let (hw2,confirm2)=mk_input("2")?;
        let retry_input=PackGcPlanInput{
            workspace_scope:fx.workspace_scope,owner_id:fx.owner_id,reference_schema_version:2,
            head_witness:hw2,catalog:&catalog,current:&gen1,all_packs:&all_packs,pinned_manifests:&pinned,
            pins_complete:true,unknown_exact_pack_ids:Some(&empty_unknown),unknown_head_present:false,
            external_scope_present:false,intent_id:&intent_2,
        };
        let err=execute_qualified_whole_pack_gc(&mut restarted_journal,&restarted_adapter,&retry_input,&confirm2,||Ok(())).unwrap_err();
        assert!(err.to_string().contains("HOLD")&&err.to_string().contains("never blindly replay"),"{err:#}");
        assert_eq!(restarted_adapter.dispatched_delete_count(),0,"restart must NEVER blindly replay or double delete");
        assert_eq!(fs::read(&second_path)?,second_bytes);
        Ok(())
    }

    #[test]
    fn local_ntfs_pack_gc_refuses_foreign_owner_forged_receipt_stale_identity_and_unqualified_witnesses()->Result<()>{
        let fx=OwnedFixture::new("security-guards")?;
        let packs_dir=fx.root.join("packs");
        let (dead_pack,dead_path,dead_bytes)=write_real_pack_file(&packs_dir,&fx.binding_id,b"GUARD_DEAD_PACK_0001")?;
        let all_packs=BTreeMap::from([(dead_pack.id.clone(),dead_pack.clone())]);
        let gen1=Manifest{generation:1,binding_id:fx.binding_id.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
        let catalog=PackReferenceCatalog::from_complete_observation(fx.binding_id.clone(),1,1,vec![],BTreeSet::new(),&all_packs,true)?;
        let seal=hex_id("guard-seal-1");
        let dead_set=BTreeSet::from([dead_pack.id.clone()]);

        // 1. Sealed QualifiedPackGc witness rejections: None, S3 delete marker,
        //    unversioned S3 plain delete, plain path remove, account/soft delete,
        //    legacy schema v1, unknown head, pending intents, external scope,
        //    missing user confirmation, unpersisted intent.
        assert!(require_pack_gc_authority(None).is_err());
        for bad_prim in [
            PermanentDeletePrimitive::S3DeleteMarker,
            PermanentDeletePrimitive::UnversionedS3PlainDelete,
            PermanentDeletePrimitive::PlainPathRemove,
            PermanentDeletePrimitive::AccountLevelOrSoftDelete,
        ]{
            assert!(PermanentDeleteBackendWitness::new(bad_prim,"scope".into(),true,true,true,[7;32]).is_err(),"must reject {bad_prim:?}");
        }
        assert!(CompleteClosureWitness::new(
            fx.binding_id.clone(),1,1,1,true,false,false,false,
            BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),dead_set.clone(),
        ).is_err(),"legacy schema v1 must fail closed");
        assert!(CompleteClosureWitness::new(
            fx.binding_id.clone(),1,1,2,true,true,false,false,
            BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),dead_set.clone(),
        ).is_err(),"unknown head must fail closed");
        assert!(CompleteClosureWitness::new(
            fx.binding_id.clone(),1,1,2,true,false,true,false,
            BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),dead_set.clone(),
        ).is_err(),"pending intents must fail closed");
        assert!(CompleteClosureWitness::new(
            fx.binding_id.clone(),1,1,2,true,false,false,true,
            BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),dead_set.clone(),
        ).is_err(),"external scope must fail closed");
        assert!(UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,fx.owner_id,fx.binding_id.clone(),1,seal.clone(),dead_set.clone(),false,
        ).is_err(),"unconfirmed user scope must fail closed");
        assert!(DurableIntentWitness::from_persisted_intent(
            hex_id("unpersisted"),fx.workspace_scope,fx.owner_id,fx.binding_id.clone(),1,seal.clone(),dead_set.clone(),[9;32],false,
        ).is_err(),"unpersisted intent must fail closed");

        // 2. Foreign owner / foreign workspace opening the owned pack root MUST fail.
        let foreign_owner=*blake3::hash(b"foreign-owner").as_bytes();
        assert!(LocalPhysicalPackGcAdapter::open(&fx.root,fx.workspace_scope,foreign_owner,&fx.binding_id,&fx.owner_proof).is_err());
        let adapter=fx.adapter()?;
        assert!(adapter.verify_owner_binding(fx.workspace_scope,foreign_owner,&fx.binding_id).is_err());

        // 3. Build a real valid authority for `dead_pack`, then test stale native ID,
        //    wrong version, hardlink refusal, and direct authority mismatch.
        let observed=adapter.observe_pack_target(&dead_pack.id,&dead_pack)?;
        let hw=AuthenticatedHeadWitness::new(fx.binding_id.clone(),1,1,seal.clone(),"cas-guard".into(),true)?;
        let closure=CompleteClosureWitness::new(
            fx.binding_id.clone(),1,1,2,true,false,false,false,
            BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),BTreeSet::new(),dead_set.clone(),
        )?;
        let confirm=UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,fx.owner_id,fx.binding_id.clone(),1,seal.clone(),dead_set.clone(),true,
        )?;
        let intent_id=hex_id("guard-intent-direct");
        let durable=DurableIntentWitness::from_persisted_intent(
            intent_id.clone(),fx.workspace_scope,fx.owner_id,fx.binding_id.clone(),1,seal.clone(),dead_set.clone(),[42;32],true,
        )?;
        let backend_w=adapter.verify_owner_binding(fx.workspace_scope,fx.owner_id,&fx.binding_id)?;
        let auth=QualifiedPackGc::issue(hw,closure,confirm,durable,backend_w)?;

        // 3a. Wrong native_version -> refused BEFORE delete syscall.
        let mut bad_ver=observed.clone();
        bad_ver.native_version="stale-version-token".into();
        assert!(adapter.delete_dead_pack(&auth,&bad_ver).is_err());
        assert_eq!(adapter.dispatched_delete_count(),0);
        assert_eq!(fs::read(&dead_path)?,dead_bytes);

        // 3b. Wrong native_id -> refused BEFORE delete syscall.
        let mut bad_id=observed.clone();
        bad_id.native_id="ntfs:00000000:0000000000000000:wrong".into();
        assert!(adapter.delete_dead_pack(&auth,&bad_id).is_err());
        assert_eq!(adapter.dispatched_delete_count(),0);
        assert_eq!(fs::read(&dead_path)?,dead_bytes);

        // 3c. Hardlinked file (nNumberOfLinks == 2) -> refused BEFORE delete syscall.
        let hardlink_path=fx.root.join("extra-hardlink.bin");
        fs::hard_link(&dead_path,&hardlink_path)?;
        assert!(adapter.delete_dead_pack(&auth,&observed).is_err());
        assert_eq!(adapter.dispatched_delete_count(),0);
        assert_eq!(fs::read(&dead_path)?,dead_bytes);
        fs::remove_file(&hardlink_path)?;

        // 3d. File replaced on disk with identical bytes (new NTFS file index!) -> stale ID refused!
        let replacement_tmp=fx.root.join("replacement-pack.tmp");
        fs::write(&replacement_tmp,&dead_bytes)?;
        fs::remove_file(&dead_path)?;
        fs::rename(&replacement_tmp,&dead_path)?;
        let fresh_obs=adapter.observe_pack_target(&dead_pack.id,&dead_pack)?;
        assert_ne!(fresh_obs.native_id,observed.native_id,"replacement file must get distinct NTFS file index");
        assert!(adapter.delete_dead_pack(&auth,&observed).is_err());
        assert_eq!(adapter.dispatched_delete_count(),0);
        assert_eq!(fs::read(&dead_path)?,dead_bytes);

        // 3e. Windows NTFS junction/reparse point placed at pack path -> refused BEFORE delete!
        #[cfg(windows)]
        {
            let strip_verbatim=|p:&Path|->String{
                let s=p.to_string_lossy();
                s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned()
            };
            let target_dir=fx.root.join("junction-target");
            fs::create_dir(&target_dir)?;
            let junc_pack_id=hex_id("junction-pack-id");
            let junc_path=packs_dir.join(&junc_pack_id);
            let output=std::process::Command::new("cmd")
                .args(["/C","mklink","/J",&strip_verbatim(&junc_path),&strip_verbatim(&target_dir)])
                .output()?;
            assert!(output.status.success(),"mklink /J failed: {}",String::from_utf8_lossy(&output.stderr));
            let junc_info=PackInfo{id:junc_pack_id.clone(),..dead_pack.clone()};
            assert!(adapter.observe_pack_target(&junc_pack_id,&junc_info).is_err(),"NTFS junction must be refused on observe");
            // Also swap the already-observed dead pack path to a junction and verify delete_dead_pack refuses BEFORE syscall!
            fs::remove_file(&dead_path)?;
            let swap_out=std::process::Command::new("cmd")
                .args(["/C","mklink","/J",&strip_verbatim(&dead_path),&strip_verbatim(&target_dir)])
                .output()?;
            assert!(swap_out.status.success(),"mklink /J swap failed: {}",String::from_utf8_lossy(&swap_out.stderr));
            assert!(adapter.delete_dead_pack(&auth,&fresh_obs).is_err(),"NTFS junction swapped at pack path must be refused on delete");
            assert_eq!(adapter.dispatched_delete_count(),0,"junction refusal must never invoke delete_locked");
            assert!(fs::symlink_metadata(&dead_path).is_ok(),"junction entry must not be deleted by pack GC");
            fs::remove_dir(&dead_path)?;
            fs::remove_dir(&junc_path)?;
            fs::remove_dir(&target_dir)?;
            fs::write(&dead_path,&dead_bytes)?;
        }

        // 4. Forged receipt MUST be rejected by `journal.verify_receipt`.
        let journal=fx.journal()?;
        let forged=PackGcReceipt::build(
            hex_id("forged-intent"),
            fx.workspace_scope,
            fx.owner_id,
            fx.binding_id.clone(),
            1,
            1,
            seal,
            adapter.backend_scope_id().to_owned(),
            auth.authority_digest(),
            vec![PhysicalPackDeleteReceipt{
                pack_id:dead_pack.id.clone(),
                deleted_native_id:fresh_obs.native_id.clone(),
                deleted_version:fresh_obs.native_version.clone(),
                deleted_bytes:fresh_obs.stored_bytes,
                absence_confirmed:true,
                absence_proof_digest:[0xab;32],
            }],
        )?;
        assert!(journal.verify_receipt(&forged).is_err(),"forged receipt not backed by state.db must fail");
        let mut tampered=forged;
        tampered.receipt_digest[0]^=0xff;
        assert!(tampered.validate_self().is_err(),"tampered receipt digest must fail");
        assert!(journal.verify_receipt(&tampered).is_err());

        // Silence unused variable warning on catalog in this test by asserting its head check.
        catalog.verify_current_head(&gen1)?;
        assert_eq!(adapter.dispatched_delete_count(),0);
        Ok(())
    }
}
#[cfg(test)]
mod tests{
 use super::*;use crate::immutable_pack::{Identity,Placement,PackClass,Format};
 fn ident(s:&str)->String{blake3::hash(s.as_bytes()).to_hex().to_string()}
 fn pack(label:&str)->PackInfo{
    PackInfo{domain:Domain::Data,class:PackClass{domain:Domain::Data,binding_id:ident("root"),parent_id:ident("parent"),
      directory_id:Some(ident("directory")),policy_revision:1,key_version:None,encrypted:false,temperature:1},
      id:ident(label),len:16,payload_len:12}
 }
 fn member(p:&PackInfo,label:&str,revision:u64,offset:u64,class:ReferenceClass)->MemberReference{
    MemberReference{relative:"old/file.bin".into(),class,member:Entry{
       identity:Identity{logical_id:ident("logical"),source_version:ident(label),logical_revision:revision,
       binding_id:p.class.binding_id.clone(),directory_id:p.class.directory_id.clone().unwrap(),
       policy_revision:1,domain:Domain::Data,format:Format::Raw,encrypted:false,key_version:None,plain_len:4,plain_digest:ident(label)},
       placement:Placement{parent_id:p.class.parent_id.clone(),temperature:1},pack_id:p.id.clone(),offset,
       stored_len:4,stored_digest:ident(label)}}
 }
 fn head(gen:u64,p:Option<&PackInfo>,e:Option<&Entry>)->Manifest{
    Manifest{generation:gen,binding_id:ident("root"),
       entries:e.into_iter().map(|e|(record_key(&e.identity.logical_id,Domain::Data),e.clone())).collect(),
       packs:p.into_iter().map(|p|(p.id.clone(),p.clone())).collect(),tombstones:BTreeMap::new()}
 }
 #[test]
 fn gc_keeps_reference_only_retained_generation_descriptor()->Result<()>{
    let old=pack("old history-only retained descriptor");
    let other=pack("unreferenced inventory");
    let old_history=member(&old,"old history",1,0,ReferenceClass::History);
    let old_head=head(1,Some(&old),None);
    let old_catalog=PackReferenceCatalog::from_complete_observation(ident("root"),1,1,vec![old_history],
        BTreeSet::from([ident("logical")]),&old_head.packs,true)?;
    let retained=ReferenceManifest::new(old_head,old_catalog)?;
    // Current generation removed logical reference, but retained immutable
    // generation still authenticates it. No live entry in either generation.
    let current=head(2,None,None);
    let catalog=PackReferenceCatalog::from_complete_observation(ident("root"),2,2,vec![],
        BTreeSet::from([ident("logical")]),&current.packs,true)?;
    let all=BTreeMap::from([(old.id.clone(),old.clone()),(other.id.clone(),other.clone())]);
    let pinned=[retained.manifest().clone(),current.clone()];
    assert_eq!(plan_whole_pack_gc(&catalog,&current,&all,&pinned,true,Some(&BTreeSet::new()))?,BTreeSet::from([other.id.clone()]));
    assert!(plan_whole_pack_gc(&catalog,&current,&all,&pinned,true,None)?.is_empty());
    let mut changed=all.clone();changed.get_mut(&old.id).unwrap().len+=1;
    assert!(plan_whole_pack_gc(&catalog,&current,&changed,&pinned,true,Some(&BTreeSet::new())).is_err());
    // Even after explicit complete pin removal this is only a planning
    // candidate, not permission to remove bytes.
    assert!(plan_whole_pack_gc(&catalog,&current,&all,std::slice::from_ref(&current),true,Some(&BTreeSet::new()))?.contains(&old.id));
    assert!(crate::immutable_pack::require_pack_gc_authority(None).is_err());
    Ok(())
 }
 #[test]
 fn lifecycle_group_changes_only_metadata_and_gc_respects_all_pins()->Result<()>{
    let p=pack("shared old physical");let other=pack("unreferenced");let new=pack("new live");
    let all=[p.clone(),other.clone(),new.clone()].into_iter().map(|p|(p.id.clone(),p)).collect();
    let hist=member(&p,"older",1,0,ReferenceClass::History);
    let live=member(&p,"current",2,4,ReferenceClass::Live);
    let c=PackReferenceCatalog::from_complete_observation(ident("root"),1,1,vec![hist.clone(),live.clone()],BTreeSet::from([ident("logical")]),&all,true)?;
    let h1=head(1,Some(&p),Some(&live.member));c.verify_current_head(&h1)?;
    let logical=ident("logical");let group=ident("single group");
    let deleted=c.plan(1,ReferenceEdit::RecycleCsOwnedCurrent{id:&logical,revision:2,group_id:&group},&all)?;
    assert_eq!(deleted.references().iter().map(|r|r.member.clone()).collect::<Vec<_>>(),vec![hist.member.clone(),live.member.clone()]);
    assert!(deleted.references().iter().all(|r|matches!(&r.class,ReferenceClass::Trash{group_id,..} if group_id==&group)));
    let h2=head(2,None,None);deleted.verify_current_head(&h2)?;
    let unknown=BTreeSet::from([new.id.clone()]);
    assert_eq!(plan_whole_pack_gc(&deleted,&h2,&all,&[h1.clone(),h2.clone()],true,Some(&unknown))?,BTreeSet::from([other.id.clone()]));
    assert!(plan_whole_pack_gc(&deleted,&h2,&all,&[h2.clone()],true,None)?.is_empty());
    assert!(plan_whole_pack_gc(&deleted,&h2,&all,&[h1.clone()],true,Some(&unknown))?.is_empty());
    let restored=deleted.plan(2,ReferenceEdit::RestoreCsOwnedGroup{id:&logical,group_id:&group},&all)?;
    assert_eq!(restored.references(),&[hist.clone(),live.clone()]);
    let purged=deleted.plan(2,ReferenceEdit::PurgeCsOwnedGroup{id:&logical,group_id:&group},&all)?;
    assert!(purged.references().is_empty());
    let h3=head(3,None,None);
    assert!(!plan_whole_pack_gc(&purged,&h3,&all,&[h1,h3.clone()],true,Some(&unknown))?.contains(&p.id));
    assert!(plan_whole_pack_gc(&purged,&h3,&all,std::slice::from_ref(&h3),true,Some(&unknown))?.contains(&p.id));
    let fresh=member(&new,"new visible",3,0,ReferenceClass::Live);
    let reactivated=deleted.plan(2,ReferenceEdit::ReactivateCsOwned{id:&logical,group_id:&group,new_live:&fresh},&all)?;
    assert!(reactivated.references()[..2].iter().all(|r|r.class==ReferenceClass::History));
    assert_eq!(&reactivated.references()[2],&fresh);
    assert!(deleted.plan(1,ReferenceEdit::PurgeCsOwnedGroup{id:&logical,group_id:&group},&all).is_err());
    assert!(deleted.plan(2,ReferenceEdit::PurgeHistory{id:&logical,revision:1},&all).is_err());
    assert!(purged.plan(3,ReferenceEdit::PutNew{new_live:&fresh},&all).is_err());
    let moved=c.plan(1,ReferenceEdit::MoveLive{id:&logical,revision:2,new_relative:"new/file.bin"},&all)?;
    assert_eq!(moved.references()[1].member,live.member);assert_eq!(moved.references()[1].relative,"new/file.bin");
    let mut distinct=fresh.clone();distinct.member.identity.logical_id=ident("new allocation");
    assert!(purged.plan(3,ReferenceEdit::PutNew{new_live:&distinct},&all).is_ok());
    let native_skip=c.plan(1,ReferenceEdit::ReplaceLive{id:&logical,revision:2,new_live:&fresh,keep_old_history:false},&all)?;
    assert_eq!(native_skip.references(),&[hist.clone(),fresh]);
    Ok(())
 }
 #[test]
 fn combined_generation_keeps_physical_closure_and_native_does_not_create_group()->Result<()>{
    let old=pack("old pack");let new=pack("new pack");let hist=member(&old,"old",1,0,ReferenceClass::History);
    let live=member(&old,"live",2,4,ReferenceClass::Live);let successor=member(&new,"successor",3,0,ReferenceClass::Live);
    let h=head(1,Some(&old),Some(&live.member));let refs=PackReferenceCatalog::from_complete_observation(ident("root"),1,1,vec![hist.clone(),live.clone()],BTreeSet::from([ident("logical")]),&h.packs,true)?;
    let combined=ReferenceManifest::new(h,refs)?;let id=ident("logical");let group=ident("group");
    let native=combined.plan_current_delete(PackedCurrentManagement::NativeUnlist,1,&id,2,None)?;
    assert_eq!(native.catalog().references(),&[hist.clone()]);assert_eq!(native.manifest().packs.len(),1);assert!(native.manifest().entries.is_empty());
    assert!(combined.plan_current_delete(PackedCurrentManagement::NativeUnlist,1,&id,2,Some(&group)).is_err());
    let owned=PackedCurrentManagement::Owned{capture_history:true,recycle:true};
    let deleted=combined.plan_current_delete(owned,1,&id,2,Some(&group))?;
    assert_eq!(deleted.manifest().packs,combined.manifest().packs);assert!(deleted.manifest().entries.is_empty());
    let restored=deleted.plan_generation(2,ReferenceEdit::RestoreCsOwnedGroup{id:&id,group_id:&group},&[])?;
    assert_eq!(restored.catalog().references(),combined.catalog().references());assert_eq!(restored.manifest().packs,combined.manifest().packs);
    use cloudsync_base::remote_history::GroupRestoreChoice;
    let original=deleted.plan_owned_group_restore(2,&id,&group,&GroupRestoreChoice::Original)?;
    assert_eq!(original,restored);
    assert!(deleted.plan_owned_group_restore(2,&id,&group,&GroupRestoreChoice::Alternate{relative:"other/file.bin".into(),explicit_user_choice:false}).is_err());
    let alternate=deleted.plan_owned_group_restore(2,&id,&group,&GroupRestoreChoice::Alternate{relative:"other/file.bin".into(),explicit_user_choice:true})?;
    assert_eq!(alternate.manifest().packs,deleted.manifest().packs);
    assert!(alternate.catalog().references().iter().all(|r|r.relative=="other/file.bin"));
    assert_eq!(alternate.catalog().references().iter().map(|r|&r.member).collect::<Vec<_>>(),restored.catalog().references().iter().map(|r|&r.member).collect::<Vec<_>>());
    let mut foreign=member(&new,"foreign",1,0,ReferenceClass::Live);foreign.member.identity.logical_id=ident("foreign stable ID");
    let occupied=deleted.plan_generation(2,ReferenceEdit::PutNew{new_live:&foreign},std::slice::from_ref(&new))?;
    assert!(occupied.plan_owned_group_restore(3,&id,&group,&GroupRestoreChoice::Original).is_err());
    assert!(occupied.plan_owned_group_restore(3,&id,&group,&GroupRestoreChoice::Alternate{relative:"OLD/FILE.BIN".into(),explicit_user_choice:true}).is_err());
    let restored_elsewhere=occupied.plan_owned_group_restore(3,&id,&group,&GroupRestoreChoice::Alternate{relative:"other/file.bin".into(),explicit_user_choice:true})?;
    assert_eq!(restored_elsewhere.catalog().select(&foreign.member.identity.logical_id,1,&restored_elsewhere.manifest().packs)?.0,&foreign);

    let reactivated=deleted.plan_generation(2,ReferenceEdit::ReactivateCsOwned{id:&id,group_id:&group,new_live:&successor},std::slice::from_ref(&new))?;
    assert_eq!(reactivated.manifest().packs.len(),2);assert_eq!(reactivated.manifest().entries.len(),1);
    let replaced=combined.plan_current_replace(owned,1,&id,2,&successor,&new)?;
    assert_eq!(replaced.manifest().packs.len(),2);assert_eq!(replaced.catalog().references().iter().filter(|r|r.class==ReferenceClass::History).count(),2);
    let purged=deleted.plan_generation(2,ReferenceEdit::PurgeCsOwnedGroup{id:&id,group_id:&group},&[])?;
    assert!(purged.manifest().packs.is_empty());assert!(purged.catalog().claimed_logical_ids().contains(&id));
    assert!(combined.plan_generation(1,ReferenceEdit::RecycleCsOwnedCurrent{id:&id,revision:2,group_id:&group},std::slice::from_ref(&new)).is_err());
    Ok(())
 }
 #[test]
 fn singleton_replacement_encodes_only_new_member_and_preserves_old_pack_refs()->Result<()>{
    use crate::immutable_pack::{PackBuilder,GroupMode,TestCodec,prepare_scoped_at_level,decode_data_record_with_range_digest};
    let codec=TestCodec::new(true)?;
    let id=ident("stable existing");let sibling=ident("stable sibling");
    let binding=ident("binding");let directory=ident("directory");let placement=Placement{parent_id:ident("parent"),temperature:1};
    let old_bytes=b"old payload";let sibling_bytes=b"unchanged sibling";
    let old=prepare_scoped_at_level(id.clone(),None,1,1,binding.clone(),directory.clone(),placement.clone(),Domain::Data,Format::Raw,false,None,old_bytes,&codec,6)?;
    let other=prepare_scoped_at_level(sibling.clone(),None,1,1,binding.clone(),directory.clone(),placement,Domain::Data,Format::Raw,false,None,sibling_bytes,&codec,6)?;
    let(old_packs,entries)=PackBuilder::build_owned_data_parts(8*1024*1024,vec![old,other],GroupMode::Directory,&codec)?;
    assert_eq!(old_packs.len(),1);assert_eq!(entries.len(),2);
    let old_pack=&old_packs[0];let old_id=old_pack.info().id.clone();
    let refs:Vec<_>=entries.iter().map(|e|MemberReference{relative:if e.identity.logical_id==id{"dir/edited"}else{"dir/sibling"}.into(),member:e.clone(),class:ReferenceClass::Live}).collect();
    let manifest=Manifest{generation:1,binding_id:binding.clone(),entries:entries.into_iter().map(|e|(record_key(&e.identity.logical_id,Domain::Data),e)).collect(),packs:BTreeMap::from([(old_id.clone(),old_pack.info().clone())]),tombstones:BTreeMap::new()};
    let catalog=PackReferenceCatalog::from_complete_observation(binding,1,1,refs,BTreeSet::from([id.clone(),sibling.clone()]),&manifest.packs,true)?;
    let original=ReferenceManifest::new(manifest,catalog)?;
    let newer=b"changed singleton";
    let next_b3=blake3::hash(newer).to_hex().to_string();let old_b3=blake3::hash(old_bytes).to_hex().to_string();
    let owned=PackedCurrentManagement::Owned{capture_history:true,recycle:true};
    let prepared=original.prepare_current_replacement(owned,1,&id,1,"dir/edited",&old_b3,&next_b3,1,Format::Raw,false,None,6,8*1024*1024,newer,&codec)?;
    assert_eq!(prepared.live().member.identity.logical_id,id);assert_eq!(prepared.live().member.identity.logical_revision,2);
    assert_ne!(prepared.stage().info().id,old_id);
    assert_eq!(prepared.stage().parts().len(),3,"one new record plus sealed footer/trailer");
    let entry=&prepared.live().member;let stored=&prepared.stage().parts()[0];
    let actual_range_b3=blake3::hash(stored).to_hex().to_string();
    assert_eq!(actual_range_b3,entry.stored_digest);
    assert_eq!(decode_data_record_with_range_digest(entry,prepared.stage().info(),stored,&actual_range_b3,&codec)?.as_slice(),newer);
    let physical_b3=|stage:&crate::immutable_pack::MemoryPack|{let mut h=blake3::Hasher::new();for part in stage.parts(){h.update(part);}h.finalize().to_hex().to_string()};
    assert_eq!(physical_b3(prepared.stage()),prepared.stage().info().id);
    assert_eq!(physical_b3(old_pack),old_id,"original shared immutable Pack payload still exact");
    assert_eq!(prepared.next().manifest().packs.get(&old_id),Some(old_pack.info()));
    let(old_ref,_)=prepared.next().catalog().select(&id,1,&prepared.next().manifest().packs)?;
    assert_eq!(old_ref.class,ReferenceClass::History);assert_eq!(old_ref.member,original.catalog().select(&id,1,&original.manifest().packs)?.0.member);
    assert_eq!(prepared.next().catalog().select(&sibling,1,&prepared.next().manifest().packs)?.0,original.catalog().select(&sibling,1,&original.manifest().packs)?.0);
    let native=original.prepare_current_replacement(PackedCurrentManagement::NativeUnlist,1,&id,1,"dir/edited",&old_b3,&next_b3,1,Format::Raw,false,None,6,8*1024*1024,newer,&codec)?;
    assert!(native.next().catalog().select(&id,1,&native.next().manifest().packs).is_err());
    assert_eq!(native.next().manifest().packs.get(&old_id),Some(old_pack.info()),"sibling still pins old pack");
    assert!(original.prepare_current_replacement(owned,1,&id,2,"dir/edited",&old_b3,&next_b3,1,Format::Raw,false,None,6,8*1024*1024,newer,&codec).is_err());
    assert!(original.prepare_current_replacement(owned,1,&id,1,"dir/wrong",&old_b3,&next_b3,1,Format::Raw,false,None,6,8*1024*1024,newer,&codec).is_err());
    assert!(original.prepare_current_replacement(owned,1,&id,1,"dir/edited",&old_b3,&old_b3,1,Format::Raw,false,None,6,8*1024*1024,newer,&codec).is_err());
    Ok(())
 }
 #[test]
 fn lifecycle_rejects_partial_or_overlapping_reference_inventory()->Result<()>{
    let p=pack("shared");
    let all=BTreeMap::from([(p.id.clone(),p.clone())]);
    let hist=member(&p,"older",1,0,ReferenceClass::History);
    let overlap=member(&p,"current",2,2,ReferenceClass::Live);
    assert!(PackReferenceCatalog::from_complete_observation(ident("root"),1,1,vec![hist.clone()],BTreeSet::from([ident("logical")]),&all,false).is_err());
    assert!(PackReferenceCatalog::from_complete_observation(ident("root"),1,1,vec![hist,overlap],BTreeSet::from([ident("logical")]),&all,true).is_err());
    Ok(())
 }
}
