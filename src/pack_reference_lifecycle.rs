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
            ensure!(crate::model::valid_path(&r.relative)&&!crate::model::has_reserved_dot_segment(&r.relative)&&i.domain==Domain::Data&&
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
                        ensure!(*explicit_user_choice&&relative.to_lowercase()!=original.to_lowercase()&&crate::model::valid_path(relative)&&!crate::model::has_reserved_dot_segment(relative),"explicit valid alternate Pack group target required");relative.clone()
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
    pub(crate) fn validate(&self)->Result<()>{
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
pub(crate) enum PackedCurrentManagement{NativeUnlist,Owned{capture_history:bool,recycle:bool}}
pub(crate) fn packed_current_management(history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus)->Result<PackedCurrentManagement>{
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
    pub(crate) fn plan_generation(&self,expected_generation:u64,edit:ReferenceEdit<'_>,new_packs:&[PackInfo])->Result<Self>{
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
    pub(crate) fn plan_owned_group_restore(&self,expected_generation:u64,id:&str,group_id:&str,choice:&cloudsync_base::remote_history::GroupRestoreChoice)->Result<Self>{
        self.plan_generation(expected_generation,ReferenceEdit::RestoreCsOwnedGroupTo{id,group_id,choice},&[])
    }
    pub(crate) fn plan_current_replace(&self,mode:PackedCurrentManagement,expected_generation:u64,id:&str,revision:u64,new_live:&MemberReference,new_pack:&PackInfo)->Result<Self>{
        let keep_old_history=matches!(mode,PackedCurrentManagement::Owned{capture_history:true,..});
        self.plan_generation(expected_generation,ReferenceEdit::ReplaceLive{id,revision,new_live,keep_old_history},std::slice::from_ref(new_pack))
    }
    pub(crate) fn plan_current_delete(&self,mode:PackedCurrentManagement,expected_generation:u64,id:&str,revision:u64,group_id:Option<&str>)->Result<Self>{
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
pub(crate) struct PreparedReferenceReplacement{
    stage:super::MemoryPack,
    live:MemberReference,
    next:ReferenceManifest,
}
impl PreparedReferenceReplacement{
    pub(crate) fn stage(&self)->&super::MemoryPack{&self.stage}
    pub(crate) fn live(&self)->&MemberReference{&self.live}
    pub(crate) fn next(&self)->&ReferenceManifest{&self.next}
    pub(crate) fn into_parts(self)->(super::MemoryPack,MemberReference,ReferenceManifest){(self.stage,self.live,self.next)}
}
impl ReferenceManifest{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_current_replacement(&self,mode:PackedCurrentManagement,expected_generation:u64,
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
