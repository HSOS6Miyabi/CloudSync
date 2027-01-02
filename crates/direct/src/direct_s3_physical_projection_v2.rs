// Selected-path, callback-scoped observations. No registration, raw Store
// escape, or cross-object atomicity/authority is manufactured by this seam.
use super::*;
use crate::direct::direct_processor_catalog::catalog_v2::cold::LocalV2ColdGroup;
use crate::direct::direct_processor_dispatch::{ColdV2HeldSelection,ColdV2HeldSource};
use crate::remote_store::direct_s3_pack_split::{CurrentV2ReadOnlyGroupProof,CurrentV2ReadOnlyLayoutFact,
    verify_v2_current_group_on_store,recheck_v2_current_group_on_store};

#[doc(hidden)] pub struct DirectV2AnchorRole<'g>{name:&'static str,path:PathBuf,fid:&'g str,is_dir:bool}
impl DirectV2AnchorRole<'_>{
    #[doc(hidden)] pub fn name(&self)->&str{self.name}
    #[doc(hidden)] pub fn path(&self)->&Path{&self.path}
    #[doc(hidden)] pub fn fid(&self)->&str{self.fid}
    #[doc(hidden)] pub fn is_dir(&self)->bool{self.is_dir}
}
#[doc(hidden)] pub struct DirectV2ProjectionAnchor<'g>{grant:&'g ReadonlyS3ProcessorGrant,roles:Vec<DirectV2AnchorRole<'g>>}
impl DirectV2ProjectionAnchor<'_>{
    #[doc(hidden)] pub fn roles(&self)->&[DirectV2AnchorRole<'_>]{&self.roles}
    #[doc(hidden)] pub fn root_path(&self)->&Path{self.grant.root_path()}
    #[doc(hidden)] pub fn root_fid(&self)->&str{&self.grant.anchor.owner.root.id}
    #[doc(hidden)] pub fn binding(&self)->&Binding{self.grant.binding()}
    #[doc(hidden)] pub fn owner_incarnation(&self)->&str{self.grant.owner_incarnation()}
    #[doc(hidden)] pub fn remote_epoch(&self)->&str{self.grant.remote_epoch()}
    #[doc(hidden)] pub fn qualification_prefix_digest(&self)->&str{self.grant.chain.qualification_prefix_digest()}
    #[doc(hidden)] pub fn verify(&self)->Result<()>{self.grant.verify_local()}
}
#[doc(hidden)] pub struct CurrentDirectV2Layout<'p,'g>{grant:&'g ReadonlyS3ProcessorGrant,held:&'p ColdV2HeldSelection<'g>,
    group:&'g LocalV2ColdGroup,source:&'p ColdV2HeldSource,proof:&'p CurrentV2ReadOnlyGroupProof}
impl<'p,'g> CurrentDirectV2Layout<'p,'g>{
    #[doc(hidden)] pub fn grant(&self)->&ReadonlyS3ProcessorGrant{self.grant}
    #[doc(hidden)] pub fn held(&self)->&ColdV2HeldSelection<'g>{self.held}
    #[doc(hidden)] pub fn group(&self)->&LocalV2ColdGroup{self.group}
    #[doc(hidden)] pub fn source(&self)->&ColdV2HeldSource{self.source}
    #[doc(hidden)] pub fn group_proof(&self)->&CurrentV2ReadOnlyGroupProof{self.proof}
    pub(crate) fn relative(&self)->&str{self.source.relative()}
    pub(crate) fn source_fid(&self)->&str{self.source.physical_id()}
    #[doc(hidden)] pub fn logical_id(&self)->&str{self.source.logical_id()}
    pub(crate) fn operation(&self)->&str{self.group.operation()}
    pub(crate) fn repository_id(&self)->&str{self.group.repository_id()}
    pub(crate) fn head_etag(&self)->&str{self.proof.head_etag()}
    pub(crate) fn receipt_digest(&self)->&str{self.proof.receipt_digest()}
    pub(crate) fn publication_digest(&self)->&str{self.group.publication_digest()}
    pub(crate) fn host_ack_digest(&self)->&str{self.group.host_ack_digest()}
    pub(crate) fn layout(&self)->&CurrentV2ReadOnlyLayoutFact{self.proof.layout()}
}
impl ReadonlyS3ProcessorGrant{
    #[doc(hidden)] pub fn projection_anchor(&self)->Result<DirectV2ProjectionAnchor<'_>>{
        self.verify_local()?;
        let a=&self.anchor;let o=&a.owner;let(pdir,pfid)=a.physical.anchor_ids()?;
        let role=|name,path:PathBuf,fid,is_dir|DirectV2AnchorRole{name,path,fid,is_dir};
        let roles=vec![
            role("root",o.root.path.clone(),o.root.id.as_str(),true),
            role("state",o.state.path.clone(),o.state.id.as_str(),true),
            role("work",o.layout.work.path.clone(),o.layout.work.id.as_str(),true),
            role("work_lock",o.layout.work.path.join("instance.lock"),o.layout.work_lock_id.as_str(),false),
            role("state_lock",o.state.path.join("instance.lock"),o.layout.state_lock_id.as_str(),false),
            role("draft_intent",o.state.path.join("direct-s3-catalog-enrollment-v1.intent"),o.intent.id.as_str(),false),
            role("draft_database",o.state.path.join("direct-s3-catalog-enrollment-v1.sqlite"),o.draft.database_id.as_str(),false),
            role("storage",a.config.path.clone(),a.config.id.as_str(),false),
            role("qualification_dir",a.qualification_journal.dir.path.clone(),a.qualification_journal.dir.id.as_str(),true),
            role("qualification_journal",a.qualification_journal.dir.path.join(JOURNAL),a.qualification_journal.id.as_str(),false),
            role("catalog_dir",a.marker.dir.path.clone(),a.marker.dir.id.as_str(),true),
            role("catalog_marker",a.marker.dir.path.join(INTENT),a.marker.id.as_str(),false),
            role("catalog_db",self.db.path.clone(),self.db.fid.as_str(),false),
            role("physical_dir",a.physical.dir.path.clone(),pdir,true),
            role("physical_journal",a.physical.dir.path.join(PHYSICAL_LEAF_V2),pfid,false),
        ];
        self.verify_local()?;Ok(DirectV2ProjectionAnchor{grant:self,roles})
    }
    #[doc(hidden)] pub fn with_current_direct_v2_layout<'g,T>(&'g self,held:&ColdV2HeldSelection<'g>,relative:&str,master:&str,
        consume:impl FnOnce(&CurrentDirectV2Layout<'_, 'g>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        ensure!(std::ptr::eq(self,held.grant()),"projection held owner mismatch");
        self.verify_local()?;held.verify()?;
        let chain=self.local_chain();ensure!(chain.generation()>0&&chain.groups().len()==held.groups().len(),"projection group census");
        let mut selected=None;
        for(group,held_group)in chain.groups().iter().zip(held.groups()){
            ensure!(group.operation()==held_group.operation()&&group.plan_digest()==held_group.plan_digest()
                &&group.sources().len()==held_group.sources().len(),"projection local group mismatch");
            for source in held_group.sources(){if source.relative()==relative{
                ensure!(selected.is_none(),"projection duplicate selected source");selected=Some((group,held_group,source));
            }}
        }
        let(group,held_group,source)=selected.context("projection exact selected source absent")?;
        ensure!(group.crypt_split_recipe().is_none()&&group.zstd_split_recipe().is_none(),"Direct projection currently permits only actual raw Pack/Split; HOLD before provider read");
        let session=self.existing_session(group.layout_kind(),group.logical_scope(),group.repository_id())?;
        ensure!(session.operation()==group.operation()&&session.plan_digest()==group.plan_digest()&&session.session_fid()==group.session_fid(),"projection session mismatch");
        let store=self.anchor.verify_current_anchor()?;
        let proof=verify_v2_current_group_on_store(&store,&session,group,chain,held_group.sources(),master)?;
        ensure!(proof.operation()==group.operation()&&proof.repository_id()==group.repository_id()
            &&proof.receipt_digest()==digest(group.receipt_raw())&&proof.verified_sources()==held_group.sources().len(),"projection proof mismatch");
        let mut rows=proof.sources().iter().filter(|r|r.logical_id==source.logical_id());
        let row=rows.next().context("projection selected proof row absent")?;ensure!(rows.next().is_none(),"projection duplicate proof row");
        let local=source.digests()?;ensure!(row.bytes==local.bytes&&row.blake3==local.blake3,"projection selected digest mismatch");
        let recheck=||->Result<()>{
            self.verify_local()?;held.verify()?;session.verify()?;
            let store=self.anchor.verify_current_anchor()?;
            recheck_v2_current_group_on_store(&store,&session,group,&proof,held_group.sources())?;
            self.anchor.verify_current_anchor()?;session.verify()?;held.verify()?;self.verify_local()
        };
        recheck()?;
        let layout=CurrentDirectV2Layout{grant:self,held,group,source,proof:&proof};
        let value=consume(&layout,&recheck)?;recheck()?;Ok(value)
    }
}
