// Detached source-only Direct V2 -> Joint V3 provenance checker.
// Nothing here registers a root, creates a projection or writes a PKEY.
// The eventual E callback supplies a live opaque group proof and recheck;
// this module's serializable metadata is NEVER publication authority.
use super::*;
use std::io::{Seek,SeekFrom};

use crate::direct_s3_catalog_enrollment::{ReadonlyS3ProcessorGrant,CurrentDirectV2Layout};
use crate::remote_store::direct_s3_pack_split::CurrentV2ReadOnlyLayoutFact;


#[derive(Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="layout",rename_all="snake_case",deny_unknown_fields)]
enum DirectLayoutV1{
    Pack{members:usize,pack_id:String,manifest_digest:String},
    Split{primary_parts:usize,wire_bytes:u64,envelope_digest:String},
}
impl DirectLayoutV1{
    fn tag(&self)->&'static str{match self{
        Self::Pack{..}=>"direct_s3_v2_raw_pack_v1",
        Self::Split{..}=>"direct_s3_v2_raw_primary_split_v1",
    }}
    fn seal(&self)->&str{match self{
        Self::Pack{manifest_digest,..}=>manifest_digest,
        Self::Split{envelope_digest,..}=>envelope_digest,
    }}
    fn semantic_resources(&self)->[(u8,u16);2]{
        [ID1_INCLUDED_RESOURCE,match self{Self::Pack{..}=>ID5_PACK_RESOURCE,Self::Split{..}=>ID7_SPLIT_RESOURCE}]
    }
}

// Domain-distinct evidence; these fields intentionally do not reuse the old
// marker2 / marker4 layout tags or claim global cross-object atomicity.
// Local host generation and remote per-repository generation are distinct.
#[derive(Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectV2ProjectionProvenanceV1{
    schema:u32,
    binding_digest:String,
    direct_root_fid:String,
    owner_incarnation:String,
    remote_epoch:String,
    catalog_db_fid:String,
    qualification_prefix_digest:String,
    host_generation:u64,
    host_catalog_digest:String,
    operation_generation:u64,
    operation_catalog_digest:String,
    repository_generation:u64,
    operation:String,
    plan_digest:String,
    repository_id:String,
    physical_publication_digest:String,
    physical_host_ack_digest:String,
    receipt_digest:String,
    head_etag:String,
    relative_path:String,
    logical_id:String,
    source_fid:String,
    source_bytes:u64,
    source_digest:String,
    layout:DirectLayoutV1,
}
impl DirectV2ProjectionProvenanceV1{
    // Only from actual live local grant, held source and nonserializable CF
    // proof. The enclosing typed callback independently holds and rechecks
    // the same conditional remote head. This helper checks metadata joins;
    // returning it does not permit a PKEY or native write.
    fn inspect(live:&CurrentDirectV2Layout<'_, '_>)->Result<Self>{
        let(grant,held,group,source,proof)=(live.grant(),live.held(),live.group(),live.source(),live.group_proof());
        ensure!(std::ptr::eq(grant,held.grant()),"direct projection held grant mismatch");
        held.verify()?;
        let chain=grant.local_chain();
        ensure!(chain.groups().iter().any(|g|std::ptr::eq(g,group)),
            "direct projection group is not current held catalog");
        let held_group=held.groups().iter().find(|g|g.operation()==group.operation())
            .context("direct projection held group absent")?;
        ensure!(held_group.plan_digest()==group.plan_digest()&&held_group.sources().iter().any(|s|std::ptr::eq(s,source)),
            "direct projection source not from exact held group");
        let candidate=group.sources().iter().find(|s|s.relative()==source.relative())
            .context("direct projection source absent in committed group")?;
        ensure!(candidate.logical_id()==source.logical_id()&&candidate.physical_id()==source.physical_id()
            &&candidate.size()==source.size()&&candidate.hash()==source.hash(),
            "direct projection held source candidate drift");
        ensure!(proof.operation()==group.operation()&&proof.repository_id()==group.repository_id()
            &&proof.receipt_digest()==blake3::hash(group.receipt_raw()).to_hex().to_string()
            &&proof.sources().len()==group.sources().len(),
            "direct projection actual current group proof mismatch");
        let row=proof.sources().iter().find(|s|s.logical_id==source.logical_id())
            .context("direct projection current source proof absent")?;
        let local=source.digests()?;
        ensure!(row.bytes==local.bytes&&row.blake3==local.blake3&&row.sha256==local.sha256&&row.md5==local.md5
            &&row.sha1==local.sha1,"direct projection current source content mismatch");
        let layout=match proof.layout(){
            CurrentV2ReadOnlyLayoutFact::Pack(p)=>{
                ensure!(group.layout_kind()=="pack"&&(2..=8).contains(&p.member_count())
                    &&p.member_count()==group.sources().len()&&valid_digest_hex(p.pack_id())
                    &&valid_digest_hex(p.manifest_digest()),"direct projection actual Pack layout invalid");
                DirectLayoutV1::Pack{members:p.member_count(),pack_id:p.pack_id().to_owned(),manifest_digest:p.manifest_digest().to_owned()}
            }
            CurrentV2ReadOnlyLayoutFact::Split(p)=>{
                ensure!(group.layout_kind()=="split"&&group.sources().len()==1&&p.primary_parts()>=2
                    &&p.primary_parts()<=256&&p.wire_bytes()==source.size()&&!p.sidecar_present()
                    &&valid_digest_hex(p.envelope_digest()),"direct projection raw primary Split layout invalid");
                DirectLayoutV1::Split{primary_parts:p.primary_parts(),wire_bytes:p.wire_bytes(),envelope_digest:p.envelope_digest().to_owned()}
            }
        };
        let direct_root_fid=security::identity(grant.root_path(),true)?;
        parse_physical_id(&direct_root_fid)?;parse_physical_id(source.physical_id())?;parse_physical_id(chain.db_fid())?;
        ensure!(chain.generation()>=group.generation()&&group.generation()>0&&source.size()>0
            &&crate::model::valid_path(source.relative())&&!source.relative().is_empty(),"direct projection source/generation invalid");
        ensure!([chain.catalog_digest(),group.catalog_digest(),group.operation(),group.plan_digest(),group.repository_id(),
            group.publication_digest(),group.host_ack_digest(),proof.receipt_digest(),chain.qualification_prefix_digest(),
            grant.owner_incarnation(),grant.remote_epoch(),source.logical_id(),source.hash()].into_iter().all(valid_digest_hex),
            "direct projection provenance digest invalid");
        let etag=proof.head_etag();
        ensure!(!etag.is_empty()&&etag.len()<=256&&!etag.starts_with("W/")&&!etag.chars().any(char::is_control),
            "direct projection head validator invalid");
        held.verify()?;grant.verify_local()?;
        Ok(Self{schema:1,binding_digest:crate::repository_key_codec::pack_binding(grant.binding())?,
            direct_root_fid,owner_incarnation:grant.owner_incarnation().to_owned(),remote_epoch:grant.remote_epoch().to_owned(),
            catalog_db_fid:chain.db_fid().to_owned(),qualification_prefix_digest:chain.qualification_prefix_digest().to_owned(),
            host_generation:chain.generation(),host_catalog_digest:chain.catalog_digest().to_owned(),
            operation_generation:group.generation(),operation_catalog_digest:group.catalog_digest().to_owned(),repository_generation:1,
            operation:group.operation().to_owned(),plan_digest:group.plan_digest().to_owned(),repository_id:group.repository_id().to_owned(),
            physical_publication_digest:group.publication_digest().to_owned(),physical_host_ack_digest:group.host_ack_digest().to_owned(),
            receipt_digest:proof.receipt_digest().to_owned(),head_etag:etag.to_owned(),relative_path:source.relative().to_owned(),
            logical_id:source.logical_id().to_owned(),source_fid:source.physical_id().to_owned(),source_bytes:source.size(),
            source_digest:source.hash().to_owned(),layout})
    }
    fn canonical_digest(&self)->Result<String>{
        Ok(blake3::hash(&serde_json::to_vec(self)?).to_hex().to_string())
    }
}

// Read-only strict native ACK check, to be called only from the future
// dedicated owner binding + typed live callback. The expected provenance
// digest binds the Direct domain, not legacy marker2/4. This function cannot
// create or change an ACK and treats absent/legacy rows as HOLD.
fn verify_existing_direct_native_ack(owner:&JointV3RootOwner,live:&CurrentDirectV2Layout<'_, '_>,
    marker:&mut HeldDirectV2BindingMarker,recheck:&dyn Fn()->Result<()>,
    expected_projection_item_fid:&str,expected_ack_digest:&str)->Result<()>{
    recheck()?;marker.verify(owner,live)?;
    let p=DirectV2ProjectionProvenanceV1::inspect(live)?;
    owner.verify_live_owner()?;
    ensure!(valid_digest_hex(expected_ack_digest),"direct projection expected ACK invalid");
    let target=owner.sync_root().join(p.relative_path.replace('/',"\\"));
    let (canonical,relative,item_fid,volume,file)=owner.resolve_same_root_file(&target)?;
    ensure!(relative==p.relative_path&&item_fid==expected_projection_item_fid&&item_fid!=p.source_fid,
        "direct projection item identity differs");
    let mut held=fs::OpenOptions::new().read(true).share_mode(1)
        .custom_flags(0x00200000|0x00100000).open(&canonical)?;
    JointV3RootOwner::verify_held_sync_root_file(owner.sync_root(),&held,&canonical,&item_fid)?;
    held.seek(SeekFrom::Start(0))?;
    verify_guarded_projection_bytes(&mut held,&item_fid,p.source_bytes,&p.source_digest,&p.source_digest)?;
    let old=owner.read_stored_item(&item_fid)?.context("direct projection durable ACK absent")?;
    let semantic=p.layout.semantic_resources();
    let projected=project_v3_display_vector(&semantic)?;
    ensure!(old.layout_tag==p.layout.tag()&&old.catalog_generation==p.operation_generation
        &&old.source_digest==p.source_digest&&old.manifest_digest==p.layout.seal()
        &&old.catalog_digest==p.operation_catalog_digest&&old.baseline_digest==p.canonical_digest()?
        &&old.vector==projected&&old.ack_digest.as_deref()==Some(expected_ack_digest),
        "direct projection durable provenance/ACK mismatch");
    let (entries,digest)=owner.read_acknowledged_item(&canonical,&relative,volume,file,&old)?;
    ensure!(digest==expected_ack_digest&&verify_entries_match_vector(&entries,&projected)?==digest,
        "direct projection native ACK is not strict current projected vector");
    JointV3RootOwner::verify_held_sync_root_file(owner.sync_root(),&held,&canonical,&item_fid)?;
    held.seek(SeekFrom::Start(0))?;
    verify_guarded_projection_bytes(&mut held,&item_fid,p.source_bytes,&p.source_digest,&p.source_digest)?;
    owner.verify_live_owner()?;marker.verify(owner,live)?;recheck()
}
// Future dedicated owner binding record, compared against live held grant
// and qualified V3 owner. It contains no paths, keys, or credentials. The
// caller must hold the actual CREATE_NEW marker/owner lock; this checker
// neither creates that marker nor grants authority from its serialized bytes.
#[derive(Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectV2ProjectionBindingV1{
    schema:u32,
    direct_binding_digest:String,
    direct_root_fid:String,
    direct_owner:String,
    direct_epoch:String,
    qualification_prefix_digest:String,
    physical_roles:std::collections::BTreeMap<String,String>,
    projection_root_fid:String,
    projection_state_fid:String,
    projection_db_fid:String,
    projection_lock_fid:String,
    projection_registration:String,
    projection_owner_epoch:String,
}
fn disjoint_windows_components(a:&Path,b:&Path)->Result<bool>{
    use windows_sys::Win32::Globalization::{CompareStringOrdinal,CSTR_EQUAL};
    ensure!(a.is_absolute()&&b.is_absolute(),"direct projection role path not absolute");
    for(x,y)in a.components().zip(b.components()){
        let x:Vec<u16>=x.as_os_str().encode_wide().collect();let y:Vec<u16>=y.as_os_str().encode_wide().collect();
        let nx:i32=x.len().try_into()?;let ny:i32=y.len().try_into()?;
        let cmp=unsafe{CompareStringOrdinal(x.as_ptr(),nx,y.as_ptr(),ny,1)};
        ensure!(cmp!=0,"direct projection path comparison unavailable");
        if cmp!=CSTR_EQUAL{return Ok(true)}
    }
    // Equal common components means one path is an ancestor/equal.
    Ok(false)
}
impl DirectV2ProjectionBindingV1{
    fn inspect(owner:&JointV3RootOwner,grant:&ReadonlyS3ProcessorGrant)->Result<Self>{
        owner.verify_live_owner()?;grant.verify_local()?;
        let anchor=grant.projection_anchor()?;
        let projection_root=owner.sync_root();
        let projection_state=owner.state_dir();
        ensure!(projection_root.is_absolute()&&projection_state.is_absolute()
            &&disjoint_windows_components(projection_root,projection_state)?,
            "direct dedicated V3 owner paths overlap");
        let mut physical_roles=std::collections::BTreeMap::new();
        let mut fids=BTreeSet::new();
        let expected_roles=std::collections::BTreeMap::from([
            ("root",true),("state",true),("work",true),("work_lock",false),("state_lock",false),
            ("draft_intent",false),("draft_database",false),("storage",false),("qualification_dir",true),
            ("qualification_journal",false),("catalog_dir",true),("catalog_marker",false),("catalog_db",false),
            ("physical_dir",true),("physical_journal",false)]);
        ensure!(anchor.roles().len()==expected_roles.len(),"direct dedicated binding physical role census");
        for role in anchor.roles(){
            let path=role.path();
            ensure!(path.is_absolute()&&expected_roles.get(role.name())==Some(&role.is_dir())
                &&disjoint_windows_components(path,projection_root)?
                &&disjoint_windows_components(path,projection_state)?
                &&!role.name().is_empty()&&role.name().len()<=64
                &&role.name().bytes().all(|c|c.is_ascii_lowercase()||c==b'_')
                &&physical_roles.insert(role.name().to_owned(),role.fid().to_owned()).is_none()
                &&fids.insert(role.fid().to_owned()),
                "direct dedicated binding physical role alias/overlap");
            parse_physical_id(role.fid())?;
        }
        let root_fid=owner.root_physical_id().to_owned();
        let state_fid=security::identity(projection_state,true)?;
        let db_fid=security::identity(&projection_state.join(OWNER_DB_FILE),false)?;
        let lock_fid=owner.owner_lock_id.clone();
        for fid in [&root_fid,&state_fid,&db_fid,&lock_fid]{
            parse_physical_id(fid)?;
            ensure!(fids.insert(fid.clone()),"direct and dedicated V3 physical role alias");
        }
        ensure!(anchor.root_path()==grant.root_path()&&anchor.binding()==grant.binding()
            &&anchor.owner_incarnation()==grant.owner_incarnation()&&anchor.remote_epoch()==grant.remote_epoch()
            &&physical_roles.get("root").is_some_and(|fid|fid==anchor.root_fid())
            &&physical_roles.get("catalog_db").is_some_and(|fid|fid==grant.local_chain().db_fid())
            &&physical_roles.contains_key("physical_journal"),
            "direct dedicated binding actual grant anchor drift");
        owner.verify_live_owner()?;anchor.verify()?;
        Ok(Self{schema:1,direct_binding_digest:crate::repository_key_codec::pack_binding(anchor.binding())?,
            direct_root_fid:anchor.root_fid().to_owned(),direct_owner:anchor.owner_incarnation().to_owned(),
            direct_epoch:anchor.remote_epoch().to_owned(),qualification_prefix_digest:anchor.qualification_prefix_digest().to_owned(),
            physical_roles,projection_root_fid:root_fid,projection_state_fid:state_fid,projection_db_fid:db_fid,
            projection_lock_fid:lock_fid,projection_registration:owner.registration_generation_hex(),
            projection_owner_epoch:owner.owner_epoch_hex()})
    }
    fn canonical_bytes(&self)->Result<Vec<u8>>{
        let bytes=serde_json::to_vec(self)?;
        ensure!(!bytes.is_empty()&&bytes.len()<=16*1024,"direct dedicated binding marker extent");
        Ok(bytes)
    }
    // Exact stored marker bytes + live physical owner/anchor equality.
    // The actual caller must retain the marker FID/handle through native ACK;
    // a raw byte slice itself is never a substitute for that ownership fence.
    fn verify_existing_marker(raw:&[u8],owner:&JointV3RootOwner,grant:&ReadonlyS3ProcessorGrant)->Result<Self>{
        let current=Self::inspect(owner,grant)?;
        ensure!(raw==current.canonical_bytes()?,"direct dedicated projection binding changed");
        Ok(current)
    }
}

// Exact existing marker handle only. The marker is future CREATE_NEW
// admission evidence, not an adoption route. No absent-marker fallback.
const DIRECT_BINDING_MARKER:&str="joint-v3-direct-v2-projection-v1.binding";
struct HeldDirectV2BindingMarker{path:PathBuf,file:File,id:String,raw:Vec<u8>}
impl HeldDirectV2BindingMarker{
    fn verify_resident_named(file:&File,path:&Path,id:&str,bytes:u64)->Result<()>{
        let named=fs::symlink_metadata(path)?;let held=file.metadata()?;
        ensure!(named.is_file()&&held.is_file()
            &&named.file_attributes()&RESIDENT_FORBIDDEN_ATTRS==0
            &&held.file_attributes()&RESIDENT_FORBIDDEN_ATTRS==0
            &&(1..=16*1024).contains(&bytes)&&named.len()==bytes&&held.len()==bytes,
            "direct binding marker not ordinary resident exact extent");
        security::private_file_locked(file)?;security::locked_path_matches(file,path)?;
        ensure!(security::locked_id(file)?==id&&security::identity(path,false)?==id,
            "direct binding marker named and held identity differ");
        Ok(())
    }
    fn open(owner:&JointV3RootOwner,live:&CurrentDirectV2Layout<'_, '_>)->Result<Self>{
        owner.verify_live_owner()?;live.grant().verify_local()?;
        let path=owner.state_dir().join(DIRECT_BINDING_MARKER);
        let mut file=fs::OpenOptions::new().read(true).share_mode(1)
            .custom_flags(0x00200000|0x00100000).open(&path)?;
        security::private_file_locked(&file)?;
        security::locked_path_matches(&file,&path)?;
        let id=security::locked_id(&file)?;
        Self::verify_resident_named(&file,&path,&id,file.metadata()?.len())?;
        let mut raw=Vec::new();(&mut file).take(16*1024+1).read_to_end(&mut raw)?;
        ensure!(!raw.is_empty()&&raw.len()<=16*1024&&file.metadata()?.len()==raw.len() as u64,
            "direct dedicated binding exact held marker extent");
        let mut held=Self{path,file,id,raw};held.verify(owner,live)?;Ok(held)
    }
    fn verify(&mut self,owner:&JointV3RootOwner,live:&CurrentDirectV2Layout<'_, '_>)->Result<()>{
        owner.verify_live_owner()?;
        ensure!(self.path==owner.state_dir().join(DIRECT_BINDING_MARKER),"direct binding marker path drift");
        security::private_file_locked(&self.file)?;security::locked_path_matches(&self.file,&self.path)?;
        ensure!(security::locked_id(&self.file)?==self.id&&self.file.metadata()?.len()==self.raw.len() as u64,
            "direct held marker identity/extent drift");
        Self::verify_resident_named(&self.file,&self.path,&self.id,self.raw.len() as u64)?;
        self.file.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();(&mut self.file).take(16*1024+1).read_to_end(&mut raw)?;
        ensure!(raw==self.raw,"direct held marker changed");
        Self::verify_resident_named(&self.file,&self.path,&self.id,self.raw.len() as u64)?;
        let binding=DirectV2ProjectionBindingV1::verify_existing_marker(&raw,owner,live.grant())?;
        ensure!(binding.projection_root_fid!=self.id&&binding.projection_state_fid!=self.id
            &&binding.projection_db_fid!=self.id&&binding.projection_lock_fid!=self.id
            &&!binding.physical_roles.values().any(|fid|fid==&self.id),"direct binding marker physical alias");
        security::locked_path_matches(&self.file,&self.path)?;
        ensure!(security::locked_id(&self.file)?==self.id,"direct binding marker identity changed");
        Ok(())
    }
}

#[path="explorer_joint_v3_direct_attempt.rs"] mod attempt;
