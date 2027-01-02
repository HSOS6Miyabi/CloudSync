//! Callback-scoped actual packed Data layout observation, never an Explorer
//! publication or registration grant. Current sealed catalog+baseline, exact
//! resident original and independently verified packed record are mandatory.
use super::*;
use std::cell::RefCell;
pub struct CurrentPackedLayoutProof<'a>{
    observation:&'a SelectedPackedCatalogObservation,source:&'a SourceWitness,
    workspace_id:&'a str,profile_digest:&'a str,binding:&'a str,siblings:usize,
    predecessor:Option<(String,String)>,
}
impl CurrentPackedLayoutProof<'_>{
    pub fn repository_id(&self)->&str{&self.observation.anchor.repo_id}
    pub fn binding_id(&self)->&str{self.binding}
    pub fn owner_incarnation(&self)->&str{&self.observation.owner_incarnation}
    pub fn catalog_generation(&self)->u64{self.observation.catalog_generation}
    pub fn catalog_seal_digest(&self)->&str{&self.observation.catalog_seal_digest}
    pub fn baseline_seal_digest(&self)->&str{&self.observation.baseline_seal_digest}
    pub fn previous_catalog_seal_digest(&self)->Option<&str>{self.predecessor.as_ref().map(|p|p.0.as_str())}
    pub fn previous_baseline_seal_digest(&self)->Option<&str>{self.predecessor.as_ref().map(|p|p.1.as_str())}
    pub fn profile_digest(&self)->&str{self.profile_digest}
    pub fn workspace_file_id(&self)->&str{self.workspace_id}
    pub fn source_file_id(&self)->&str{&self.source.physical_id}
    pub fn source_digest(&self)->&str{&self.source.digest}
    pub fn source_bytes(&self)->u64{self.source.bytes}
    pub fn path(&self)->&str{&self.source.path}
    pub fn logical_id(&self)->&str{&self.source.logical_id}
    pub fn pack_id(&self)->&str{&self.observation.anchor.pack.id}
    pub fn pack_manifest_generation(&self)->u64{self.observation.anchor.pack_manifest_generation}
    pub fn sealed_manifest_digest(&self)->&str{&self.observation.anchor.sealed_manifest_digest}
    pub fn stored_range(&self)->(u64,u64,&str){let e=&self.observation.anchor.entry;(e.offset,e.stored_len,&e.stored_digest)}
    pub fn pack_members(&self)->usize{self.siblings}
    pub fn actual_pack(&self)->bool{self.siblings>=2}
}
fn parent(path:&str)->&str{path.rsplit_once('/').map_or("",|(p,_)|p)}
fn verify_members(a:&PackedDataAnchorSuccessor,m:&Manifest,anchors:&[PackedDataAnchorSuccessor])->Result<usize>{
    let mut count=0usize;let mut seen=BTreeSet::new();let mut names=BTreeSet::new();
    for e in m.entries.values().filter(|e|e.pack_id==a.pack.id){
        ensure!(e.identity.domain==Domain::Data,"packed layout mixed domain");
        let mut matches=anchors.iter().filter(|v|v.entry.identity.logical_id==e.identity.logical_id);
        let sibling=matches.next().context("packed layout member absent from current catalog")?;sibling.validate()?;
        ensure!(matches.next().is_none()&&sibling.entry==*e&&sibling.pack==a.pack&&sibling.pack_manifest_generation==a.pack_manifest_generation&&sibling.sealed_manifest_digest==a.sealed_manifest_digest&&parent(&sibling.origin_path)==parent(&a.origin_path)&&seen.insert(&sibling.entry.identity.logical_id)&&names.insert(sibling.origin_path.to_ascii_lowercase()),"packed layout member association/alias changed");
        count+=1;
    }
    ensure!(count>=2&&seen.iter().any(|id|*id==&a.entry.identity.logical_id)&&anchors.iter().filter(|v|v.pack.id==a.pack.id).count()==count,"packed layout not a committed sibling aggregate");Ok(count)
}
pub(super) fn with_proof<T,A:Authority>(session:&FreshPackedCatalog<'_,A>,owner:&impl PackedCatalogReadOwner,codec:&impl RecordCodec,workspace:&Path,workspace_id:&str,profile_digest:&str,source:&SourceWitness,anchors:&[PackedDataAnchorSuccessor],
    use_proof:impl FnOnce(&CurrentPackedLayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    session.guard()?;ensure!(digest(profile_digest)&&!workspace_id.is_empty()&&valid_path(&source.path)&&digest(&source.digest)&&source.bytes<=immutable_pack::MAX_RECORD as u64,"packed layout source scope");
    let b=session.base.pack_binding()?;let observed=owner.current_selected()?.context("packed layout current selection absent")?;let a=&observed.anchor;a.validate()?;
    ensure!(observed.live_path==source.path&&a.origin_path==source.path&&a.entry.identity.logical_id==source.logical_id&&a.entry.identity.plain_digest==source.digest&&a.entry.identity.plain_len==source.bytes&&a.repo_id==session.base.marker.repo_id&&a.entry.identity.binding_id==b,"packed layout baseline/source differs");
    // The actual generation2 selected observation was authenticated against
    // its historical first catalog by the current owner. Expose the exact
    // held predecessor pair rather than infer authority from a greater number.
    let predecessor=match observed.catalog_generation {1=>None,2=>{let(_,c,b)=session.prior_for_next()?;Some((c,b))},_=>anyhow::bail!("packed proof unsupported generation")};
    let path=workspace.join(source.path.replace('/',"\\"));ensure!(path.canonicalize()?==path,"packed layout original path spelling changed");let file=RefCell::new(cli::open_resident_source_for_layout(&path)?);
    let check=||->Result<()>{
        session.guard()?;ensure!(session.base.latest_pack()?==observed.catalog_generation&&repository::latest(&session.catalog_dir())?==observed.catalog_generation&&security::identity(workspace,true)?==workspace_id&&owner.current_selected()?.as_ref()==Some(&observed),"packed layout current owner changed");
        let mut f=file.borrow_mut();security::locked_path_matches(&f,&path)?;ensure!(cli::resident(&f.metadata()?)&&security::locked_id(&f)?==source.physical_id&&f.metadata()?.len()==source.bytes,"packed layout original physical identity/extent changed");
        f.seek(SeekFrom::Start(0))?;let mut bytes=Vec::new();(&mut *f).take(source.bytes+1).read_to_end(&mut bytes)?;security::locked_path_matches(&f,&path)?;ensure!(bytes.len() as u64==source.bytes&&hash(&bytes)==source.digest&&cli::resident(&f.metadata()?)&&security::locked_id(&f)?==source.physical_id,"packed layout original bytes changed");
        Ok(())
    };
    check()?;let sealed=session.base.read_manifest(a.pack_manifest_generation)?;ensure!(hash(&sealed)==a.sealed_manifest_digest&&codec.authenticated_manifest(),"packed layout manifest seal changed");
    let manifest=codec.open_manifest(&sealed,a.pack_manifest_generation)?;immutable_pack::validate_manifest(&manifest)?;ensure!(manifest.generation==a.pack_manifest_generation&&manifest.binding_id==b&&manifest.packs.get(&a.pack.id)==Some(&a.pack)&&manifest.entries.get(&format!("data:{}",source.logical_id))==Some(&a.entry),"packed layout manifest descriptor differs");
    let siblings=verify_members(a,&manifest,anchors)?;
    let packed=read_selected_packed_data(owner,&session.base,codec,&session.base.marker.repo_id,&b,observed.catalog_generation,&source.path,&source.logical_id)?;
    ensure!(packed.len() as u64==source.bytes&&hash(&packed)==source.digest,"packed layout selected packed record differs");check()?;
    let recheck=||->Result<()>{check()?;if let Some((c,b))=&predecessor{let(_,actual_c,actual_b)=session.prior_for_next()?;ensure!(&actual_c==c&&&actual_b==b,"packed proof predecessor drift");}ensure!(session.base.read_manifest(a.pack_manifest_generation)?==sealed,"packed layout manifest changed");let bytes=read_selected_packed_data(owner,&session.base,codec,&session.base.marker.repo_id,&b,observed.catalog_generation,&source.path,&source.logical_id)?;ensure!(hash(&bytes)==source.digest&&bytes.len() as u64==source.bytes,"packed layout record changed");check()};
    let proof=CurrentPackedLayoutProof{observation:&observed,source,workspace_id,profile_digest,binding:&b,siblings,predecessor:predecessor.clone()};let result=use_proof(&proof,&recheck)?;recheck()?;Ok(result)
}

pub(super) fn with_live_proof<T,A:Authority>(
    session:&FreshPackedCatalog<'_,A>,
    owner:&impl PackedCatalogReadOwner,
    codec:&impl RecordCodec,
    workspace:&Path,
    workspace_id:&str,
    profile_digest:&str,
    source:&SourceWitness,
    live_anchors:&[(String,PackedDataAnchorSuccessor)],
    use_proof:impl FnOnce(&CurrentPackedLayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>,
)->Result<T>{
    session.guard()?;
    ensure!(digest(profile_digest)&&!workspace_id.is_empty()&&valid_path(&source.path)&&digest(&source.digest)&&source.bytes<=immutable_pack::MAX_RECORD as u64,"packed live layout source scope");
    let b=session.base.pack_binding()?;
    let observed=owner.current_selected()?.context("packed live layout current selection absent")?;
    let a=&observed.anchor;a.validate()?;
    ensure!(observed.live_path==source.path&&parent(&observed.live_path)==parent(&a.origin_path)&&a.entry.identity.logical_id==source.logical_id&&a.entry.identity.plain_digest==source.digest&&a.entry.identity.plain_len==source.bytes&&a.repo_id==session.base.marker.repo_id&&a.entry.identity.binding_id==b,"packed live layout baseline/source differs");
    let predecessor=if observed.catalog_generation==2{session.prior_for_next().ok().map(|(_,c,b)|(c,b))}else{None};
    let path=workspace.join(source.path.replace('/',"\\"));
    ensure!(path.canonicalize()?==path,"packed live layout original path spelling changed");
    let file=RefCell::new(cli::open_resident_source_for_layout(&path)?);
    let check=||->Result<()>{
        session.guard()?;
        ensure!(repository::latest(&session.catalog_dir())?==observed.catalog_generation&&session.base.latest_pack()?>=a.pack_manifest_generation&&security::identity(workspace,true)?==workspace_id&&owner.current_selected()?.as_ref()==Some(&observed),"packed live layout current owner changed");
        let mut f=file.borrow_mut();security::locked_path_matches(&f,&path)?;
        ensure!(cli::resident(&f.metadata()?)&&security::locked_id(&f)?==source.physical_id&&f.metadata()?.len()==source.bytes,"packed live layout original physical identity/extent changed");
        f.seek(SeekFrom::Start(0))?;let mut bytes=Vec::new();(&mut *f).take(source.bytes+1).read_to_end(&mut bytes)?;security::locked_path_matches(&f,&path)?;
        ensure!(bytes.len() as u64==source.bytes&&hash(&bytes)==source.digest&&cli::resident(&f.metadata()?)&&security::locked_id(&f)?==source.physical_id,"packed live layout original bytes changed");
        Ok(())
    };
    check()?;
    let sealed=session.base.read_manifest(a.pack_manifest_generation)?;
    ensure!(hash(&sealed)==a.sealed_manifest_digest&&codec.authenticated_manifest(),"packed live layout manifest seal changed");
    let manifest=codec.open_manifest(&sealed,a.pack_manifest_generation)?;
    immutable_pack::validate_manifest(&manifest)?;
    ensure!(manifest.generation==a.pack_manifest_generation&&manifest.binding_id==b&&manifest.packs.get(&a.pack.id)==Some(&a.pack)&&manifest.entries.get(&format!("data:{}",source.logical_id))==Some(&a.entry),"packed live layout manifest descriptor differs");
    let mut live_count=0usize;let mut seen_ids=BTreeSet::new();let mut seen_names=BTreeSet::new();
    for(live_path,sibling)in live_anchors.iter().filter(|(_,v)|v.pack.id==a.pack.id){
        sibling.validate()?;
        let me=manifest.entries.get(&format!("data:{}",sibling.entry.identity.logical_id)).context("packed live layout member absent from pack manifest")?;
        ensure!(sibling.entry.identity.domain==Domain::Data&&&sibling.entry==me&&sibling.pack==a.pack&&sibling.pack_manifest_generation==a.pack_manifest_generation&&sibling.sealed_manifest_digest==a.sealed_manifest_digest&&parent(live_path)==parent(&observed.live_path)&&parent(&sibling.origin_path)==parent(&a.origin_path)&&seen_ids.insert(&sibling.entry.identity.logical_id)&&seen_names.insert(live_path.to_ascii_lowercase()),"packed live layout member association/alias changed");
        live_count+=1;
    }
    ensure!(live_count>=2&&seen_ids.contains(&a.entry.identity.logical_id),"packed live layout lacks >=2 live same-pack Data members");
    let fence=||->Result<()>{ensure!(owner.current_selected()?.as_ref()==Some(&observed),"packed live layout owner changed");Ok(())};
    let packed=immutable_pack::read_bound_data_record(&session.base,&b,a.pack_manifest_generation,&a.sealed_manifest_digest,&a.entry,&a.pack,codec,fence)?;
    ensure!(packed.len() as u64==source.bytes&&hash(&packed)==source.digest,"packed live layout selected packed record differs");
    check()?;
    let recheck=||->Result<()>{
        check()?;
        if let Some((c,b))=&predecessor{let(_,actual_c,actual_b)=session.prior_for_next()?;ensure!(&actual_c==c&&&actual_b==b,"packed live proof predecessor drift");}
        ensure!(session.base.read_manifest(a.pack_manifest_generation)?==sealed,"packed live layout manifest changed");
        let bytes=immutable_pack::read_bound_data_record(&session.base,&b,a.pack_manifest_generation,&a.sealed_manifest_digest,&a.entry,&a.pack,codec,fence)?;
        ensure!(hash(&bytes)==source.digest&&bytes.len() as u64==source.bytes,"packed live layout record changed");
        check()
    };
    let proof=CurrentPackedLayoutProof{observation:&observed,source,workspace_id,profile_digest,binding:&b,siblings:live_count,predecessor:predecessor.clone()};
    let result=use_proof(&proof,&recheck)?;recheck()?;Ok(result)
}