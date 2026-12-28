//! Explicit second generation for the existing authenticated one-folder batch.
//! New leaves require a fresh user-supplied prior catalog/baseline receipt.
//! Original profile and selection remain immutable; a separate sealed revision2
//! authorizes only the new held leaves. No auto-discovery, ordinary/V1 adoption,
//! replacement, retry, garbage collection, or raw singleton fallback.
use super::*;
use super::super::super::next::{NextScope,NextSourceOwner,NextSelectedOwner,reviewed_selection};
const NEXT_PROFILE:&str="packed-next-profile-sealed";
const NEXT_PROFILE_DOMAIN:&str="packed-data-explicit-folder-next-v1";
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct NextProfile{schema:u32,prior_profile_digest:String,scope:NextScope,sources:Vec<SourceWitness>}
fn open_prior(state:&Path,m:&str)->Result<(Public,CatalogKey,KeySuite,BatchProfile,BatchAuthority,String)>{
    let state=security::existing_dir(state)?;let _lease=RootLease::open(&state)?;let(lock,lock_id)=state_lock(&state,false)?;
    let wire=read_held(&state.join(PUBLIC))?;let public:Public=serde_json::from_slice(&wire)?;ensure!(public.schema==1&&digest(&public.repo_id)&&public.parameters.key_version==1,"packed next public profile invalid");
    let key=CatalogKey::new(m,&public.parameters,&public.binding,&public.repo_id)?;let sealed=read_held(&state.join(SEALED))?;let p:BatchProfile=key.open(BATCH_DOMAIN,"first",&sealed)?;
    ensure!(p.schema==1&&p.public==public&&p.state==state,"packed next requires the exact original folder-batch profile");
    let a=BatchAuthority::new(p.workspace.clone(),state,p.repository.clone(),p.folder.clone(),&public,p.selected.clone(),lock,lock_id)?;a.pin(&p,&wire,&sealed)?;let codec=KeySuite::new(m,&public.parameters,&public.binding)?;Ok((public,key,codec,p,a,hash(&sealed)))
}
fn validate_new(base:&BatchAuthority,rows:&[SourceWitness])->Result<()>{let mut paths:BTreeSet<String>=base.selected.iter().map(|(p,_)|p.to_ascii_lowercase()).collect();let mut ids:BTreeSet<String>=base.selected.iter().map(|(_,id)|id.clone()).collect();let mut physical=BTreeSet::new();let mut total=0u64;ensure!((2..=32).contains(&rows.len()),"packed next requires 2–32 new leaves");for s in rows{ensure!(valid_batch_path(&s.path)&&s.path.strip_prefix(&format!("{}/",base.folder)).is_some_and(valid_leaf)&&paths.insert(s.path.to_ascii_lowercase())&&digest(&s.logical_id)&&ids.insert(s.logical_id.clone())&&digest(&s.digest)&&!s.physical_id.is_empty()&&physical.insert(&s.physical_id)&&s.bytes<=immutable_pack::MAX_RECORD as u64,"packed next alias, path or source identity");total=total.checked_add(s.bytes).context("packed next size overflow")?;}ensure!(total<=MAX_BATCH_LOGICAL,"packed next aggregate extent");Ok(())}
struct NextAuthority{base:BatchAuthority,profile:NextProfile,pin:RefCell<Option<(String,String)>>}
impl NextAuthority{
    fn new(base:BatchAuthority,profile:NextProfile,prior_digest:&str)->Result<Self>{validate_new(&base,&profile.sources)?;ensure!(profile.schema==1&&profile.prior_profile_digest==prior_digest&&digest(prior_digest)&&profile.scope.repo_id==base.repo&&profile.scope.binding_id==crate::repository_key_codec::pack_binding(&base.binding)?&&profile.scope.revision==2&&profile.scope.selection_digest==reviewed_selection(2,&profile.sources)?&&digest(&profile.scope.prior_catalog_digest)&&digest(&profile.scope.prior_baseline_digest),"packed next profile scope mismatch");Ok(Self{base,profile,pin:RefCell::new(None)})}
    fn current(&self)->Result<()>{self.base.current()?;if let Some(pin)=self.pin.borrow().as_ref(){ensure!(pinned(&self.base.state.join(NEXT_PROFILE))?==*pin,"packed next sealed profile changed");}Ok(())}
    fn set_pin(&self,wire:&[u8])->Result<()>{let p=pinned(&self.base.state.join(NEXT_PROFILE))?;ensure!(p.1==hash(wire),"packed next profile readback changed");*self.pin.borrow_mut()=Some(p);self.current()}
    fn granted(&self)->bool{self.pin.borrow().is_some()&&self.current().is_ok()}
}
impl Authority for NextAuthority{
    fn root(&self,b:&Binding,r:&str,p:&Path)->bool{self.base.root(b,r,p)&&self.current().is_ok()}
    fn local_atomic(&self,p:&Path)->bool{self.base.local_atomic(p)&&self.current().is_ok()}
    fn all_packs(&self,b:&Binding)->bool{self.base.all_packs(b)&&self.current().is_ok()}
    fn fresh_packed_data_catalog(&self,b:&Binding,r:&str,p:&Path)->bool{self.root(b,r,p)}
    fn object(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.base.binding&&self.current().is_ok()&&(self.base.selected.iter().any(|(p,i)|p==path&&i==id)||self.granted()&&self.profile.sources.iter().any(|s|s.path==path&&s.logical_id==id))}
}
struct Owner<'a>{a:&'a NextAuthority,files:RefCell<Vec<BatchSource>>}
impl FreshSourceOwner for Owner<'_>{
    fn current_sources(&self)->Result<Option<Vec<SourceWitness>>>{ensure!(self.a.granted(),"packed next source scope unqualified");let files=self.files.borrow();for f in files.iter(){f.check()?;}let rows=files.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();ensure!(rows==self.a.profile.sources,"packed next source set changed");Ok(Some(rows))}
    fn verify_source_content(&self)->Result<Option<Vec<SourceWitness>>>{for f in self.files.borrow_mut().iter_mut(){f.bytes()?;}self.current_sources()}
}
impl NextSourceOwner for Owner<'_>{fn current_scope(&self)->Result<Option<NextScope>>{ensure!(self.a.granted(),"packed next scope unqualified");Ok(Some(self.a.profile.scope.clone()))}}
fn put_with_master(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(execute&&digest(prior_catalog)&&digest(prior_baseline),"packed next explicit execute/prior receipts required");
    let(public,key,codec,p,base,prior_profile_digest)=open_prior(state,m)?;absent(&base.state.join(NEXT_PROFILE))?;
    let paths=exact_paths(&base.folder,&leaves)?;ensure!(!paths.iter().any(|p|base.selected.iter().any(|(old,_)|old.eq_ignore_ascii_case(p))),"packed next existing selection collision");
    let selected=paths.into_iter().map(|p|Ok((p,fresh_id()?))).collect::<Result<Vec<_>>>()?;let held=open_sources(&base.workspace,&selected)?;
    let sources=held.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();let binding=crate::repository_key_codec::pack_binding(&public.binding)?;
    let profile=NextProfile{schema:1,prior_profile_digest:prior_profile_digest.clone(),scope:NextScope{repo_id:public.repo_id.clone(),binding_id:binding.clone(),prior_catalog_digest:prior_catalog.to_owned(),prior_baseline_digest:prior_baseline.to_owned(),revision:2,selection_digest:reviewed_selection(2,&sources)?},sources};
    let a=NextAuthority::new(base,profile,&prior_profile_digest)?;let session=FreshPackedCatalog::open(&a.base.repository,public.binding.clone(),&public.repo_id,&a,&key)?;
    ensure!(session.inspect_next()?==FirstStatus::Empty,"packed next previous attempt retained; inspect/no replay");let(_,ch,bh)=session.prior_for_next()?;ensure!(ch==prior_catalog&&bh==prior_baseline,"packed next prior receipt stale");
    // Retain all selected physical source handles while preparing the exact
    // same folder and inherited packing recipe; no changed recipe or scope.
    let mut held=held;let directory=hash(format!("packed-batch-directory/{}/{}",binding,a.base.folder_id).as_bytes());let parent=hash(format!("packed-batch-parent/{}",binding).as_bytes());let mut records=Vec::new();
    for f in &mut held{let bytes=f.bytes()?;let s=&f.witness;records.push(immutable_pack::prepare_scoped(s.logical_id.clone(),s.digest.clone(),1,1,binding.clone(),directory.clone(),Placement{parent_id:parent.clone(),temperature:1},Domain::Data,p.format,p.encrypted,p.encrypted.then_some(1),&bytes,&codec)?);}
    let(stages,entries)=PackBuilder::new(a.base.repository.join("stage"),p.target_bytes)?.build(Domain::Data,&records,GroupMode::Directory,&codec)?;let mut counts=BTreeMap::<String,usize>::new();for e in &entries{*counts.entry(e.pack_id.clone()).or_default()+=1;}ensure!(entries.len()==selected.len()&&counts.len()==stages.len(),"packed next grouping differs");
    if counts.values().any(|n|*n<2){ensure!(session.inspect_next()?==FirstStatus::Empty,"packed next singleton unexpectedly committed");return Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_next","status":"held_singleton_requires_separate_scope","catalog_mutated":false,"files":0,"automatic_sync":false}));}
    // Only explicit reviewed revision2 is persisted, never replace old profile.
    let wire=key.seal(NEXT_PROFILE_DOMAIN,"2",&a.profile)?;write_once(&a.base.state.join(NEXT_PROFILE),&wire)?;a.set_pin(&wire)?;
    let owner=Owner{a:&a,files:RefCell::new(held)};let proposal=fresh_id()?;
    #[cfg(test)] let status=session.attach_next(&owner,&codec,&proposal,&stages,entries,true,false)?;
    #[cfg(not(test))] let status=session.attach_next(&owner,&codec,&proposal,&stages,entries,true)?;
    if status!=FirstStatus::VerifiedBaseline{return Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_next","status":"held_retained_state","files":0,"automatic_sync":false}));}
    session.verify_next_scope(&a.profile.scope,&a.profile.sources)?;let mut rows=Vec::new();
    for source in &a.profile.sources{let selected=NextSelectedOwner{session:&session,path:source.path.clone(),id:source.logical_id.clone()};let observed=selected.current_selected()?.context("packed next readback absent")?;rows.push(serde_json::json!({"path":source.path,"logical_id":source.logical_id,"bytes":source.bytes,"logical_digest":source.digest,"pack_id":observed.anchor.pack.id,"pack_manifest_generation":observed.anchor.pack_manifest_generation,"sealed_manifest_digest":observed.anchor.sealed_manifest_digest}));}
    let first=&a.profile.sources[0];let selected=NextSelectedOwner{session:&session,path:first.path.clone(),id:first.logical_id.clone()};let current=selected.current_selected()?.context("packed next current absent")?;
    Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_next","status":"committed_baseline_observed","repository_id":public.repo_id,"prior_catalog_seal_digest":a.profile.scope.prior_catalog_digest,"prior_baseline_seal_digest":a.profile.scope.prior_baseline_digest,"ordinary_catalog_activated":false,"catalog_generation":current.catalog_generation,"catalog_seal_digest":current.catalog_seal_digest,"baseline_seal_digest":current.baseline_seal_digest,"files":rows.len(),"selected":rows,"automatic_sync":false}))
}
fn read_with_master(state:&Path,path:&str,output:&Path,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(execute&&valid_batch_path(path),"packed next explicit read requires path/execute");let(public,key,codec,_,base,prior_profile_digest)=open_prior(state,m)?;let wire=read_held(&base.state.join(NEXT_PROFILE))?;let profile:NextProfile=key.open(NEXT_PROFILE_DOMAIN,"2",&wire)?;let a=NextAuthority::new(base,profile,&prior_profile_digest)?;a.set_pin(&wire)?;
    let session=FreshPackedCatalog::open(&a.base.repository,public.binding.clone(),&public.repo_id,&a,&key)?;session.verify_next_scope(&a.profile.scope,&a.profile.sources)?;
    let id=a.base.selected.iter().find(|(p,_)|p==path).map(|(_,id)|id.clone()).or_else(||a.profile.sources.iter().find(|s|s.path==path).map(|s|s.logical_id.clone())).context("packed next path outside reviewed scope")?;
    let selected=NextSelectedOwner{session:&session,path:path.to_owned(),id:id.clone()};let output=security::new_path(output)?;ensure!([&a.base.workspace,&a.base.state,&a.base.repository].iter().all(|root|disjoint(root,&output)),"packed next output overlaps profile");let parent=RootLease::open(output.parent().context("packed next output parent")?)?;
    let expected=selected.current_selected()?.context("packed next selected owner absent")?;let bytes=read_selected_packed_data(&selected,&session.base,&codec,&public.repo_id,&a.profile.scope.binding_id,2,path,&id)?;parent.verify()?;a.current()?;absent(&output)?;
    let mut f=security::open_move_locked(&output,true)?;security::private_file_locked(&f)?;let physical=security::locked_id(&f)?;f.write_all(&bytes)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;let mut got=Vec::new();(&mut f).take(bytes.len() as u64+1).read_to_end(&mut got)?;security::locked_path_matches(&f,&output)?;ensure!(got==bytes&&security::locked_id(&f)?==physical,"packed next output readback uncertain");parent.verify()?;a.current()?;session.verify_next_scope(&a.profile.scope,&a.profile.sources)?;ensure!(selected.current_selected()?.as_ref()==Some(&expected),"packed next owner changed after read; inspect");
    Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_next","status":"verified_readback","repository_id":public.repo_id,"prior_catalog_seal_digest":a.profile.scope.prior_catalog_digest,"prior_baseline_seal_digest":a.profile.scope.prior_baseline_digest,"ordinary_catalog_activated":false,"pack_id":expected.anchor.pack.id,"catalog_generation":expected.catalog_generation,"catalog_seal_digest":expected.catalog_seal_digest,"baseline_seal_digest":expected.baseline_seal_digest,"pack_manifest_generation":expected.anchor.pack_manifest_generation,"sealed_manifest_digest":expected.anchor.sealed_manifest_digest,"path":path,"logical_id":id,"bytes":bytes.len(),"logical_digest":hash(&bytes),"output":output,"output_file_id":physical,"automatic_sync":false}))
}
pub(crate) fn cli_put_next(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{ensure!(execute,"packed next explicit execute required");let m=master()?;put_with_master(state,leaves,prior_catalog,prior_baseline,execute,&m)}
pub(crate) fn cli_read_next(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(execute,"packed next explicit execute required");let m=master()?;read_with_master(state,path,output,execute,&m)}
#[cfg(test)]
#[test]
fn explicit_folder_next_profile_appends_and_cold_reads_both_generations()->Result<()>{
    let root=tempfile::Builder::new().prefix("packed-next-cli-").tempdir()?.keep().canonicalize()?;let w=root.join("work");let folder=w.join("Docs");let state=root.join("state");let out=root.join("out");let parent=root.join("repo-parent");for p in [&w,&folder,&state,&out,&parent]{security::create_private(p)?;}
    for n in 1u8..=4{write_once(&folder.join(format!("{n}.bin")),&vec![n;8192])?;}write_once(&folder.join("excluded.bin"),b"excluded")?;
    let repo=parent.join("repo");let master="synthetic packed next CLI";let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["1.bin".into(),"2.bin".into()],8*1024*1024,Format::Gzip,true,true,master)?;ensure!(first["status"]=="committed_baseline_observed","fixture first");
    let ch=first["verified"]["catalog_seal_digest"].as_str().context("first catalog")?;let bh=first["verified"]["baseline_seal_digest"].as_str().context("first baseline")?;let next=vec!["3.bin".into(),"4.bin".into()];let sealed=read_held(&state.join(SEALED))?;
    assert!(put_with_master(&state,next.clone(),&hash(b"wrong"),bh,true,master).is_err());assert!(absent(&state.join(NEXT_PROFILE)).is_ok());assert!(put_with_master(&state,vec!["1.bin".into(),"3.bin".into()],ch,bh,true,master).is_err());assert!(absent(&state.join(NEXT_PROFILE)).is_ok());
    let result=put_with_master(&state,next.clone(),ch,bh,true,master)?;assert_eq!(result["status"],"committed_baseline_observed");assert_eq!(result["catalog_generation"],2);assert_eq!(result["files"],2);assert_eq!(read_held(&state.join(SEALED))?,sealed);assert!(put_with_master(&state,next,ch,bh,true,master).is_err());
    for n in [1u8,3]{let path=format!("Docs/{n}.bin");with_current_folder_layout(&state,&path,master,|proof,recheck|{assert!(proof.actual_pack());assert_eq!(proof.pack_members(),2);assert_eq!(proof.catalog_generation(),2);assert_eq!(proof.pack_manifest_generation(),if n==1{1}else{2});assert_eq!(proof.source_digest(),hash(&vec![n;8192]));recheck()})?;let dst=out.join(format!("{n}.bin"));let read=read_with_master(&state,&path,&dst,true,master)?;assert_eq!(read["catalog_generation"],2);assert_eq!(read["pack_manifest_generation"],if n==1{1}else{2});assert_eq!(fs::read(dst)?,vec![n;8192]);}
    assert!(read_batch_with_master(&state,"Docs/1.bin",&out.join("old-first.bin"),true,master).is_err());assert!(read_with_master(&state,"Docs/excluded.bin",&out.join("excluded.bin"),true,master).is_err());assert!(absent(&out.join("excluded.bin")).is_ok());assert_eq!(fs::read(folder.join("excluded.bin"))?,b"excluded");Ok(())
}

/// Actual current folder-batch layout. A retained second-generation attempt
/// never renders a first-generation current badge; cold history remains readable
/// only through its existing explicitly scoped read routes.
pub(crate) fn with_current_folder_layout<T>(state:&Path,path:&str,m:&str,use_proof:impl FnOnce(&layout::CurrentPackedLayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    ensure!(valid_batch_path(path),"packed folder layout path invalid");let(public,key,codec,p,base,prior_digest)=open_prior(state,m)?;
    match fs::symlink_metadata(base.state.join(NEXT_PROFILE)){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
            let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;ensure!(session.inspect_next()?==FirstStatus::Empty,"packed folder layout successor unresolved");
            let(cat,ch)=session.read_catalog()?;let(ack,_)=session.baseline(&cat,&ch)?;let id=base.selected.iter().find(|(p,_)|p==path).context("packed folder layout path not selected")?.1.clone();let source=ack.sources.iter().find(|s|s.path==path&&s.logical_id==id).context("packed folder layout source absent")?;
            let selected=SelectedOwner{session:&session,path:path.to_owned(),id};let anchors=cat.anchors.into_values().collect::<Vec<_>>();layout::with_proof(&session,&selected,&codec,&base.workspace,&p.workspace_id,&prior_digest,source,&anchors,use_proof)
        },
        Ok(_)=>{
            let wire=read_held(&base.state.join(NEXT_PROFILE))?;let profile:NextProfile=key.open(NEXT_PROFILE_DOMAIN,"2",&wire)?;let a=NextAuthority::new(base,profile,&prior_digest)?;a.set_pin(&wire)?;
            let session=FreshPackedCatalog::open(&a.base.repository,public.binding.clone(),&public.repo_id,&a,&key)?;session.verify_next_scope(&a.profile.scope,&a.profile.sources)?;
            let(prior,ch,_)=session.prior_for_next()?;let(old_ack,_)=session.baseline(&prior,&ch)?;
            let source=old_ack.sources.iter().chain(a.profile.sources.iter()).find(|s|s.path==path).context("packed folder layout path not selected")?;
            let selected=NextSelectedOwner{session:&session,path:path.to_owned(),id:source.logical_id.clone()};let anchors=session.current_layout_anchors(&a.profile.scope,&a.profile.sources)?;
            layout::with_proof(&session,&selected,&codec,&a.base.workspace,&p.workspace_id,&hash(&wire),source,&anchors,use_proof)
        },
        Err(e)=>Err(e.into()),
    }
}
