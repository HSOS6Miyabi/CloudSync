//! Test-only scheduler replacement dispatch qualification. No actual scheduler
//! switches route until the replacement product tests are accepted. This owns
//! the current folder/state locks and exact resident source handles across the
//! callback, but never writes a replacement intent or authorizes a retry.
use super::*;
use super::super::super::super::replacement::{ReplacementScope,exact_sources};
const POLICY:&str="packed-replacement-scheduler-policy";
const DOMAIN:&str="packed-data-replacement-scheduler-policy-v1";
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct Policy{schema:u32,enabled:bool,prior_profile_digest:String,scope:ReplacementScope,changed_path:String,sibling_path:String}
fn validate(base:&BatchAuthority,p:&Policy,prior_digest:&str)->Result<()>{
    let s=&p.scope;ensure!(p.schema==1&&p.enabled&&p.prior_profile_digest==prior_digest&&digest(prior_digest)&&s.repo_id==base.repo&&s.binding_id==cloudsync_formats::repository_key_codec::pack_binding(&base.binding)?&&digest(&s.prior_catalog)&&digest(&s.prior_baseline)&&s.changed_id!=s.sibling_id&&valid_batch_path(&p.changed_path)&&valid_batch_path(&p.sibling_path)&&p.changed_path.strip_prefix(&format!("{}/",base.folder)).is_some_and(valid_leaf)&&p.sibling_path.strip_prefix(&format!("{}/",base.folder)).is_some_and(valid_leaf)&&!p.changed_path.eq_ignore_ascii_case(&p.sibling_path),"replacement scheduler policy identity differs");
    ensure!(base.selected.iter().any(|(path,id)|path==&p.changed_path&&id==&s.changed_id)&&base.selected.iter().any(|(path,id)|path==&p.sibling_path&&id==&s.sibling_id),"replacement scheduler approved pair outside prior selection");Ok(())
}
fn no_other_route(base:&BatchAuthority)->Result<()>{absent(&base.state.join(NEXT_PROFILE))?;absent(&base.state.join(replacement_cli::PROFILE))?;absent(&base.state.join(scheduler::SCHEDULER_PROFILE))?;Ok(())}
struct ApprovedDispatch<'a>{policy:&'a Policy,scope:&'a ReplacementScope,sources:&'a [SourceWitness],policy_digest:&'a str}
impl ApprovedDispatch<'_>{
    fn changed_path(&self)->&str{&self.policy.changed_path}
    fn sibling_path(&self)->&str{&self.policy.sibling_path}
    fn prior_catalog(&self)->&str{&self.scope.prior_catalog}
    fn prior_baseline(&self)->&str{&self.scope.prior_baseline}
    fn sources(&self)->&[SourceWitness]{self.sources}
    fn policy_digest(&self)->&str{self.policy_digest}
}
#[derive(Debug,PartialEq,Eq)]
enum Dispatch<T>{WaitingNoChange,HeldExistingSourceChanged,Ready(T)}
fn with_dispatch<T>(state:&Path,m:&str,callback:impl FnOnce(&ApprovedDispatch<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<Dispatch<T>>{
    let(public,key,_,base,prior_digest)=open_prior(state,m)?;no_other_route(&base)?;let file=base.state.join(POLICY);let wire=read_held(&file)?;let p:Policy=key.open(DOMAIN,"1",&wire)?;validate(&base,&p,&prior_digest)?;let pin=pinned(&file)?;ensure!(pin.1==hash(&wire),"replacement scheduler policy drift");
    let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;ensure!(session.inspect_replacement()?==FirstStatus::Empty,"replacement scheduler unresolved attempt or head");let(prior,ch,bh)=session.prior_for_next()?;let(old,_)=session.baseline(&prior,&ch)?;ensure!(ch==p.scope.prior_catalog&&bh==p.scope.prior_baseline,"replacement scheduler prior seal drift");
    let held=match open_sources(&base.workspace,&base.selected){Ok(h)=>h,Err(_)=>return Ok(Dispatch::HeldExistingSourceChanged)};let rows=held.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();
    if rows==old.sources{return Ok(Dispatch::WaitingNoChange)}
    if exact_sources(&old.sources,&rows,&p.scope).is_err(){return Ok(Dispatch::HeldExistingSourceChanged)}
    let held=RefCell::new(held);let check=||->Result<()>{base.current()?;no_other_route(&base)?;ensure!(session.inspect_replacement()?==FirstStatus::Empty&&pinned(&file)?==pin,"replacement scheduler dispatch owner changed");let(_,c,b)=session.prior_for_next()?;ensure!(c==ch&&b==bh,"replacement scheduler prior head changed");
        let mut files=held.borrow_mut();for f in files.iter_mut(){f.bytes()?;}ensure!(files.iter().map(|f|f.witness.clone()).collect::<Vec<_>>()==rows,"replacement scheduler current source witness drift");Ok(())};
    check()?;let proof=ApprovedDispatch{policy:&p,scope:&p.scope,sources:&rows,policy_digest:&pin.1};let result=callback(&proof,&check)?;check()?;Ok(Dispatch::Ready(result))
}
// Synthetic policy setup only. No public or ordinary scheduler config writer.
fn install_fixture_policy(state:&Path,changed:&str,sibling:&str,ch:&str,bh:&str,m:&str)->Result<()>{
    let(public,key,_,base,prior_digest)=open_prior(state,m)?;no_other_route(&base)?;let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;ensure!(session.inspect_replacement()?==FirstStatus::Empty,"fixture replacement scheduler not pristine");let(_,c,b)=session.prior_for_next()?;ensure!(c==ch&&b==bh,"fixture policy prior mismatch");
    let changed_path=format!("{}/{}",base.folder,changed);let sibling_path=format!("{}/{}",base.folder,sibling);let changed_id=base.selected.iter().find(|(p,_)|p==&changed_path).context("fixture changed not selected")?.1.clone();let sibling_id=base.selected.iter().find(|(p,_)|p==&sibling_path).context("fixture sibling not selected")?.1.clone();
    let policy=Policy{schema:1,enabled:true,prior_profile_digest:prior_digest.clone(),scope:ReplacementScope{repo_id:public.repo_id.clone(),binding_id:cloudsync_formats::repository_key_codec::pack_binding(&public.binding)?,prior_catalog:c,prior_baseline:b,changed_id,sibling_id},changed_path,sibling_path};validate(&base,&policy,&prior_digest)?;
    let file=base.state.join(POLICY);write_once(&file,&key.seal(DOMAIN,"1",&policy)?)?;ensure!(key.open::<Policy>(DOMAIN,"1",&read_held(&file)?)?==policy,"fixture policy readback");Ok(())
}
#[test]
fn replacement_scheduler_dispatch_only_exact_approved_changed_and_unchanged_pair()->Result<()>{
    let root=tempfile::Builder::new().prefix("packed-dispatch-").tempdir()?.keep().canonicalize()?;let w=root.join("w");let folder=w.join("Docs");let state=root.join("s");let parent=root.join("p");for p in [&w,&folder,&state,&parent]{security::create_private(p)?;}for n in 1u8..=3{write_once(&folder.join(format!("{n}.bin")),&vec![n;8192])?;}write_once(&folder.join("excluded.bin"),b"excluded")?;
    let repo=parent.join("r");let master="synthetic replacement dispatch";let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["1.bin".into(),"2.bin".into(),"3.bin".into()],8*1024*1024,Format::Gzip,true,true,master)?;ensure!(first["status"]=="committed_baseline_observed","fixture first catalog");let ch=first["verified"]["catalog_seal_digest"].as_str().context("first catalog")?;let bh=first["verified"]["baseline_seal_digest"].as_str().context("first baseline")?;
    assert!(with_dispatch(&state,master,|_,_|Ok(())).is_err());assert!(install_fixture_policy(&state,"1.bin","excluded.bin",ch,bh,master).is_err());install_fixture_policy(&state,"1.bin","2.bin",ch,bh,master)?;
    assert_eq!(with_dispatch(&state,master,|_,_|Ok(()))?,Dispatch::WaitingNoChange);
    let changed=folder.join("1.bin");let physical=security::identity(&changed,false)?;let mut file=fs::OpenOptions::new().write(true).open(&changed)?;file.write_all(&[9])?;file.sync_all()?;drop(file);assert_eq!(security::identity(&changed,false)?,physical);
    assert_eq!(with_dispatch(&state,master,|proof,recheck|{assert_eq!(proof.changed_path(),"Docs/1.bin");assert_eq!(proof.sibling_path(),"Docs/2.bin");assert_eq!(proof.prior_catalog(),ch);assert_eq!(proof.prior_baseline(),bh);assert_eq!(proof.sources().len(),3);assert_eq!(proof.sources()[0].physical_id,physical);assert!(digest(proof.policy_digest()));recheck()})?,Dispatch::Ready(()));
    let mut peer=fs::OpenOptions::new().write(true).open(folder.join("3.bin"))?;peer.write_all(&[8])?;peer.sync_all()?;drop(peer);assert_eq!(with_dispatch(&state,master,|_,_|Ok(()))?,Dispatch::HeldExistingSourceChanged);
    let mut peer=fs::OpenOptions::new().write(true).open(folder.join("3.bin"))?;peer.write_all(&vec![3u8;8192])?;peer.sync_all()?;drop(peer);fs::remove_file(folder.join("2.bin"))?;assert_eq!(with_dispatch(&state,master,|_,_|Ok(()))?,Dispatch::HeldExistingSourceChanged);
    assert_eq!(repository::latest(&repo.join("pack-generations"))?,1);assert_eq!(repository::latest(&repo.join("catalog-generations"))?,1);assert!(absent(&state.join(replacement_cli::PROFILE)).is_ok());assert!(absent(&state.join(NEXT_PROFILE)).is_ok());assert_eq!(fs::read(folder.join("excluded.bin"))?,b"excluded");Ok(())
}