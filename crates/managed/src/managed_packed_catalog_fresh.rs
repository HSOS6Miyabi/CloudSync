//! First private fresh packed Data catalog. No ordinary profile entry point,
//! migration, replacement, history, deletion, GC or automatic replay.
#[path="managed_packed_catalog_cli.rs"] pub(crate) mod cli;
#[path="managed_packed_catalog_next.rs"] #[doc(hidden)] pub mod next;
#[path="managed_packed_catalog_layout.rs"] pub(crate) mod layout;
#[path="managed_packed_catalog_replacement.rs"] mod replacement;
#[cfg(test)] #[path="managed_packed_catalog_namespace.rs"] mod namespace_review;
#[path="managed_packed_catalog_desktop.rs"] pub(crate) mod desktop;
use super::*;
use cloudsync_base::{allow_roots::Binding,managed_local_security as security};
use cloudsync_formats::large_file_chunk_local::RootLease;
use crate::{local_managed_repository::{self as repository, Authority, CatalogKey, LocalManagedRepository, Marker, CHILDREN},immutable_pack::{Format, GroupMode, Manifest, PackBuilder, Placement}};
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};
const FORMAT:u32=2; // distinct repository marker, NOT the ordinary catalog schema2
const CATALOG_DOMAIN:&str="catalog-packed-data-first-v1";
const INTENT_DOMAIN:&str="catalog-packed-data-intent-v1";
const BASELINE_DOMAIN:&str="catalog-packed-data-baseline-v1";
const CAP:usize=4*1024*1024+65536;
const LOCK_BYTES:&[u8]=b"CS-packed-data-first-owner-v1\n";
fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn absent(path:&Path)->Result<()> { match fs::symlink_metadata(path){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e.into()),Ok(_)=>anyhow::bail!("packed first path occupied; inspect, no replay")} }
fn read_held(path:&Path)->Result<Vec<u8>> { let mut f=security::private_archive_locked(path)?;let before=security::locked_id(&f)?;let len=f.metadata()?.len();ensure!(len>0&&len<=CAP as u64,"packed metadata extent");let mut wire=Vec::new();(&mut f).take(CAP as u64+1).read_to_end(&mut wire)?;security::locked_path_matches(&f,path)?;ensure!(wire.len() as u64==len&&security::locked_id(&f)?==before,"packed metadata changed");Ok(wire) }
fn write_once(path:&Path,bytes:&[u8])->Result<()> { absent(path)?;ensure!(!bytes.is_empty()&&bytes.len()<=CAP,"packed metadata extent");let mut f=security::open_move_locked(path,true)?;security::private_file_locked(&f)?;let before=security::locked_id(&f)?;f.write_all(bytes)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;let mut got=Vec::new();(&mut f).take(CAP as u64+1).read_to_end(&mut got)?;security::locked_path_matches(&f,path)?;ensure!(got==bytes&&security::locked_id(&f)?==before,"packed held metadata write changed");Ok(()) }

#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct SourceWitness { pub(super) logical_id:String, pub(super) path:String, pub(super) physical_id:String, pub(super) bytes:u64, pub(super) digest:String }
/// Source owner holds the private source handle and supplies its *current*
/// exact physical/content witness; never trust a prepared stream alone.
pub(super) trait FreshSourceOwner {
    fn current_sources(&self)->Result<Option<Vec<SourceWitness>>>{Ok(None)}
    // A batch may use exact held identity for inner I/O, but must re-read full
    // source bytes at durable publication and acknowledgement boundaries.
    fn verify_source_content(&self)->Result<Option<Vec<SourceWitness>>>{self.current_sources()}
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Intent { schema:u32, repo_id:String, binding_id:String, owner_incarnation:String, proposal:String,
    expected_catalog:u64, expected_pack:u64, sources:Vec<SourceWitness>, entries:Vec<Entry>, packs:Vec<PackInfo> }
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct FreshCatalog { schema:u32, repo_id:String, binding_id:String, generation:u64, proposal:String, intent_digest:String, anchors:BTreeMap<String,PackedDataAnchorSuccessor> }
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Baseline { schema:u32, proposal:String, intent_digest:String, catalog_digest:String, sources:Vec<SourceWitness> }
#[derive(Debug,PartialEq,Eq)]
pub(super) enum FirstStatus { Empty, RetainedUnknown, CatalogCommittedBaselineUnknown, VerifiedBaseline }

/// Keep the exact source/owner fences across every actual pack stage I/O and
/// immediately before/after publishing its manifest. An uncertain late error
/// remains an intent HOLD and cannot proceed to catalog publication.
struct FencedPackStore<'a,S,F>{base:&'a S,fence:&'a F}
impl<S:PackStore,F:Fn()->Result<()>> PackStore for FencedPackStore<'_,S,F>{
    fn verified_range_and_conditional_commit(&self)->bool{(self.fence)().is_ok()&&self.base.verified_range_and_conditional_commit()}
    fn permits(&self,b:&str,d:&str)->bool{(self.fence)().is_ok()&&self.base.permits(b,d)}
    fn permits_binding(&self,b:&str)->bool{(self.fence)().is_ok()&&self.base.permits_binding(b)}
    fn permits_selected_record_v1(&self,e:&Entry,p:&PackInfo)->bool{(self.fence)().is_ok()&&self.base.permits_selected_record_v1(e,p)}
    fn may_rebuild_index(&self,c:&immutable_pack::PackClass)->bool{(self.fence)().is_ok()&&self.base.may_rebuild_index(c)}
    fn create_immutable(&self,p:&PackInfo,path:&Path)->Result<()>{(self.fence)()?;self.base.create_immutable(p,path)?;(self.fence)()}
    fn create_immutable_stage(&self,stage:&immutable_pack::Stage)->Result<()>{(self.fence)()?;self.base.create_immutable_stage(stage)?;(self.fence)()}
    fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{(self.fence)()?;let v=self.base.read_range(p,o,n)?;(self.fence)()?;Ok(v)}
    fn publish_manifest(&self,g:u64,wire:&[u8])->Result<()>{(self.fence)()?;self.base.publish_manifest(g,wire)?;(self.fence)()}
    fn read_manifest(&self,g:u64)->Result<Vec<u8>>{(self.fence)()?;let v=self.base.read_manifest(g)?;(self.fence)()?;Ok(v)}
}
/// A distinct marker format prevents the ordinary repository open from ever
/// interpreting this catalog as V1. Same actual PackStore physical primitives.
pub(super) struct FreshPackedCatalog<'a,A:Authority> { base:LocalManagedRepository<'a,A>, key:&'a CatalogKey,
    leases:Vec<RootLease>, lock:File, lock_id:String, incarnation:String }
impl<'a,A:Authority> FreshPackedCatalog<'a,A> {
    fn scope(authority:&A,b:&Binding,r:&str,path:&Path)->bool { authority.root(b,r,path)&&authority.local_atomic(path)&&authority.all_packs(b)&&authority.fresh_packed_data_catalog(b,r,path) }
    pub(super) fn initialize(path:&Path,b:Binding,r:&str,authority:&'a A,key:&'a CatalogKey,execute:bool)->Result<Self> {
        ensure!(execute&&digest(r)&&key.binding==b&&key.repo_id==r,"explicit fresh packed scope required");
        let path=path.parent().context("packed parent")?.canonicalize()?.join(path.file_name().context("packed leaf")?);
        ensure!(Self::scope(authority,&b,r,&path),"fresh packed owner refused");absent(&path)?;
        security::create_private(&path)?;let root=RootLease::open(&path)?;
        for child in CHILDREN.into_iter().chain(["stage"]){security::create_private(&path.join(child))?;}
        let marker=Marker{format:FORMAT,binding:b.clone(),repo_id:r.to_owned()};write_once(&path.join("repository.json"),&serde_json::to_vec(&marker)?)?;
        write_once(&path.join("packed-owner.lock"),LOCK_BYTES)?;root.verify()?;
        drop(root);Self::open(&path,b,r,authority,key)
    }
    pub(super) fn open(path:&Path,b:Binding,r:&str,authority:&'a A,key:&'a CatalogKey)->Result<Self> {
        ensure!(digest(r)&&key.binding==b&&key.repo_id==r&&Self::scope(authority,&b,r,path),"packed catalog open scope");
        let mut leases=vec![RootLease::open(path)?];for child in CHILDREN.into_iter().chain(["stage"]){leases.push(RootLease::open(&path.join(child))?);}
        let marker:Marker=serde_json::from_slice(&read_held(&path.join("repository.json"))?)?;
        ensure!(marker==(Marker{format:FORMAT,binding:b,repo_id:r.to_owned()}),"packed repository marker mismatch");
        let lock_path=path.join("packed-owner.lock");let mut lock=security::existing_exclusive_lock(&lock_path)?;security::private_file_locked(&lock)?;
        let lock_id=security::locked_id(&lock)?;let mut mark=Vec::new();(&mut lock).take(LOCK_BYTES.len() as u64+1).read_to_end(&mut mark)?;ensure!(mark==LOCK_BYTES,"packed owner marker changed");
        let identity=repository::id(path)?;let mut dirs:[String;5]=Default::default();for(i,c)in CHILDREN.iter().enumerate(){dirs[i]=repository::id(&path.join(c))?;}
        let incarnation=hash(&serde_json::to_vec(&(&identity,&lock_id,r))?);
        let base=LocalManagedRepository{root:path.to_owned(),identity,marker,dirs,authority};
        let this=Self{base,key,leases,lock,lock_id,incarnation};this.guard()?;Ok(this)
    }
    fn guard(&self)->Result<()> {
        let p=&self.base;ensure!(p.marker.format==FORMAT&&Self::scope(p.authority,&p.marker.binding,&p.marker.repo_id,&p.root),"packed owner changed");
        for lease in &self.leases{lease.verify()?;}security::private_file_locked(&self.lock)?;security::locked_path_matches(&self.lock,&p.root.join("packed-owner.lock"))?;
        ensure!(security::locked_id(&self.lock)?==self.lock_id,"packed owner lock changed");p.check()
    }
    fn intent_path(&self)->PathBuf{self.base.root.join("proposals").join("packed-first-intent")}
    fn baseline_path(&self)->PathBuf{self.base.root.join("proposals").join("packed-first-baseline")}
    fn catalog_dir(&self)->PathBuf{self.base.root.join("catalog-generations")}
    fn read_intent(&self)->Result<(Intent,String)>{let wire=read_held(&self.intent_path())?;let i:Intent=self.key.open(INTENT_DOMAIN,"first",&wire)?;ensure!(i.schema==1&&i.repo_id==self.base.marker.repo_id&&i.binding_id==self.base.pack_binding()?&&i.owner_incarnation==self.incarnation&&i.expected_catalog==0&&i.expected_pack==0,"packed intent identity");Ok((i,hash(&wire)))}
    fn read_catalog(&self)->Result<(FreshCatalog,String)> {self.guard()?;ensure!(repository::latest(&self.catalog_dir())?==1,"first packed catalog not current");self.read_first_historical()}
    fn read_first_historical(&self)->Result<(FreshCatalog,String)> {self.guard()?;ensure!(repository::latest(&self.catalog_dir())?>=1,"first packed catalog not committed");let wire=read_held(&repository::gen(&self.catalog_dir(),1))?;let cat:FreshCatalog=self.key.open(CATALOG_DOMAIN,"1",&wire)?;let(i,ih)=self.read_intent()?;
        ensure!(cat.schema==1&&cat.repo_id==i.repo_id&&cat.binding_id==i.binding_id&&cat.generation==1&&cat.proposal==i.proposal&&cat.intent_digest==ih&&cat.anchors.len()==i.sources.len(),"packed catalog intent mismatch");
        for source in &i.sources{let a=cat.anchors.get(&source.logical_id).context("packed catalog source missing")?;a.validate()?;ensure!(a.origin_path==source.path&&a.entry.identity.logical_id==source.logical_id&&a.entry.identity.plain_digest==source.digest&&a.entry.identity.plain_len==source.bytes&&a.proposal_id==i.proposal&&a.repo_id==i.repo_id&&a.introduced_catalog_generation==1&&a.pack_manifest_generation==1&&i.entries.iter().any(|e|e==&a.entry)&&i.packs.iter().any(|p|p==&a.pack),"packed catalog source mismatch");}
        self.guard()?;Ok((cat,hash(&wire))) }
    fn baseline(&self,cat:&FreshCatalog,ch:&str)->Result<(Baseline,String)>{let wire=read_held(&self.baseline_path())?;let actual:Baseline=self.key.open(BASELINE_DOMAIN,"first",&wire)?;let(i,ih)=self.read_intent()?;ensure!(actual==(Baseline{schema:1,proposal:cat.proposal.clone(),intent_digest:ih,catalog_digest:ch.to_owned(),sources:i.sources}),"packed baseline differs");Ok((actual,hash(&wire)))}
    pub(super) fn inspect(&self)->Result<FirstStatus>{self.guard()?;if absent(&self.intent_path()).is_ok(){ensure!(repository::latest(&self.catalog_dir())?==0&&self.base.latest_pack()?==0&&absent(&self.baseline_path()).is_ok(),"packed root has unknown state without intent");return Ok(FirstStatus::Empty)}
        if self.read_intent().is_err(){return Ok(FirstStatus::RetainedUnknown)};let Ok((cat,ch))=self.read_catalog()else{return Ok(FirstStatus::RetainedUnknown)};
        if self.baseline(&cat,&ch).is_err(){return Ok(FirstStatus::CatalogCommittedBaselineUnknown)};Ok(FirstStatus::VerifiedBaseline) }
    /// Only explicit fresh data attachments, all source observations retained by
    /// a separate owner. No fallback or re-execution if any intent already exists.
    pub(super) fn attach_first(&self,source_owner:&impl FreshSourceOwner, codec:&impl RecordCodec, proposal:&str,
        stages:&[immutable_pack::Stage],entries:Vec<Entry>,execute:bool,#[cfg(test)] fixture_fault:u8)->Result<FirstStatus>{
        ensure!(execute&&digest(proposal)&&self.inspect()?==FirstStatus::Empty,"packed first attach requires empty state; inspect/no replay");
        let sources=source_owner.current_sources()?.context("packed source owner unavailable")?;
        ensure!((2..=32).contains(&sources.len())&&sources.len()==entries.len()&&(1..=32).contains(&stages.len()),"packed first bounded fresh group");
        let b=self.base.pack_binding()?;let mut ids=BTreeSet::new();let mut paths=BTreeSet::new();let mut physical=BTreeSet::new();
        let packs=stages.iter().map(|s|s.info().clone()).collect::<Vec<_>>();
        for s in &sources {ensure!(digest(&s.logical_id)&&digest(&s.digest)&&!s.physical_id.is_empty()&&physical.insert(&s.physical_id)&&valid_path(&s.path)&&ids.insert(&s.logical_id)&&paths.insert(s.path.to_lowercase()),"packed source identity/alias");
            ensure!(self.base.authority.object(&self.base.marker.binding,&s.logical_id,&s.path),"packed source scope denied");
            let e=entries.iter().find(|e|e.identity.logical_id==s.logical_id).context("packed source entry absent")?;
            let p=packs.iter().find(|p|p.id==e.pack_id).context("packed source pack absent")?;
            ensure!(e.identity.binding_id==b&&e.identity.domain==Domain::Data&&e.identity.logical_revision==1&&e.identity.plain_len==s.bytes&&e.identity.plain_digest==s.digest,"packed source entry differs");
            PackedDataAnchorSuccessor::candidate(self.base.marker.repo_id.clone(),proposal.to_owned(),s.path.clone(),1,1,hash(b"unpublished candidate marker"),e.clone(),p.clone())?;
        }
        let fence=||->Result<()>{self.guard()?;ensure!(source_owner.current_sources()?.as_ref()==Some(&sources),"packed source owner drift");for s in &sources{ensure!(self.base.authority.object(&self.base.marker.binding,&s.logical_id,&s.path),"packed source authorization revoked");}Ok(())};
        fence()?;ensure!(source_owner.verify_source_content()?.as_ref()==Some(&sources),"packed source content changed before intent");let intent=Intent{schema:1,repo_id:self.base.marker.repo_id.clone(),binding_id:b.clone(),owner_incarnation:self.incarnation.clone(),proposal:proposal.to_owned(),expected_catalog:0,expected_pack:0,sources:sources.clone(),entries:entries.clone(),packs:packs.clone()};
        write_once(&self.intent_path(),&self.key.seal(INTENT_DOMAIN,"first",&intent)?)?;let (observed,ih)=self.read_intent()?;ensure!(observed==intent,"packed intent readback differs");
        fence()?;
        let result=(||->Result<FirstStatus>{
            let empty=Manifest{generation:0,binding_id:b.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
            ensure!(source_owner.verify_source_content()?.as_ref()==Some(&sources),"packed source changed before pack write");let guarded=FencedPackStore{base:&self.base,fence:&fence};let manifest=immutable_pack::append_generation(&guarded,&empty,stages,entries,codec)?;
            #[cfg(test)] if fixture_fault==1 {anyhow::bail!("fixture lost result after actual pack CAS")}
            fence()?;let sealed=self.base.read_manifest(1)?;ensure!(manifest.generation==1&&immutable_pack::load_manifest(&self.base,&b,1,codec)?==manifest,"packed manifest committed readback differs");
            let mut anchors=BTreeMap::new();for s in &sources{let e=manifest.entries.get(&format!("data:{}",s.logical_id)).context("packed committed record absent")?;let p=manifest.packs.get(&e.pack_id).context("packed committed pack absent")?;let a=PackedDataAnchorSuccessor::candidate(intent.repo_id.clone(),intent.proposal.clone(),s.path.clone(),1,1,hash(&sealed),e.clone(),p.clone())?;anchors.insert(s.logical_id.clone(),a);}
            let cat=FreshCatalog{schema:1,repo_id:intent.repo_id.clone(),binding_id:b.clone(),generation:1,proposal:proposal.to_owned(),intent_digest:ih.clone(),anchors};
            fence()?;ensure!(source_owner.verify_source_content()?.as_ref()==Some(&sources),"packed source content changed before catalog CAS");let wire=self.key.seal(CATALOG_DOMAIN,"1",&cat)?;repository::publish(&self.catalog_dir(),0,&wire,CAP,||fence())?;
            let (actual,ch)=self.read_catalog()?;ensure!(actual==cat&&ch==hash(&wire),"packed catalog CAS readback differs");
            #[cfg(test)] if fixture_fault==2 {anyhow::bail!("fixture lost result after actual catalog CAS")}
            for s in &sources{let a=actual.anchors.get(&s.logical_id).unwrap();let bytes=immutable_pack::read_bound_data_record(&self.base,&b,1,&a.sealed_manifest_digest,&a.entry,&a.pack,codec,||fence())?;ensure!(bytes.len() as u64==s.bytes&&hash(&bytes)==s.digest,"packed baseline data differs");}
            fence()?;ensure!(source_owner.verify_source_content()?.as_ref()==Some(&sources),"packed source content changed before baseline");let ack=Baseline{schema:1,proposal:proposal.to_owned(),intent_digest:ih,catalog_digest:ch.clone(),sources:sources.clone()};write_once(&self.baseline_path(),&self.key.seal(BASELINE_DOMAIN,"first",&ack)?)?;
            ensure!(self.baseline(&actual,&ch)?.0==ack,"packed baseline readback differs");fence()?;Ok(FirstStatus::VerifiedBaseline)
        })();
        // Any failure after durable intent retains it; no automatic replay.
        match result{Ok(v)=>Ok(v),Err(_)=>Ok(FirstStatus::RetainedUnknown)}
    }
}
/// Real authenticated disk issuer: only an exact committed catalog+baseline and
/// current explicit owner/path grant can return a selected observation.
pub(super) struct SelectedOwner<'a,'b,A:Authority>{pub(super) session:&'a FreshPackedCatalog<'b,A>,pub(super) path:String,pub(super) id:String}
impl<A:Authority> PackedCatalogReadOwner for SelectedOwner<'_, '_,A>{fn current_selected(&self)->Result<Option<SelectedPackedCatalogObservation>>{
    let s=self.session;s.guard()?;let(cat,ch)=s.read_catalog()?;let(_,baseline_digest)=s.baseline(&cat,&ch)?;
    ensure!(s.base.authority.object(&s.base.marker.binding,&self.id,&self.path),"packed selected read scope denied");let a=cat.anchors.get(&self.id).context("packed selected item absent")?;ensure!(a.origin_path==self.path,"packed selected path mismatch");
    Ok(Some(SelectedPackedCatalogObservation{catalog_generation:cat.generation,catalog_seal_digest:ch,baseline_seal_digest:baseline_digest,owner_incarnation:s.incarnation.clone(),live_path:self.path.clone(),anchor:a.clone()}))
}}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_formats::repository_key_codec::{KeySuite,PublicParameters};
    struct Grant{root:PathBuf,binding:Binding,repo:String}
    impl Authority for Grant{
        fn root(&self,b:&Binding,r:&str,p:&Path)->bool{b==&self.binding&&r==self.repo&&p==self.root}
        fn local_atomic(&self,p:&Path)->bool{p==self.root}
        fn all_packs(&self,b:&Binding)->bool{b==&self.binding}
        fn fresh_packed_data_catalog(&self,b:&Binding,r:&str,p:&Path)->bool{self.root(b,r,p)}
        fn object(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.binding&&[(hash(b"one"),"Docs/one.bin"),(hash(b"two"),"Docs/two.bin")].iter().any(|(i,p)|i==id&&*p==path)}
    }
    struct Sources { files:std::cell::RefCell<Vec<(String,String,PathBuf,File)>> }
    impl FreshSourceOwner for Sources{
        fn current_sources(&self)->Result<Option<Vec<SourceWitness>>>{let mut result=Vec::new();for(logical,path,physical,f)in self.files.borrow_mut().iter_mut(){let id=security::locked_id(f)?;security::locked_path_matches(f,physical)?;let len=f.metadata()?.len();ensure!(len<=immutable_pack::MAX_RECORD as u64,"source bound");f.seek(SeekFrom::Start(0))?;let mut data=Vec::new();(&mut *f).take(len+1).read_to_end(&mut data)?;security::locked_path_matches(f,physical)?;ensure!(data.len() as u64==len&&security::locked_id(f)?==id,"source changed");result.push(SourceWitness{logical_id:logical.clone(),path:path.clone(),physical_id:id,bytes:len,digest:hash(&data)});}Ok(Some(result))}
    }
    #[test]
    fn first_packed_catalog_actual_local_commit_and_unknown_pack_ack_never_replays()->Result<()> {
        for fault in [0,1,2]{
            let owned=tempfile::Builder::new().prefix("dot-packed-first-").tempdir()?.keep().canonicalize()?;
            let src=owned.join("source");security::create_private(&src)?;
            let one=vec![b'A';4096];let two=b"second ordinary file";
            let mut held=Vec::new();for (label,path,bytes) in [("one","Docs/one.bin",one.as_slice()),("two","Docs/two.bin",two.as_slice())]{let p=src.join(label);write_once(&p,bytes)?;let f=security::private_archive_locked(&p)?;held.push((hash(label.as_bytes()),path.to_owned(),p,f));}
            let sources=Sources{files:std::cell::RefCell::new(held)};
            let root=owned.join("repo");let b=Binding::new("local","packed-first-fixture","owned-root").map_err(|_|anyhow::anyhow!("fixture binding"))?;
            let g=Grant{root:root.clone(),binding:b.clone(),repo:hash(b"packed repo")};let params=PublicParameters{scheme:1,salt:[17;32],key_version:1};
            let codec=KeySuite::new("synthetic first pack",&params,&b)?;let key=CatalogKey::new("synthetic first pack",&params,&b,&g.repo)?;
            let session=FreshPackedCatalog::initialize(&root,b.clone(),&g.repo,&g,&key,true)?;
            assert!(LocalManagedRepository::open(&root,b.clone(),&g.repo,&g).is_err());assert_eq!(session.inspect()?,FirstStatus::Empty);
            let binding=session.base.pack_binding()?;
            let make=|id:&str,bytes:&[u8]|immutable_pack::prepare_scoped(id.to_owned(),hash(bytes),1,1,binding.clone(),hash(b"dir"),Placement{parent_id:hash(b"parent"),temperature:1},Domain::Data,Format::Gzip,true,Some(1),bytes,&codec);
            let (stages,entries)=PackBuilder::new(root.join("stage"),immutable_pack::DEFAULT_DATA_TARGET)?.build(Domain::Data,&[make(&hash(b"one"),&one)?,make(&hash(b"two"),two)?],GroupMode::Directory,&codec)?;
            assert_eq!(stages.len(),1);let proposal=hash(b"first proposal");
            let staged_path=stages[0].path().to_owned();let staged_id=security::identity(&staged_path,false)?;
            let immutable_path=root.join("packs").join(&stages[0].info().id);
            let result=session.attach_first(&sources,&codec,&proposal,&stages,entries.clone(),true,fault)?;
            assert_eq!(result,if fault!=0{FirstStatus::RetainedUnknown}else{FirstStatus::VerifiedBaseline});assert_eq!(session.base.latest_pack()?,1);
            // The final pack must be the same NTFS file, not a byte-identical
            // duplicate. Both successful and ambiguous commit paths release
            // the local operation stage without removing the immutable name.
            assert_eq!(security::identity(&immutable_path,false)?,staged_id);
            assert!(session.attach_first(&sources,&codec,&proposal,&stages,entries,true,0).is_err());drop(stages);
            assert!(!staged_path.exists());assert_eq!(security::identity(&immutable_path,false)?,staged_id);
            assert_eq!(fs::read_dir(root.join("stage"))?.count(),0);drop(session);
            let session=FreshPackedCatalog::open(&root,b,&g.repo,&g,&key)?;
            let selected=SelectedOwner{session:&session,path:"Docs/one.bin".into(),id:hash(b"one")};
            if fault!=0{assert_eq!(session.inspect()?,if fault==1{FirstStatus::RetainedUnknown}else{FirstStatus::CatalogCommittedBaselineUnknown});assert_eq!(repository::latest(&session.catalog_dir())?,if fault==1{0}else{1});assert!(absent(&session.baseline_path()).is_ok());assert!(selected.current_selected().is_err());}
            else{assert_eq!(session.inspect()?,FirstStatus::VerifiedBaseline);let got=read_selected_packed_data(&selected,&session.base,&codec,&g.repo,&binding,1,"Docs/one.bin",&hash(b"one"))?;assert_eq!(got,one);}
        }Ok(())
    }
}
