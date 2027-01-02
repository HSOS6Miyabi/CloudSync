//! Bounded generation 1→2 packed Data successor for the existing explicit
//! marker2 repository. The first-only CLI cannot grant this scope: an actual
//! future folder owner supplies the newly reviewed selection with a current
//! authenticated prior catalog/baseline. No automatic discovery or V1 adoption.
use super::*;
const NEXT_DOMAIN:&str="catalog-packed-data-successor-v1";
const NEXT_INTENT_DOMAIN:&str="catalog-packed-data-successor-intent-v1";
const NEXT_BASELINE_DOMAIN:&str="catalog-packed-data-successor-baseline-v1";
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
pub(super) struct NextScope{pub(super) repo_id:String,pub(super) binding_id:String,pub(super) prior_catalog_digest:String,pub(super) prior_baseline_digest:String,pub(super) revision:u64,pub(super) selection_digest:String}
pub(super) trait NextSourceOwner:FreshSourceOwner{fn current_scope(&self)->Result<Option<NextScope>>{Ok(None)}}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct NextIntent{schema:u32,owner_incarnation:String,scope:NextScope,proposal:String,prior_pack_digest:String,sources:Vec<SourceWitness>,entries:Vec<Entry>,packs:Vec<PackInfo>}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct NextCatalog{schema:u32,repo_id:String,binding_id:String,generation:u64,proposal:String,intent_digest:String,prior_catalog_digest:String,prior_baseline_digest:String,selection_revision:u64,selection_digest:String,anchors:BTreeMap<String,PackedDataAnchorSuccessor>}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct NextBaseline{schema:u32,proposal:String,intent_digest:String,prior_baseline_digest:String,catalog_digest:String,sources:Vec<SourceWitness>}
pub(super) fn reviewed_selection(revision:u64,sources:&[SourceWitness])->Result<String>{let mut rows=sources.iter().map(|s|(&s.path,&s.logical_id)).collect::<Vec<_>>();rows.sort_unstable();Ok(hash(&serde_json::to_vec(&("CS/packed-data-successor-selection/v1",revision,rows))?))}
fn parent_path(path:&str)->&str{path.rsplit_once('/').map_or("",|(dir,_)|dir)}
fn same_anchor_descriptor(a:&PackedDataAnchorSuccessor,m:&Manifest,sealed_digest:&str)->bool{
    a.pack_manifest_generation==m.generation&&a.sealed_manifest_digest==sealed_digest&&
    m.entries.get(&format!("data:{}",a.entry.identity.logical_id))==Some(&a.entry)&&m.packs.get(&a.pack.id)==Some(&a.pack)
}
impl<A:Authority> FreshPackedCatalog<'_,A>{
    fn next_intent_path(&self)->PathBuf{self.base.root.join("proposals").join("packed-successor-intent-2")}
    fn next_baseline_path(&self)->PathBuf{self.base.root.join("proposals").join("packed-successor-baseline-2")}
    pub(super) fn prior_for_next(&self)->Result<(FreshCatalog,String,String)>{let(cat,ch)=self.read_first_historical()?;let(_,bh)=self.baseline(&cat,&ch)?;Ok((cat,ch,bh))}
    fn read_next_intent(&self)->Result<(NextIntent,String)>{self.guard()?;let wire=read_held(&self.next_intent_path())?;let i:NextIntent=self.key.open(NEXT_INTENT_DOMAIN,"2",&wire)?;ensure!(i.schema==1&&i.owner_incarnation==self.incarnation&&i.scope.repo_id==self.base.marker.repo_id&&i.scope.binding_id==self.base.pack_binding()?&&i.scope.revision==2&&i.scope.selection_digest==reviewed_selection(i.scope.revision,&i.sources)?&&digest(&i.prior_pack_digest),"packed successor intent identity");Ok((i,hash(&wire)))}
    fn read_next_catalog(&self)->Result<(NextCatalog,String)>{self.guard()?;ensure!(repository::latest(&self.catalog_dir())?==2&&self.base.latest_pack()?==2,"packed successor catalog or pack head not current");let(prior,pch,pbh)=self.prior_for_next()?;let(i,ih)=self.read_next_intent()?;
        let wire=read_held(&repository::gen(&self.catalog_dir(),2))?;let cat:NextCatalog=self.key.open(NEXT_DOMAIN,"2",&wire)?;
        ensure!(cat.schema==1&&cat.generation==2&&cat.repo_id==i.scope.repo_id&&cat.binding_id==i.scope.binding_id&&cat.proposal==i.proposal&&cat.intent_digest==ih&&cat.prior_catalog_digest==pch&&cat.prior_baseline_digest==pbh&&i.scope.prior_catalog_digest==pch&&i.scope.prior_baseline_digest==pbh&&cat.selection_revision==i.scope.revision&&cat.selection_digest==i.scope.selection_digest&&cat.anchors.len()==prior.anchors.len()+i.sources.len(),"packed successor catalog association");
        let old_pack_digest=hash(&read_held(&repository::gen(&self.base.root.join("pack-generations"),1))?);let new_pack_digest=hash(&read_held(&repository::gen(&self.base.root.join("pack-generations"),2))?);ensure!(old_pack_digest==i.prior_pack_digest,"packed successor prior manifest seal changed");
        for(id,a)in &prior.anchors{ensure!(cat.anchors.get(id)==Some(a)&&a.pack_manifest_generation==1&&a.sealed_manifest_digest==old_pack_digest,"packed successor old anchor or manifest seal changed");}
        for s in &i.sources{let a=cat.anchors.get(&s.logical_id).context("packed successor source absent")?;a.validate()?;ensure!(a.repo_id==cat.repo_id&&a.origin_path==s.path&&a.entry.identity.logical_id==s.logical_id&&a.entry.identity.plain_digest==s.digest&&a.entry.identity.plain_len==s.bytes&&a.proposal_id==i.proposal&&a.introduced_catalog_generation==2&&a.pack_manifest_generation==2&&a.sealed_manifest_digest==new_pack_digest&&i.entries.iter().any(|e|e==&a.entry)&&i.packs.iter().any(|p|p==&a.pack),"packed successor anchor mismatch");}
        self.guard()?;ensure!(self.base.latest_pack()?==2&&repository::latest(&self.catalog_dir())?==2,"packed successor head changed during inspection");Ok((cat,hash(&wire))) }
    pub(super) fn verify_next_scope(&self,scope:&NextScope,sources:&[SourceWitness])->Result<()> { let(i,_)=self.read_next_intent()?;let(cat,ch)=self.read_next_catalog()?;let(ack,_)=self.next_baseline(&cat,&ch)?;ensure!(&i.scope==scope&&i.sources.as_slice()==sources&&ack.sources.as_slice()==sources,"packed successor reviewed scope differs");Ok(()) }
    pub(super) fn current_layout_anchors(&self,scope:&NextScope,sources:&[SourceWitness])->Result<Vec<PackedDataAnchorSuccessor>>{self.verify_next_scope(scope,sources)?;Ok(self.read_next_catalog()?.0.anchors.into_values().collect())}
    fn next_baseline(&self,cat:&NextCatalog,ch:&str)->Result<(NextBaseline,String)>{let wire=read_held(&self.next_baseline_path())?;let ack:NextBaseline=self.key.open(NEXT_BASELINE_DOMAIN,"2",&wire)?;let(i,ih)=self.read_next_intent()?;ensure!(ack==(NextBaseline{schema:1,proposal:cat.proposal.clone(),intent_digest:ih,prior_baseline_digest:cat.prior_baseline_digest.clone(),catalog_digest:ch.to_owned(),sources:i.sources}),"packed successor baseline differs");Ok((ack,hash(&wire)))}
    pub(super) fn inspect_next(&self)->Result<FirstStatus>{self.guard()?;if absent(&self.replacement_intent_path()).is_err()||absent(&self.replacement_baseline_path()).is_err(){return Ok(FirstStatus::RetainedUnknown)}if absent(&self.next_intent_path()).is_ok(){self.prior_for_next()?;ensure!(repository::latest(&self.catalog_dir())?==1&&self.base.latest_pack()?==1&&absent(&self.next_baseline_path()).is_ok(),"packed successor state unknown without intent");return Ok(FirstStatus::Empty)}
        if self.read_next_intent().is_err(){return Ok(FirstStatus::RetainedUnknown)};let Ok((cat,ch))=self.read_next_catalog()else{return Ok(FirstStatus::RetainedUnknown)};if self.next_baseline(&cat,&ch).is_err(){return Ok(FirstStatus::CatalogCommittedBaselineUnknown)};Ok(FirstStatus::VerifiedBaseline)}
    pub(super) fn attach_next(&self,source_owner:&impl NextSourceOwner,codec:&impl RecordCodec,proposal:&str,stages:&[immutable_pack::Stage],entries:Vec<Entry>,execute:bool,#[cfg(test)] fault_after_pack:bool)->Result<FirstStatus>{
        ensure!(execute&&digest(proposal)&&self.inspect_next()?==FirstStatus::Empty,"packed successor requires new reviewed scope; inspect/no replay");let(prior,pch,pbh)=self.prior_for_next()?;
        let scope=source_owner.current_scope()?.context("no current reviewed packed successor scope")?;let sources=source_owner.current_sources()?.context("packed successor sources unavailable")?;
        ensure!(scope.repo_id==prior.repo_id&&scope.binding_id==prior.binding_id&&scope.prior_catalog_digest==pch&&scope.prior_baseline_digest==pbh&&scope.revision==2&&scope.selection_digest==reviewed_selection(scope.revision,&sources)?&&(2..=32).contains(&sources.len())&&sources.len()==entries.len(),"packed successor reviewed scope mismatch");
        let old_sealed=self.base.read_manifest(1)?;let old_digest=hash(&old_sealed);let old_manifest=immutable_pack::load_manifest(&self.base,&prior.binding_id,1,codec)?;ensure!(old_manifest.entries.len()==prior.anchors.len()&&old_manifest.tombstones.is_empty(),"packed successor prior manifest contains unknown entries");
        let first=prior.anchors.values().next().context("packed successor prior anchor missing")?;let class=&first.pack.class;let folder=parent_path(&first.origin_path);let(prior_ack,_)=self.baseline(&prior,&pch)?;let old_physical=prior_ack.sources.iter().map(|s|s.physical_id.as_str()).collect::<BTreeSet<_>>();
        let mut paths:BTreeSet<String>=prior.anchors.values().map(|a|a.origin_path.to_lowercase()).collect();let mut ids=BTreeSet::new();let mut physical=BTreeSet::new();
        for a in prior.anchors.values(){ensure!(parent_path(&a.origin_path)==folder&&&a.pack.class==class&&same_anchor_descriptor(a,&old_manifest,&old_digest)&&self.base.authority.object(&self.base.marker.binding,&a.entry.identity.logical_id,&a.origin_path),"packed successor prior association or scope changed");}
        let packs=stages.iter().map(|s|s.info().clone()).collect::<Vec<_>>();let mut counts=BTreeMap::<String,usize>::new();
        for source in &sources {ensure!(digest(&source.logical_id)&&digest(&source.digest)&&!source.physical_id.is_empty()&&!old_physical.contains(source.physical_id.as_str())&&physical.insert(&source.physical_id)&&valid_path(&source.path)&&parent_path(&source.path)==folder&&paths.insert(source.path.to_lowercase())&&ids.insert(&source.logical_id)&&!prior.anchors.contains_key(&source.logical_id)&&self.base.authority.object(&self.base.marker.binding,&source.logical_id,&source.path),"packed successor prior/candidate collision or scope");
            let e=entries.iter().find(|e|e.identity.logical_id==source.logical_id).context("packed successor source entry absent")?;let p=packs.iter().find(|p|p.id==e.pack_id).context("packed successor pack absent")?;
            ensure!(&p.class==class&&e.identity.logical_revision==1&&e.identity.plain_digest==source.digest&&e.identity.plain_len==source.bytes&&e.identity.binding_id==prior.binding_id,"packed successor class or source differs");
            PackedDataAnchorSuccessor::candidate(prior.repo_id.clone(),proposal.to_owned(),source.path.clone(),2,2,hash(b"unpublished successor marker"),e.clone(),p.clone())?;*counts.entry(e.pack_id.clone()).or_default()+=1;
        }
        ensure!(!counts.is_empty()&&counts.len()==packs.len()&&counts.values().all(|n|*n>=2),"packed successor singleton; no raw fallback");
        let fence=||->Result<()>{self.guard()?;let(_,current_ch,current_bh)=self.prior_for_next()?;ensure!(current_ch==pch&&current_bh==pbh&&source_owner.current_scope()?.as_ref()==Some(&scope)&&source_owner.current_sources()?.as_ref()==Some(&sources),"packed successor reviewed owner drift");for s in &sources{ensure!(self.base.authority.object(&self.base.marker.binding,&s.logical_id,&s.path),"packed successor scope revoked");}Ok(())};
        fence()?;for a in prior.anchors.values(){immutable_pack::read_bound_data_record(&self.base,&prior.binding_id,1,&old_digest,&a.entry,&a.pack,codec,||fence())?;}
        ensure!(source_owner.verify_source_content()?.as_ref()==Some(&sources),"packed successor source changed before intent");
        let intent=NextIntent{schema:1,owner_incarnation:self.incarnation.clone(),scope:scope.clone(),proposal:proposal.to_owned(),prior_pack_digest:old_digest.clone(),sources:sources.clone(),entries:entries.clone(),packs};
        write_once(&self.next_intent_path(),&self.key.seal(NEXT_INTENT_DOMAIN,"2",&intent)?)?;let(actual,ih)=self.read_next_intent()?;ensure!(actual==intent,"packed successor intent readback mismatch");
        let result=(||->Result<FirstStatus>{fence()?;ensure!(source_owner.verify_source_content()?.as_ref()==Some(&sources),"packed successor source changed before pack write");let guarded=FencedPackStore{base:&self.base,fence:&fence};let manifest=immutable_pack::append_generation(&guarded,&old_manifest,stages,entries,codec)?;
            #[cfg(test)] if fault_after_pack {anyhow::bail!("fixture unknown after successor pack CAS")}
            fence()?;let seal=self.base.read_manifest(2)?;let sd=hash(&seal);ensure!(manifest.generation==2&&immutable_pack::load_manifest(&self.base,&prior.binding_id,2,codec)?==manifest,"packed successor manifest readback differs");
            for(k,e)in &old_manifest.entries{ensure!(manifest.entries.get(k)==Some(e),"packed successor old manifest entry changed");}
            let mut anchors=prior.anchors.clone();for s in &sources{let e=manifest.entries.get(&format!("data:{}",s.logical_id)).context("packed successor committed entry absent")?;let p=manifest.packs.get(&e.pack_id).context("packed successor committed pack absent")?;let a=PackedDataAnchorSuccessor::candidate(prior.repo_id.clone(),proposal.to_owned(),s.path.clone(),2,2,sd.clone(),e.clone(),p.clone())?;ensure!(anchors.insert(s.logical_id.clone(),a).is_none(),"packed successor anchor collision");}
            let cat=NextCatalog{schema:1,repo_id:prior.repo_id.clone(),binding_id:prior.binding_id.clone(),generation:2,proposal:proposal.to_owned(),intent_digest:ih.clone(),prior_catalog_digest:pch.clone(),prior_baseline_digest:pbh.clone(),selection_revision:intent.scope.revision,selection_digest:intent.scope.selection_digest.clone(),anchors};
            fence()?;ensure!(source_owner.verify_source_content()?.as_ref()==Some(&sources),"packed successor source changed before catalog CAS");let wire=self.key.seal(NEXT_DOMAIN,"2",&cat)?;repository::publish(&self.catalog_dir(),1,&wire,CAP,||fence())?;let(actual,ch)=self.read_next_catalog()?;ensure!(actual==cat&&ch==hash(&wire),"packed successor exact catalog CAS readback");
            for s in &sources{let a=actual.anchors.get(&s.logical_id).context("packed successor readback absent")?;let got=immutable_pack::read_bound_data_record(&self.base,&prior.binding_id,2,&a.sealed_manifest_digest,&a.entry,&a.pack,codec,||fence())?;ensure!(got.len() as u64==s.bytes&&hash(&got)==s.digest,"packed successor readback differs");}
            fence()?;ensure!(source_owner.verify_source_content()?.as_ref()==Some(&sources),"packed successor source changed before baseline");let ack=NextBaseline{schema:1,proposal:proposal.to_owned(),intent_digest:ih,prior_baseline_digest:pbh.clone(),catalog_digest:ch.clone(),sources:sources.clone()};write_once(&self.next_baseline_path(),&self.key.seal(NEXT_BASELINE_DOMAIN,"2",&ack)?)?;ensure!(self.next_baseline(&actual,&ch)?.0==ack,"packed successor baseline readback differs");fence()?;Ok(FirstStatus::VerifiedBaseline)
        })();match result{Ok(v)=>Ok(v),Err(_)=>Ok(FirstStatus::RetainedUnknown)}
    }
}
pub(super) struct NextSelectedOwner<'a,'b,A:Authority>{pub(super) session:&'a FreshPackedCatalog<'b,A>,pub(super) path:String,pub(super) id:String}
impl<A:Authority> PackedCatalogReadOwner for NextSelectedOwner<'_, '_,A>{fn current_selected(&self)->Result<Option<SelectedPackedCatalogObservation>>{let s=self.session;s.guard()?;let(cat,ch)=s.read_next_catalog()?;let(_,bh)=s.next_baseline(&cat,&ch)?;ensure!(s.base.authority.object(&s.base.marker.binding,&self.id,&self.path),"packed successor selected scope denied");let a=cat.anchors.get(&self.id).context("packed successor selected absent")?;ensure!(a.origin_path==self.path,"packed successor selected path mismatch");Ok(Some(SelectedPackedCatalogObservation{catalog_generation:2,catalog_seal_digest:ch,baseline_seal_digest:bh,owner_incarnation:s.incarnation.clone(),live_path:self.path.clone(),anchor:a.clone()}))}}

#[cfg(test)]
mod tests{
    use super::*;use cloudsync_formats::repository_key_codec::{KeySuite,PublicParameters};
    struct Grant{root:PathBuf,binding:Binding,repo:String}
    impl Authority for Grant{
        fn root(&self,b:&Binding,r:&str,p:&Path)->bool{b==&self.binding&&r==self.repo&&p==self.root}
        fn local_atomic(&self,p:&Path)->bool{p==self.root}
        fn all_packs(&self,b:&Binding)->bool{b==&self.binding}
        fn fresh_packed_data_catalog(&self,b:&Binding,r:&str,p:&Path)->bool{self.root(b,r,p)}
        fn object(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.binding&&(1..=4).any(|n|id==hash(format!("logical-{n}").as_bytes())&&path==format!("Docs/{n}.bin"))}
    }
    struct Sources{files:std::cell::RefCell<Vec<(String,String,PathBuf,File)>>,scope:std::cell::RefCell<Option<NextScope>>}
    impl FreshSourceOwner for Sources{fn current_sources(&self)->Result<Option<Vec<SourceWitness>>>{let mut out=Vec::new();for(id,path,physical,f)in self.files.borrow_mut().iter_mut(){let physical_id=security::locked_id(f)?;security::locked_path_matches(f,physical)?;let len=f.metadata()?.len();f.seek(SeekFrom::Start(0))?;let mut b=Vec::new();(&mut *f).take(len+1).read_to_end(&mut b)?;security::locked_path_matches(f,physical)?;ensure!(b.len() as u64==len&&security::locked_id(f)?==physical_id,"successor fixture source drift");out.push(SourceWitness{logical_id:id.clone(),path:path.clone(),physical_id,bytes:len,digest:hash(&b)});}Ok(Some(out))}}
    impl NextSourceOwner for Sources{fn current_scope(&self)->Result<Option<NextScope>>{Ok(self.scope.borrow().clone())}}
    fn fixtures(root:&Path,range:std::ops::RangeInclusive<u8>)->Result<Sources>{let mut files=Vec::new();for n in range{let p=root.join(format!("{n}.bin"));write_once(&p,&vec![n;8192])?;let f=security::private_archive_locked(&p)?;files.push((hash(format!("logical-{n}").as_bytes()),format!("Docs/{n}.bin"),p,f));}Ok(Sources{files:std::cell::RefCell::new(files),scope:std::cell::RefCell::new(None)})}
    #[test]
    fn subsequent_packed_catalog_keeps_old_anchors_and_reads_new_or_holds_unknown()->Result<()>{
        for fault in [false,true]{
            let owned=tempfile::Builder::new().prefix("packed-next-").tempdir()?.keep().canonicalize()?;let source=owned.join("source");security::create_private(&source)?;let old_sources=fixtures(&source,1..=2)?;let new_sources=fixtures(&source,3..=4)?;
            let root=owned.join("repo");let binding=Binding::new("local","packed-next-fixture","owned-root").map_err(|_|anyhow::anyhow!("fixture binding"))?;let grant=Grant{root:root.clone(),binding:binding.clone(),repo:hash(b"next repo")};let params=PublicParameters{scheme:1,salt:[29;32],key_version:1};let codec=KeySuite::new("synthetic next",&params,&binding)?;let key=CatalogKey::new("synthetic next",&params,&binding,&grant.repo)?;
            let s=FreshPackedCatalog::initialize(&root,binding.clone(),&grant.repo,&grant,&key,true)?;let b=s.base.pack_binding()?;
            let make=|n:u8|immutable_pack::prepare_scoped(hash(format!("logical-{n}").as_bytes()),hash(&vec![n;8192]),1,1,b.clone(),hash(b"dir"),Placement{parent_id:hash(b"parent"),temperature:1},Domain::Data,Format::Gzip,true,Some(1),&vec![n;8192],&codec);
            let builder=PackBuilder::new(root.join("stage"),immutable_pack::DEFAULT_DATA_TARGET)?;let(stages,entries)=builder.build(Domain::Data,&[make(1)?,make(2)?],GroupMode::Directory,&codec)?;assert_eq!(s.attach_first(&old_sources,&codec,&hash(b"first"),&stages,entries,true,0)?,FirstStatus::VerifiedBaseline);
            let(old,ch,bh)=s.prior_for_next()?;let(stages,entries)=builder.build(Domain::Data,&[make(3)?,make(4)?],GroupMode::Directory,&codec)?;
            assert!(s.attach_next(&new_sources,&codec,&hash(b"next"),&stages,entries.clone(),true,false).is_err());assert_eq!(s.inspect_next()?,FirstStatus::Empty);
            let sources=new_sources.current_sources()?.unwrap();let scope=NextScope{repo_id:grant.repo.clone(),binding_id:b.clone(),prior_catalog_digest:ch,prior_baseline_digest:bh,revision:2,selection_digest:reviewed_selection(2,&sources)?};*new_sources.scope.borrow_mut()=Some(scope);
            let result=s.attach_next(&new_sources,&codec,&hash(b"next"),&stages,entries.clone(),true,fault)?;assert_eq!(result,if fault{FirstStatus::RetainedUnknown}else{FirstStatus::VerifiedBaseline});assert!(s.attach_next(&new_sources,&codec,&hash(b"next"),&stages,entries,true,false).is_err());drop(s);
            let s=FreshPackedCatalog::open(&root,binding,&grant.repo,&grant,&key)?;assert_eq!(s.base.latest_pack()?,2);
            if fault{assert_eq!(s.inspect_next()?,FirstStatus::RetainedUnknown);assert_eq!(repository::latest(&s.catalog_dir())?,1);let selected=SelectedOwner{session:&s,path:"Docs/1.bin".into(),id:hash(b"logical-1")};assert_eq!(read_selected_packed_data(&selected,&s.base,&codec,&grant.repo,&b,1,"Docs/1.bin",&hash(b"logical-1"))?,vec![1;8192]);assert!(absent(&s.next_baseline_path()).is_ok());}
            else{assert_eq!(s.inspect_next()?,FirstStatus::VerifiedBaseline);let(cat,_)=s.read_next_catalog()?;assert_eq!(cat.anchors.len(),4);for(id,a)in old.anchors{assert_eq!(cat.anchors.get(&id),Some(&a));assert_eq!(a.pack_manifest_generation,1);}
                for n in [1u8,3]{let path=format!("Docs/{n}.bin");let id=hash(format!("logical-{n}").as_bytes());let selected=NextSelectedOwner{session:&s,path:path.clone(),id:id.clone()};let got=read_selected_packed_data(&selected,&s.base,&codec,&grant.repo,&b,2,&path,&id)?;assert_eq!(got,vec![n;8192]);let a=&cat.anchors[&id];assert_eq!(a.pack_manifest_generation,if n==1{1}else{2});}
                assert!(s.read_catalog().is_err()); // old first-only route never reinterprets new head
                // Only owned synthetic manifests are moved/altered; retain each original exact seal.
                let pack_dir=root.join("pack-generations");let old_manifest=repository::gen(&pack_dir,1);let new_manifest=repository::gen(&pack_dir,2);
                let held_old=root.join("fixture-old-manifest-original");let held_new=root.join("fixture-new-manifest-original");
                let check_hold=||->Result<()>{assert_eq!(s.inspect_next()?,FirstStatus::RetainedUnknown);for n in [1u8,3]{let path=format!("Docs/{n}.bin");let id=hash(format!("logical-{n}").as_bytes());let selected=NextSelectedOwner{session:&s,path:path.clone(),id:id.clone()};assert!(read_selected_packed_data(&selected,&s.base,&codec,&grant.repo,&b,2,&path,&id).is_err());}Ok(())};
                std::fs::rename(&new_manifest,&held_new)?;check_hold()?;std::fs::rename(&held_new,&new_manifest)?;assert_eq!(s.inspect_next()?,FirstStatus::VerifiedBaseline);
                for (manifest,held,altered) in [(&old_manifest,&held_old,root.join("fixture-old-manifest-altered")),(&new_manifest,&held_new,root.join("fixture-new-manifest-altered"))]{let mut wire=read_held(manifest)?;wire[0]^=1;std::fs::rename(manifest,held)?;write_once(manifest,&wire)?;check_hold()?;std::fs::rename(manifest,altered)?;std::fs::rename(held,manifest)?;assert_eq!(s.inspect_next()?,FirstStatus::VerifiedBaseline);}
            }
        }Ok(())
    }
}
