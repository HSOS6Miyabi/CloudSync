//! Detached marker2 authenticated namespace transition review. No catalog CAS,
//! physical delete, recycle-bin mutation, remote apply or badge authority.
//! The original anchor stays immutable; a future live-path resolver must
//! authenticate the alias/tombstone and exact current catalog/baseline.
use super::*;
const DOMAIN:&str="packed-marker2-namespace-review-v1";
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Scope{repo:String,binding:String,owner:String,prior_catalog:String,prior_baseline:String,generation:u64,selection_revision:u64,folder:String,recipe_digest:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Prior{source:SourceWitness,anchor:PackedDataAnchorSuccessor}
#[derive(Clone,Debug,PartialEq,Eq)]
enum Seen{Missing,Resident(SourceWitness),Unknown}
#[derive(Clone,Debug,PartialEq,Eq)]
struct CensusRow{old_path:String,remote_current:bool,old_local:Seen,destination:Option<SourceWitness>}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
enum Action{Tombstone{reviewed_id:String,nonce:String},Rename{reviewed_id:String,new_path:String},Restore{reviewed_id:String,nonce:String}}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Tombstone{prior:Prior,nonce:String,deleted_generation:u64,original_path:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Review{scope:Scope,next_generation:u64,action:Action,retained:BTreeMap<String,Prior>,live_paths:BTreeMap<String,String>,tombstones:BTreeMap<String,Tombstone>}
fn valid_leaf_under(path:&str,folder:&str)->bool{path.strip_prefix(&format!("{folder}/")).is_some_and(|s|!s.is_empty()&&s.is_ascii()&&valid_path(s)&&!s.contains('/')&&!s.contains('\\')&&!cloudsync_base::local_apply_contract::reserved(s)&&!s.to_ascii_lowercase().starts_with(".cloudsync"))}
fn same_source(a:&SourceWitness,b:&SourceWitness)->bool{a.logical_id==b.logical_id&&a.physical_id==b.physical_id&&a.bytes==b.bytes&&a.digest==b.digest}
fn qualify(prior:&BTreeMap<String,Prior>,scope:&Scope,census:&[CensusRow],action:Action)->Result<Review>{
    ensure!(scope.generation>0&&scope.selection_revision>0&&[&scope.repo,&scope.binding,&scope.owner,&scope.prior_catalog,&scope.prior_baseline,&scope.recipe_digest].into_iter().all(|s|digest(s))&&(1..=32).contains(&prior.len()),"namespace scope invalid");
    ensure!(census.len()==prior.len(),"namespace prior census incomplete");
    let mut paths=BTreeSet::new();let mut ids=BTreeSet::new();let mut local_ids=BTreeSet::new();let mut live=BTreeMap::new();let mut tombstones=BTreeMap::new();
    let target=match &action{Action::Tombstone{reviewed_id,..}|Action::Rename{reviewed_id,..}|Action::Restore{reviewed_id,..}=>reviewed_id};
    ensure!(prior.contains_key(target),"namespace target not authenticated");
    let next=scope.generation.checked_add(1).context("namespace generation overflow")?;
    for(id,p)in prior{
        p.anchor.validate()?;ensure!(id==&p.source.logical_id&&p.anchor.repo_id==scope.repo&&p.anchor.entry.identity.binding_id==scope.binding&&p.anchor.entry.identity.logical_id==*id&&p.anchor.origin_path==p.source.path&&p.anchor.entry.identity.plain_digest==p.source.digest&&p.anchor.entry.identity.plain_len==p.source.bytes&&!p.source.physical_id.is_empty()&&local_ids.insert(p.source.physical_id.clone())&&valid_leaf_under(&p.source.path,&scope.folder)&&paths.insert(p.source.path.to_ascii_lowercase()),"namespace prior anchor identity conflict");
    }
    for r in census{
        let(id,p)=prior.iter().find(|(_,p)|p.source.path==r.old_path).context("namespace row outside prior selection")?;ensure!(ids.insert(id.clone())&&r.remote_current,"namespace duplicate or remote drift/conflict");
        if id!=target{ensure!(matches!(&r.old_local,Seen::Resident(s) if s==&p.source)&&r.destination.is_none(),"other selected source changed/missing");live.insert(id.clone(),p.source.path.clone());continue;}
        match &action{
            Action::Tombstone{nonce,..}=>{ensure!(digest(nonce)&&r.old_local==Seen::Missing&&r.destination.is_none(),"delete no exact reviewed absence");tombstones.insert(id.clone(),Tombstone{prior:p.clone(),nonce:nonce.clone(),deleted_generation:next,original_path:p.source.path.clone()});},
            Action::Rename{new_path,..}=>{let resident=r.destination.as_ref().context("rename destination missing")?;ensure!(r.old_local==Seen::Missing&&new_path==&resident.path&&valid_leaf_under(new_path,&scope.folder)&&!paths.contains(&new_path.to_ascii_lowercase())&&same_source(&p.source,resident),"rename physical identity/content/path conflict");live.insert(id.clone(),new_path.clone());},
            Action::Restore{..}=>anyhow::bail!("restore needs exact authenticated committed tombstone"),
        }
    }
    ensure!(ids.len()==prior.len(),"namespace prior row omitted");Ok(Review{scope:scope.clone(),next_generation:next,action,retained:prior.clone(),live_paths:live,tombstones})
}
fn review_wire(key:&CatalogKey,review:&Review)->Result<Vec<u8>>{key.seal(DOMAIN,&review.next_generation.to_string(),review)}
fn verify_wire(key:&CatalogKey,wire:&[u8],prior:&BTreeMap<String,Prior>,scope:&Scope,census:&[CensusRow],action:Action)->Result<Review>{
    let expected=qualify(prior,scope,census,action)?;let actual:Review=key.open(DOMAIN,&expected.next_generation.to_string(),wire)?;ensure!(actual==expected,"namespace review drift");Ok(actual)
}
fn returned_candidate(review:&Review,id:&str,nonce:&str,returned:&SourceWitness,destination_free:bool)->Result<()>{
    let t=review.tombstones.get(id).context("no exact reviewed tombstone")?;
    ensure!(destination_free&&t.nonce==nonce&&t.deleted_generation==review.next_generation&&t.original_path==returned.path&&same_source(&t.prior.source,returned)&&!review.live_paths.values().any(|p|p.eq_ignore_ascii_case(&returned.path)),"returned identity or occupied path conflict");Ok(())
}
#[test]
fn marker2_namespace_sealed_tombstone_rename_recovery_review_retains_exact_data_anchor()->Result<()>{
    use cloudsync_formats::repository_key_codec::{PublicParameters,KeySuite};
    let dir=tempfile::tempdir()?;let binding=Binding::new("local","namespace-review","owned-root").map_err(|_|anyhow::anyhow!("binding"))?;let repo=hash(b"repo");let b=cloudsync_formats::repository_key_codec::pack_binding(&binding)?;let params=PublicParameters{scheme:1,salt:[23;32],key_version:1};let key=CatalogKey::new("synthetic namespace",&params,&binding,&repo)?;let codec=KeySuite::new("synthetic namespace",&params,&binding)?;
    let make=|n:u8|->Result<_>{let data=vec![n;4096];let id=hash(&[n]);let s=SourceWitness{logical_id:id.clone(),path:format!("Docs/{n}.bin"),physical_id:format!("00000001:{n:016x}"),bytes:data.len() as u64,digest:hash(&data)};let e=immutable_pack::prepare_scoped(id,s.digest.clone(),1,1,b.clone(),hash(b"dir"),Placement{parent_id:hash(b"parent"),temperature:1},Domain::Data,Format::Raw,false,None,&data,&codec)?;Ok((s,e))};
    let(a,e)=make(1)?;let(c,f)=make(2)?;let(stages,entries)=PackBuilder::new(dir.path().to_owned(),8*1024*1024)?.build(Domain::Data,&[e,f],GroupMode::Directory,&codec)?;ensure!(stages.len()==1,"fixture grouped");let mut prior=BTreeMap::new();
    for source in [&a,&c]{let entry=entries.iter().find(|e|e.identity.logical_id==source.logical_id).context("entry")?.clone();let anchor=PackedDataAnchorSuccessor::candidate(repo.clone(),hash(b"proposal"),source.path.clone(),1,1,hash(b"fixture seal"),entry,stages[0].info().clone())?;prior.insert(source.logical_id.clone(),Prior{source:source.clone(),anchor});}
    let scope=Scope{repo,binding:b,owner:hash(b"owner"),prior_catalog:hash(b"catalog"),prior_baseline:hash(b"baseline"),generation:1,selection_revision:1,folder:"Docs".into(),recipe_digest:hash(b"policy")};let unaffected=CensusRow{old_path:c.path.clone(),remote_current:true,old_local:Seen::Resident(c.clone()),destination:None};let missing=CensusRow{old_path:a.path.clone(),remote_current:true,old_local:Seen::Missing,destination:None};
    let nonce=hash(b"review nonce");let delete=Action::Tombstone{reviewed_id:a.logical_id.clone(),nonce:nonce.clone()};let rows=[missing.clone(),unaffected.clone()];let review=qualify(&prior,&scope,&rows,delete.clone())?;let wire=review_wire(&key,&review)?;assert_eq!(verify_wire(&key,&wire,&prior,&scope,&rows,delete.clone())?,review);assert_eq!(review.retained,prior);assert!(!review.live_paths.contains_key(&a.logical_id));returned_candidate(&review,&a.logical_id,&nonce,&a,true)?;assert!(returned_candidate(&review,&a.logical_id,&nonce,&a,false).is_err());let mut forged=a.clone();forged.physical_id=c.physical_id.clone();assert!(returned_candidate(&review,&a.logical_id,&nonce,&forged,true).is_err());
    let mut moved=a.clone();moved.path="Docs/renamed.bin".into();let rename=Action::Rename{reviewed_id:a.logical_id.clone(),new_path:moved.path.clone()};let mut observed=missing.clone();observed.destination=Some(moved.clone());let renamed=qualify(&prior,&scope,&[observed.clone(),unaffected.clone()],rename.clone())?;assert_eq!(renamed.retained,prior);assert_eq!(renamed.live_paths[&a.logical_id],moved.path);assert!(verify_wire(&key,&wire,&prior,&scope,&[observed.clone(),unaffected.clone()],rename.clone()).is_err());
    observed.destination.as_mut().unwrap().physical_id=c.physical_id.clone();assert!(qualify(&prior,&scope,&[observed,unaffected.clone()],rename).is_err());let mut conflict=missing.clone();conflict.remote_current=false;assert!(qualify(&prior,&scope,&[conflict,unaffected.clone()],delete.clone()).is_err());let mut unknown=missing.clone();unknown.old_local=Seen::Unknown;assert!(qualify(&prior,&scope,&[unknown,unaffected],delete.clone()).is_err());assert!(qualify(&prior,&scope,&[missing],delete).is_err());Ok(())
}
