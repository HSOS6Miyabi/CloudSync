//! Detached first marker2 ordinary-pass admission model, not an active
//! ManagedSession route. Reuses the ordinary three-way planner, but a content
//! decision is never a DataPack write/adoption grant. The real host must
//! supply the authenticated complete current census and recheck pause/owner/
//! selection/recipe/head through every actual durable mutation.
use cloudsync_base::{ordinary_file::Identity,ordinary_reconcile::{self,Seen,Plan,Side,DeletePolicy}};
use std::collections::{BTreeMap,BTreeSet};
#[derive(Clone,Copy,Debug,PartialEq,Eq)]enum Pause{Running,Paused,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]enum Pending{Clean,RetainedUnknown,Conflict}
#[derive(Clone,Debug,PartialEq,Eq)]struct Baseline{identity:Identity,local_file_id:String,remote_logical_id:String}
#[derive(Clone,Debug,PartialEq,Eq)]struct Row{path:String,selected:bool,recipe_digest:String,baseline:Option<Baseline>,local:Seen,local_file_id:Option<String>,remote:Seen,remote_logical_id:Option<String>,remote_is_current_data_pack:bool}
#[derive(Clone,Debug,PartialEq,Eq)]struct Scope{
    marker:u32,repo_id:String,binding_id:String,owner_incarnation:String,selection_revision:u64,folder:String,recipe_digest:String,catalog_generation:u64,baseline_generation:u64,catalog_digest:String,baseline_digest:String,complete_census:bool,expected_prior:BTreeMap<String,Baseline>,pause:Pause,pending:Pending,
    approved_replacement:Option<(String,String)>,
}
#[derive(Clone,Debug,PartialEq,Eq)]enum Hold{Scope,Paused,Pending,UnknownObservation,MissingKnown,PhysicalOrLogicalIdentity,RemoteApplyUnavailable,DeleteUnavailable,Conflict,BaselineAckUnavailable,ReplacementApproval,MultipleMutationKinds,MultipleModified,Capacity}
#[derive(Clone,Debug,PartialEq,Eq)]enum Admission{Hold(Hold),Idle,WaitingSingleton(String),AppendCandidates(Vec<String>),ReplacePair{changed:String,sibling:String}}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().any(|b|b!=b'0')&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn leaf(s:&str)->bool{!s.is_empty()&&s.is_ascii()&&cloudsync_base::model::valid_path(s)&&!s.contains('/')&&!s.contains('\\')&&!s.to_ascii_lowercase().starts_with(".cloudsync")&&!cloudsync_base::local_apply_contract::reserved(s)}
fn within(path:&str,folder:&str)->bool{path.strip_prefix(&format!("{folder}/")).is_some_and(leaf)}
fn valid_identity(i:&Identity)->bool{digest(&i.digest)&&i.size<=crate::immutable_pack::MAX_RECORD as u64}
fn file_id(s:&str)->bool{s.len()==25&&s.as_bytes()[8]==b':'&&s.as_bytes()[..8].iter().any(|b|*b!=b'0')&&s.as_bytes()[9..].iter().any(|b|*b!=b'0')&&s.bytes().enumerate().all(|(i,b)|i==8||b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn admit(s:&Scope,rows:&[Row])->Admission{
    if s.marker!=2||!s.complete_census||s.selection_revision==0||s.catalog_generation==0||s.catalog_generation!=s.baseline_generation||!leaf(&s.folder)||![&s.repo_id,&s.binding_id,&s.owner_incarnation,&s.recipe_digest,&s.catalog_digest,&s.baseline_digest].into_iter().all(|v|digest(v)){return Admission::Hold(Hold::Scope)}
    if s.pause!=Pause::Running{return Admission::Hold(Hold::Paused)}
    if s.pending!=Pending::Clean{return Admission::Hold(Hold::Pending)}
    if rows.len()>32{return Admission::Hold(Hold::Capacity)}
    let actual_prior=rows.iter().filter_map(|r|r.baseline.as_ref().map(|b|(r.path.clone(),b.clone()))).collect::<BTreeMap<_,_>>();
    if actual_prior!=s.expected_prior||actual_prior.len()!=rows.iter().filter(|r|r.baseline.is_some()).count(){return Admission::Hold(Hold::Scope)}
    let mut prior_physical=BTreeSet::new();let mut prior_logical=BTreeSet::new();
    for(path,b)in &s.expected_prior{if !within(path,&s.folder)||!valid_identity(&b.identity)||!file_id(&b.local_file_id)||!digest(&b.remote_logical_id)||!prior_physical.insert(&b.local_file_id)||!prior_logical.insert(&b.remote_logical_id){return Admission::Hold(Hold::PhysicalOrLogicalIdentity)}}
    let mut names=BTreeSet::new();let mut physical=BTreeSet::new();let mut logical=BTreeSet::new();let mut fresh=Vec::new();let mut changed=Vec::new();let mut unchanged=BTreeSet::new();let mut total=0u64;
    for r in rows{
        if !within(&r.path,&s.folder)||!names.insert(r.path.to_ascii_lowercase())||r.recipe_digest!=s.recipe_digest{return Admission::Hold(Hold::Scope)}
        if !r.selected{if r.baseline.is_some(){return Admission::Hold(Hold::Scope)}continue}
        if matches!(&r.local,Seen::Unknown|Seen::Excluded)||matches!(&r.remote,Seen::Unknown|Seen::Excluded){return Admission::Hold(Hold::UnknownObservation)}
        if (matches!(&r.local,Seen::Missing)&&r.local_file_id.is_some())||(matches!(&r.remote,Seen::Missing)&&(r.remote_logical_id.is_some()||r.remote_is_current_data_pack)){return Admission::Hold(Hold::PhysicalOrLogicalIdentity)}
        if r.baseline.is_none()&&(r.local_file_id.as_ref().is_some_and(|id|prior_physical.contains(id))||r.remote_logical_id.as_ref().is_some_and(|id|prior_logical.contains(id))){return Admission::Hold(Hold::PhysicalOrLogicalIdentity)}
        if let Seen::File(i)=&r.local{if !valid_identity(i)||!r.local_file_id.as_deref().is_some_and(file_id)||!physical.insert(r.local_file_id.as_ref().unwrap()){return Admission::Hold(Hold::PhysicalOrLogicalIdentity)}}
        if let Seen::File(i)=&r.remote{if !valid_identity(i)||!r.remote_logical_id.as_deref().is_some_and(digest)||!logical.insert(r.remote_logical_id.as_ref().unwrap())||!r.remote_is_current_data_pack{return Admission::Hold(Hold::PhysicalOrLogicalIdentity)}}
        if let Some(b)=&r.baseline{
            if !valid_identity(&b.identity)||!file_id(&b.local_file_id)||!digest(&b.remote_logical_id){return Admission::Hold(Hold::Scope)}
            if matches!(r.local,Seen::Missing)||matches!(r.remote,Seen::Missing){return Admission::Hold(Hold::MissingKnown)}
            if r.local_file_id.as_ref()!=Some(&b.local_file_id)||r.remote_logical_id.as_ref()!=Some(&b.remote_logical_id){return Admission::Hold(Hold::PhysicalOrLogicalIdentity)}
        }
        match ordinary_reconcile::plan(r.baseline.as_ref().map(|b|&b.identity),&r.local,&r.remote,&DeletePolicy::default()){
            Plan::Adopt(Some(i)) if r.baseline.as_ref().is_some_and(|b|b.identity==i)=>{unchanged.insert(r.path.clone());},
            Plan::Adopt(None) if r.baseline.is_none()=>{},
            Plan::Adopt(_)=>return Admission::Hold(Hold::BaselineAckUnavailable),
            Plan::Copy{from:Side::Local,content,expected:None} if r.baseline.is_none()&&matches!(r.remote,Seen::Missing)=>{total=match total.checked_add(content.size){Some(n)=>n,None=>return Admission::Hold(Hold::Capacity)};fresh.push(r.path.clone());},
            Plan::Copy{from:Side::Local,content,expected:Some(_)} if r.baseline.is_some()=>{total=match total.checked_add(content.size){Some(n)=>n,None=>return Admission::Hold(Hold::Capacity)};changed.push(r.path.clone());},
            Plan::Copy{from:Side::Remote,..}=>return Admission::Hold(Hold::RemoteApplyUnavailable),
            Plan::Delete{..}=>return Admission::Hold(Hold::DeleteUnavailable),
            Plan::Conflict=>return Admission::Hold(Hold::Conflict),
            _=>return Admission::Hold(Hold::UnknownObservation),
        }
    }
    if total>64*1024*1024{return Admission::Hold(Hold::Capacity)}
    if !fresh.is_empty()&&!changed.is_empty(){return Admission::Hold(Hold::MultipleMutationKinds)}
    if changed.len()>1{return Admission::Hold(Hold::MultipleModified)}
    if let Some(changed)=changed.pop(){let Some((approved,sibling))=&s.approved_replacement else{return Admission::Hold(Hold::ReplacementApproval)};if approved!=&changed||sibling==&changed||!unchanged.contains(sibling){return Admission::Hold(Hold::ReplacementApproval)}return Admission::ReplacePair{changed,sibling:sibling.clone()}}
    match fresh.len(){0=>Admission::Idle,1=>Admission::WaitingSingleton(fresh.pop().unwrap()),_=>Admission::AppendCandidates(fresh)}
}
#[test]
fn marker2_ordinary_admission_never_falls_through_delete_conflict_pause_or_unproved_apply(){
    let h=|s:&str|blake3::hash(s.as_bytes()).to_hex().to_string();let identity=|name:&str|Identity{size:8,digest:h(name)};
    let scope=Scope{marker:2,repo_id:h("repo"),binding_id:h("bind"),owner_incarnation:h("owner"),selection_revision:1,folder:"Docs".into(),recipe_digest:h("recipe"),catalog_generation:1,baseline_generation:1,catalog_digest:h("catalog"),baseline_digest:h("baseline"),complete_census:true,expected_prior:BTreeMap::new(),pause:Pause::Running,pending:Pending::Clean,approved_replacement:None};
    let recipe_digest=scope.recipe_digest.clone();
    let old=|n:&str,serial:&str|{let local=format!("00000001:{serial}");let remote=h(n);let id=identity(n);Row{path:format!("Docs/{n}.bin"),selected:true,recipe_digest:recipe_digest.clone(),baseline:Some(Baseline{identity:id.clone(),local_file_id:local.clone(),remote_logical_id:remote.clone()}),local:Seen::File(id.clone()),local_file_id:Some(local),remote:Seen::File(id),remote_logical_id:Some(remote),remote_is_current_data_pack:true}};
    let a=old("a","0000000000000001");let b=old("b","0000000000000002");let mut scope=scope;scope.expected_prior=[a.clone(),b.clone()].into_iter().map(|r|(r.path,r.baseline.unwrap())).collect();assert_eq!(admit(&scope,&[a.clone(),b.clone()]),Admission::Idle);
    let mut paused=scope.clone();paused.pause=Pause::Paused;assert_eq!(admit(&paused,&[a.clone()]),Admission::Hold(Hold::Paused));paused.pause=Pause::Unknown;assert_eq!(admit(&paused,&[a.clone()]),Admission::Hold(Hold::Paused));
    let mut pending=scope.clone();pending.pending=Pending::RetainedUnknown;assert_eq!(admit(&pending,&[a.clone()]),Admission::Hold(Hold::Pending));pending.pending=Pending::Conflict;assert_eq!(admit(&pending,&[a.clone()]),Admission::Hold(Hold::Pending));
    let mut missing=a.clone();missing.local=Seen::Missing;missing.remote=Seen::Missing;missing.local_file_id=None;missing.remote_logical_id=None;missing.remote_is_current_data_pack=false;assert_eq!(admit(&scope,&[missing,b.clone()]),Admission::Hold(Hold::MissingKnown));
    let mut replaced=a.clone();replaced.local_file_id=Some("00000001:0000000000000009".into());assert_eq!(admit(&scope,&[replaced,b.clone()]),Admission::Hold(Hold::PhysicalOrLogicalIdentity));
    let mut remote_changed=a.clone();remote_changed.remote=Seen::File(identity("remote change"));assert_eq!(admit(&scope,&[remote_changed.clone(),b.clone()]),Admission::Hold(Hold::RemoteApplyUnavailable));remote_changed.local=Seen::File(identity("local change"));assert_eq!(admit(&scope,&[remote_changed,b.clone()]),Admission::Hold(Hold::Conflict));
    let mut changed=a.clone();changed.local=Seen::File(identity("new a"));assert_eq!(admit(&scope,&[changed.clone(),b.clone()]),Admission::Hold(Hold::ReplacementApproval));let mut approved=scope.clone();approved.approved_replacement=Some((a.path.clone(),b.path.clone()));assert_eq!(admit(&approved,&[changed.clone(),b.clone()]),Admission::ReplacePair{changed:a.path.clone(),sibling:b.path.clone()});
    let mut both=changed.clone();both.remote=both.local.clone();assert_eq!(admit(&approved,&[both,b.clone()]),Admission::Hold(Hold::BaselineAckUnavailable));
    let mut fresh=old("new","0000000000000003");fresh.baseline=None;fresh.remote=Seen::Missing;fresh.remote_logical_id=None;fresh.remote_is_current_data_pack=false;assert_eq!(admit(&scope,&[a.clone(),b.clone(),fresh.clone()]),Admission::WaitingSingleton(fresh.path.clone()));let mut another=fresh.clone();another.path="Docs/next.bin".into();another.local_file_id=Some("00000001:0000000000000004".into());assert_eq!(admit(&scope,&[a.clone(),b.clone(),fresh.clone(),another.clone()]),Admission::AppendCandidates(vec![fresh.path.clone(),another.path.clone()]));assert_eq!(admit(&scope,&[fresh.clone(),another.clone()]),Admission::Hold(Hold::Scope));let mut alias=another.clone();alias.local_file_id=a.local_file_id.clone();assert_eq!(admit(&scope,&[a.clone(),b.clone(),fresh.clone(),alias]),Admission::Hold(Hold::PhysicalOrLogicalIdentity));let mut contradictory=another.clone();contradictory.remote_logical_id=a.remote_logical_id.clone();assert_eq!(admit(&scope,&[a.clone(),b.clone(),fresh.clone(),contradictory]),Admission::Hold(Hold::PhysicalOrLogicalIdentity));assert_eq!(admit(&approved,&[changed,b,fresh]),Admission::Hold(Hold::MultipleMutationKinds));
    let mut wrong=scope.clone();wrong.marker=1;assert_eq!(admit(&wrong,&[another]),Admission::Hold(Hold::Scope));
}
