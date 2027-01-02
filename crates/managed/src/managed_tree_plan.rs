//! Candidate whole-file-tree planner for coordinator-managed ordinary mode.
//! Plans carry expected revisions/identities, not permission to mutate
//! anything. Unknown or unselected observations never imply deletion.
use anyhow::{ensure,Result};
use std::collections::{BTreeMap,BTreeSet};
use cloudsync_base::{model,ordinary_file::{Identity,valid_digest},sync_coordinator::CatalogEntry};
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) enum LocalSeen{File{bytes:Identity,key:String},Missing,Unknown,Excluded}
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) struct Baseline{pub remote:CatalogEntry,pub local_key:String,pub policy:u64}
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) enum TreeAction{
 Adopt{logical:String,revision:i64,path:String},
 Upload{logical:String,path:String,expected_revision:i64,bytes:Identity},
 Download{logical:String,path:String,expected_revision:i64,bytes:Identity},
 CreateRemote{path:String,bytes:Identity},
 DeleteRemote{logical:String,path:String,expected_revision:i64},
 DeleteLocal{logical:String,path:String,expected_local:Identity},
 MoveRemote{logical:String,from:String,to:String,expected_revision:i64,bytes:Identity},
 MoveLocal{logical:String,from:String,to:String,bytes:Identity},
 Conflict{path:String},Deferred{path:String},
}
fn known(local:&BTreeMap<String,LocalSeen>,p:&str)->LocalSeen{local.get(p).cloned().unwrap_or(LocalSeen::Unknown)}
fn identity(v:&CatalogEntry)->Identity{Identity{size:v.size,digest:v.digest.clone()}}
fn valid_entry(v:&CatalogEntry)->bool{model::valid_path(&v.path)&&valid_digest(&v.digest)&&v.revision>0&&!v.logical.is_empty()}
pub(crate) fn plan_tree(base:&BTreeMap<String,Baseline>,local:&BTreeMap<String,LocalSeen>,remote:&[CatalogEntry],complete:bool,policy:u64,selected:&impl Fn(&str)->bool,delete_local:bool,delete_remote:bool)->Result<Vec<TreeAction>>{
 ensure!(policy>0,"invalid tree policy revision");
 let mut by_id=BTreeMap::new();let mut by_path=BTreeMap::new();let mut folded=BTreeSet::new();
 for r in remote{ensure!(valid_entry(r)&&by_id.insert(r.logical.clone(),r).is_none(),"invalid remote catalog identity");
   if !r.tombstone{ensure!(folded.insert(r.path.to_lowercase())&&by_path.insert(r.path.clone(),r).is_none(),"aliased or duplicate remote path");}
 }
 let mut baseline_paths=BTreeSet::new();let mut local_keys=BTreeMap::<String,Vec<String>>::new();
 for (path,v) in local{
   ensure!(model::valid_path(path),"invalid local observation path");
   if let LocalSeen::File{bytes,key}=v{ensure!(valid_digest(&bytes.digest),"invalid local bytes");if !key.is_empty(){local_keys.entry(key.clone()).or_default().push(path.clone());}}
 }
 for (id,b) in base{
   ensure!(&b.remote.logical==id&&valid_entry(&b.remote)&&baseline_paths.insert(b.remote.path.clone()),"invalid local baseline");
 }
 let mut names=BTreeMap::<String,String>::new();
 for path in local.keys().chain(by_path.keys()){
   let key=path.to_lowercase();
   if let Some(prior)=names.get(&key){ensure!(prior==path,"case alias in complete tree; preserve both names")}
   else{names.insert(key,path.clone());}
 }
 let mut handled=BTreeSet::new();let mut result=Vec::new();
 for (id,baseline) in base{
   let old=&baseline.remote;let p=&old.path;handled.insert(p.clone());
   let conflict=||TreeAction::Conflict{path:p.clone()};let defer=||TreeAction::Deferred{path:p.clone()};
   let possible_local_move=local_keys.get(&baseline.local_key).into_iter().flatten().filter(|candidate|*candidate!=p&&!baseline_paths.contains(*candidate)).cloned().collect::<Vec<_>>();
   let Some(now)=by_id.get(id).copied()else{handled.extend(possible_local_move);result.push(defer());continue};
   if !complete||baseline.policy!=policy||!selected(p)||!selected(&now.path)||now.revision<old.revision{
      handled.extend(possible_local_move);result.push(defer());continue
   }
   if now.revision==old.revision&&now!=old{handled.extend(possible_local_move);result.push(conflict());continue}
   let local_at=known(local,p);let before=identity(old);let remote_id=identity(now);
   if matches!(local_at,LocalSeen::Unknown|LocalSeen::Excluded){handled.extend(possible_local_move);result.push(defer());continue}
   if now.tombstone{
      // A moved local object and a remote tombstone are independent changes.
      // Never adopt deletion and rediscover the same bytes as a new logical ID.
      if !possible_local_move.is_empty(){handled.extend(possible_local_move);result.push(conflict());continue}
      match local_at{
         LocalSeen::Missing=>result.push(TreeAction::Adopt{logical:id.clone(),revision:now.revision,path:p.clone()}),
         LocalSeen::File{bytes,..}if bytes==before&&delete_local&&now.revision>old.revision=>result.push(TreeAction::DeleteLocal{logical:id.clone(),path:p.clone(),expected_local:bytes}),
         LocalSeen::File{bytes,..}if bytes!=before=>result.push(conflict()),
         _=>result.push(defer()),
      }continue
   }
   if now.path!=*p{
      // A stable logical ID moved remotely; the old local path can move only
      // if unchanged bytes and the destination is explicitly observed absent.
      handled.insert(now.path.clone());
      if !possible_local_move.is_empty(){
        // A concurrent local move is never a distinct new file. If both sides
        // picked exactly the same destination and the source identity is unique,
        // adopt only the exact remote version; otherwise preserve both as conflict.
        let same_destination=possible_local_move.len()==1&&possible_local_move[0]==now.path&&matches!(local_at,LocalSeen::Missing)
          && matches!(local.get(&now.path),Some(LocalSeen::File{bytes,..})if *bytes==remote_id);
        handled.extend(possible_local_move);
        if same_destination{result.push(TreeAction::Adopt{logical:id.clone(),revision:now.revision,path:now.path.clone()})}else{result.push(conflict())}
        continue
      }
      if let LocalSeen::File{bytes,..}=local_at{
        if bytes==before&&remote_id==before&&known(local,&now.path)==LocalSeen::Missing{
           result.push(TreeAction::MoveLocal{logical:id.clone(),from:p.clone(),to:now.path.clone(),bytes});
        }else{result.push(conflict())}
      }else{result.push(defer())}
      continue
   }
   match local_at{
      LocalSeen::Missing=>{
        // Optional local rename optimization requires one unique observed file
        // identity with exact unchanged bytes and a free authorized destination.
        if remote_id==before&&!baseline.local_key.is_empty(){
          if let Some(candidates)=local_keys.get(&baseline.local_key).filter(|v|v.len()==1){
            let dest=&candidates[0];
            if dest!=p&&selected(dest)&&!baseline_paths.contains(dest)&&!by_path.contains_key(dest)&&!handled.contains(dest)
               &&matches!(local.get(dest),Some(LocalSeen::File{bytes,..})if *bytes==before){
                handled.insert(dest.clone());
                result.push(TreeAction::MoveRemote{logical:id.clone(),from:p.clone(),to:dest.clone(),expected_revision:now.revision,bytes:before});continue
            }
          }
        }
        // Ambiguous/moved-and-edited identities are not proof of deletion or
        // independent creates. Preserve every candidate until explicit resolution.
        if !possible_local_move.is_empty(){handled.extend(possible_local_move);result.push(conflict());continue}
        if remote_id==before&&delete_remote{result.push(TreeAction::DeleteRemote{logical:id.clone(),path:p.clone(),expected_revision:now.revision})}
        else if remote_id!=before{result.push(conflict())}
        else{result.push(defer())}
      },
      LocalSeen::File{bytes,..}=>{
        let local_changed=bytes!=before;let remote_changed=remote_id!=before;
        if bytes==remote_id{result.push(TreeAction::Adopt{logical:id.clone(),revision:now.revision,path:p.clone()})}
        else if local_changed&&!remote_changed{result.push(TreeAction::Upload{logical:id.clone(),path:p.clone(),expected_revision:now.revision,bytes})}
        else if !local_changed&&remote_changed{result.push(TreeAction::Download{logical:id.clone(),path:p.clone(),expected_revision:now.revision,bytes:remote_id})}
        else{result.push(conflict())}
      },
      _=>unreachable!()
   }
 }
 // A complete authorized view can discover new objects. A filtered/partial
 // catalog does not establish remote absence for any proposed creation.
 for r in remote{
   if r.tombstone||base.contains_key(&r.logical)||handled.contains(&r.path){continue}
   handled.insert(r.path.clone());
   if !complete||!selected(&r.path){result.push(TreeAction::Deferred{path:r.path.clone()});continue}
   match known(local,&r.path){
      LocalSeen::Missing=>result.push(TreeAction::Download{logical:r.logical.clone(),path:r.path.clone(),expected_revision:r.revision,bytes:identity(r)}),
      LocalSeen::File{bytes,..}if bytes==identity(r)=>result.push(TreeAction::Adopt{logical:r.logical.clone(),revision:r.revision,path:r.path.clone()}),
      LocalSeen::File{..}=>result.push(TreeAction::Conflict{path:r.path.clone()}),
      _=>result.push(TreeAction::Deferred{path:r.path.clone()}),
   }
 }
 for (path,observation) in local{
   if handled.contains(path)||baseline_paths.contains(path)||by_path.contains_key(path){continue}
   if let LocalSeen::File{bytes,..}=observation{
      if complete&&selected(path){result.push(TreeAction::CreateRemote{path:path.clone(),bytes:bytes.clone()})}
      else{result.push(TreeAction::Deferred{path:path.clone()})}
   }
 }
 Ok(result)
}
#[cfg(test)]mod tests{
 use super::*;use std::{fs,io,path::Path};
 fn observe(p:&Path)->LocalSeen{
   match fs::File::open(p){Ok(mut f)=>LocalSeen::File{bytes:cloudsync_base::ordinary_file::copy_checked(&mut f,&mut io::sink(),1024).unwrap(),key:model::file_key(p,&f.metadata().unwrap())},Err(e)if e.kind()==io::ErrorKind::NotFound=>LocalSeen::Missing,Err(_)=>LocalSeen::Unknown}
 }
 fn row(logical:&str,path:&str,bytes:&[u8],revision:i64)->CatalogEntry{CatalogEntry{logical:logical.into(),path:path.into(),digest:model::digest(bytes),size:bytes.len() as u64,revision,tombstone:false}}
 #[test]fn actual_physical_local_move_and_conflict_plans_are_nonmutating(){
   let temp=tempfile::tempdir().unwrap();let root=temp.path();fs::create_dir(root.join("other")).unwrap();let initial=root.join("initial");fs::write(&initial,b"old bytes").unwrap();
   let LocalSeen::File{key,..}=observe(&initial)else{panic!("missing source")};assert!(!key.is_empty());
   let old=row("id1","initial",b"old bytes",1);let base=BTreeMap::from([("id1".into(),Baseline{remote:old.clone(),local_key:key,policy:1})]);
   fs::rename(&initial,root.join("other/moved")).unwrap();let local=BTreeMap::from([("initial".into(),observe(&initial)),("other/moved".into(),observe(&root.join("other/moved")))]);
   let plan=plan_tree(&base,&local,&[old.clone()],true,1,&|_|true,false,false).unwrap();
   assert!(matches!(&plan[..],[TreeAction::MoveRemote{from,to,..}]if from=="initial"&&to=="other/moved"));assert_eq!(fs::read(root.join("other/moved")).unwrap(),b"old bytes");
   let blocked=plan_tree(&base,&local,&[],true,1,&|_|true,true,true).unwrap();assert!(blocked.iter().any(|a|matches!(a,TreeAction::Deferred{path}if path=="initial")));assert!(!blocked.iter().any(|a|matches!(a,TreeAction::DeleteRemote{..}|TreeAction::DeleteLocal{..}|TreeAction::MoveRemote{..}|TreeAction::CreateRemote{..})));
   // Unknown old observation plus a stable moved file is not an independent new upload.
   let unknown=BTreeMap::from([("initial".into(),LocalSeen::Unknown),("other/moved".into(),observe(&root.join("other/moved")))]);
   let protected=plan_tree(&base,&unknown,&[old.clone()],true,1,&|_|true,true,true).unwrap();
   assert_eq!(protected,vec![TreeAction::Deferred{path:"initial".into()}]);
   let mut deleted=old.clone();deleted.tombstone=true;deleted.revision=2;
   let tombstone_conflict=plan_tree(&base,&local,&[deleted],true,1,&|_|true,true,true).unwrap();
   assert_eq!(tombstone_conflict,vec![TreeAction::Conflict{path:"initial".into()}]);
   assert_eq!(fs::read(root.join("other/moved")).unwrap(),b"old bytes");
   let mut remote_move=old.clone();remote_move.path="other/remote-destination".into();remote_move.revision=2;
   let concurrent=plan_tree(&base,&local,&[remote_move.clone()],true,1,&|_|true,true,true).unwrap();
   assert_eq!(concurrent,vec![TreeAction::Conflict{path:"initial".into()}]);
   remote_move.path="other/moved".into();let same=plan_tree(&base,&local,&[remote_move],true,1,&|_|true,true,true).unwrap();
   assert_eq!(same,vec![TreeAction::Adopt{logical:"id1".into(),revision:2,path:"other/moved".into()}]);
   fs::hard_link(root.join("other/moved"),root.join("other/alias")).unwrap();let ambiguous=BTreeMap::from([("initial".into(),observe(&initial)),("other/moved".into(),observe(&root.join("other/moved"))),("other/alias".into(),observe(&root.join("other/alias")))]);
   let guarded=plan_tree(&base,&ambiguous,&[old.clone()],true,1,&|_|true,true,true).unwrap();assert_eq!(guarded,vec![TreeAction::Conflict{path:"initial".into()}]);assert_eq!(fs::read(root.join("other/alias")).unwrap(),b"old bytes");fs::remove_file(root.join("other/alias")).unwrap();
   // Actual local edits after remote change cannot silently overwrite either version.
   fs::rename(root.join("other/moved"),&initial).unwrap();fs::write(&initial,b"local independent edit").unwrap();let local=BTreeMap::from([("initial".into(),observe(&initial))]);
   let new=row("id1","initial",b"remote independent edit",2);
   let conflict=plan_tree(&base,&local,&[new],true,1,&|_|true,true,true).unwrap();assert_eq!(conflict,vec![TreeAction::Conflict{path:"initial".into()}]);assert_eq!(fs::read(&initial).unwrap(),b"local independent edit");
   let scoped=plan_tree(&base,&local,&[old],true,2,&|_|true,true,true).unwrap();assert_eq!(scoped,vec![TreeAction::Deferred{path:"initial".into()}]);
 }
}
