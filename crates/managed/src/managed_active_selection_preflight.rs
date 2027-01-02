//! Shared no-mutation admission observation for controlled directory fixture
//! and prospective active-record preparation. Does not authorize operations.
use super::*;
use cloudsync_engine::managed_scope_gate::{ManagedScopeGate,DirectoryAdmission,PendingScope,PendingKind};

#[derive(PartialEq,Eq)]
pub(super) struct Observation{
 pub(super) context:ManagedWorkspaceContext,
 pub(super) files:BTreeMap<String,String>,
 pub(super) dirs:BTreeMap<String,String>,
 pub(super) ids:BTreeMap<String,String>,
}
#[doc(hidden)] pub fn observe(s:&ManagedSession,db:&IndexDb,gate:&ManagedScopeGate,initial:&crate::local_managed_repository::Catalog,allow_all:bool,expected:Option<&ManagedWorkspaceContext>)->Result<Observation>{
 // Actual existing per-workspace IndexDb lock is borrowed. No read() of
 // payload, recovery, index writes or provider mutation in this function.
 db.check_history_dirs()?;security::locked_path_matches(&db._lock,&db.root.join("sync.lock"))?;
 let uploads=db.uploads()?;let pending=db.pendings()?;
 gate.preflight_pending(uploads.iter().map(|(r,status)|PendingScope{path:&r.path,
       kind:if status=="conflict"{PendingKind::ConflictProposal}else{PendingKind::Upload},existing_rule_excludes:false})
       .chain(pending.iter().map(|r|PendingScope{path:&r.path,kind:PendingKind::Replacement,existing_rule_excludes:false})))?;
 ensure!(uploads.is_empty()&&pending.is_empty(),"scoped file fixture requires no unresolved operations");
 let local=scan(s)?;let(files,dirs)=(&local.0,&local.1);
 let remote_dirs=remote_directory_paths(initial);let remote_files=initial.files();let explicit=initial.directories();
 if let Some(roots)=gate.only_roots(){
   ensure!(roots.iter().all(|root|dirs.contains_key(root)||remote_dirs.contains_key(root)),"scoped directory fixture root not observed directory");
 }else{ensure!(allow_all,"scoped directory fixture requires explicit roots");}
 let known_files=db.file_anchors()?;let known_dirs=db.dir_anchors()?;
 // Typed admitted parent required; legacy implied admitted path is HOLD.
 // Transit-only ancestors may stay implicit for a real admitted descendant.
 for (k,path) in &remote_dirs{
   if gate.directory(path,false)?==DirectoryAdmission::Admitted{
      ensure!(explicit.iter().any(|d|key(&d.path)==*k),"scoped directory fixture admitted remote directory lacks explicit proof");
   }
 }
 ensure!(!files.keys().any(|k|remote_dirs.contains_key(k))&&!remote_files.iter().any(|f|dirs.contains_key(&key(&f.path))),"scoped directory fixture type collision");
 ensure!(!remote_files.iter().any(|f|files.contains_key(&key(&f.path))&&!known_files.iter().any(|r|r.path==f.path)),"scoped directory fixture unanchored same-path file");
 // All previously known anchors (including excluded) must still be exact.
 // Conservative controlled additions only, no legacy/missing/move guesses.
 for r in &known_files{
   let path=files.get(&key(&r.path)).context("scoped file fixture local path changed")?;
   ensure!(path==&r.path&&r.local_id.as_deref()==Some(local_id_for(s,path,false)?.as_str())&&
      remote_files.iter().any(|f|f.path==r.path&&f.id==r.logical_id),"scoped file fixture identity changed");
 }
 for r in &known_dirs{
   let path=dirs.get(&key(&r.path)).context("scoped file fixture directory changed")?;
   ensure!(r.local_id.as_deref()==Some(local_id_for(s,path,true)?.as_str()),"scoped file fixture directory identity changed");
   ensure!(path==&r.path&&remote_dirs.get(&key(&r.path))==Some(&r.path)&&
      explicit.iter().find(|d|d.path==r.path).map(|d|d.id.as_str())==r.logical_id.as_deref(),"scoped directory fixture anchor moved or missing");
 }
 let context=managed_workspace_tree::context(s.selection_context_for(initial.generation())?,&local)?;
 ensure!(expected.is_none_or(|c|c==&context),"managed active selection preflight review context changed");
 let ids=scoped_fixture_ids(s,files,dirs)?;
 let(files,dirs)=local;
 Ok(Observation{context,files,dirs,ids})
}
// RestoreAll is a policy change only, not a selected reconciliation grant.
// Do not make restoration impossible merely because excluded paths changed
// while selected. Exact current full proof, identities and unresolved rows
// still gate publication; the subsequent ordinary pass handles conflicts.
pub(super) fn observe_restore(s:&ManagedSession,db:&IndexDb,initial:&crate::local_managed_repository::Catalog,expected:&ManagedWorkspaceContext)->Result<Observation>{
 db.check_history_dirs()?;security::locked_path_matches(&db._lock,&db.root.join("sync.lock"))?;
 ensure!(db.uploads()?.is_empty()&&db.pendings()?.is_empty(),"managed active selection unresolved operations; review later");
 let local=scan(s)?;let(files,dirs)=(&local.0,&local.1);
 let context=managed_workspace_tree::context(s.selection_context_for(initial.generation())?,&local)?;
 ensure!(&context==expected,"managed active restoration review context changed");
 let ids=scoped_fixture_ids(s,files,dirs)?;let(files,dirs)=local;
 Ok(Observation{context,files,dirs,ids})
}
pub(super) fn verify_current(s:&ManagedSession,db:&IndexDb,observation:&Observation)->Result<()>{
 db.check_history_dirs()?;security::locked_path_matches(&db._lock,&db.root.join("sync.lock"))?;
 let (files,dirs)=scan(s)?;let current=s.sync_catalog()?;
 ensure!(files==observation.files&&dirs==observation.dirs&&current.generation()==observation.context.catalog.generation,"scoped file fixture inventory changed before reconciliation");
 ensure!(scoped_fixture_ids(s,&files,&dirs)?==observation.ids,"scoped directory fixture new path identity changed");
 Ok(())
}
