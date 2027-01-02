
 // Opt-in new managed Local sync iteration. No automatic deletion; no broad
 // scans outside bound workspace. Baseline/index is private, hidden and excluded.
 use super::*;
 use cloudsync_base::ordinary_reconcile::{self,Seen,Side,Plan,DeletePolicy};
 use cloudsync_base::ordinary_file::Identity;
 use std::collections::{BTreeMap,BTreeSet};
 use rusqlite::{Connection,OptionalExtension,params};
 #[path="managed_active_selection_store.rs"] mod active_selection_store;
 #[path="managed_active_selection_preflight.rs"] mod active_selection_preflight;
 const INDEX_NAME:&str=".cloudsync-managed-state";
 const ENTRY_LIMIT:usize=8192;
 const SELECTED_FRESH_BATCH_MAX:usize=128;
 // Reserve fixed report fields and stdout framing within the native 1 MiB cap.
 const SELECTED_FRESH_BATCH_PATH_BYTES:usize=1024*1024-4096;
 fn selected_fresh_batch_charge(current:usize,p:&str)->Result<usize>{
  let canonical=key(p);
  let wire_cost=serde_json::to_vec(p)?.len().checked_add(serde_json::to_vec(&canonical)?.len()).and_then(|n|n.checked_add(2)).context("selected batch path cost overflow")?;
  let total=current.checked_add(wire_cost).context("selected batch path budget overflow")?;
  ensure!(total<=SELECTED_FRESH_BATCH_PATH_BYTES,"selected batch report byte bound exceeded; no partial plan");
  Ok(total)
 }
 #[cfg(test)]
 #[test]
 fn selected_fresh_batch_report_wire_budget(){
  let p="Included/\u{0130} quote\" slash\\ sample";
  let cost=serde_json::to_vec(p).unwrap().len()+serde_json::to_vec(&key(p)).unwrap().len()+2;
  assert!(cost>p.len()+key(p).len()+2);
  assert_eq!(selected_fresh_batch_charge(SELECTED_FRESH_BATCH_PATH_BYTES-cost,p).unwrap(),SELECTED_FRESH_BATCH_PATH_BYTES);
  assert!(selected_fresh_batch_charge(SELECTED_FRESH_BATCH_PATH_BYTES-cost+1,p).is_err());
  assert!(selected_fresh_batch_charge(usize::MAX,p).is_err());
 }
 #[derive(Clone,Debug,PartialEq,Eq)]
 enum SelectedFreshCandidate{Local(String,Identity),Remote(String,Identity)}
 type SelectedFreshPeer=(String,String,Identity); // local FileID, logical ID, content
 // The initial fresh set is a finite, reviewed snapshot, not a recursive work
 // queue. Each successful terminal item moves from fresh to peers; every next
 // observation must still match the retained parent and peer identities.
 // This intentionally refuses new arrivals, case-only moves and broken parent
 // bindings instead of treating them as fresh uploads/downloads.
 #[derive(Clone,Debug,PartialEq,Eq)]
 struct SelectedFreshBatchSnapshot{
  fresh:BTreeMap<String,SelectedFreshCandidate>,
  parents:BTreeMap<String,(String,String)>,
  peers:BTreeMap<String,SelectedFreshPeer>,
 }
 struct SelectedFreshApplied{uploaded:u64,downloaded:u64,remaining_fresh:usize,peer:SelectedFreshPeer}
 enum SelectedFreshStep{Plan(SelectedFreshBatchSnapshot),Applied(SelectedFreshApplied)}

 // Test-only opt-in operation counts for the ordinary synthetic no-op fixture.
 // No path, identifier, file contents, key, or timing/logging in production.
 #[cfg(test)]
 #[derive(Default,Serialize)]
 pub(super) struct SyncCounts{
  catalog_read_attempts:u64,local_observations:u64,full_digest_attempts:u64,
  local_id_attempts:u64,baseline_queries:u64,baseline_save_attempts:u64,
  directory_save_attempts:u64,workspace_scan_attempts:u64,
  failed_candidate_write_attempts:u64,failed_candidate_stage_observations:u64,failed_candidate_stage_bytes:u64
 }
 #[cfg(test)]
 thread_local!{static SYNC_COUNTS:std::cell::RefCell<Option<SyncCounts>>=const{std::cell::RefCell::new(None)};}
 #[cfg(test)]
 thread_local!{static FIXTURE_SCOPE_READ_GUARD:std::cell::RefCell<Option<cloudsync_engine::managed_scope_gate::ManagedScopeGate>>=const{std::cell::RefCell::new(None)};}
 #[cfg(test)]
 thread_local!{static FIXTURE_SCOPE_DIRECTORY_FAIL:std::cell::RefCell<Option<(String,bool)>>=const{std::cell::RefCell::new(None)};}
 #[cfg(test)]
 fn note_count(f:impl FnOnce(&mut SyncCounts)){SYNC_COUNTS.with(|c|{if let Some(v)=c.borrow_mut().as_mut(){f(v)}});}
 #[cfg(test)]
 pub(super) fn with_sync_counts<T>(f:impl FnOnce()->Result<T>)->Result<(T,SyncCounts)>{
  struct Reset;
  impl Drop for Reset{fn drop(&mut self){SYNC_COUNTS.with(|c|{c.borrow_mut().take();});}}
  SYNC_COUNTS.with(|c|{assert!(c.borrow().is_none());*c.borrow_mut()=Some(SyncCounts::default());});
  let _reset=Reset;
  let result=f();
  let counts=SYNC_COUNTS.with(|c|c.borrow_mut().take().expect("test-only counts"));
  result.map(|r|(r,counts))
 }
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]struct IndexMarker{schema:u32,repo_id:String,workspace_id:String}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]struct Snapshot{digest:String,size:u64}
 impl From<Identity> for Snapshot{fn from(i:Identity)->Self{Self{digest:i.digest,size:i.size}}}
 impl Snapshot{fn identity(&self)->Identity{Identity{digest:self.digest.clone(),size:self.size}}}
 #[derive(Clone,Debug)]struct DirAnchor{path:String,logical_id:Option<String>,local_id:Option<String>}
 #[derive(Clone,Debug)]struct FileAnchor{path:String,logical_id:String,local_id:Option<String>,digest:String,size:u64}
 #[derive(Clone,Debug,Serialize,Deserialize)]struct Upload{path:String,logical_id:String,proposal:String,expected:u64,content:Snapshot,#[serde(default,skip_serializing_if="Option::is_none")]local_id:Option<String>,#[serde(default,skip_serializing_if="Option::is_none")]recipe:Option<cloudsync_base::processor_policy::ManagedWriteRecipe>}
 #[derive(Clone,Debug,Serialize,Deserialize)]struct Pending{op:String,path:String,before:Snapshot,after:Snapshot,remote_id:String,#[serde(default,skip_serializing_if="Option::is_none")]acl:Option<AclPending>}
 #[derive(Clone,Debug,Serialize,Deserialize)]struct AclPending{fingerprint:String,original_id:String,stage_id:Option<String>,parent_id:String,#[serde(default)]same_parent:bool,#[serde(default,skip_serializing_if="Option::is_none")]history_move:Option<HistoryMovePlan>}
 #[derive(Clone,Copy,Debug,Serialize,Deserialize,PartialEq,Eq)]enum HistoryMovePhase{Planned,PublishDispatched,NewVerified}
 #[derive(Clone,Debug,Serialize,Deserialize)]struct HistoryMovePlan{version:u8,phase:HistoryMovePhase,old_full_id:String,stage_full_id:Option<String>,history_parent_id:String,history_parent_acl:String,workspace_parent_acl:String,acl:security::HistoryAclTransition}
 struct IndexDb{root:PathBuf,root_id:String,history_id:String,db:Connection,_lock:std::fs::File,scope_epoch:Option<[u8;16]>}
 #[cfg_attr(test,derive(Clone))]
 #[derive(Default,Debug,Serialize)]pub struct SyncReport{pub uploaded:usize,pub downloaded:usize,pub local_updates:usize,pub adopted:usize,pub local_directories:usize,pub remote_directories:usize,pub conflicts:Vec<String>,pub deferred:Vec<String>,pub conflict_proposals:BTreeMap<String,String>,
  /// Files whose content the repository could not give out, each with its reason.
  /// Neither side of such a file was changed; its baseline stays as it was.
  pub unreadable:BTreeMap<String,String>}
 fn key(p:&str)->String{p.to_lowercase()}
 fn require_ack_identity(expected_id:&str,expected_acl:&str,actual_id:&str,actual_acl:&str)->Result<()>{
  ensure!(actual_id==expected_id&&actual_acl==expected_acl,"published ACL identity changed");Ok(())
 }
 fn identity_path(p:&Path)->Result<Identity>{#[cfg(test)] note_count(|c|c.full_digest_attempts+=1);let v=digest_file(p,DATA_LIMIT)?;Ok(Identity{size:v.len,digest:blake3::Hash::from_bytes(v.blake3).to_hex().to_string()})}
 fn remote_identity(f:&crate::local_managed_repository::CatalogFileInfo)->Identity{Identity{size:f.size,digest:f.digest.clone()}}
 fn to_seen(f:Option<&crate::local_managed_repository::CatalogFileInfo>)->Seen{f.map_or(Seen::Missing,|f|Seen::File(remote_identity(f)))}
 fn read_seen(a:&ProfileAuthority,path:&str)->Seen{
 #[cfg(test)]
 FIXTURE_SCOPE_READ_GUARD.with(|slot|{if let Some(gate)=slot.borrow().as_ref(){assert!(gate.file(path,false).unwrap(),"scoped fixture attempted excluded content observation");}});
 #[cfg(test)] note_count(|c|c.local_observations+=1);match workspace_target(a,path,false){Ok(p)=>match fs::symlink_metadata(&p){Ok(_)=>identity_path(&p).map(Seen::File).unwrap_or(Seen::Unknown),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Seen::Missing,Err(_)=>Seen::Unknown},Err(e)if e.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::NotFound)=>Seen::Missing,Err(_)=>Seen::Unknown}}
 fn inside_blocked(path:&str,blocks:&BTreeSet<String>)->bool{blocks.iter().any(|b|path==b||path.strip_prefix(b).is_some_and(|s|s.starts_with('/')))}
 fn reserved(p:&str)->bool{reserved_index(p)}
 impl IndexDb{
  fn open(s:&ManagedSession)->Result<Self>{
   s.authority.work_ok()?;let root=s.profile.workspace.join(INDEX_NAME);let marker=IndexMarker{schema:1,repo_id:s.profile.public.repo_id.clone(),workspace_id:s.profile.workspace_id.clone()};
   match fs::symlink_metadata(&root){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{security::create_private(&root)?;security::mark_hidden(&root)?;write_new(&root.join("index-marker.json"),&marker)?;security::create_private(&root.join("history"))?;},Ok(_)=>{},Err(e)=>return Err(e.into())}
   security::private_dir(&root)?;let root_id=security::identity(&root,true)?;security::ensure_hidden(&root)?;let old:IndexMarker=read_json(&root.join("index-marker.json"))?;ensure!(old==marker,"workspace index identity mismatch");security::private_dir(&root.join("history"))?;let history_id=security::identity(&root.join("history"),true)?;
   let lock=security::exclusive_lock(&root.join("sync.lock"))?;let file=root.join("index.sqlite");
   if file.exists(){security::ordinary(&file,false)?;}let db=Connection::open(file)?;db.busy_timeout(std::time::Duration::from_secs(5))?;
   db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS baseline(k TEXT PRIMARY KEY,path TEXT NOT NULL,logical_id TEXT NOT NULL,digest TEXT NOT NULL,size INTEGER NOT NULL,local_id TEXT); CREATE TABLE IF NOT EXISTS pending(k TEXT PRIMARY KEY,body TEXT NOT NULL); CREATE TABLE IF NOT EXISTS upload_outbox(k TEXT PRIMARY KEY,body TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','conflict'))); CREATE TABLE IF NOT EXISTS dir_baseline(k TEXT PRIMARY KEY,path TEXT NOT NULL,logical_id TEXT,local_id TEXT);")?;
   for table in ["baseline","dir_baseline"]{let mut q=db.prepare(&format!("PRAGMA table_info({table})"))?;let cols=q.query_map([],|row|row.get::<_,String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;drop(q);if !cols.iter().any(|x|x=="local_id"){db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN local_id TEXT;"))?;}}
   let value=Self{root,root_id,history_id,db,_lock:lock,scope_epoch:None};value.check_history_dirs()?;Ok(value)
  }
  // Existing-only observation: no index initialization, schema migration or
  // baseline/pending/outbox writes. SQLite may use existing WAL coordination.
  fn open_observer(s:&ManagedSession)->Result<Option<Self>>{
   s.authority.work_ok()?;let root=s.profile.workspace.join(INDEX_NAME);
   match fs::symlink_metadata(&root){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),Ok(_)=>{}}
   security::private_dir(&root)?;security::ensure_hidden(&root)?;let root_id=security::identity(&root,true)?;
   let marker:IndexMarker=read_json(&root.join("index-marker.json"))?;ensure!(marker==IndexMarker{schema:1,repo_id:s.profile.public.repo_id.clone(),workspace_id:s.profile.workspace_id.clone()},"workspace index identity mismatch");
   let history=root.join("history");security::private_dir(&history)?;let history_id=security::identity(&history,true)?;
   let lock=security::existing_exclusive_lock(&root.join("sync.lock"))?;let file=root.join("index.sqlite");security::ordinary(&file,false)?;
   let db=Connection::open_with_flags(&file,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;db.busy_timeout(std::time::Duration::from_secs(5))?;
   let value=Self{root,root_id,history_id,db,_lock:lock,scope_epoch:None};value.check_history_dirs()?;
   security::locked_path_matches(&value._lock,&value.root.join("sync.lock"))?;Ok(Some(value))
  }
  fn base(&self,path:&str)->Result<Option<Identity>>{#[cfg(test)] note_count(|c|c.baseline_queries+=1);
   let r:Option<(String,i64)>=self.db.query_row("SELECT digest,size FROM baseline WHERE k=?1",[key(path)],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
   r.map(|(digest,size)|{ensure!(opaque(&digest)&&size>=0,"invalid managed index baseline");Ok(Identity{digest,size:u64::try_from(size)?})}).transpose()
  }
  fn baseline_paths(&self)->Result<Vec<String>>{let mut stmt=self.db.prepare("SELECT path FROM baseline ORDER BY k LIMIT 8193")?;let r=stmt.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;ensure!(r.len()<=ENTRY_LIMIT&&r.iter().all(|p|valid_path(p)&&!reserved(p)),"invalid managed baseline paths");Ok(r)}
  fn file_anchors(&self)->Result<Vec<FileAnchor>>{let mut q=self.db.prepare("SELECT path,logical_id,local_id,digest,size FROM baseline LIMIT 8193")?;let rows=q.query_map([],|r|Ok(FileAnchor{path:r.get(0)?,logical_id:r.get(1)?,local_id:r.get(2)?,digest:r.get(3)?,size:r.get(4)?}))?.collect::<rusqlite::Result<Vec<_>>>()?;ensure!(rows.len()<=ENTRY_LIMIT&&rows.iter().all(|r|valid_path(&r.path)&&!reserved(&r.path)&&opaque(&r.logical_id)&&opaque(&r.digest)&&r.size<=DATA_LIMIT&&r.local_id.as_deref().is_none_or(valid_local_id)),"invalid file anchors");Ok(rows)}
  fn dir_anchors(&self)->Result<Vec<DirAnchor>>{let mut q=self.db.prepare("SELECT path,logical_id,local_id FROM dir_baseline LIMIT 8193")?;let rows=q.query_map([],|r|Ok(DirAnchor{path:r.get(0)?,logical_id:r.get(1)?,local_id:r.get(2)?}))?.collect::<rusqlite::Result<Vec<_>>>()?;ensure!(rows.len()<=ENTRY_LIMIT&&rows.iter().all(|r|valid_path(&r.path)&&!reserved(&r.path)&&r.logical_id.as_ref().is_none_or(|id|opaque(id))&&r.local_id.as_deref().is_none_or(valid_local_id)),"invalid directory anchors");Ok(rows)}
  fn save_dir(&self,path:&str,id:Option<&str>,local_id:&str)->Result<()>{#[cfg(test)] note_count(|c|c.directory_save_attempts+=1);ensure!(valid_path(path)&&!reserved(path)&&id.is_none_or(opaque)&&valid_local_id(local_id),"invalid directory anchor");self.db.execute("INSERT INTO dir_baseline(k,path,logical_id,local_id) VALUES(?1,?2,?3,?4) ON CONFLICT(k) DO UPDATE SET path=excluded.path,logical_id=excluded.logical_id,local_id=excluded.local_id",params![key(path),path,id,local_id])?;Ok(())}
  fn clear_dir(&self,path:&str)->Result<()>{self.db.execute("DELETE FROM dir_baseline WHERE k=?1",[key(path)])?;Ok(())}
  fn save(&mut self,path:&str,id:Option<(&str,&Identity,&str)>)->Result<()>{#[cfg(test)] note_count(|c|c.baseline_save_attempts+=1);
   let tx=self.db.transaction()?;if let Some((id,v,local_id))=id{ensure!(valid_local_id(local_id),"invalid local identity");tx.execute("INSERT INTO baseline(k,path,logical_id,digest,size,local_id) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(k) DO UPDATE SET path=excluded.path,logical_id=excluded.logical_id,digest=excluded.digest,size=excluded.size,local_id=excluded.local_id",params![key(path),path,id,v.digest,i64::try_from(v.size)?,local_id])?;}
   else{tx.execute("DELETE FROM baseline WHERE k=?1",[key(path)])?;}
   tx.execute("DELETE FROM pending WHERE k=?1",[key(path)])?;tx.commit()?;Ok(())
  }
  // Selected fresh acknowledgment is insert-only. Upload baseline and its
  // exact durable pending row advance in one SQLite transaction; no fallback
  // to ordinary upsert/recovery or destructive clearing.
  fn commit_selected_fresh_anchor(&self,path:&str,logical:&str,content:&Identity,local:&str,upload:Option<&Upload>,check:&dyn Fn(&IndexDb)->Result<()>)->Result<()>{
    ensure!(valid_path(path)&&!reserved(path)&&opaque(logical)&&opaque(&content.digest)&&content.size<=DATA_LIMIT&&valid_local_id(local),"selected fresh baseline identity invalid");
    if let Some(r)=upload{validate_upload(r)?;ensure!(r.path==path&&r.logical_id==logical&&r.local_id.as_deref()==Some(local)&&r.content.identity()==*content,"selected fresh outbox binding differs");}
    check(self)?;let tx=rusqlite::Transaction::new_unchecked(&self.db,rusqlite::TransactionBehavior::Immediate)?;
    let pending:i64=tx.query_row("SELECT COUNT(*) FROM pending",[],|r|r.get(0))?;let outbox:i64=tx.query_row("SELECT COUNT(*) FROM upload_outbox",[],|r|r.get(0))?;
    ensure!(pending==0&&outbox==(if upload.is_some(){1}else{0}),"selected fresh acknowledgment unresolved state changed");
    tx.execute("INSERT INTO baseline(k,path,logical_id,digest,size,local_id) VALUES(?1,?2,?3,?4,?5,?6)",params![key(path),path,logical,content.digest,i64::try_from(content.size)?,local])?;
    if let Some(r)=upload{ensure!(tx.execute("DELETE FROM upload_outbox WHERE k=?1 AND body=?2 AND status='pending'",params![key(path),serde_json::to_string(r)?])?==1,"selected fresh upload row changed");}
    check(self)?;tx.commit()?;Ok(())
  }
  fn save_pending(&self,r:&Pending)->Result<()>{ensure!(opaque(&r.op)&&opaque(&r.remote_id)&&valid_path(&r.path)&&!reserved(&r.path),"invalid managed pending operation");let body=serde_json::to_string(r)?;ensure!(body.len()<=16*1024,"pending metadata size");self.db.execute("INSERT INTO pending VALUES(?1,?2)",params![key(&r.path),body])?;Ok(())}
  fn update_pending(&self,old:&Pending,new:&Pending)->Result<()>{let n=self.db.execute("UPDATE pending SET body=?2 WHERE k=?1 AND body=?3",params![key(&old.path),serde_json::to_string(new)?,serde_json::to_string(old)?])?;ensure!(n==1,"pending changed");Ok(())}
  fn clear_pending(&self,path:&str)->Result<()>{self.db.execute("DELETE FROM pending WHERE k=?1",[key(path)])?;Ok(())}
  fn require_pending_exact(&self,r:&Pending)->Result<()>{let body=serde_json::to_string(r)?;let present:Option<String>=self.db.query_row("SELECT body FROM pending WHERE k=?1",[key(&r.path)],|row|row.get(0)).optional()?;ensure!(present.as_deref()==Some(body.as_str()),"unpublished pending row changed");Ok(())}
  fn clear_pending_exact(&self,r:&Pending)->Result<()>{let n=self.db.execute("DELETE FROM pending WHERE k=?1 AND body=?2",params![key(&r.path),serde_json::to_string(r)?])?;ensure!(n==1,"unpublished pending row changed before cleanup acknowledgement");Ok(())}
  fn pendings(&self)->Result<Vec<Pending>>{read_pending_rows(&self.db)}
  fn save_upload(&self,r:&Upload)->Result<()>{validate_upload(r)?;self.db.execute("INSERT INTO upload_outbox VALUES(?1,?2,'pending')",params![key(&r.path),serde_json::to_string(r)?])?;Ok(())}
  fn update_upload(&self,old:&Upload,new:&Upload)->Result<()>{validate_upload(new)?;let n=self.db.execute("UPDATE upload_outbox SET body=?2 WHERE k=?1 AND body=?3 AND status='pending'",params![key(&old.path),serde_json::to_string(new)?,serde_json::to_string(old)?])?;ensure!(n==1,"upload changed before recipe re-freeze");Ok(())}
  fn upload_status(&self,r:&Upload,status:&str)->Result<()>{ensure!(status=="conflict","invalid upload status");let n=self.db.execute("UPDATE upload_outbox SET status=?2 WHERE k=?1 AND body=?3",params![key(&r.path),status,serde_json::to_string(r)?])?;ensure!(n==1,"upload changed");Ok(())}
  fn clear_upload(&self,r:&Upload)->Result<()>{let n=self.db.execute("DELETE FROM upload_outbox WHERE k=?1 AND body=?2",params![key(&r.path),serde_json::to_string(r)?])?;ensure!(n==1,"upload changed");Ok(())}
  fn commit_upload_anchor(&mut self,r:&Upload)->Result<bool>{let Some(local_id)=r.local_id.as_deref()else{return Ok(false)};validate_upload(r)?;let tx=self.db.transaction()?;tx.execute("INSERT INTO baseline(k,path,logical_id,digest,size,local_id) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(k) DO UPDATE SET path=excluded.path,logical_id=excluded.logical_id,digest=excluded.digest,size=excluded.size,local_id=excluded.local_id",params![key(&r.path),r.path,r.logical_id,r.content.digest,i64::try_from(r.content.size)?,local_id])?;let n=tx.execute("DELETE FROM upload_outbox WHERE k=?1 AND body=?2",params![key(&r.path),serde_json::to_string(r)?])?;ensure!(n==1,"upload changed before anchor");tx.commit()?;Ok(true)}
  fn uploads(&self)->Result<Vec<(Upload,String)>>{read_upload_rows(&self.db)}
  fn check_history_dirs(&self)->Result<()>{security::private_dir(&self.root)?;security::private_dir(&self.root.join("history"))?;ensure!(security::identity(&self.root,true)?==self.root_id&&security::identity(&self.root.join("history"),true)?==self.history_id,"history directory identity changed");Ok(())}
  fn archive(&self,r:&Pending)->PathBuf{self.root.join("history").join(format!("{}.bin",r.op))}
 }
 // Bound SQLite TEXT before copying/decoding it in Rust. NULL is a rejection,
 // not a filter: malformed rows must remain durable and block recovery.
 const JOURNAL_BODY_LIMIT:usize=16*1024;
 fn journal_text<'r>(row:&'r rusqlite::Row<'_>,col:usize)->Result<&'r str>{
  row.get_ref(col)?.as_str().map_err(|_|anyhow::anyhow!("invalid bounded journal text"))
 }
 fn read_pending_rows(db:&Connection)->Result<Vec<Pending>>{
  let mut q=db.prepare("SELECT CASE WHEN typeof(k)='text' AND length(CAST(k AS BLOB))<=65536 THEN k END, CASE WHEN typeof(body)='text' AND length(CAST(body AS BLOB))<=16384 THEN body END FROM pending LIMIT 8193")?;
  let mut scanner=q.query([])?;let mut result=Vec::new();
  while let Some(row)=scanner.next()?{
   ensure!(result.len()<ENTRY_LIMIT,"pending count bound");
   let row_key=journal_text(row,0)?;let body=journal_text(row,1)?;
   ensure!(body.len()<=JOURNAL_BODY_LIMIT,"pending body bound");
   let r:Pending=serde_json::from_str(body).map_err(|_|anyhow::anyhow!("invalid pending record encoding"))?;
   ensure!(opaque(&r.op)&&opaque(&r.remote_id)&&opaque(&r.before.digest)&&opaque(&r.after.digest)&&valid_path(&r.path)&&!reserved(&r.path)&&r.before.size<=DATA_LIMIT&&r.after.size<=DATA_LIMIT&&r.acl.as_ref().is_none_or(|a|opaque(&a.fingerprint)&&valid_local_id(&a.original_id)&&valid_local_id(&a.parent_id)&&a.stage_id.as_deref().is_none_or(valid_local_id)),"invalid pending record");
   ensure!(row_key==key(&r.path),"pending row key mismatch");result.push(r);
  }Ok(result)
 }
 fn read_upload_rows(db:&Connection)->Result<Vec<(Upload,String)>>{
  let mut q=db.prepare("SELECT CASE WHEN typeof(k)='text' AND length(CAST(k AS BLOB))<=65536 THEN k END, CASE WHEN typeof(body)='text' AND length(CAST(body AS BLOB))<=16384 THEN body END, CASE WHEN typeof(status)='text' AND status IN ('pending','conflict') THEN status END FROM upload_outbox LIMIT 8193")?;
  let mut scanner=q.query([])?;let mut result=Vec::new();
  while let Some(row)=scanner.next()?{
   ensure!(result.len()<ENTRY_LIMIT,"upload count bound");
   let row_key=journal_text(row,0)?;let body=journal_text(row,1)?;let status=journal_text(row,2)?;
   ensure!(body.len()<=JOURNAL_BODY_LIMIT&&(status=="pending"||status=="conflict"),"upload metadata bound");
   let r:Upload=serde_json::from_str(body).map_err(|_|anyhow::anyhow!("invalid upload record encoding"))?;
   validate_upload(&r)?;ensure!(row_key==key(&r.path),"upload row key mismatch");result.push((r,status.to_owned()));
  }Ok(result)
 }
 fn validate_upload(r:&Upload)->Result<()>{ensure!(valid_path(&r.path)&&!reserved(&r.path)&&opaque(&r.logical_id)&&opaque(&r.proposal)&&opaque(&r.content.digest)&&r.content.size<=DATA_LIMIT&&r.expected>0&&r.local_id.as_deref().is_none_or(valid_local_id)&&r.recipe.as_ref().is_none_or(|v|v.path==r.path),"invalid durable upload");Ok(())}
 // Unknown observation or identity I/O cannot authorize dropping durable work.
 fn pending_source_matches(r:&Upload,observed:Seen,local_id:impl FnOnce()->Result<String>)->Result<bool>{
  match observed{
   Seen::Unknown=>Err(anyhow::anyhow!("pending upload source observation unavailable; retain outbox")),
   Seen::Excluded=>Err(anyhow::anyhow!("pending upload source excluded; retain outbox")),
   Seen::Missing=>Ok(false),
   Seen::File(v) if v!=r.content.identity()=>Ok(false),
   Seen::File(_)=>match r.local_id.as_ref(){Some(id)=>Ok(local_id()?==*id),None=>Ok(true)},
  }
 }
 // A one-shot, exact-path test-only observation seam. Normal builds read the
 // same authorized source, and tests not arming it do the same.
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 enum ReplacementRenamePhase{Quarantine,Publish,RecoverOriginal,BeforeOldMove,AfterHistoryAcl,AfterHistoryArchive}
 #[cfg(test)]
 std::thread_local!{
  static FIXTURE_UPLOAD_OBSERVATION:std::cell::RefCell<Option<(String,Seen)>>=std::cell::RefCell::new(None);
  static FIXTURE_UPLOAD_IDENTITY_ERROR:std::cell::RefCell<Option<String>>=std::cell::RefCell::new(None);
  static FIXTURE_POST_RENAME_UNKNOWN:std::cell::RefCell<Option<(String,ReplacementRenamePhase)>>=std::cell::RefCell::new(None);
  static FIXTURE_HELD_ACK_RACE:std::cell::RefCell<Option<HeldAckRaceFixture>>=std::cell::RefCell::new(None);
  static FIXTURE_FULL_CANDIDATE_FAULT:std::cell::RefCell<Option<(String,bool)>>=std::cell::RefCell::new(None);
  static FIXTURE_FULL_CANDIDATE_RECEIPT:std::cell::RefCell<Option<serde_json::Value>>=std::cell::RefCell::new(None);
 }
 #[cfg(test)]
 #[derive(Clone,Copy,PartialEq,Eq)]
 enum AckRacePhase{BeforeAcquire,AfterAcquire}
 #[cfg(test)]
 struct HeldAckRaceFixture{
  phase:AckRacePhase,dest:PathBuf,retained:PathBuf,candidate:PathBuf,candidate_id:String,expected_id:String,
 }
 #[cfg(test)]
 fn fixture_held_ack_race(phase:AckRacePhase,r:&Pending,dest:&Path)->Result<bool>{
  let fixture=FIXTURE_HELD_ACK_RACE.with(|slot|{
   let mut v=slot.borrow_mut();
   if v.as_ref().is_some_and(|x|x.phase==phase&&x.dest.as_path()==dest){v.take()}else{None}
  });
  let Some(f)=fixture else{return Ok(false)};
  let a=r.acl.as_ref().context("fixture ACL transaction")?;
  ensure!(r.path=="course/file.txt"&&a.stage_id.as_deref()==Some(f.expected_id.as_str()),"fixture unexpected operation");
  ensure!(security::identity(&f.candidate,false)?==f.candidate_id&&
      security::acl_fingerprint(&f.candidate)?==a.fingerprint&&identity_path(&f.candidate)?==r.after.identity()&&
      f.candidate_id!=f.expected_id,"fixture replacement witness differs");
  let absent=|p:&Path|fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
  ensure!(absent(&f.retained),"fixture retained path occupied");
  match phase{
   AckRacePhase::BeforeAcquire=>{
    ensure!(security::identity(dest,false)?==f.expected_id&&security::acl_fingerprint(dest)?==a.fingerprint&&
        identity_path(dest)?==r.after.identity(),"fixture original publication changed");
    cloudsync_engine::moves::rename_no_replace(dest,&f.retained)?;
    cloudsync_engine::moves::rename_no_replace(&f.candidate,dest)?;
    ensure!(security::identity(&f.retained,false)?==f.expected_id&&security::identity(dest,false)?==f.candidate_id&&
        security::acl_fingerprint(&f.retained)?==a.fingerprint&&security::acl_fingerprint(dest)?==a.fingerprint&&
        identity_path(&f.retained)?==r.after.identity()&&identity_path(dest)?==r.after.identity()&&absent(&f.candidate),
        "fixture same-byte substitution not established");
   },
   AckRacePhase::AfterAcquire if a.history_move.is_some()=>{
    cloudsync_engine::moves::rename_no_replace(dest,&f.retained)?;
    cloudsync_engine::moves::rename_no_replace(&f.candidate,dest)?;
    ensure!(security::identity(&f.retained,false)?==f.expected_id&&security::identity(dest,false)?==f.candidate_id&&
        identity_path(&f.retained)?==r.after.identity()&&identity_path(dest)?==r.after.identity()&&absent(&f.candidate),
        "fixture shared same-byte substitution not established");
   },
   AckRacePhase::AfterAcquire=>{
    // Use the existing native no-replace operation, not a forced unlock or
    // generic error. A different platform error is a failed fixture proof.
    let e=cloudsync_engine::moves::rename_no_replace(dest,&f.retained).err().context("fixture held source moved unexpectedly")?;
    ensure!(e.downcast_ref::<std::io::Error>().and_then(|x|x.raw_os_error())==Some(32),
        "fixture did not observe a sharing violation");
    ensure!(absent(&f.retained)&&security::identity(&f.candidate,false)?==f.candidate_id,
        "fixture sharing refusal changed names");
   }
  }
  Ok(true)
 }
 fn upload_observation(a:&ProfileAuthority,path:&str)->Seen{
  #[cfg(test)]
  if let Some(seen)=FIXTURE_UPLOAD_OBSERVATION.with(|slot|{
   let mut value=slot.borrow_mut();
   if value.as_ref().is_some_and(|(p,_)|p==path){value.take().map(|(_,seen)|seen)}else{None}
  }){return seen;}
  read_seen(a,path)
 }
 fn upload_identity(a:&ManagedSession,path:&str)->Result<String>{
  #[cfg(test)]
  if FIXTURE_UPLOAD_IDENTITY_ERROR.with(|slot|{let mut value=slot.borrow_mut();if value.as_deref()==Some(path){value.take();true}else{false}}){anyhow::bail!("fixture pending source identity unavailable");}
  local_id_for(a,path,false)
 }
 // A rename error does not prove the namespace is unchanged. Keep the
 // journal and both versions; never attempt an unverified inverse rename.
 fn replacement_rename(_path:&str,_phase:ReplacementRenamePhase,file:&std::fs::File,to:&Path)->Result<()>{
  security::rename_locked(file,to)?;
  #[cfg(test)]
  if FIXTURE_POST_RENAME_UNKNOWN.with(|slot|{let mut v=slot.borrow_mut();if v.as_ref().is_some_and(|(p,phase)|p==_path&&*phase==_phase){v.take();true}else{false}}){return Err(anyhow::Error::new(security::LockedRenameIssue::PostconditionUnconfirmed).context("fixture after verified rename"));}
  Ok(())
 }
 fn valid_local_id(id:&str)->bool{id.split_once(':').is_some_and(|(a,b)|a.len()==8&&b.len()==16&&a.bytes().chain(b.bytes()).all(|x|x.is_ascii_digit()||matches!(x,b'a'..=b'f')))}
 fn local_id_for(s:&ManagedSession,path:&str,dir:bool)->Result<String>{#[cfg(test)] note_count(|c|c.local_id_attempts+=1);let p=workspace_target(&s.authority,path,false)?;let id=security::identity(&p,dir)?;ensure!(valid_local_id(&id),"invalid local identity");Ok(id)}
 fn scan(s:&ManagedSession)->Result<(BTreeMap<String,String>,BTreeMap<String,String>)>{scan_workspace(&s.authority)}
fn scoped_fixture_ids(s:&ManagedSession,files:&BTreeMap<String,String>,dirs:&BTreeMap<String,String>)->Result<BTreeMap<String,String>>{
 let mut identities=BTreeSet::new();let mut observed=BTreeMap::new();
 for (is_dir,paths) in [(false,files),(true,dirs)]{for (key,path) in paths{let id=local_id_for(s,path,is_dir)?;
    ensure!(identities.insert(id.clone())&&observed.insert(key.clone(),id).is_none(),"scoped directory fixture duplicate local identity");}}
 Ok(observed)
}
 pub(super) fn scan_workspace(a:&ProfileAuthority)->Result<(BTreeMap<String,String>,BTreeMap<String,String>)>{#[cfg(test)] note_count(|c|c.workspace_scan_attempts+=1);
  a.work_ok()?;let mut stack=vec![(a.workspace.clone(),String::new())];let(mut files,mut dirs)=(BTreeMap::new(),BTreeMap::new());
  while let Some((folder,prefix))=stack.pop(){security::ordinary(&folder,true)?;ensure!(folder.canonicalize()?.starts_with(&a.workspace),"workspace scan escaped");
   for e in fs::read_dir(&folder)?{let e=e?;let leaf=e.file_name().into_string().map_err(|_|anyhow::anyhow!("unsupported local path"))?;let path=if prefix.is_empty(){leaf}else{format!("{prefix}/{leaf}")};
    if path.split('/').any(|p|p.eq_ignore_ascii_case(".cloudsync-work")){
     if let Some(family)=&a.family{ensure!(prefix.is_empty()&&e.path()==family.workspace().work,"unexpected .cloudsync-work directory; retain and inspect");family.verify_owner()?;continue;}
     ensure!(cfg!(test),"unqualified workspace work metadata");
    }
    ensure!(!cloudsync_base::local_apply_contract::reserved(&path),"workspace contains a reserved local application transaction name; file retained, resolve the conflict before sync");if reserved(&path){continue}
    ensure!(valid_path(&path),"invalid local path in managed scan");let p=e.path();let m=fs::symlink_metadata(&p)?;let norm=key(&path);ensure!(!files.contains_key(&norm)&&!dirs.contains_key(&norm),"case-colliding workspace names");
    if m.is_dir(){security::ordinary(&p,true)?;dirs.insert(norm,path.clone());stack.push((p,path));}else{security::ordinary(&p,false)?;files.insert(norm,path);}
    ensure!(files.len()+dirs.len()<=ENTRY_LIMIT,"managed scan entry limit");
   }
  }a.work_ok()?;Ok((files,dirs))
 }
#[cfg(test)]
fn scoped_fixture_remote_parents(gate:&cloudsync_engine::managed_scope_gate::ManagedScopeGate,path:&str,cat:&crate::local_managed_repository::Catalog)->Result<bool>{
 let explicit=cat.directories();
 for(i,_)in path.match_indices('/'){let parent=&path[..i];if gate.directory(parent,false)?==cloudsync_engine::managed_scope_gate::DirectoryAdmission::Admitted&&!explicit.iter().any(|d|key(&d.path)==key(parent)){return Ok(false)}}
 Ok(true)
}
#[cfg(test)]
fn scoped_fixture_local_parents(s:&ManagedSession,gate:&cloudsync_engine::managed_scope_gate::ManagedScopeGate,path:&str,cat:&crate::local_managed_repository::Catalog)->Result<bool>{
 let explicit=cat.directories();
 for(i,_)in path.match_indices('/'){let parent=&path[..i];
   if gate.directory(parent,false)?==cloudsync_engine::managed_scope_gate::DirectoryAdmission::Admitted&&(!explicit.iter().any(|d|key(&d.path)==key(parent))||local_id_for(s,parent,true).is_err()){return Ok(false)}
 }
 Ok(true)
}
#[cfg(test)]
fn scoped_fixture_directory_failure(path:&str,remote:bool)->bool{
 FIXTURE_SCOPE_DIRECTORY_FAIL.with(|slot|{let mut slot=slot.borrow_mut();if slot.as_ref().is_some_and(|(p,r)|p==path&&*r==remote){slot.take();true}else{false}})
}

 fn ensure_local_dir(s:&ManagedSession,path:&str)->Result<()>{
  ensure!(valid_path(path)&&!reserved(path),"invalid managed directory");let mut p=s.profile.workspace.clone();for part in path.split('/'){p.push(part);match fs::symlink_metadata(&p){Ok(_)=>{security::ordinary(&p,true)?;},Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{fs::create_dir(&p)?;security::ordinary(&p,true)?;},Err(e)=>return Err(e.into())}ensure!(p.canonicalize()?.starts_with(&s.profile.workspace),"local directory escaped");}Ok(())
 }
 fn remote_directory_paths(c:&crate::local_managed_repository::Catalog)->BTreeMap<String,String>{
  let mut out=BTreeMap::new();for d in c.directories(){out.insert(key(&d.path),d.path.clone());for(i,_)in d.path.match_indices('/'){let p=&d.path[..i];out.entry(key(p)).or_insert_with(||p.to_owned());}}
  for f in c.files(){for(i,_)in f.path.match_indices('/'){let p=&f.path[..i];out.entry(key(p)).or_insert_with(||p.to_owned());}}out
 }
 impl ManagedSession{
  fn sync_catalog(&self)->Result<crate::local_managed_repository::Catalog>{#[cfg(test)] note_count(|c|c.catalog_read_attempts+=1);
   let(state,p)=self.read_current_profile()?;ensure!(state==self.state&&p==self.profile,"managed profile changed; reopen session");
   let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;let g=object.catalog_latest(&self.keys.catalog)?;object.read_catalog(g,&self.keys.catalog)
  }
  fn finish_sync(&self,db:&mut IndexDb,path:&str)->Result<bool>{
   self.finish_sync_inner(db,path,None,None)
  }
  fn finish_sync_inner(&self,db:&mut IndexDb,path:&str,fence:Option<&dyn Fn(&IndexDb)->Result<()>>,expected_local_id:Option<&str>)->Result<bool>{
   if let Some(check)=fence{check(db)?;}
   let cat=self.sync_catalog()?;let remote=cat.file_by_path(path);let seen=read_seen(&self.authority,path);
   match(seen,remote){
     (Seen::File(a),Some(f))if a==remote_identity(&f)=>{
       let local_id=local_id_for(self,path,false)?;if read_seen(&self.authority,path)!=Seen::File(a.clone())||local_id_for(self,path,false)?!=local_id{return Ok(false)}
       if let Some(check)=fence{check(db)?;}
       if let Some(expected)=expected_local_id{ensure!(local_id==expected,"selected fresh baseline held file identity changed");}
       db.save(path,Some((&f.id,&a,&local_id)))?;Ok(true)
     },
     (Seen::Missing,None)=>{
       if fence.is_some(){anyhow::bail!("selected fresh sync cannot clear a missing baseline")}
       db.save(path,None)?;Ok(true)
     },_=>Ok(false)
   }
  }
  fn recover_pending(&self,db:&mut IndexDb,r:&Pending)->Result<bool>{
   if r.acl.is_some(){return self.recover_acl_pending(db,r)}
   let local=read_seen(&self.authority,&r.path);let archive=db.archive(r);let missing_archive=fs::symlink_metadata(&archive).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
   if local==Seen::File(r.after.identity()){let _history=self.lock_history(db,r)?;if self.finish_sync(db,&r.path)?{return Ok(true)}}
   if local==Seen::File(r.before.identity()){if !missing_archive{let _history=self.lock_history(db,r)?;}db.clear_pending(&r.path)?;return Ok(true)}
   // Legacy archive is evidence only; missing target remains HOLD.
   Ok(false)
  }
   fn remote_replace(&self,db:&mut IndexDb,path:&str,old:&Identity,new:&Identity,remote_id:&str)->Result<bool>{
    ensure!(read_seen(&self.authority,path)==Seen::File(old.clone()),"local file changed before replacement");let p=&self.profile;let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority).context(CurrentReadFailure::ScopeChanged)?;
    self.remote_replace_from(db,path,old,new,remote_id,false,|output|{
      object.read_current_expected_into(remote_id,path,self.keys.read_content(),&self.keys.manifest,&self.keys.catalog,limits(),new.size,&new.digest,output)?;Ok(())
    })
   }
  fn inherited_paths(&self,_db:&IndexDb,r:&Pending)->Result<(PathBuf,PathBuf,PathBuf)>{self.authority.work_ok()?;ensure!(valid_path(&r.path)&&!reserved(&r.path),"unsafe replacement path");let parts:Vec<_>=r.path.split('/').collect();let mut dest=self.profile.workspace.clone();for part in &parts[..parts.len()-1]{dest.push(part);security::ordinary(&dest,true)?;safe_workspace_canonical(&self.authority,&dest)?;}dest.push(parts.last().context("replacement leaf")?);let parent=dest.parent().context("replacement parent")?;let a=r.acl.as_ref().context("missing ACL transaction")?;ensure!(a.same_parent,"older ACL transaction retained for explicit recovery");ensure!(security::identity(parent,true)?==a.parent_id,"replacement parent changed");let stage=parent.join(format!(".cloudsync-managed-stage-{}.tmp",r.op));let quarantine=parent.join(format!(".cloudsync-managed-quarantine-{}.tmp",r.op));Ok((dest,stage,quarantine))}
  fn locked_digest(f:&mut std::fs::File,max:u64)->Result<Identity>{use std::io::{Seek,SeekFrom};f.seek(SeekFrom::Start(0))?;let mut h=blake3::Hasher::new();let mut n=0;let mut buf=[0u8;65536];loop{let k=f.read(&mut buf)?;if k==0{break}n+=k as u64;ensure!(n<=max,"locked size bound");h.update(&buf[..k]);}Ok(Identity{digest:h.finalize().to_hex().to_string(),size:n})}
  fn lock_history(&self,db:&IndexDb,r:&Pending)->Result<std::fs::File>{use std::io::{Seek,SeekFrom};db.check_history_dirs()?;let mut file=security::private_archive_locked(&db.archive(r))?;db.check_history_dirs()?;ensure!(Self::locked_digest(&mut file,r.before.size)?==r.before.identity(),"history integrity mismatch");file.seek(SeekFrom::Start(0))?;Ok(file)}
  fn check_locked(f:&mut std::fs::File,id:&str,acl:&str,content:&Snapshot)->Result<()>{ensure!(security::locked_id(f)?==id&&security::acl_fingerprint_handle(f)?==acl&&Self::locked_digest(f,content.size)?==content.identity(),"locked replacement identity mismatch");Ok(())}
  fn ack_parent(&self,r:&Pending,dest:&Path)->Result<security::ReplacementAckParentLease>{
   let a=r.acl.as_ref().context("ACL transaction")?;
   self.authority.work_ok()?;
   security::ReplacementAckParentLease::open(&self.authority.workspace,&self.authority.workspace_id,dest,&a.parent_id)
  }
  fn complete_acl_pending(&self,db:&mut IndexDb,r:&Pending,parents:security::ReplacementAckParentLease,
      source:&cloudsync_base::upload_source::StableUploadSource,mut next:std::fs::File,history:std::fs::File,mut old:Option<std::fs::File>)->Result<bool>{
   let a=r.acl.as_ref().context("ACL transaction")?;
   let id=a.stage_id.as_deref().context("stage identity")?;
   let(dest,stage,quarantine)=self.inherited_paths(db,r)?;
   let archive=db.archive(r);db.check_history_dirs()?;
   let history_parents=security::ReplacementAckParentLease::open(&db.root,&db.root_id,&archive,&db.history_id)?;
   // One exact leaf handle for identity, ACL, digest and the final pathname.
   // The already verified old archive remains held; no use of an inferred
   // content-only receipt or a reopened live publication.
   parents.verify_leaf(&dest,&next)?;
   Self::check_locked(&mut next,id,&a.fingerprint,&r.after)?;
   #[cfg(test)] if fixture_held_ack_race(AckRacePhase::AfterAcquire,r,&dest)?{
    parents.verify_leaf(&dest,&next)?;Self::check_locked(&mut next,id,&a.fingerprint,&r.after)?;
   }
   history_parents.verify_leaf(&archive,&history)?;
   source.verify_unchanged()?;
   ensure!(fs::symlink_metadata(&stage).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unexpected surviving stage");
   if let Some(file)=old.as_mut(){
    parents.verify_leaf(&quarantine,file)?;
    Self::check_locked(file,&a.original_id,&a.fingerprint,&r.before)?;
    security::delete_locked(file)?;
   }
   drop(old);
   ensure!(fs::symlink_metadata(&quarantine).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"quarantine removal unconfirmed");
   self.authority.work_ok()?;db.check_history_dirs()?;
   parents.verify_leaf(&dest,&next)?;
   history_parents.verify_leaf(&archive,&history)?;
   source.verify_unchanged()?;
   // Recheck identity/ACL after cleanup, while both content handles and all
   // narrow ancestor handles remain alive through the exact baseline commit.
   require_ack_identity(id,&a.fingerprint,&security::locked_id(&next)?,&security::acl_fingerprint_handle(&next)?)?;
   db.save(&r.path,Some((&r.remote_id,&r.after.identity(),id)))?;
   drop(next);drop(history);drop(parents);drop(history_parents);Ok(true)
  }
  fn recover_acl_pending(&self,db:&mut IndexDb,r:&Pending)->Result<bool>{let a=r.acl.as_ref().context("ACL transaction")?;if a.history_move.is_some(){return self.recover_history_move(db,r)}let(dest,stage,quarantine)=self.inherited_paths(db,r)?;let missing=|p:&Path|fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
   let old_at_dest=if missing(&dest){false}else{security::identity(&dest,false).is_ok_and(|id|id==a.original_id)&&security::acl_fingerprint(&dest).is_ok_and(|x|x==a.fingerprint)&&identity_path(&dest).is_ok_and(|x|x==r.before.identity())};
   let new_at_dest=if let Some(id)=a.stage_id.as_deref(){!missing(&dest)&&security::identity(&dest,false).is_ok_and(|x|x==id)&&security::acl_fingerprint(&dest).is_ok_and(|x|x==a.fingerprint)&&identity_path(&dest).is_ok_and(|x|x==r.after.identity())}else{false};
   if new_at_dest{ensure!(missing(&stage),"unexpected surviving stage");
    #[cfg(test)] fixture_held_ack_race(AckRacePhase::BeforeAcquire,r,&dest)?;
    let parents=self.ack_parent(r,&dest)?;let source=cloudsync_base::upload_source::StableUploadSource::open(&dest)?;let next=source.open_reader()?;parents.verify_leaf(&dest,&next)?;source.verify_unchanged()?;let history=self.lock_history(db,r)?;let old=if missing(&quarantine){None}else{Some(security::open_move_locked(&quarantine,false)?)};return self.complete_acl_pending(db,r,parents,&source,next,history,old)}
   if missing(&dest)&&!missing(&quarantine){let mut old=security::open_move_locked(&quarantine,false)?;Self::check_locked(&mut old,&a.original_id,&a.fingerprint,&r.before)?;self.authority.work_ok()?;replacement_rename(&r.path,ReplacementRenamePhase::RecoverOriginal,&old,&dest)?;drop(old);}else if !old_at_dest||!missing(&quarantine){return Ok(false)}
   if !missing(&stage){let Some(id)=a.stage_id.as_deref()else{return Ok(false)};let mut file=security::open_move_locked(&stage,false)?;if Self::check_locked(&mut file,id,&a.fingerprint,&r.after).is_err(){return Ok(false)}security::delete_locked(&file)?;drop(file);}
   db.clear_pending(&r.path)?;Ok(true)
  }
   #[cfg(test)] fn remote_replace_inherited(&self,db:&mut IndexDb,path:&str,old:&Identity,new:&Identity,remote_id:&str,source_path:&Path,stop_after_move:bool)->Result<bool>{security::private_file(source_path)?;self.remote_replace_from(db,path,old,new,remote_id,stop_after_move,|next|{let src=security::open_regular_read(source_path)?;let n=std::io::copy(&mut src.take(new.size+1),next)?;ensure!(n==new.size,"replacement length mismatch");Ok(())})}
  #[cfg(test)]
  fn fixture_history_phase(path:&str,phase:ReplacementRenamePhase)->Result<()>{
   if FIXTURE_POST_RENAME_UNKNOWN.with(|slot|{let mut v=slot.borrow_mut();if v.as_ref().is_some_and(|(p,x)|p==path&&*x==phase){v.take();true}else{false}}){return Err(anyhow::Error::new(security::LockedRenameIssue::PostconditionUnconfirmed).context(format!("fixture history move interruption at {:?}",phase)))}
   Ok(())
  }
  fn history_check(f:&mut std::fs::File,id:&str,full:&str,acl:&str,content:&Snapshot)->Result<()>{
   ensure!(security::full_file_identity_handle(f)?==full,"history full identity mismatch");
   Self::check_locked(f,id,acl,content)?;
   ensure!(security::full_file_identity_handle(f)?==full,"history full identity changed");Ok(())
  }
  fn history_parent(path:&Path,id:&str,acl:&str)->Result<std::fs::File>{
   let p=path.parent().context("history parent")?;
   let f=security::wps_replace_directory_lease(p)?;
   ensure!(security::identity(p,true)?==id&&security::wps_replace_directory_acl(&f)?==acl,"history parent changed");Ok(f)
  }
  fn history_rename(&self,path:&str,phase:ReplacementRenamePhase,f:&std::fs::File,from:&Path,to:&Path,parent:&std::fs::File,id:&str,full:&str,acl:&str,parent_id:&str,parent_acl:&str)->Result<()>{
   ensure!(security::full_file_identity_handle(f)?==full,"history native generation changed");
   self.authority.work_ok()?;
   // Same held object must still occupy the expected source path immediately before dispatch. This shortens, not eliminates, the shared-delete TOCTOU.
   security::locked_path_matches(f,from)?;
   security::rename_into_verified_directory(f,parent,to.file_name().context("history leaf")?,id,acl,parent_id,Some(parent_acl))?;
   security::locked_path_matches(f,to)?;
   ensure!(security::full_file_identity_handle(f)?==full&&security::identity(to.parent().context("history parent")?,true)?==parent_id,"history rename postcondition unconfirmed");
   #[cfg(test)] if FIXTURE_POST_RENAME_UNKNOWN.with(|slot|{let mut v=slot.borrow_mut();if v.as_ref().is_some_and(|(p,x)|p==path&&*x==phase){v.take();true}else{false}}){return Err(anyhow::Error::new(security::LockedRenameIssue::PostconditionUnconfirmed).context("fixture after verified rename"))}
   let _=(path,phase);Ok(())
  }
  fn history_plan<'a>(r:&'a Pending,db:&IndexDb)->Result<(&'a AclPending,&'a HistoryMovePlan)>{
   let a=r.acl.as_ref().context("history pending ACL")?;
   let h=a.history_move.as_ref().context("history plan missing")?;
   let valid_full=|s:&str|s.split_once(':').is_some_and(|(v,i)|v.len()==16&&i.len()==32&&v.bytes().chain(i.bytes()).all(|x|x.is_ascii_digit()||matches!(x,b'a'..=b'f')));
   ensure!(h.version==1&&h.history_parent_id==db.history_id&&h.acl.original_acl==a.fingerprint&&valid_full(&h.old_full_id)&&h.stage_full_id.as_deref().is_none_or(valid_full)&&a.stage_id.is_some()==h.stage_full_id.is_some()&&h.stage_full_id.as_deref()!=Some(h.old_full_id.as_str()),"invalid history plan");
   Ok((a,h))
  }
  fn complete_history_move(&self,db:&mut IndexDb,r:&Pending,source:&cloudsync_base::upload_source::StableUploadSource,mut next:std::fs::File,mut old:Option<std::fs::File>)->Result<bool>{
   let(a,h)=Self::history_plan(r,db)?;
   ensure!(h.phase!=HistoryMovePhase::Planned,"new publication not dispatched");
   let(dest,stage,quarantine)=self.inherited_paths(db,r)?;
   let archive=db.archive(r);
   let missing=|p:&Path|fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
   ensure!(missing(&stage),"unexpected surviving stage");
   let parents=self.ack_parent(r,&dest)?;
   let history_parents=security::ReplacementAckParentLease::open(&db.root,&db.root_id,&archive,&db.history_id)?;
   let history_parent=Self::history_parent(&archive,&h.history_parent_id,&h.history_parent_acl)?;
   let id=a.stage_id.as_deref().context("stage id")?;
   let full=h.stage_full_id.as_deref().context("native stage id")?;
   parents.verify_leaf(&dest,&next)?;Self::history_check(&mut next,id,full,&a.fingerprint,&r.after)?;
   #[cfg(test)] if fixture_held_ack_race(AckRacePhase::AfterAcquire,r,&dest)?{parents.verify_leaf(&dest,&next)?;Self::history_check(&mut next,id,full,&a.fingerprint,&r.after)?;}
   source.verify_unchanged()?;
   // New verified durable BEFORE changing the old DACL.
   let mut current=r.clone();
   if h.phase==HistoryMovePhase::PublishDispatched{
    current.acl.as_mut().unwrap().history_move.as_mut().unwrap().phase=HistoryMovePhase::NewVerified;
    db.update_pending(r,&current)?;
   }
   let mut history=if missing(&archive){
    let old_gate=cloudsync_transfer_io::source::StableSource::open(&quarantine)?;
    let mut f=match old.take(){Some(f)=>f,None=>security::open_history_move_file(&quarantine)?};
    parents.verify_leaf(&quarantine,&f)?;
    let acl=security::acl_fingerprint_handle(&f)?;
    ensure!(acl==h.acl.original_acl||acl==h.acl.archive_acl,"quarantine ACL changed");
    Self::history_check(&mut f,&a.original_id,&h.old_full_id,&acl,&r.before)?;
    parents.verify_leaf(&dest,&next)?;Self::history_check(&mut next,id,full,&a.fingerprint,&r.after)?;
    source.verify_unchanged()?;
    let archive_fence=old_gate.acquire_replacement_write_fence()?;
    security::locked_path_matches(&f,&quarantine)?;
    security::history_acl_apply(&f,&h.acl)?;
    #[cfg(test)] Self::fixture_history_phase(&r.path,ReplacementRenamePhase::AfterHistoryAcl)?;
    // DACL change is intentional; recheck exact metadata here, full B3 after releasing short fence below.
    ensure!(security::locked_id(&f)?==a.original_id&&security::full_file_identity_handle(&f)?==h.old_full_id,"old native generation changed in ACL transition");
    security::history_acl_verify(&f,&h.acl)?;
    db.check_history_dirs()?;
    security::locked_path_matches(&f,&quarantine)?;
    security::rename_into_verified_directory(&f,&history_parent,archive.file_name().context("history leaf")?,&a.original_id,&h.acl.archive_acl,&h.history_parent_id,Some(&h.history_parent_acl))?;
    drop(archive_fence);drop(old_gate);
    #[cfg(test)] Self::fixture_history_phase(&r.path,ReplacementRenamePhase::AfterHistoryArchive)?;
    f
   }else{
    ensure!(old.is_none()&&missing(&quarantine),"archive collision or surviving quarantine");
    security::open_history_move_file(&archive)?
   };
   history_parents.verify_leaf(&archive,&history)?;
   let archive_generation=cloudsync_transfer_io::source::StableSource::open(&archive)?;
   security::history_acl_verify(&history,&h.acl)?;
   Self::history_check(&mut history,&a.original_id,&h.old_full_id,&h.acl.archive_acl,&r.before)?;
   ensure!(missing(&quarantine)&&missing(&stage),"history move cleanup unconfirmed");
   db.check_history_dirs()?;self.authority.work_ok()?;
   parents.verify_leaf(&dest,&next)?;Self::history_check(&mut next,id,full,&a.fingerprint,&r.after)?;
   history_parents.verify_leaf(&archive,&history)?;
   source.verify_unchanged()?;archive_generation.verify_unchanged()?;db.save(&r.path,Some((&r.remote_id,&r.after.identity(),id)))?;Ok(true)
  }
  fn recover_history_move(&self,db:&mut IndexDb,r:&Pending)->Result<bool>{
   let(a,h)=Self::history_plan(r,db)?;
   let(dest,stage,quarantine)=self.inherited_paths(db,r)?;
   let archive=db.archive(r);
   let missing=|p:&Path|fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
   db.check_history_dirs()?;
   if h.phase!=HistoryMovePhase::Planned{
    if missing(&dest)||!missing(&stage){return Ok(false)}
    #[cfg(test)] fixture_held_ack_race(AckRacePhase::BeforeAcquire,r,&dest)?;
    let source=cloudsync_base::upload_source::StableUploadSource::open(&dest)?;
    let next=source.open_reader()?;source.verify_unchanged()?;
    return self.complete_history_move(db,r,&source,next,None)
   }
   ensure!(missing(&archive),"undispatched history archive collision");
   let parent=Self::history_parent(&dest,&a.parent_id,&h.workspace_parent_acl)?;
   let parents=self.ack_parent(r,&dest)?;
   if missing(&dest)&&!missing(&quarantine){
    let rollback_source=cloudsync_transfer_io::source::StableSource::open(&quarantine)?;
    let mut old=security::open_history_move_file(&quarantine)?;
    parents.verify_leaf(&quarantine,&old)?;
    Self::history_check(&mut old,&a.original_id,&h.old_full_id,&a.fingerprint,&r.before)?;
    let rollback_fence=rollback_source.acquire_replacement_write_fence()?;
    self.history_rename(&r.path,ReplacementRenamePhase::RecoverOriginal,&old,&quarantine,&dest,&parent,&a.original_id,&h.old_full_id,&a.fingerprint,&a.parent_id,&h.workspace_parent_acl)?;
    drop(rollback_fence);
   }else if !missing(&dest)&&missing(&quarantine){
    let stable=cloudsync_base::upload_source::StableUploadSource::open(&dest)?;
    let mut old=stable.open_reader()?;
    Self::history_check(&mut old,&a.original_id,&h.old_full_id,&a.fingerprint,&r.before)?;
    stable.verify_unchanged()?;
    // Busy retains even the already verified stage; do not recreate on every retry.
    drop(stable.acquire_replacement_write_fence()?);
   }else{return Ok(false)}
   if !missing(&stage){
    let mut f=security::open_move_locked(&stage,false)?;
    Self::history_check(&mut f,a.stage_id.as_deref().context("stage id")?,h.stage_full_id.as_deref().context("stage native id")?,&a.fingerprint,&r.after)?;
    security::delete_locked(&f)?;drop(f);
   }
   ensure!(missing(&stage)&&missing(&quarantine),"rollback cleanup unconfirmed");
   db.clear_pending(&r.path)?;Ok(true)
  }
  /// Only the immediate live, known write failure before any old-name move.
  /// The exclusive CREATE_NEW stage handle is still ours; unlike recovery,
  /// we know no destructive rename was dispatched. Never use this to discard
  /// an incomplete stage reopened from an old/unknown operation.
  fn abort_live_unpublished_write(&self,db:&mut IndexDb,r:&Pending,original:&cloudsync_base::upload_source::StableUploadSource,next:std::fs::File)->Result<()>{
   let(a,h)=Self::history_plan(r,db)?;
   ensure!(h.phase==HistoryMovePhase::Planned,"unpublished abort phase changed");
   db.require_pending_exact(r)?;
   let(dest,stage,quarantine)=self.inherited_paths(db,r)?;let archive=db.archive(r);
   let missing=|p:&Path|fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
   db.check_history_dirs()?;ensure!(missing(&archive)&&missing(&quarantine),"unpublished abort namespace not clean");
   original.verify_unchanged()?;
   let old=original.open_reader()?;let parents=self.ack_parent(r,&dest)?;
   let _parent=Self::history_parent(&dest,&a.parent_id,&h.workspace_parent_acl)?;
   parents.verify_leaf(&dest,&old)?;parents.verify_leaf(&stage,&next)?;
   ensure!(security::locked_id(&old)?==a.original_id&&security::full_file_identity_handle(&old)?==h.old_full_id&&security::acl_fingerprint_handle(&old)?==a.fingerprint,"unpublished abort original identity or ACL changed");
   // No payload hash of the incomplete stage: that is deliberately not a
   // valid new version. The exclusive live handle and exact persisted owner
   // tuple are the authority for disposal, never its name or length alone.
   ensure!(security::locked_id(&next)?==a.stage_id.as_deref().context("unpublished stage id")?&&security::full_file_identity_handle(&next)?==h.stage_full_id.as_deref().context("unpublished native stage id")?&&security::acl_fingerprint_handle(&next)?==a.fingerprint,"unpublished stage identity or ACL changed");
   original.verify_unchanged()?;db.require_pending_exact(r)?;self.authority.work_ok()?;db.check_history_dirs()?;
   ensure!(missing(&archive)&&missing(&quarantine),"unpublished abort namespace changed");
   parents.verify_leaf(&stage,&next)?;security::delete_locked(&next)?;drop(next);
   ensure!(missing(&stage)&&missing(&archive)&&missing(&quarantine),"unpublished abort cleanup unconfirmed");
   parents.verify_leaf(&dest,&old)?;original.verify_unchanged()?;self.authority.work_ok()?;db.check_history_dirs()?;
   // No baseline update, history mutation or publication acknowledgment.
   // If this compare-and-delete fails the pending proof stays HOLD.
   db.clear_pending_exact(r)?;Ok(())
  }
  fn remote_replace_from(&self,db:&mut IndexDb,path:&str,old:&Identity,new:&Identity,remote_id:&str,stop_after_move:bool,write_next:impl FnOnce(&mut std::fs::File)->Result<()>)->Result<bool>{
   let dest=workspace_target(&self.authority,path,false)?;
   let stable=cloudsync_base::upload_source::StableUploadSource::open(&dest)?;
   // A short preflight avoids decoding a whole new candidate when an
   // existing writer already forbids destructive replacement. Release before any read/decode.
   drop(stable.acquire_replacement_write_fence()?);
   let private_original=security::private_file(&dest).is_ok();
   let mut original=security::open_history_move_file(&dest)?;
   let original_id=security::locked_id(&original)?;
   let old_full_id=security::full_file_identity_handle(&original)?;
   let acl=security::history_acl_plan(&original)?;
   let fingerprint=acl.original_acl.clone();
   ensure!(Self::locked_digest(&mut original,old.size)?==*old,"original changed before replacement");
   stable.verify_unchanged()?;
   let parent_path=dest.parent().context("replacement parent")?;
   let parent_id=security::identity(parent_path,true)?;
   let workspace_parent_acl=security::wps_replace_directory_acl(&security::wps_replace_directory_lease(parent_path)?)?;
   db.check_history_dirs()?;
   let history_parent_acl=security::wps_replace_directory_acl(&security::wps_replace_directory_lease(&db.root.join("history"))?)?;
   ensure!(original_id.split(':').next()==db.history_id.split(':').next(),"history must remain on same volume");
   let mut r=Pending{op:random_id()?,path:path.to_owned(),before:old.clone().into(),after:new.clone().into(),remote_id:remote_id.to_owned(),acl:Some(AclPending{fingerprint,original_id,stage_id:None,parent_id,same_parent:true,history_move:Some(HistoryMovePlan{version:1,phase:HistoryMovePhase::Planned,old_full_id,stage_full_id:None,history_parent_id:db.history_id.clone(),history_parent_acl,workspace_parent_acl,acl})})};
   let(dest,stage,quarantine)=self.inherited_paths(db,&r)?;
   let missing=|p:&Path|fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
   ensure!(missing(&stage)&&missing(&quarantine)&&missing(&db.archive(&r)),"history namespace collision");
   db.save_pending(&r)?;
   let mut next=if private_original&&security::acl_is_protected(&original)?{security::create_private_replacement_locked(&original,&stage)?}else{security::open_move_locked(&stage,true)?};
   let prior=r.clone();let a=r.acl.as_mut().context("ACL transaction")?;
   if security::acl_fingerprint_handle(&next)?!=a.fingerprint{security::delete_locked(&next)?;drop(next);db.clear_pending(path)?;return Ok(false)}
   a.stage_id=Some(security::locked_id(&next)?);a.history_move.as_mut().unwrap().stage_full_id=Some(security::full_file_identity_handle(&next)?);
   db.update_pending(&prior,&r)?;
   drop(original);
   // Keep only the original attribute/share-all witness across the read, not
   // the destructive handle/fence. Its native/USN check costs no second hash.
   if let Err(first)=write_next(&mut next).and_then(|()|{
    #[cfg(test)] if let Some(drift)=FIXTURE_FULL_CANDIDATE_FAULT.with(|slot|{
     let mut armed=slot.borrow_mut();if armed.as_ref().is_some_and(|(p,_)|p==path){armed.take().map(|(_,drift)|drift)}else{None}
    }){
     // Synthetic sync_all error ONLY after the normal authenticated repository
     // callback succeeds. Test-only independent full-stage/native/ACL check;
     // no extra read, allocation or fault branch exists in production.
     let(a,h)=Self::history_plan(&r,db)?;
     Self::history_check(&mut next,a.stage_id.as_deref().context("fixture stage id")?,h.stage_full_id.as_deref().context("fixture stage native id")?,&a.fingerprint,&r.after)?;
     let before=serde_json::to_string(&r)?;
     let mut receipt=serde_json::json!({"path":path,"stage":stage,"stage_id":a.stage_id,"stage_full_id":h.stage_full_id,
       "bytes":next.metadata()?.len(),"verified_digest":r.after.digest,"acl":a.fingerprint,"pending_before":before,"synthetic_cas_drift":drift});
     if drift{
      // Deliberate test-owned competing row update, not an OS race or a real
      // other process. Retain the modified CAS body through the real abort.
      let mut changed=r.clone();changed.remote_id=random_id()?;
      ensure!(changed.remote_id!=r.remote_id,"fixture CAS body did not change");
      db.update_pending(&r,&changed)?;receipt["pending_after"]=serde_json::json!(serde_json::to_string(&changed)?);
     }
     FIXTURE_FULL_CANDIDATE_RECEIPT.with(|slot|{assert!(slot.borrow().is_none());slot.replace(Some(receipt));});
     return Err(std::io::Error::new(std::io::ErrorKind::Other,"fixture synthetic sync_all failure after complete authenticated decode").into())
    }
    next.sync_all()?;Ok(())
   }){
    // Test-only metadata of the actual still-held failed output before
    // disposal. This is not a successful wire count, digest, or production IO.
    #[cfg(test)] note_count(|c|{c.failed_candidate_write_attempts+=1;if let Ok(m)=next.metadata(){c.failed_candidate_stage_observations+=1;c.failed_candidate_stage_bytes+=m.len();}});
    let cleanup=self.abort_live_unpublished_write(db,&r,&stable,next);
    #[cfg(test)] FIXTURE_FULL_CANDIDATE_RECEIPT.with(|slot|{if let Some(receipt)=slot.borrow_mut().as_mut().filter(|v|v["path"]==path){
     receipt["cleanup_confirmed"]=serde_json::json!(cleanup.is_ok());
     if let Err(error)=&cleanup{receipt["cleanup_error"]=serde_json::json!(format!("{error:#}"));}
    }});
    return match cleanup{
     Ok(())=>Err(first),
     Err(cleanup)=>Err(first.context(format!("unpublished owned candidate cleanup unconfirmed; pending retained: {cleanup:#}"))),
    }
   }
   drop(stable);
   let(a,h)=Self::history_plan(&r,db)?;
   Self::history_check(&mut next,a.stage_id.as_deref().context("stage id")?,h.stage_full_id.as_deref().context("stage native id")?,&a.fingerprint,&r.after)?;
   let stable=cloudsync_base::upload_source::StableUploadSource::open(&dest)?;
   let mut original=security::open_history_move_file(&dest)?;
   Self::history_check(&mut original,&a.original_id,&h.old_full_id,&a.fingerprint,&r.before)?;
   let parent=Self::history_parent(&dest,&a.parent_id,&h.workspace_parent_acl)?;
   let parents=self.ack_parent(&r,&dest)?;
   parents.verify_leaf(&dest,&original)?;parents.verify_leaf(&stage,&next)?;
   db.check_history_dirs()?;ensure!(missing(&db.archive(&r))&&missing(&quarantine),"history namespace changed");
   stable.verify_unchanged()?;
   #[cfg(test)] Self::fixture_history_phase(path,ReplacementRenamePhase::BeforeOldMove)?;
   // The only user-visible write exclusion is around the final old-name move; existing readers/share-delete remain compatible.
   let replacement_fence=stable.acquire_replacement_write_fence()?;
   self.history_rename(path,ReplacementRenamePhase::Quarantine,&original,&dest,&quarantine,&parent,&a.original_id,&h.old_full_id,&a.fingerprint,&a.parent_id,&h.workspace_parent_acl)?;
   drop(replacement_fence);drop(stable);Self::history_check(&mut original,&a.original_id,&h.old_full_id,&a.fingerprint,&r.before)?;
   if stop_after_move{return Ok(false)}
   let prior=r.clone();r.acl.as_mut().unwrap().history_move.as_mut().unwrap().phase=HistoryMovePhase::PublishDispatched;
   db.update_pending(&prior,&r)?;
   let(a,h)=Self::history_plan(&r,db)?;
   self.history_rename(path,ReplacementRenamePhase::Publish,&next,&stage,&dest,&parent,a.stage_id.as_deref().context("stage id")?,h.stage_full_id.as_deref().context("stage native id")?,&a.fingerprint,&a.parent_id,&h.workspace_parent_acl)?;
   // Exclusive stage handle ceases as soon as user-visible publication succeeds.
   drop(next);let source=cloudsync_base::upload_source::StableUploadSource::open(&dest)?;let next=source.open_reader()?;
   self.complete_history_move(db,&r,&source,next,Some(original))
  }
  fn try_upload(&self,r:&Upload,fence:Option<&dyn Fn()->Result<()>>)->Result<Option<PutOutcome>>{
   if let Some(check)=fence{check()?;}
   validate_upload(r)?;let (recipe,active_rev)=self.active_write_recipe(&r.path,&r.logical_id)?;
   if active_rev.is_some(){ensure!(r.recipe.is_some(),"legacy pending upload has no frozen recipe while per-path processor policy is active; retain outbox");}
   ensure!(r.recipe.as_ref().is_none_or(|v|v==&recipe),"frozen recipe not current; retain pending upload");let p=&self.profile;let content_key=self.keys.content_for_write_recipe(&p.public,&recipe,active_rev)?;let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;let stage=stage_dir(&self.state)?;
   let content=ExpectedLogical{len:r.content.size,blake3:*blake3::Hash::from_hex(&r.content.digest)?.as_bytes()};
   if let Some(check)=fence{check()?;}
   if let Some(result)=object.recover_catalog_candidate(r.expected,&r.logical_id,&r.path,&r.proposal,&content,&recipe,content_key,&self.keys.manifest,&self.keys.catalog,limits(),stage.path())?{return Ok(Some(result))}
   // Old rows may reconcile an existing authenticated exact legacy candidate.
   // Without such a candidate no historical recipe is known; returning None
   // would clear this durable outbox, so hold explicitly rather than rewrite.
   ensure!(r.recipe.is_some(),"legacy pending upload has no frozen recipe or exact candidate; retain outbox");
   if !pending_source_matches(r,upload_observation(&self.authority,&r.path),||upload_identity(self,&r.path))?{return Ok(None)}
   let source=workspace_target(&self.authority,&r.path,false)?;
   let source=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
   let wire_dir=if recipe.requested==cloudsync_base::logical_object::StreamMode::Raw&&!recipe.content_crypt{stage.path().to_owned()}else{object.catalog_wire_stage_dir(&r.logical_id,&r.path,&r.proposal,limits().max_stored)?};
   let prep=streaming_object::prepare_stream_from_stable_source(p.public.binding.clone(),&r.path,source,content,recipe.requested,recipe.naming,recipe.content_crypt,content_key,recipe.key_version,recipe.policy_revision,limits(),&wire_dir,recipe.compression_level)?;
   if let Some(check)=fence{check()?;}
   Ok(Some(object.put_catalog(r.expected,&r.logical_id,&r.path,&r.proposal,&prep,content_key,&self.keys.manifest,&self.keys.catalog,limits(),stage.path())?))
  }
  fn process_upload(&self,db:&mut IndexDb,r:&Upload,report:&mut SyncReport)->Result<()> {
   let mut active=r.clone();
   if let Some(old_recipe)=r.recipe.as_ref(){
    let (current_recipe,active_rev)=self.active_write_recipe(&r.path,&r.logical_id)?;
    if active_rev.is_some()
     && old_recipe!=&current_recipe
     && old_recipe.binding==current_recipe.binding
     && old_recipe.path==current_recipe.path
     && old_recipe.policy_revision<current_recipe.policy_revision
    {
     let mut refreshed=r.clone();
     refreshed.recipe=Some(current_recipe);
     refreshed.proposal=random_id()?;
     db.update_upload(r,&refreshed)?;
     active=refreshed;
    }
   }
   let result=self.try_upload(&active,None)?;
   match result{
    Some(PutOutcome::Committed{..})=>{if self.finish_sync(db,&active.path)?{db.clear_upload(&active)?;report.uploaded+=1}else{let _=db.commit_upload_anchor(&active)?;report.deferred.push(active.path.clone());}},
    Some(PutOutcome::ConflictRetained{proposal_id,..})=>{db.upload_status(&active,"conflict")?;report.conflict_proposals.insert(active.path.clone(),proposal_id);report.conflicts.push(active.path.clone());},
    None=>{db.clear_upload(&active)?;report.deferred.push(active.path.clone());}
   }Ok(())
  }
  // Existing proof payload and active history are distinct. The review never
  // initializes an index; a no-index review is only an observation and the
  // confirmed commit repeats it under the newly acquired actual sync lock.
  fn active_review_observed(&self,raw:&[u8])->Result<(crate::managed_active_selection_contract::ReviewedScope,Option<crate::managed_active_selection_contract::ActiveSelectionRecord>)>{
   use active_selection_store::{ActiveStore,active_namespace};
   use crate::managed_active_selection_contract::ReviewedScope;
   if let Some(index)=IndexDb::open_observer(self)?{
    ensure!(!active_namespace(self)?.1,"managed active publication uncertain; inspect status before review");
    let store=ActiveStore::open(self,&index)?;let reviewed=store.describe_review(raw)?;
    ensure!(!active_namespace(self)?.1,"managed active publication uncertain; inspect status before review");Ok(reviewed)
   }else{
    ensure!(active_namespace(self)?==(false,false),"managed active history without index; review held");
    let review=ReviewedScope::observe(self,raw,None)?;
    ensure!(IndexDb::open_observer(self)?.is_none()&&active_namespace(self)?==(false,false),"managed index or active history changed; refresh review");Ok((review,None))
   }
  }
  fn active_status_view(prior:Option<&crate::managed_active_selection_contract::ActiveSelectionRecord>,stages:bool)->serde_json::Value{
   let selection=prior.map(|v|v.selection().clone()).or_else(||(!stages).then_some(cloudsync_base::allow_roots::Selection::All));
   serde_json::json!({"schema":1,"active_revision":prior.map_or(0,|v|v.revision()),"record_digest":prior.map(|v|v.digest()),"effective_selection":selection,"publication_uncertain":stages,"ordinary_sync_held":stages||prior.is_some_and(|v|!matches!(v.selection(),cloudsync_base::allow_roots::Selection::All)),"selected_execution":"explicit_named_fresh_file_only","selection_commit":false,"synced_or_deleted":false})
  }
  fn active_output(value:serde_json::Value)->Result<serde_json::Value>{
   // Same bounded byte budget as the read-only proof transport, including newline.
   ensure!(serde_json::to_vec(&value)?.len()<=1024*1024-2,"managed active selection response exceeds bound");Ok(value)
  }
  /// Read current verified active revision. Never create a record or start sync.
  pub fn active_selection_status(&self)->Result<serde_json::Value>{
   use active_selection_store::{ActiveStore,active_namespace};
   if let Some(index)=IndexDb::open_observer(self)?{
    let before=active_namespace(self)?;let store=ActiveStore::open(self,&index)?;let prior=store.latest()?;
    ensure!(active_namespace(self)?==before,"managed active namespace changed; refresh status");Self::active_output(Self::active_status_view(prior.as_ref(),before.1))
   }else{
    ensure!(active_namespace(self)?==(false,false)&&IndexDb::open_observer(self)?.is_none(),"managed active history or index changed; status held");Self::active_output(Self::active_status_view(None,false))
   }
  }
  // The first explicit selected engine can transfer new files but cannot
  // create/move directories. A review may still display unsupported folders;
  // confirmation must not activate a scope with missing typed parents.
  fn active_first_dirs_ready(&self,selection:&cloudsync_base::allow_roots::Selection)->Result<()>{
   use cloudsync_engine::managed_scope_gate::{ManagedScopeGate,DirectoryAdmission};
   if matches!(selection,cloudsync_base::allow_roots::Selection::All){return Ok(())}
   let gate=ManagedScopeGate::checked(Some(selection.clone()))?;let cat=self.sync_catalog()?;let(_,dirs)=scan(self)?;let remote=remote_directory_paths(&cat);let explicit=cat.directories();
   let mut keys=BTreeSet::new();keys.extend(dirs.keys().cloned());keys.extend(remote.keys().cloned());
   for k in keys{let observed=dirs.get(&k).or_else(||remote.get(&k)).context("selected observed directory missing")?;
    if gate.directory(observed,false)?==DirectoryAdmission::Excluded{continue}
    ensure!(dirs.get(&k)==Some(observed)&&remote.get(&k)==Some(observed)&&explicit.iter().any(|d|d.path==*observed),"selected activation requires existing typed local/remote directories; review only");
    local_id_for(self,observed,true)?;
   }Ok(())
  }
  /// Exact user-visible reviewed proof. No activation or sync.
  pub fn review_active_selection(&self,raw:&[u8])->Result<serde_json::Value>{
   use crate::managed_active_selection_contract::{ActivationConfirmation,ActivationIntent};
   let (review,prior)=self.active_review_observed(raw)?;let receipt=review.receipt();
   // A review is not a write grant. Nevertheless reject impossible transitions
   // such as restoring All when no selected revision exists.
   review.successor(&ActivationConfirmation{expected_revision:receipt.active_revision,receipt:receipt.clone()},prior.as_ref())?;
   Self::active_output(serde_json::json!({"schema":1,"active":Self::active_status_view(prior.as_ref(),false),"preview":review.preview(),"receipt":receipt,"restore_all":receipt.intent==ActivationIntent::RestoreAll,"initial_typed_dirs_ready":self.active_first_dirs_ready(&review.preview().selection).is_ok(),"selected_execution":"explicit_named_fresh_file_only","selection_commit":false,"synced_or_deleted":false}))
  }
  /// Explicit confirmation of precisely the reviewed raw draft and proof hash.
  /// Publication is local only; restoring All never runs ordinary sync here.
  pub fn confirm_active_selection(&self,raw:&[u8],expected_revision:u64,submitted_blake3:&str,review_blake3:&str,restore_all:bool)->Result<serde_json::Value>{
   use active_selection_store::{ActiveStore,active_namespace};
   use crate::managed_active_selection_contract::{ActivationConfirmation,ActivationIntent};
   let (review,prior)=self.active_review_observed(raw)?;let receipt=review.receipt();
   ensure!(receipt.active_revision==expected_revision&&receipt.submitted_blake3==submitted_blake3&&receipt.review_blake3==review_blake3&&(receipt.intent==ActivationIntent::RestoreAll)==restore_all,"managed active selection confirmation differs; re-review");
   let confirmation=ActivationConfirmation{expected_revision,receipt:receipt.clone()};
   let candidate=review.successor(&confirmation,prior.as_ref())?;
   self.active_first_dirs_ready(candidate.selection())?;
   // Bound the exact proposed output before any publication. On a lost/error
   // response after publication, inspect latest status; never automatically retry.
   let mut result=Self::active_status_view(Some(&candidate),false);result["selection_commit"]=serde_json::json!(true);result["synced_or_deleted"]=serde_json::json!(false);let result=Self::active_output(result)?;
   let index=match IndexDb::open_observer(self)?{Some(db)=>db,None=>{
     ensure!(expected_revision==0&&active_namespace(self)?==(false,false),"managed active index missing or state uncertain");IndexDb::open(self)?
   }};
   ensure!(!active_namespace(self)?.1,"managed active publication uncertain; inspect status");
   let mut store=ActiveStore::open(self,&index)?;
   self.active_first_dirs_ready(candidate.selection())?;
   // Existing store re-observes actual exact prior/history, new preview and
   // full current inventory under this same lock before no-replace publication.
   let record=store.append(raw,&confirmation)?;ensure!(record==candidate,"managed active publication uncertain; inspect status");
   ensure!(store.latest()?.as_ref()==Some(&record)&&!active_namespace(self)?.1,"managed active publication readback uncertain; inspect status");Ok(result)
  }
  /// Explicit first selected-only pass: exactly one fresh one-sided file.
  /// Existing typed directories and unchanged anchored admitted peers only.
  /// No activation, deletion, move, replacement, recovery or unrestricted fallback.
  pub fn selected_sync_fresh_once(&self,path:&str,expected_revision:u64,expected_generation:u64)->Result<serde_json::Value>{
   use active_selection_store::SelectedPassWitness;
   ensure!(expected_revision>0&&valid_path(path)&&!reserved(path),"selected fresh target or revision invalid");
   path.rsplit_once('/').context("selected fresh target requires existing typed parent")?;
   self.ensure_selected_processor_legacy()?;
   let mut db=IndexDb::open(self)?;
   let witness=SelectedPassWitness::begin(self,&mut db)?.context("no active selected revision; ordinary sync not invoked")?;
   ensure!(witness.revision()==expected_revision,"selected revision changed; review required");
   let SelectedFreshStep::Applied(result)=self.selected_fresh_step(&mut db,&witness,expected_generation,Some(path),None,true)? else{anyhow::bail!("selected fresh target not applied")};
   Ok(serde_json::json!({"revision":expected_revision,"uploaded":result.uploaded,"downloaded":result.downloaded,"remaining_fresh_observed":result.remaining_fresh,"fresh_only":true,"unrestricted_sync":false,"preview_published":false}))
  }
  /// Explicit bounded fresh-only batch. All initial admitted one-sided
  /// candidates must be qualified before any mutation; same actual sync lock
  /// and revision epoch retained through each item and final observation.
  pub fn selected_sync_fresh_batch(&self,expected_revision:u64,expected_generation:u64)->Result<serde_json::Value>{
   #[cfg(test)] {self.selected_sync_fresh_batch_inner(expected_revision,expected_generation,None)}
   #[cfg(not(test))] {self.selected_sync_fresh_batch_inner(expected_revision,expected_generation)}
  }
  fn selected_sync_fresh_batch_inner(&self,expected_revision:u64,expected_generation:u64,#[cfg(test)]after_item:Option<&dyn Fn(&str)->Result<()>>)->Result<serde_json::Value>{
   use active_selection_store::SelectedPassWitness;
   ensure!(expected_revision>0,"selected fresh batch explicit revision required");
   self.ensure_selected_processor_legacy()?;
   let mut db=IndexDb::open(self)?;
   let witness=SelectedPassWitness::begin(self,&mut db)?.context("no active selected revision; ordinary sync not invoked")?;
   ensure!(witness.revision()==expected_revision,"selected revision changed; review required");
   let SelectedFreshStep::Plan(mut expected)=self.selected_fresh_step(&mut db,&witness,expected_generation,None,None,true)? else{anyhow::bail!("selected fresh batch plan unavailable")};
   // Deterministic canonical order, no new candidates admitted mid-batch.
   let mut targets:Vec<String>=expected.fresh.keys().cloned().collect();
   targets.sort_by_key(|p|key(p));
   let total=targets.len();let mut completed=Vec::with_capacity(total);let mut uploaded=0u64;let mut downloaded=0u64;let mut generation=expected_generation;
   let result=|status:&str,completed:&[String],uploaded:u64,downloaded:u64,generation:u64,uncertain:Option<&str>|serde_json::json!({
     "status":status,"revision":expected_revision,"initial_generation":expected_generation,"last_verified_generation":generation,
     "initial_fresh_count":total,"completed_paths":completed,"completed_canonical_paths":completed.iter().map(|p|key(p)).collect::<Vec<_>>(),"uploaded":uploaded,"downloaded":downloaded,
     "uncertain_target":uncertain,"uncertain_canonical_target":uncertain.map(key),"fresh_only":true,"unrestricted_sync":false,"preview_published":false,
     "all_initial_fresh_verified":status=="complete_fresh_only","ordinary_full_sync_complete":false
   });
   for path in targets{
    // Generation must only advance by the verified upload's exact mutation.
    // Check overflow before any item where that outcome is possible.
    let next=if matches!(expected.fresh.get(&path),Some(SelectedFreshCandidate::Local(..))){
        generation.checked_add(1).context("selected batch generation overflow")
    }else{Ok(generation)};
    let Ok(next)=next else{return Ok(result("held_after_attempt_or_drift",&completed,uploaded,downloaded,generation,Some(&path)))};
    let applied=match self.selected_fresh_step(&mut db,&witness,generation,Some(&path),Some(&expected),completed.is_empty()){
      Ok(SelectedFreshStep::Applied(applied))=>applied,
      _=>return Ok(result("held_after_attempt_or_drift",&completed,uploaded,downloaded,generation,Some(&path)))
    };
    // The item has positively verified terminal publication + exact baseline.
    // A later failure cannot make that prior receipt an unattempted item.
    if (applied.uploaded,applied.downloaded)!=(if next==generation{(0,1)}else{(1,0)}){
      return Ok(result("held_after_attempt_or_drift",&completed,uploaded,downloaded,generation,Some(&path)))
    }
    generation=next;uploaded+=applied.uploaded;downloaded+=applied.downloaded;completed.push(path.clone());
    expected.fresh.remove(&path);expected.peers.insert(path.clone(),applied.peer);
    #[cfg(test)] if let Some(hook)=after_item{if hook(&path).is_err(){return Ok(result("held_after_final_observation",&completed,uploaded,downloaded,generation,None));}}
   }
   match self.selected_fresh_step(&mut db,&witness,generation,None,Some(&expected),false){
     Ok(SelectedFreshStep::Plan(_))=>Ok(result("complete_fresh_only",&completed,uploaded,downloaded,generation,None)),
     _=>Ok(result("held_after_final_observation",&completed,uploaded,downloaded,generation,None))
   }
  }
  fn selected_fresh_step(&self,db:&mut IndexDb,witness:&active_selection_store::SelectedPassWitness,expected_generation:u64,path:Option<&str>,expected_batch:Option<&SelectedFreshBatchSnapshot>,first:bool)->Result<SelectedFreshStep>{
   self.ensure_selected_processor_legacy()?;
   use cloudsync_engine::managed_scope_gate::DirectoryAdmission;
   let parent=path.map(|p|p.rsplit_once('/').map(|v|v.0).context("selected fresh target requires existing typed parent")).transpose()?;
   if first{witness.verify_initial(self,db)?;}else{witness.verify_current(self,db)?;}
   let collect_batch=path.is_none()||expected_batch.is_some();
   ensure!(db.uploads()?.is_empty()&&db.pendings()?.is_empty(),"selected unresolved upload or pending reconciliation; no fresh operation");
   let initial=self.sync_catalog()?;ensure!(initial.generation()==expected_generation,"selected catalog generation changed; review required");
   let (files,dirs)=scan(self)?;let remote_files=initial.files();let remote_dirs=remote_directory_paths(&initial);let explicit=initial.directories();
   ensure!(!remote_files.iter().any(|f|reserved(&f.path))&&!explicit.iter().any(|d|reserved(&d.path)),"selected reserved catalog path");
   if let (Some(path),Some(parent))=(path,parent){
     ensure!(witness.file(self,db,path,false)?&&witness.directory(self,db,parent,false)?==DirectoryAdmission::Admitted,"selected fresh target outside active scope");
   }
   // Never filter maps into Missing. Validate all admitted/transit directories
   // and all selected peer files before creating an outbox or materializing.
   let mut directory_keys=BTreeSet::new();directory_keys.extend(dirs.keys().cloned());directory_keys.extend(remote_dirs.keys().cloned());
   let mut parents=BTreeMap::new();
   for k in directory_keys{
    let observed=dirs.get(&k).or_else(||remote_dirs.get(&k)).context("selected observed directory missing")?;
    if witness.directory(self,&db,observed,false)?==DirectoryAdmission::Excluded{continue}
    ensure!(dirs.get(&k)==Some(observed)&&remote_dirs.get(&k)==Some(observed),"selected directory creation, case change or move held");
    let remote=explicit.iter().find(|d|d.path==*observed).context("selected explicit typed parent missing")?;
    parents.insert(observed.clone(),(local_id_for(self,observed,true)?,remote.id.clone()));
   }
   if let Some(parent)=parent{ensure!(parents.contains_key(parent),"selected actual parent not observed");}
   let known=db.file_anchors()?;let mut paths=BTreeMap::new();
   for (k,p) in &files{paths.insert(k.clone(),p.clone());}
   for f in &remote_files{if let Some(p)=paths.get(&key(&f.path)){ensure!(p==&f.path,"selected file spelling differs");}else{paths.insert(key(&f.path),f.path.clone());}}
   // Defense in depth: existing anchors are part of the full union even if
   // omitted from both observed sides; a selected anchor is never Missing.
   for a in &known{if let Some(p)=paths.get(&key(&a.path)){ensure!(p==&a.path,"selected anchor spelling differs");}else{paths.insert(key(&a.path),a.path.clone());}}
   if let Some(path)=path{ensure!(paths.get(&key(path)).is_some_and(|p|p==path),"selected target missing or noncanonical");}
   let mut target_local=None;let mut target_remote=None;let mut unchanged_peers=BTreeMap::new();let mut remaining_fresh=0usize;
   let mut fresh=BTreeMap::new();let mut path_bytes=0usize;
   for (k,p) in &paths{
    if !witness.file(self,db,p,false)?{continue}
    let local=files.contains_key(k);let remote=initial.file_by_path(p);let anchor=known.iter().find(|a|a.path==*p);
    let is_target=path==Some(p.as_str());
    if is_target{ensure!(anchor.is_none()&&local!=remote.is_some(),"selected fresh target must be unanchored and one-sided");}
    if anchor.is_none()&&local!=remote.is_some(){
      let(p_parent,_)=p.rsplit_once('/').context("selected fresh peer requires typed parent")?;
      ensure!(parents.contains_key(p_parent)&&witness.directory(self,db,p_parent,false)?==DirectoryAdmission::Admitted,"selected fresh peer parent unsupported");
      if !is_target{remaining_fresh=remaining_fresh.checked_add(1).context("selected fresh peer count overflow")?;}
      if collect_batch||is_target{
       if collect_batch{
        // Each path appears at most once in completed_paths or uncertain_target,
        // with its Rust canonical key. Charge both exact JSON spellings and
        // separators; keep fixed envelope/framing reserve.
        path_bytes=selected_fresh_batch_charge(path_bytes,p)?;
        ensure!(fresh.len()<SELECTED_FRESH_BATCH_MAX,"selected batch candidate bound exceeded; no partial plan");
       }
       let candidate=if local{
        let Seen::File(content)=read_seen(&self.authority,p)else{anyhow::bail!("selected fresh source unavailable")};
        let id=local_id_for(self,p,false)?;
        if is_target{target_local=Some((id.clone(),content.clone()));}
        SelectedFreshCandidate::Local(id,content)
       }else{
        let r=remote.context("selected fresh remote item unavailable")?;
        let candidate=SelectedFreshCandidate::Remote(r.id.clone(),remote_identity(&r));
        if is_target{target_remote=Some(r);}
        candidate
       };
       if collect_batch{fresh.insert(p.clone(),candidate);}
      }
      continue;
    }
    let a=anchor.context("selected peer unanchored collision held")?;let r=remote.context("selected peer remote baseline missing")?;
    let id=local_id_for(self,p,false)?;let expected=Identity{size:a.size,digest:a.digest.clone()};
    ensure!(local&&a.local_id.as_deref()==Some(id.as_str())&&r.id==a.logical_id&&r.path==*p&&remote_identity(&r)==expected&&read_seen(&self.authority,p)==Seen::File(expected.clone()),"selected peer changed or unsupported reconciliation held");
    unchanged_peers.insert(p.clone(),(id,r.id.clone(),expected));
   }
   if collect_batch{
     let snapshot=SelectedFreshBatchSnapshot{fresh,parents:parents.clone(),peers:unchanged_peers.clone()};
     if let Some(expected)=expected_batch{ensure!(&snapshot==expected,"selected batch exact candidates, peers or parents changed; stop without replay");}
     if path.is_none(){
       if first{witness.verify_initial(self,db)?;}else{witness.verify_current(self,db)?;}
       ensure!(self.sync_catalog()?.generation()==expected_generation,"selected batch catalog generation changed");
       return Ok(SelectedFreshStep::Plan(snapshot))
     }
   }
   let path=path.context("selected target unavailable")?;let parent=parent.context("selected target parent unavailable")?;
   ensure!(target_local.is_some()!=target_remote.is_some(),"selected fresh target qualification missing");
   if first{witness.verify_initial(self,db)?;}else{witness.verify_current(self,db)?;}
   let target=workspace_target(&self.authority,path,false)?;
   let check_parents=|cat:&crate::local_managed_repository::Catalog|->Result<()>{
      let current=cat.directories();for (p,(local,remote)) in &parents{ensure!(local_id_for(self,p,true)?==*local&&current.iter().any(|d|d.path==*p&&d.id==*remote),"selected typed directory identity changed");}Ok(())
   };
   let check_peers=|cat:&crate::local_managed_repository::Catalog,index:&IndexDb|->Result<()>{
     for (p,(id,logical,expected)) in &unchanged_peers{
       ensure!(witness.file(self,index,p,false)?,"selected peer admission changed");
       let remote=cat.file_by_path(p).context("selected peer disappeared")?;
       ensure!(remote.path==*p&&remote.id==*logical&&remote_identity(&remote)==*expected&&local_id_for(self,p,false)?==*id&&read_seen(&self.authority,p)==Seen::File(expected.clone()),"selected peer changed before mutation; hold");
     }Ok(())
   };
   let mut uploaded=0;let mut downloaded=0;let applied_peer;
   if let Some((local_id,content))=target_local{
     let next_generation=expected_generation.checked_add(1).context("selected generation overflow")?;
     let id=random_id()?;let recipe=self.legacy_write_recipe(path,&id)?;
     let candidate=Upload{path:path.to_owned(),logical_id:id.clone(),proposal:random_id()?,expected:expected_generation,content:content.clone().into(),local_id:Some(local_id.clone()),recipe:Some(recipe)};
     let committed=std::cell::Cell::new(false);
     let fence=|index:&IndexDb|->Result<()>{
       self.ensure_selected_processor_legacy()?;
       ensure!(witness.file(self,index,path,false)?&&witness.directory(self,index,parent,false)?==DirectoryAdmission::Admitted,"selected upload admission changed");
       let cat=self.sync_catalog()?;check_parents(&cat)?;check_peers(&cat,index)?;ensure!(local_id_for(self,path,false)?==local_id&&workspace_target(&self.authority,path,false)?==target,"selected source identity changed");
       if committed.get(){let r=cat.file_by_path(path).context("selected committed target missing")?;ensure!(cat.generation()==next_generation&&r.id==id&&r.path==path&&remote_identity(&r)==content,"selected committed target changed; retain outbox");}
       else{ensure!(cat.generation()==expected_generation&&cat.file_by_path(path).is_none(),"selected fresh remote target changed");}
       Ok(())
     };
     fence(&db)?;self.ensure_selected_processor_legacy()?;db.save_upload(&candidate)?;
     let outcome={let check=||fence(&db);self.try_upload(&candidate,Some(&check))?};
     ensure!(matches!(outcome,Some(PutOutcome::Committed{..})),"selected upload not committed; retain outbox, no replay");
     committed.set(true);fence(&db)?;
     ensure!(read_seen(&self.authority,path)==Seen::File(content.clone())&&local_id_for(self,path,false)?==local_id,"selected upload published source changed; retain outbox");fence(&db)?;
     db.commit_selected_fresh_anchor(path,&id,&content,&local_id,Some(&candidate),&fence)?;
     fence(db).context("selected upload baseline/outbox transaction may be complete; inspect, no replay")?;uploaded=1;applied_peer=(local_id,id,content);
   }else if let Some(admitted)=target_remote{
     let published=std::cell::RefCell::new(None::<String>);
     let fence=|index:&IndexDb|->Result<()>{
       self.ensure_selected_processor_legacy()?;
       ensure!(witness.file(self,index,path,false)?&&witness.directory(self,index,parent,false)?==DirectoryAdmission::Admitted,"selected download admission changed");
       let cat=self.sync_catalog()?;check_parents(&cat)?;check_peers(&cat,index)?;let r=cat.file_by_path(path).context("selected download item missing")?;
       ensure!(cat.generation()==expected_generation&&r.id==admitted.id&&r.path==admitted.path&&remote_identity(&r)==remote_identity(&admitted)&&workspace_target(&self.authority,path,false)?==target,"selected download version or path changed");
       if let Some(id)=published.borrow().as_deref(){ensure!(local_id_for(self,path,false)?==id,"selected download published identity changed");}
       else{ensure!(fs::symlink_metadata(&target).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"selected download target occupied");}Ok(())
     };
     fence(&db)?;let p=&self.profile;let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;
     let mut held=None;{let check=||fence(&db);materialize_from(&self.authority,path,true,&check,Some(&mut held),|out|{let v=object.read_current_into(&admitted.id,path,self.keys.read_content(),&self.keys.manifest,&self.keys.catalog,limits(),out)?;ensure!(v.len==admitted.size&&blake3::Hash::from_bytes(v.blake3).to_hex().as_str()==admitted.digest.as_str(),"selected download decoded version changed");Ok(v)})?;}
     let held=held.context("selected download publication identity unknown; inspect, no replay")?;ensure!(local_id_for(self,path,false)?==held,"selected download published identity changed");
     *published.borrow_mut()=Some(held.clone());fence(&db)?;
     let expected=remote_identity(&admitted);ensure!(read_seen(&self.authority,path)==Seen::File(expected.clone())&&local_id_for(self,path,false)?==held,"selected download published identity/content changed; retain file, no replay");fence(&db)?;
     db.commit_selected_fresh_anchor(path,&admitted.id,&expected,&held,None,&fence)?;
     fence(db).context("selected download baseline may be committed; inspect, no replay")?;downloaded=1;applied_peer=(held,admitted.id,expected);
   }else{anyhow::bail!("selected target qualification lost");}
   witness.verify_current(self,db)?;
   Ok(SelectedFreshStep::Applied(SelectedFreshApplied{uploaded,downloaded,remaining_fresh,peer:applied_peer}))
  }
  // Acquire again after the ordinary content pass, and hold through its
  // separate preview pass. A future scope commit takes the same lock; an
  // activation during the inter-pass gap is refused before any media read.
  pub(super) fn ordinary_preview_fence(&self)->Result<impl Drop>{
   struct PreviewFence{_index:IndexDb}
   impl Drop for PreviewFence{fn drop(&mut self){}}
   let index=IndexDb::open(self)?;active_selection_store::guard_ordinary(self,&index)?;Ok(PreviewFence{_index:index})
  }
  pub fn sync_once(&self)->Result<SyncReport>{
   #[cfg(test)] {self.sync_once_inner(None,false,None)}
   #[cfg(not(test))] {self.sync_once_inner()}
  }
  #[cfg(test)]
  pub(super) fn fixture_sync_once_scoped_files(&self,selection:cloudsync_base::allow_roots::Selection)->Result<SyncReport>{
   self.fixture_sync_once_scoped_inner(selection,false,None)
  }
  #[cfg(test)]
  pub(super) fn fixture_sync_once_scoped_directories(&self,selection:cloudsync_base::allow_roots::Selection)->Result<SyncReport>{
   ensure!(matches!(&selection,cloudsync_base::allow_roots::Selection::Only(roots) if !roots.is_empty()&&roots.iter().all(|r|!r.is_empty())),"scoped directory fixture requires explicit roots");
   self.fixture_sync_once_scoped_inner(selection,true,None)
  }
  #[cfg(test)]
  pub(super) fn fixture_sync_once_scoped_directory_failure(&self,selection:cloudsync_base::allow_roots::Selection,path:&str,remote:bool)->Result<SyncReport>{
    ensure!(FIXTURE_SCOPE_DIRECTORY_FAIL.with(|slot|slot.borrow().is_none()),"fixture directory failure already armed");
    FIXTURE_SCOPE_DIRECTORY_FAIL.with(|slot|{slot.replace(Some((path.to_owned(),remote)));});
    let result=self.fixture_sync_once_scoped_directories(selection);
    let consumed=FIXTURE_SCOPE_DIRECTORY_FAIL.with(|slot|slot.borrow_mut().take().is_none());
    ensure!(consumed,"fixture directory failure not consumed");result
  }
  #[cfg(test)]
  pub(super) fn fixture_sync_scoped_with_previews(&self,selection:cloudsync_base::allow_roots::Selection)->Result<serde_json::Value>{
    ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"scoped preview fixture worker not exact");
    let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
    ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"scoped preview fixture profile escaped scope");
    ensure!(matches!(&selection,cloudsync_base::allow_roots::Selection::Only(roots) if !roots.is_empty()&&roots.iter().all(|r|!r.is_empty())),"scoped preview fixture requires explicit roots");
    let mut output=None;
    self.fixture_sync_once_scoped_inner(selection.clone(),true,Some((selection,&mut output)))?;
    output.context("scoped preview fixture did not execute under sync lock")
  }
  #[cfg(test)]
  fn fixture_sync_once_scoped_inner(&self,selection:cloudsync_base::allow_roots::Selection,scope_dirs:bool,preview:Option<(cloudsync_base::allow_roots::Selection,&mut Option<serde_json::Value>)>)->Result<SyncReport>{
   let gate=cloudsync_engine::managed_scope_gate::ManagedScopeGate::checked(Some(selection.clone()))?;
   let read_guard=cloudsync_engine::managed_scope_gate::ManagedScopeGate::checked(Some(selection))?;
   struct Reset;
   impl Drop for Reset{fn drop(&mut self){FIXTURE_SCOPE_READ_GUARD.with(|slot|{slot.borrow_mut().take();});}}
   FIXTURE_SCOPE_READ_GUARD.with(|slot|{assert!(slot.borrow().is_none());*slot.borrow_mut()=Some(read_guard);});
   let _reset=Reset;
   self.sync_once_inner(Some(&gate),scope_dirs,preview)
  }
  fn sync_once_inner(&self,#[cfg(test)] gate:Option<&cloudsync_engine::managed_scope_gate::ManagedScopeGate>,#[cfg(test)] scope_dirs:bool,#[cfg(test)] preview:Option<(cloudsync_base::allow_roots::Selection,&mut Option<serde_json::Value>)>)->Result<SyncReport>{
   self.ensure_processor_pair_ready()?;
   let initial=self.sync_catalog()?;ensure!(!initial.files().iter().any(|f|reserved(&f.path))&&!initial.directories().iter().any(|d|reserved(&d.path)),"repository contains reserved workspace index name; rename it before automatic sync");
   let mut db=IndexDb::open(self)?;let mut report=SyncReport::default();let mut blocked=BTreeSet::new();
   cloudsync_formats::stale_stages::remove_folders(&self.state.join("stage"),&["operation-"]);
   // An active selected revision may never fall through to an unrestricted
   // sync or preview pass. The synthetic scoped fixture supplies its own gate.
   #[cfg(test)] if gate.is_none(){active_selection_store::guard_ordinary(self,&db)?;}
   #[cfg(not(test))] active_selection_store::guard_ordinary(self,&db)?;
   #[cfg(test)]
   let preview_revision=if let Some((selection,_))=preview.as_ref(){
      use crate::managed_active_selection_contract::ActivationConfirmation;
      let mut store=active_selection_store::ActiveStore::open(self,&db)?;
      ensure!(store.latest()?.is_none(),"scoped preview fixture expected fresh active history");
      let page=self.workspace_selection_tree_json("",None,0,128)?;
      let context:ManagedWorkspaceContext=serde_json::from_value(page["context"].clone())?;
      let raw=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:selection.clone()})?;
      let receipt=store.review(&raw)?;
      let record=store.append(&raw,&ActivationConfirmation{expected_revision:0,receipt})?;
      let canonical=selection.clone().checked().map_err(|_|anyhow::anyhow!("scoped preview fixture selection invalid"))?;
      ensure!(record.revision()==1&&record.selection()==&canonical,"scoped preview active selection mismatch");
      Some(store.fixture_revision_expectation()?)
   }else{None};
   // Partial scoped-file acceptance is available only in an owned test fixture.
   // All shipping calls compile without a scope parameter. Fixed existing
   // directories/identity anchors are required until the full directory,
   // move, legacy-anchor and automatic-preview gates are implemented.
   #[cfg(test)]
   let scoped_fixture_inventory=if let Some(gate)=gate{
     if scope_dirs{let observed=active_selection_preflight::observe(self,&db,gate,&initial,false,None)?;
        Some((observed.files,observed.dirs,observed.context.catalog.generation,Some(observed.ids)))
     }else{
     use cloudsync_engine::managed_scope_gate::{PendingScope,PendingKind};
     let uploads=db.uploads()?;let pending=db.pendings()?;
     gate.preflight_pending(uploads.iter().map(|(r,status)|PendingScope{path:&r.path,
       kind:if status=="conflict"{PendingKind::ConflictProposal}else{PendingKind::Upload},existing_rule_excludes:false})
       .chain(pending.iter().map(|r|PendingScope{path:&r.path,kind:PendingKind::Replacement,existing_rule_excludes:false})))?;
     ensure!(uploads.is_empty()&&pending.is_empty(),"scoped file fixture requires no unresolved operations");
     let(files,dirs)=scan(self)?;
     let remote_dirs=remote_directory_paths(&initial);
     ensure!(dirs.keys().eq(remote_dirs.keys()),"scoped file fixture requires fixed matching directories");
     let known_files=db.file_anchors()?;let known_dirs=db.dir_anchors()?;
     let remote_files=initial.files();
     ensure!(known_files.len()==files.len()&&remote_files.len()==files.len()&&known_dirs.len()==dirs.len(),"scoped file fixture requires existing complete anchors");
     for r in &known_files{
       let path=files.get(&key(&r.path)).context("scoped file fixture local path changed")?;
       ensure!(r.local_id.as_deref()==Some(local_id_for(self,path,false)?.as_str())&&
         remote_files.iter().any(|f|key(&f.path)==key(&r.path)&&f.id==r.logical_id),
         "scoped file fixture identity changed");
     }
     for r in &known_dirs{
       let path=dirs.get(&key(&r.path)).context("scoped file fixture directory changed")?;
       ensure!(r.local_id.as_deref()==Some(local_id_for(self,path,true)?.as_str()),"scoped file fixture directory identity changed");
     }
     Some((files,dirs,initial.generation(),None))
     }
   }else{None};
   for(r,status)in db.uploads()?{blocked.insert(key(&r.path));if status=="conflict"{if self.finish_sync(&mut db,&r.path)?{db.clear_upload(&r)?;report.adopted+=1}else{report.conflicts.push(r.path.clone());report.conflict_proposals.insert(r.path.clone(),r.proposal.clone());}}else if self.process_upload(&mut db,&r,&mut report).is_err(){report.deferred.push(r.path.clone());}}
   for r in db.pendings()?{match self.recover_pending(&mut db,&r){Ok(true)=>{},Err(e) if e.downcast_ref::<security::LockedRenameIssue>().is_some()||cloudsync_base::upload_source::is_deferred(e.as_ref())=>{blocked.insert(key(&r.path));report.deferred.push(r.path.clone());},_=>{blocked.insert(key(&r.path));report.conflicts.push(r.path.clone());}}}
   let(local_files,local_dirs)=scan(self)?;let current=self.sync_catalog()?;
   #[cfg(test)]
   if let Some((files,dirs,generation,ids))=&scoped_fixture_inventory{
     ensure!(files==&local_files&&dirs==&local_dirs&&*generation==current.generation(),"scoped file fixture inventory changed before reconciliation");
     for r in db.file_anchors()?{let path=local_files.get(&key(&r.path)).context("scoped file fixture path changed")?;
       ensure!(r.local_id.as_deref()==Some(local_id_for(self,path,false)?.as_str()),"scoped file fixture file identity changed before reconciliation");}
     for r in db.dir_anchors()?{let path=local_dirs.get(&key(&r.path)).context("scoped file fixture directory changed")?;
       ensure!(r.local_id.as_deref()==Some(local_id_for(self,path,true)?.as_str()),"scoped file fixture directory identity changed before reconciliation");}
     if let Some(ids)=ids{ensure!(scoped_fixture_ids(self,&local_files,&local_dirs)?==*ids,"scoped directory fixture new path identity changed");}
   }
   let remote_dirs=remote_directory_paths(&current);let explicit=current.directories();let remote_files=current.files();let mut blocked_dirs=BTreeSet::new();
   let known_dirs=db.dir_anchors()?;let known_files=db.file_anchors()?;let mut local_dir_ids=BTreeMap::<String,Vec<String>>::new();for p in local_dirs.values(){local_dir_ids.entry(local_id_for(self,p,true)?).or_default().push(p.clone());}let mut local_file_ids=BTreeMap::<String,Vec<String>>::new();for p in local_files.values(){local_file_ids.entry(local_id_for(self,p,false)?).or_default().push(p.clone());}
   // Retained/still-pending uploads are durable identity anchors too. A first
   // candidate may commit before any normal baseline exists, including after a
   // physical local rename. Without an old FileID, defer ambiguous new paths.
   for (u,_) in db.uploads()?{if let Some(id)=u.local_id.as_deref(){for new in local_file_ids.get(id).into_iter().flatten(){if new!=&u.path{blocked.insert(key(&u.path));blocked.insert(key(new));report.deferred.push(u.path.clone());}}}else if !local_files.contains_key(&key(&u.path)){for (k,p) in &local_files{if !known_files.iter().any(|a|key(&a.path)==*k)&&!remote_files.iter().any(|f|key(&f.path)==*k){blocked.insert(k.clone());report.deferred.push(p.clone());}}}}
   for a in &known_dirs{
    #[cfg(test)]
    if let Some(gate)=gate{if gate.directory(&a.path,false)?!=cloudsync_engine::managed_scope_gate::DirectoryAdmission::Admitted{continue}}
    let k=key(&a.path);if let Some(id)=a.local_id.as_deref(){for new in local_dir_ids.get(id).into_iter().flatten(){if new!=&a.path{blocked_dirs.insert(k.clone());blocked_dirs.insert(key(new));report.deferred.push(a.path.clone());}}}let local=local_dirs.contains_key(&k);let remote=remote_dirs.contains_key(&k);let id_at=explicit.iter().find(|d|key(&d.path)==k).map(|d|d.id.as_str());
    if let Some(id)=a.logical_id.as_deref(){if let Some(d)=explicit.iter().find(|d|d.id==id&&d.path!=a.path){blocked_dirs.insert(k.clone());blocked_dirs.insert(key(&d.path));report.deferred.push(a.path.clone());continue}if remote&&id_at!=Some(id){blocked_dirs.insert(k.clone());report.conflicts.push(a.path.clone());continue}}
    if local!=remote{blocked_dirs.insert(k.clone());report.deferred.push(a.path.clone());}else if !local&&!remote{db.clear_dir(&a.path)?;}
   }
   for a in &known_files{if let Some(id)=a.local_id.as_deref(){for new in local_file_ids.get(id).into_iter().flatten(){if new!=&a.path{blocked.insert(key(&a.path));blocked.insert(key(new));report.deferred.push(a.path.clone());}}}if let Some(f)=remote_files.iter().find(|f|f.id==a.logical_id&&f.path!=a.path){blocked.insert(key(&a.path));blocked.insert(key(&f.path));report.deferred.push(a.path.clone());for(i,_)in a.path.match_indices('/'){let p=&a.path[..i];if !remote_dirs.contains_key(&key(p)){blocked_dirs.insert(key(p));}}}}
   // Older device-local baselines have no FileId. For a missing known file,
   // match actual content once among genuinely new local files, then defer all
   // matching paths rather than infer an ambiguous move or duplicate upload.
   let missing:Vec<_>=known_files.iter().filter(|a|!local_files.contains_key(&key(&a.path))&&a.local_id.is_none()).collect();let known_keys:BTreeSet<_>=known_files.iter().map(|a|key(&a.path)).collect();let remote_keys:BTreeSet<_>=remote_files.iter().map(|f|key(&f.path)).collect();for(k,p)in &local_files{if known_keys.contains(k)||remote_keys.contains(k)||missing.is_empty(){continue}let path=workspace_target(&self.authority,p,false)?;let size=security::ordinary(&path,false)?.len();if !missing.iter().any(|a|a.size==size){continue}let content=identity_path(&path)?;for a in &missing{if a.size==content.size&&a.digest==content.digest{blocked.insert(key(&a.path));blocked.insert(k.clone());report.deferred.push(a.path.clone());}}}
   if known_dirs.iter().any(|d|d.local_id.is_none()&&!local_dirs.contains_key(&key(&d.path))){for(k,p)in &local_dirs{if !remote_dirs.contains_key(k)&&!known_dirs.iter().any(|d|key(&d.path)==*k){blocked_dirs.insert(k.clone());report.deferred.push(p.clone());}}}
   for (k,path) in &local_dirs{if inside_blocked(k,&blocked_dirs){continue}
    #[cfg(test)]
    if let Some(gate)=gate{if gate.directory(path,false)?!=cloudsync_engine::managed_scope_gate::DirectoryAdmission::Admitted{continue}if scope_dirs{ensure!(gate.fixture_qualified_parents(path)?,"scoped directory fixture parent not admitted");}}
    if !remote_dirs.contains_key(k){let c=self.sync_catalog()?;
      #[cfg(test)]
      if scope_dirs{if !scoped_fixture_remote_parents(gate.context("scoped directory gate")?,path,&c)?{blocked_dirs.insert(k.clone());report.deferred.push(path.clone());continue}}
      if c.file_by_path(path).is_some(){
        #[cfg(test)] if scope_dirs{blocked_dirs.insert(k.clone());}
        report.conflicts.push(path.clone());continue
      }
      if remote_directory_paths(&c).contains_key(k){continue}
      let perform=||self.execute(Action::MakeDirectory{path:path.clone(),expected:c.generation()});
      #[cfg(test)] let outcome=if scope_dirs&&scoped_fixture_directory_failure(path,true){Err(anyhow::anyhow!("fixture remote directory failure"))}else{perform()};
      #[cfg(not(test))] let outcome=perform();
      match outcome{
        Ok(value)=>{
          #[cfg(test)] if scope_dirs{
            let exact=value["id"].as_str().is_some_and(|id|self.sync_catalog().ok().is_some_and(|cat|cat.directories().iter().any(|d|d.path==*path&&d.id==id)));
            if !exact{blocked_dirs.insert(k.clone());report.deferred.push(path.clone());continue}
          }
          #[cfg(not(test))] let _=value;
          report.remote_directories+=1
        },
        Err(_)=>{
          #[cfg(test)] if scope_dirs{blocked_dirs.insert(k.clone());}
          report.deferred.push(path.clone())
        }
      }
   }}
   let remote_explicit=self.sync_catalog()?.directories();
   #[cfg(test)]
   let remote_explicit=if scope_dirs{let mut ordered=remote_explicit;ordered.sort_by(|a,b|a.path.matches('/').count().cmp(&b.path.matches('/').count()).then_with(||a.path.cmp(&b.path)));ordered}else{remote_explicit};
   for d in remote_explicit{let k=key(&d.path);if inside_blocked(&k,&blocked_dirs){continue}
    #[cfg(test)]
    if let Some(gate)=gate{if gate.directory(&d.path,false)?!=cloudsync_engine::managed_scope_gate::DirectoryAdmission::Admitted{continue}if scope_dirs{ensure!(gate.fixture_qualified_parents(&d.path)?,"scoped directory fixture parent not admitted");}}
    if !local_dirs.contains_key(&k){
      #[cfg(test)] if scope_dirs{if !scoped_fixture_local_parents(self,gate.context("scoped directory gate")?,&d.path,&self.sync_catalog()?)?{blocked_dirs.insert(k.clone());report.deferred.push(d.path);continue}}
      #[cfg(test)] let outcome=if scope_dirs&&scoped_fixture_directory_failure(&d.path,false){Err(anyhow::anyhow!("fixture local directory failure"))}else{ensure_local_dir(self,&d.path)};
      #[cfg(not(test))] let outcome=ensure_local_dir(self,&d.path);
      match outcome{
        Ok(())=>{
          #[cfg(test)] if scope_dirs&&local_id_for(self,&d.path,true).is_err(){blocked_dirs.insert(k.clone());report.deferred.push(d.path);continue}
          report.local_directories+=1
        },
        Err(_)=>{
          #[cfg(test)] if scope_dirs{blocked_dirs.insert(k);}
          report.conflicts.push(d.path)
        }
      }
    }
   }

   let remote=self.sync_catalog()?;let mut paths=local_files;for f in remote.files(){paths.entry(key(&f.path)).or_insert(f.path);}for path in db.baseline_paths()?{paths.entry(key(&path)).or_insert(path);}
   ensure!(paths.len()<=ENTRY_LIMIT,"managed union exceeds entry limit");
   let deletes=DeletePolicy::default();for (k,path) in paths{if blocked.contains(&k)||inside_blocked(&k,&blocked_dirs)||reserved(&path){continue}
    #[cfg(test)]
    if let Some(gate)=gate{if !gate.file(&path,false)?{continue}if scope_dirs{ensure!(gate.fixture_qualified_parents(&path)?,"scoped directory fixture parent not admitted");}}
    let cat=self.sync_catalog()?;
    #[cfg(test)] if scope_dirs{let gate=gate.context("scoped directory gate")?;if !scoped_fixture_remote_parents(gate,&path,&cat)?||!scoped_fixture_local_parents(self,gate,&path,&cat)?{report.deferred.push(path.clone());continue}}
    let f=cat.file_by_path(&path);let canonical=f.as_ref().map_or(path.as_str(),|f|f.path.as_str());let local=read_seen(&self.authority,canonical);let remote=to_seen(f.as_ref());let base=db.base(canonical)?;
    match ordinary_reconcile::plan(base.as_ref(),&local,&remote,&deletes){
     Plan::Adopt(_)=>{if self.finish_sync(&mut db,canonical)?{report.adopted+=1}else{report.deferred.push(path.clone())}},
     Plan::Copy{from:Side::Local,content,..}=>{let logical_id=f.as_ref().map(|f|f.id.clone()).map_or_else(random_id,Ok)?;let (recipe,_)=self.active_write_recipe(canonical,&logical_id)?;let r=Upload{path:canonical.to_owned(),logical_id,proposal:random_id()?,expected:cat.generation(),content:content.into(),local_id:Some(local_id_for(self,canonical,false)?),recipe:Some(recipe)};db.save_upload(&r)?;if self.process_upload(&mut db,&r,&mut report).is_err(){report.deferred.push(path.clone());}},
     Plan::Copy{from:Side::Remote,expected:None,..}=>{match self.execute(Action::Get{path:canonical.to_owned()}){Ok(_)=>{if self.finish_sync(&mut db,canonical)?{report.downloaded+=1}else{report.deferred.push(path.clone())}},Err(e)=>{
       // The first transfer is authoritative for failure origin. Never run a
       // second decoder/digest against the repository to classify a local error.
       match e.downcast_ref::<CurrentReadFailure>(){
        Some(CurrentReadFailure::RepositoryContent)=>{report.unreadable.insert(path.clone(),format!("{e:#}"));},
        Some(CurrentReadFailure::ScopeChanged)=>report.deferred.push(path.clone()),
        _ if cloudsync_base::upload_source::is_deferred(e.as_ref())=>report.deferred.push(path.clone()),
        _=>report.conflicts.push(path.clone()),
       }}}},
     Plan::Copy{from:Side::Remote,expected:Some(old),content}=>{if let Some(f)=f.as_ref(){let replacement=self.remote_replace(&mut db,canonical,&old,&content,&f.id);
      #[cfg(test)]
      if FIXTURE_POST_RENAME_UNKNOWN.with(|slot|slot.borrow().as_ref().is_some_and(|(armed,_)|armed==canonical)){
       // Preserve the first failure while the exact-path hook is still armed.
       // The injected post-rename error consumes it and follows normal reporting.
       match &replacement{
        Err(e)=>anyhow::bail!("fixture replacement stopped before requested rename: {e:#}"),
        Ok(false)=>anyhow::bail!("fixture replacement rejected before requested rename: check inherited ACL"),
        Ok(true)=>anyhow::bail!("fixture replacement completed without requested rename"),
       }
      }
      match replacement{Ok(true)=>report.local_updates+=1,Ok(false)=>report.conflicts.push(path.clone()),
       // A blocked or changed local/authority witness retains its pending proof.
       // Only the original typed repository-content failure is unreadable.
       Err(e)=>match e.downcast_ref::<CurrentReadFailure>(){
        Some(CurrentReadFailure::RepositoryContent)=>{report.unreadable.insert(path.clone(),format!("{e:#}"));},_=>report.deferred.push(path.clone())}}}else{report.deferred.push(path.clone())}},
     Plan::Conflict=>report.conflicts.push(path.clone()),Plan::Deferred|Plan::Delete{..}=>report.deferred.push(path.clone()),
    }
   }
   let(_,actual_dirs)=scan(self)?;let current=self.sync_catalog()?;let explicit=current.directories();for(k,path)in remote_directory_paths(&current){
    #[cfg(test)]
    if let Some(gate)=gate{if gate.directory(&path,false)?!=cloudsync_engine::managed_scope_gate::DirectoryAdmission::Admitted{continue}}
    if actual_dirs.contains_key(&k)&&!inside_blocked(&k,&blocked_dirs){let id=explicit.iter().find(|d|key(&d.path)==k).map(|d|d.id.as_str());
    #[cfg(test)] if scope_dirs&&id.is_none(){report.deferred.push(path.clone());continue}
    let actual=actual_dirs.get(&k).context("directory disappeared")?;let local_id=local_id_for(self,actual,true)?;db.save_dir(&path,id,&local_id)?;}}
   report.conflicts.sort();report.conflicts.dedup();report.deferred.sort();report.deferred.dedup();
   self.refresh_active_processor_pointer()?;
   #[cfg(test)]
   if let Some((selection,output))=preview{
     let expected=preview_revision.as_ref().context("scoped preview revision missing")?;
     let store=active_selection_store::ActiveStore::open(self,&db)?;
     store.fixture_verify_revision_expectation(expected)?;
     let lease=store.read_revision_lease()?;
     let canonical=selection.clone().checked().map_err(|_|anyhow::anyhow!("scoped preview fixture selection invalid"))?;
     ensure!(lease.revision()==1&&lease.selection()==canonical,"scoped preview held revision mismatch");
     let gate=gate.context("scoped preview gate missing")?;
     let verify=|path:&str|->Result<bool>{
       store.fixture_verify_revision_expectation(expected)?;
       if !lease.file(path,false)?{return Ok(false)}
       let cat=self.sync_catalog()?;
       ensure!(scoped_fixture_remote_parents(gate,path,&cat)?&&scoped_fixture_local_parents(self,gate,path,&cat)?,"scoped preview admitted parent proof missing");
       let explicit=cat.directories();let dirs=db.dir_anchors()?;
       for(i,_)in path.match_indices('/'){
         let parent=&path[..i];
         match gate.directory(parent,false)?{
           cloudsync_engine::managed_scope_gate::DirectoryAdmission::Admitted=>{
             let remote=explicit.iter().find(|d|d.path==parent).context("scoped preview typed parent missing")?;
             let local=dirs.iter().find(|d|d.path==parent).context("scoped preview parent anchor missing")?;
             ensure!(local.logical_id.as_deref()==Some(remote.id.as_str())&&local.local_id.as_deref()==Some(local_id_for(self,parent,true)?.as_str()),"scoped preview parent identity changed");
           },
           cloudsync_engine::managed_scope_gate::DirectoryAdmission::TransitOnly=>{
             ensure!(gate.transit_needed(parent,false,path,false)?,"scoped preview transit not required");
             let _=local_id_for(self,parent,true)?;
           },
           _=>anyhow::bail!("scoped preview ancestor excluded"),
         }
       }
       let remote=cat.file_by_path(path).context("scoped preview current item missing")?;
       let anchors=db.file_anchors()?;
       let anchor=anchors.iter().find(|a|a.path==path).context("scoped preview actual item anchor missing")?;
       ensure!(remote.path==path&&anchor.logical_id==remote.id&&anchor.digest==remote.digest&&anchor.size==remote.size&&anchor.local_id.as_deref()==Some(local_id_for(self,path,false)?.as_str()),"scoped preview current item identity changed");
       Ok(true)
     };
     let mut result=self.fixture_preview_under_sync_lock(selection,report.clone(),&verify)?;
     lease.verify_current()?;store.fixture_verify_revision_expectation(expected)?;
     ensure!(result["report"]["previews"]["scan_complete"]==true,"scoped preview held scan incomplete");
     result["fixture_active_revision"]=serde_json::json!(lease.revision());
     result["fixture_same_sync_lock"]=serde_json::json!(true);
     *output=Some(result);
   }
   Ok(report)
  }
 }

 #[cfg(test)]
 impl ManagedSession{
  /// Synthetic test interruption after durable journal and archive move, before
  /// publishing the verified new file; no real data is used by this helper.
  #[cfg(test)]
  pub fn fixture_sync_post_rename_unknown(&self,path:&str,published:bool)->Result<serde_json::Value>{self.fixture_sync_rename_phase_unknown(path,if published{ReplacementRenamePhase::Publish}else{ReplacementRenamePhase::Quarantine})}
  #[cfg(test)]
  pub fn fixture_sync_history_move_phase(&self,path:&str,phase:&str)->Result<serde_json::Value>{let phase=match phase{"before-old"=>ReplacementRenamePhase::BeforeOldMove,"after-acl"=>ReplacementRenamePhase::AfterHistoryAcl,"after-archive"=>ReplacementRenamePhase::AfterHistoryArchive,_=>anyhow::bail!("unknown fixture history phase")};self.fixture_sync_rename_phase_unknown(path,phase)}
  #[cfg(test)]
  pub fn fixture_sync_recovery_rename_unknown(&self,path:&str)->Result<serde_json::Value>{self.fixture_sync_rename_phase_unknown(path,ReplacementRenamePhase::RecoverOriginal)}
  #[cfg(test)]
  fn fixture_sync_rename_phase_unknown(&self,path:&str,phase:ReplacementRenamePhase)->Result<serde_json::Value>{
   ensure!(FIXTURE_POST_RENAME_UNKNOWN.with(|slot|slot.borrow().is_none()),"fixture already armed");
   FIXTURE_POST_RENAME_UNKNOWN.with(|slot|{slot.replace(Some((path.to_owned(),phase)));});
   let result=self.sync_once();let consumed=FIXTURE_POST_RENAME_UNKNOWN.with(|slot|slot.borrow_mut().take().is_none());
   let report=result?;ensure!(consumed,"fixture did not reach real completed rename (conflicts={}, deferred={})",report.conflicts.len(),report.deferred.len());Ok(serde_json::to_value(report)?)
  }
  // Only the hard-coded owned fixture worker may arm this seam. The actual
  // recovery operation is a single existing pending row, not a workspace scan.
  pub fn fixture_recover_held_ack_race(&self,before:bool)->Result<serde_json::Value>{
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"fixture worker not exact");
   let temp=std::env::temp_dir().canonicalize()?;security::private_dir(&temp)?;
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(temp.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-")),"fixture root not owned temp child");
   security::ordinary(&root,true)?;
   ensure!(self.state==root.join("state-b")&&self.profile.workspace==root.join("workspace-b")&&
       self.profile.repository==root.join("repo"),"fixture profile escaped scope");
   let mut db=IndexDb::open(self)?;let rows=db.pendings()?;
   ensure!(rows.len()==1&&rows[0].path=="course/file.txt","fixture pending not exact");
   let r=&rows[0];let a=r.acl.as_ref().context("fixture ACL transaction")?;
   let expected_id=a.stage_id.as_deref().context("fixture stage identity")?.to_owned();
   let(dest,stage,quarantine)=self.inherited_paths(&db,r)?;
   ensure!(dest==root.join("workspace-b/course/file.txt")&&
       fs::symlink_metadata(&stage).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)&&
       security::identity(&quarantine,false)?==a.original_id&&
       security::identity(&dest,false)?==expected_id&&security::acl_fingerprint(&dest)?==a.fingerprint&&
       identity_path(&dest)?==r.after.identity()&&r.after.size<=16*1024,"fixture published witness not exact");
   let candidate=root.join("ack-race-candidate.bin");let retained=root.join("ack-race-retained.bin");
   ensure!(fs::symlink_metadata(&candidate).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)&&
       fs::symlink_metadata(&retained).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"fixture names occupied");
   let bytes=fs::read(&dest)?;ensure!(bytes.len() as u64==r.after.size,"fixture bytes changed");
   let mut out=security::create_private_replacement_locked(&fs::File::open(&dest)?,&candidate)?;
   out.write_all(&bytes)?;out.sync_all()?;drop(out);
   let candidate_id=security::identity(&candidate,false)?;
   ensure!(candidate_id!=expected_id&&security::acl_fingerprint(&candidate)?==a.fingerprint&&
       identity_path(&candidate)?==r.after.identity(),"fixture same-content ACL differs; no fallback");
   let phase=if before{AckRacePhase::BeforeAcquire}else{AckRacePhase::AfterAcquire};
   ensure!(FIXTURE_HELD_ACK_RACE.with(|slot|slot.borrow().is_none()),"fixture already armed");
   FIXTURE_HELD_ACK_RACE.with(|slot|{slot.replace(Some(HeldAckRaceFixture{phase,dest,retained,candidate,candidate_id:candidate_id.clone(),expected_id:expected_id.clone()}));});
   let result=self.recover_pending(&mut db,r);
   ensure!(FIXTURE_HELD_ACK_RACE.with(|slot|slot.borrow_mut().take().is_none()),"fixture did not reach exact acknowledgement boundary");
   if before||a.history_move.is_some(){
    let e=result.err().context("fixture different-generation recovery falsely acknowledged")?;
    let msg=format!("{e:#}");ensure!(msg.contains("locked replacement identity mismatch")||msg.contains("history full identity mismatch")||msg.contains("locked path identity changed"),"fixture did not reach actual exact-witness rejection: {msg}");
   }else{ensure!(result?,"fixture exact held recovery refused");}
   Ok(serde_json::json!({"before":before,"expected_id":expected_id,"candidate_id":candidate_id}))
  }
  pub fn fixture_recover_pending_only(&self)->Result<()>{let mut db=IndexDb::open(self)?;let pendings=db.pendings()?;ensure!(pendings.len()==1,"fixture needs one pending");ensure!(self.recover_pending(&mut db,&pendings[0])?,"fixture recovery failed");Ok(())}
  #[cfg(test)]
  pub(super) fn fixture_sync_full_candidate_fault(&self,path:&str,drift:bool)->Result<serde_json::Value>{
   ensure!(FIXTURE_FULL_CANDIDATE_FAULT.with(|slot|slot.borrow().is_none())&&FIXTURE_FULL_CANDIDATE_RECEIPT.with(|slot|slot.borrow().is_none()),"fixture already armed");
   FIXTURE_FULL_CANDIDATE_FAULT.with(|slot|{slot.replace(Some((path.to_owned(),drift)));});
   let result=self.sync_once();
   let consumed=FIXTURE_FULL_CANDIDATE_FAULT.with(|slot|slot.borrow_mut().take().is_none());
   let receipt=FIXTURE_FULL_CANDIDATE_RECEIPT.with(|slot|slot.borrow_mut().take());
   let report=result?;ensure!(consumed,"fixture never reached full authenticated replacement decode");
   let receipt=receipt.context("fixture complete-stage witness absent")?;
   ensure!(receipt["cleanup_confirmed"].is_boolean(),"fixture abort outcome not observed");
   Ok(serde_json::json!({"report":report,"fault":receipt}))
  }
  #[cfg(test)]
  pub(super) fn fixture_failed_unpublished_cleanup_changed_original(&self,path:&str)->Result<serde_json::Value>{
   let mut db=IndexDb::open(self)?;let old=db.base(path)?.context("fixture baseline")?;let c=self.sync_catalog()?;let remote=c.file_by_path(path).context("fixture remote")?;let new=remote_identity(&remote);let dest=workspace_target(&self.authority,path,false)?;
   let original_id=security::identity(&dest,false)?;
   let result=self.remote_replace_from(&mut db,path,&old,&new,&remote.id,false,|stage|{
    stage.write_all(b"owned test-only incomplete candidate")?;
    use std::os::windows::fs::OpenOptionsExt;
    // A real compatible external edit is allowed while the original attribute
    // witness is held; afterwards its exact unchanged predicate must fail.
    let mut writer=fs::OpenOptions::new().append(true).share_mode(7).open(&dest)?;writer.write_all(b"external fixture edit")?;writer.sync_all()?;drop(writer);
    Err(anyhow::anyhow!("fixture known repository read failure").context(CurrentReadFailure::RepositoryContent))
   });
   let error=result.err().context("fixture changed original falsely published")?;ensure!(error.downcast_ref::<CurrentReadFailure>()==Some(&CurrentReadFailure::RepositoryContent)&&format!("{error:#}").contains("cleanup unconfirmed"),"fixture did not preserve original typed error and cleanup HOLD: {error:#}");
   let pendings=db.pendings()?;ensure!(pendings.len()==1,"fixture lost exact pending proof");let pending=&pendings[0];let(a,h)=Self::history_plan(pending,&db)?;let(_,stage,quarantine)=self.inherited_paths(&db,pending)?;
   ensure!(h.phase==HistoryMovePhase::Planned&&security::identity(&dest,false)?==original_id&&security::identity(&stage,false)?==a.stage_id.as_deref().context("fixture stage ID")?&&fs::read(&stage)?==b"owned test-only incomplete candidate"&&!quarantine.exists()&&!db.archive(pending).exists(),"fixture foreign/unknown state lost");
   Ok(serde_json::json!({"pending":true,"stage":stage,"stage_id":a.stage_id,"original_id":original_id,"retained":true}))
  }
  pub fn fixture_interrupt_inherited_update(&self,path:&str)->Result<()>{
   let mut db=IndexDb::open(self)?;let old=db.base(path)?.context("fixture baseline")?;
   let c=self.sync_catalog()?;let f=c.file_by_path(path).context("fixture remote")?;let new=remote_identity(&f);ensure!(old!=new,"fixture update required");
   let p=&self.profile;let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;
   ensure!(!self.remote_replace_from(&mut db,path,&old,&new,&f.id,true,|output|{
      let value=object.read_current_into(&f.id,path,self.keys.read_content(),&self.keys.manifest,&self.keys.catalog,limits(),output)?;
      ensure!(value.len==new.size&&blake3::Hash::from_bytes(value.blake3).to_hex().as_str()==new.digest,"fixture remote changed");Ok(())
   })?,"fixture interruption");
   let dest=workspace_target(&self.authority,path,false)?;ensure!(!dest.exists(),"fixture expected moved source");Ok(())
  }
  /// Synthetic regression only: writer arrives after a full verified candidate
  /// was decoded. No old/new data may move while that writer remains.
  pub fn fixture_history_late_writer(&self,path:&str)->Result<serde_json::Value>{
   let mut db=IndexDb::open(self)?;let old=db.base(path)?.context("fixture baseline")?;
   let cat=self.sync_catalog()?;let remote=cat.file_by_path(path).context("fixture remote")?;let new=remote_identity(&remote);
   let dest=workspace_target(&self.authority,path,false)?;let old_id=security::identity(&dest,false)?;
   let p=&self.profile;let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;
   let mut late_writer=None;
   let result=self.remote_replace_from(&mut db,path,&old,&new,&remote.id,false,|output|{
    let value=object.read_current_into(&remote.id,path,self.keys.read_content(),&self.keys.manifest,&self.keys.catalog,limits(),output)?;
    ensure!(value.len==new.size&&blake3::Hash::from_bytes(value.blake3).to_hex().as_str()==new.digest,"fixture remote changed");
    // Normal compatible write handle. Does not actually mutate the source.
    late_writer=Some(fs::OpenOptions::new().write(true).open(&dest)?);Ok(())
   });
   let error=result.err().context("fixture writer did not prevent old rename")?;
   ensure!(matches!(error.downcast_ref::<cloudsync_base::upload_source::UploadSourceError>(),Some(cloudsync_base::upload_source::UploadSourceError::Busy)),"fixture did not return sharing Busy: {error:#}");
   let rows=db.pendings()?;ensure!(rows.len()==1,"fixture missing exact pending candidate");let row=&rows[0];
   let(a,h)=Self::history_plan(row,&db)?;
   ensure!(h.phase==HistoryMovePhase::Planned,"fixture destructive phase unexpectedly dispatched");
   let(_,stage,q)=self.inherited_paths(&db,row)?;
   ensure!(security::identity(&dest,false)?==old_id&&identity_path(&dest)?==old&&
       security::identity(&stage,false)?==a.stage_id.as_deref().context("fixture stage id")?&&identity_path(&stage)?==new&&!q.exists()&&!db.archive(row).exists(),"fixture initial HOLD witness changed");
   let stage_full=security::full_file_identity_handle(&fs::File::open(&stage)?)?;
   let result=self.recover_pending(&mut db,row);
   let recovery_error=result.err().context("fixture busy recovery discarded candidate")?;
   ensure!(matches!(recovery_error.downcast_ref::<cloudsync_base::upload_source::UploadSourceError>(),Some(cloudsync_base::upload_source::UploadSourceError::Busy)),"fixture recovery not Busy: {recovery_error:#}");
   ensure!(db.pendings()?.len()==1&&security::identity(&dest,false)?==old_id&&
      security::full_file_identity_handle(&fs::File::open(&stage)?)?==stage_full&&identity_path(&stage)?==new&&!q.exists()&&!db.archive(row).exists(),"fixture busy retry lost physical stage");
   drop(late_writer.take());
   ensure!(self.recover_pending(&mut db,row)?&&db.pendings()?.is_empty()&&security::identity(&dest,false)?==old_id&&identity_path(&dest)?==old&&!stage.exists()&&!q.exists(),"fixture released writer rollback not safe");
   Ok(serde_json::json!({"late_writer_holds":true,"busy_recovery_preserved_stage":true,"released_writer_rollback":true,"stage_full_id":stage_full}))
  }
  pub fn fixture_interrupt_managed_update(&self,path:&str)->Result<()>{self.fixture_interrupt_inherited_update(path)}
  pub fn fixture_interrupt_legacy_update(&self,path:&str)->Result<()>{
   let db=IndexDb::open(self)?;let old=db.base(path)?.context("missing fixture baseline")?;
   ensure!(read_seen(&self.authority,path)==Seen::File(old.clone()),"fixture local mismatch");
   let catalog=self.sync_catalog()?;let f=catalog.file_by_path(path).context("fixture remote missing")?;let new=remote_identity(&f);
   ensure!(new!=old,"fixture needs remote update");let pending=Pending{op:random_id()?,path:path.to_owned(),before:old.into(),after:new.into(),remote_id:f.id,acl:None};let dest=workspace_target(&self.authority,path,false)?;
   security::private_file(&dest)?;db.save_pending(&pending)?;security::move_no_replace(&dest,&db.archive(&pending))?;Ok(())
  }
 }

 #[cfg(test)]
 impl ManagedSession{
  #[cfg(test)]
  pub(super) fn fixture_active_selection_preflight_hold(&self)->Result<serde_json::Value>{
   use crate::managed_active_selection_contract::{ActivationConfirmation,ACTIVE_PREFIX};
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"active preflight fixture worker not exact");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"active preflight scope mismatch");
   let index_root=self.profile.workspace.join(INDEX_NAME);security::ordinary(&index_root.join("index.sqlite"),false)?;security::ordinary(&index_root.join("sync.lock"),false)?;
   let db=IndexDb::open(self)?;let mut store=active_selection_store::ActiveStore::open(self,&db)?;
   ensure!(store.latest()?.is_none(),"active preflight unexpected prior");
   let page=self.workspace_selection_tree_json("",None,0,128)?;
   let context:ManagedWorkspaceContext=serde_json::from_value(page["context"].clone())?;
   let submitted=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::Only(vec!["LegacyImplicit".into()])})?;
   let receipt=store.review(&submitted)?;
   ensure!(store.append(&submitted,&ActivationConfirmation{expected_revision:0,receipt}).err().is_some_and(|e|e.to_string()=="scoped directory fixture admitted remote directory lacks explicit proof"),"active preflight implied parent not held");
   ensure!(store.latest()?.is_none()&&!fs::read_dir(&self.state)?.any(|entry|entry.ok().is_some_and(|e|e.file_name().to_string_lossy().starts_with(ACTIVE_PREFIX))),"active preflight published record");
   Ok(serde_json::json!({"reviewed":true,"held":true,"published":false}))
  }
  #[cfg(test)]
  pub(super) fn fixture_selected_ack_rollback(&self)->Result<serde_json::Value>{
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"selected acknowledgment fixture worker mismatch");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"selected acknowledgment fixture escaped scope");
   let path="Included/local.txt";let db=IndexDb::open(self)?;let before=self.sync_catalog()?;ensure!(db.file_anchors()?.is_empty()&&db.uploads()?.is_empty()&&db.pendings()?.is_empty()&&before.file_by_path(path).is_none(),"selected acknowledgment fixture not fresh");
   let Seen::File(content)=read_seen(&self.authority,path)else{anyhow::bail!("selected acknowledgment fixture source missing")};let local=local_id_for(self,path,false)?;let logical=random_id()?;let recipe=self.legacy_write_recipe(path,&logical)?;
   let candidate=Upload{path:path.into(),logical_id:logical.clone(),proposal:random_id()?,expected:before.generation(),content:content.clone().into(),local_id:Some(local.clone()),recipe:Some(recipe)};db.save_upload(&candidate)?;
   let checks=std::cell::Cell::new(0usize);let check=|_:&IndexDb|->Result<()>{let n=checks.get()+1;checks.set(n);ensure!(n==1,"fixture refusal immediately before SQLite commit");Ok(())};
   let e=db.commit_selected_fresh_anchor(path,&logical,&content,&local,Some(&candidate),&check).expect_err("selected acknowledgment injection accepted");
   ensure!(checks.get()==2&&e.to_string()=="fixture refusal immediately before SQLite commit"&&db.file_anchors()?.is_empty()&&db.pendings()?.is_empty(),"selected acknowledgment rollback baseline differs");
   let after=db.uploads()?;ensure!(after.len()==1&&after[0].1=="pending"&&serde_json::to_vec(&after[0].0)?==serde_json::to_vec(&candidate)?,"selected acknowledgment rollback outbox differs");
   ensure!(self.sync_catalog()?.generation()==before.generation()&&local_id_for(self,path,false)?==local,"selected acknowledgment rollback changed source or catalog");
   Ok(serde_json::json!({"rolled_back":true,"outbox_retained":true,"baseline_absent":true,"no_remote_commit":true}))
  }
  #[cfg(test)]
  pub(super) fn fixture_active_user_confirmation_roundtrip(&self)->Result<serde_json::Value>{
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"active user confirm fixture worker mismatch");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"active confirm fixture profile escaped scope");
   let index=self.profile.workspace.join(INDEX_NAME);ensure!(!index.exists(),"active confirm fixture index already present");
   let initial=self.active_selection_status()?;ensure!(initial["active_revision"]==0&&initial["ordinary_sync_held"]==false&&!index.exists(),"active default status created index");
   let draft=|selection:cloudsync_base::allow_roots::Selection|->Result<Vec<u8>>{let page=self.workspace_selection_tree_json("",None,0,128)?;let context=serde_json::from_value(page["context"].clone())?;Ok(serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection})?)};
   let root_file=draft(cloudsync_base::allow_roots::Selection::Only(vec!["root.txt".into()]))?;ensure!(self.review_active_selection(&root_file).is_err()&&self.confirm_active_selection(&root_file,0,&"0".repeat(64),&"0".repeat(64),false).is_err()&&!index.exists(),"root-level file incorrectly accepted as directory scope");
   let raw=draft(cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()]))?;let review=self.review_active_selection(&raw)?;
   ensure!(review["selection_commit"]==false&&review["initial_typed_dirs_ready"]==true&&!index.exists(),"active review created index or scope");
   let submitted=review["receipt"]["submitted_blake3"].as_str().context("fixture review input hash")?;let proof=review["receipt"]["review_blake3"].as_str().context("fixture review hash")?;
   ensure!(self.confirm_active_selection(&raw,0,submitted,&"0".repeat(64),false).is_err()&&self.confirm_active_selection(&raw,0,submitted,proof,true).is_err()&&!index.exists(),"invalid explicit confirmation initialized index");
   let activated=self.confirm_active_selection(&raw,0,submitted,proof,false)?;ensure!(activated["selection_commit"]==true&&activated["synced_or_deleted"]==false&&activated["active_revision"]==1&&activated["ordinary_sync_held"]==true,"explicit active receipt differs");
   ensure!(self.active_selection_status()?["record_digest"]==activated["record_digest"]&&self.confirm_active_selection(&raw,0,submitted,proof,false).is_err(),"active revision readback/replay differs");
   ensure!(self.sync_once().is_err(),"ordinary pass ignored selected activation");
   let generation=self.sync_catalog()?.generation();let first=self.selected_sync_fresh_once("Included/local.txt",1,generation)?;
   ensure!(first["uploaded"]==1&&first["remaining_fresh_observed"]==1,"explicit selected first file differs");
   let after=self.sync_catalog()?;ensure!(after.file_by_path("Included/second.txt").is_none()&&after.file_by_path("Excluded/local.txt").is_none(),"selected explicit route transferred unrequested file");
   let restore=draft(cloudsync_base::allow_roots::Selection::All)?;let reviewed=self.review_active_selection(&restore)?;
   let submitted=reviewed["receipt"]["submitted_blake3"].as_str().context("fixture restore input hash")?;let proof=reviewed["receipt"]["review_blake3"].as_str().context("fixture restore hash")?;
   ensure!(self.confirm_active_selection(&restore,1,submitted,proof,false).is_err()&&self.active_selection_status()?["active_revision"]==1,"restore without explicit intent accepted");
   let restored=self.confirm_active_selection(&restore,1,submitted,proof,true)?;
   ensure!(restored["active_revision"]==2&&restored["selection_commit"]==true&&restored["synced_or_deleted"]==false&&restored["ordinary_sync_held"]==false,"restore All receipt differs");
   ensure!(self.active_selection_status()?["record_digest"]==restored["record_digest"]&&self.sync_catalog()?.generation()==after.generation(),"restore All changed catalog or readback");
   let db=IndexDb::open(self)?;ensure!(db.file_anchors()?.len()==1&&db.uploads()?.is_empty()&&db.pendings()?.is_empty(),"active confirmation fixture index differs");active_selection_store::guard_ordinary(self,&db)?;
   Ok(serde_json::json!({"review_without_index":true,"invalid_confirmation_held":true,"selected_uploaded":1,"restored_all":true,"active_revision":2,"restored_without_sync":true}))
  }
  #[cfg(test)]
  pub(super) fn fixture_selected_explicit_missing_anchor_hold(&self)->Result<serde_json::Value>{
   use active_selection_store::ActiveStore;
   use crate::managed_active_selection_contract::ActivationConfirmation;
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"selected missing-anchor fixture worker mismatch");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"selected missing-anchor fixture escaped scope");
   let db=IndexDb::open(self)?;let anchors=db.file_anchors()?;ensure!(anchors.len()==1&&anchors[0].path=="Included/old.txt","selected missing-anchor fixture baseline differs");
   let page=self.workspace_selection_tree_json("",None,0,128)?;let context=serde_json::from_value(page["context"].clone())?;
   let raw=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])})?;
   {let mut store=ActiveStore::open(self,&db)?;let receipt=store.review(&raw)?;store.append(&raw,&ActivationConfirmation{expected_revision:0,receipt})?;}drop(db);
   // Explicit fixture-only independent remote and local removals create a
   // retained genuine stale baseline; never remove anything in selected sync.
   let generation=self.sync_catalog()?.generation();self.execute(Action::Delete{path:"Included/old.txt".into(),expected:generation})?;
   let stale=workspace_target(&self.authority,"Included/old.txt",false)?;ensure!(security::identity(&stale,false)?==anchors[0].local_id.as_deref().context("fixture local id")?,"fixture original file identity differs");fs::remove_file(&stale)?;
   let before=self.sync_catalog()?;ensure!(before.file_by_path("Included/old.txt").is_none()&&before.file_by_path("Included/new.txt").is_none(),"fixture remote target not fresh");
   let result=self.selected_sync_fresh_once("Included/new.txt",1,before.generation());ensure!(result.is_err(),"selected missing anchor did not hold");
   let after=self.sync_catalog()?;let db=IndexDb::open(self)?;let retained=db.file_anchors()?;
   ensure!(after.generation()==before.generation()&&after.file_by_path("Included/new.txt").is_none()&&retained.len()==1&&retained[0].path==anchors[0].path&&retained[0].logical_id==anchors[0].logical_id&&retained[0].local_id==anchors[0].local_id&&retained[0].digest==anchors[0].digest&&retained[0].size==anchors[0].size&&db.pendings()?.is_empty()&&db.uploads()?.is_empty(),"selected missing anchor or outbox changed");
   drop(db);let page=self.workspace_selection_tree_json("",None,0,128)?;let context=serde_json::from_value(page["context"].clone())?;
   let restore=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::All})?;let reviewed=self.review_active_selection(&restore)?;
   let submitted=reviewed["receipt"]["submitted_blake3"].as_str().context("fixture restore input hash")?;let proof=reviewed["receipt"]["review_blake3"].as_str().context("fixture restore review hash")?;
   let restored=self.confirm_active_selection(&restore,1,submitted,proof,true)?;ensure!(restored["active_revision"]==2&&restored["ordinary_sync_held"]==false&&restored["synced_or_deleted"]==false,"restore after missing selected anchor held incorrectly");
   ensure!(self.sync_catalog()?.generation()==after.generation(),"restoration changed catalog");let db=IndexDb::open(self)?;ensure!(db.file_anchors()?.len()==1&&db.file_anchors()?[0].logical_id==anchors[0].logical_id&&db.uploads()?.is_empty(),"restoration changed stale baseline");
   Ok(serde_json::json!({"held":true,"baseline_retained":true,"target_published":false,"restored_after_missing_anchor":true}))
  }
  #[cfg(test)]
  pub(super) fn fixture_selected_batch(&self)->Result<serde_json::Value>{
   use active_selection_store::ActiveStore;
   use crate::managed_active_selection_contract::ActivationConfirmation;
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"selected batch fixture worker mismatch");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"selected batch fixture profile escaped scope");
   let generation=self.sync_catalog()?.generation();
   ensure!(self.selected_sync_fresh_batch(1,generation).is_err(),"selected batch without active record ran");
   let db=IndexDb::open(self)?;
   let page=self.workspace_selection_tree_json("",None,0,128)?;let context:ManagedWorkspaceContext=serde_json::from_value(page["context"].clone())?;
   let raw=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])})?;
   {let mut store=ActiveStore::open(self,&db)?;ensure!(store.latest()?.is_none(),"batch fixture history occupied");let receipt=store.review(&raw)?;store.append(&raw,&ActivationConfirmation{expected_revision:0,receipt})?;}drop(db);
   ensure!(self.selected_sync_fresh_batch(2,generation).is_err()&&self.selected_sync_fresh_batch(1,generation.wrapping_add(1)).is_err()&&self.sync_once().is_err(),"selected batch stale or ordinary route unexpectedly ran");
   let full=self.selected_sync_fresh_batch(1,generation)?;
   ensure!(full["status"]=="complete_fresh_only"&&full["uploaded"]==1&&full["downloaded"]==1&&full["completed_paths"]==serde_json::json!(["Included/local.txt","Included/remote.txt"])&&full["completed_canonical_paths"]==serde_json::json!(["included/local.txt","included/remote.txt"]),"fresh mixed batch terminal differs");
   let after=self.sync_catalog()?;ensure!(after.generation()==generation+1,"batch mixed generation differs");
   let source=workspace_target(&self.authority,"Included/partial-a.txt",false)?;
   let drift=workspace_target(&self.authority,"Included/partial-z.txt",false)?;
   security::fixture_write_owned_file(&source,b"batch partial first")?;
   security::fixture_write_owned_file(&drift,b"batch partial next")?;
   let stable=workspace_target(&self.authority,"Included/local.txt",false)?;let stable_id=local_id_for(self,"Included/local.txt",false)?;
   security::fixture_write_owned_file(&stable,b"unsupported baseline edit")?;
   ensure!(self.selected_sync_fresh_batch(1,after.generation()).is_err()&&self.sync_catalog()?.generation()==after.generation(),"batch unsupported admitted peer performed mutation");
   security::fixture_write_owned_file(&stable,b"batch admitted local")?;
   ensure!(local_id_for(self,"Included/local.txt",false)?==stable_id,"fixture peer physical identity changed");
   let drift_id=local_id_for(self,"Included/partial-z.txt",false)?;
   let hook=|p:&str|->Result<()>{
     ensure!(p=="Included/partial-a.txt","fixture unexpected partial sequence");
     security::fixture_write_owned_file(&drift,b"batch changed after first")?;
     ensure!(local_id_for(self,"Included/partial-z.txt",false)?==drift_id,"fixture drift physical identity changed");
     Ok(())
   };
   let partial=self.selected_sync_fresh_batch_inner(1,after.generation(),Some(&hook))?;
   ensure!(partial["status"]=="held_after_attempt_or_drift"&&partial["uploaded"]==1&&partial["downloaded"]==0&&partial["completed_paths"]==serde_json::json!(["Included/partial-a.txt"])&&partial["uncertain_target"]=="Included/partial-z.txt"&&partial["uncertain_canonical_target"]=="included/partial-z.txt"&&partial["all_initial_fresh_verified"]==false,"batch partial terminal differs");
   let final_catalog=self.sync_catalog()?;ensure!(final_catalog.generation()==after.generation()+1&&final_catalog.file_by_path("Included/partial-a.txt").is_some()&&final_catalog.file_by_path("Included/partial-z.txt").is_none(),"partial batch publication differs");
   let db=IndexDb::open(self)?;let anchors=db.file_anchors()?;
   ensure!(anchors.len()==3&&anchors.iter().any(|a|a.path=="Included/partial-a.txt")&&!anchors.iter().any(|a|a.path=="Included/partial-z.txt")&&db.uploads()?.is_empty()&&db.pendings()?.is_empty(),"batch partial baseline differs");
   Ok(serde_json::json!({"full":full,"partial":partial,"unsupported_peer_held":true}))
  }
  #[cfg(test)]
  pub(super) fn fixture_selected_explicit_route(&self,path:&str)->Result<serde_json::Value>{
   use active_selection_store::ActiveStore;
   use crate::managed_active_selection_contract::ActivationConfirmation;
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"selected explicit route fixture worker mismatch");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"selected explicit fixture profile escaped scope");
   let generation=self.sync_catalog()?.generation();
   ensure!(self.selected_sync_fresh_once(path,1,generation).is_err(),"selected route without active record unexpectedly ran");
   let db=IndexDb::open(self)?;let page=self.workspace_selection_tree_json("",None,0,128)?;
   let context:ManagedWorkspaceContext=serde_json::from_value(page["context"].clone())?;
   let raw=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])})?;
   {let mut store=ActiveStore::open(self,&db)?;ensure!(store.latest()?.is_none(),"selected explicit fixture history occupied");let receipt=store.review(&raw)?;store.append(&raw,&ActivationConfirmation{expected_revision:0,receipt})?;}
   drop(db);
   ensure!(self.sync_once().err().is_some_and(|e|e.to_string().contains("unrestricted sync")),"selected ordinary guard did not hold");
   ensure!(self.selected_sync_fresh_once(path,2,generation).is_err()&&self.selected_sync_fresh_once(path,1,generation.wrapping_add(1)).is_err()&&self.selected_sync_fresh_once("Excluded/local.txt",1,generation).is_err(),"selected stale or excluded route did not hold");
   let result=self.selected_sync_fresh_once(path,1,generation)?;
   let next=self.sync_catalog()?.generation();ensure!(self.selected_sync_fresh_once(path,1,next).is_err(),"selected existing item replayed");
   Ok(result)
  }
  #[cfg(test)]

  pub(super) fn fixture_selected_fresh_remote_download(&self)->Result<serde_json::Value>{
   use active_selection_store::{ActiveStore,SelectedPassWitness};
   use crate::managed_active_selection_contract::ActivationConfirmation;
   use cloudsync_engine::managed_scope_gate::DirectoryAdmission;
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"selected download fixture worker not exact");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"selected download fixture profile escaped scope");
   let (path,parent)=("Included/remote.txt","Included");let mut db=IndexDb::open(self)?;
   ensure!(db.file_anchors()?.is_empty()&&db.dir_anchors()?.is_empty()&&db.pendings()?.is_empty()&&db.uploads()?.is_empty(),"selected download fixture requires fresh empty index");
   let initial=self.sync_catalog()?;let(files,dirs)=scan(self)?;
   // Full inventory; only one admitted remote-only file, existing ordinary
   // local/typed remote parent, no directory creation, overwrite, recovery,
   // replacement, move or omitted-as-Missing baseline inference.
   ensure!(files.len()==1&&files.get("excluded/local.txt").is_some_and(|p|p=="Excluded/local.txt")&&dirs.len()==2&&dirs.get("included").is_some_and(|p|p==parent)&&dirs.get("excluded").is_some_and(|p|p=="Excluded"),"selected download fixture local inventory differs");
   let remote=initial.files();ensure!(remote.len()==2&&remote.iter().any(|f|f.path=="Excluded/remote.txt")&&initial.directories().len()==2,"selected download fixture remote inventory differs");
   let admitted=initial.file_by_path(path).context("selected download admitted file missing")?;ensure!(admitted.path==path,"selected download canonical target differs");
   let remote_parent=initial.directories().into_iter().find(|d|d.path==parent).context("selected download typed parent missing")?.id;
   let local_parent=local_id_for(self,parent,true)?;let target=workspace_target(&self.authority,path,false)?;
   ensure!(fs::symlink_metadata(&target).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"selected download destination occupied");
   let page=self.workspace_selection_tree_json("",None,0,128)?;let context:ManagedWorkspaceContext=serde_json::from_value(page["context"].clone())?;
   let raw=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::Only(vec![parent.into()])})?;
   {let mut store=ActiveStore::open(self,&db)?;ensure!(store.latest()?.is_none(),"selected download fixture history occupied");let receipt=store.review(&raw)?;store.append(&raw,&ActivationConfirmation{expected_revision:0,receipt})?;}
   let witness=SelectedPassWitness::begin(self,&mut db)?.context("selected download witness missing")?;witness.verify_initial(self,&db)?;
   ensure!(witness.revision()==1&&!witness.file(self,&db,"Excluded/local.txt",false)?&&!witness.file(self,&db,"Excluded/remote.txt",false)?,"selected download exclusion differs");
   let published=std::cell::RefCell::new(None::<String>);let fences=std::cell::Cell::new(0usize);
   let fence=|index:&IndexDb|->Result<()>{
     ensure!(witness.file(self,index,path,false)?&&witness.directory(self,index,parent,false)?==DirectoryAdmission::Admitted,"selected download current admission changed");
     let cat=self.sync_catalog()?;let current=cat.file_by_path(path).context("selected download current item missing")?;
     ensure!(cat.generation()==initial.generation()&&current.path==admitted.path&&current.id==admitted.id&&current.size==admitted.size&&current.digest==admitted.digest,"selected download current item changed");
     ensure!(cat.directories().iter().any(|d|d.path==parent&&d.id==remote_parent)&&local_id_for(self,parent,true)?==local_parent&&workspace_target(&self.authority,path,false)?==target,"selected download typed parent or path changed");
     if let Some(id)=published.borrow().as_deref(){ensure!(local_id_for(self,path,false)?==id,"selected download materialized identity changed");}
     else{ensure!(fs::symlink_metadata(&target).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"selected download destination changed");}
     fences.set(fences.get().checked_add(1).context("selected download fence count overflow")?);Ok(())
   };
   fence(&db)?;
   let p=&self.profile;let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;
   // Same production final stage, exact pre-rename callback and held receipt.
   let mut held_id=None;{let check=||fence(&db);materialize_from(&self.authority,path,true,&check,Some(&mut held_id),|out|{let v=object.read_current_into(&admitted.id,path,self.keys.read_content(),&self.keys.manifest,&self.keys.catalog,limits(),out)?;ensure!(v.len==admitted.size&&blake3::Hash::from_bytes(v.blake3).to_hex().as_str()==admitted.digest.as_str(),"selected download decoded version changed");Ok(v)})?;}
   let held_id=held_id.context("selected materialization held FileID missing")?;ensure!(local_id_for(self,path,false)?==held_id,"selected download published path identity changed");
   *published.borrow_mut()=Some(held_id.clone());fence(&db)?;
   // A different actual FileID must not be adopted even for matching bytes.
   // This negative probe cannot write a baseline; excluded content is not read.
   let wrong_id=local_id_for(self,"Excluded/local.txt",false)?;ensure!(wrong_id!=held_id,"selected fixture file IDs unexpectedly equal");
   ensure!(self.finish_sync_inner(&mut db,path,Some(&fence),Some(&wrong_id)).err().is_some_and(|e|e.to_string()=="selected fresh baseline held file identity changed")&&db.file_anchors()?.is_empty(),"selected download wrong held identity was acknowledged");
   ensure!(self.finish_sync_inner(&mut db,path,Some(&fence),Some(&held_id))?,"selected download baseline deferred; retain actual file");
   fence(&db)?;let anchors=db.file_anchors()?;
   ensure!(anchors.len()==1&&anchors[0].path==path&&anchors[0].logical_id==admitted.id&&anchors[0].local_id.as_deref()==published.borrow().as_deref()&&db.dir_anchors()?.is_empty()&&db.uploads()?.is_empty()&&db.pendings()?.is_empty(),"selected download baseline or unresolved rows differ");
   ensure!(fences.get()>=7,"selected download mutation fence coverage incomplete");
   Ok(serde_json::json!({"downloaded":1,"fences":fences.get(),"revision":witness.revision(),"selected_baseline":true,"excluded_held":true,"sync_activated":false}))
  }
  #[cfg(test)]
  pub(super) fn fixture_selected_fresh_local_upload(&self)->Result<serde_json::Value>{
   use active_selection_store::{ActiveStore,SelectedPassWitness};
   use crate::managed_active_selection_contract::ActivationConfirmation;
   use cloudsync_engine::managed_scope_gate::DirectoryAdmission;
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"selected upload fixture worker not exact");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"selected upload fixture profile escaped scope");
   let (path,parent)=("Included/local.txt","Included");
   let mut db=IndexDb::open(self)?;
   ensure!(db.file_anchors()?.is_empty()&&db.dir_anchors()?.is_empty()&&db.pendings()?.is_empty()&&db.uploads()?.is_empty(),"selected upload fixture requires fresh empty index");
   let initial=self.sync_catalog()?;let (files,dirs)=scan(self)?;
   // Deliberately narrow first real transfer: no directory creation, prior
   // anchors, local/remote replacement, recovery, remote-side admitted file,
   // or cross-boundary move. Full observed maps are not filtered into Missing.
   ensure!(files.len()==2&&files.get(&key(path)).is_some_and(|p|p==path)&&files.get("excluded/local.txt").is_some_and(|p|p=="Excluded/local.txt")&&dirs.len()==2&&dirs.get("included").is_some_and(|p|p==parent)&&dirs.get("excluded").is_some_and(|p|p=="Excluded"),"selected upload fixture local inventory differs");
   let remote=initial.files();ensure!(remote.len()==1&&remote[0].path=="Excluded/remote.txt"&&initial.directories().len()==2&&initial.file_by_path(path).is_none(),"selected upload fixture remote inventory differs");
   let remote_parent=initial.directories().into_iter().find(|d|d.path==parent).context("selected upload typed parent missing")?.id;
   let local_parent=local_id_for(self,parent,true)?;let local_file=local_id_for(self,path,false)?;
   let page=self.workspace_selection_tree_json("",None,0,128)?;let context:ManagedWorkspaceContext=serde_json::from_value(page["context"].clone())?;
   let raw=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::Only(vec![parent.into()])})?;
   {let mut store=ActiveStore::open(self,&db)?;ensure!(store.latest()?.is_none(),"selected upload fixture history occupied");let receipt=store.review(&raw)?;store.append(&raw,&ActivationConfirmation{expected_revision:0,receipt})?;}
   let witness=SelectedPassWitness::begin(self,&mut db)?.context("selected upload witness missing")?;
   witness.verify_initial(self,&db)?;
   ensure!(witness.revision()==1&&!witness.file(self,&db,"Excluded/local.txt",false)?&&!witness.file(self,&db,"Excluded/remote.txt",false)?,"selected upload exclusion differs");
   // Use an exact one-item plan and actual production upload preparation and
   // baseline operations. Do not broaden this controlled path to other cases.
   ensure!(witness.file(self,&db,path,false)?&&witness.directory(self,&db,parent,false)?==DirectoryAdmission::Admitted,"selected upload scope differs");
   let Seen::File(content)=read_seen(&self.authority,path)else{anyhow::bail!("selected upload source not a regular file")};
   let logical_id=random_id()?;let recipe=self.legacy_write_recipe(path,&logical_id)?;
   let candidate=Upload{path:path.into(),logical_id:logical_id.clone(),proposal:random_id()?,expected:initial.generation(),content:content.clone().into(),local_id:Some(local_file.clone()),recipe:Some(recipe)};
   let committed=std::cell::Cell::new(false);let fences=std::cell::Cell::new(0usize);
   let fence=|index:&IndexDb|->Result<()>{
     ensure!(witness.file(self,index,path,false)?&&witness.directory(self,index,parent,false)?==DirectoryAdmission::Admitted,"selected upload current admission changed");
     let cat=self.sync_catalog()?;ensure!(cat.directories().iter().any(|d|d.path==parent&&d.id==remote_parent)&&local_id_for(self,parent,true)?==local_parent&&local_id_for(self,path,false)?==local_file,"selected upload typed parent/source identity changed");
     if committed.get(){let current=cat.file_by_path(path).context("selected upload committed target missing")?;ensure!(current.path==path&&current.id==logical_id&&current.size==content.size&&current.digest==content.digest,"selected upload committed target changed");}
     else{ensure!(cat.generation()==candidate.expected&&cat.file_by_path(path).is_none(),"selected upload fresh target or generation changed");}
     fences.set(fences.get().checked_add(1).context("selected upload fence count overflow")?);Ok(())
   };
   fence(&db)?;db.save_upload(&candidate)?;
   // A failed scope or unknown publication retains the durable candidate; no
   // generic recovery/retry or excluded work. Fresh fixture only.
   let result={let check=||fence(&db);self.try_upload(&candidate,Some(&check))?};
   ensure!(matches!(result,Some(PutOutcome::Committed{..})),"selected upload publication not committed; retain outbox");
   committed.set(true);fence(&db)?;
   ensure!(self.finish_sync_inner(&mut db,path,Some(&fence),None)?,"selected upload baseline deferred; retain outbox");
   fence(&db)?;db.clear_upload(&candidate)?;witness.verify_current(self,&db)?;
   let anchors=db.file_anchors()?;ensure!(anchors.len()==1&&anchors[0].path==path&&anchors[0].logical_id==logical_id&&anchors[0].local_id.as_deref()==Some(local_file.as_str())&&db.dir_anchors()?.is_empty()&&db.uploads()?.is_empty()&&db.pendings()?.is_empty(),"selected upload baseline or unresolved rows differ");
   ensure!(fences.get()>=7,"selected upload mutation fence coverage incomplete");
   Ok(serde_json::json!({"uploaded":1,"fences":fences.get(),"revision":witness.revision(),"selected_baseline":true,"excluded_held":true,"sync_activated":false}))
  }
  #[cfg(test)]
  pub(super) fn fixture_selected_pass_witness_short_borrows(&self)->Result<serde_json::Value>{
   use active_selection_store::{ActiveStore,SelectedPassWitness};
   use crate::managed_active_selection_contract::ActivationConfirmation;
   use cloudsync_engine::managed_scope_gate::DirectoryAdmission;
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"selected pass fixture worker not exact");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   ensure!(root.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-"))&&self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"selected pass fixture profile escaped scope");
   let mut db=IndexDb::open(self)?;
   ensure!(SelectedPassWitness::begin(self,&mut db)?.is_none()&&db.scope_epoch.is_none(),"default All minted selected epoch");
   let page=self.workspace_selection_tree_json("",None,0,128)?;
   let context:ManagedWorkspaceContext=serde_json::from_value(page["context"].clone())?;
   let raw=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context:context.clone(),selection:cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])})?;
   {let mut store=ActiveStore::open(self,&db)?;let receipt=store.review(&raw)?;store.append(&raw,&ActivationConfirmation{expected_revision:0,receipt})?;}
   let witness=SelectedPassWitness::begin(self,&mut db)?.context("selected pass witness missing")?;
   ensure!(witness.revision()==1&&witness.file(self,&db,"Included/file.txt",false)?&&!witness.file(self,&db,"Excluded/file.txt",false)?&&!witness.file(self,&db,"Included/file.txt",true)?&&witness.directory(self,&db,"Included",false)?==DirectoryAdmission::Admitted&&witness.directory(self,&db,"Excluded",false)?==DirectoryAdmission::Excluded,"selected pass scope mismatch");
   witness.verify_initial(self,&db)?;
   ensure!(SelectedPassWitness::begin(self,&mut db).is_err(),"second selected witness epoch accepted");
   // A short reborrow ends before an existing mutable transaction. Re-save
   // only the admitted, already identical baseline in this owned fixture;
   // never touch the excluded baseline or interpret omitted inventory.
   ensure!(db.uploads()?.is_empty()&&db.pendings()?.is_empty(),"selected pass fixture unresolved rows");
   let anchors=db.file_anchors()?;let anchor=anchors.iter().find(|a|a.path=="Included/file.txt").context("selected pass admitted baseline missing")?;
   let cat=self.sync_catalog()?;let actual=cat.file_by_path(&anchor.path).context("selected pass admitted catalog missing")?;
   let id=anchor.local_id.as_deref().context("selected pass admitted FileID missing")?;let content=Identity{digest:anchor.digest.clone(),size:anchor.size};
   ensure!(actual.id==anchor.logical_id&&actual.digest==anchor.digest&&actual.size==anchor.size&&local_id_for(self,&anchor.path,false)?==id&&witness.file(self,&db,&anchor.path,false)?,"selected pass admitted baseline qualification mismatch");
   db.save(&anchor.path,Some((&anchor.logical_id,&content,id)))?;
   witness.verify_current(self,&db)?;
   // Reopening the same persistent sync.lock path must not make an old
   // detached witness current. Even a new valid selected epoch is distinct.
   drop(db);let mut db=IndexDb::open(self)?;
   ensure!(witness.verify_current(self,&db).is_err(),"selected witness crossed index lock lifetime");
   let current=SelectedPassWitness::begin(self,&mut db)?.context("new selected pass missing")?;
   ensure!(witness.verify_current(self,&db).is_err()&&current.file(self,&db,"Included/file.txt",false)?,"old selected epoch reused");
   let restore=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::All})?;
   {let mut store=ActiveStore::open(self,&db)?;let receipt=store.review(&restore)?;store.append(&restore,&ActivationConfirmation{expected_revision:1,receipt})?;}
   ensure!(current.verify_current(self,&db).is_err()&&current.file(self,&db,"Included/file.txt",false).is_err(),"selected witness accepted changed revision");
   drop(db);let mut db=IndexDb::open(self)?;
   ensure!(SelectedPassWitness::begin(self,&mut db)?.is_none()&&db.scope_epoch.is_none(),"restored All minted selected epoch");
   Ok(serde_json::json!({"short_borrow":true,"excluded_held":true,"reopened_epoch_held":true,"revision_drift_held":true,"legacy_all":true,"sync_activated":false}))
  }
  #[cfg(test)]
  pub(super) fn fixture_active_selection_store_review_and_reopen(&self)->Result<serde_json::Value>{
   use crate::managed_active_selection_contract::{ActivationConfirmation,ACTIVE_PREFIX};
   ensure!(std::thread::current().name()==Some("managed_local_profile::managed_sync_tests::sync_worker"),"active selection fixture worker not exact");
   let root=PathBuf::from(std::env::var_os("CS_OWN_SYNC_ROOT").context("fixture root missing")?).canonicalize()?;
   let temp=std::env::temp_dir().canonicalize()?;
   ensure!(root.parent()==Some(temp.as_path())&&root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-")),"fixture root not owned temp child");
   ensure!(self.state==root.join("state-a")&&self.profile.workspace==root.join("workspace-a")&&self.profile.repository==root.join("repo"),"active selection fixture profile escaped scope");
   // Require existing initialized workspace index; no setup/migration in writer.
   let index_root=self.profile.workspace.join(INDEX_NAME);security::ordinary(&index_root.join("index.sqlite"),false)?;security::ordinary(&index_root.join("sync.lock"),false)?;
   let catalog=self.selection_preview_context()?;
   let old_draft=self.save_selection_draft(0,ManagedSelectionDraft{context:catalog,selection:cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])})?;
   let old_draft_path=self.state.join(".cloudsync-managed-selection-draft-v1-00000000000000000001");
   let old_bytes=fs::read(&old_draft_path)?;let old_id=security::identity(&old_draft_path,false)?;
   let db=IndexDb::open(self)?;
   let mut store=active_selection_store::ActiveStore::open(self,&db)?;
   ensure!(store.latest()?.is_none(),"active fixture history already exists");
   let default_store=active_selection_store::ActiveStore::open(self,&db)?;let legacy=default_store.read_revision_lease()?;
   ensure!(legacy.revision()==0&&legacy.selection()==cloudsync_base::allow_roots::Selection::All&&legacy.file("Excluded/file.txt",false)?&&!legacy.file("Included/file.txt",true)?,"active default observation mismatch");
   let page=self.workspace_selection_tree_json("",None,0,128)?;
   let context:ManagedWorkspaceContext=serde_json::from_value(page["context"].clone())?;
   let draft=ManagedWorkspaceSelectionDraft{context:context.clone(),selection:cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])};
   let raw=serde_json::to_vec(&draft)?;
   let receipt=store.review(&raw)?;
   let confirmation=ActivationConfirmation{expected_revision:0,receipt};
   let first=store.append(&raw,&confirmation)?;
   ensure!(first.revision()==1&&store.latest()?.as_ref()==Some(&first)&&legacy.verify_current().is_err(),"active selection first revision readback or stale lease");
   let selected_store=active_selection_store::ActiveStore::open(self,&db)?;let selected=selected_store.read_revision_lease()?;
   ensure!(selected.revision()==1&&selected.file("Included/file.txt",false)?&&!selected.file("Excluded/file.txt",false)?&&
     selected.directory("Included",false)?==cloudsync_engine::managed_scope_gate::DirectoryAdmission::Admitted,"active selected lease mismatch");
   use active_selection_store::{ScopeBatchItem as Item,ScopeBatchDecision as Decision};
   use cloudsync_engine::managed_scope_gate::DirectoryAdmission;
   let items=[
     Item::File{path:"Included/file.txt",existing_exclusion:false},
     Item::File{path:"Excluded/file.txt",existing_exclusion:false},
     Item::Directory{path:"Included",existing_exclusion:false},
     Item::Directory{path:"Excluded",existing_exclusion:false},
     Item::File{path:"Included/file.txt",existing_exclusion:true},
   ];
   ensure!(selected.classify_batch(&items)?==vec![Decision::File(true),Decision::File(false),Decision::Directory(DirectoryAdmission::Admitted),Decision::Directory(DirectoryAdmission::Excluded),Decision::File(false)],"active batch observation mismatch");
   ensure!(legacy.classify_batch(&items).is_err(),"stale active revision batch accepted");
   let too_many=vec![items[0];4097];ensure!(selected.classify_batch(&too_many).is_err(),"active classification item bound missing");
   let long_path="x".repeat(8192);let too_many_bytes=vec![Item::File{path:&long_path,existing_exclusion:false};129];
   ensure!(selected.classify_batch(&too_many_bytes).is_err(),"active classification byte bound missing");
   let first_path=self.state.join(format!("{ACTIVE_PREFIX}{:020}",1));
   let first_bytes=fs::read(&first_path)?;let first_id=security::identity(&first_path,false)?;
   ensure!(store.append(&raw,&confirmation).is_err(),"stale active selection review accepted");
   ensure!(store.latest()?.as_ref()==Some(&first)&&fs::read(&first_path)?==first_bytes&&security::identity(&first_path,false)?==first_id,"stale active selection overwrote prior record");
   let restore=serde_json::to_vec(&ManagedWorkspaceSelectionDraft{context,selection:cloudsync_base::allow_roots::Selection::All})?;
   let receipt=store.review(&restore)?;
   let mut second=None;
   let stale_batch=selected.fixture_classify_batch_reobserve(&items,||{
      second=Some(store.append(&restore,&ActivationConfirmation{expected_revision:1,receipt})?);
      Ok(())
   });
   ensure!(stale_batch.is_err(),"active classification returned scratch decisions after revision drift");
   let second=second.context("active classification fixture did not publish successor")?;
   ensure!(second.revision()==2&&second.selection()==&cloudsync_base::allow_roots::Selection::All&&selected.verify_current().is_err(),"active selection restore record or stale selected lease");
   drop(selected);drop(selected_store);drop(legacy);drop(default_store);
   drop(store);
   let reopened=active_selection_store::ActiveStore::open(self,&db)?;
   let restored=reopened.read_revision_lease()?;ensure!(restored.revision()==2&&restored.selection()==cloudsync_base::allow_roots::Selection::All&&restored.file("Excluded/file.txt",false)?,"active restored lease mismatch");drop(restored);
   ensure!(reopened.latest()?.as_ref()==Some(&second)&&fs::read(&first_path)?==first_bytes&&security::identity(&first_path,false)?==first_id,"active selection history reopened mismatch");
   ensure!(old_draft.revision==1&&fs::read(&old_draft_path)?==old_bytes&&security::identity(&old_draft_path,false)?==old_id,"active store changed prior draft");
   let second_path=self.state.join(format!("{ACTIVE_PREFIX}{:020}",2));let second_bytes=fs::read(&second_path)?;let second_id=security::identity(&second_path,false)?;
   drop(reopened);drop(db);
   // Deliberately stage one existing synthetic outbox operation, then
   // demonstrate that candidate publication does not resolve it or advance.
   self.fixture_stage_new_upload_before_candidate("Excluded/file.txt")?;
   let db=IndexDb::open(self)?;let prior_row=db.db.query_row("SELECT body,status FROM upload_outbox WHERE k='excluded/file.txt'",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
   let mut store=active_selection_store::ActiveStore::open(self,&db)?;let receipt=store.review(&raw)?;
   ensure!(store.append(&raw,&ActivationConfirmation{expected_revision:2,receipt}).err().is_some_and(|e|e.to_string()=="managed active selection unresolved operations; review later"),"active store unresolved publication not held");
   let current_row=db.db.query_row("SELECT body,status FROM upload_outbox WHERE k='excluded/file.txt'",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
   ensure!(current_row==prior_row&&store.latest()?.as_ref()==Some(&second)&&fs::read(&second_path)?==second_bytes&&security::identity(&second_path,false)?==second_id,"active store unresolved row or prior revision changed");
   Ok(serde_json::json!({"candidate_records":2,"reopened":true,"stale_review_held":true,"old_draft_preserved":true,"unresolved_held":true,"revision_lease_verified":true,"sync_activated":false}))
  }

  pub fn fixture_stage_new_upload_before_candidate(&self,path:&str)->Result<()>{
   let db=IndexDb::open(self)?;ensure!(db.uploads()?.is_empty(),"fixture requires empty outbox");let cat=self.sync_catalog()?;
   let Seen::File(content)=read_seen(&self.authority,path)else{anyhow::bail!("fixture source missing")};
   let logical_id=cat.file_by_path(path).map(|f|f.id).map_or_else(random_id,Ok)?;
   let recipe=self.legacy_write_recipe(path,&logical_id)?;
   let r=Upload{path:path.to_owned(),logical_id,proposal:random_id()?,expected:cat.generation(),content:content.into(),local_id:Some(local_id_for(self,path,false)?),recipe:Some(recipe)};
   db.save_upload(&r)
  }
  pub fn fixture_hold_new_upload_observation(&self,path:&str,mode:&str)->Result<serde_json::Value>{
   let mut db=IndexDb::open(self)?;let uploads=db.uploads()?;ensure!(uploads.len()==1,"fixture requires one durable upload");
   let (r,status)=uploads.into_iter().next().unwrap();ensure!(r.path==path&&status=="pending"&&r.recipe.is_some(),"fixture pending recipe mismatch");
   let generation=self.sync_catalog()?.generation();ensure!(generation==r.expected,"fixture catalog changed");
   let row=|db:&IndexDb|->Result<(String,String)>{Ok(db.db.query_row("SELECT body,status FROM upload_outbox WHERE k=?1",[key(path)],|row|Ok((row.get(0)?,row.get(1)?)))?)};
   let before=row(&db)?;
   ensure!(FIXTURE_UPLOAD_OBSERVATION.with(|slot|slot.borrow().is_none())&&FIXTURE_UPLOAD_IDENTITY_ERROR.with(|slot|slot.borrow().is_none()),"fixture already armed");
   let expected_error=match mode{
    "unknown"=>{FIXTURE_UPLOAD_OBSERVATION.with(|slot|{slot.replace(Some((path.to_owned(),Seen::Unknown)));});"pending upload source observation unavailable"},
    "excluded"=>{FIXTURE_UPLOAD_OBSERVATION.with(|slot|{slot.replace(Some((path.to_owned(),Seen::Excluded)));});"pending upload source excluded"},
    "identity"=>{FIXTURE_UPLOAD_IDENTITY_ERROR.with(|slot|{slot.replace(Some(path.to_owned()));});"fixture pending source identity unavailable"},
    _=>anyhow::bail!("invalid fixture mode"),
   };
   let mut report=SyncReport::default();let err=self.process_upload(&mut db,&r,&mut report).err().context("fixture must hold")?;
   ensure!(FIXTURE_UPLOAD_OBSERVATION.with(|slot|slot.borrow().is_none())&&FIXTURE_UPLOAD_IDENTITY_ERROR.with(|slot|slot.borrow().is_none()),"fixture observation was not consumed");
   ensure!(format!("{err:#}").contains(expected_error),"fixture did not reach the injected observation");
   ensure!(row(&db)?==before&&db.uploads()?.len()==1&&self.sync_catalog()?.generation()==generation&&report.uploaded==0,"held upload changed durable state");
   Ok(serde_json::json!({"held":true,"mode":mode,"generation":generation,"body_digest":blake3::hash(before.0.as_bytes()).to_hex().to_string(),"status":before.1}))
  }
  pub fn fixture_interrupt_upload_after_candidate(&self,path:&str)->Result<()>{
   let db=IndexDb::open(self)?;let cat=self.sync_catalog()?;let Seen::File(content)=read_seen(&self.authority,path)else{anyhow::bail!("fixture source missing")};
   let logical_id=cat.file_by_path(path).map(|f|f.id).map_or_else(random_id,Ok)?;let recipe=self.legacy_write_recipe(path,&logical_id)?;let r=Upload{path:path.to_owned(),logical_id,proposal:random_id()?,expected:cat.generation(),content:content.into(),local_id:Some(local_id_for(self,path,false)?),recipe:Some(recipe.clone())};db.save_upload(&r)?;
   let p=&self.profile;let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;let source=workspace_target(&self.authority,path,false)?;let stage=stage_dir(&self.state)?;
   let expected=ExpectedLogical{len:r.content.size,blake3:*blake3::Hash::from_hex(&r.content.digest)?.as_bytes()};
   let prepared=streaming_object::prepare_stream_from_stable_source(p.public.binding.clone(),path,cloudsync_base::upload_source::StableUploadSource::open(&source)?,expected,recipe.requested,recipe.naming,recipe.content_crypt,self.keys.write_content(&p.public),recipe.key_version,recipe.policy_revision,limits(),stage.path(),recipe.compression_level)?;
   object.fixture_candidate_only(&r.logical_id,path,&r.proposal,&prepared,self.keys.write_content(&p.public),&self.keys.manifest,limits(),stage.path())
  }
 }
#[cfg(test)]
mod durable_recipe_legacy_json_tests{
 use super::*;
 #[test]
 fn old_pending_body_roundtrips_without_inventing_recipe(){
  let old=format!(r#"{{"path":"docs/old.txt","logical_id":"{}","proposal":"{}","expected":1,"content":{{"digest":"{}","size":3}}}}"#,"a".repeat(64),"b".repeat(64),"c".repeat(64));
  let upload:Upload=serde_json::from_str(&old).unwrap();
  assert!(upload.recipe.is_none());
  validate_upload(&upload).unwrap();
  assert_eq!(serde_json::to_string(&upload).unwrap(),old);
 }
 #[test]
 fn pending_source_observation_error_is_not_cancellation(){
  let mut r=Upload{path:"docs/a.txt".into(),logical_id:"a".repeat(64),proposal:"b".repeat(64),expected:1,content:Snapshot{digest:"c".repeat(64),size:3},local_id:Some("12345678:123456789abcdef0".into()),recipe:None};
  assert!(pending_source_matches(&r,Seen::Unknown,||panic!("unknown must not ask identity")).is_err());
  assert!(pending_source_matches(&r,Seen::Excluded,||panic!("excluded must not ask identity")).is_err());
  assert!(pending_source_matches(&r,Seen::File(r.content.identity()),||Err(anyhow::anyhow!("temporary fixture observation error"))).is_err());
  assert!(pending_source_matches(&r,Seen::File(r.content.identity()),||Ok(r.local_id.clone().unwrap())).unwrap());
  assert!(!pending_source_matches(&r,Seen::Missing,||panic!("missing must not ask identity")).unwrap());
  assert!(!pending_source_matches(&r,Seen::File(Identity{size:4,digest:"d".repeat(64)}),||panic!("changed content must not ask identity")).unwrap());
  assert!(!pending_source_matches(&r,Seen::File(r.content.identity()),||Ok("12345678:123456789abcdef1".into())).unwrap());
  r.local_id=None;
  assert!(pending_source_matches(&r,Seen::File(r.content.identity()),||panic!("no saved identity")).unwrap());
 }
}

#[cfg(test)]
mod durable_journal_bound_tests{
 use super::*;
 fn db()->Connection{
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE pending(k TEXT PRIMARY KEY,body TEXT NOT NULL); CREATE TABLE upload_outbox(k TEXT PRIMARY KEY,body TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','conflict')));").unwrap();db
 }
 fn pending(path:&str)->Pending{Pending{op:"a".repeat(64),path:path.into(),before:Snapshot{digest:"b".repeat(64),size:1},after:Snapshot{digest:"c".repeat(64),size:2},remote_id:"d".repeat(64),acl:None}}
 fn upload(path:&str)->Upload{Upload{path:path.into(),logical_id:"a".repeat(64),proposal:"b".repeat(64),expected:1,content:Snapshot{digest:"c".repeat(64),size:3},local_id:None,recipe:None}}
 #[test]
 fn journal_reads_reject_wrong_row_key_and_oversized_text_without_mutation(){
  let db=db();let p=pending("docs/A.txt");let u=upload("docs/B.txt");
  let pb=serde_json::to_string(&p).unwrap();let ub=serde_json::to_string(&u).unwrap();
  db.execute("INSERT INTO pending VALUES(?1,?2)",params![key(&p.path),&pb]).unwrap();
  db.execute("INSERT INTO upload_outbox VALUES(?1,?2,'pending')",params![key(&u.path),&ub]).unwrap();
  let before=db.total_changes();assert_eq!(serde_json::to_string(&read_pending_rows(&db).unwrap()[0]).unwrap(),pb);
  let got=read_upload_rows(&db).unwrap();assert_eq!(got[0].1,"pending");assert!(got[0].0.recipe.is_none());assert_eq!(serde_json::to_string(&got[0].0).unwrap(),ub);assert_eq!(db.total_changes(),before);
  db.execute("UPDATE pending SET k='wrong-key'",[]).unwrap();db.execute("UPDATE upload_outbox SET k='wrong-key'",[]).unwrap();
  let before=db.total_changes();assert!(format!("{:#}",read_pending_rows(&db).unwrap_err()).contains("pending row key mismatch"));assert!(format!("{:#}",read_upload_rows(&db).unwrap_err()).contains("upload row key mismatch"));assert_eq!(db.total_changes(),before);
  db.execute("UPDATE pending SET body=CAST(zeroblob(16385) AS TEXT)",[]).unwrap();db.execute("UPDATE upload_outbox SET body=CAST(zeroblob(16385) AS TEXT)",[]).unwrap();
  let before=db.total_changes();assert!(read_pending_rows(&db).is_err());assert!(read_upload_rows(&db).is_err());assert_eq!(db.total_changes(),before);
  for table in ["pending","upload_outbox"]{let size:i64=db.query_row(&format!("SELECT length(CAST(body AS BLOB)) FROM {table}"),[],|r|r.get(0)).unwrap();assert_eq!(size,16385);}

  // SQLite's dynamic type system can retain BLOB in a TEXT-affinity column.
  // The bytes may be valid UTF-8 JSON, but are still not an accepted TEXT row.
  db.execute("UPDATE pending SET k=?1,body=CAST(?2 AS BLOB)",params![key(&p.path),&pb]).unwrap();
  db.execute("UPDATE upload_outbox SET k=?1,body=CAST(?2 AS BLOB)",params![key(&u.path),&ub]).unwrap();
  let before=db.total_changes();assert!(read_pending_rows(&db).is_err());assert!(read_upload_rows(&db).is_err());assert_eq!(db.total_changes(),before);
  for table in ["pending","upload_outbox"]{let kind:String=db.query_row(&format!("SELECT typeof(body) FROM {table}"),[],|r|r.get(0)).unwrap();assert_eq!(kind,"blob");}
  db.execute("UPDATE pending SET k=CAST(?1 AS BLOB),body=?2",params![key(&p.path),&pb]).unwrap();
  db.execute("UPDATE upload_outbox SET k=CAST(?1 AS BLOB),body=?2",params![key(&u.path),&ub]).unwrap();
  let before=db.total_changes();assert!(read_pending_rows(&db).is_err());assert!(read_upload_rows(&db).is_err());assert_eq!(db.total_changes(),before);
  for table in ["pending","upload_outbox"]{let kind:String=db.query_row(&format!("SELECT typeof(k) FROM {table}"),[],|r|r.get(0)).unwrap();assert_eq!(kind,"blob");}

  // Separate synthetic permissive table exercises malformed status readback.
  // No production schema or CHECK policy is changed.
  let corrupt=Connection::open_in_memory().unwrap();
  corrupt.execute_batch("CREATE TABLE upload_outbox(k TEXT PRIMARY KEY,body TEXT NOT NULL,status TEXT NOT NULL);").unwrap();
  corrupt.execute("INSERT INTO upload_outbox VALUES(?1,?2,'pending')",params![key(&u.path),&ub]).unwrap();
  assert_eq!(read_upload_rows(&corrupt).unwrap().len(),1);
  for status in ["other".to_owned(),"x".repeat(16385)]{
   corrupt.execute("UPDATE upload_outbox SET status=?1",[&status]).unwrap();
   let before=corrupt.total_changes();assert!(read_upload_rows(&corrupt).is_err());assert_eq!(corrupt.total_changes(),before);
   let retained:String=corrupt.query_row("SELECT status FROM upload_outbox",[],|r|r.get(0)).unwrap();assert_eq!(retained,status);
  }
  corrupt.execute("UPDATE upload_outbox SET status=CAST('pending' AS BLOB)",[]).unwrap();
  let before=corrupt.total_changes();assert!(read_upload_rows(&corrupt).is_err());assert_eq!(corrupt.total_changes(),before);
  assert_eq!(corrupt.query_row("SELECT typeof(status) FROM upload_outbox",[],|r|r.get::<_,String>(0)).unwrap(),"blob");
 }
 #[test]
 fn journal_count_bound_keeps_8192_and_rejects_8193_without_mutation(){
  let mut db=db();let tx=db.transaction().unwrap();
  {
   let mut uq=tx.prepare("INSERT INTO upload_outbox VALUES(?1,?2,'conflict')").unwrap();
   let mut pq=tx.prepare("INSERT INTO pending VALUES(?1,?2)").unwrap();
   for i in 0..ENTRY_LIMIT{let path=format!("docs/{i:05}.txt");uq.execute(params![key(&path),serde_json::to_string(&upload(&path)).unwrap()]).unwrap();pq.execute(params![key(&path),serde_json::to_string(&pending(&path)).unwrap()]).unwrap();}
  }
  tx.commit().unwrap();let before=db.total_changes();assert_eq!(read_upload_rows(&db).unwrap().len(),ENTRY_LIMIT);assert_eq!(read_pending_rows(&db).unwrap().len(),ENTRY_LIMIT);assert_eq!(db.total_changes(),before);
  let path="docs/extra.txt";db.execute("INSERT INTO upload_outbox VALUES(?1,?2,'pending')",params![key(path),serde_json::to_string(&upload(path)).unwrap()]).unwrap();db.execute("INSERT INTO pending VALUES(?1,?2)",params![key(path),serde_json::to_string(&pending(path)).unwrap()]).unwrap();let before=db.total_changes();
  assert!(format!("{:#}",read_upload_rows(&db).unwrap_err()).contains("upload count bound"));assert!(format!("{:#}",read_pending_rows(&db).unwrap_err()).contains("pending count bound"));assert_eq!(db.total_changes(),before);
  for table in ["pending","upload_outbox"]{assert_eq!(db.query_row(&format!("SELECT COUNT(*) FROM {table}"),[],|r|r.get::<_,usize>(0)).unwrap(),ENTRY_LIMIT+1);}
 }
}

// Pure mock of the acknowledgement eligibility check, not a claim about
// Win32 sharing, rename, ACL mutation or real repository recovery.
#[cfg(test)]
mod held_ack_identity_model_tests{
 use super::*;
 #[test]
 fn byte_identical_different_generation_is_not_eligible_for_ack()->Result<()>{
  let prior="12345678:0000000000000001";let replacement="12345678:0000000000000002";
  let acl="same synthetic acl";let content=b"same synthetic content";
  let mut ledger=Connection::open_in_memory()?;
  ledger.execute_batch("CREATE TABLE pending(k INTEGER PRIMARY KEY);CREATE TABLE baseline(id TEXT);INSERT INTO pending VALUES(1);")?;
  let attempt=|ledger:&mut Connection,actual_id:&str,actual_acl:&str,actual_bytes:&[u8]|->Result<()>{
   ensure!(actual_bytes==content,"content differs");
   require_ack_identity(prior,acl,actual_id,actual_acl)?;
   let t=ledger.transaction()?;t.execute("INSERT INTO baseline VALUES(?1)",[prior])?;
   ensure!(t.execute("DELETE FROM pending WHERE k=1",[])?==1,"missing pending");t.commit()?;Ok(())
  };
  ensure!(attempt(&mut ledger,replacement,acl,content).is_err(),"same-byte replacement acknowledged");
  ensure!(attempt(&mut ledger,prior,"wrong acl",content).is_err(),"wrong ACL acknowledged");
  ensure!(ledger.query_row("SELECT COUNT(*) FROM pending",[],|r|r.get::<_,i64>(0))?==1,"mock pending retired");
  ensure!(ledger.query_row("SELECT COUNT(*) FROM baseline",[],|r|r.get::<_,i64>(0))?==0,"mock baseline changed");
  attempt(&mut ledger,prior,acl,content)?;
  ensure!(ledger.query_row("SELECT COUNT(*) FROM pending",[],|r|r.get::<_,i64>(0))?==0,"mock exact pending not retired");
  ensure!(ledger.query_row("SELECT id FROM baseline",[],|r|r.get::<_,String>(0))?==prior,"mock exact receipt differs");
  Ok(())
 }
}
