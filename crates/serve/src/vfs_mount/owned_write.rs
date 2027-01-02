//! Scope-bound mounted write actor (fresh create + raw O_TRUNC replacement).
//! Go stores only the opaque session ID, never a source pathname or a complete
//! file. Only an actual standalone processor owner can construct the production
//! actor. All body bytes go directly into the single native receiving inode.
use super::*;
use cloudsync_engine::{
 local_ingress::{OwnedMountedReplacementSession,RandomLocalIngress},
 local_ingress_journal::{MountedRecipeVersion,MountedSessionMode,MountedSourceStatus,RawJournal},
 processor_family_gate::StandaloneLocalProcessorOwner,
};
use std::sync::Mutex as SyncMutex;

const MAX_PART:usize=4*1024*1024;
const MAX_SESSIONS:usize=256;
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Deserialize)]
#[serde(rename_all="snake_case")]
enum BeginMode{
 #[default]
 Fresh,
 TruncateExistingRaw,
}
impl BeginMode{
 fn matches_session(self,mode:MountedSessionMode)->bool{
  matches!((self,mode),(Self::Fresh,MountedSessionMode::Fresh)|(Self::TruncateExistingRaw,MountedSessionMode::TruncateExistingRaw))
 }
}
#[derive(Clone)]
struct Target{logical:String,stored:String,recipe:String,version:MountedRecipeVersion}
impl Target{
 fn matches(&self,other:&Self)->bool{self.logical==other.logical&&self.stored==other.stored&&self.recipe==other.recipe&&self.version==other.version}
}
enum ActiveSession{
 Fresh(RandomLocalIngress),
 RawReplace(OwnedMountedReplacementSession),
}
impl ActiveSession{
 fn len(&self)->Result<u64>{match self{Self::Fresh(s)=>s.len(),Self::RawReplace(s)=>s.len()}}
 fn write_at(&mut self,offset:u64,bytes:&[u8])->Result<()>{match self{Self::Fresh(s)=>s.write_at(offset,bytes),Self::RawReplace(s)=>s.write_at(offset,bytes)}}
 fn read_at(&self,offset:u64,out:&mut [u8])->Result<usize>{match self{Self::Fresh(s)=>s.read_at(offset,out),Self::RawReplace(s)=>s.read_at(offset,out)}}
 fn truncate(&mut self,len:u64)->Result<()>{match self{Self::Fresh(s)=>s.truncate(len),Self::RawReplace(s)=>s.truncate(len)}}
 fn sync(&self)->Result<()>{match self{Self::Fresh(s)=>s.sync(),Self::RawReplace(s)=>s.sync()}}
}
struct Slot{target:Target,source:SyncMutex<Option<ActiveSession>>}
pub(super) struct OwnedWrites{
 owner:Arc<StandaloneLocalProcessorOwner>,
 config:Arc<Config>,
 journal:Arc<RawJournal>,
 slots:SyncMutex<HashMap<String,Arc<Slot>>>,
}
impl OwnedWrites{
 pub(super) fn open(owner:Arc<StandaloneLocalProcessorOwner>,config:Config)->Result<Arc<Self>>{
  let journal=RawJournal::open(owner.state(),owner.root(),owner.prefix(),&owner.ingress_scope()?)?;
  Ok(Arc::new(Self{owner,config:Arc::new(config),journal,slots:SyncMutex::new(HashMap::new())}))
 }
 pub(super) fn journal(&self)->Arc<RawJournal>{self.journal.clone()}
 pub(super) fn owns_active_replacement_candidate(&self,path:&Path)->Result<bool>{
  OwnedMountedReplacementSession::recognize_active_candidate(&self.owner,&self.config,path)
 }
 fn get(&self,id:&str)->Result<Arc<Slot>,ApiError>{
  self.slots.lock().unwrap_or_else(|e|e.into_inner()).get(id).cloned().ok_or_else(||hold("mounted write handle unavailable; explicit same-owner resume required"))
 }
 fn insert(&self,id:String,target:Target,source:ActiveSession)->Result<Arc<Slot>,ApiError>{
  let mut slots=self.slots.lock().unwrap_or_else(|e|e.into_inner());
  if slots.len()>=MAX_SESSIONS||slots.contains_key(&id){return Err(hold("mounted write session capacity/ownership changed"))}
  let slot=Arc::new(Slot{target,source:SyncMutex::new(Some(source))});slots.insert(id,slot.clone());Ok(slot)
 }
 fn remove(&self,id:&str,slot:&Arc<Slot>){
  let mut slots=self.slots.lock().unwrap_or_else(|e|e.into_inner());
  if slots.get(id).is_some_and(|current|Arc::ptr_eq(current,slot)){slots.remove(id);}
 }
 fn mapping(&self,core:&BridgeCore,raw:&str)->Result<(String,String),ApiError>{
  let logical=validate_rel(raw)?;
  if logical.is_empty(){return Err(ApiError::new(StatusCode::BAD_REQUEST,"mounted file path required"))}
  let stored=core.full(&core.map_stored_rel(&logical)?)?;
  Ok((logical,stored))
 }
 fn target(&self,core:&BridgeCore,logical:String,stored:String,version:MountedRecipeVersion)->Result<Target,ApiError>{
  let recipe=match version{
   MountedRecipeVersion::KeyedV2=>cloudsync_base::storage_transforms::WorkspaceTransforms::mounted_source_recipe_v2(core.transforms.as_deref(),&logical,&stored).map_err(ApiError::internal)?,
   MountedRecipeVersion::LegacyV1=>{
    let transform=match core.transforms.as_ref(){Some(tx)=>tx.held_source_recipe_stamp_legacy_v1(&logical).map_err(ApiError::internal)?,None=>"plain-no-policy-v1".into()};
    blake3::hash(&serde_json::to_vec(&("owned-vfs-session-v1",&logical,&stored,transform)).map_err(|e|ApiError::internal(e.into()))?).to_hex().to_string()
   }
  };
  Ok(Target{logical,stored,recipe,version})
 }
 fn existing_target(&self,core:&BridgeCore,logical:String,stored:String,id:&str)->Result<Target,ApiError>{
  // Only exact existing owned receipt can choose v1. No trial legacy
  // fallback, no digest/schema conversion, no caller supplied version.
  let (version,expected)=self.journal.mounted_recipe_binding(&stored,id,&logical).map_err(ApiError::internal)?;
  let target=self.target(core,logical,stored,version)?;
  if target.recipe!=expected{return Err(hold("mounted existing recipe changed; exact retained source held"))}
  Ok(target)
 }
 fn resolve_existing_target(&self,core:&BridgeCore,raw:&str,id:&str)->Result<Target,ApiError>{
  let(logical,stored)=self.mapping(core,raw)?;self.existing_target(core,logical,stored,id)
 }
 fn ensure_absent(&self,core:&BridgeCore,target:&Target)->Result<(),ApiError>{
  let mapped=core.full(&core.map_stored_rel(&target.logical)?)?;
  if mapped!=target.stored{return Err(hold("mounted target mapping changed"))}
  let (_,alias)=core.resolve_stored_full_for_read(&target.logical)?;
  core.with_store(|store|{
   let Store::Local(root)=store else{return Err(hold("mounted physical storage changed"))};
   if root!=self.owner.root(){return Err(hold("mounted physical owner root changed"))}
   for p in [&alias,&target.stored]{
    if store.stat_dir_or_file(p).map_err(ApiError::internal)?.is_some(){return Err(ApiError::new(StatusCode::CONFLICT,"mounted create target already exists"))}
   }Ok(())
  })
 }
 fn session_status(&self,stored:&str,id:&str,mode:MountedSessionMode)->Result<MountedSourceStatus,ApiError>{
  match mode{
   MountedSessionMode::Fresh=>self.journal.mounted_source_status(stored,id).map_err(ApiError::internal),
   MountedSessionMode::TruncateExistingRaw=>self.journal.mounted_raw_replacement_status(stored,id).map_err(ApiError::internal),
  }
 }
 fn existing(&self,core:&BridgeCore,target:Target,id:String,mode:MountedSessionMode)->Result<SessionReply,ApiError>{
  if let Ok(slot)=self.get(&id){
   if !slot.target.matches(&target){return Err(hold("mounted session target changed"))}
   let source=slot.source.lock().unwrap_or_else(|e|e.into_inner());
   if let Some(source)=source.as_ref(){return Ok(SessionReply::open(id,source.len().map_err(ApiError::internal)?))}
  }
  match self.session_status(&target.stored,&id,mode)?{
   MountedSourceStatus::Writable=>{
    let (session,len)=match mode{
     MountedSessionMode::Fresh=>{
      self.ensure_absent(core,&target)?;
      let source=RandomLocalIngress::resume(self.owner.root(),&target.stored,self.journal.clone(),&id).map_err(ApiError::internal)?;
      let len=source.len().map_err(ApiError::internal)?;
      (ActiveSession::Fresh(source),len)
     }
     MountedSessionMode::TruncateExistingRaw=>{
      if core.transforms.is_some(){return Err(hold("owned raw replacement unavailable with active transforms"))}
      let session=OwnedMountedReplacementSession::resume(&self.owner,&self.config,self.journal.clone(),&target.logical,&target.stored,&target.recipe,&id).map_err(map_replace_err)?;
      let len=session.len().map_err(ApiError::internal)?;
      (ActiveSession::RawReplace(session),len)
     }
    };
    self.insert(id.clone(),target,session)?;
    Ok(SessionReply::open(id,len))
   }
   MountedSourceStatus::SealedRetry{logical_len}|MountedSourceStatus::ProjectionPending{logical_len}=>Ok(SessionReply{session:id,size:logical_len,state:"sealed"}),
   MountedSourceStatus::Committed{logical_len}=>Ok(SessionReply{session:id,size:logical_len,state:"committed"}),
   MountedSourceStatus::Hold=>Err(hold("mounted publication or ownership unknown; retained, no replay")),
  }
 }
 fn begin(&self,core:&BridgeCore,req:BeginReq)->Result<SessionReply,ApiError>{
  let(logical,stored)=self.mapping(core,&req.path)?;
  if let Some(op)=self.journal.pending_mounted_op(&stored).map_err(ApiError::internal)?{
   let mode=self.journal.mounted_session_mode(&stored,&op).map_err(ApiError::internal)?;
   if !req.mode.matches_session(mode){return Err(hold("mounted pending session mode differs; retained"))}
   let target=self.existing_target(core,logical,stored,&op)?;return self.existing(core,target,op,mode)
  }
  let target=self.target(core,logical,stored,MountedRecipeVersion::KeyedV2)?;
  match req.mode{
   BeginMode::Fresh=>{
    self.ensure_absent(core,&target)?;
    let source=RandomLocalIngress::begin(self.owner.root(),&target.stored,self.journal.clone()).map_err(ApiError::internal)?;
    let id=source.session_id().to_owned();
    // No application write is acknowledged before this exact durable mapping.
    self.journal.bind_mounted_recipe_versioned(&target.stored,&id,&target.logical,&target.recipe,target.version).map_err(ApiError::internal)?;
    self.insert(id.clone(),target,ActiveSession::Fresh(source))?;Ok(SessionReply::open(id,0))
   }
   BeginMode::TruncateExistingRaw=>{
    if core.transforms.is_some(){return Err(hold("owned raw replacement unavailable with active transforms"))}
    let (_,alias)=core.resolve_stored_full_for_read(&target.logical)?;
    if alias!=target.stored{return Err(hold("mounted raw replacement alias differs from canonical stored path"))}
    let session=OwnedMountedReplacementSession::begin(&self.owner,&self.config,self.journal.clone(),
     &target.logical,&target.stored,&target.recipe,core.transforms.as_deref()).map_err(map_replace_err)?;
    let id=session.session_id().to_owned();
    self.insert(id.clone(),target,ActiveSession::RawReplace(session))?;
    Ok(SessionReply::open(id,0))
   }
  }
 }
 fn publish(&self,core:&BridgeCore,target:&Target,source:cloudsync_engine::local_ingress::LocalIngress)->Result<(),ApiError>{
  self.ensure_absent(core,target)?;
  if let Some(tx)=core.transforms.as_ref(){
   if tx.active_for_path(&target.logical).map_err(ApiError::internal)?{
    let mut error=None;
    let result=source.publish_transformed_new(self.owner.root(),&target.stored,&target.logical,tx,||{
     self.ensure_absent(core,target).map_err(|e|{error=Some(e);anyhow!("mounted transform final qualification changed")})
    });
    result.map_err(|e|error.unwrap_or_else(||ApiError::internal(e)))?;return Ok(())
   }
  }
  source.publish_new(self.owner.root(),&target.stored).map_err(ApiError::internal)?;Ok(())
 }
 fn commit(&self,core:&BridgeCore,req:CommitReq)->Result<SessionReply,ApiError>{
  let target=self.resolve_existing_target(core,&req.path,&req.session)?;
  let mode=self.journal.mounted_session_mode(&target.stored,&req.session).map_err(ApiError::internal)?;
  if let Ok(slot)=self.get(&req.session){
   if !slot.target.matches(&target){return Err(hold("mounted commit target changed"))}
   let mut source=slot.source.lock().unwrap_or_else(|e|e.into_inner());
   if let Some(active)=source.as_ref(){
    if active.len().map_err(ApiError::internal)?!=req.size{return Err(hold("mounted commit logical extent differs"))}
    // Keep the slot serialized across the sole dispatch. On error, native
    // source remains durable; no automatic fallback or ambiguous replay.
    let active=source.take().context("mounted source vanished").map_err(ApiError::internal)?;
    let result=match active{
     ActiveSession::Fresh(fresh)=>fresh.seal(req.size).map_err(ApiError::internal).and_then(|sealed|self.publish(core,&target,sealed)),
     ActiveSession::RawReplace(raw)=>raw.commit(&self.owner,&self.config,req.size).map(|_|()).map_err(map_replace_err),
    };
    drop(source);self.remove(&req.session,&slot);result?;
    return Ok(SessionReply{session:req.session,size:req.size,state:"committed"})
   }
  }
  match self.session_status(&target.stored,&req.session,mode)?{
   MountedSourceStatus::Committed{logical_len} if logical_len==req.size=>Ok(SessionReply{session:req.session,size:req.size,state:"committed"}),
   MountedSourceStatus::SealedRetry{logical_len} if logical_len==req.size=>{
    match mode{
     MountedSessionMode::Fresh=>{
      self.ensure_absent(core,&target)?;
      let source=RandomLocalIngress::resume_sealed(self.owner.root(),&target.stored,self.journal.clone(),&req.session,req.size).map_err(ApiError::internal)?;
      self.publish(core,&target,source)?;
     }
     MountedSessionMode::TruncateExistingRaw=>{
      OwnedMountedReplacementSession::commit_sealed(&self.owner,&self.config,self.journal.clone(),
       &target.logical,&target.stored,&target.recipe,&req.session,req.size).map_err(map_replace_err)?;
     }
    }
    Ok(SessionReply{session:req.session,size:req.size,state:"committed"})
   }
   MountedSourceStatus::ProjectionPending{logical_len} if logical_len==req.size&&mode==MountedSessionMode::TruncateExistingRaw=>{
    OwnedMountedReplacementSession::complete_projection(&self.owner,&self.config,self.journal.clone(),
     &target.logical,&target.stored,&target.recipe,&req.session,req.size).map_err(map_replace_err)?;
    Ok(SessionReply{session:req.session,size:req.size,state:"committed"})
   }
   _=>Err(hold("mounted commit outcome unknown or exact extent changed; retained")),
  }
 }
}
fn map_replace_err(err:anyhow::Error)->ApiError{
 if cloudsync_transfer_io::source::is_deferred(err.as_ref()){
  return ApiError::new(StatusCode::SERVICE_UNAVAILABLE,format!("{err:#}"))
 }
 ApiError::new(StatusCode::SERVICE_UNAVAILABLE,format!("{err:#}"))
}
fn hold(msg:&str)->ApiError{ApiError::new(StatusCode::SERVICE_UNAVAILABLE,msg)}
fn owned<'a>(headers:&HeaderMap,core:&'a BridgeCore)->Result<&'a OwnedWrites,ApiError>{
 check_auth(headers,core)?;core.ensure_writable()?;
 core.owned_writes.as_deref().ok_or_else(||hold("qualified standalone mounted write owner unavailable"))
}
#[derive(serde::Serialize)]
struct SessionReply{session:String,size:u64,state:&'static str}
impl SessionReply{fn open(session:String,size:u64)->Self{Self{session,size,state:"open"}}}
#[derive(Deserialize)]
struct BeginReq{path:String,#[serde(default)] mode:BeginMode}
#[derive(Deserialize)]
struct IdReq{session:String}
#[derive(Deserialize)]
struct RangeReq{session:String,offset:u64,size:usize}
#[derive(Deserialize)]
struct TruncateReq{session:String,size:u64}
#[derive(Deserialize)]
struct CommitReq{session:String,path:String,size:u64}
#[derive(Deserialize)]
struct ResumeReq{session:String,path:String}
async fn capability(State(core):State<AppState>,headers:HeaderMap)->Result<Json<Value>,ApiError>{
 owned(&headers,&core)?;
 if core.transforms.is_none(){
  Ok(Json(json!({"version":2,"fresh_create":true,"fresh_create_only":false,"existing_raw_truncate":true,"max_part":MAX_PART})))
 }else{
  Ok(Json(json!({"version":1,"fresh_create":true,"fresh_create_only":true,"existing_raw_truncate":false,"max_part":MAX_PART})))
 }
}
async fn begin(State(core):State<AppState>,headers:HeaderMap,Json(req):Json<BeginReq>)->Result<Json<SessionReply>,ApiError>{
 owned(&headers,&core)?;
 run_store(core,move|core|core.owned_writes.as_ref().unwrap().begin(core,req).map(Json)).await
}
async fn resume(State(core):State<AppState>,headers:HeaderMap,Json(req):Json<ResumeReq>)->Result<Json<SessionReply>,ApiError>{
 owned(&headers,&core)?;
 run_store(core,move|core|{
  let owner=core.owned_writes.as_ref().unwrap();let target=owner.resolve_existing_target(core,&req.path,&req.session)?;
  let mode=owner.journal.mounted_session_mode(&target.stored,&req.session).map_err(ApiError::internal)?;
  owner.existing(core,target,req.session,mode).map(Json)
 }).await
}
async fn pending(State(core):State<AppState>,headers:HeaderMap)->Result<Json<Value>,ApiError>{
 owned(&headers,&core)?;
 run_store(core,move|core|{
  let owner=core.owned_writes.as_ref().unwrap();
  let rows=owner.journal.mounted_pending_names(MAX_SESSIONS).map_err(ApiError::internal)?;
  let mut out=Vec::new();
  for(id,stored,logical)in rows{
   let Some(logical)=logical else{return Err(hold("retained mounted source lacks exact logical recipe"))};
   let target=owner.resolve_existing_target(core,&logical,&id)?;
   if target.stored!=stored{return Err(hold("retained mounted mapping changed"))}
   let mode=owner.journal.mounted_session_mode(&stored,&id).map_err(ApiError::internal)?;
   let status=owner.session_status(&stored,&id,mode)?;
   out.push(json!({"session":id,"path":logical,"state":match status{
    MountedSourceStatus::Writable=>"open",
    MountedSourceStatus::SealedRetry{..}|MountedSourceStatus::ProjectionPending{..}=>"sealed",
    MountedSourceStatus::Committed{..}=>"committed",
    MountedSourceStatus::Hold=>"hold",
   }}));
  }
  Ok(Json(json!({"entries":out})))
 }).await
}
async fn write(State(core):State<AppState>,headers:HeaderMap,Query(req):Query<RangeReq>,body:Body)->Result<Json<Value>,ApiError>{
 owned(&headers,&core)?;
 if req.size>MAX_PART{return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE,"mounted write part exceeds bound"))}
 let bytes=axum::body::to_bytes(body,MAX_PART).await.map_err(|e|ApiError::new(StatusCode::BAD_REQUEST,e.to_string()))?;
 if bytes.len()!=req.size{return Err(ApiError::new(StatusCode::BAD_REQUEST,"mounted write part extent differs"))}
 run_store(core,move|core|{
  let slot=core.owned_writes.as_ref().unwrap().get(&req.session)?;
  let mut source=slot.source.lock().unwrap_or_else(|e|e.into_inner());
  source.as_mut().ok_or_else(||hold("mounted source sealed"))?.write_at(req.offset,&bytes).map_err(ApiError::internal)?;
  Ok(Json(json!({"written":bytes.len()})))
 }).await
}
async fn read(State(core):State<AppState>,headers:HeaderMap,Query(req):Query<RangeReq>)->Result<Response,ApiError>{
 owned(&headers,&core)?;
 if req.size>MAX_PART{return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE,"mounted read part exceeds bound"))}
 run_store(core,move|core|{
  let slot=core.owned_writes.as_ref().unwrap().get(&req.session)?;
  let source=slot.source.lock().unwrap_or_else(|e|e.into_inner());
  let mut bytes=vec![0;req.size];let count=source.as_ref().ok_or_else(||hold("mounted source sealed"))?.read_at(req.offset,&mut bytes).map_err(ApiError::internal)?;
  bytes.truncate(count);Ok(bytes.into_response())
 }).await
}
async fn truncate(State(core):State<AppState>,headers:HeaderMap,Json(req):Json<TruncateReq>)->Result<Json<Value>,ApiError>{
 owned(&headers,&core)?;
 run_store(core,move|core|{
  let slot=core.owned_writes.as_ref().unwrap().get(&req.session)?;
  let mut source=slot.source.lock().unwrap_or_else(|e|e.into_inner());
  source.as_mut().ok_or_else(||hold("mounted source sealed"))?.truncate(req.size).map_err(ApiError::internal)?;
  Ok(Json(json!({"size":req.size})))
 }).await
}
async fn sync_source(State(core):State<AppState>,headers:HeaderMap,Json(req):Json<IdReq>)->Result<Json<Value>,ApiError>{
 owned(&headers,&core)?;
 run_store(core,move|core|{
  let slot=core.owned_writes.as_ref().unwrap().get(&req.session)?;
  let source=slot.source.lock().unwrap_or_else(|e|e.into_inner());
  let source=source.as_ref().ok_or_else(||hold("mounted source sealed"))?;
  source.sync().map_err(ApiError::internal)?;Ok(Json(json!({"size":source.len().map_err(ApiError::internal)?})))
 }).await
}
async fn commit(State(core):State<AppState>,headers:HeaderMap,Json(req):Json<CommitReq>)->Result<Json<SessionReply>,ApiError>{
 owned(&headers,&core)?;
 run_store(core,move|core|core.owned_writes.as_ref().unwrap().commit(core,req).map(Json)).await
}
pub(super) fn routes(app:Router<AppState>)->Router<AppState>{
 app.route("/vfs/owned-write/capability",post(capability))
    .route("/vfs/owned-write/begin",post(begin))
    .route("/vfs/owned-write/resume",post(resume))
    .route("/vfs/owned-write/pending",post(pending))
    .route("/vfs/owned-write/write",put(write))
    .route("/vfs/owned-write/read",get(read))
    .route("/vfs/owned-write/truncate",post(truncate))
    .route("/vfs/owned-write/sync",post(sync_source))
    .route("/vfs/owned-write/commit",post(commit))
}
