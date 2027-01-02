//! Shared bounded actual-owner read mailbox. Only the short authority capture
//! and finalization run at the owner's existing safe boundaries. Native
//! history inventory runs on the shared async runtime between those phases.
use super::*;
use cloudsync_base::{remote_history::HistoryInventory,remote_recycle::{RecycleGroupInventory,RecycledGroupOrigin,RecycleViewOrigin}};
use std::time::{SystemTime,UNIX_EPOCH};

#[doc(hidden)] pub fn same_recycle_status_context(a:&RecycleObserveContext,b:&RecycleObserveContext)->bool{
 a.owner==b.owner&&a.workspace==b.workspace&&a.scope==b.scope&&a.revisions==b.revisions
  &&a.view==b.view&&a.origin_label==b.origin_label
}
#[doc(hidden)] pub fn same_history_browse_context(a:&HistoryObserveContext,b:&HistoryObserveContext)->bool{
 a.owner==b.owner&&a.workspace==b.workspace&&a.scope==b.scope&&a.revisions==b.revisions
  &&a.metadata_subject==b.metadata_subject
}
#[doc(hidden)] pub trait DetachedHistoryBrowsePlan:Send+'static{
 type Completed:Send+'static;
 fn sweep(self,cancel:BrowseCancelToken)->BrowseObserveFuture<Self::Completed>;
}
#[doc(hidden)] pub trait DetachedRecycleBrowsePlan:Send+'static{
 type Completed:Send+'static;
 fn sweep(self,cancel:BrowseCancelToken)->BrowseObserveFuture<Self::Completed>;
}
#[doc(hidden)] pub struct UnavailableRecyclePlan;
impl DetachedRecycleBrowsePlan for UnavailableRecyclePlan{
 type Completed=();
 fn sweep(self,_:BrowseCancelToken)->BrowseObserveFuture<()>{
  Box::pin(async{anyhow::bail!("async group inventory not yet qualified")})
 }
}
type Scope=([u8;32],[u8;32],[u8;32],(u64,u64,u64));
fn history_scope(c:&HistoryObserveContext)->Scope{(c.owner,c.workspace,c.scope,c.revisions)}
fn recycle_scope(c:&RecycleObserveContext)->Scope{(c.owner,c.workspace,c.scope,c.revisions)}
fn now()->Result<u64>{Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis().try_into()?)}
fn origin_matches_view(origin:RecycledGroupOrigin,view:RecycleViewOrigin,label:&str)->bool{
 match (origin,view,label){
  (RecycledGroupOrigin::Managed,RecycleViewOrigin::ManagedScopedInventory,"managed")=>true,
  (RecycledGroupOrigin::Native,RecycleViewOrigin::NativeScopedInventory,"native")=>true,
  _=>false,
 }
}
struct QualifiedContext{
 scope:Scope,
 generation:u64,
 history:Option<HistoryObserveContext>,
 recycle:Option<RecycleObserveContext>,
 recycle_groups_qualified:bool,
}
#[derive(Clone)]
#[doc(hidden)] pub struct OwnerBrowseInvalidation{
 qualified:Arc<Mutex<Option<QualifiedContext>>>,
 coordinator:Arc<BrowseObserveCoordinator>,
}
impl OwnerBrowseInvalidation{
 fn invalidate(&self,clear:bool){
  if let Ok(mut guard)=self.qualified.lock(){
   if let Some(old)=guard.as_ref(){
    self.coordinator.invalidate_for_mutation(old.scope.0,old.scope.1,old.scope.2);
   }
   if clear{*guard=None;}
  }
 }
 #[doc(hidden)] pub fn invalidate_cache(&self){self.invalidate(false)}
}
enum Job<P:DetachedHistoryBrowsePlan,R:DetachedRecycleBrowsePlan>{
 Status{context:RecycleObserveContext,cancel:BrowseCancelToken,reply:oneshot::Sender<Result<serde_json::Value>>},
 Capture{context:HistoryObserveContext,cancel:BrowseCancelToken,reply:oneshot::Sender<Result<P>>},
 Finish{context:HistoryObserveContext,cancel:BrowseCancelToken,completed:P::Completed,reply:oneshot::Sender<Result<HistoryInventory>>},
 CaptureRecycle{context:RecycleObserveContext,origin:RecycledGroupOrigin,cancel:BrowseCancelToken,reply:oneshot::Sender<Result<R>>},
 FinishRecycle{context:RecycleObserveContext,origin:RecycledGroupOrigin,cancel:BrowseCancelToken,completed:R::Completed,reply:oneshot::Sender<Result<RecycleGroupInventory>>},
}
struct ReadProvider<P:DetachedHistoryBrowsePlan,R:DetachedRecycleBrowsePlan>{
 qualified:Arc<Mutex<Option<QualifiedContext>>>,
 sender:mpsc::Sender<Job<P,R>>,
 wake:mpsc::Sender<()>,
}
async fn receive<T>(cancel:&BrowseCancelToken,reply:oneshot::Receiver<Result<T>>)->Result<T>{
 tokio::select!{
  _=cancel.cancelled()=>anyhow::bail!("actual owner browse cancelled"),
  result=reply=>result.context("actual owner browse reply unavailable")?,
 }
}
impl<P:DetachedHistoryBrowsePlan,R:DetachedRecycleBrowsePlan> BrowseObserveProvider for ReadProvider<P,R>{
 fn history_context(&self,request:&BrowseObserveRequest)->Result<HistoryObserveContext>{
  ensure!(matches!(&request.command,BrowseObserveCommand::HistoryListVersions{..}),"actual history request required");
  let guard=self.qualified.lock().map_err(|_|anyhow::anyhow!("browse qualification unavailable"))?;
  let admitted=guard.as_ref().context("actual history not qualified")?;
  let mut context=admitted.history.clone().context("actual history not qualified")?;
  ensure!(admitted.generation==request.workspace_generation&&
   context.revisions==(request.expected_control_generation,request.expected_revision,request.expected_split_revision),
   "actual history generation differs");
  context.as_of_unix_ms=now()?;Ok(context)
 }
 fn observe_history_inventory(&self,context:&HistoryObserveContext,cancel:&BrowseCancelToken)->BrowseObserveFuture<HistoryInventory>{
  let context=context.clone();let cancel=cancel.clone();let sender=self.sender.clone();let wake=self.wake.clone();
  Box::pin(async move{
   ensure!(!cancel.is_cancelled(),"actual owner browse cancelled");
   let(reply,rx)=oneshot::channel();
   sender.try_send(Job::Capture{context:context.clone(),cancel:cancel.clone(),reply})
    .map_err(|_|anyhow::anyhow!("actual owner browse mailbox unavailable or full"))?;
   let _=wake.try_send(());
   let plan=receive(&cancel,rx).await?;
   ensure!(!cancel.is_cancelled(),"actual owner browse cancelled");
   // No SQLite connection, writer borrow, or whole native inventory map
   // crosses this await. The actual adapter yields cooperatively.
   let completed=plan.sweep(cancel.clone()).await?;
   ensure!(!cancel.is_cancelled(),"actual owner browse cancelled");
   let(reply,rx)=oneshot::channel();
   sender.try_send(Job::Finish{context,cancel:cancel.clone(),completed,reply})
    .map_err(|_|anyhow::anyhow!("actual owner browse mailbox unavailable or full"))?;
   let _=wake.try_send(());
   receive(&cancel,rx).await
  })
 }
 fn recycle_context(&self,request:&BrowseObserveRequest)->Result<RecycleObserveContext>{
  let guard=self.qualified.lock().map_err(|_|anyhow::anyhow!("browse qualification unavailable"))?;
  let admitted=guard.as_ref().context("actual recycle status not qualified")?;
  let mut context=admitted.recycle.clone().context("actual recycle status not qualified")?;
  match &request.command{
   BrowseObserveCommand::RecycleObserve{..}=>{},
   BrowseObserveCommand::RecycleList{origin,..}=>{
    ensure!(admitted.recycle_groups_qualified&&origin_matches_view(*origin,context.view,&context.origin_label),
     "async group inventory not yet qualified");
   }
   _=>anyhow::bail!("actual recycle request required"),
  }
  ensure!(admitted.generation==request.workspace_generation&&
   context.revisions==(request.expected_control_generation,request.expected_revision,request.expected_split_revision),
   "actual recycle status generation differs");
  context.as_of_unix_ms=now()?;Ok(context)
 }
 fn observe_recycle_status(&self,context:&RecycleObserveContext,cancel:&BrowseCancelToken)->BrowseObserveFuture<serde_json::Value>{
  let context=context.clone();let cancel=cancel.clone();let sender=self.sender.clone();let wake=self.wake.clone();
  Box::pin(async move{
   ensure!(!cancel.is_cancelled(),"actual owner browse cancelled");
   let(reply,rx)=oneshot::channel();
   sender.try_send(Job::Status{context,cancel:cancel.clone(),reply})
    .map_err(|_|anyhow::anyhow!("actual owner browse mailbox unavailable or full"))?;
   let _=wake.try_send(());
   receive(&cancel,rx).await
  })
 }
 fn observe_recycle_inventory(&self,context:&RecycleObserveContext,origin:RecycledGroupOrigin,cancel:&BrowseCancelToken)
  ->BrowseObserveFuture<RecycleGroupInventory>{
  let context=context.clone();let cancel=cancel.clone();let sender=self.sender.clone();let wake=self.wake.clone();
  Box::pin(async move{
   ensure!(!cancel.is_cancelled(),"actual owner browse cancelled");
   ensure!(origin_matches_view(origin,context.view,&context.origin_label),"actual recycle group origin differs");
   let(reply,rx)=oneshot::channel();
   sender.try_send(Job::CaptureRecycle{context:context.clone(),origin,cancel:cancel.clone(),reply})
    .map_err(|_|anyhow::anyhow!("actual owner browse mailbox unavailable or full"))?;
   let _=wake.try_send(());
   let plan=receive(&cancel,rx).await?;
   ensure!(!cancel.is_cancelled(),"actual owner browse cancelled");
   let completed=plan.sweep(cancel.clone()).await?;
   ensure!(!cancel.is_cancelled(),"actual owner browse cancelled");
   let(reply,rx)=oneshot::channel();
   sender.try_send(Job::FinishRecycle{context,origin,cancel:cancel.clone(),completed,reply})
    .map_err(|_|anyhow::anyhow!("actual owner browse mailbox unavailable or full"))?;
   let _=wake.try_send(());
   receive(&cancel,rx).await
  })
 }
}

/// Starts only after a positively qualified live owner observed one actual
/// history or recycle context. Either route may then be added without
/// destabilizing the other route's current generation.
#[doc(hidden)] pub struct OwnerReadBrowse<P:DetachedHistoryBrowsePlan,R:DetachedRecycleBrowsePlan=UnavailableRecyclePlan>{
 _server:OwnerBrowseObserveServer,
 invalidation:OwnerBrowseInvalidation,
 receiver:mpsc::Receiver<Job<P,R>>,
 workspace:[u8;32],
}
impl<P:DetachedHistoryBrowsePlan,R:DetachedRecycleBrowsePlan> OwnerReadBrowse<P,R>{
 #[doc(hidden)] pub fn start(host:OwnerControlHost,wake:mpsc::Sender<()>)->Result<Self>{
  let workspace=host.endpoint().bytes();
  let coordinator=Arc::new(BrowseObserveCoordinator::default());
  let qualified=Arc::new(Mutex::new(None));let(sender,receiver)=mpsc::channel(QUEUE);
  let provider=Arc::new(ReadProvider::<P,R>{qualified:qualified.clone(),sender,wake});
  let server=OwnerBrowseObserveServer::start(host,Arc::clone(&coordinator),provider)?;
  Ok(Self{_server:server,invalidation:OwnerBrowseInvalidation{qualified,coordinator},receiver,workspace})
 }
 #[doc(hidden)] pub fn workspace(&self)->[u8;32]{self.workspace}
 #[doc(hidden)] pub fn invalidation(&self)->OwnerBrowseInvalidation{self.invalidation.clone()}
 fn qualify(&self,scope:Scope,history:Option<HistoryObserveContext>,recycle:Option<RecycleObserveContext>,recycle_groups:bool)->Result<u64>{
  ensure!(scope.1==self.workspace&&scope.0!=[0;32]&&scope.2!=[0;32]&&scope.3.0>0&&scope.3.1>0,
   "actual owner browse scope unavailable");
  let mut guard=self.invalidation.qualified.lock().map_err(|_|anyhow::anyhow!("browse qualification unavailable"))?;
  if let Some(old)=guard.as_mut(){
   let h_changed=history.as_ref().zip(old.history.as_ref()).is_some_and(|(new,old)|!same_history_browse_context(new,old));
   let r_changed=recycle.as_ref().zip(old.recycle.as_ref()).is_some_and(|(new,old)|!same_recycle_status_context(new,old));
   let g_downgraded=recycle.is_some()&&old.recycle_groups_qualified&&!recycle_groups;
   if old.scope==scope&&!h_changed&&!r_changed&&!g_downgraded{
    if history.is_some(){old.history=history;}
    if recycle.is_some(){old.recycle=recycle;old.recycle_groups_qualified|=recycle_groups;}
    return Ok(old.generation);
   }
   self.invalidation.coordinator.invalidate_for_mutation(old.scope.0,old.scope.1,old.scope.2);
  }
  let generation=self.invalidation.coordinator.activate_workspace(scope.0,scope.1)?;
  *guard=Some(QualifiedContext{scope,generation,history,recycle,recycle_groups_qualified:recycle_groups});Ok(generation)
 }
 #[doc(hidden)] pub fn qualify_history(&self,context:HistoryObserveContext)->Result<u64>{
  ensure!(cloudsync_base::model::valid_hash(&context.metadata_subject)&&!context.metadata_subject.bytes().all(|b|b==b'0'),
   "actual ordinary history metadata absent");
  self.qualify(history_scope(&context),Some(context),None,false)
 }
 #[doc(hidden)] pub fn qualify_recycle(&self,context:RecycleObserveContext)->Result<u64>{
  ensure!(context.origin_label=="managed"&&context.view==RecycleViewOrigin::ManagedScopedInventory,
   "actual CS-owned recycle status scope unavailable");
  self.qualify(recycle_scope(&context),None,Some(context),false)
 }
 #[doc(hidden)] pub fn qualify_recycle_with_groups(&self,context:RecycleObserveContext)->Result<u64>{
  let valid=(context.origin_label=="managed"&&context.view==RecycleViewOrigin::ManagedScopedInventory)
   ||(context.origin_label=="native"&&context.view==RecycleViewOrigin::NativeScopedInventory);
  ensure!(valid,"actual qualified recycle group browse scope unavailable");
  self.qualify(recycle_scope(&context),None,Some(context),true)
 }
 #[doc(hidden)] pub fn invalidate(&self){self.invalidation.invalidate(true)}
 #[doc(hidden)] pub fn invalidate_cache(&self){self.invalidation.invalidate_cache()}
 fn current_history(&self,context:&HistoryObserveContext)->bool{
  self.invalidation.qualified.lock().ok().is_some_and(|guard|guard.as_ref().and_then(|a|a.history.as_ref())
   .is_some_and(|a|same_history_browse_context(a,context)))
 }
 fn current_recycle(&self,context:&RecycleObserveContext)->bool{
  self.invalidation.qualified.lock().ok().is_some_and(|guard|guard.as_ref().and_then(|a|a.recycle.as_ref())
   .is_some_and(|a|same_recycle_status_context(a,context)))
 }
 fn current_recycle_groups(&self,context:&RecycleObserveContext,origin:RecycledGroupOrigin)->bool{
  self.invalidation.qualified.lock().ok().is_some_and(|guard|guard.as_ref()
   .is_some_and(|a|a.recycle_groups_qualified&&a.recycle.as_ref().is_some_and(|r|same_recycle_status_context(r,context)&&origin_matches_view(origin,r.view,&r.origin_label))))
 }
 #[doc(hidden)] pub fn service_with_recycle(&mut self,
  mut observe:impl FnMut(&RecycleObserveContext,&BrowseCancelToken)->Result<serde_json::Value>,
  mut capture_history:impl FnMut(&HistoryObserveContext,&BrowseCancelToken)->Result<P>,
  mut finish_history:impl FnMut(&HistoryObserveContext,&BrowseCancelToken,P::Completed)->Result<HistoryInventory>,
  mut capture_recycle:impl FnMut(&RecycleObserveContext,RecycledGroupOrigin,&BrowseCancelToken)->Result<R>,
  mut finish_recycle:impl FnMut(&RecycleObserveContext,RecycledGroupOrigin,&BrowseCancelToken,R::Completed)->Result<RecycleGroupInventory>){
  for _ in 0..QUEUE{
   let Ok(job)=self.receiver.try_recv()else{break};
   match job{
    Job::Status{context,cancel,reply}=>{
     if cancel.is_cancelled()||reply.is_closed(){continue;}
     let result=if self.current_recycle(&context){observe(&context,&cancel)}else{Err(anyhow::anyhow!("actual owner browse superseded"))};
     if !cancel.is_cancelled(){let _=reply.send(result);}
    }
    Job::Capture{context,cancel,reply}=>{
     if cancel.is_cancelled()||reply.is_closed(){continue;}
     let result=if self.current_history(&context){capture_history(&context,&cancel)}else{Err(anyhow::anyhow!("actual owner browse superseded"))};
     if !cancel.is_cancelled(){let _=reply.send(result);}
    }
    Job::Finish{context,cancel,reply,completed}=>{
     if cancel.is_cancelled()||reply.is_closed(){continue;}
     let result=if self.current_history(&context){finish_history(&context,&cancel,completed)}else{Err(anyhow::anyhow!("actual owner browse superseded"))};
     if !cancel.is_cancelled(){let _=reply.send(result);}
    }
    Job::CaptureRecycle{context,origin,cancel,reply}=>{
     if cancel.is_cancelled()||reply.is_closed(){continue;}
     let result=if self.current_recycle_groups(&context,origin){capture_recycle(&context,origin,&cancel)}else{Err(anyhow::anyhow!("actual owner browse superseded"))};
     if !cancel.is_cancelled(){let _=reply.send(result);}
    }
    Job::FinishRecycle{context,origin,cancel,reply,completed}=>{
     if cancel.is_cancelled()||reply.is_closed(){continue;}
     let result=if self.current_recycle_groups(&context,origin){finish_recycle(&context,origin,&cancel,completed)}else{Err(anyhow::anyhow!("actual owner browse superseded"))};
     if !cancel.is_cancelled(){let _=reply.send(result);}
    }
   }
  }
 }
}
impl<P:DetachedHistoryBrowsePlan> OwnerReadBrowse<P,UnavailableRecyclePlan>{
 #[allow(dead_code)]
 #[doc(hidden)] pub fn service(&mut self,
  observe:impl FnMut(&RecycleObserveContext,&BrowseCancelToken)->Result<serde_json::Value>,
  capture:impl FnMut(&HistoryObserveContext,&BrowseCancelToken)->Result<P>,
  finish:impl FnMut(&HistoryObserveContext,&BrowseCancelToken,P::Completed)->Result<HistoryInventory>){
  self.service_with_recycle(observe,capture,finish,
   |_,_,_|anyhow::bail!("async group inventory not yet qualified"),
   |_,_,_,_|anyhow::bail!("async group inventory not yet qualified"));
 }
}

#[cfg(test)]
mod tests{
 use super::*;
 struct UnavailablePlan;
 impl DetachedHistoryBrowsePlan for UnavailablePlan{
  type Completed=();
  fn sweep(self,_:BrowseCancelToken)->BrowseObserveFuture<()>{Box::pin(async{anyhow::bail!("not an actual backend")})}
 }
 #[test]
 fn status_provider_does_not_claim_group_or_history_and_requires_exact_context(){
  let(sender,_receiver)=mpsc::channel(1);let(wake,_rx)=mpsc::channel(1);
  let context=RecycleObserveContext{owner:[1;32],workspace:[2;32],scope:[3;32],revisions:(3,4,5),
   view:RecycleViewOrigin::ManagedScopedInventory,origin_label:"managed".into(),as_of_unix_ms:1};
  let provider=ReadProvider::<UnavailablePlan,UnavailableRecyclePlan>{qualified:Arc::new(Mutex::new(Some(QualifiedContext{
   scope:recycle_scope(&context),generation:7,history:None,recycle:Some(context),recycle_groups_qualified:false}))),sender,wake};
  let mut request=BrowseObserveRequest{expected_control_generation:3,expected_revision:4,expected_split_revision:5,
   workspace_generation:7,snapshot_epoch:8,command:BrowseObserveCommand::RecycleObserve{refresh:false}};
  assert!(provider.recycle_context(&request).is_ok());
  request.workspace_generation=6;assert!(provider.recycle_context(&request).is_err());
  request.workspace_generation=7;request.expected_revision=5;assert!(provider.recycle_context(&request).is_err());
  request.expected_revision=4;
  request.command=BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Managed,cursor:None,limit:1,refresh:false};
  assert!(provider.recycle_context(&request).is_err());
  request.command=BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:1,refresh:false};
  assert!(provider.history_context(&request).is_err());
 }
 #[test]
 fn qualified_group_provider_admits_matching_origin_only_and_rejects_cross_origin(){
  let(sender,_receiver)=mpsc::channel(1);let(wake,_rx)=mpsc::channel(1);
  let managed_ctx=RecycleObserveContext{owner:[1;32],workspace:[2;32],scope:[3;32],revisions:(3,4,5),
   view:RecycleViewOrigin::ManagedScopedInventory,origin_label:"managed".into(),as_of_unix_ms:1};
  let provider=ReadProvider::<UnavailablePlan,UnavailableRecyclePlan>{qualified:Arc::new(Mutex::new(Some(QualifiedContext{
   scope:recycle_scope(&managed_ctx),generation:7,history:None,recycle:Some(managed_ctx),recycle_groups_qualified:true}))),sender,wake};
  let mut request=BrowseObserveRequest{expected_control_generation:3,expected_revision:4,expected_split_revision:5,
   workspace_generation:7,snapshot_epoch:8,command:BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Managed,cursor:None,limit:32,refresh:false}};
  assert!(provider.recycle_context(&request).is_ok());
  request.command=BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Native,cursor:None,limit:32,refresh:false};
  assert!(provider.recycle_context(&request).is_err(),"managed qualification must reject native group list");
  let native_ctx=RecycleObserveContext{owner:[1;32],workspace:[2;32],scope:[3;32],revisions:(3,4,5),
   view:RecycleViewOrigin::NativeScopedInventory,origin_label:"native".into(),as_of_unix_ms:1};
  let(s2,_r2)=mpsc::channel(1);let(w2,_rx2)=mpsc::channel(1);
  let native_provider=ReadProvider::<UnavailablePlan,UnavailableRecyclePlan>{qualified:Arc::new(Mutex::new(Some(QualifiedContext{
   scope:recycle_scope(&native_ctx),generation:9,history:None,recycle:Some(native_ctx),recycle_groups_qualified:true}))),sender:s2,wake:w2};
  let mut req2=BrowseObserveRequest{expected_control_generation:3,expected_revision:4,expected_split_revision:5,
   workspace_generation:9,snapshot_epoch:1,command:BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Native,cursor:None,limit:32,refresh:false}};
  assert!(native_provider.recycle_context(&req2).is_ok());
  req2.command=BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Managed,cursor:None,limit:32,refresh:false};
  assert!(native_provider.recycle_context(&req2).is_err(),"native qualification must reject managed group list");
 }
}
