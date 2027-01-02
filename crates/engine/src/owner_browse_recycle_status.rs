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
type Scope=([u8;32],[u8;32],[u8;32],(u64,u64,u64));
fn history_scope(c:&HistoryObserveContext)->Scope{(c.owner,c.workspace,c.scope,c.revisions)}
fn recycle_scope(c:&RecycleObserveContext)->Scope{(c.owner,c.workspace,c.scope,c.revisions)}
fn now()->Result<u64>{Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis().try_into()?)}
struct QualifiedContext{
 scope:Scope,
 generation:u64,
 history:Option<HistoryObserveContext>,
 recycle:Option<RecycleObserveContext>,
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
enum Job<P:DetachedHistoryBrowsePlan>{
 Status{context:RecycleObserveContext,cancel:BrowseCancelToken,reply:oneshot::Sender<Result<serde_json::Value>>},
 Capture{context:HistoryObserveContext,cancel:BrowseCancelToken,reply:oneshot::Sender<Result<P>>},
 Finish{context:HistoryObserveContext,cancel:BrowseCancelToken,completed:P::Completed,reply:oneshot::Sender<Result<HistoryInventory>>},
}
struct ReadProvider<P:DetachedHistoryBrowsePlan>{
 qualified:Arc<Mutex<Option<QualifiedContext>>>,
 sender:mpsc::Sender<Job<P>>,
 wake:mpsc::Sender<()>,
}
async fn receive<T>(cancel:&BrowseCancelToken,reply:oneshot::Receiver<Result<T>>)->Result<T>{
 tokio::select!{
  _=cancel.cancelled()=>anyhow::bail!("actual owner browse cancelled"),
  result=reply=>result.context("actual owner browse reply unavailable")?,
 }
}
impl<P:DetachedHistoryBrowsePlan> BrowseObserveProvider for ReadProvider<P>{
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
  ensure!(matches!(&request.command,BrowseObserveCommand::RecycleObserve{..}),"async group inventory not yet qualified");
  let guard=self.qualified.lock().map_err(|_|anyhow::anyhow!("browse qualification unavailable"))?;
  let admitted=guard.as_ref().context("actual recycle status not qualified")?;
  let mut context=admitted.recycle.clone().context("actual recycle status not qualified")?;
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
 fn observe_recycle_inventory(&self,_:&RecycleObserveContext,_:RecycledGroupOrigin,_:&BrowseCancelToken)
  ->BrowseObserveFuture<RecycleGroupInventory>{
  Box::pin(async{anyhow::bail!("async group inventory not yet qualified")})
 }
}

/// Starts only after a positively qualified live owner observed one actual
/// history or recycle context. Either route may then be added without
/// destabilizing the other route's current generation.
#[doc(hidden)] pub struct OwnerReadBrowse<P:DetachedHistoryBrowsePlan>{
 _server:OwnerBrowseObserveServer,
 invalidation:OwnerBrowseInvalidation,
 receiver:mpsc::Receiver<Job<P>>,
 workspace:[u8;32],
}
impl<P:DetachedHistoryBrowsePlan> OwnerReadBrowse<P>{
 #[doc(hidden)] pub fn start(host:OwnerControlHost,wake:mpsc::Sender<()>)->Result<Self>{
  let workspace=host.endpoint().bytes();
  let coordinator=Arc::new(BrowseObserveCoordinator::default());
  let qualified=Arc::new(Mutex::new(None));let(sender,receiver)=mpsc::channel(QUEUE);
  let provider=Arc::new(ReadProvider::<P>{qualified:qualified.clone(),sender,wake});
  let server=OwnerBrowseObserveServer::start(host,Arc::clone(&coordinator),provider)?;
  Ok(Self{_server:server,invalidation:OwnerBrowseInvalidation{qualified,coordinator},receiver,workspace})
 }
 #[doc(hidden)] pub fn workspace(&self)->[u8;32]{self.workspace}
 #[doc(hidden)] pub fn invalidation(&self)->OwnerBrowseInvalidation{self.invalidation.clone()}
 fn qualify(&self,scope:Scope,history:Option<HistoryObserveContext>,recycle:Option<RecycleObserveContext>)->Result<u64>{
  ensure!(scope.1==self.workspace&&scope.0!=[0;32]&&scope.2!=[0;32]&&scope.3.0>0&&scope.3.1>0,
   "actual owner browse scope unavailable");
  let mut guard=self.invalidation.qualified.lock().map_err(|_|anyhow::anyhow!("browse qualification unavailable"))?;
  if let Some(old)=guard.as_mut(){
   let h_changed=history.as_ref().zip(old.history.as_ref()).is_some_and(|(new,old)|!same_history_browse_context(new,old));
   let r_changed=recycle.as_ref().zip(old.recycle.as_ref()).is_some_and(|(new,old)|!same_recycle_status_context(new,old));
   if old.scope==scope&&!h_changed&&!r_changed{
    if history.is_some(){old.history=history;}if recycle.is_some(){old.recycle=recycle;}
    return Ok(old.generation);
   }
   self.invalidation.coordinator.invalidate_for_mutation(old.scope.0,old.scope.1,old.scope.2);
  }
  let generation=self.invalidation.coordinator.activate_workspace(scope.0,scope.1)?;
  *guard=Some(QualifiedContext{scope,generation,history,recycle});Ok(generation)
 }
 #[doc(hidden)] pub fn qualify_history(&self,context:HistoryObserveContext)->Result<u64>{
  ensure!(cloudsync_base::model::valid_hash(&context.metadata_subject)&&!context.metadata_subject.bytes().all(|b|b==b'0'),
   "actual ordinary history metadata absent");
  self.qualify(history_scope(&context),Some(context),None)
 }
 #[doc(hidden)] pub fn qualify_recycle(&self,context:RecycleObserveContext)->Result<u64>{
  ensure!(context.origin_label=="managed"&&context.view==RecycleViewOrigin::ManagedScopedInventory,
   "actual CS-owned recycle status scope unavailable");
  self.qualify(recycle_scope(&context),None,Some(context))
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
 #[doc(hidden)] pub fn service(&mut self,
  mut observe:impl FnMut(&RecycleObserveContext,&BrowseCancelToken)->Result<serde_json::Value>,
  mut capture:impl FnMut(&HistoryObserveContext,&BrowseCancelToken)->Result<P>,
  mut finish:impl FnMut(&HistoryObserveContext,&BrowseCancelToken,P::Completed)->Result<HistoryInventory>){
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
     let result=if self.current_history(&context){capture(&context,&cancel)}else{Err(anyhow::anyhow!("actual owner browse superseded"))};
     if !cancel.is_cancelled(){let _=reply.send(result);}
    }
    Job::Finish{context,cancel,reply,completed}=>{
     if cancel.is_cancelled()||reply.is_closed(){continue;}
     let result=if self.current_history(&context){finish(&context,&cancel,completed)}else{Err(anyhow::anyhow!("actual owner browse superseded"))};
     if !cancel.is_cancelled(){let _=reply.send(result);}
    }
   }
  }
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
  let provider=ReadProvider::<UnavailablePlan>{qualified:Arc::new(Mutex::new(Some(QualifiedContext{
   scope:recycle_scope(&context),generation:7,history:None,recycle:Some(context)}))),sender,wake};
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
}
