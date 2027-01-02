//! Shared binary owner-control endpoint. The transport never mutates workspace
//! state; the actual exclusive owner consumes a bounded mailbox at safe
//! boundaries and supplies its current authenticated ledger/CAS stamp.
//! Endpoint digest is correlation only, not a secret or authority grant.
use crate::{desktop_ipc_frame as frame,processor_family_gate::{OwnerControlEndpoint,OwnerControlHost,OwnerControlObservation}};
use anyhow::{ensure,Context,Result};
pub use crate::processor_family_gate::OwnerControlRole;
use std::collections::BTreeMap;
use std::sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}};
use std::time::{Duration,Instant};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::windows::named_pipe::{ClientOptions,NamedPipeServer,ServerOptions},sync::{mpsc,oneshot}};
const SLOTS:usize=4;
const QUEUE:usize=8;
const REQUEST_LEN:usize=32+16+1+1+8+8+32+32+1;
const REPLY_LEN:usize=32+16+1+1+8+8+32+32+1;
const FRAME_TIMEOUT:Duration=Duration::from_secs(5);
const CONTROL_TIMEOUT:Duration=Duration::from_secs(30);
// Only bounded read-only native browse may run longer than ordinary policy/mutation.
const BROWSE_CONTROL_TIMEOUT:Duration=Duration::from_secs(120);
#[path="owner_browse_recycle_status.rs"] mod owner_browse_recycle_status;
#[doc(hidden)] pub use owner_browse_recycle_status::{OwnerReadBrowse,OwnerBrowseInvalidation,DetachedHistoryBrowsePlan,DetachedRecycleBrowsePlan,UnavailableRecyclePlan,same_history_browse_context,same_recycle_status_context};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Action{Status,Pause,Wake,Stop,Resume}
impl Action{
 fn byte(self)->u8{match self{Self::Status=>0,Self::Pause=>1,Self::Wake=>2,Self::Stop=>3,Self::Resume=>4}}
 fn parse(v:u8)->Result<Self>{match v{0=>Ok(Self::Status),1=>Ok(Self::Pause),2=>Ok(Self::Wake),3=>Ok(Self::Stop),4=>Ok(Self::Resume),_=>anyhow::bail!("invalid owner control action")}}
 pub fn from_text(s:&str)->Result<Self>{match s{"status"=>Ok(Self::Status),"pause"=>Ok(Self::Pause),"wake"=>Ok(Self::Wake),"resume"=>Ok(Self::Resume),"stop"=>Ok(Self::Stop),_=>anyhow::bail!("owner control action must be status/pause/wake/stop")}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Phase{Ready,Running,PauseRequested,Paused,StopRequested,Stopped,Finished,Hold}
impl Phase{
 fn byte(self)->u8{match self{Self::Ready=>0,Self::Running=>1,Self::PauseRequested=>2,Self::Paused=>3,Self::StopRequested=>4,Self::Stopped=>5,Self::Finished=>6,Self::Hold=>7}}
 fn parse(v:u8)->Result<Self>{match v{0=>Ok(Self::Ready),1=>Ok(Self::Running),2=>Ok(Self::PauseRequested),3=>Ok(Self::Paused),4=>Ok(Self::StopRequested),5=>Ok(Self::Stopped),6=>Ok(Self::Finished),7=>Ok(Self::Hold),_=>anyhow::bail!("invalid owner control phase")}}
}
/// Exact observed authenticated ledger proof. claim=zero means there is no
/// current active claim; proof is the owner-supplied durable evidence digest.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Stamp{pub epoch:u64,pub sequence:u64,pub claim:[u8;32],pub proof:[u8;32],pub phase:Phase}
impl Stamp{
 fn validate(&self)->Result<()>{
  ensure!(self.epoch>0&&self.proof!=[0;32],"owner control stamp unavailable");
  Ok(())
 }
 fn encode(self,out:&mut Vec<u8>){out.extend_from_slice(&self.epoch.to_le_bytes());out.extend_from_slice(&self.sequence.to_le_bytes());out.extend_from_slice(&self.claim);out.extend_from_slice(&self.proof);out.push(self.phase.byte())}
 fn decode(data:&[u8])->Result<Self>{
  ensure!(data.len()==81,"invalid owner control stamp extent");
  let s=Self{epoch:u64::from_le_bytes(data[..8].try_into()?),sequence:u64::from_le_bytes(data[8..16].try_into()?),
    claim:data[16..48].try_into()?,proof:data[48..80].try_into()?,phase:Phase::parse(data[80])?};
  s.validate()?;Ok(s)
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Disposition{Observed,Applied,HeldBeforeAttempt,UncertainAfterAttempt}
impl Disposition{
 fn byte(self)->u8{match self{Self::Observed=>0,Self::Applied=>1,Self::HeldBeforeAttempt=>2,Self::UncertainAfterAttempt=>3}}
 fn parse(v:u8)->Result<Self>{match v{0=>Ok(Self::Observed),1=>Ok(Self::Applied),2=>Ok(Self::HeldBeforeAttempt),3=>Ok(Self::UncertainAfterAttempt),_=>anyhow::bail!("invalid owner control disposition")}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Reply{pub disposition:Disposition,pub observed:Option<Stamp>}
impl Reply{
 pub fn observed(stamp:Stamp)->Self{Self{disposition:Disposition::Observed,observed:Some(stamp)}}
 pub fn held(stamp:Option<Stamp>)->Self{Self{disposition:Disposition::HeldBeforeAttempt,observed:stamp}}
 pub fn uncertain()->Self{Self{disposition:Disposition::UncertainAfterAttempt,observed:None}}
 pub fn applied(stamp:Stamp)->Self{Self{disposition:Disposition::Applied,observed:Some(stamp)}}
 fn validate(&self)->Result<()>{
  ensure!(!matches!(self.disposition,Disposition::Observed|Disposition::Applied)||self.observed.is_some(),"owner IPC success lacks proof");
  if let Some(stamp)=self.observed{stamp.validate()?;}Ok(())
 }
}
#[derive(Clone,Copy)]
struct Request{endpoint:[u8;32],id:[u8;16],action:Action,expected:Option<Stamp>}
impl Request{
 fn new(endpoint:OwnerControlEndpoint,action:Action,expected:Option<Stamp>)->Result<Self>{
  let mut id=[0;16];getrandom::fill(&mut id).map_err(|_|anyhow::anyhow!("owner control correlation unavailable"))?;
  let request=Self{endpoint:endpoint.bytes(),id,action,expected};request.validate()?;Ok(request)
 }
 fn validate(&self)->Result<()>{
  ensure!(self.endpoint!=[0;32]&&self.id!=[0;16],"invalid owner control correlation");
  ensure!(matches!(self.action,Action::Status)==self.expected.is_none(),"mutation requires exact observed owner stamp");
  if let Some(stamp)=self.expected{stamp.validate()?;ensure!(stamp.claim!=[0;32],"active mutation requires actual current claim");}Ok(())
 }
 fn encode(&self)->Vec<u8>{
  let mut out=Vec::with_capacity(REQUEST_LEN);out.extend_from_slice(&self.endpoint);out.extend_from_slice(&self.id);
  out.push(self.action.byte());out.push(u8::from(self.expected.is_some()));
  if let Some(stamp)=self.expected{stamp.encode(&mut out)}else{out.extend_from_slice(&[0;81])}out
 }
 fn decode(data:&[u8],endpoint:OwnerControlEndpoint)->Result<Self>{
  ensure!(data.len()==REQUEST_LEN,"invalid owner control request extent");
  ensure!(data[..32]==endpoint.bytes(),"owner control endpoint mismatch");
  let expected=match data[49]{0=>{ensure!(data[50..].iter().all(|v|*v==0),"unknown owner control stamp");None},1=>Some(Stamp::decode(&data[50..])?),_=>anyhow::bail!("invalid stamp presence")};
  let request=Self{endpoint:data[..32].try_into()?,id:data[32..48].try_into()?,action:Action::parse(data[48])?,expected};request.validate()?;Ok(request)
 }
 fn validate_reply(&self,reply:&Reply)->Result<()>{
  reply.validate()?;
  ensure!(!matches!(self.action,Action::Status)||reply.disposition!=Disposition::Applied,"status cannot apply");
  ensure!(matches!(self.action,Action::Status)||reply.disposition!=Disposition::Observed,"control mutation must return a disposition");
  if reply.disposition==Disposition::Applied{
   let old=self.expected.context("status cannot apply a mutation")?;
   let new=reply.observed.context("applied control has no durable stamp")?;
   ensure!(new.epoch==old.epoch && new.sequence==old.sequence.checked_add(1).context("control sequence overflow")?
      && new.claim==old.claim && new.proof!=old.proof,"owner control CAS receipt differs");
  }
  Ok(())
 }
 fn encode_reply(&self,reply:Reply)->Result<Vec<u8>>{
  self.validate_reply(&reply)?;
  let mut out=Vec::with_capacity(REPLY_LEN);out.extend_from_slice(&self.endpoint);out.extend_from_slice(&self.id);
  out.push(reply.disposition.byte());out.push(u8::from(reply.observed.is_some()));
  if let Some(stamp)=reply.observed{stamp.encode(&mut out)}else{out.extend_from_slice(&[0;81])}Ok(out)
 }
 fn decode_reply(&self,data:&[u8])->Result<Reply>{
  ensure!(data.len()==REPLY_LEN&&data[..32]==self.endpoint&&data[32..48]==self.id,"owner control reply correlation differs");
  let observed=match data[49]{0=>{ensure!(data[50..].iter().all(|v|*v==0),"unknown owner control reply stamp");None},1=>Some(Stamp::decode(&data[50..])?),_=>anyhow::bail!("invalid reply stamp presence")};
  let reply=Reply{disposition:Disposition::parse(data[48])?,observed};self.validate_reply(&reply)?;Ok(reply)
 }
}
fn pipe_name(endpoint:OwnerControlEndpoint)->String{
 // Reserved role name, not a desktop general query endpoint.
 format!(r"\\.\pipe\CloudSync!OwnerControlV1!{}",blake3::Hash::from_bytes(endpoint.bytes()).to_hex())
}
struct Pending{request:Request,until:Instant,reply:oneshot::Sender<Reply>}
/// Listener cannot execute actual work. Only the worker with the exclusive
/// host capability owns this receiver. Pending requests expire before dispatch.
#[doc(hidden)] pub struct OwnerControlQueue{
 _host:OwnerControlHost,receiver:Option<mpsc::Receiver<Pending>>,policy_receiver:Option<mpsc::Receiver<PendingPolicy>>,
 tasks:Vec<tokio::task::JoinHandle<()>>
}
impl Drop for OwnerControlQueue{fn drop(&mut self){for task in &self.tasks{task.abort();}}}
impl OwnerControlQueue{
 pub(crate) fn start(host:OwnerControlHost,role:OwnerControlRole)->Result<Self>{
  ensure!(role!=OwnerControlRole::OrdinaryPolicy,"ordinary policy role requires typed policy mailbox");
  let endpoint=host.endpoint().with_role(role);let runtime=cloudsync_transfer_io::runtime()?;
  let pipes=owner_pipes(endpoint)?;
  let (sender,receiver)=mpsc::channel(QUEUE);
  let tasks=pipes.into_iter().map(|pipe|{
   let sender=sender.clone();runtime.spawn(listener(pipe,endpoint,sender))
  }).collect();
  Ok(Self{_host:host,receiver:Some(receiver),policy_receiver:None,tasks})
 }
 #[doc(hidden)] pub fn start_policy(host:OwnerControlHost)->Result<Self>{
  Self::start_policy_with_wake(host,None)
 }
 #[doc(hidden)] pub fn start_policy_with_wake(host:OwnerControlHost,wake:Option<mpsc::Sender<()>>)->Result<Self>{
  let endpoint=host.endpoint().with_role(OwnerControlRole::OrdinaryPolicy);
  let runtime=cloudsync_transfer_io::runtime()?;let pipes=owner_pipes(endpoint)?;
  let (sender,receiver)=mpsc::channel(QUEUE);
  let tasks=pipes.into_iter().map(|pipe|{let sender=sender.clone();let wake=wake.clone();runtime.spawn(policy_listener(pipe,endpoint,sender,wake))}).collect();
  Ok(Self{_host:host,receiver:None,policy_receiver:Some(receiver),tasks})
 }
 /// Called only at an actual provider safe boundary, not on a pipe listener.
 /// Delivery is not authorization: the callback validates immutable family,
 /// admitted config, actual authenticated scope and all expected revisions.
 #[doc(hidden)] pub fn service_policy(&mut self,mut handle:impl FnMut(PolicyEditCommand)->PolicyResult)->bool{
  let Some(receiver)=self.policy_receiver.as_mut()else{return false};
  let mut serviced=false;
  for _ in 0..QUEUE{
   let Ok(pending)=receiver.try_recv()else{break};
   if pending.reply.is_closed()||Instant::now()>=pending.until{continue}
   serviced=true;
   let result=handle(pending.request.command);
   let _=pending.reply.send(result);
  }
  serviced
 }
 /// At most QUEUE current requests in one safe boundary. The supplied
 /// closure must use the actual held owner and same locked current ledger
 /// for observe+CAS+append/readback; it never runs on a network task.
 pub(crate) fn service(&mut self,mut handle:impl FnMut(Action,Option<Stamp>)->Result<Reply>){
  let Some(receiver)=self.receiver.as_mut()else{return};
  for _ in 0..QUEUE{
   let Ok(pending)=receiver.try_recv() else{break};
   if pending.reply.is_closed()||Instant::now()>=pending.until{continue;}
   // Error after entering the owner callback is conservatively unknown;
   // caller must explicitly return HeldBeforeAttempt if positively proved.
   let reply=handle(pending.request.action,pending.request.expected)
      .and_then(|reply|{pending.request.validate_reply(&reply)?;Ok(reply)})
      .unwrap_or_else(|_|Reply::uncertain());
   let _=pending.reply.send(reply);
  }
 }
}
fn owner_pipes(endpoint:OwnerControlEndpoint)->Result<Vec<NamedPipeServer>>{
 let name=pipe_name(endpoint);let runtime=cloudsync_transfer_io::runtime()?;
 let mut pipes=Vec::new();let _enter=runtime.enter();
 for slot in 0..SLOTS{pipes.push(ServerOptions::new().first_pipe_instance(slot==0).reject_remote_clients(true).create(&name)?);}
 Ok(pipes)
}
async fn listener(mut pipe:NamedPipeServer,endpoint:OwnerControlEndpoint,sender:mpsc::Sender<Pending>){
 loop{
  if pipe.connect().await.is_err(){break}
  let _=serve_one(&mut pipe,endpoint,&sender).await;
  if pipe.disconnect().is_err(){break}
 }
}
async fn serve_one(pipe:&mut NamedPipeServer,endpoint:OwnerControlEndpoint,sender:&mpsc::Sender<Pending>)->Result<()>{
 let mut header=[0u8;frame::HEADER_LEN];
 tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut header)).await??;
 let head=frame::decode_request_header(&header)?;
 ensure!(head.op==frame::OP_OWNER_CONTROL&&head.payload_len==REQUEST_LEN,"invalid owner control frame");
 let mut payload=[0u8;REQUEST_LEN];tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut payload)).await??;
 let request=Request::decode(&payload,endpoint)?;
 let (reply,receive)=oneshot::channel();
 let pending=Pending{request,until:Instant::now()+CONTROL_TIMEOUT,reply};
 let result=match sender.try_send(pending){
  Ok(())=>match tokio::time::timeout(CONTROL_TIMEOUT,receive).await{Ok(Ok(reply))=>reply,_=>Reply::uncertain()},
  Err(_)=>Reply::held(None), // positively not queued
 };
 let wire=frame::encode_response_frame(frame::OP_OWNER_CONTROL,&frame::Response{status:frame::STATUS_OK,payload:request.encode_reply(result)?})?;
 tokio::time::timeout(FRAME_TIMEOUT,pipe.write_all(&wire)).await??;Ok(())
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ClientOutcome{Reply(Reply),UnavailableBeforeDispatch,UnknownAfterDispatch}
/// Verify the existing *read-only* registration before contacting this exact
/// local owner. Never open a writer route or replay after sending bytes.
pub fn call(observation:&OwnerControlObservation,role:OwnerControlRole,action:Action,expected:Option<Stamp>)->Result<ClientOutcome>{
 observation.verify_current()?;
 ensure!(role!=OwnerControlRole::OrdinaryPolicy,"ordinary policy role requires typed policy request");
 let endpoint=observation.endpoint().with_role(role);let request=Request::new(endpoint,action,expected)?;
 let wire=frame::encode_request(frame::OP_OWNER_CONTROL,&request.encode())?;
 let runtime=cloudsync_transfer_io::runtime()?;
 let result=cloudsync_transfer_io::wait_on(runtime,async{
   let mut pipe=match ClientOptions::new().open(pipe_name(endpoint)){
    Ok(pipe)=>pipe,Err(_)=>return ClientOutcome::UnavailableBeforeDispatch
   };
   // A failed partial write may still have reached the owner. Never retry it.
   if !matches!(tokio::time::timeout(FRAME_TIMEOUT,pipe.write_all(&wire)).await,Ok(Ok(()))){return ClientOutcome::UnknownAfterDispatch}
   let mut header=[0u8;frame::HEADER_LEN];
   if !matches!(tokio::time::timeout(CONTROL_TIMEOUT+FRAME_TIMEOUT,pipe.read_exact(&mut header)).await,Ok(Ok(_))){return ClientOutcome::UnknownAfterDispatch}
   let header=match frame::decode_response_header(&header){Ok(v)=>v,Err(_)=>return ClientOutcome::UnknownAfterDispatch};
   if header.status!=frame::STATUS_OK||header.op!=frame::OP_OWNER_CONTROL||header.payload_len!=REPLY_LEN{return ClientOutcome::UnknownAfterDispatch}
   let mut payload=[0u8;REPLY_LEN];
   if !matches!(tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut payload)).await,Ok(Ok(_))){return ClientOutcome::UnknownAfterDispatch}
   match request.decode_reply(&payload){Ok(reply)=>ClientOutcome::Reply(reply),Err(_)=>ClientOutcome::UnknownAfterDispatch}
 });
 if observation.verify_current().is_err(){return Ok(match result{ClientOutcome::UnavailableBeforeDispatch=>result,_=>ClientOutcome::UnknownAfterDispatch})}
 Ok(result)
}
/// Explicit status-then-control CAS, never retry after mutation dispatch.
pub fn call_latest(observation:&OwnerControlObservation,role:OwnerControlRole,action:Action)->Result<ClientOutcome>{
 let observed=call(observation,role,Action::Status,None)?;
 if action==Action::Status{return Ok(observed)}
 let stamp=match observed{
  ClientOutcome::Reply(Reply{disposition:Disposition::Observed,observed:Some(stamp)})=>stamp,
  other=>return Ok(other),
 };
 if stamp.claim==[0;32]{return Ok(ClientOutcome::Reply(Reply::held(Some(stamp))))}
 call(observation,role,action,Some(stamp))
}

const POLICY_REQUEST_CAP:usize=64*1024;
const POLICY_REPLY_CAP:usize=1024*1024;
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(tag="action",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum PolicyEditWire{
 History{request:HistoryEditWire},
 Recycle{request:RecycleEditWire},
 Qualification{request:QualificationEditWire},
 ManagementPolicy{request:ManagementPolicyEditWire},
 InitializeOwnerPolicy,
 ObserveChecksumCompatibility,
 SetChecksumCompatibility{requested:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility},
 InitialRoutePromotion{request:InitialRoutePromotionEditWire},
}
/// This first narrow real live activation accepts explicit default Pack/Split
/// settings only. No provider credential, raw key, path, catalog ID or owner
/// identity comes from the UI. The live owner supplies those proofs itself.
#[derive(Clone,Copy,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct InitialRouteSelection{
 pub pack:bool,pub split:cloudsync_formats::large_file_chunk_policy::SplitSettingV2,pub pack_target_bytes:usize,
}
impl InitialRouteSelection{
 #[doc(hidden)] pub fn validate(&self)->Result<()>{
  use cloudsync_formats::large_file_chunk_policy::SplitSettingV2;
  const MIB:u64=1024*1024;
  ensure!(self.pack||self.split!=SplitSettingV2::Off,"explicit Pack or Split selection required");
  ensure!([8,16,32].into_iter().any(|n|self.pack_target_bytes==n*1024*1024),"invalid Pack target");
  if let SplitSettingV2::Configured{threshold_bytes,part_bytes,..}=self.split{
   ensure!((4*MIB..=256*MIB).contains(&part_bytes)&&threshold_bytes>=part_bytes&&threshold_bytes<=64*1024*MIB,"invalid initial Split limits");
  }Ok(())
 }
}
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(tag="operation",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum InitialRoutePromotionEditWire{
 Observe,Preview{selection:InitialRouteSelection},
 Confirm{selection:InitialRouteSelection,preview_token:String,confirm_layout_activation:bool},
}
impl PolicyEditWire{
 /// Cache refresh is a writer-admission path, not a side effect of read
 /// requests. Match every operation explicitly so a new wire variant must
 /// make its read/mutation contract clear at compile time.
 #[doc(hidden)] pub fn may_change_durable_management_state(&self)->bool{
  match self{
   Self::InitializeOwnerPolicy|Self::SetChecksumCompatibility{..}=>true,
   Self::ObserveChecksumCompatibility=>false,
   Self::InitialRoutePromotion{request}=>matches!(request,InitialRoutePromotionEditWire::Confirm{..}),
   Self::History{request}=>match request{
    HistoryEditWire::Observe|HistoryEditWire::ListVersions{..}|HistoryEditWire::PreviewVersion{..}|HistoryEditWire::PreviewPurge=>false,
    HistoryEditWire::Purge{..}=>true,
   },
   Self::Recycle{request}=>match request{
    RecycleEditWire::Observe|RecycleEditWire::List{..}|RecycleEditWire::ListMembers{..}|RecycleEditWire::PreviewGroup{..}|
     RecycleEditWire::PreviewRestore{..}|RecycleEditWire::PreviewPermanentDelete{..}|RecycleEditWire::PreviewEmpty{..}=>false,
    RecycleEditWire::Restore{..}|RecycleEditWire::PermanentDelete{..}|RecycleEditWire::Empty{..}=>true,
   },
   Self::Qualification{request}=>match request{QualificationEditWire::Preview{..}=>false,QualificationEditWire::Confirm{..}=>true},
   Self::ManagementPolicy{request}=>match request{ManagementPolicyEditWire::Preview{..}=>false,ManagementPolicyEditWire::Confirm{..}=>true},
  }
 }
}
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(tag="operation",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum HistoryEditWire{Observe,ListVersions{logical_id:Option<String>,cursor:Option<String>,limit:u16},PreviewVersion{logical_id:String,version_token:String},PreviewPurge,Purge{preview_token:String,confirm_irreversible:bool}}
/// The common recycle policy preserves automatic provider-native selection.
#[derive(Clone,Copy,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct RecyclePolicyInput{
 pub recycle_enabled:Option<bool>,
 pub recycle_strategy:cloudsync_base::remote_recycle::RecycleStrategy,
 pub recycle_retention:cloudsync_base::remote_recycle::RecycleRetention,
 pub recycle_delete_delay_seconds:u32,
}
impl RecyclePolicyInput{
 fn validate(&self)->Result<()>{
  self.recycle_retention.validate()?;
  cloudsync_base::remote_recycle::recycle_delete_delay_ms(self.recycle_delete_delay_seconds)?;Ok(())
 }
}
/// Whole workspace commands; only exact owned inventory/group tokens may
/// select an object. A requested restore path is a destination proposal,
/// never a filesystem authorization. The actual owner independently checks
/// containment, target absence and the shared group journal.
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(tag="operation",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum RecycleEditWire{
 Observe,
 List{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,cursor:Option<String>,limit:u16},
 ListMembers{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,group_token:String,cursor:Option<String>,limit:u16},
 PreviewGroup{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,group_token:String},
 PreviewRestore{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,group_token:String,alternate_relative:Option<String>},
 Restore{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,group_token:String,alternate_relative:Option<String>,preview_token:String,restore_preflight:String},
 PreviewPermanentDelete{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,group_token:String},
 PermanentDelete{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,group_token:String,preview_token:String,confirm_irreversible:bool},
 PreviewEmpty{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin},
 Empty{origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,preview_token:String,confirm_irreversible:bool},
}
/// A bounded stateless page cursor carries an offset plus an exact current
/// inventory/revision commitment. The offset is never an authorization.
fn recycle_cursor_parts(s:&str)->Result<(u64,&str)>{
 cloudsync_base::remote_recycle::inventory_cursor_parts(s)
}
impl RecycleEditWire{
 fn validate(&self)->Result<()>{
  fn token(s:&str)->Result<()>{ensure!(s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"invalid recycle observation token");Ok(())}
  fn alternate(s:Option<&str>)->Result<()>{ensure!(s.is_none_or(|path|!path.is_empty()&&path.len()<=8192&&cloudsync_base::model::valid_path(path)&&!cloudsync_base::model::has_reserved_dot_segment(path)),"invalid alternate restore destination");Ok(())}
  match self{
   Self::Observe|Self::PreviewEmpty{..}=>Ok(()),
   Self::List{cursor,limit,..}=>{ensure!((1..=128).contains(limit),"recycle page limit out of bounds");if let Some(c)=cursor{recycle_cursor_parts(c)?;}Ok(())},
   Self::ListMembers{group_token,cursor,limit,..}=>{token(group_token)?;ensure!((1..=128).contains(limit),"recycle member page limit out of bounds");if let Some(c)=cursor{recycle_cursor_parts(c)?;}Ok(())},
   Self::PreviewGroup{group_token,..}|Self::PreviewPermanentDelete{group_token,..}=>token(group_token),
   Self::PreviewRestore{group_token,alternate_relative,..}=>{token(group_token)?;alternate(alternate_relative.as_deref())},
   Self::Restore{group_token,alternate_relative,preview_token,restore_preflight,..}=>{token(group_token)?;token(preview_token)?;token(restore_preflight)?;alternate(alternate_relative.as_deref())},
   Self::PermanentDelete{group_token,preview_token,confirm_irreversible,..}=>{
    ensure!(*confirm_irreversible,"irreversible recycle deletion confirmation required");token(group_token)?;token(preview_token)
   },
   Self::Empty{preview_token,confirm_irreversible,..}=>{ensure!(*confirm_irreversible,"irreversible recycle clear confirmation required");token(preview_token)},
  }
 }
}

/// Explicit qualification is separate from observation and policy activation.
/// A successful synthetic probe cannot enable a processor or delete history.
#[derive(Clone,Copy,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(tag="purpose",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum QualificationPurpose{
 HistoryMoveAndArchive{max_versions:u32},
 ManagedRecycle{retention:cloudsync_base::remote_recycle::RecycleRetention},
}
impl QualificationPurpose{
 fn validate(self)->Result<()>{match self{
  Self::HistoryMoveAndArchive{max_versions}=>ensure!(max_versions>0,"history qualification requires a positive retention limit"),
  Self::ManagedRecycle{retention}=>retention.validate()?,
 }Ok(())}
}
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(tag="operation",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum QualificationEditWire{
 Preview{purpose:QualificationPurpose},
 Confirm{purpose:QualificationPurpose,preview_token:String,confirm_synthetic_probe:bool},
}
impl QualificationEditWire{
 fn validate(&self)->Result<()>{match self{
  Self::Preview{purpose}=>purpose.validate(),
  Self::Confirm{purpose,preview_token,confirm_synthetic_probe}=>{
   purpose.validate()?;ensure!(*confirm_synthetic_probe,"explicit synthetic capability probe confirmation required");
   ensure!(cloudsync_base::model::valid_hash(preview_token)&&preview_token.bytes().any(|b|b!=b'0'),"invalid qualification preview token");Ok(())
  }
 }}
}
/// Explicit policy edits are distinct from the qualification synthetic probe.
#[derive(Clone,Copy,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum ManagementPolicyChange{
 History{enabled:bool,max_versions:Option<u32>},
 ConfigureInactiveHistoryRetention{max_versions:Option<u32>},
 ConfigureInactiveRecycleRetention{retention:cloudsync_base::remote_recycle::RecycleRetention},
 Recycle{enabled:bool,strategy:cloudsync_base::remote_recycle::RecycleStrategy,retention:cloudsync_base::remote_recycle::RecycleRetention},
 SwitchRecycleRoute{target:cloudsync_base::remote_recycle_transition::RecycleRouteTarget},
}
impl ManagementPolicyChange{
 fn validate(self)->Result<()>{match self{
  Self::SwitchRecycleRoute{..}=>{},
  Self::History{enabled,max_versions}=>ensure!(max_versions!=Some(0)&&(!enabled||max_versions.is_some()),"positive history retention limit required"),
  Self::ConfigureInactiveHistoryRetention{max_versions}=>ensure!(max_versions!=Some(0),"positive history retention limit required"),
  Self::Recycle{retention,..}|Self::ConfigureInactiveRecycleRetention{retention}=>retention.validate()?,
 }Ok(())}
 #[doc(hidden)] pub fn is_inactive_retention(self)->bool{matches!(self,Self::ConfigureInactiveHistoryRetention{..}|Self::ConfigureInactiveRecycleRetention{..})}
 pub(crate) fn required_probe(self)->Option<QualificationPurpose>{match self{
  Self::History{enabled:true,max_versions:Some(max_versions)}=>Some(QualificationPurpose::HistoryMoveAndArchive{max_versions}),
  Self::Recycle{enabled:true,strategy:cloudsync_base::remote_recycle::RecycleStrategy::MoveToOwnedTrash,retention}=>Some(QualificationPurpose::ManagedRecycle{retention}),
  _=>None,
 }}
}
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(tag="operation",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum ManagementPolicyEditWire{
 Preview{change:ManagementPolicyChange,probe_proof:Option<String>},
 Confirm{change:ManagementPolicyChange,probe_proof:Option<String>,preview_token:String,confirm_policy_change:bool,confirm_native_warning:bool},
}
impl ManagementPolicyEditWire{
 fn validate(&self)->Result<()>{
  let (change,proof)=match self{
   Self::Preview{change,probe_proof}=>(*change,probe_proof),
   Self::Confirm{change,probe_proof,preview_token,confirm_policy_change,..}=>{
    ensure!(*confirm_policy_change&&cloudsync_base::model::valid_hash(preview_token)&&preview_token.bytes().any(|b|b!=b'0'),"explicit matching policy preview confirmation required");(*change,probe_proof)
   }
  };
  change.validate()?;
  ensure!(change.required_probe().is_some()==proof.is_some(),"policy edit requires exact matching probe receipt or no probe field");
  ensure!(proof.as_ref().is_none_or(|p|cloudsync_base::model::valid_hash(p)&&p.bytes().any(|b|b!=b'0')),"probe receipt invalid");Ok(())
 }
}
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct PolicyEditCommand{
 pub expected_control_generation:u64,
 pub expected_revision:u64,
 pub expected_split_revision:u64,
 pub target:Option<String>,
 pub edit:PolicyEditWire,
}
impl PolicyEditCommand{
 #[doc(hidden)] pub fn validate_wire(&self)->Result<()>{
  ensure!(self.target.is_none(),"ordinary management is a workspace-wide request");
  if let PolicyEditWire::History{request}=&self.edit{
   if !matches!(request,HistoryEditWire::Observe){ensure!(self.expected_control_generation>0&&self.expected_revision>0,"actual history inventory requires current positive owner policy");}
   let hex_id=|s:&str|cloudsync_base::model::valid_hash(s)&&s.bytes().any(|b|b!=b'0');
   match request{
    HistoryEditWire::ListVersions{logical_id,cursor,limit}=>ensure!((1..=32).contains(limit)&&logical_id.as_deref().is_none_or(hex_id)&&cursor.as_ref().is_none_or(|c|!c.is_empty()&&c.len()<=85),"history list page request invalid"),
    HistoryEditWire::PreviewVersion{logical_id,version_token}=>ensure!(hex_id(logical_id)&&hex_id(version_token),"exact history logical/version identity required"),
    _=>{},
   }
   if let HistoryEditWire::Purge{preview_token,confirm_irreversible}=request{
    ensure!(*confirm_irreversible&&cloudsync_base::model::valid_hash(preview_token)&&preview_token.bytes().any(|b|b!=b'0'),"irreversible owned history deletion confirmation required");
   }
  }
  if let PolicyEditWire::Recycle{request}=&self.edit{
   if !matches!(request,RecycleEditWire::Observe){ensure!(self.expected_control_generation>0&&self.expected_revision>0,"actual recycle inventory requires current positive owner policy");}
   request.validate()?;
  }
  if matches!(self.edit,PolicyEditWire::ObserveChecksumCompatibility|PolicyEditWire::SetChecksumCompatibility{..}){ensure!(self.expected_control_generation>0&&self.expected_revision>0,"checksum preference requires current positive owner policy")}
  if matches!(self.edit,PolicyEditWire::InitializeOwnerPolicy){ensure!((self.expected_control_generation,self.expected_revision,self.expected_split_revision)==(0,0,0),"initial seed requires exact absent generation")}
  if let PolicyEditWire::InitialRoutePromotion{request}=&self.edit{
   let revisions=(self.expected_control_generation,self.expected_revision,self.expected_split_revision);
   match request{
    InitialRoutePromotionEditWire::Observe=>ensure!(revisions==(0,0,0),"initial route observation has no authority revisions"),
    InitialRoutePromotionEditWire::Preview{selection}=>{selection.validate()?;ensure!(revisions==(0,0,0)||revisions.0>0&&revisions.1>0,"initial route preview requires exact current policy")},
    InitialRoutePromotionEditWire::Confirm{selection,preview_token,confirm_layout_activation}=>{selection.validate()?;ensure!(*confirm_layout_activation&&cloudsync_base::model::valid_hash(preview_token)&&preview_token.bytes().any(|b|b!=b'0')&&(revisions==(0,0,0)||revisions.0>0&&revisions.1>0),"explicit initial route activation confirmation required")},
   }
  }
  if let PolicyEditWire::Qualification{request}=&self.edit{ensure!(self.expected_control_generation>0&&self.expected_revision>0,"qualification requires current positive policy generation");request.validate()?;}
  if let PolicyEditWire::ManagementPolicy{request}=&self.edit{ensure!(self.expected_control_generation>0&&self.expected_revision>0,"policy edit requires current positive owner generation");request.validate()?;}
  Ok(())
 }
}
/// A complete, independently verified selected-origin inventory is required.
 /// The shared planner owns group membership/count/size/retention semantics.
 /// This layer exposes bounded UI rows and correlates commands with fresh
 /// actual owner observations, not raw provider locators.
 #[doc(hidden)] pub struct RecycleOwnerInventory<'a>{
  scope:[u8;32],owner:[u8;32],revisions:(u64,u64,u64),
  origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,
  status:cloudsync_base::remote_recycle::RecycleStatus,
  inventory:&'a cloudsync_base::remote_recycle::RecycleGroupInventory,
  all:cloudsync_base::remote_recycle::RecyclePurgePreview,
 }
 #[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
 #[serde(tag="selection",rename_all="snake_case",deny_unknown_fields)]
 pub(crate) enum RecycleOwnerSelection{All,Group{group_token:String}}
 #[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
 #[serde(deny_unknown_fields)]
 #[doc(hidden)] pub struct RecycleOwnerPurgePreview{
  pub origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,
  pub selection:RecycleOwnerSelection,
  pub deletion_preview:cloudsync_base::remote_recycle::RecyclePurgePreview,
  pub expected_control_generation:u64,pub expected_revision:u64,pub expected_split_revision:u64,
  pub irreversible_confirmation_required:bool,pub preview_token:String,
 }
 #[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
 #[serde(deny_unknown_fields)]
 pub(crate) struct RecycleOwnerRestorePreview{
  pub origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,pub group_token:String,
  pub alternate_restore_relative:Option<String>,pub members:usize,pub stored_bytes:Option<u64>,
  pub current_target_relative:String,pub expected_control_generation:u64,pub expected_revision:u64,pub expected_split_revision:u64,
  pub restore_preflight:String,pub preview_token:String,
 }
 impl<'a> RecycleOwnerInventory<'a>{
  #[allow(clippy::too_many_arguments)]
  #[doc(hidden)] pub fn from_actual_owner(scope:[u8;32],owner:[u8;32],revisions:(u64,u64,u64),
   origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,current:RecyclePolicyInput,
   native:cloudsync_base::remote_recycle::RecycleAdvertisement,
   actual:Option<cloudsync_base::remote_recycle::ScopedRecycleCapabilities>,
   owned:Option<cloudsync_base::remote_recycle::ScopedOwnedRecycleCapabilities>,
   view:cloudsync_base::remote_recycle::RecycleViewOrigin,
   inventory:&'a cloudsync_base::remote_recycle::RecycleGroupInventory)->Result<Self>{
   use cloudsync_base::remote_recycle as r;
   ensure!(scope!=[0;32]&&owner!=[0;32]&&revisions.0>0,"recycle inventory owner unavailable");
   inventory.require_binding(scope,owner,origin)?;
   let status=r::recycle_status_for_strategy(false,scope,native,actual,owned,current.recycle_strategy,current.recycle_enabled,view);
   ensure!(match origin{
    r::RecycledGroupOrigin::Native=>matches!(status.view,r::RecycleViewOrigin::NativeScopedInventory|r::RecycleViewOrigin::OwnedNativeReceiptIndex),
    r::RecycledGroupOrigin::Managed=>status.view==r::RecycleViewOrigin::ManagedScopedInventory,
   },"recycle origin inventory unavailable");
   let all=inventory.purge_preview(&r::RecyclePurgeSelection::All)?;
   Ok(Self{scope,owner,revisions,origin,status,inventory,all})
  }
  #[doc(hidden)] pub fn inventory_digest(&self)->&str{&self.all.digest}
  fn correlate(&self,domain:&str,value:impl serde::Serialize)->Result<String>{
   Ok(blake3::hash(&serde_json::to_vec(&(domain,self.scope,self.owner,self.revisions,self.origin,self.all.digest.as_str(),value))?).to_hex().to_string())
  }
  fn group_token(&self,record:&cloudsync_base::remote_recycle::RecycledGroupRecord)->Result<String>{
   self.correlate("CS/recycle-owner-group/v1",&record.group_op)
  }
  fn group_for_token(&self,token:&str)->Result<&cloudsync_base::remote_recycle::RecycledGroupRecord>{
   for record in self.inventory.records(){
    if self.group_token(record)?==token{return Ok(record)}
   }
   anyhow::bail!("recycle group observation changed")
  }
  fn require_revision(&self,command:&PolicyEditCommand)->Result<()>{
   ensure!(command.target.is_none()&&(command.expected_control_generation,command.expected_revision,command.expected_split_revision)==self.revisions,
    "recycle inventory policy revision changed");Ok(())
  }
  pub(crate) fn list(&self,command:&PolicyEditCommand)->Result<serde_json::Value>{
   use cloudsync_base::remote_history::HistoryGroupMember;
   self.require_revision(command)?;
   let PolicyEditWire::Recycle{request:RecycleEditWire::List{origin,cursor,limit}}=&command.edit else{anyhow::bail!("recycle list command expected")};
   ensure!(*origin==self.origin&&(1..=128).contains(limit),"recycle page origin or limit changed");
   let len=self.inventory.records().len();
   let start=if let Some(cursor)=cursor{
    let (index,digest)=recycle_cursor_parts(cursor)?;
    ensure!(self.correlate("CS/recycle-owner-page/v1",index)?==digest,"recycle page inventory changed");
    usize::try_from(index)?
   }else{0};
   ensure!(start<=len,"recycle page offset invalid");
   let end=start.saturating_add(*limit as usize).min(len);
   let mut rows=Vec::with_capacity(end-start);
   for record in &self.inventory.records()[start..end]{
    let current=record.plan.members.iter().find_map(|member|match member{HistoryGroupMember::Current(v)=>Some(v),_=>None})
      .context("recycle group current member missing")?;
    let (members,stored_bytes)=record.stored_summary()?;
    rows.push(serde_json::json!({"group_token":self.group_token(record)?,"origin":self.origin,
      "relative":current.relative,"members":members,"stored_bytes":stored_bytes,"recycled_unix_ms":record.confirmed_unix_ms}));
   }
   let next=if end<len{let i=u64::try_from(end)?;Some(format!("{i:016x}:{}",self.correlate("CS/recycle-owner-page/v1",i)?))}else{None};
   Ok(serde_json::json!({"origin":self.origin,"view":self.status.view,"recycle_inventory_qualified":true,
    "rows":rows,"next_cursor":next,"groups":self.all.groups,"members":self.all.members,"stored_bytes":self.all.stored_bytes,
    "expected_control_generation":self.revisions.0,"expected_revision":self.revisions.1,"expected_split_revision":self.revisions.2}))
  }
  pub(crate) fn group_metadata(&self,command:&PolicyEditCommand)->Result<serde_json::Value>{
   use cloudsync_base::{remote_recycle as r,remote_history::HistoryGroupMember};
   self.require_revision(command)?;
   let PolicyEditWire::Recycle{request:RecycleEditWire::PreviewGroup{origin,group_token}}=&command.edit else{
    anyhow::bail!("recycle group metadata command expected")};
   ensure!(*origin==self.origin,"recycle group metadata origin changed");
   let record=self.group_for_token(group_token)?;
   let current=record.plan.members.iter().find_map(|member|match member{HistoryGroupMember::Current(v)=>Some(v),_=>None})
      .context("recycle group current member missing")?;
   let (members,stored_bytes)=record.stored_summary()?;
   let ops=match self.origin{r::RecycledGroupOrigin::Native=>self.status.native_operations,r::RecycledGroupOrigin::Managed=>self.status.managed_operations};
   // Metadata alone is not a content preview or logical decoder. Actual
   // range preview must use a qualified decoder and selected receipt.
   Ok(serde_json::json!({"origin":self.origin,"view":self.status.view,"group_token":group_token,
      "relative":current.relative,"members":members,"stored_bytes":stored_bytes,"recycled_unix_ms":record.confirmed_unix_ms,"content_preview_qualified":false,
      "restore_qualified":ops.restore==r::RecycleOpEvidence::Qualified,
      "permanent_delete_qualified":ops.permanent_delete==r::RecycleOpEvidence::Qualified,
      "expected_control_generation":self.revisions.0,"expected_revision":self.revisions.1,"expected_split_revision":self.revisions.2}))
  }
  /// One thin common owner read/preview dispatcher. Adapter-specific code
  /// only supplies freshly qualified census and deterministic native restore
  /// preflight; no duplicate per-provider UI planning. No mutation possible.
  #[doc(hidden)] pub fn observe_command(&self,command:&PolicyEditCommand,
   actual_restore_preflight:impl FnOnce(&cloudsync_base::remote_recycle::RecycledGroupRecord,
    &cloudsync_base::remote_history::HistoryGroupRestorePlan)->Result<[u8;32]>)->Result<PolicyResult>{
   let snapshot=match &command.edit{
    PolicyEditWire::Recycle{request:RecycleEditWire::List{..}}=>self.list(command)?,
    PolicyEditWire::Recycle{request:RecycleEditWire::PreviewGroup{..}}=>self.group_metadata(command)?,
    PolicyEditWire::Recycle{request:RecycleEditWire::PreviewEmpty{..}|RecycleEditWire::PreviewPermanentDelete{..}}=>
     serde_json::to_value(self.preview_purge(command)?)?,
    PolicyEditWire::Recycle{request:RecycleEditWire::PreviewRestore{..}}=>
     serde_json::to_value(self.preview_restore(command,actual_restore_preflight)?)?,
    _=>anyhow::bail!("recycle command is not a qualified observation"),
   };
   Ok(PolicyResult::RecycleObserved{snapshot})
  }
  fn selection(&self,selection:&RecycleOwnerSelection)->Result<cloudsync_base::remote_recycle::RecyclePurgeSelection>{
   use cloudsync_base::remote_recycle as r;
   Ok(match selection{
    RecycleOwnerSelection::All=>r::RecyclePurgeSelection::All,
    RecycleOwnerSelection::Group{group_token}=>r::RecyclePurgeSelection::Group{group_op:self.group_for_token(group_token)?.group_op.clone()},
   })
  }
  fn restore_plan_material<'b>(&'b self,origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,group_token:&str,
    alternate:Option<&str>)->Result<(&'b cloudsync_base::remote_recycle::RecycledGroupRecord,cloudsync_base::remote_history::HistoryGroupRestorePlan)>{
   use cloudsync_base::{remote_recycle as r,remote_history as h};
   ensure!(origin==self.origin,"recycle restore origin changed");
   let ops=match origin{r::RecycledGroupOrigin::Native=>self.status.native_operations,r::RecycledGroupOrigin::Managed=>self.status.managed_operations};
   ensure!(ops.restore==r::RecycleOpEvidence::Qualified,"exact origin restore unqualified");
   let record=self.group_for_token(group_token)?;
   let choice=match alternate{None=>h::GroupRestoreChoice::Original,Some(relative)=>h::GroupRestoreChoice::Alternate{relative:relative.into(),explicit_user_choice:true}};
   let plan=record.plan.restore_plan(choice)?;
   Ok((record,plan))
  }
  fn seal_restore_preview(&self,record:&cloudsync_base::remote_recycle::RecycledGroupRecord,
    plan:&cloudsync_base::remote_history::HistoryGroupRestorePlan,group_token:&str,alternate:Option<&str>,preflight:[u8;32])
    ->Result<RecycleOwnerRestorePreview>{
   ensure!(preflight!=[0;32],"actual restore destination proof unavailable");
   let (members,stored_bytes)=record.stored_summary()?;
   let current_target_relative=plan.target_relatives.last().context("recycle group current restore target absent")?.clone();
   let mut preview=RecycleOwnerRestorePreview{origin:self.origin,group_token:group_token.into(),alternate_restore_relative:alternate.map(str::to_owned),
     members,stored_bytes,current_target_relative,expected_control_generation:self.revisions.0,
     expected_revision:self.revisions.1,expected_split_revision:self.revisions.2,
     restore_preflight:blake3::Hash::from_bytes(preflight).to_hex().to_string(),preview_token:String::new()};
   preview.preview_token=self.correlate("CS/recycle-owner-restore/v2",(&self.status,&preview,&plan,preflight))?;
   Ok(preview)
  }
  pub(crate) fn preview_restore(&self,command:&PolicyEditCommand,
   actual_preflight:impl FnOnce(&cloudsync_base::remote_recycle::RecycledGroupRecord,
    &cloudsync_base::remote_history::HistoryGroupRestorePlan)->Result<[u8;32]>)->Result<RecycleOwnerRestorePreview>{
   self.require_revision(command)?;
   let PolicyEditWire::Recycle{request:RecycleEditWire::PreviewRestore{origin,group_token,alternate_relative}}=&command.edit else{
    anyhow::bail!("recycle restore preview command expected")};
   let (record,plan)=self.restore_plan_material(*origin,group_token,alternate_relative.as_deref())?;
   // Actual read-only deterministic no-clobber/provider predecessor proof.
   let proof=actual_preflight(record,&plan)?;
   self.seal_restore_preview(record,&plan,group_token,alternate_relative.as_deref(),proof)
  }
  /// Correlate confirmed intent with fresh complete inventory only. The
  /// echoed proof is expectation, NOT native evidence. To avoid duplicating
  /// a per-member metadata traversal, common restore_group_from_observed
  /// performs the one fresh actual target/predecessor preflight, compares
  /// this expected digest, and only then may begin/arm the durable group.
  #[doc(hidden)] pub fn confirmed_restore_intent(&self,command:&PolicyEditCommand)
    ->Result<(cloudsync_base::remote_recycle::RecycledGroupRecord,cloudsync_base::remote_history::HistoryGroupRestorePlan,[u8;32])>{
   self.require_revision(command)?;
   command.validate_wire()?;
   let PolicyEditWire::Recycle{request:RecycleEditWire::Restore{origin,group_token,alternate_relative,preview_token,restore_preflight}}=&command.edit else{
    anyhow::bail!("recycle restore command expected")};
   let (record,plan)=self.restore_plan_material(*origin,group_token,alternate_relative.as_deref())?;
   let expected=*blake3::Hash::from_hex(restore_preflight)?.as_bytes();
   let preview=self.seal_restore_preview(record,&plan,group_token,alternate_relative.as_deref(),expected)?;
   ensure!(&preview.preview_token==preview_token,"recycle restore preview changed");
   Ok((record.clone(),plan,expected))
  }
  fn purge_preview_for(&self,selection:RecycleOwnerSelection)->Result<RecycleOwnerPurgePreview>{
   use cloudsync_base::remote_recycle as r;
   let ops=match self.origin{r::RecycledGroupOrigin::Native=>self.status.native_operations,r::RecycledGroupOrigin::Managed=>self.status.managed_operations};
   ensure!(ops.permanent_delete==r::RecycleOpEvidence::Qualified&&(!matches!(&selection,RecycleOwnerSelection::All)||ops.purge==r::RecycleOpEvidence::Qualified),
     "exact origin permanent deletion unqualified");
   let chosen=self.selection(&selection)?;
   let deletion_preview=if matches!(&selection,RecycleOwnerSelection::All){self.all.clone()}else{self.inventory.purge_preview(&chosen)?};
   let mut result=RecycleOwnerPurgePreview{origin:self.origin,selection,deletion_preview,
      expected_control_generation:self.revisions.0,expected_revision:self.revisions.1,expected_split_revision:self.revisions.2,
      irreversible_confirmation_required:true,preview_token:String::new()};
   result.preview_token=self.correlate("CS/recycle-owner-permanent/v1",(&self.status,&result))?;
   Ok(result)
  }
  #[doc(hidden)] pub fn preview_purge(&self,command:&PolicyEditCommand)->Result<RecycleOwnerPurgePreview>{
   self.require_revision(command)?;
   let (origin,selection)=match &command.edit{
    PolicyEditWire::Recycle{request:RecycleEditWire::PreviewEmpty{origin}}=>(*origin,RecycleOwnerSelection::All),
    PolicyEditWire::Recycle{request:RecycleEditWire::PreviewPermanentDelete{origin,group_token}}=>(*origin,RecycleOwnerSelection::Group{group_token:group_token.clone()}),
    _=>anyhow::bail!("recycle purge preview command expected"),
   };
   ensure!(origin==self.origin,"recycle inventory origin changed");self.purge_preview_for(selection)
  }
  /// The actual owner must rebuild Self from fresh independent inventory
  /// and reverify the native/owned qualification immediately before calling.
  /// The returned records feed the common durable group lifecycle only.
  #[doc(hidden)] pub fn confirmed_purge_plan(&self,command:&PolicyEditCommand)->Result<(cloudsync_base::remote_recycle::RecyclePurgeSelection,cloudsync_base::remote_recycle::RecyclePurgePreview)>{
   self.require_revision(command)?;
   let (origin,selection,token,confirmed)=match &command.edit{
    PolicyEditWire::Recycle{request:RecycleEditWire::Empty{origin,preview_token,confirm_irreversible}}=>(*origin,RecycleOwnerSelection::All,preview_token,*confirm_irreversible),
    PolicyEditWire::Recycle{request:RecycleEditWire::PermanentDelete{origin,group_token,preview_token,confirm_irreversible}}=>(*origin,RecycleOwnerSelection::Group{group_token:group_token.clone()},preview_token,*confirm_irreversible),
    _=>anyhow::bail!("recycle permanent deletion command expected"),
   };
   ensure!(origin==self.origin&&confirmed,"recycle origin/irreversible confirmation changed");
   let actual=self.purge_preview_for(selection)?;
   ensure!(&actual.preview_token==token,"recycle purge preview changed");
   Ok((self.selection(&actual.selection)?,actual.deletion_preview))
  }
  pub(crate) fn confirmed_purge(&self,command:&PolicyEditCommand)->Result<Vec<cloudsync_base::remote_recycle::RecycledGroupRecord>>{
   let (selection,preview)=self.confirmed_purge_plan(command)?;
   self.inventory.confirmed_purge(&selection,&preview,true)
  }
 }

/// One in-process preview per actual live owner. This is correlation only:
/// the Gate must re-observe readiness and arm its durable synthetic probe
/// intent before any native I/O. Dropped/restarted owners lose the preview.
#[derive(Default)]
#[doc(hidden)] pub struct QualificationPreviewSlot{
 pending:Option<OwnerPreview<QualificationPurpose>>,
 management:Option<OwnerPreview<(ManagementPolicyChange,Option<String>,bool)>>,
 initial_route:Option<OwnerPreview<InitialRouteSelection>>,
 recent_qualification:Option<RecentQualification>,
}
struct RecentQualification{subject:[u8;32],proof:[u8;32],expires:Instant}
struct OwnerPreview<T>{
 nonce:[u8;32],binding:[u8;32],purpose:T,revisions:(u64,u64,u64),expires:Instant,
}
impl<T:PartialEq> OwnerPreview<T>{
 fn issue(purpose:T,binding:[u8;32],revisions:(u64,u64,u64))->Result<Self>{
  ensure!(binding!=[0;32],"qualified owner readiness unavailable");
  let mut nonce=[0u8;32];getrandom::fill(&mut nonce).map_err(|_|anyhow::anyhow!("owner preview token unavailable"))?;
  ensure!(nonce!=[0;32],"owner preview token unavailable");
  Ok(Self{nonce,binding,purpose,revisions,expires:Instant::now()+Duration::from_secs(120)})
 }
 fn matches(&self,purpose:&T,revisions:(u64,u64,u64),token:&str)->bool{
  Instant::now()<self.expires&&&self.purpose==purpose&&self.revisions==revisions&&hex::encode(self.nonce)==token
 }
}
/// Only a confirmed matching preview yields this receipt; still not a Gate
/// capability proof or authorization for any policy/group mutation.
#[doc(hidden)] pub struct ConfirmedQualification{nonce:[u8;32],purpose:QualificationPurpose,binding:[u8;32]}
impl ConfirmedQualification{
 #[doc(hidden)] pub fn nonce(&self)->[u8;32]{self.nonce}
 #[doc(hidden)] pub fn purpose(&self)->QualificationPurpose{self.purpose}
 #[doc(hidden)] pub fn binding(&self)->[u8;32]{self.binding}
}
impl QualificationPreviewSlot{
 #[doc(hidden)] pub fn invalidate(&mut self){self.pending=None;self.management=None;self.initial_route=None;}
 /// The existing actual live owner issues a single bounded read-only preview.
 /// Token matches the exact user selection, actual owner seal and revisions.
 #[doc(hidden)] pub fn issue_initial_route(&mut self,command:&PolicyEditCommand,binding:[u8;32])->Result<serde_json::Value>{
  command.validate_wire()?;
  let PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Preview{selection}}=&command.edit else{anyhow::bail!("initial route preview required")};
  self.invalidate();let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
  let preview=OwnerPreview::issue(*selection,binding,revisions)?;let nonce=preview.nonce;self.initial_route=Some(preview);
  Ok(serde_json::json!({"preview_token":hex::encode(nonce),"confirmation_required":true,"qualification_writes_after_confirm":true,
   "layout_irreversible":true,"experimental_packing":selection.pack,"selection":selection,"expires_seconds":120,
   "expected_control_generation":revisions.0,"expected_revision":revisions.1,"expected_split_revision":revisions.2}))
 }
 #[doc(hidden)] pub fn precheck_initial_route(&mut self,command:&PolicyEditCommand)->Result<()>{
  let matched=(||->Result<()>{command.validate_wire()?;
   let pending=self.initial_route.as_ref().context("initial route preview absent")?;
   let PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Confirm{selection,preview_token,..}}=&command.edit else{anyhow::bail!("initial route confirmation required")};
   ensure!(pending.matches(selection,(command.expected_control_generation,command.expected_revision,command.expected_split_revision),preview_token),"initial route preview stale");Ok(())})();
  if matched.is_err(){self.invalidate()}matched
 }
 #[doc(hidden)] pub fn consume_initial_route(&mut self,command:&PolicyEditCommand,binding:[u8;32])->Result<InitialRouteSelection>{
  self.precheck_initial_route(command)?;let preview=self.initial_route.take().context("initial route preview absent")?;
  ensure!(preview.binding==binding,"actual initial route owner/config/selection changed");Ok(preview.purpose)
 }
 /// Only a positively settled actual probe and writer release may call this.
 /// This memory window supplements (never replaces) the durable Gate receipt,
 /// and disappears when the actual owner exits or a new probe is initiated.
 #[doc(hidden)] pub fn remember_qualification(&mut self,subject:[u8;32],proof:[u8;32])->Result<()>{
  ensure!(subject!=[0;32]&&proof!=[0;32],"actual qualification receipt absent");
  self.recent_qualification=Some(RecentQualification{subject,proof,expires:Instant::now()+Duration::from_secs(600)});Ok(())
 }
 pub(crate) fn require_recent_qualification(&self,subject:[u8;32],proof:&str)->Result<()>{
  let actual=self.recent_qualification.as_ref().context("fresh qualification receipt required")?;
  ensure!(Instant::now()<actual.expires&&subject==actual.subject&&hex::encode(actual.proof)==proof,"qualification receipt stale or policy/owner changed");Ok(())
 }
 pub(crate) fn consume_recent_qualification(&mut self,subject:[u8;32],proof:&str)->Result<()>{
  let result=self.require_recent_qualification(subject,proof);self.recent_qualification=None;result
 }
 /// Match the live preview token/shape before acquiring a remote writer.
 /// This is only an early rejection fence; consume still requires actual
 /// newly observed native scope and config/readiness seal under that writer.
 #[doc(hidden)] pub fn precheck_confirmation(&mut self,command:&PolicyEditCommand)->Result<()>{
  let matched=(||->Result<()>{command.validate_wire()?;
   let pending=self.pending.as_ref().context("qualification preview absent")?;
   let PolicyEditWire::Qualification{request:QualificationEditWire::Confirm{purpose,preview_token,..}}=&command.edit else{anyhow::bail!("qualification confirmation required")};
   ensure!(Instant::now()<pending.expires&&pending.purpose==*purpose&&pending.revisions==(command.expected_control_generation,command.expected_revision,command.expected_split_revision)&&hex::encode(pending.nonce)==*preview_token,"qualification confirmation stale");Ok(())})();
  if matched.is_err(){self.invalidate();}matched
 }

 /// `binding` is the actual owner's current deterministic readiness seal,
 /// including exact storage/config/owner identity. It is never from UI JSON.
 #[doc(hidden)] pub fn issue(&mut self,command:&PolicyEditCommand,binding:[u8;32])->Result<serde_json::Value>{
  command.validate_wire()?;
  let PolicyEditWire::Qualification{request:QualificationEditWire::Preview{purpose}}=&command.edit else{anyhow::bail!("qualification preview required")};
  self.invalidate();self.recent_qualification=None;
  let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
  let pending=OwnerPreview::issue(*purpose,binding,revisions)?;let nonce=pending.nonce;
  self.pending=Some(pending);
  Ok(serde_json::json!({"purpose":purpose,"preview_token":hex::encode(nonce),"confirmation_required":true,"synthetic_probe_only":true,"changes_policy":false,"expected_control_generation":revisions.0,"expected_revision":revisions.1,"expected_split_revision":revisions.2,"expires_seconds":120}))
 }
 /// Consume exactly once, including a stale or malformed confirmation. The
 /// caller supplies a freshly re-observed Gate seal; a token alone is useless.
 #[doc(hidden)] pub fn consume(&mut self,command:&PolicyEditCommand,binding:[u8;32])->Result<ConfirmedQualification>{
  let pending=self.pending.take().context("qualification preview absent or already used")?;
  command.validate_wire()?;
  let PolicyEditWire::Qualification{request:QualificationEditWire::Confirm{purpose,preview_token,..}}=&command.edit else{anyhow::bail!("qualification confirmation required")};
  ensure!(Instant::now()<pending.expires&&pending.binding==binding&&binding!=[0;32]&&pending.purpose==*purpose&&pending.revisions==(command.expected_control_generation,command.expected_revision,command.expected_split_revision)&&hex::encode(pending.nonce)==*preview_token,"qualification preview stale; request a new observation");
  Ok(ConfirmedQualification{nonce:pending.nonce,purpose:*purpose,binding})
 }
}
/// A matching policy preview can only authorize a fresh actual owner
/// recheck. A probe receipt or nonce by itself is not a policy mutation grant.
#[doc(hidden)] pub struct ConfirmedManagementPolicy{
 nonce:[u8;32],binding:[u8;32],change:ManagementPolicyChange,probe_proof:Option<String>,native_warning_confirmed:bool,
}
impl ConfirmedManagementPolicy{
 #[doc(hidden)] pub fn nonce(&self)->[u8;32]{self.nonce}
 #[doc(hidden)] pub fn binding(&self)->[u8;32]{self.binding}
 #[doc(hidden)] pub fn change(&self)->ManagementPolicyChange{self.change}
 #[doc(hidden)] pub fn probe_proof(&self)->Option<&str>{self.probe_proof.as_deref()}
 #[doc(hidden)] pub fn native_warning_confirmed(&self)->bool{self.native_warning_confirmed}
}
impl QualificationPreviewSlot{
 #[doc(hidden)] pub fn issue_management(&mut self,command:&PolicyEditCommand,binding:[u8;32],native_warning_required:bool)->Result<serde_json::Value>{
  self.invalidate();command.validate_wire()?;
  let PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Preview{change,probe_proof}}=&command.edit else{anyhow::bail!("management policy preview required")};
  let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
  let pending=OwnerPreview::issue((*change,probe_proof.clone(),native_warning_required),binding,revisions)?;
  let nonce=pending.nonce;self.management=Some(pending);
  Ok(serde_json::json!({"change":change,"probe_proof":probe_proof,"preview_token":hex::encode(nonce),"confirmation_required":true,"native_warning_required":native_warning_required,"changes_policy":true,"deletes_payload":false,"expected_control_generation":revisions.0,"expected_revision":revisions.1,"expected_split_revision":revisions.2,"expires_seconds":120}))
 }
 #[doc(hidden)] pub fn precheck_management(&mut self,command:&PolicyEditCommand)->Result<()>{
  let matched=(||->Result<()>{command.validate_wire()?;
   let pending=self.management.as_ref().context("management policy preview absent")?;
   let PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Confirm{change,probe_proof,preview_token,confirm_native_warning,..}}=&command.edit else{anyhow::bail!("management policy confirmation required")};
   ensure!(pending.matches(&(*change,probe_proof.clone(),*confirm_native_warning),(command.expected_control_generation,command.expected_revision,command.expected_split_revision),preview_token),"management policy confirmation stale");Ok(())})();
  if matched.is_err(){self.invalidate();}matched
 }
 #[doc(hidden)] pub fn consume_management(&mut self,command:&PolicyEditCommand,binding:[u8;32])->Result<ConfirmedManagementPolicy>{
  self.precheck_management(command)?;
  let pending=self.management.take().context("management policy preview consumed")?;
  ensure!(pending.binding==binding&&binding!=[0;32],"actual management policy readiness changed");
  Ok(ConfirmedManagementPolicy{nonce:pending.nonce,binding:pending.binding,change:pending.purpose.0,probe_proof:pending.purpose.1,native_warning_confirmed:pending.purpose.2})
 }
}
#[derive(serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRequest{endpoint:[u8;32],id:[u8;16],command:PolicyEditCommand}
/// One shared read-only presentation of a genuinely complete owned archive
/// inventory. This is not provider-native history, restore or payload preview.
#[doc(hidden)] pub fn observe_owned_history_versions(command:&PolicyEditCommand,scope:[u8;32],owner:[u8;32],
 inventory:&cloudsync_base::remote_history::HistoryInventory)->Result<serde_json::Value>{
 command.validate_wire()?;inventory.require_binding(scope,owner)?;
 let parse=|v:&str|->Result<[u8;32]>{::hex::decode(v)?.try_into().map_err(|_|anyhow::anyhow!("history logical identity extent"))};
 let mut result=match &command.edit{
  PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id,cursor,limit}}=>{
   let page=inventory.list_versions(logical_id.as_deref().map(parse).transpose()?,cursor.as_deref(),*limit)?;
   serde_json::to_value(page)?
  }
  PolicyEditWire::History{request:HistoryEditWire::PreviewVersion{logical_id,version_token}}=>{
   let row=inventory.preview_version(parse(logical_id)?,version_token)?;
   serde_json::json!({"version":row,"complete_owned_inventory":true,"content_preview_available":false,"inventory_digest":inventory.purge_preview()?.digest})
  }
  _=>anyhow::bail!("history version observation command differs"),
 };
 let reply=result.as_object_mut().context("history metadata response shape")?;
 reply.insert("expected_control_generation".into(),command.expected_control_generation.into());
 reply.insert("expected_revision".into(),command.expected_revision.into());
 reply.insert("expected_split_revision".into(),command.expected_split_revision.into());
 Ok(result)
}

/// Explicit browse paging options for bounded as-of snapshots.
/// `refresh: true` invalidates any cached snapshot for the scope and forces a
/// fresh bounded scope observation (never reusing a stale cursor).
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub(crate) struct BrowsePageOptions{
 pub refresh:bool,
}
impl BrowsePageOptions{
 pub(crate) const fn cached()->Self{Self{refresh:false}}
 pub(crate) const fn refresh()->Self{Self{refresh:true}}
}

struct HistoryBrowsePayload{
 snapshot:cloudsync_base::remote_history::HistoryMetadataSnapshot,
 subject:String,
 sequence:u64,
 revisions:(u64,u64,u64),
}

struct RecycleBrowsePayload{
 inventory:cloudsync_base::remote_recycle::RecycleGroupInventory,
 scope:[u8;32],
 owner:[u8;32],
 revisions:(u64,u64,u64),
 origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,
 view:cloudsync_base::remote_recycle::RecycleViewOrigin,
 all:cloudsync_base::remote_recycle::RecyclePurgePreview,
 cursor_digest:String,
}
impl RecycleBrowsePayload{
 fn correlate_group(&self,record:&cloudsync_base::remote_recycle::RecycledGroupRecord)->Result<String>{
  Ok(blake3::hash(&serde_json::to_vec(&(
   "CS/recycle-owner-group/v1",self.scope,self.owner,self.revisions,self.origin,self.all.digest.as_str(),&record.group_op
  ))?).to_hex().to_string())
 }
 fn page_cursor(&self,index:u64)->Result<String>{
  let seal=blake3::hash(&serde_json::to_vec(&(
   "CS/recycle-browse-page/v1",self.scope,self.owner,self.revisions,self.origin,self.cursor_digest.as_str(),index
  ))?).to_hex().to_string();
  cloudsync_base::remote_recycle::inventory_cursor(index,&seal)
 }
 fn list_page(&self,command:&PolicyEditCommand)->Result<serde_json::Value>{
  use cloudsync_base::remote_history::HistoryGroupMember;
  command.validate_wire()?;
  ensure!(
   command.target.is_none()
    &&(command.expected_control_generation,command.expected_revision,command.expected_split_revision)==self.revisions,
   "recycle browse policy revision changed"
  );
  let PolicyEditWire::Recycle{request:RecycleEditWire::List{origin,cursor,limit}}=&command.edit else{
   anyhow::bail!("recycle list command expected")
  };
  ensure!(*origin==self.origin&&(1..=128).contains(limit),"recycle page origin or limit changed");
  let len=self.inventory.records().len();
  let start=if let Some(c)=cursor{
   let (index,digest)=recycle_cursor_parts(c)?;
   let expected=self.page_cursor(index)?;
   ensure!(expected.ends_with(digest)&&expected.as_str()==c.as_str(),"recycle browse cursor changed with snapshot");
   usize::try_from(index)?
  }else{0};
  ensure!(start<=len,"recycle page offset invalid");
  let end=start.saturating_add(*limit as usize).min(len);
  let mut rows=Vec::with_capacity(end-start);
  for record in &self.inventory.records()[start..end]{
   let current=record.plan.members.iter().find_map(|member|match member{HistoryGroupMember::Current(v)=>Some(v),_=>None})
    .context("recycle group current member missing")?;
   let (members,stored_bytes)=record.stored_summary()?;
   rows.push(serde_json::json!({
    "group_token":self.correlate_group(record)?,"origin":self.origin,
    "relative":current.relative,"members":members,"stored_bytes":stored_bytes,"recycled_unix_ms":record.confirmed_unix_ms
   }));
  }
  let next=if end<len{Some(self.page_cursor(u64::try_from(end)?)?)}else{None};
  Ok(serde_json::json!({
   "origin":self.origin,"view":self.view,"recycle_inventory_qualified":true,
   "rows":rows,"next_cursor":next,"groups":self.all.groups,"members":self.all.members,"stored_bytes":self.all.stored_bytes,
   "expected_control_generation":self.revisions.0,"expected_revision":self.revisions.1,"expected_split_revision":self.revisions.2
  }))
 }
}

struct RecycleStatusBrowsePayload{
 snapshot_json:Vec<u8>,
 revisions:(u64,u64,u64),
 binding:String,
 origin_label:String,
}

/// Bounded per-owner as-of browse snapshot manager for history and recycle
/// paged browsing.
///
/// Safety invariants:
/// - Strictly read-only presentation state: zero file payload hydration, zero
///   open file handles or SQLite transactions retained between pages, and zero
///   extra scans/locks/hashes on normal file sync paths.
/// - First page performs the bounded scope observation and binds the snapshot
///   to `(owner, workspace, scope, epoch)` + random-nonce `cursor_digest`.
/// - Subsequent pages serve directly from the bound snapshot without repeating
///   the full NTFS/scope sweep.
/// - Explicit `refresh: true`, epoch/revision change, cursor digest mismatch,
///   or TTL expiry invalidates/rejects stale views rather than silently
///   skipping or fabricating rows.
/// - Write/delete/restore/overwrite paths NEVER consume snapshot rows as
///   authorization; they continue to require fresh live owner verification and
///   call `invalidate_for_mutation`.
pub(crate) struct BrowseSnapshotManager{
 history:cloudsync_base::snapshot_policy::BrowseSnapshotCache<HistoryBrowsePayload>,
 recycle:cloudsync_base::snapshot_policy::BrowseSnapshotCache<RecycleBrowsePayload>,
 recycle_status:cloudsync_base::snapshot_policy::BrowseSnapshotCache<RecycleStatusBrowsePayload>,
}
impl Default for BrowseSnapshotManager{
 fn default()->Self{
  Self{
   history:cloudsync_base::snapshot_policy::BrowseSnapshotCache::with_defaults(),
   recycle:cloudsync_base::snapshot_policy::BrowseSnapshotCache::with_defaults(),
   recycle_status:cloudsync_base::snapshot_policy::BrowseSnapshotCache::with_defaults(),
  }
 }
}
impl BrowseSnapshotManager{
 pub(crate) fn new(limits:cloudsync_base::snapshot_policy::BrowseSnapshotLimits)->Result<Self>{
  Ok(Self{
   history:cloudsync_base::snapshot_policy::BrowseSnapshotCache::new(limits)?,
   recycle:cloudsync_base::snapshot_policy::BrowseSnapshotCache::new(limits)?,
   recycle_status:cloudsync_base::snapshot_policy::BrowseSnapshotCache::new(limits)?,
  })
 }
 pub(crate) fn history_stats(&self)->cloudsync_base::snapshot_policy::BrowseSnapshotStats{self.history.stats()}
 pub(crate) fn recycle_stats(&self)->cloudsync_base::snapshot_policy::BrowseSnapshotStats{self.recycle.stats()}
 pub(crate) fn recycle_status_stats(&self)->cloudsync_base::snapshot_policy::BrowseSnapshotStats{self.recycle_status.stats()}
 pub(crate) fn history_len(&self)->usize{self.history.len()}
 pub(crate) fn recycle_len(&self)->usize{self.recycle.len()}
 pub(crate) fn recycle_status_len(&self)->usize{self.recycle_status.len()}
 pub(crate) fn history_total_bytes(&self)->usize{self.history.total_bytes()}
 pub(crate) fn recycle_total_bytes(&self)->usize{self.recycle.total_bytes()}
 pub(crate) fn recycle_status_total_bytes(&self)->usize{self.recycle_status.total_bytes()}
 pub(crate) fn clear(&mut self){
  self.history.clear();
  self.recycle.clear();
  self.recycle_status.clear();
 }
 pub(crate) fn purge_expired(&mut self,now:Instant)->usize{
  self.history.purge_expired(now)+self.recycle.purge_expired(now)+self.recycle_status.purge_expired(now)
 }
 fn recycle_scope_domain(scope:[u8;32],origin:cloudsync_base::remote_recycle::RecycledGroupOrigin)->[u8;32]{
  let tag=match origin{
   cloudsync_base::remote_recycle::RecycledGroupOrigin::Native=>1u8,
   cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed=>2u8,
  };
  let mut h=blake3::Hasher::new_derive_key("CS/recycle-browse-scope/v1");
  h.update(&scope);h.update(&[tag]);
  *h.finalize().as_bytes()
 }
 fn recycle_status_scope_domain(scope:[u8;32])->[u8;32]{
  let mut h=blake3::Hasher::new_derive_key("CS/recycle-observe-status-scope/v1");
  h.update(&scope);
  *h.finalize().as_bytes()
 }
 fn history_subject(key:&cloudsync_base::snapshot_policy::BrowseSnapshotKey,revisions:(u64,u64,u64))->Result<String>{
  Ok(blake3::hash(&serde_json::to_vec(&(
   "CS/history-browse-subject/v1",key.owner,key.workspace,key.scope,key.epoch,revisions
  ))?).to_hex().to_string())
 }
 fn attach_snapshot_meta(
  reply:&mut serde_json::Map<String,serde_json::Value>,
  as_of_unix_ms:u64,
  epoch:u64,
  ttl_ms:u64,
  cached:bool,
  hit:bool,
  truncated:bool,
  degraded_reason:Option<cloudsync_base::snapshot_policy::BrowseDegradedReason>,
  row_count:Option<usize>,
  estimated_bytes:usize,
 ){
  reply.insert("as_of_unix_ms".into(),as_of_unix_ms.into());
  reply.insert("snapshot_epoch".into(),epoch.into());
  reply.insert("snapshot_ttl_ms".into(),ttl_ms.into());
  reply.insert("snapshot_cached".into(),cached.into());
  reply.insert("snapshot_hit".into(),hit.into());
  reply.insert("truncated".into(),truncated.into());
  reply.insert("degraded_reason".into(),serde_json::to_value(degraded_reason).unwrap_or(serde_json::Value::Null));
  if let Some(rows)=row_count{reply.insert("snapshot_rows".into(),(rows as u64).into());}
  reply.insert("snapshot_estimated_bytes".into(),(estimated_bytes as u64).into());
 }

 /// Must be called by mutation/delete/restore/purge paths so stale browse
 /// snapshots for the mutated scope are dropped immediately.
 pub(crate) fn invalidate_for_mutation(&mut self,owner:[u8;32],workspace:[u8;32],scope:[u8;32])->usize{
  use cloudsync_base::remote_recycle::RecycledGroupOrigin as O;
  let mut removed=self.history.invalidate_scope(owner,workspace,scope);
  removed+=self.recycle.invalidate_scope(owner,workspace,Self::recycle_scope_domain(scope,O::Native));
  removed+=self.recycle.invalidate_scope(owner,workspace,Self::recycle_scope_domain(scope,O::Managed));
  removed+=self.recycle_status.invalidate_scope(owner,workspace,Self::recycle_status_scope_domain(scope));
  removed
 }

 /// Invalidate all cached browse snapshots belonging to `(owner, workspace)`
 /// (for example on workspace switch `A -> B` or disconnect).
 pub(crate) fn invalidate_workspace(&mut self,owner:[u8;32],workspace:[u8;32])->usize{
  self.history.invalidate_workspace(owner,workspace)
   +self.recycle.invalidate_workspace(owner,workspace)
   +self.recycle_status.invalidate_workspace(owner,workspace)
 }

 pub(crate) fn require_history_not_older_epoch(
  &mut self,key:&cloudsync_base::snapshot_policy::BrowseSnapshotKey,now:Instant,
 )->Result<()>{
  self.history.require_not_older_epoch(key,now)
 }
 pub(crate) fn require_recycle_not_older_epoch(
  &mut self,owner:[u8;32],workspace:[u8;32],scope:[u8;32],
  origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,epoch:u64,now:Instant,
 )->Result<()>{
  let key=cloudsync_base::snapshot_policy::BrowseSnapshotKey::new(owner,workspace,Self::recycle_scope_domain(scope,origin),epoch)?;
  self.recycle.require_not_older_epoch(&key,now)
 }
 pub(crate) fn require_recycle_status_not_older_epoch(
  &mut self,owner:[u8;32],workspace:[u8;32],scope:[u8;32],epoch:u64,now:Instant,
 )->Result<()>{
  let key=cloudsync_base::snapshot_policy::BrowseSnapshotKey::new(owner,workspace,Self::recycle_status_scope_domain(scope),epoch)?;
  self.recycle_status.require_not_older_epoch(&key,now)
 }
 pub(crate) fn try_get_history_versions_page(
  &mut self,command:&PolicyEditCommand,key:cloudsync_base::snapshot_policy::BrowseSnapshotKey,now:Instant,
 )->Result<Option<serde_json::Value>>{
  command.validate_wire()?;
  key.validate()?;
  let PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id,cursor,limit}}=&command.edit else{
   anyhow::bail!("history list versions command expected")
  };
  let parse_logical=|v:&str|->Result<[u8;32]>{::hex::decode(v)?.try_into().map_err(|_|anyhow::anyhow!("history logical identity extent"))};
  let logical=logical_id.as_deref().map(parse_logical).transpose()?;
  let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
  let subject=Self::history_subject(&key,revisions)?;
  if let Some(entry)=self.history.get(&key,None,now){
   if entry.payload().revisions==revisions&&entry.payload().subject==subject{
    let page=entry.payload().snapshot.page(&subject,entry.payload().sequence,logical,cursor.as_deref(),*limit,now)?;
    let mut result=serde_json::to_value(page)?;
    let reply=result.as_object_mut().context("history metadata response shape")?;
    reply.insert("expected_control_generation".into(),revisions.0.into());
    reply.insert("expected_revision".into(),revisions.1.into());
    reply.insert("expected_split_revision".into(),revisions.2.into());
    Self::attach_snapshot_meta(
     reply,entry.as_of_unix_ms(),key.epoch,entry.ttl_ms(),true,true,
     entry.truncated(),entry.degraded_reason(),Some(entry.row_count()),entry.estimated_bytes(),
    );
    return Ok(Some(result));
   }
  }
  Ok(None)
 }
 pub(crate) fn try_get_recycle_list_page(
  &mut self,command:&PolicyEditCommand,owner:[u8;32],workspace:[u8;32],scope:[u8;32],
  epoch:u64,view:cloudsync_base::remote_recycle::RecycleViewOrigin,now:Instant,
 )->Result<Option<serde_json::Value>>{
  use cloudsync_base::{remote_recycle::RecycleViewOrigin,snapshot_policy::BrowseSnapshotKey};
  command.validate_wire()?;
  let PolicyEditWire::Recycle{request:RecycleEditWire::List{origin,..}}=&command.edit else{
   anyhow::bail!("recycle list command expected")
  };
  ensure!(view!=RecycleViewOrigin::Unavailable,"recycle browse view unavailable");
  let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
  let domain_scope=Self::recycle_scope_domain(scope,*origin);
  let key=BrowseSnapshotKey::new(owner,workspace,domain_scope,epoch)?;
  let origin_label=recycle_origin_label(*origin);
  let binding=recycle_browse_metadata_binding(owner,workspace,scope,revisions,origin_label)?;
  if let Some(entry)=self.recycle.get(&key,None,now){
   if entry.payload().revisions==revisions&&entry.payload().origin==*origin&&entry.payload().view==view{
    let mut result=entry.payload().list_page(command)?;
    decorate_recycle_browse_metadata(&mut result,&binding,origin_label)?;
    let reply=result.as_object_mut().context("recycle browse response shape")?;
    Self::attach_snapshot_meta(
     reply,entry.as_of_unix_ms(),key.epoch,entry.ttl_ms(),true,true,
     entry.truncated(),entry.degraded_reason(),Some(entry.row_count()),entry.estimated_bytes(),
    );
    return Ok(Some(result));
   }
  }
  Ok(None)
 }
 pub(crate) fn try_get_recycle_status(
  &mut self,owner:[u8;32],workspace:[u8;32],scope:[u8;32],epoch:u64,
  revisions:(u64,u64,u64),origin_label:&str,now:Instant,
 )->Result<Option<serde_json::Value>>{
  use cloudsync_base::snapshot_policy::BrowseSnapshotKey;
  let key=BrowseSnapshotKey::new(owner,workspace,Self::recycle_status_scope_domain(scope),epoch)?;
  let binding=recycle_browse_metadata_binding(owner,workspace,scope,revisions,origin_label)?;
  if let Some(entry)=self.recycle_status.get(&key,None,now){
   if entry.payload().revisions==revisions&&entry.payload().binding==binding&&entry.payload().origin_label==origin_label{
    let mut result:serde_json::Value=serde_json::from_slice(&entry.payload().snapshot_json)?;
    decorate_recycle_browse_metadata(&mut result,&binding,origin_label)?;
    let reply=result.as_object_mut().context("recycle observe response shape")?;
    reply.insert("expected_control_generation".into(),revisions.0.into());
    reply.insert("expected_revision".into(),revisions.1.into());
    reply.insert("expected_split_revision".into(),revisions.2.into());
    Self::attach_snapshot_meta(
     reply,entry.as_of_unix_ms(),key.epoch,entry.ttl_ms(),true,true,
     entry.truncated(),entry.degraded_reason(),Some(entry.row_count()),entry.estimated_bytes(),
    );
    return Ok(Some(result));
   }
  }
  Ok(None)
 }

 /// Serve a bounded as-of history versions page.
 /// - Page 1 (`cursor: None`) performs `observe_inventory()` once if not cached
 ///   (or when `options.refresh == true`) and caches the immutable metadata
 ///   snapshot bound to `key` + nonce-protected `cursor_digest`.
 /// - Subsequent pages (`cursor: Some(_)`) serve directly from the bound
 ///   snapshot without calling `observe_inventory()`.
 /// - Oversized inventories exceeding `BrowseSnapshotLimits` degrade explicitly
 ///   (`truncated: true`, `degraded_reason: Some(...)`) and are never retained.
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn observe_history_versions_page(
  &mut self,
  command:&PolicyEditCommand,
  key:cloudsync_base::snapshot_policy::BrowseSnapshotKey,
  options:BrowsePageOptions,
  as_of_unix_ms:u64,
  now:Instant,
  observe_inventory:impl FnOnce()->Result<cloudsync_base::remote_history::HistoryInventory>,
 )->Result<serde_json::Value>{
  use cloudsync_base::{
   remote_history::HistoryMetadataSnapshot,
   snapshot_policy::{BrowseDegradedReason,BrowseInsertOutcome},
  };
  command.validate_wire()?;
  key.validate()?;
  let PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id,cursor,limit}}=&command.edit else{
   anyhow::bail!("history list versions command expected")
  };
  let parse_logical=|v:&str|->Result<[u8;32]>{::hex::decode(v)?.try_into().map_err(|_|anyhow::anyhow!("history logical identity extent"))};
  let logical=logical_id.as_deref().map(parse_logical).transpose()?;
  let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
  let subject=Self::history_subject(&key,revisions)?;
  self.history.require_not_older_epoch(&key,now)?;

  if options.refresh{
   ensure!(cursor.is_none(),"explicit history refresh cannot reuse previous cursor");
   self.history.invalidate_scope(key.owner,key.workspace,key.scope);
  }

  // Fast path: serve from active, non-expired snapshot bound to exact (owner, workspace, scope, epoch).
  if !options.refresh{
   if let Some(entry)=self.history.get(&key,None,now){
    if entry.payload().revisions==revisions&&entry.payload().subject==subject{
     let page=entry.payload().snapshot.page(&subject,entry.payload().sequence,logical,cursor.as_deref(),*limit,now)?;
     let mut result=serde_json::to_value(page)?;
     let reply=result.as_object_mut().context("history metadata response shape")?;
     reply.insert("expected_control_generation".into(),revisions.0.into());
     reply.insert("expected_revision".into(),revisions.1.into());
     reply.insert("expected_split_revision".into(),revisions.2.into());
     Self::attach_snapshot_meta(
      reply,entry.as_of_unix_ms(),key.epoch,entry.ttl_ms(),true,true,
      entry.truncated(),entry.degraded_reason(),Some(entry.row_count()),entry.estimated_bytes(),
     );
     return Ok(result);
    }
   }
   // A continuation cursor MUST match an active bound snapshot; never silently
   // re-sweep or fabricate pages after expiry, eviction, epoch change, or A->B switch.
   ensure!(cursor.is_none(),"history browse snapshot expired or invalidated; refresh required");
  }

  // First page (or explicit refresh): perform the single bounded scope read.
  let inventory=observe_inventory()?;
  inventory.require_binding(key.scope,key.owner)?;
  let limits=self.history.limits();
  let ttl_ms=u64::try_from(limits.ttl.as_millis()).unwrap_or(u64::MAX);

  // Charge actual complete inventory, even if a filter returns one row.
  // No purge_preview, second digest or full serialization is used to count.
  let(row_count,inventory_bytes)=inventory.retained_metadata_extent();
  let hard_reason=if row_count>HistoryMetadataSnapshot::MAX_RECORDS{
   Some(BrowseDegradedReason::RowCapExceeded)
  }else if inventory_bytes>HistoryMetadataSnapshot::MAX_METADATA_BYTES{
   Some(BrowseDegradedReason::MemoryCapExceeded)
  }else{None};
  if let Some(reason)=hard_reason{
   self.history.invalidate_scope(key.owner,key.workspace,key.scope);
   let page=inventory.list_versions(logical,None,*limit)?;
   let mut result=serde_json::to_value(&page)?;
   let reply=result.as_object_mut().context("history metadata response shape")?;
   // No supported continuation exists in this manager for an uncached
   // inventory. Do not return a raw census cursor which it will reject.
   reply.insert("next_cursor".into(),serde_json::Value::Null);
   reply.insert("expected_control_generation".into(),revisions.0.into());
   reply.insert("expected_revision".into(),revisions.1.into());
   reply.insert("expected_split_revision".into(),revisions.2.into());
   Self::attach_snapshot_meta(
    reply,as_of_unix_ms,key.epoch,ttl_ms,false,false,true,
    Some(reason),Some(row_count),inventory_bytes,
   );
   return Ok(result);
  }

  let snapshot=HistoryMetadataSnapshot::new(inventory,&subject,as_of_unix_ms,now)?;
  let sequence=snapshot.sequence();
  let page=snapshot.page(&subject,sequence,logical,None,*limit,now)?;
  let cursor_digest=page.inventory_digest.clone();
  // Count actual inventory plus its retained snapshot identity and inline
  // payload / cache metadata. Allocator/B-tree bookkeeping remains bounded
  // separately by the entry count.
  let estimated_bytes=inventory_bytes
   .saturating_add(snapshot.retained_identity_bytes())
   .saturating_add(subject.capacity())
   .saturating_add(cursor_digest.capacity())
   .saturating_add(std::mem::size_of::<HistoryBrowsePayload>())
   .saturating_add(std::mem::size_of::<cloudsync_base::snapshot_policy::BrowseSnapshotMeta>());
  let payload=HistoryBrowsePayload{snapshot,subject,sequence,revisions};
  let outcome=self.history.insert(
   key,cursor_digest,as_of_unix_ms,row_count,estimated_bytes,false,None,payload,now,
  )?;

  let mut result=serde_json::to_value(&page)?;
  let reply=result.as_object_mut().context("history metadata response shape")?;
  reply.insert("expected_control_generation".into(),revisions.0.into());
  reply.insert("expected_revision".into(),revisions.1.into());
  reply.insert("expected_split_revision".into(),revisions.2.into());
  match outcome{
   BrowseInsertOutcome::Cached(meta)=>{
    Self::attach_snapshot_meta(
     reply,meta.as_of_unix_ms,key.epoch,meta.ttl_ms,true,false,
     meta.truncated,meta.degraded_reason,Some(meta.row_count),meta.estimated_bytes,
    );
   }
   BrowseInsertOutcome::BypassedOverBudget{reason,meta}=>{
    // Over-budget snapshot was dropped immediately (not cached in RAM).
    // Clear next_cursor so callers know continuation requires bounded refresh/filter.
    reply.insert("next_cursor".into(),serde_json::Value::Null);
    Self::attach_snapshot_meta(
     reply,meta.as_of_unix_ms,key.epoch,meta.ttl_ms,false,false,true,
     Some(reason),Some(meta.row_count),meta.estimated_bytes,
    );
   }
  }
  Ok(result)
 }

 /// Serve a bounded as-of recycle group list page using the same cache policy.
 /// Never authorizes restore, permanent delete, or empty operations.
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn observe_recycle_list_page(
  &mut self,
  command:&PolicyEditCommand,
  owner:[u8;32],
  workspace:[u8;32],
  scope:[u8;32],
  epoch:u64,
  view:cloudsync_base::remote_recycle::RecycleViewOrigin,
  options:BrowsePageOptions,
  as_of_unix_ms:u64,
  now:Instant,
  observe_inventory:impl FnOnce()->Result<cloudsync_base::remote_recycle::RecycleGroupInventory>,
 )->Result<serde_json::Value>{
  use cloudsync_base::{
   remote_recycle::{RecyclePurgeSelection,RecycleViewOrigin},
   snapshot_policy::{BrowseInsertOutcome,BrowseSnapshotKey},
  };
  command.validate_wire()?;
  let PolicyEditWire::Recycle{request:RecycleEditWire::List{origin,cursor,..}}=&command.edit else{
   anyhow::bail!("recycle list command expected")
  };
  ensure!(view!=RecycleViewOrigin::Unavailable,"recycle browse view unavailable");
  let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
  let domain_scope=Self::recycle_scope_domain(scope,*origin);
  let key=BrowseSnapshotKey::new(owner,workspace,domain_scope,epoch)?;
  self.recycle.require_not_older_epoch(&key,now)?;

  if options.refresh{
   ensure!(cursor.is_none(),"explicit recycle refresh cannot reuse previous cursor");
   self.recycle.invalidate_scope(owner,workspace,domain_scope);
  }

  if !options.refresh{
   if let Some(entry)=self.recycle.get(&key,None,now){
    if entry.payload().revisions==revisions&&entry.payload().origin==*origin&&entry.payload().view==view{
     let origin_label=recycle_origin_label(*origin);
     let binding=recycle_browse_metadata_binding(owner,workspace,scope,revisions,origin_label)?;
     let mut result=entry.payload().list_page(command)?;
     decorate_recycle_browse_metadata(&mut result,&binding,origin_label)?;
     let reply=result.as_object_mut().context("recycle browse response shape")?;
     Self::attach_snapshot_meta(
      reply,entry.as_of_unix_ms(),key.epoch,entry.ttl_ms(),true,true,
      entry.truncated(),entry.degraded_reason(),Some(entry.row_count()),entry.estimated_bytes(),
     );
     return Ok(result);
    }
   }
   ensure!(cursor.is_none(),"recycle browse snapshot expired or invalidated; refresh required");
  }

  let inventory=observe_inventory()?;
  inventory.require_binding(scope,owner,*origin)?;
  let all=inventory.purge_preview(&RecyclePurgeSelection::All)?;
  let mut nonce=[0u8;32];
  getrandom::fill(&mut nonce).map_err(|_|anyhow::anyhow!("recycle browse snapshot nonce unavailable"))?;
  ensure!(nonce!=[0;32],"recycle browse snapshot nonce invalid");
  let cursor_digest=blake3::hash(&serde_json::to_vec(&(
   "CS/recycle-browse-snapshot/v1",owner,workspace,scope,epoch,revisions,*origin,nonce,&all.digest
  ))?).to_hex().to_string();
  let(row_count,inventory_bytes)=inventory.retained_metadata_extent();
  let retained_cursor=cursor_digest.clone();
  let estimated_bytes=inventory_bytes
   .saturating_add(all.digest.capacity())
   .saturating_add(cursor_digest.capacity())
   .saturating_add(retained_cursor.capacity())
   .saturating_add(std::mem::size_of::<RecycleBrowsePayload>())
   .saturating_add(std::mem::size_of::<cloudsync_base::snapshot_policy::BrowseSnapshotMeta>());
  let payload=RecycleBrowsePayload{
   inventory,scope,owner,revisions,origin:*origin,view,all,cursor_digest:retained_cursor,
  };
  let origin_label=recycle_origin_label(*origin);
  let binding=recycle_browse_metadata_binding(owner,workspace,scope,revisions,origin_label)?;
  let mut result=payload.list_page(command)?;
  decorate_recycle_browse_metadata(&mut result,&binding,origin_label)?;
  let outcome=self.recycle.insert(
   key,cursor_digest,as_of_unix_ms,row_count,estimated_bytes,false,None,payload,now,
  )?;
  let reply=result.as_object_mut().context("recycle browse response shape")?;
  match outcome{
   BrowseInsertOutcome::Cached(meta)=>{
    Self::attach_snapshot_meta(
     reply,meta.as_of_unix_ms,key.epoch,meta.ttl_ms,true,false,
     meta.truncated,meta.degraded_reason,Some(meta.row_count),meta.estimated_bytes,
    );
   }
   BrowseInsertOutcome::BypassedOverBudget{reason,meta}=>{
    reply.insert("next_cursor".into(),serde_json::Value::Null);
    Self::attach_snapshot_meta(
     reply,meta.as_of_unix_ms,key.epoch,meta.ttl_ms,false,false,true,
     Some(reason),Some(meta.row_count),meta.estimated_bytes,
    );
   }
  }
  Ok(result)
 }

 /// Serve a bounded as-of `recycle-observe` status observation with canonical
 /// snapshot envelope and exact readonly/origin/binding owner metadata.
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn observe_recycle_status(
  &mut self,
  owner:[u8;32],
  workspace:[u8;32],
  scope:[u8;32],
  epoch:u64,
  revisions:(u64,u64,u64),
  origin_label:&str,
  options:BrowsePageOptions,
  as_of_unix_ms:u64,
  now:Instant,
  observe_status:impl FnOnce()->Result<serde_json::Value>,
 )->Result<serde_json::Value>{
  use cloudsync_base::snapshot_policy::{BrowseInsertOutcome,BrowseSnapshotKey};
  let domain_scope=Self::recycle_status_scope_domain(scope);
  let key=BrowseSnapshotKey::new(owner,workspace,domain_scope,epoch)?;
  let binding=recycle_browse_metadata_binding(owner,workspace,scope,revisions,origin_label)?;
  self.recycle_status.require_not_older_epoch(&key,now)?;

  if options.refresh{
   self.recycle_status.invalidate_scope(owner,workspace,domain_scope);
  }else if let Some(cached)=self.try_get_recycle_status(owner,workspace,scope,epoch,revisions,origin_label,now)?{
   return Ok(cached);
  }

  let mut result=observe_status()?;
  ensure!(result.is_object(),"recycle observe status response must be JSON object");
  decorate_recycle_browse_metadata(&mut result,&binding,origin_label)?;
  {
   let reply=result.as_object_mut().context("recycle observe response shape")?;
   reply.insert("expected_control_generation".into(),revisions.0.into());
   reply.insert("expected_revision".into(),revisions.1.into());
   reply.insert("expected_split_revision".into(),revisions.2.into());
  }
  let snapshot_json=serde_json::to_vec(&result)?;
  let mut nonce=[0u8;32];
  getrandom::fill(&mut nonce).map_err(|_|anyhow::anyhow!("recycle observe nonce unavailable"))?;
  ensure!(nonce!=[0;32],"recycle observe nonce invalid");
  let cursor_digest=blake3::hash(&serde_json::to_vec(&(
   "CS/recycle-observe-snapshot/v1",owner,workspace,scope,epoch,revisions,origin_label,nonce
  ))?).to_hex().to_string();
  let owned_origin=origin_label.to_owned();
  let estimated_bytes=snapshot_json.capacity()
   .saturating_add(binding.capacity())
   .saturating_add(owned_origin.capacity())
   .saturating_add(cursor_digest.capacity())
   .saturating_add(std::mem::size_of::<RecycleStatusBrowsePayload>())
   .saturating_add(std::mem::size_of::<cloudsync_base::snapshot_policy::BrowseSnapshotMeta>());
  let payload=RecycleStatusBrowsePayload{
   snapshot_json,revisions,binding,origin_label:owned_origin,
  };
  let outcome=self.recycle_status.insert(
   key,cursor_digest,as_of_unix_ms,1,estimated_bytes,false,None,payload,now,
  )?;
  let reply=result.as_object_mut().context("recycle observe response shape")?;
  match outcome{
   BrowseInsertOutcome::Cached(meta)=>{
    Self::attach_snapshot_meta(
     reply,meta.as_of_unix_ms,key.epoch,meta.ttl_ms,true,false,
     meta.truncated,meta.degraded_reason,Some(meta.row_count),meta.estimated_bytes,
    );
   }
   BrowseInsertOutcome::BypassedOverBudget{reason,meta}=>{
    Self::attach_snapshot_meta(
     reply,meta.as_of_unix_ms,key.epoch,meta.ttl_ms,false,false,true,
     Some(reason),Some(meta.row_count),meta.estimated_bytes,
    );
   }
  }
  Ok(result)
 }
}

#[doc(hidden)] pub fn recycle_origin_label(origin:cloudsync_base::remote_recycle::RecycledGroupOrigin)->&'static str{
 match origin{
  cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed=>"managed",
  cloudsync_base::remote_recycle::RecycledGroupOrigin::Native=>"native",
 }
}
#[doc(hidden)] pub fn recycle_browse_metadata_binding(
 owner:[u8;32],workspace:[u8;32],scope:[u8;32],revisions:(u64,u64,u64),origin_label:&str,
)->Result<String>{
 ensure!(
  owner!=[0;32]&&workspace!=[0;32]&&scope!=[0;32]&&matches!(origin_label,"managed"|"native"|"unselected"),
  "recycle browse owner binding unavailable"
 );
 Ok(blake3::hash(&serde_json::to_vec(&(
  "CS/recycle-browse-owner-binding/v1",owner,workspace,scope,revisions,origin_label
 ))?).to_hex().to_string())
}
#[doc(hidden)] pub fn decorate_recycle_browse_metadata(
 snapshot:&mut serde_json::Value,binding:&str,origin_label:&str,
)->Result<()>{
 ensure!(
  cloudsync_base::model::valid_hash(binding)&&binding.bytes().any(|b|b!=b'0')
   &&matches!(origin_label,"managed"|"native"|"unselected")&&snapshot.is_object(),
  "recycle browse metadata correlation unavailable"
 );
 snapshot["recycle_browse_readonly"]=serde_json::json!(true);
 snapshot["recycle_browse_origin"]=serde_json::json!(origin_label);
 snapshot["recycle_browse_binding"]=serde_json::json!(binding);
 Ok(())
}

/// Cooperative cancellation token for owner-scoped asynchronous browse observe jobs.
/// Checked before admission, during bounded scope census, and at completion fencing.
#[derive(Clone,Debug)]
#[doc(hidden)] pub struct BrowseCancelToken{
 cancelled:Arc<AtomicBool>,
 notify:Arc<tokio::sync::Notify>,
}
impl Default for BrowseCancelToken{
 fn default()->Self{Self::new()}
}
impl BrowseCancelToken{
 pub(crate) fn new()->Self{
  Self{cancelled:Arc::new(AtomicBool::new(false)),notify:Arc::new(tokio::sync::Notify::new())}
 }
 pub(crate) fn cancel(&self){
  self.cancelled.store(true,Ordering::Release);
  self.notify.notify_waiters();
 }
 #[doc(hidden)] pub fn is_cancelled(&self)->bool{self.cancelled.load(Ordering::Acquire)}
 pub(crate) async fn cancelled(&self){
  if self.is_cancelled(){return;}
  let notified=self.notify.notified();
  if self.is_cancelled(){return;}
  notified.await;
 }
}

/// Cancellation also follows a dropped pipe/timeout future, not only a
/// newer epoch or mutation. It never cancels a different admitted job.
struct BrowseJobDropCancel(BrowseCancelToken);
impl Drop for BrowseJobDropCancel{fn drop(&mut self){self.0.cancel();}}
/// Typed read-only browse observe commands accepted by the owner-scoped
/// asynchronous observe endpoint. Never carries mutation or preview-confirm
/// authority; write/delete/restore/purge paths remain strictly separate.
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(tag="action",rename_all="kebab-case",deny_unknown_fields)]
#[doc(hidden)] pub enum BrowseObserveCommand{
 HistoryListVersions{
  #[serde(default)]
  logical_id:Option<String>,
  #[serde(default)]
  cursor:Option<String>,
  limit:u16,
  #[serde(default,alias="history_refresh")]
  refresh:bool,
 },
 RecycleObserve{
  #[serde(default,alias="recycle_refresh")]
  refresh:bool,
 },
 RecycleList{
  origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,
  #[serde(default)]
  cursor:Option<String>,
  limit:u16,
  #[serde(default,alias="recycle_refresh")]
  refresh:bool,
 },
}

#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct BrowseObserveRequest{
 pub expected_control_generation:u64,
 pub expected_revision:u64,
 pub expected_split_revision:u64,
 pub workspace_generation:u64,
 pub snapshot_epoch:u64,
 pub command:BrowseObserveCommand,
}
impl BrowseObserveRequest{
 #[doc(hidden)] pub fn validate_wire(&self)->Result<()>{
  ensure!(self.workspace_generation>0&&self.snapshot_epoch>0,"browse observe requires positive workspace generation and snapshot epoch");
  let hex_id=|s:&str|cloudsync_base::model::valid_hash(s)&&s.bytes().any(|b|b!=b'0');
  match &self.command{
   BrowseObserveCommand::HistoryListVersions{logical_id,cursor,limit,refresh}=>{
    ensure!(self.expected_control_generation>0&&self.expected_revision>0,"history browse requires current positive owner policy");
    ensure!((1..=32).contains(limit)&&logical_id.as_deref().is_none_or(hex_id)&&cursor.as_ref().is_none_or(|c|!c.is_empty()&&c.len()<=85),"history browse page request invalid");
    ensure!(!(*refresh&&cursor.is_some()),"explicit history refresh cannot reuse previous cursor");
   }
   BrowseObserveCommand::RecycleObserve{..}=>{}
   BrowseObserveCommand::RecycleList{cursor,limit,refresh,..}=>{
    ensure!(self.expected_control_generation>0&&self.expected_revision>0,"recycle browse requires current positive owner policy");
    ensure!((1..=128).contains(limit),"recycle browse page limit out of bounds");
    if let Some(c)=cursor{recycle_cursor_parts(c)?;}
    ensure!(!(*refresh&&cursor.is_some()),"explicit recycle refresh cannot reuse previous cursor");
   }
  }
  Ok(())
 }
 fn to_policy_command(&self)->PolicyEditCommand{
  let edit=match &self.command{
   BrowseObserveCommand::HistoryListVersions{logical_id,cursor,limit,..}=>PolicyEditWire::History{
    request:HistoryEditWire::ListVersions{logical_id:logical_id.clone(),cursor:cursor.clone(),limit:*limit},
   },
   BrowseObserveCommand::RecycleObserve{..}=>PolicyEditWire::Recycle{request:RecycleEditWire::Observe},
   BrowseObserveCommand::RecycleList{origin,cursor,limit,..}=>PolicyEditWire::Recycle{
    request:RecycleEditWire::List{origin:*origin,cursor:cursor.clone(),limit:*limit},
   },
  };
  PolicyEditCommand{
   expected_control_generation:self.expected_control_generation,
   expected_revision:self.expected_revision,
   expected_split_revision:self.expected_split_revision,
   target:None,
   edit,
  }
 }
}

#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(tag="disposition",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum BrowseObserveDisposition{
 Observed{snapshot:serde_json::Value},
 SupersededOrCancelled,
 StaleEpoch,
 StaleWorkspaceGeneration,
 HeldBeforeAttempt,
}

#[derive(Clone,Debug)]
#[doc(hidden)] pub struct HistoryObserveContext{
 pub owner:[u8;32],
 pub workspace:[u8;32],
 pub scope:[u8;32],
 pub revisions:(u64,u64,u64),
 pub metadata_subject:String,
 pub as_of_unix_ms:u64,
}
#[derive(Clone,Debug)]
#[doc(hidden)] pub struct RecycleObserveContext{
 pub owner:[u8;32],
 pub workspace:[u8;32],
 pub scope:[u8;32],
 pub revisions:(u64,u64,u64),
 pub view:cloudsync_base::remote_recycle::RecycleViewOrigin,
 pub origin_label:String,
 pub as_of_unix_ms:u64,
}

pub(crate) type BrowseObserveFuture<T>=std::pin::Pin<Box<dyn std::future::Future<Output=Result<T>>+Send+'static>>;

/// Strictly read-only async owner observation backend plugged into
/// [`BrowseObserveCoordinator`] and [`OwnerBrowseObserveServer`].
/// Implementations run as bounded async tasks on the shared Tokio runtime
/// (never Tokio's blocking pool or ad-hoc OS threads), MUST NOT acquire write
/// locks, mutate state, or issue destructive preview/confirmation
/// authorizations from cached snapshots.
pub(crate) trait BrowseObserveProvider:Send+Sync+'static{
 fn history_context(&self,request:&BrowseObserveRequest)->Result<HistoryObserveContext>;
 fn observe_history_inventory(
  &self,ctx:&HistoryObserveContext,cancel:&BrowseCancelToken,
 )->BrowseObserveFuture<cloudsync_base::remote_history::HistoryInventory>;
 fn recycle_context(&self,request:&BrowseObserveRequest)->Result<RecycleObserveContext>;
 fn observe_recycle_status(
  &self,ctx:&RecycleObserveContext,cancel:&BrowseCancelToken,
 )->BrowseObserveFuture<serde_json::Value>;
 fn observe_recycle_inventory(
  &self,ctx:&RecycleObserveContext,origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,cancel:&BrowseCancelToken,
 )->BrowseObserveFuture<cloudsync_base::remote_recycle::RecycleGroupInventory>;
}

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub(crate) struct BrowseCoordinatorStats{
 pub workspace_generation:u64,
 pub history_entries:usize,
 pub history_bytes:usize,
 pub recycle_entries:usize,
 pub recycle_bytes:usize,
 pub recycle_status_entries:usize,
 pub recycle_status_bytes:usize,
 pub fenced_completions:u64,
 pub stale_epoch_rejects:u64,
 pub stale_workspace_rejects:u64,
}

#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord)]
enum BrowseScopeKind{History,RecycleStatus,RecycleNative,RecycleManaged}

#[derive(Default)]
struct ScopeJobFence{
 highest_epoch:u64,
 latest_job_id:u64,
 mutation_seq:u64,
 active_cancel:Option<BrowseCancelToken>,
}

struct BrowseObserveCoordinatorInner{
 manager:BrowseSnapshotManager,
 active_workspace:Option<([u8;32],[u8;32])>,
 workspace_generation:u64,
 next_job_id:u64,
 shutting_down:bool,
 fences:BTreeMap<([u8;32],[u8;32],[u8;32],BrowseScopeKind),ScopeJobFence>,
 fenced_completions:u64,
 stale_epoch_rejects:u64,
 stale_workspace_rejects:u64,
}

/// Production owner-scoped asynchronous browse observe coordinator.
///
/// Connects [`BrowseSnapshotManager`] to asynchronous history/recycle paging
/// with monotonic workspace generation & epoch admission, cooperative
/// cancellation, and strict result fencing at completion. Zero scans, locks,
/// allocations, or hashes are added to normal file sync paths.
pub(crate) struct BrowseObserveCoordinator{
 inner:Mutex<BrowseObserveCoordinatorInner>,
}
impl Default for BrowseObserveCoordinator{
 fn default()->Self{
  Self::from_manager(BrowseSnapshotManager::default())
 }
}
impl BrowseObserveCoordinator{
 pub(crate) fn new(limits:cloudsync_base::snapshot_policy::BrowseSnapshotLimits)->Result<Self>{
  Ok(Self::from_manager(BrowseSnapshotManager::new(limits)?))
 }
 fn from_manager(manager:BrowseSnapshotManager)->Self{
  Self{
   inner:Mutex::new(BrowseObserveCoordinatorInner{
    manager,
    active_workspace:None,
    workspace_generation:0,
    next_job_id:0,
    shutting_down:false,
    fences:BTreeMap::new(),
    fenced_completions:0,
    stale_epoch_rejects:0,
    stale_workspace_rejects:0,
   }),
  }
 }
 /// Switch the active `(owner, workspace)` view, monotonically advancing
 /// `workspace_generation`, cancelling all in-flight jobs for the previous
 /// workspace, and immediately releasing the previous workspace's cached bytes.
 pub(crate) fn activate_workspace(&self,owner:[u8;32],workspace:[u8;32])->Result<u64>{
  ensure!(owner!=[0;32]&&workspace!=[0;32],"active browse workspace requires non-zero owner and workspace");
  let mut guard=self.inner.lock().map_err(|_|anyhow::anyhow!("browse coordinator lock poisoned"))?;
  ensure!(!guard.shutting_down,"browse coordinator shut down");
  if let Some((prev_owner,prev_ws))=guard.active_workspace{
   for ((o,w,_,_),fence) in guard.fences.iter_mut(){
    if *o==prev_owner&&*w==prev_ws{
     if let Some(tok)=fence.active_cancel.take(){tok.cancel();}
    }
   }
   guard.fences.retain(|(o,w,_,_),_|!(*o==prev_owner&&*w==prev_ws));
   let _=guard.manager.invalidate_workspace(prev_owner,prev_ws);
  }
  guard.workspace_generation=guard.workspace_generation.checked_add(1).context("workspace generation overflow")?;
  guard.active_workspace=Some((owner,workspace));
  Ok(guard.workspace_generation)
 }
 pub(crate) fn current_workspace_generation(&self)->u64{
  self.inner.lock().map(|g|g.workspace_generation).unwrap_or(0)
 }
 pub(crate) fn cancel_inflight(&self){
  if let Ok(mut guard)=self.inner.lock(){
   for fence in guard.fences.values_mut(){
    if let Some(tok)=fence.active_cancel.take(){tok.cancel();}
    fence.latest_job_id=fence.latest_job_id.saturating_add(1);
   }
  }
 }
 /// Called by write/delete/restore/purge paths so cached snapshots AND any
 /// in-flight pre-mutation observe jobs for `(owner, workspace, scope)` are
 /// immediately invalidated and fenced from committing stale data.
 pub(crate) fn invalidate_for_mutation(&self,owner:[u8;32],workspace:[u8;32],scope:[u8;32])->usize{
  let Ok(mut guard)=self.inner.lock() else{return 0};
  for kind in [BrowseScopeKind::History,BrowseScopeKind::RecycleStatus,BrowseScopeKind::RecycleNative,BrowseScopeKind::RecycleManaged]{
   let fence=guard.fences.entry((owner,workspace,scope,kind)).or_default();
   fence.mutation_seq=fence.mutation_seq.saturating_add(1);
   fence.latest_job_id=fence.latest_job_id.saturating_add(1);
   if let Some(tok)=fence.active_cancel.take(){tok.cancel();}
  }
  guard.manager.invalidate_for_mutation(owner,workspace,scope)
 }
 pub(crate) fn shutdown(&self){
  if let Ok(mut guard)=self.inner.lock(){
   guard.shutting_down=true;
   for fence in guard.fences.values_mut(){
    if let Some(tok)=fence.active_cancel.take(){tok.cancel();}
    fence.latest_job_id=fence.latest_job_id.saturating_add(1);
   }
   guard.fences.clear();
   guard.manager.clear();
  }
 }
 pub(crate) fn stats_snapshot(&self)->BrowseCoordinatorStats{
  let Ok(guard)=self.inner.lock() else{return BrowseCoordinatorStats::default()};
  BrowseCoordinatorStats{
   workspace_generation:guard.workspace_generation,
   history_entries:guard.manager.history_len(),
   history_bytes:guard.manager.history_total_bytes(),
   recycle_entries:guard.manager.recycle_len(),
   recycle_bytes:guard.manager.recycle_total_bytes(),
   recycle_status_entries:guard.manager.recycle_status_len(),
   recycle_status_bytes:guard.manager.recycle_status_total_bytes(),
   fenced_completions:guard.fenced_completions,
   stale_epoch_rejects:guard.stale_epoch_rejects,
   stale_workspace_rejects:guard.stale_workspace_rejects,
  }
 }
 /// Execute one read-only browse observe request asynchronously with:
 /// 1. Monotonic workspace-generation & epoch admission checks
 /// 2. Lock-free bounded I/O execution with cooperative cancellation
 /// 3. Strict completion fencing (never commits stale/cancelled/older-epoch results)
 pub(crate) async fn execute(
  &self,request:BrowseObserveRequest,provider:Arc<dyn BrowseObserveProvider>,
 )->BrowseObserveDisposition{
  if request.validate_wire().is_err(){return BrowseObserveDisposition::HeldBeforeAttempt;}
  let policy_cmd=request.to_policy_command();
  match &request.command{
   BrowseObserveCommand::HistoryListVersions{cursor,refresh,..}=>{
    let Ok(ctx)=provider.history_context(&request) else{return BrowseObserveDisposition::HeldBeforeAttempt;};
    if ctx.revisions!=(request.expected_control_generation,request.expected_revision,request.expected_split_revision)
     ||!cloudsync_base::model::valid_hash(&ctx.metadata_subject)||ctx.metadata_subject.bytes().all(|b|b==b'0'){
     return BrowseObserveDisposition::HeldBeforeAttempt;
    }
    let Ok(key)=cloudsync_base::snapshot_policy::BrowseSnapshotKey::new(ctx.owner,ctx.workspace,ctx.scope,request.snapshot_epoch) else{
     return BrowseObserveDisposition::HeldBeforeAttempt;
    };
    let fence_key=(ctx.owner,ctx.workspace,ctx.scope,BrowseScopeKind::History);
    let now=Instant::now();
    let (job_id,mutation_seq,cancel)=match self.inner.lock(){
     Err(_)=>return BrowseObserveDisposition::HeldBeforeAttempt,
     Ok(mut guard)=>{
      if guard.shutting_down{return BrowseObserveDisposition::SupersededOrCancelled;}
      if guard.active_workspace!=Some((ctx.owner,ctx.workspace))||guard.workspace_generation!=request.workspace_generation{
       guard.stale_workspace_rejects=guard.stale_workspace_rejects.saturating_add(1);
       return BrowseObserveDisposition::StaleWorkspaceGeneration;
      }
      let prior_highest=guard.fences.get(&fence_key).map(|f|f.highest_epoch).unwrap_or(0);
      if request.snapshot_epoch<prior_highest||guard.manager.require_history_not_older_epoch(&key,now).is_err(){
       guard.stale_epoch_rejects=guard.stale_epoch_rejects.saturating_add(1);
       return BrowseObserveDisposition::StaleEpoch;
      }
      if !*refresh{
       match guard.manager.try_get_history_versions_page(&policy_cmd,key,now){
        Ok(Some(mut snapshot))=>{
         if decorate_ordinary_history_metadata(&mut snapshot,&ctx.metadata_subject).is_err(){
          return BrowseObserveDisposition::HeldBeforeAttempt;
         }
         return BrowseObserveDisposition::Observed{snapshot};
        }
        Ok(None) if cursor.is_some()=>return BrowseObserveDisposition::HeldBeforeAttempt,
        Ok(None)=>{}
        Err(_)=>return BrowseObserveDisposition::HeldBeforeAttempt,
       }
      }
      guard.next_job_id=guard.next_job_id.saturating_add(1);
      let job_id=guard.next_job_id;
      let cancel=BrowseCancelToken::new();
      let fence=guard.fences.entry(fence_key).or_default();
      if let Some(prev)=fence.active_cancel.take(){prev.cancel();}
      fence.highest_epoch=fence.highest_epoch.max(request.snapshot_epoch);
      fence.latest_job_id=job_id;
      fence.active_cancel=Some(cancel.clone());
      let mutation_seq=fence.mutation_seq;
      if *refresh{
       let _=guard.manager.history.invalidate_scope(ctx.owner,ctx.workspace,ctx.scope);
      }
      (job_id,mutation_seq,cancel)
     }
    };

    let _cancel_on_drop=BrowseJobDropCancel(cancel.clone());
    let observed=if cancel.is_cancelled(){
     Err(anyhow::anyhow!("browse observe cancelled before sweep"))
    }else{
     provider.observe_history_inventory(&ctx,&cancel).await
    };

    let inventory=match observed{
     Ok(inv)=>inv,
     Err(_)=>{
      if let Ok(mut guard)=self.inner.lock(){
       if let Some(fence)=guard.fences.get_mut(&fence_key){
        if fence.latest_job_id==job_id{fence.active_cancel=None;}
       }
      }
      return if cancel.is_cancelled(){BrowseObserveDisposition::SupersededOrCancelled}else{BrowseObserveDisposition::HeldBeforeAttempt};
     }
    };

    let finish_now=Instant::now();
    let Ok(mut guard)=self.inner.lock() else{return BrowseObserveDisposition::HeldBeforeAttempt;};
    let fenced=guard.shutting_down
     ||cancel.is_cancelled()
     ||guard.active_workspace!=Some((ctx.owner,ctx.workspace))
     ||guard.workspace_generation!=request.workspace_generation
     ||guard.fences.get(&fence_key).is_none_or(|f|
        f.latest_job_id!=job_id||f.highest_epoch!=request.snapshot_epoch||f.mutation_seq!=mutation_seq);
    if fenced{
     guard.fenced_completions=guard.fenced_completions.saturating_add(1);
     return BrowseObserveDisposition::SupersededOrCancelled;
    }
    if let Some(fence)=guard.fences.get_mut(&fence_key){fence.active_cancel=None;}
    let opts=if *refresh{BrowsePageOptions::refresh()}else{BrowsePageOptions::cached()};
    let mut inv_slot=Some(inventory);
    match guard.manager.observe_history_versions_page(
     &policy_cmd,key,opts,ctx.as_of_unix_ms,finish_now,
     ||inv_slot.take().context("history inventory already consumed"),
    ){
     Ok(mut snapshot)=>{
      if decorate_ordinary_history_metadata(&mut snapshot,&ctx.metadata_subject).is_err(){
       return BrowseObserveDisposition::HeldBeforeAttempt;
      }
      BrowseObserveDisposition::Observed{snapshot}
     }
     Err(_)=>BrowseObserveDisposition::HeldBeforeAttempt,
    }
   }
   BrowseObserveCommand::RecycleObserve{refresh}=>{
    let Ok(ctx)=provider.recycle_context(&request) else{return BrowseObserveDisposition::HeldBeforeAttempt;};
    if ctx.revisions!=(request.expected_control_generation,request.expected_revision,request.expected_split_revision)
     ||!matches!(ctx.origin_label.as_str(),"managed"|"native"|"unselected"){
     return BrowseObserveDisposition::HeldBeforeAttempt;
    }
    let fence_key=(ctx.owner,ctx.workspace,ctx.scope,BrowseScopeKind::RecycleStatus);
    let now=Instant::now();
    let (job_id,mutation_seq,cancel)=match self.inner.lock(){
     Err(_)=>return BrowseObserveDisposition::HeldBeforeAttempt,
     Ok(mut guard)=>{
      if guard.shutting_down{return BrowseObserveDisposition::SupersededOrCancelled;}
      if guard.active_workspace!=Some((ctx.owner,ctx.workspace))||guard.workspace_generation!=request.workspace_generation{
       guard.stale_workspace_rejects=guard.stale_workspace_rejects.saturating_add(1);
       return BrowseObserveDisposition::StaleWorkspaceGeneration;
      }
      let prior_highest=guard.fences.get(&fence_key).map(|f|f.highest_epoch).unwrap_or(0);
      if request.snapshot_epoch<prior_highest
       ||guard.manager.require_recycle_status_not_older_epoch(ctx.owner,ctx.workspace,ctx.scope,request.snapshot_epoch,now).is_err(){
       guard.stale_epoch_rejects=guard.stale_epoch_rejects.saturating_add(1);
       return BrowseObserveDisposition::StaleEpoch;
      }
      if !*refresh{
       match guard.manager.try_get_recycle_status(ctx.owner,ctx.workspace,ctx.scope,request.snapshot_epoch,ctx.revisions,&ctx.origin_label,now){
        Ok(Some(snapshot))=>return BrowseObserveDisposition::Observed{snapshot},
        Ok(None)=>{}
        Err(_)=>return BrowseObserveDisposition::HeldBeforeAttempt,
       }
      }
      guard.next_job_id=guard.next_job_id.saturating_add(1);
      let job_id=guard.next_job_id;
      let cancel=BrowseCancelToken::new();
      let fence=guard.fences.entry(fence_key).or_default();
      if let Some(prev)=fence.active_cancel.take(){prev.cancel();}
      fence.highest_epoch=fence.highest_epoch.max(request.snapshot_epoch);
      fence.latest_job_id=job_id;
      fence.active_cancel=Some(cancel.clone());
      let mutation_seq=fence.mutation_seq;
      if *refresh{
       let domain=BrowseSnapshotManager::recycle_status_scope_domain(ctx.scope);
       let _=guard.manager.recycle_status.invalidate_scope(ctx.owner,ctx.workspace,domain);
      }
      (job_id,mutation_seq,cancel)
     }
    };

    let _cancel_on_drop=BrowseJobDropCancel(cancel.clone());
    let observed=if cancel.is_cancelled(){
     Err(anyhow::anyhow!("recycle observe cancelled before sweep"))
    }else{
     provider.observe_recycle_status(&ctx,&cancel).await
    };

    let status_val=match observed{
     Ok(val)=>val,
     Err(_)=>{
      if let Ok(mut guard)=self.inner.lock(){
       if let Some(fence)=guard.fences.get_mut(&fence_key){
        if fence.latest_job_id==job_id{fence.active_cancel=None;}
       }
      }
      return if cancel.is_cancelled(){BrowseObserveDisposition::SupersededOrCancelled}else{BrowseObserveDisposition::HeldBeforeAttempt};
     }
    };

    let finish_now=Instant::now();
    let Ok(mut guard)=self.inner.lock() else{return BrowseObserveDisposition::HeldBeforeAttempt;};
    let fenced=guard.shutting_down
     ||cancel.is_cancelled()
     ||guard.active_workspace!=Some((ctx.owner,ctx.workspace))
     ||guard.workspace_generation!=request.workspace_generation
     ||guard.fences.get(&fence_key).is_none_or(|f|
        f.latest_job_id!=job_id||f.highest_epoch!=request.snapshot_epoch||f.mutation_seq!=mutation_seq);
    if fenced{
     guard.fenced_completions=guard.fenced_completions.saturating_add(1);
     return BrowseObserveDisposition::SupersededOrCancelled;
    }
    if let Some(fence)=guard.fences.get_mut(&fence_key){fence.active_cancel=None;}
    let opts=if *refresh{BrowsePageOptions::refresh()}else{BrowsePageOptions::cached()};
    let mut val_slot=Some(status_val);
    match guard.manager.observe_recycle_status(
     ctx.owner,ctx.workspace,ctx.scope,request.snapshot_epoch,ctx.revisions,&ctx.origin_label,
     opts,ctx.as_of_unix_ms,finish_now,
     ||val_slot.take().context("recycle status already consumed"),
    ){
     Ok(snapshot)=>BrowseObserveDisposition::Observed{snapshot},
     Err(_)=>BrowseObserveDisposition::HeldBeforeAttempt,
    }
   }
   BrowseObserveCommand::RecycleList{origin,cursor,refresh,..}=>{
    let Ok(ctx)=provider.recycle_context(&request) else{return BrowseObserveDisposition::HeldBeforeAttempt;};
    if ctx.revisions!=(request.expected_control_generation,request.expected_revision,request.expected_split_revision){
     return BrowseObserveDisposition::HeldBeforeAttempt;
    }
    let scope_kind=match origin{
     cloudsync_base::remote_recycle::RecycledGroupOrigin::Native=>BrowseScopeKind::RecycleNative,
     cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed=>BrowseScopeKind::RecycleManaged,
    };
    let fence_key=(ctx.owner,ctx.workspace,ctx.scope,scope_kind);
    let now=Instant::now();
    let (job_id,mutation_seq,cancel)=match self.inner.lock(){
     Err(_)=>return BrowseObserveDisposition::HeldBeforeAttempt,
     Ok(mut guard)=>{
      if guard.shutting_down{return BrowseObserveDisposition::SupersededOrCancelled;}
      if guard.active_workspace!=Some((ctx.owner,ctx.workspace))||guard.workspace_generation!=request.workspace_generation{
       guard.stale_workspace_rejects=guard.stale_workspace_rejects.saturating_add(1);
       return BrowseObserveDisposition::StaleWorkspaceGeneration;
      }
      let prior_highest=guard.fences.get(&fence_key).map(|f|f.highest_epoch).unwrap_or(0);
      if request.snapshot_epoch<prior_highest
       ||guard.manager.require_recycle_not_older_epoch(ctx.owner,ctx.workspace,ctx.scope,*origin,request.snapshot_epoch,now).is_err(){
       guard.stale_epoch_rejects=guard.stale_epoch_rejects.saturating_add(1);
       return BrowseObserveDisposition::StaleEpoch;
      }
      if !*refresh{
       match guard.manager.try_get_recycle_list_page(&policy_cmd,ctx.owner,ctx.workspace,ctx.scope,request.snapshot_epoch,ctx.view,now){
        Ok(Some(snapshot))=>return BrowseObserveDisposition::Observed{snapshot},
        Ok(None) if cursor.is_some()=>return BrowseObserveDisposition::HeldBeforeAttempt,
        Ok(None)=>{}
        Err(_)=>return BrowseObserveDisposition::HeldBeforeAttempt,
       }
      }
      guard.next_job_id=guard.next_job_id.saturating_add(1);
      let job_id=guard.next_job_id;
      let cancel=BrowseCancelToken::new();
      let fence=guard.fences.entry(fence_key).or_default();
      if let Some(prev)=fence.active_cancel.take(){prev.cancel();}
      fence.highest_epoch=fence.highest_epoch.max(request.snapshot_epoch);
      fence.latest_job_id=job_id;
      fence.active_cancel=Some(cancel.clone());
      let mutation_seq=fence.mutation_seq;
      if *refresh{
       let domain=BrowseSnapshotManager::recycle_scope_domain(ctx.scope,*origin);
       let _=guard.manager.recycle.invalidate_scope(ctx.owner,ctx.workspace,domain);
      }
      (job_id,mutation_seq,cancel)
     }
    };

    let _cancel_on_drop=BrowseJobDropCancel(cancel.clone());
    let observed=if cancel.is_cancelled(){
     Err(anyhow::anyhow!("recycle list cancelled before sweep"))
    }else{
     provider.observe_recycle_inventory(&ctx,*origin,&cancel).await
    };

    let inventory=match observed{
     Ok(inv)=>inv,
     Err(_)=>{
      if let Ok(mut guard)=self.inner.lock(){
       if let Some(fence)=guard.fences.get_mut(&fence_key){
        if fence.latest_job_id==job_id{fence.active_cancel=None;}
       }
      }
      return if cancel.is_cancelled(){BrowseObserveDisposition::SupersededOrCancelled}else{BrowseObserveDisposition::HeldBeforeAttempt};
     }
    };

    let finish_now=Instant::now();
    let Ok(mut guard)=self.inner.lock() else{return BrowseObserveDisposition::HeldBeforeAttempt;};
    let fenced=guard.shutting_down
     ||cancel.is_cancelled()
     ||guard.active_workspace!=Some((ctx.owner,ctx.workspace))
     ||guard.workspace_generation!=request.workspace_generation
     ||guard.fences.get(&fence_key).is_none_or(|f|
        f.latest_job_id!=job_id||f.highest_epoch!=request.snapshot_epoch||f.mutation_seq!=mutation_seq);
    if fenced{
     guard.fenced_completions=guard.fenced_completions.saturating_add(1);
     return BrowseObserveDisposition::SupersededOrCancelled;
    }
    if let Some(fence)=guard.fences.get_mut(&fence_key){fence.active_cancel=None;}
    let opts=if *refresh{BrowsePageOptions::refresh()}else{BrowsePageOptions::cached()};
    let mut inv_slot=Some(inventory);
    match guard.manager.observe_recycle_list_page(
     &policy_cmd,ctx.owner,ctx.workspace,ctx.scope,request.snapshot_epoch,ctx.view,opts,ctx.as_of_unix_ms,finish_now,
     ||inv_slot.take().context("recycle inventory already consumed"),
    ){
     Ok(snapshot)=>BrowseObserveDisposition::Observed{snapshot},
     Err(_)=>BrowseObserveDisposition::HeldBeforeAttempt,
    }
   }
  }
 }
}

fn browse_observe_pipe_name(policy_endpoint:[u8;32])->String{
 let mut h=blake3::Hasher::new_derive_key("CS/owner-browse-observe-v1");
 h.update(&policy_endpoint);
 format!(r"\\.\pipe\CloudSync!OwnerBrowseObserveV1!{}",h.finalize().to_hex())
}

#[derive(serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowseObserveWireRequest{
 endpoint:[u8;32],
 id:[u8;16],
 request:BrowseObserveRequest,
}
#[derive(serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowseObserveWireReply{
 endpoint:[u8;32],
 id:[u8;16],
 disposition:BrowseObserveDisposition,
}

/// Real production owner-scoped asynchronous named-pipe endpoint for read-only
/// history/recycle paged browsing. Runs on the shared Tokio runtime without
/// blocking the owner's synchronous mutation safe-boundary queue. Dropping the
/// server immediately aborts listeners and cancels all in-flight browse jobs.
pub(crate) struct OwnerBrowseObserveServer{
 _host:Option<OwnerControlHost>,
 coordinator:Arc<BrowseObserveCoordinator>,
 tasks:Vec<tokio::task::JoinHandle<()>>,
}
impl Drop for OwnerBrowseObserveServer{
 fn drop(&mut self){
  self.coordinator.shutdown();
  for task in &self.tasks{task.abort();}
 }
}
impl OwnerBrowseObserveServer{
 pub(crate) fn start(
  host:OwnerControlHost,
  coordinator:Arc<BrowseObserveCoordinator>,
  provider:Arc<dyn BrowseObserveProvider>,
 )->Result<Self>{
  let policy_endpoint=host.endpoint().with_role(OwnerControlRole::OrdinaryPolicy).bytes();
  Self::start_for_policy_endpoint(policy_endpoint,Some(host),coordinator,provider)
 }
 fn start_for_policy_endpoint(
  policy_endpoint:[u8;32],
  host:Option<OwnerControlHost>,
  coordinator:Arc<BrowseObserveCoordinator>,
  provider:Arc<dyn BrowseObserveProvider>,
 )->Result<Self>{
  ensure!(policy_endpoint!=[0;32],"owner browse observe endpoint invalid");
  let name=browse_observe_pipe_name(policy_endpoint);
  let runtime=cloudsync_transfer_io::runtime()?;
  let mut pipes=Vec::with_capacity(SLOTS);
  let _enter=runtime.enter();
  for slot in 0..SLOTS{
   pipes.push(ServerOptions::new().first_pipe_instance(slot==0).reject_remote_clients(true).create(&name)?);
  }
  let tasks=pipes.into_iter().map(|pipe|{
   let coord=Arc::clone(&coordinator);
   let prov=Arc::clone(&provider);
   runtime.spawn(browse_observe_listener(pipe,policy_endpoint,coord,prov))
  }).collect();
  Ok(Self{_host:host,coordinator,tasks})
 }
}

async fn browse_observe_listener(
 mut pipe:NamedPipeServer,
 endpoint:[u8;32],
 coordinator:Arc<BrowseObserveCoordinator>,
 provider:Arc<dyn BrowseObserveProvider>,
){
 loop{
  if pipe.connect().await.is_err(){break}
  let _=browse_observe_serve_one(&mut pipe,endpoint,&coordinator,&provider).await;
  if pipe.disconnect().is_err(){break}
 }
}

async fn browse_observe_serve_one(
 pipe:&mut NamedPipeServer,
 endpoint:[u8;32],
 coordinator:&Arc<BrowseObserveCoordinator>,
 provider:&Arc<dyn BrowseObserveProvider>,
)->Result<()>{
 let mut head=[0u8;frame::HEADER_LEN];
 tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut head)).await??;
 let head=frame::decode_request_header(&head)?;
 ensure!(head.op==frame::OP_OWNER_POLICY_EDIT&&head.payload_len>0&&head.payload_len<=POLICY_REQUEST_CAP,"invalid owner browse observe frame");
 let mut payload=vec![0u8;head.payload_len];
 tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut payload)).await??;
 let wire_req:BrowseObserveWireRequest=serde_json::from_slice(&payload)?;
 ensure!(wire_req.endpoint==endpoint&&wire_req.id!=[0;16],"owner browse observe endpoint/correlation differs");
 let id=wire_req.id;
 // This endpoint serves exactly one request per handle. A closed handle
 // or unsolicited extra byte drops this exact execution future; its
 // scoped cancellation guard immediately cancels the detached sweep.
 let mut disconnect=[0u8;1];
 let disposition=tokio::select!{
  result=tokio::time::timeout(BROWSE_CONTROL_TIMEOUT,coordinator.execute(wire_req.request,Arc::clone(provider)))=>match result{
   Ok(d)=>d,Err(_)=>BrowseObserveDisposition::SupersededOrCancelled,
  },
  _=pipe.read(&mut disconnect)=>return Ok(()),
 };
 let mut raw=serde_json::to_vec(&BrowseObserveWireReply{endpoint,id,disposition})?;
 if raw.len()>POLICY_REPLY_CAP{
  raw=serde_json::to_vec(&BrowseObserveWireReply{
   endpoint,id,disposition:BrowseObserveDisposition::HeldBeforeAttempt,
  })?;
 }
 let wire=frame::encode_response_frame(frame::OP_OWNER_POLICY_EDIT,&frame::Response{status:frame::STATUS_OK,payload:raw})?;
 tokio::time::timeout(FRAME_TIMEOUT,pipe.write_all(&wire)).await??;
 let _=tokio::time::timeout(FRAME_TIMEOUT,pipe.flush()).await;
 // Wait for the client to drain the response and close its pipe handle before
 // DisconnectNamedPipe tears down the server end and discards unread bytes.
 let mut eof=[0u8;1];
 let _=tokio::time::timeout(Duration::from_secs(2),pipe.read(&mut eof)).await;
 Ok(())
}

#[derive(Clone,Debug,PartialEq,Eq)]
#[doc(hidden)] pub enum BrowseObserveClientOutcome{
 Reply(BrowseObserveDisposition),
 UnavailableBeforeDispatch,
 UnknownAfterDispatch,
 Cancelled,
}

async fn call_browse_observe_policy_endpoint_async(
 policy_endpoint:[u8;32],
 request:BrowseObserveRequest,
 cancel:Option<&BrowseCancelToken>,
)->Result<BrowseObserveClientOutcome>{
 ensure!(policy_endpoint!=[0;32],"owner browse observe endpoint invalid");
 request.validate_wire()?;
 if cancel.is_some_and(BrowseCancelToken::is_cancelled){return Ok(BrowseObserveClientOutcome::Cancelled);}
 let mut id=[0u8;16];
 getrandom::fill(&mut id).map_err(|_|anyhow::anyhow!("owner browse observe correlation unavailable"))?;
 let raw=serde_json::to_vec(&BrowseObserveWireRequest{endpoint:policy_endpoint,id,request})?;
 ensure!(raw.len()<=POLICY_REQUEST_CAP,"owner browse observe request exceeds bound");
 let wire=frame::encode_request(frame::OP_OWNER_POLICY_EDIT,&raw)?;
 let mut pipe=match ClientOptions::new().open(browse_observe_pipe_name(policy_endpoint)){
  Ok(p)=>p,
  Err(_)=>return Ok(BrowseObserveClientOutcome::UnavailableBeforeDispatch),
 };
 if cancel.is_some_and(BrowseCancelToken::is_cancelled){return Ok(BrowseObserveClientOutcome::Cancelled);}
 if !matches!(tokio::time::timeout(FRAME_TIMEOUT,pipe.write_all(&wire)).await,Ok(Ok(()))){
  return Ok(BrowseObserveClientOutcome::UnknownAfterDispatch);
 }
 let _=tokio::time::timeout(FRAME_TIMEOUT,pipe.flush()).await;
 let mut head=[0u8;frame::HEADER_LEN];
 if !matches!(tokio::time::timeout(BROWSE_CONTROL_TIMEOUT+FRAME_TIMEOUT,pipe.read_exact(&mut head)).await,Ok(Ok(_))){
  return Ok(BrowseObserveClientOutcome::UnknownAfterDispatch);
 }
 if cancel.is_some_and(BrowseCancelToken::is_cancelled){return Ok(BrowseObserveClientOutcome::Cancelled);}
 let head=match frame::decode_response_header(&head){Ok(h)=>h,Err(_)=>return Ok(BrowseObserveClientOutcome::UnknownAfterDispatch)};
 if head.status!=frame::STATUS_OK||head.op!=frame::OP_OWNER_POLICY_EDIT||head.payload_len==0||head.payload_len>POLICY_REPLY_CAP{
  return Ok(BrowseObserveClientOutcome::UnknownAfterDispatch);
 }
 let mut payload=vec![0u8;head.payload_len];
 if !matches!(tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut payload)).await,Ok(Ok(_))){
  return Ok(BrowseObserveClientOutcome::UnknownAfterDispatch);
 }
 if cancel.is_some_and(BrowseCancelToken::is_cancelled){return Ok(BrowseObserveClientOutcome::Cancelled);}
 match serde_json::from_slice::<BrowseObserveWireReply>(&payload){
  Ok(reply) if reply.endpoint==policy_endpoint&&reply.id==id=>Ok(BrowseObserveClientOutcome::Reply(reply.disposition)),
  _=>Ok(BrowseObserveClientOutcome::UnknownAfterDispatch),
 }
}

/// Verified read-only owner-scoped client call to the async browse observe
/// named-pipe endpoint. Verifies the current owner registration both before
/// and after IPC dispatch.
pub(crate) fn call_browse_observe(
 observation:&OwnerControlObservation,
 request:BrowseObserveRequest,
 cancel:Option<&BrowseCancelToken>,
)->Result<BrowseObserveClientOutcome>{
 let runtime=cloudsync_transfer_io::runtime()?;
 cloudsync_transfer_io::wait_on(runtime,call_browse_observe_async(observation,request,cancel))
}
#[doc(hidden)] pub async fn call_browse_observe_async(
 observation:&OwnerControlObservation,
 request:BrowseObserveRequest,
 cancel:Option<&BrowseCancelToken>,
)->Result<BrowseObserveClientOutcome>{
 observation.verify_current()?;
 request.validate_wire()?;
 let policy_endpoint=observation.endpoint().with_role(OwnerControlRole::OrdinaryPolicy).bytes();
 let call=call_browse_observe_policy_endpoint_async(policy_endpoint,request,cancel);
 let result=if let Some(token)=cancel{
  tokio::select!{result=call=>result?,_=token.cancelled()=>BrowseObserveClientOutcome::Cancelled}
 }else{call.await?};
 if observation.verify_current().is_err(){
  return Ok(match result{
   BrowseObserveClientOutcome::UnavailableBeforeDispatch|BrowseObserveClientOutcome::Cancelled=>result,
   _=>BrowseObserveClientOutcome::UnknownAfterDispatch,
  });
 }
 Ok(result)
}
/// Read-only ordinary history route correlation, not an operation capability.
 /// Actual owner derives this from its positive native root/receipt and full
 /// current authenticated config/owner/revision stamp. No provider locator or
 /// credential is returned. A new scope or policy invalidates UI selection.
#[doc(hidden)] pub fn ordinary_history_metadata_subject(scope:[u8;32],owner:[u8;32],
 root:&crate::remote_history_journal::ScopeProof,stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp)->Result<String>{
 ensure!(scope!=[0;32]&&owner!=[0;32]&&stamp.control_generation>0&&stamp.policy_revision>0&&stamp.readiness!=[0;32]
  &&stamp.actual_config_owner_seal!=[0;32],"ordinary history metadata owner unavailable");
 Ok(blake3::hash(&serde_json::to_vec(&("CS/ordinary-history-metadata-owner/v1",scope,owner,root,stamp))?).to_hex().to_string())
}
#[doc(hidden)] pub fn decorate_ordinary_history_metadata(snapshot:&mut serde_json::Value,subject:&str)->Result<()>{
 ensure!(cloudsync_base::model::valid_hash(subject)&&subject.bytes().any(|b|b!=b'0')&&snapshot.is_object(),"ordinary history metadata correlation unavailable");
 snapshot["ordinary_history_metadata_supported"]=serde_json::json!(true);
 snapshot["ordinary_history_metadata_binding"]=serde_json::json!(subject);
 snapshot["ordinary_history_metadata_origin"]=serde_json::json!("cloudsync_owned_archive");
 snapshot["ordinary_history_metadata_readonly"]=serde_json::json!(true);
 Ok(())
}
/// Only actual complete owned archived-version inventory, never current
/// objects, native provider versions or recycled groups.
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct HistoryPurgeOwnerPreview{
 pub deletion_preview:cloudsync_base::remote_history::PurgePreview,
 pub expected_control_generation:u64,pub expected_revision:u64,pub expected_split_revision:u64,
 pub irreversible_confirmation_required:bool,pub preview_token:String,
}
impl HistoryPurgeOwnerPreview{
 #[doc(hidden)] pub fn from_actual_owner(command:&PolicyEditCommand,scope:[u8;32],owner:[u8;32],
  status:&cloudsync_base::remote_history::HistoryStatus,inventory:&cloudsync_base::remote_history::HistoryInventory)->Result<Self>{
  command.validate_wire()?;inventory.require_binding(scope,owner)?;
  ensure!(matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::PreviewPurge|HistoryEditWire::Purge{..}}),"owned history purge command differs");
  let deletion_preview=inventory.purge_preview()?;
  let mut value=Self{deletion_preview,expected_control_generation:command.expected_control_generation,expected_revision:command.expected_revision,
   expected_split_revision:command.expected_split_revision,irreversible_confirmation_required:true,preview_token:String::new()};
  value.preview_token=blake3::hash(&serde_json::to_vec(&("CS/owned-history-purge-preview/v1",scope,owner,status,&value))?).to_hex().to_string();
  if let PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token,..}}=&command.edit{ensure!(&value.preview_token==preview_token,"owned history purge preview changed")}
  Ok(value)
 }
}
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct HistoryPurgeOwnerReceipt{
 pub versions:usize,pub stored_bytes:Option<u64>,pub preview_token:String,pub proof_digest:String,
}
impl HistoryPurgeOwnerReceipt{
 #[doc(hidden)] pub fn from_settled(command:&PolicyEditCommand,scope:[u8;32],owner:[u8;32],preview:&HistoryPurgeOwnerPreview,
  mut receipts:Vec<crate::remote_history_journal::flow::HistoryPurgeMemberReceipt>)->Result<Self>{
  command.validate_wire()?;
  let PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token,confirm_irreversible:true}}=&command.edit else{anyhow::bail!("actual owned history purge command differs")};
  ensure!(scope!=[0;32]&&owner!=[0;32]&&preview_token==&preview.preview_token&&receipts.len()==preview.deletion_preview.count,"owned history purge not completely settled");
  receipts.sort_unstable_by(|a,b|a.op.cmp(&b.op));
  let mut prev=None;let mut bytes=Some(0u64);let mut h=blake3::Hasher::new_derive_key("CS/owned-history-purge-terminal/v1");
  h.update(&scope);h.update(&owner);h.update(preview_token.as_bytes());
  for receipt in &receipts{
   ensure!(receipt.op.len()==32&&receipt.op.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&prev!=Some(receipt.op.as_str())
      &&cloudsync_base::model::valid_hash(&receipt.record_digest)&&receipt.exact_absence!=[0;32],"owned history terminal receipt invalid");
   prev=Some(receipt.op.as_str());bytes=match(bytes,receipt.stored_bytes){(Some(a),Some(b))=>Some(a.checked_add(b).context("owned history extent overflow")?),_=>None};
   h.update(receipt.op.as_bytes());h.update(receipt.record_digest.as_bytes());h.update(&receipt.exact_absence);
  }
  ensure!(bytes==preview.deletion_preview.stored_bytes,"owned history purge extent differs");
  h.update(&u64::try_from(receipts.len())?.to_le_bytes());
  Ok(Self{versions:receipts.len(),stored_bytes:bytes,preview_token:preview_token.clone(),proof_digest:h.finalize().to_hex().to_string()})
 }
}
/// Compact actual terminal proof: no provider locators or raw receipt
/// member paths leave the owner. Counts must equal the freshly confirmed
/// plan. Partial completion never becomes an Applied aggregate.
#[derive(Clone,Copy,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(rename_all="snake_case")]
#[doc(hidden)] pub enum RecycleMutationOperation{Restore,PermanentDelete,Empty}
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct RecycleMutationReceipt{
 pub origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,pub operation:RecycleMutationOperation,
 pub groups:usize,pub members:usize,pub confirmed_unix_ms:Option<u64>,pub preview_token:String,pub proof_digest:String,
}
impl RecycleMutationReceipt{
 /// Actual common group flow returns each durable terminal receipt after
 /// qualified native/owned readback and journal settlement. Reuse those
 /// already-computed digests; no payload read or repeated full receipt hash.
 #[doc(hidden)] pub fn from_settled(command:&PolicyEditCommand,scope:[u8;32],owner:[u8;32],
    expected_groups:usize,expected_members:usize,mut receipts:Vec<cloudsync_base::remote_recycle::SettledGroupActionReceipt>)->Result<Self>{
  use cloudsync_base::{remote_history::HistoryGroupAction as A,remote_recycle::RecycledGroupOrigin as O};
  command.validate_wire()?;
  ensure!(scope!=[0;32]&&owner!=[0;32],"actual recycle terminal owner missing");
  let (origin,operation,token,action,code)=match &command.edit{
   PolicyEditWire::Recycle{request:RecycleEditWire::Restore{origin,preview_token,..}}=>(*origin,RecycleMutationOperation::Restore,preview_token,A::Restore,1u8),
   PolicyEditWire::Recycle{request:RecycleEditWire::PermanentDelete{origin,preview_token,confirm_irreversible:true,..}}=>(*origin,RecycleMutationOperation::PermanentDelete,preview_token,A::PurgeRecycle,2),
   PolicyEditWire::Recycle{request:RecycleEditWire::Empty{origin,preview_token,confirm_irreversible:true}}=>(*origin,RecycleMutationOperation::Empty,preview_token,A::PurgeRecycle,3),
   _=>anyhow::bail!("actual recycle terminal receipt command differs"),
  };
  ensure!(receipts.len()==expected_groups&&(operation==RecycleMutationOperation::Empty||expected_groups==1),
     "recycle operation not completely settled");
  receipts.sort_unstable_by(|a,b|a.group_op.cmp(&b.group_op));
  let mut digest=blake3::Hasher::new();digest.update(b"CS/recycle-owner-terminal/v1");
  digest.update(&scope);digest.update(&owner);digest.update(&[if origin==O::Native{1}else{2},code]);
  digest.update(token.as_bytes());
  let mut members=0usize;let mut time=None;let mut previous:Option<&str>=None;
  for record in &receipts{
    ensure!(record.scope==scope&&record.owner==owner&&record.origin==Some(origin)&&record.action==action
      &&record.member_count>0&&record.proof!=[0;32]&&record.confirmed_unix_ms>0
      &&record.group_op.len()==32&&record.group_op.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
      &&previous!=Some(record.group_op.as_str()),"recycle terminal member/owner receipt differs");
    previous=Some(&record.group_op);members=members.checked_add(record.member_count).context("recycle terminal count overflow")?;
    time=Some(time.map_or(record.confirmed_unix_ms,|v:u64|v.max(record.confirmed_unix_ms)));
    digest.update(record.group_op.as_bytes());digest.update(&record.proof);
    digest.update(&u64::try_from(record.member_count)?.to_le_bytes());digest.update(&record.confirmed_unix_ms.to_le_bytes());
  }
  ensure!(members==expected_members,"recycle operation membership not fully settled");
  digest.update(&u64::try_from(expected_groups)?.to_le_bytes());digest.update(&u64::try_from(members)?.to_le_bytes());
  Ok(Self{origin,operation,groups:expected_groups,members,confirmed_unix_ms:time,preview_token:token.clone(),proof_digest:digest.finalize().to_hex().to_string()})
 }
}
#[derive(Debug,serde::Serialize,serde::Deserialize)]
#[serde(tag="disposition",rename_all="snake_case",deny_unknown_fields)]
#[doc(hidden)] pub enum PolicyResult{Applied{snapshot:serde_json::Value},ChecksumCompatibilityObserved{snapshot:serde_json::Value},HistoryObserved{snapshot:serde_json::Value},HistoryPurged{receipt:HistoryPurgeOwnerReceipt},RecycleObserved{snapshot:serde_json::Value},RecycleApplied{receipt:RecycleMutationReceipt},QualificationPreviewed{snapshot:serde_json::Value},QualificationCompleted{snapshot:serde_json::Value},ManagementPolicyPreviewed{snapshot:serde_json::Value},ManagementPolicyApplied{snapshot:serde_json::Value},InitialRouteObserved{snapshot:serde_json::Value},InitialRoutePreviewed{snapshot:serde_json::Value},InitialRouteApplied{snapshot:serde_json::Value},HeldBeforeAttempt,UnknownAfterAttempt}
#[derive(serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyReply{endpoint:[u8;32],id:[u8;16],result:PolicyResult}
struct PendingPolicy{request:PolicyRequest,until:Instant,reply:oneshot::Sender<PolicyResult>}
async fn policy_listener(mut pipe:NamedPipeServer,endpoint:OwnerControlEndpoint,sender:mpsc::Sender<PendingPolicy>,wake:Option<mpsc::Sender<()>>){
 loop{
  if pipe.connect().await.is_err(){break}
  let _=policy_serve_one(&mut pipe,endpoint,&sender,wake.as_ref()).await;
  if pipe.disconnect().is_err(){break}
 }
}
async fn policy_serve_one(pipe:&mut NamedPipeServer,endpoint:OwnerControlEndpoint,sender:&mpsc::Sender<PendingPolicy>,wake:Option<&mpsc::Sender<()>>)->Result<()>{
 let mut head=[0;frame::HEADER_LEN];tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut head)).await??;
 let head=frame::decode_request_header(&head)?;
 ensure!(head.op==frame::OP_OWNER_POLICY_EDIT&&head.payload_len>0&&head.payload_len<=POLICY_REQUEST_CAP,"invalid owner policy frame");
 let mut payload=vec![0u8;head.payload_len];tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut payload)).await??;
 let request:PolicyRequest=serde_json::from_slice(&payload)?;
 ensure!(request.endpoint==endpoint.bytes()&&request.id!=[0;16],"owner policy endpoint/correlation differs");
 // Validate before admission. Worker still parses/revalidates after receipt.
 request.command.validate_wire()?;
 let id=request.id;let (reply,receive)=oneshot::channel();
 let pending=PendingPolicy{request,until:Instant::now()+CONTROL_TIMEOUT,reply};
 let result=match sender.try_send(pending){
  Ok(())=>{if let Some(wake)=wake{let _=wake.try_send(());}match tokio::time::timeout(CONTROL_TIMEOUT,receive).await{Ok(Ok(r))=>r,_=>PolicyResult::UnknownAfterAttempt}},
  Err(_)=>PolicyResult::HeldBeforeAttempt
 };
 let mut raw=serde_json::to_vec(&PolicyReply{endpoint:endpoint.bytes(),id,result})?;
 if raw.len()>POLICY_REPLY_CAP{raw=serde_json::to_vec(&PolicyReply{endpoint:endpoint.bytes(),id,result:PolicyResult::UnknownAfterAttempt})?;}
 let wire=frame::encode_response_frame(frame::OP_OWNER_POLICY_EDIT,&frame::Response{status:frame::STATUS_OK,payload:raw})?;
 tokio::time::timeout(FRAME_TIMEOUT,pipe.write_all(&wire)).await??;Ok(())
}
#[doc(hidden)] pub enum PolicyClientOutcome{Reply(PolicyResult),UnavailableBeforeDispatch,UnknownAfterDispatch}
/// The observation only selects the existing owner endpoint. The caller
/// sends typed policy metadata and exact expected generation, never a Config,
/// path authority or token. Unknown after bytes may reach owner is not retried.
#[doc(hidden)] pub fn call_policy(observation:&OwnerControlObservation,command:PolicyEditCommand)->Result<PolicyClientOutcome>{
 observation.verify_current()?;command.validate_wire()?;
 let endpoint=observation.endpoint().with_role(OwnerControlRole::OrdinaryPolicy);
 let mut id=[0;16];getrandom::fill(&mut id).map_err(|_|anyhow::anyhow!("owner policy correlation unavailable"))?;
 let request=PolicyRequest{endpoint:endpoint.bytes(),id,command};let raw=serde_json::to_vec(&request)?;
 ensure!(raw.len()<=POLICY_REQUEST_CAP,"owner policy command exceeds bound");
 let wire=frame::encode_request(frame::OP_OWNER_POLICY_EDIT,&raw)?;let runtime=cloudsync_transfer_io::runtime()?;
 let result=cloudsync_transfer_io::wait_on(runtime,async{
  let mut pipe=match ClientOptions::new().open(pipe_name(endpoint)){Ok(p)=>p,Err(_)=>return PolicyClientOutcome::UnavailableBeforeDispatch};
  if !matches!(tokio::time::timeout(FRAME_TIMEOUT,pipe.write_all(&wire)).await,Ok(Ok(()))){return PolicyClientOutcome::UnknownAfterDispatch}
  let mut head=[0;frame::HEADER_LEN];
  if !matches!(tokio::time::timeout(CONTROL_TIMEOUT+FRAME_TIMEOUT,pipe.read_exact(&mut head)).await,Ok(Ok(_))){return PolicyClientOutcome::UnknownAfterDispatch}
  let head=match frame::decode_response_header(&head){Ok(h)=>h,Err(_)=>return PolicyClientOutcome::UnknownAfterDispatch};
  if head.status!=frame::STATUS_OK||head.op!=frame::OP_OWNER_POLICY_EDIT||head.payload_len==0||head.payload_len>POLICY_REPLY_CAP{return PolicyClientOutcome::UnknownAfterDispatch}
  let mut payload=vec![0u8;head.payload_len];
  if !matches!(tokio::time::timeout(FRAME_TIMEOUT,pipe.read_exact(&mut payload)).await,Ok(Ok(_))){return PolicyClientOutcome::UnknownAfterDispatch}
  match serde_json::from_slice::<PolicyReply>(&payload){Ok(reply) if reply.endpoint==endpoint.bytes()&&reply.id==id=>PolicyClientOutcome::Reply(reply.result),
   _=>PolicyClientOutcome::UnknownAfterDispatch}
 });
 if observation.verify_current().is_err(){return Ok(match result{PolicyClientOutcome::UnavailableBeforeDispatch=>result,_=>PolicyClientOutcome::UnknownAfterDispatch})}
 Ok(result)
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test]
 fn initial_route_preview_single_use_binds_selection_owner_and_revisions()->Result<()>{
  let selection=InitialRouteSelection{pack:true,split:cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off,pack_target_bytes:8*1024*1024};
  let mut command=PolicyEditCommand{expected_control_generation:0,expected_revision:0,expected_split_revision:0,target:None,
   edit:PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Preview{selection}}};
  let mut slot=QualificationPreviewSlot::default();let binding=[1;32];
  assert!(!command.edit.may_change_durable_management_state());
  let preview=slot.issue_initial_route(&command,binding)?;let token=preview["preview_token"].as_str().unwrap().to_owned();
  command.edit=PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Confirm{selection,preview_token:token,confirm_layout_activation:true}};
  assert!(command.edit.may_change_durable_management_state());slot.precheck_initial_route(&command)?;
  assert!(slot.consume_initial_route(&command,[2;32]).is_err());assert!(slot.consume_initial_route(&command,binding).is_err());
  command.edit=PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Preview{selection}};
  let token=slot.issue_initial_route(&command,binding)?["preview_token"].as_str().unwrap().to_owned();
  command.edit=PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Confirm{selection,preview_token:token,confirm_layout_activation:true}};
  assert_eq!(slot.consume_initial_route(&command,binding)?,selection);assert!(slot.consume_initial_route(&command,binding).is_err());Ok(())
 }
 #[test]
 fn readonly_owner_commands_never_request_writer_cache_refresh(){
  let origin=cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed;
  let token="a".repeat(64);
  let purpose=QualificationPurpose::HistoryMoveAndArchive{max_versions:5};
  let change=ManagementPolicyChange::ConfigureInactiveHistoryRetention{max_versions:Some(7)};
  let variants=[
   (PolicyEditWire::History{request:HistoryEditWire::Observe},false),
   (PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id:None,cursor:None,limit:32}},false),
   (PolicyEditWire::History{request:HistoryEditWire::PreviewVersion{logical_id:token.clone(),version_token:token.clone()}},false),
   (PolicyEditWire::History{request:HistoryEditWire::PreviewPurge},false),
   (PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token:token.clone(),confirm_irreversible:true}},true),
   (PolicyEditWire::Recycle{request:RecycleEditWire::Observe},false),
   (PolicyEditWire::Recycle{request:RecycleEditWire::List{origin,cursor:None,limit:32}},false),
   (PolicyEditWire::Recycle{request:RecycleEditWire::ListMembers{origin,group_token:token.clone(),cursor:None,limit:32}},false),
   (PolicyEditWire::Recycle{request:RecycleEditWire::PreviewGroup{origin,group_token:token.clone()}},false),
   (PolicyEditWire::Recycle{request:RecycleEditWire::PreviewRestore{origin,group_token:token.clone(),alternate_relative:None}},false),
   (PolicyEditWire::Recycle{request:RecycleEditWire::PreviewPermanentDelete{origin,group_token:token.clone()}},false),
   (PolicyEditWire::Recycle{request:RecycleEditWire::PreviewEmpty{origin}},false),
   (PolicyEditWire::Recycle{request:RecycleEditWire::Restore{origin,group_token:token.clone(),alternate_relative:None,preview_token:token.clone(),restore_preflight:token.clone()}},true),
   (PolicyEditWire::Recycle{request:RecycleEditWire::PermanentDelete{origin,group_token:token.clone(),preview_token:token.clone(),confirm_irreversible:true}},true),
   (PolicyEditWire::Recycle{request:RecycleEditWire::Empty{origin,preview_token:token.clone(),confirm_irreversible:true}},true),
   (PolicyEditWire::Qualification{request:QualificationEditWire::Preview{purpose}},false),
   (PolicyEditWire::Qualification{request:QualificationEditWire::Confirm{purpose,preview_token:token.clone(),confirm_synthetic_probe:true}},true),
   (PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Preview{change,probe_proof:None}},false),
   (PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Confirm{change,probe_proof:None,preview_token:token,confirm_policy_change:true,confirm_native_warning:false}},true),
   (PolicyEditWire::InitializeOwnerPolicy,true),
   (PolicyEditWire::ObserveChecksumCompatibility,false),
   (PolicyEditWire::SetChecksumCompatibility{requested:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility::Off},true),
  ];
  for (wire,mutation) in variants{assert_eq!(wire.may_change_durable_management_state(),mutation)}
 }
 /// Shared policy/token semantics only: these synthetic receipts are not
 /// Google Drive qualification. The real provider loopback negative separately
 /// proves actual advertised-only native capability cannot dispatch.
 #[test]
 fn recycle_old_origin_repreview_is_required_after_policy_or_workspace_change()->Result<()>{
  use cloudsync_base::{remote_recycle as r,remote_history as h};
  let native=r::RecycledGroupOrigin::Native;
  let make=|scope:[u8;32],owner:[u8;32],n:u8|r::RecycledGroupRecord{
   group_op:format!("{n:032x}"),origin:native,confirmed_unix_ms:1000,
   plan:h::HistoryDeleteGroup{scope,owner,logical_id:[n;32],inventory_sequence:1,kind:h::GroupDeleteKind::Recycle,
    members:vec![h::HistoryGroupMember::Current(h::CurrentFileVersion{logical_id:[n;32],relative:"same.txt".into(),object_id:format!("source-{n}"),object_version:"v1".into(),stored_bytes:Some(10)})]},
   receipts:vec![h::HistoryGroupReceipt{action:h::HistoryGroupAction::Recycle,source_id:format!("source-{n}"),source_version:"v1".into(),
    location:h::HistoryGroupLocation::Recycled{locator:format!("native-trash-{n}"),object_id:format!("trash-{n}"),object_version:"v2".into()},proof:[8;32]}],
  };
  let scope_a=[1;32];let scope_b=[2;32];let owner_a=[3;32];let owner_b=[4;32];
  let a=r::RecycleGroupInventory::from_complete_observation(scope_a,owner_a,1,native,vec![make(scope_a,owner_a,5)],true)?;
  let b=r::RecycleGroupInventory::from_complete_observation(scope_b,owner_b,1,native,vec![make(scope_b,owner_b,6)],true)?;
  let ad=r::RecycleAdvertisement{native_presence:r::NativeRecyclePresence::Present,operations:r::RecycleOperations::all(r::RecycleOpEvidence::Advertised)};
  let scoped=|scope|r::ScopedRecycleCapabilities{scope,native_presence:ad.native_presence,operations:r::RecycleOperations::all(r::RecycleOpEvidence::Qualified),native_permanent_bypass:r::RecycleOpEvidence::Unknown};
  let owned=|scope|r::ScopedOwnedRecycleCapabilities{scope,operations:r::RecycleOperations::all(r::RecycleOpEvidence::Qualified)};
  let policy=|strategy|RecyclePolicyInput{recycle_enabled:Some(true),recycle_strategy:strategy,recycle_retention:r::RecycleRetention::default(),recycle_delete_delay_seconds:4};
  let cmd=|generation,request|PolicyEditCommand{expected_control_generation:generation,expected_revision:1,expected_split_revision:0,target:None,edit:PolicyEditWire::Recycle{request}};
  let original=RecycleOwnerInventory::from_actual_owner(scope_a,owner_a,(1,1,0),native,policy(r::RecycleStrategy::NativeProvider),ad,Some(scoped(scope_a)),None,r::RecycleViewOrigin::NativeScopedInventory,&a)?;
  let preview=original.preview_purge(&cmd(1,RecycleEditWire::PreviewEmpty{origin:native}))?;
  assert_eq!(preview.deletion_preview.groups,1);
  let confirm=|generation,token:String|cmd(generation,RecycleEditWire::Empty{origin:native,preview_token:token,confirm_irreversible:true});
  let switched=RecycleOwnerInventory::from_actual_owner(scope_a,owner_a,(2,1,0),native,policy(r::RecycleStrategy::MoveToOwnedTrash),ad,Some(scoped(scope_a)),Some(owned(scope_a)),r::RecycleViewOrigin::NativeScopedInventory,&a)?;
  assert!(switched.confirmed_purge(&confirm(1,preview.preview_token.clone())).is_err());
  assert!(switched.confirmed_purge(&confirm(2,preview.preview_token.clone())).is_err());
  let other=RecycleOwnerInventory::from_actual_owner(scope_b,owner_b,(2,1,0),native,policy(r::RecycleStrategy::MoveToOwnedTrash),ad,Some(scoped(scope_b)),Some(owned(scope_b)),r::RecycleViewOrigin::NativeScopedInventory,&b)?;
  assert!(other.confirmed_purge(&confirm(2,preview.preview_token)).is_err());
  let fresh=switched.preview_purge(&cmd(2,RecycleEditWire::PreviewEmpty{origin:native}))?;
  let exact=switched.confirmed_purge(&confirm(2,fresh.preview_token.clone()))?;
  assert_eq!(exact.len(),1);assert_eq!(exact[0].group_op,a.records()[0].group_op);
  assert!(other.confirmed_purge(&confirm(2,fresh.preview_token)).is_err());
  assert_eq!(b.records().len(),1);
  // Without independent actual scope evidence the provider's advertisement
  // cannot create this envelope, even with valid-looking retained metadata.
  assert!(RecycleOwnerInventory::from_actual_owner(scope_a,owner_a,(2,1,0),native,policy(r::RecycleStrategy::MoveToOwnedTrash),ad,None,None,r::RecycleViewOrigin::NativeScopedInventory,&a).is_err());
  Ok(())
 }

 #[test]
 fn management_preview_requires_exact_native_warning_and_one_use_probe_scope()->Result<()>{
  let change=ManagementPolicyChange::History{enabled:true,max_versions:Some(5)};
  let proof=hex::encode([9u8;32]);
  let mut cmd=PolicyEditCommand{expected_control_generation:2,expected_revision:5,expected_split_revision:0,target:None,edit:PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Preview{change,probe_proof:Some(proof.clone())}}};
  let mut slot=QualificationPreviewSlot::default();
  slot.remember_qualification([1;32],[9;32])?;
  assert!(slot.require_recent_qualification([2;32],&proof).is_err());slot.require_recent_qualification([1;32],&proof)?;
  let token=slot.issue_management(&cmd,[3;32],true)?["preview_token"].as_str().unwrap().to_owned();
  cmd.edit=PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Confirm{change,probe_proof:Some(proof.clone()),preview_token:token,confirm_policy_change:true,confirm_native_warning:false}};
  assert!(slot.consume_management(&cmd,[3;32]).is_err());
  cmd.edit=PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Preview{change,probe_proof:Some(proof.clone())}};
  let snapshot=slot.issue_management(&cmd,[3;32],true)?;assert_eq!(snapshot["native_warning_required"],true);
  let token=snapshot["preview_token"].as_str().unwrap().to_owned();
  cmd.edit=PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Confirm{change,probe_proof:Some(proof.clone()),preview_token:token,confirm_policy_change:true,confirm_native_warning:true}};
  let confirmed=slot.consume_management(&cmd,[3;32])?;
  assert_eq!(confirmed.change(),change);assert!(confirmed.native_warning_confirmed());
  assert_eq!(confirmed.probe_proof(),Some(proof.as_str()));
  assert!(slot.consume_management(&cmd,[3;32]).is_err());
  slot.consume_recent_qualification([1;32],&proof)?;
  assert!(slot.require_recent_qualification([1;32],&proof).is_err());Ok(())
 }
 #[test]
 fn explicit_qualification_preview_is_bound_one_use_not_policy_activation()->Result<()>{
  let purpose=QualificationPurpose::ManagedRecycle{retention:cloudsync_base::remote_recycle::RecycleRetention{days:Some(7),max_bytes:None}};
  let mut cmd=PolicyEditCommand{expected_control_generation:2,expected_revision:5,expected_split_revision:0,target:None,edit:PolicyEditWire::Qualification{request:QualificationEditWire::Preview{purpose}}};
  let mut pending=QualificationPreviewSlot::default();
  let proof=pending.issue(&cmd,[1;32])?;assert_eq!(proof["changes_policy"],false);
  let token=proof["preview_token"].as_str().context("preview token")?.to_owned();
  cmd.edit=PolicyEditWire::Qualification{request:QualificationEditWire::Confirm{purpose,preview_token:token,confirm_synthetic_probe:true}};
  assert!(pending.consume(&cmd,[2;32]).is_err());assert!(pending.consume(&cmd,[1;32]).is_err());
  cmd.edit=PolicyEditWire::Qualification{request:QualificationEditWire::Preview{purpose}};
  let token=pending.issue(&cmd,[1;32])?["preview_token"].as_str().unwrap().to_owned();
  cmd.edit=PolicyEditWire::Qualification{request:QualificationEditWire::Confirm{purpose,preview_token:token,confirm_synthetic_probe:true}};
  let receipt=pending.consume(&cmd,[1;32])?;assert_eq!(receipt.binding(),[1;32]);assert_eq!(receipt.purpose(),purpose);assert_ne!(receipt.nonce(),[0;32]);assert!(pending.consume(&cmd,[1;32]).is_err());
  cmd.expected_control_generation=0;assert!(cmd.validate_wire().is_err());Ok(())
 }

 #[test]
 fn bounded_owner_control_wire_rejects_stale_or_unproven_reply(){
  let previous=Stamp{epoch:1,sequence:4,claim:[3;32],proof:[4;32],phase:Phase::Running};
  let request=Request{endpoint:[1;32],id:[2;16],action:Action::Pause,expected:Some(previous)};
  request.validate().unwrap();
  assert_eq!(request.encode().len(),REQUEST_LEN);
  let current=Stamp{sequence:5,proof:[5;32],phase:Phase::PauseRequested,..previous};
  let wire=request.encode_reply(Reply::applied(current)).unwrap();
  assert_eq!(request.decode_reply(&wire).unwrap(),Reply::applied(current));
  assert!(request.encode_reply(Reply::applied(previous)).is_err());
  assert!(request.encode_reply(Reply::applied(Stamp{claim:[9;32],..current})).is_err());
  assert!(request.encode_reply(Reply::applied(Stamp{epoch:2,..current})).is_err());
  assert!(request.encode_reply(Reply::applied(Stamp{proof:previous.proof,..current})).is_err());
  let mut other=wire.clone();other[32]^=1;
  assert!(request.decode_reply(&other).is_err());
  assert!(request.decode_reply(&wire[..wire.len()-1]).is_err());
  let invalid=Request{expected:None,..request};assert!(invalid.validate().is_err());
  let status=Request{action:Action::Status,expected:None,..request};
  assert!(status.encode_reply(Reply::applied(current)).is_err());
  assert_eq!(status.decode_reply(&status.encode_reply(Reply::observed(current)).unwrap()).unwrap(),Reply::observed(current));
 }

 #[test]
 fn browse_snapshot_manager_charges_full_filtered_inventory_and_refuses_late_epoch_or_raw_oversize_cursor()->Result<()>{
  use cloudsync_base::{
   remote_history::{ArchivedVersion,HistoryInventory,archive_path,HistoryMetadataSnapshot},
   snapshot_policy::{BrowseDegradedReason,BrowseSnapshotKey,BrowseSnapshotLimits},
  };
  let owner=[11;32];let workspace=[21;32];let scope=[31;32];let now=Instant::now();
  let make=|n:usize,oversize:bool|->Result<HistoryInventory>{
   let mut rows=Vec::with_capacity(n.saturating_add(4));
   for i in 0..n{
    let unix_ms=1_700_000_000_000+i as u64;
    let name="doc.bin".to_owned();
    let mut identity=String::with_capacity(if oversize&&i==0{HistoryMetadataSnapshot::MAX_METADATA_BYTES+1}else{128});
    identity.push_str(&format!("object-{i}"));
    rows.push(ArchivedVersion{logical_id:if i==0{[2;32]}else{[1;32]},
     original_relative:name.clone(),archive_relative:archive_path(&name,unix_ms)?,unix_ms,
     object_id:identity,object_version:format!("v-{i}"),stored_bytes:Some(64)});
   }
   HistoryInventory::from_complete_observation(scope,owner,1,rows,true)
  };
  let command=|logical_id:Option<String>|PolicyEditCommand{
   expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
   edit:PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id,cursor:None,limit:32}},
  };
  let k2=BrowseSnapshotKey::new(owner,workspace,scope,2)?;
  let k1=BrowseSnapshotKey::new(owner,workspace,scope,1)?;
  let inventory=make(6000,false)?;
  let(n,bytes)=inventory.retained_metadata_extent();
  let mut mgr=BrowseSnapshotManager::default();
  let filtered=mgr.observe_history_versions_page(&command(Some(::hex::encode([2;32]))),k2,
   BrowsePageOptions::cached(),1,now,||Ok(inventory))?;
  assert_eq!(filtered["rows"].as_array().unwrap().len(),1);
  assert_eq!(filtered["snapshot_rows"],serde_json::json!(n));
  assert!(mgr.history_total_bytes()>=bytes);
  assert_eq!(mgr.history_len(),1);
  let mut swept=false;
  assert!(mgr.observe_history_versions_page(&command(None),k1,BrowsePageOptions::refresh(),2,now,||{
   swept=true;make(70,false)
  }).is_err());
  assert!(!swept&&mgr.history_len()==1);
  assert!(mgr.observe_history_versions_page(&command(Some(::hex::encode([2;32]))),k2,
   BrowsePageOptions::cached(),3,now,||anyhow::bail!("unexpected retained census"))?["snapshot_hit"]==true);

  let mut tight=BrowseSnapshotManager::new(BrowseSnapshotLimits{max_bytes_per_snapshot:bytes/2,
    max_total_bytes:bytes,..BrowseSnapshotLimits::default()})?;
  let degraded=tight.observe_history_versions_page(&command(Some(::hex::encode([2;32]))),k2,
   BrowsePageOptions::cached(),4,now,||make(6000,false))?;
  assert_eq!(degraded["snapshot_rows"],6000);
  assert_eq!(degraded["snapshot_cached"],false);
  assert!(degraded["next_cursor"].is_null()&&tight.history_total_bytes()==0);

  for (inventory,reason) in [(make(33,true)?,BrowseDegradedReason::MemoryCapExceeded),
    (make(HistoryMetadataSnapshot::MAX_RECORDS+1,false)?,BrowseDegradedReason::RowCapExceeded)]{
   let count=inventory.retained_metadata_extent().0;
   let mut fresh=BrowseSnapshotManager::default();
   let page=fresh.observe_history_versions_page(&command(None),k2,BrowsePageOptions::cached(),5,now,||Ok(inventory))?;
   assert_eq!(page["rows"].as_array().unwrap().len(),32);
   assert_eq!(page["snapshot_rows"],serde_json::json!(count));
   assert_eq!(page["degraded_reason"],serde_json::to_value(reason)?);
   assert!(page["next_cursor"].is_null()&&fresh.history_total_bytes()==0);
  }
  Ok(())
 }

 #[test]
 fn browse_snapshot_manager_caches_subsequent_pages_and_enforces_refresh_and_isolation()->Result<()>{
  use cloudsync_base::{
   remote_history::{ArchivedVersion,HistoryInventory,archive_path},
   remote_recycle::{RecycleGroupInventory,RecycledGroupOrigin,RecycledGroupRecord,RecycleViewOrigin},
   snapshot_policy::{BrowseDegradedReason,BrowseSnapshotKey,BrowseSnapshotLimits},
  };
  let owner=[11;32];let ws_a=[21;32];let ws_b=[22;32];let scope=[31;32];
  let make_history=|seq:u64,count:usize|->Result<HistoryInventory>{
   let mut versions=Vec::with_capacity(count);
   for i in 0..count{
    let unix_ms=1_700_000_000_000+i as u64;
    let name="doc.bin".to_owned();
    let archive=archive_path(&name,unix_ms)?;
    versions.push(ArchivedVersion{
     logical_id:[1;32],original_relative:name,archive_relative:archive,unix_ms,
     object_id:format!("obj-{seq}-{i}"),object_version:format!("v-{seq}-{i}"),stored_bytes:Some(64),
    });
   }
   HistoryInventory::from_complete_observation(scope,owner,seq,versions,true)
  };
  let mut mgr=BrowseSnapshotManager::default();
  let t0=Instant::now();
  let key_a=BrowseSnapshotKey::new(owner,ws_a,scope,1)?;
  let key_b=BrowseSnapshotKey::new(owner,ws_b,scope,1)?;
  let page_cmd=|cursor:Option<String>|PolicyEditCommand{
   expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
   edit:PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id:None,cursor,limit:32}},
  };

  let mut sweeps=0usize;
  let p1=mgr.observe_history_versions_page(&page_cmd(None),key_a,BrowsePageOptions::cached(),1_700_000_100_000,t0,||{
   sweeps+=1;make_history(1,70)
  })?;
  assert_eq!(sweeps,1);
  assert_eq!(p1["rows"].as_array().unwrap().len(),32);
  assert_eq!(p1["snapshot_cached"],true);
  assert_eq!(p1["snapshot_hit"],false);
  assert_eq!(p1["truncated"],false);
  let c2=p1["next_cursor"].as_str().unwrap().to_owned();

  // Page 2 and Page 3 MUST serve from cached snapshot with ZERO additional sweeps.
  let p2=mgr.observe_history_versions_page(&page_cmd(Some(c2.clone())),key_a,BrowsePageOptions::cached(),1_700_000_101_000,t0+Duration::from_secs(1),||{
   sweeps+=1;make_history(1,70)
  })?;
  assert_eq!(sweeps,1);
  assert_eq!(p2["rows"].as_array().unwrap().len(),32);
  assert_eq!(p2["snapshot_hit"],true);
  let c3=p2["next_cursor"].as_str().unwrap().to_owned();

  let p3=mgr.observe_history_versions_page(&page_cmd(Some(c3)),key_a,BrowsePageOptions::cached(),1_700_000_102_000,t0+Duration::from_secs(2),||{
   sweeps+=1;make_history(1,70)
  })?;
  assert_eq!(sweeps,1);
  assert_eq!(p3["rows"].as_array().unwrap().len(),6);
  assert!(p3["next_cursor"].is_null());

  // Workspace B cannot use Workspace A's snapshot or cursor.
  assert!(mgr.observe_history_versions_page(&page_cmd(Some(c2.clone())),key_b,BrowsePageOptions::cached(),1_700_000_103_000,t0+Duration::from_secs(3),||{
   sweeps+=1;make_history(1,70)
  }).is_err());

  // Explicit refresh invalidates snapshot, performs a new sweep, and rejects old cursor.
  assert!(mgr.observe_history_versions_page(&page_cmd(Some(c2.clone())),key_a,BrowsePageOptions::refresh(),1_700_000_104_000,t0+Duration::from_secs(4),||{
   sweeps+=1;make_history(1,70)
  }).is_err());
  let refreshed=mgr.observe_history_versions_page(&page_cmd(None),key_a,BrowsePageOptions::refresh(),1_700_000_105_000,t0+Duration::from_secs(5),||{
   sweeps+=1;make_history(1,70)
  })?;
  assert_eq!(sweeps,2);
  assert_eq!(refreshed["snapshot_hit"],false);
  // Old cursor from before refresh MUST fail against the freshly minted nonce.
  assert!(mgr.observe_history_versions_page(&page_cmd(Some(c2)),key_a,BrowsePageOptions::cached(),1_700_000_106_000,t0+Duration::from_secs(6),||{
   sweeps+=1;make_history(1,70)
  }).is_err());

  // TTL expiry rejects subsequent cursor without re-sweeping.
  let c2_new=refreshed["next_cursor"].as_str().unwrap().to_owned();
  assert!(mgr.observe_history_versions_page(&page_cmd(Some(c2_new)),key_a,BrowsePageOptions::cached(),1_700_000_300_000,t0+Duration::from_secs(200),||{
   sweeps+=1;make_history(1,70)
  }).is_err());
  assert_eq!(sweeps,2);

  // Bounded low-memory degradation: 70 rows > 50 cap -> not cached, truncated=true.
  let mut tight=BrowseSnapshotManager::new(BrowseSnapshotLimits{
   max_rows_per_snapshot:50,..BrowseSnapshotLimits::default()
  })?;
  let degraded=tight.observe_history_versions_page(&page_cmd(None),key_a,BrowsePageOptions::cached(),1_700_000_400_000,t0,||{
   make_history(1,70)
  })?;
  assert_eq!(degraded["snapshot_cached"],false);
  assert_eq!(degraded["truncated"],true);
  assert_eq!(degraded["degraded_reason"],serde_json::to_value(BrowseDegradedReason::RowCapExceeded)?);
  assert!(degraded["next_cursor"].is_null());
  assert_eq!(tight.history_len(),0);
  assert_eq!(tight.history_total_bytes(),0);

  // Recycle paged browse also caches subsequent pages and invalidates on mutation.
  let origin=RecycledGroupOrigin::Managed;
  let make_recycle=||->Result<RecycleGroupInventory>{
   use cloudsync_base::remote_history as h;
   let mut recs=Vec::new();
   for n in 1..=5u8{
    recs.push(RecycledGroupRecord{
     group_op:format!("{n:032x}"),origin,confirmed_unix_ms:1000+u64::from(n),
     plan:h::HistoryDeleteGroup{scope,owner,logical_id:[n;32],inventory_sequence:1,kind:h::GroupDeleteKind::Recycle,
      members:vec![h::HistoryGroupMember::Current(h::CurrentFileVersion{logical_id:[n;32],relative:format!("f{n}.txt"),object_id:format!("s{n}"),object_version:"v1".into(),stored_bytes:Some(10)})]},
     receipts:vec![h::HistoryGroupReceipt{action:h::HistoryGroupAction::Recycle,source_id:format!("s{n}"),source_version:"v1".into(),
      location:h::HistoryGroupLocation::Recycled{locator:format!("loc-{n}"),object_id:format!("t{n}"),object_version:"v2".into()},proof:[8;32]}],
    });
   }
   RecycleGroupInventory::from_complete_observation(scope,owner,1,origin,recs,true)
  };
  let rec_cmd=|cursor:Option<String>|PolicyEditCommand{
   expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
   edit:PolicyEditWire::Recycle{request:RecycleEditWire::List{origin,cursor,limit:2}},
  };
  let mut rec_sweeps=0usize;
  let r1=mgr.observe_recycle_list_page(&rec_cmd(None),owner,ws_a,scope,1,RecycleViewOrigin::ManagedScopedInventory,BrowsePageOptions::cached(),1_700_000_500_000,t0,||{
   rec_sweeps+=1;make_recycle()
  })?;
  assert_eq!(rec_sweeps,1);
  assert_eq!(r1["rows"].as_array().unwrap().len(),2);
  let rc2=r1["next_cursor"].as_str().unwrap().to_owned();
  let r2=mgr.observe_recycle_list_page(&rec_cmd(Some(rc2.clone())),owner,ws_a,scope,1,RecycleViewOrigin::ManagedScopedInventory,BrowsePageOptions::cached(),1_700_000_501_000,t0+Duration::from_secs(1),||{
   rec_sweeps+=1;make_recycle()
  })?;
  assert_eq!(rec_sweeps,1);
  assert_eq!(r2["snapshot_hit"],true);
  assert_eq!(r2["rows"].as_array().unwrap().len(),2);
  // Mutation invalidation drops recycle snapshot immediately.
  assert!(mgr.invalidate_for_mutation(owner,ws_a,scope)>=1);
  assert!(mgr.observe_recycle_list_page(&rec_cmd(Some(rc2)),owner,ws_a,scope,1,RecycleViewOrigin::ManagedScopedInventory,BrowsePageOptions::cached(),1_700_000_502_000,t0+Duration::from_secs(2),||{
   rec_sweeps+=1;make_recycle()
  }).is_err());
  Ok(())
 }

 #[test]
 fn async_observe_job_cancellation_workspace_switch_rapid_refresh_and_mutation_fence()->Result<()>{
  use cloudsync_base::{
   remote_history::{ArchivedVersion,HistoryAvailability,HistoryInventory,HistoryStatus,HistoryStrategy,MoveEvidence,ProviderHistory,archive_path},
   remote_recycle::{RecycleGroupInventory,RecycleViewOrigin,RecycledGroupOrigin,RecycledGroupRecord},
  };
  use std::sync::{Mutex as StdMutex,atomic::AtomicUsize};

  struct AsyncGate{
   entered:AtomicBool,
   release:AtomicBool,
   entered_notify:tokio::sync::Notify,
   release_notify:tokio::sync::Notify,
  }
  impl AsyncGate{
   fn new()->Self{
    Self{
     entered:AtomicBool::new(false),release:AtomicBool::new(false),
     entered_notify:tokio::sync::Notify::new(),release_notify:tokio::sync::Notify::new(),
    }
   }
   async fn enter_and_wait(&self){
    self.entered.store(true,Ordering::Release);
    self.entered_notify.notify_waiters();
    while !self.release.load(Ordering::Acquire){
     let n=self.release_notify.notified();
     if self.release.load(Ordering::Acquire){break;}
     n.await;
    }
   }
   async fn wait_entered(&self){
    while !self.entered.load(Ordering::Acquire){
     let n=self.entered_notify.notified();
     if self.entered.load(Ordering::Acquire){break;}
     n.await;
    }
   }
   fn open(&self){
    self.release.store(true,Ordering::Release);
    self.release_notify.notify_waiters();
   }
  }

  struct RaceProvider{
   owner:[u8;32],
   workspace:StdMutex<[u8;32]>,
   scope:[u8;32],
   subject:String,
   gate:StdMutex<Option<Arc<AsyncGate>>>,
   sweeps:Arc<AtomicUsize>,
   observed_cancel_flags:Arc<StdMutex<Vec<bool>>>,
   version_tag:Arc<StdMutex<String>>,
  }
  fn make_race_history(scope:[u8;32],owner:[u8;32],tag:&str,seq:u64)->Result<HistoryInventory>{
   let mut rows=Vec::with_capacity(40);
   for i in 0..40u64{
    let unix_ms=1_700_000_000_000+i;
    let name="doc.txt".to_owned();
    rows.push(ArchivedVersion{
     logical_id:[1;32],original_relative:name.clone(),archive_relative:archive_path(&name,unix_ms)?,unix_ms,
     object_id:format!("obj-{tag}-{i}"),object_version:format!("ver-{tag}-{i}"),stored_bytes:Some(32),
    });
   }
   HistoryInventory::from_complete_observation(scope,owner,seq,rows,true)
  }
  impl BrowseObserveProvider for RaceProvider{
   fn history_context(&self,_:&BrowseObserveRequest)->Result<HistoryObserveContext>{
    Ok(HistoryObserveContext{
     owner:self.owner,workspace:*self.workspace.lock().unwrap(),scope:self.scope,
     revisions:(1,1,0),metadata_subject:self.subject.clone(),as_of_unix_ms:1_700_100_000_000,
    })
   }
   fn observe_history_inventory(&self,_:&HistoryObserveContext,cancel:&BrowseCancelToken)->BrowseObserveFuture<HistoryInventory>{
    let sweeps=Arc::clone(&self.sweeps);
    let gate=self.gate.lock().unwrap().take();
    let flags=Arc::clone(&self.observed_cancel_flags);
    let tag_lock=Arc::clone(&self.version_tag);
    let scope=self.scope;let owner=self.owner;
    let cancel=cancel.clone();
    Box::pin(async move{
     sweeps.fetch_add(1,Ordering::SeqCst);
     if let Some(g)=gate{g.enter_and_wait().await;}
     flags.lock().unwrap().push(cancel.is_cancelled());
     let tag=tag_lock.lock().unwrap().clone();
     // Intentionally return a valid inventory even if cancelled so completion fencing is exercised!
     make_race_history(scope,owner,&tag,1)
    })
   }
   fn recycle_context(&self,_:&BrowseObserveRequest)->Result<RecycleObserveContext>{
    Ok(RecycleObserveContext{
     owner:self.owner,workspace:*self.workspace.lock().unwrap(),scope:self.scope,
     revisions:(1,1,0),view:RecycleViewOrigin::ManagedScopedInventory,
     origin_label:"managed".into(),as_of_unix_ms:1_700_100_000_000,
    })
   }
   fn observe_recycle_status(&self,_:&RecycleObserveContext,_:&BrowseCancelToken)->BrowseObserveFuture<serde_json::Value>{
    Box::pin(async{Ok(serde_json::json!({"ok":true}))})
   }
   fn observe_recycle_inventory(&self,_:&RecycleObserveContext,origin:RecycledGroupOrigin,_:&BrowseCancelToken)->BrowseObserveFuture<RecycleGroupInventory>{
    let scope=self.scope;let owner=self.owner;
    Box::pin(async move{
     RecycleGroupInventory::from_complete_observation(scope,owner,1,origin,Vec::<RecycledGroupRecord>::new(),true)
    })
   }
  }

  let owner=[41;32];let ws_a=[51;32];let ws_b=[52;32];let scope=[61;32];
  let subject="b".repeat(64);
  let coord=Arc::new(BrowseObserveCoordinator::default());
  let prov=Arc::new(RaceProvider{
   owner,workspace:StdMutex::new(ws_a),scope,subject:subject.clone(),
   gate:StdMutex::new(None),sweeps:Arc::new(AtomicUsize::new(0)),
   observed_cancel_flags:Arc::new(StdMutex::new(Vec::new())),
   version_tag:Arc::new(StdMutex::new("v1".into())),
  });

  let runtime=cloudsync_transfer_io::runtime()?;
  cloudsync_transfer_io::wait_on(runtime,async{
   tokio::time::timeout(Duration::from_secs(15),async{
    // 1) A -> B workspace switch race: slow Job A starts on ws_a (gen 1),
    //    then workspace switches to ws_b (gen 2) before Job A completes.
    let gen_a=coord.activate_workspace(owner,ws_a)?;
    assert_eq!(gen_a,1);
    let gate_ab=Arc::new(AsyncGate::new());
    *prov.gate.lock().unwrap()=Some(Arc::clone(&gate_ab));
    let req_a=BrowseObserveRequest{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,
     workspace_generation:gen_a,snapshot_epoch:2,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:false},
    };
    let c1=Arc::clone(&coord);let p1=Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>;
    let task_a=tokio::spawn(async move{c1.execute(req_a,p1).await});
    gate_ab.wait_entered().await;

    // Switch A -> B while Job A is suspended inside its async sweep!
    *prov.workspace.lock().unwrap()=ws_b;
    let gen_b=coord.activate_workspace(owner,ws_b)?;
    assert_eq!(gen_b,2);
    gate_ab.open();
    let disp_a=task_a.await?;
    assert_eq!(disp_a,BrowseObserveDisposition::SupersededOrCancelled);
    assert_eq!(coord.stats_snapshot().history_entries,0,"fenced ws_a job must NOT pollute cache");
    assert!(coord.stats_snapshot().fenced_completions>=1);
    assert_eq!(prov.observed_cancel_flags.lock().unwrap().last().copied(),Some(true));

    // Stale workspace generation (gen_a=1) rejected at admission with zero sweep!
    let sweeps_before=prov.sweeps.load(Ordering::SeqCst);
    let stale_ws_disp=coord.execute(BrowseObserveRequest{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,
     workspace_generation:gen_a,snapshot_epoch:2,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:false},
    },Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>).await;
    assert_eq!(stale_ws_disp,BrowseObserveDisposition::StaleWorkspaceGeneration);
    assert_eq!(prov.sweeps.load(Ordering::SeqCst),sweeps_before);

    // 2) Rapid refresh race on ws_b (gen 2): Job 1 (refresh=true) pauses in sweep,
    //    Job 2 (refresh=true) supersedes it and completes first, then Job 1 finishes late.
    let gate_ref=Arc::new(AsyncGate::new());
    *prov.gate.lock().unwrap()=Some(Arc::clone(&gate_ref));
    let req_ref1=BrowseObserveRequest{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,
     workspace_generation:gen_b,snapshot_epoch:5,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:true},
    };
    let c2=Arc::clone(&coord);let p2=Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>;
    let task_ref1=tokio::spawn(async move{c2.execute(req_ref1,p2).await});
    gate_ref.wait_entered().await;

    // Job 2 arrives while Job 1 is still sweeping (no gate -> completes immediately).
    *prov.version_tag.lock().unwrap()="v2".into();
    let disp_ref2=coord.execute(BrowseObserveRequest{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,
     workspace_generation:gen_b,snapshot_epoch:5,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:true},
    },Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>).await;
    let snap_ref2=match disp_ref2{
     BrowseObserveDisposition::Observed{snapshot}=>snapshot,
     other=>anyhow::bail!("expected refresh 2 observed, got {other:?}"),
    };
    assert_eq!(snap_ref2["snapshot_epoch"],5);
    assert_eq!(snap_ref2["snapshot_cached"],true);
    let cursor_ref2=snap_ref2["next_cursor"].as_str().unwrap().to_owned();

    // Now let Job 1 finish late -> MUST be fenced and MUST NOT overwrite Job 2's snapshot!
    gate_ref.open();
    assert_eq!(task_ref1.await?,BrowseObserveDisposition::SupersededOrCancelled);
    // Job 2's continuation cursor still hits with ZERO extra sweep!
    let sweeps_before_p2=prov.sweeps.load(Ordering::SeqCst);
    let disp_p2=coord.execute(BrowseObserveRequest{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,
     workspace_generation:gen_b,snapshot_epoch:5,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:Some(cursor_ref2),limit:32,refresh:false},
    },Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>).await;
    match disp_p2{
     BrowseObserveDisposition::Observed{snapshot}=>{
      assert_eq!(snapshot["snapshot_hit"],true);
      assert_eq!(snapshot["rows"].as_array().unwrap().len(),8);
     }
     other=>anyhow::bail!("expected cached page 2 hit, got {other:?}"),
    }
    assert_eq!(prov.sweeps.load(Ordering::SeqCst),sweeps_before_p2);

    // 3) Older epoch (4 < 5) rejected without evicting epoch 5 or running sweep!
    let disp_old=coord.execute(BrowseObserveRequest{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,
     workspace_generation:gen_b,snapshot_epoch:4,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:true},
    },Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>).await;
    assert_eq!(disp_old,BrowseObserveDisposition::StaleEpoch);
    assert_eq!(prov.sweeps.load(Ordering::SeqCst),sweeps_before_p2);
    assert_eq!(coord.stats_snapshot().history_entries,1);

    // 4) Mutation invalidation during an in-flight sweep fences stale pre-mutation rows,
    //    and write authorization strictly verifies fresh actual receipts (never browse cache).
    let gate_mut=Arc::new(AsyncGate::new());
    *prov.gate.lock().unwrap()=Some(Arc::clone(&gate_mut));
    let req_pre_mut=BrowseObserveRequest{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,
     workspace_generation:gen_b,snapshot_epoch:6,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:true},
    };
    let c3=Arc::clone(&coord);let p3=Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>;
    let task_pre_mut=tokio::spawn(async move{c3.execute(req_pre_mut,p3).await});
    gate_mut.wait_entered().await;

    let live_before=make_race_history(scope,owner,&prov.version_tag.lock().unwrap().clone(),1)?;
    let status=HistoryStatus{
     native_history:ProviderHistory::Unsupported,native_move:MoveEvidence::Qualified,
     availability:HistoryAvailability::Optional,requested:true,enabled:true,max_versions:Some(10),
     history_strategy:HistoryStrategy::MoveAndArchive,native_duplicate_confirmation_required:false,
    };
    let preview_cmd=PolicyEditCommand{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
     edit:PolicyEditWire::History{request:HistoryEditWire::PreviewPurge},
    };
    let old_preview=HistoryPurgeOwnerPreview::from_actual_owner(&preview_cmd,scope,owner,&status,&live_before)?;
    // Mutate live state + notify coordinator before pre-mutation sweep returns.
    *prov.version_tag.lock().unwrap()="v3-mutated".into();
    let _=coord.invalidate_for_mutation(owner,ws_b,scope);
    gate_mut.open();
    assert_eq!(task_pre_mut.await?,BrowseObserveDisposition::SupersededOrCancelled);
    assert_eq!(coord.stats_snapshot().history_entries,0);
    assert_eq!(coord.stats_snapshot().history_bytes,0);

    // Fresh-receipt write isolation: stale purge preview token MUST fail against live_after.
    let live_after=make_race_history(scope,owner,&prov.version_tag.lock().unwrap().clone(),1)?;
    let stale_purge=PolicyEditCommand{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
     edit:PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token:old_preview.preview_token,confirm_irreversible:true}},
    };
    assert!(HistoryPurgeOwnerPreview::from_actual_owner(&stale_purge,scope,owner,&status,&live_after).is_err());
    Ok::<(),anyhow::Error>(())
   }).await.context("async observe test timed out")?
  })
 }

 #[test]
 fn owner_browse_observe_named_pipe_canonical_envelope_roundtrip_and_overbudget_degradation()->Result<()>{
  use cloudsync_base::{
   remote_history::{ArchivedVersion,CurrentFileVersion,GroupDeleteKind,HistoryDeleteGroup,HistoryGroupAction,HistoryGroupLocation,HistoryGroupMember,HistoryGroupReceipt,HistoryInventory,archive_path},
   remote_recycle::{RecycleGroupInventory,RecycleViewOrigin,RecycledGroupOrigin,RecycledGroupRecord},
   snapshot_policy::{BrowseDegradedReason,BrowseSnapshotLimits},
  };
  use std::sync::atomic::AtomicUsize;

  struct PipeFixtureProvider{
   owner:[u8;32],workspace:[u8;32],scope:[u8;32],subject:String,
   history_sweeps:Arc<AtomicUsize>,recycle_status_sweeps:Arc<AtomicUsize>,recycle_list_sweeps:Arc<AtomicUsize>,
   recycle_count:usize,recycle_oversize_locator:bool,
  }
  impl BrowseObserveProvider for PipeFixtureProvider{
   fn history_context(&self,_:&BrowseObserveRequest)->Result<HistoryObserveContext>{
    Ok(HistoryObserveContext{
     owner:self.owner,workspace:self.workspace,scope:self.scope,
     revisions:(3,4,5),metadata_subject:self.subject.clone(),as_of_unix_ms:1_700_200_000_000,
    })
   }
   fn observe_history_inventory(&self,_:&HistoryObserveContext,_:&BrowseCancelToken)->BrowseObserveFuture<HistoryInventory>{
    let sweeps=Arc::clone(&self.history_sweeps);
    let scope=self.scope;let owner=self.owner;
    Box::pin(async move{
     sweeps.fetch_add(1,Ordering::SeqCst);
     let mut rows=Vec::with_capacity(50);
     for i in 0..50u64{
      let unix_ms=1_700_200_000_000+i;
      rows.push(ArchivedVersion{
       logical_id:[9;32],original_relative:"report.bin".into(),
       archive_relative:archive_path("report.bin",unix_ms)?,unix_ms,
       object_id:format!("ho-{i}"),object_version:format!("hv-{i}"),stored_bytes:Some(128),
      });
     }
     HistoryInventory::from_complete_observation(scope,owner,1,rows,true)
    })
   }
   fn recycle_context(&self,_:&BrowseObserveRequest)->Result<RecycleObserveContext>{
    Ok(RecycleObserveContext{
     owner:self.owner,workspace:self.workspace,scope:self.scope,
     revisions:(3,4,5),view:RecycleViewOrigin::ManagedScopedInventory,
     origin_label:"managed".into(),as_of_unix_ms:1_700_200_000_500,
    })
   }
   fn observe_recycle_status(&self,_:&RecycleObserveContext,_:&BrowseCancelToken)->BrowseObserveFuture<serde_json::Value>{
    let sweeps=Arc::clone(&self.recycle_status_sweeps);
    Box::pin(async move{
     sweeps.fetch_add(1,Ordering::SeqCst);
     Ok(serde_json::json!({
      "current":{"recycle_enabled":true,"recycle_strategy":"move_to_owned_trash","recycle_retention":{},"recycle_delete_delay_seconds":4},
      "status":{"route":"managed_enabled","native_presence":"absent","effective_enabled":true}
     }))
    })
   }
   fn observe_recycle_inventory(&self,_:&RecycleObserveContext,origin:RecycledGroupOrigin,_:&BrowseCancelToken)->BrowseObserveFuture<RecycleGroupInventory>{
    let sweeps=Arc::clone(&self.recycle_list_sweeps);
    let scope=self.scope;let owner=self.owner;
    let count=self.recycle_count;let oversize=self.recycle_oversize_locator;
    Box::pin(async move{
     sweeps.fetch_add(1,Ordering::SeqCst);
     let mut recs=Vec::with_capacity(count);
     for i in 1..=count{
      let mut logical=[0u8;32];
      logical[..8].copy_from_slice(&(i as u64).to_le_bytes());
      let mut locator=if oversize&&i==1{String::with_capacity(128*1024)}else{String::new()};
      locator.push_str(&format!("managed-loc-{i}"));
      recs.push(RecycledGroupRecord{
       group_op:format!("{i:032x}"),origin,confirmed_unix_ms:1_700_200_000_000+i as u64,
       plan:HistoryDeleteGroup{
        scope,owner,logical_id:logical,inventory_sequence:1,kind:GroupDeleteKind::Recycle,
        members:vec![HistoryGroupMember::Current(CurrentFileVersion{
         logical_id:logical,relative:format!("f-{i}.bin"),object_id:format!("s-{i}"),object_version:"v1".into(),stored_bytes:Some(64),
        })],
       },
       receipts:vec![HistoryGroupReceipt{
        action:HistoryGroupAction::Recycle,source_id:format!("s-{i}"),source_version:"v1".into(),
        location:HistoryGroupLocation::Recycled{locator,object_id:format!("t-{i}"),object_version:"v2".into()},proof:[7;32],
       }],
      });
     }
     RecycleGroupInventory::from_complete_observation(scope,owner,1,origin,recs,true)
    })
   }
  }

  let owner=[71;32];let workspace=[72;32];let scope=[73;32];
  let subject="f".repeat(64);
  let mut endpoint=[0u8;32];
  getrandom::fill(&mut endpoint).map_err(|_|anyhow::anyhow!("test endpoint nonce"))?;
  let coord=Arc::new(BrowseObserveCoordinator::default());
  let ws_gen=coord.activate_workspace(owner,workspace)?;
  let prov=Arc::new(PipeFixtureProvider{
   owner,workspace,scope,subject:subject.clone(),
   history_sweeps:Arc::new(AtomicUsize::new(0)),recycle_status_sweeps:Arc::new(AtomicUsize::new(0)),recycle_list_sweeps:Arc::new(AtomicUsize::new(0)),
   recycle_count:5,recycle_oversize_locator:false,
  });
  let server=OwnerBrowseObserveServer::start_for_policy_endpoint(
   endpoint,None,Arc::clone(&coord),Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>,
  )?;

  let runtime=cloudsync_transfer_io::runtime()?;
  cloudsync_transfer_io::wait_on(runtime,async{
   tokio::time::timeout(Duration::from_secs(15),async{
    // 1) history-list-versions page 1 -> canonical envelope over real Windows named pipe.
    let h1=call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:false},
    },None).await?;
    let snap_h1=match h1{
     BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{snapshot})=>snapshot,
     other=>anyhow::bail!("unexpected history page 1 outcome: {other:?}"),
    };
    assert_eq!(prov.history_sweeps.load(Ordering::SeqCst),1);
    assert_eq!(snap_h1["rows"].as_array().unwrap().len(),32);
    assert_eq!(snap_h1["as_of_unix_ms"],1_700_200_000_000u64);
    assert_eq!(snap_h1["snapshot_epoch"],10);
    assert_eq!(snap_h1["snapshot_ttl_ms"],120_000);
    assert_eq!(snap_h1["snapshot_cached"],true);
    assert_eq!(snap_h1["snapshot_hit"],false);
    assert_eq!(snap_h1["truncated"],false);
    assert!(snap_h1["degraded_reason"].is_null());
    assert_eq!(snap_h1["ordinary_history_metadata_supported"],true);
    assert_eq!(snap_h1["ordinary_history_metadata_readonly"],true);
    assert_eq!(snap_h1["ordinary_history_metadata_origin"],"cloudsync_owned_archive");
    assert_eq!(snap_h1["ordinary_history_metadata_binding"],subject);
    let c2=snap_h1["next_cursor"].as_str().unwrap().to_owned();

    // Page 2 over named pipe hits bound snapshot with ZERO additional sweeps.
    let h2=call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:Some(c2.clone()),limit:32,refresh:false},
    },None).await?;
    let snap_h2=match h2{
     BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{snapshot})=>snapshot,
     other=>anyhow::bail!("unexpected history page 2 outcome: {other:?}"),
    };
    assert_eq!(prov.history_sweeps.load(Ordering::SeqCst),1);
    assert_eq!(snap_h2["snapshot_hit"],true);
    assert_eq!(snap_h2["rows"].as_array().unwrap().len(),18);
    assert!(snap_h2["next_cursor"].is_null());

    // Explicit refresh with cursor rejected by wire validation; refresh without cursor re-sweeps.
    assert!(call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:Some(c2.clone()),limit:32,refresh:true},
    },None).await.is_err());
    let hr=call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:true},
    },None).await?;
    let snap_hr=match hr{
     BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{snapshot})=>snapshot,
     other=>anyhow::bail!("unexpected history refresh outcome: {other:?}"),
    };
    assert_eq!(prov.history_sweeps.load(Ordering::SeqCst),2);
    assert_eq!(snap_hr["snapshot_hit"],false);

    // Pre-cancelled client token short-circuits without contacting server.
    let cancelled=BrowseCancelToken::new();
    cancelled.cancel();
    assert_eq!(call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::RecycleObserve{refresh:false},
    },Some(&cancelled)).await?,BrowseObserveClientOutcome::Cancelled);

    // 2) recycle-observe round-trip over named pipe: cached + hit + explicit refresh.
    let ro1=call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::RecycleObserve{refresh:false},
    },None).await?;
    let snap_ro1=match ro1{
     BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{snapshot})=>snapshot,
     other=>anyhow::bail!("unexpected recycle-observe outcome: {other:?}"),
    };
    let expected_binding=recycle_browse_metadata_binding(owner,workspace,scope,(3,4,5),"managed")?;
    assert_eq!(prov.recycle_status_sweeps.load(Ordering::SeqCst),1);
    assert_eq!(snap_ro1["as_of_unix_ms"],1_700_200_000_500u64);
    assert_eq!(snap_ro1["snapshot_epoch"],10);
    assert_eq!(snap_ro1["snapshot_ttl_ms"],120_000);
    assert_eq!(snap_ro1["snapshot_cached"],true);
    assert_eq!(snap_ro1["snapshot_hit"],false);
    assert_eq!(snap_ro1["truncated"],false);
    assert!(snap_ro1["degraded_reason"].is_null());
    assert_eq!(snap_ro1["recycle_browse_readonly"],true);
    assert_eq!(snap_ro1["recycle_browse_origin"],"managed");
    assert_eq!(snap_ro1["recycle_browse_binding"],expected_binding);

    let ro2=call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::RecycleObserve{refresh:false},
    },None).await?;
    let snap_ro2=match ro2{
     BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{snapshot})=>snapshot,
     other=>anyhow::bail!("unexpected recycle-observe hit outcome: {other:?}"),
    };
    assert_eq!(prov.recycle_status_sweeps.load(Ordering::SeqCst),1);
    assert_eq!(snap_ro2["snapshot_hit"],true);

    let ro3=call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::RecycleObserve{refresh:true},
    },None).await?;
    let snap_ro3=match ro3{
     BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{snapshot})=>snapshot,
     other=>anyhow::bail!("unexpected recycle-observe refresh outcome: {other:?}"),
    };
    assert_eq!(prov.recycle_status_sweeps.load(Ordering::SeqCst),2);
    assert_eq!(snap_ro3["snapshot_hit"],false);

    // 3) recycle-list paged round-trip over named pipe.
    let rl1=call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Managed,cursor:None,limit:2,refresh:false},
    },None).await?;
    let snap_rl1=match rl1{
     BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{snapshot})=>snapshot,
     other=>anyhow::bail!("unexpected recycle-list page 1 outcome: {other:?}"),
    };
    assert_eq!(prov.recycle_list_sweeps.load(Ordering::SeqCst),1);
    assert_eq!(snap_rl1["rows"].as_array().unwrap().len(),2);
    assert_eq!(snap_rl1["recycle_browse_readonly"],true);
    assert_eq!(snap_rl1["recycle_browse_origin"],"managed");
    assert_eq!(snap_rl1["recycle_browse_binding"],expected_binding);
    let rc2=snap_rl1["next_cursor"].as_str().unwrap().to_owned();
    let rl2=call_browse_observe_policy_endpoint_async(endpoint,BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:ws_gen,snapshot_epoch:10,
     command:BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Managed,cursor:Some(rc2),limit:2,refresh:false},
    },None).await?;
    let snap_rl2=match rl2{
     BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{snapshot})=>snapshot,
     other=>anyhow::bail!("unexpected recycle-list page 2 outcome: {other:?}"),
    };
    assert_eq!(prov.recycle_list_sweeps.load(Ordering::SeqCst),1);
    assert_eq!(snap_rl2["snapshot_hit"],true);

    // 4) Over-budget recycle snapshots clear next_cursor to null and distinguish RowCap vs MemoryCap.
    let tight_rows_coord=Arc::new(BrowseObserveCoordinator::new(BrowseSnapshotLimits{
     max_rows_per_snapshot:3,..BrowseSnapshotLimits::default()
    })?);
    let wg_r=tight_rows_coord.activate_workspace(owner,workspace)?;
    let deg_row=tight_rows_coord.execute(BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:wg_r,snapshot_epoch:1,
     command:BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Managed,cursor:None,limit:2,refresh:false},
    },Arc::clone(&prov) as Arc<dyn BrowseObserveProvider>).await;
    match deg_row{
     BrowseObserveDisposition::Observed{snapshot}=>{
      assert_eq!(snapshot["snapshot_cached"],false);
      assert_eq!(snapshot["truncated"],true);
      assert_eq!(snapshot["degraded_reason"],serde_json::to_value(BrowseDegradedReason::RowCapExceeded)?);
      assert!(snapshot["next_cursor"].is_null());
      assert_eq!(tight_rows_coord.stats_snapshot().recycle_bytes,0);
     }
     other=>anyhow::bail!("expected recycle row-cap degraded snapshot, got {other:?}"),
    }

    let mem_prov=Arc::new(PipeFixtureProvider{
     owner,workspace,scope,subject:subject.clone(),
     history_sweeps:Arc::new(AtomicUsize::new(0)),recycle_status_sweeps:Arc::new(AtomicUsize::new(0)),recycle_list_sweeps:Arc::new(AtomicUsize::new(0)),
     recycle_count:3,recycle_oversize_locator:true,
    });
    let tight_mem_coord=Arc::new(BrowseObserveCoordinator::new(BrowseSnapshotLimits{
     max_bytes_per_snapshot:32*1024,max_total_bytes:64*1024,..BrowseSnapshotLimits::default()
    })?);
    let wg_m=tight_mem_coord.activate_workspace(owner,workspace)?;
    let deg_mem=tight_mem_coord.execute(BrowseObserveRequest{
     expected_control_generation:3,expected_revision:4,expected_split_revision:5,
     workspace_generation:wg_m,snapshot_epoch:1,
     command:BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Managed,cursor:None,limit:2,refresh:false},
    },mem_prov as Arc<dyn BrowseObserveProvider>).await;
    match deg_mem{
     BrowseObserveDisposition::Observed{snapshot}=>{
      assert_eq!(snapshot["snapshot_cached"],false);
      assert_eq!(snapshot["truncated"],true);
      assert_eq!(snapshot["degraded_reason"],serde_json::to_value(BrowseDegradedReason::MemoryCapExceeded)?);
      assert!(snapshot["next_cursor"].is_null());
      assert_eq!(tight_mem_coord.stats_snapshot().recycle_bytes,0);
     }
     other=>anyhow::bail!("expected recycle memory-cap degraded snapshot, got {other:?}"),
    }
    Ok::<(),anyhow::Error>(())
   }).await.context("named pipe browse observe test timed out")?
  })?;

  // Dropping the server shuts down the coordinator and frees 100% of retained cache bytes.
  drop(server);
  let final_stats=coord.stats_snapshot();
  assert_eq!(final_stats.history_bytes,0);
  assert_eq!(final_stats.recycle_bytes,0);
  assert_eq!(final_stats.recycle_status_bytes,0);
  Ok(())
 }
 #[test]
 fn owner_browse_pipe_disconnect_cancels_exact_live_job_without_resetting_owner()->Result<()>{
  use cloudsync_base::{remote_history::HistoryInventory,remote_recycle::{RecycleGroupInventory,RecycledGroupOrigin,RecycleViewOrigin}};
  struct Probe{
   token:Mutex<Option<BrowseCancelToken>>,
   saw_first:AtomicBool,
  }
  impl BrowseObserveProvider for Probe{
   fn history_context(&self,_:&BrowseObserveRequest)->Result<HistoryObserveContext>{anyhow::bail!("not a history fixture")}
   fn observe_history_inventory(&self,_:&HistoryObserveContext,_:&BrowseCancelToken)->BrowseObserveFuture<HistoryInventory>{
    Box::pin(async{anyhow::bail!("not a history fixture")})
   }
   fn recycle_context(&self,_:&BrowseObserveRequest)->Result<RecycleObserveContext>{
    Ok(RecycleObserveContext{owner:[91;32],workspace:[92;32],scope:[93;32],revisions:(1,2,3),
     view:RecycleViewOrigin::ManagedScopedInventory,origin_label:"managed".into(),as_of_unix_ms:1_700_200_000_000})
   }
   fn observe_recycle_status(&self,_:&RecycleObserveContext,cancel:&BrowseCancelToken)->BrowseObserveFuture<serde_json::Value>{
    if !self.saw_first.swap(true,Ordering::AcqRel){
     *self.token.lock().unwrap()=Some(cancel.clone());
     Box::pin(std::future::pending())
    }else{
     Box::pin(async{Ok(serde_json::json!({
      "current":{"recycle_enabled":true,"recycle_strategy":"move_to_owned_trash","recycle_retention":{},"recycle_delete_delay_seconds":4},
      "status":{"route":"managed_enabled","native_presence":"absent","effective_enabled":true}
     }))})
    }
   }
   fn observe_recycle_inventory(&self,_:&RecycleObserveContext,_:RecycledGroupOrigin,_:&BrowseCancelToken)->BrowseObserveFuture<RecycleGroupInventory>{
    Box::pin(async{anyhow::bail!("not a group fixture")})
   }
  }
  let mut endpoint=[0u8;32];getrandom::fill(&mut endpoint).map_err(|_|anyhow::anyhow!("test endpoint nonce"))?;
  let coord=Arc::new(BrowseObserveCoordinator::default());
  let provider=Arc::new(Probe{token:Mutex::new(None),saw_first:AtomicBool::new(false)});
  let generation=coord.activate_workspace([91;32],[92;32])?;
  let server=OwnerBrowseObserveServer::start_for_policy_endpoint(endpoint,None,Arc::clone(&coord),provider.clone())?;
  let request=|epoch|BrowseObserveRequest{expected_control_generation:1,expected_revision:2,expected_split_revision:3,
   workspace_generation:generation,snapshot_epoch:epoch,command:BrowseObserveCommand::RecycleObserve{refresh:true}};
  let runtime=cloudsync_transfer_io::runtime()?;
  cloudsync_transfer_io::wait_on(runtime,async{
   tokio::time::timeout(Duration::from_secs(15),async{
    let first=request(1);
    let client=tokio::spawn(async move{call_browse_observe_policy_endpoint_async(endpoint,first,None).await});
    let token=loop{
     let token=provider.token.lock().unwrap().clone();
     if let Some(token)=token{break token;}
     tokio::time::sleep(Duration::from_millis(10)).await;
    };
    // The first actual named-pipe call is still in native-equivalent work.
    // Drop only its handle. Observe the exact token before admitting another
    // request so the test cannot accidentally pass because of supersession.
    assert!(!token.is_cancelled());client.abort();assert!(client.await.unwrap_err().is_cancelled());
    token.cancelled().await;
    assert!(token.is_cancelled());assert_eq!(coord.stats_snapshot().recycle_status_entries,0);
    let later=call_browse_observe_policy_endpoint_async(endpoint,request(2),None).await?;
    assert!(matches!(later,BrowseObserveClientOutcome::Reply(BrowseObserveDisposition::Observed{..})));
    assert_eq!(coord.stats_snapshot().workspace_generation,generation);
    Ok::<(),anyhow::Error>(())
   }).await.context("actual browse pipe cancellation test timed out")?
  })?;
  drop(server);Ok(())
 }
}
