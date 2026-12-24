//! Detached pure candidate: real file-payload TRANSFER lifecycle for non-WPS callers.
//! NOT registered; no output, filesystem, network or GUI operations. The caller must
//! supply an authorized planner-relative display path, not a provider key/URL/temp path.
//! An ack means logical payload accepted by the actual protocol or checked destination
//! write, not local input read, compression, buffer fill or reuse. Final commit/manifest
//! and authority validation is a separate prerequisite to Complete.
use serde::Serialize;
use std::collections::{BTreeMap,BTreeSet};
const JSON_EXACT_MAX:u64=9_007_199_254_740_991;
const ACTIVE_MAX:usize=4096;
const CHUNK_MAX:usize=1_000_000;
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]#[serde(rename_all="lowercase")]
pub(crate) enum Direction{Upload,Download}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]#[serde(rename_all="snake_case")]
pub(crate) enum SourceKind{RemoteAck,LocalCheckedWrite,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]#[serde(rename_all="lowercase")]
enum Phase{Start,Progress,Complete,Error}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]pub(crate) struct Event{path:String,phase:Phase,direction:Direction,source:SourceKind,completed_bytes:Option<u64>,total_bytes:Option<u64>}
impl Event{
 /// Compatible WPS TRANSFER shape. Null completed is reserved for an actual count
 /// exceeding the existing UI's exact JSON-number range; it is never clamped or faked.
 /// Unknown total/null makes that old UI indeterminate, and terminal events still clear it.
 pub fn line(&self)->anyhow::Result<String>{Ok(format!("TRANSFER {}",serde_json::to_string(self)?))}
}
fn display_path(p:&str)->bool{crate::model::valid_path(p)&&!p.chars().any(char::is_control)&&!crate::local_apply_contract::reserved(p)&&!p.split('/').any(|s|{let n=s.to_ascii_lowercase();n==".cloudsync-direct"||n==".cloudsync-managed-state"||[".cloudsync-upload-",".cloudsync-managed-stage-",".cloudsync-managed-quarantine-"].into_iter().any(|prefix|n.strip_prefix(prefix).is_some_and(|x|{let x=x.strip_suffix(".tmp").unwrap_or(x);(x.len()==32||x.len()==64)&&x.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}))})}
fn js(n:u64)->Option<u64>{(n<=JSON_EXACT_MAX).then_some(n)}
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) struct AttemptToken{key:String,id:u64}
#[derive(Clone,Debug)]pub(crate) enum PayloadPlan{
 /// A real transfer is planned and its total logical payload bytes are known.
 Continuous(u64),
 /// A real transfer started, but no honest total is available from the provider.
 Unknown,
 /// Missing logical chunks only; excludes reused/local pieces and metadata.
 Chunks(Vec<(u32,u64)>),
 /// Metadata-only or fully deduped action. Never emit imaginary transfer progress.
 NoPayload,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub(crate) enum Evidence{
 /// Real cumulative accepted/verified payload bytes for the current attempt.
 ConfirmedCumulative(u64), LocalCheckedCumulative(u64),
 /// Acked/verified missing chunk; credit once per index, with exact planned length.
 ConfirmedChunk{index:u32,bytes:u64},
 /// Local source reads, queued or buffered bytes, compression and reuse never credit progress.
 BufferedOrReused,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub(crate) enum Finish{VerifiedCommit,TransferFailed,Cancelled}
struct Attempt{path:String,direction:Direction,source:SourceKind,id:u64,done:u64,total:Option<u64>,chunks:Option<BTreeMap<u32,u64>>,credited:BTreeSet<u32>}
impl Attempt{fn event(&self,phase:Phase)->Event{Event{path:self.path.clone(),phase,direction:self.direction,source:self.source,completed_bytes:if self.source==SourceKind::Unknown{None}else{js(self.done)},total_bytes:self.total.and_then(js)}}}
#[derive(Default)]pub(crate) struct Book{next:u64,active:BTreeMap<String,Attempt>}
impl Book{
 pub fn begin(&mut self,path:&str,direction:Direction,source:SourceKind,plan:PayloadPlan)->anyhow::Result<Option<(AttemptToken,Event)>>{use anyhow::{ensure,Context};ensure!(display_path(path),"invalid display path");
  ensure!(source!=SourceKind::Unknown||matches!(&plan,PayloadPlan::Unknown|PayloadPlan::NoPayload),"unknown source cannot claim a known transfer total");ensure!(!matches!(&plan,PayloadPlan::Chunks(_))||source==SourceKind::RemoteAck,"chunk ack requires confirmed remote source");let (total,chunks)=match plan{PayloadPlan::NoPayload|PayloadPlan::Continuous(0)=>return Ok(None),PayloadPlan::Continuous(n)=>(Some(n),None),PayloadPlan::Unknown=>(None,None),PayloadPlan::Chunks(v)=>{if v.is_empty(){return Ok(None)}ensure!(v.len()<=CHUNK_MAX,"chunk plan bound");let mut m=BTreeMap::new();let mut total=0u64;for(index,size)in v{ensure!(size>0&&m.insert(index,size).is_none(),"invalid/duplicate missing chunk");total=total.checked_add(size).context("payload total overflow")?;}(Some(total),Some(m))}};
  let key=path.to_lowercase();ensure!(!self.active.contains_key(&key),"display path already transferring");ensure!(self.active.len()<ACTIVE_MAX,"active transfer bound");let id=self.next.checked_add(1).context("attempt overflow")?;self.next=id;
  let a=Attempt{path:path.into(),direction,source,id,done:0,total,chunks,credited:BTreeSet::new()};let event=a.event(Phase::Start);self.active.insert(key.clone(),a);Ok(Some((AttemptToken{key,id},event)))
 }
 fn get(&mut self,t:&AttemptToken)->anyhow::Result<&mut Attempt>{let a=self.active.get_mut(&t.key).ok_or_else(||anyhow::anyhow!("no active transfer"))?;anyhow::ensure!(a.id==t.id,"stale transfer attempt");Ok(a)}
 pub fn observe(&mut self,t:&AttemptToken,e:Evidence)->anyhow::Result<Option<Event>>{use anyhow::{ensure,Context};let a=self.get(t)?;match e{Evidence::BufferedOrReused=>Ok(None),Evidence::ConfirmedCumulative(n)|Evidence::LocalCheckedCumulative(n)=>{ensure!((matches!(e,Evidence::ConfirmedCumulative(_))&&a.source==SourceKind::RemoteAck)||(matches!(e,Evidence::LocalCheckedCumulative(_))&&a.source==SourceKind::LocalCheckedWrite),"payload evidence source mismatch");ensure!(a.chunks.is_none(),"chunk transfer requires exact ack");ensure!(n>=a.done&&a.total.is_none_or(|total|n<=total),"non-monotonic/out-of-range confirmed bytes");if n==a.done{return Ok(None)}a.done=n;Ok(Some(a.event(Phase::Progress)))},Evidence::ConfirmedChunk{index,bytes}=>{ensure!(a.source==SourceKind::RemoteAck,"chunk source mismatch");let planned=a.chunks.as_ref().context("not a chunk transfer")?.get(&index).context("unplanned chunk")?;ensure!(*planned==bytes,"chunk acknowledgement length mismatch");if a.credited.contains(&index){return Ok(None)}let done=a.done.checked_add(bytes).context("payload overflow")?;ensure!(a.total.is_some_and(|n|done<=n),"chunk credit exceeds total");a.credited.insert(index);a.done=done;Ok(Some(a.event(Phase::Progress)))}}}
 pub fn finish(&mut self,t:&AttemptToken,outcome:Finish)->anyhow::Result<Event>{use anyhow::ensure;let a=self.get(t)?;let phase=match outcome{Finish::VerifiedCommit=>{ensure!(a.total.is_none_or(|n|n==a.done),"commit byte count incomplete");ensure!(a.chunks.as_ref().is_none_or(|m|m.len()==a.credited.len()),"missing chunk acknowledgements");Phase::Complete},Finish::TransferFailed|Finish::Cancelled=>Phase::Error};let event=a.event(phase);self.active.remove(&t.key);Ok(event)}
 /// Only use after the real child/agent transfer is cancelled or stopped. No errors,
 /// credentials, provider origin, request metadata or other raw string are emitted.
 pub fn stop_all(&mut self)->Vec<Event>{std::mem::take(&mut self.active).into_values().map(|a|a.event(Phase::Error)).collect()}
}
#[cfg(test)]mod pure_transfer_events{
 use super::*;
 #[test]fn known_actual_bytes_no_buffer_credit(){let mut b=Book::default();let (t,s)=b.begin("course/file.bin",Direction::Upload,SourceKind::RemoteAck,PayloadPlan::Continuous(100)).unwrap().unwrap();assert_eq!(s.completed_bytes,Some(0));assert_eq!(s.total_bytes,Some(100));assert!(b.observe(&t,Evidence::BufferedOrReused).unwrap().is_none());assert!(b.finish(&t,Finish::VerifiedCommit).is_err());assert_eq!(b.observe(&t,Evidence::ConfirmedCumulative(21)).unwrap().unwrap().completed_bytes,Some(21));assert!(b.observe(&t,Evidence::ConfirmedCumulative(20)).is_err());assert!(b.observe(&t,Evidence::ConfirmedCumulative(101)).is_err());assert!(b.observe(&t,Evidence::ConfirmedCumulative(21)).unwrap().is_none());b.observe(&t,Evidence::ConfirmedCumulative(100)).unwrap();let c=b.finish(&t,Finish::VerifiedCommit).unwrap();assert_eq!(c.phase,Phase::Complete);assert!(b.observe(&t,Evidence::ConfirmedCumulative(100)).is_err());}
 #[test]fn no_payload_does_not_fake_transfer(){let mut b=Book::default();for p in [PayloadPlan::NoPayload,PayloadPlan::Continuous(0),PayloadPlan::Chunks(vec![])]{assert!(b.begin("x",Direction::Upload,SourceKind::RemoteAck,p).unwrap().is_none())}assert!(b.stop_all().is_empty());}
 #[test]fn deduplicated_chunk_credits_only_real_missing_bytes(){let mut b=Book::default();let(t,s)=b.begin("a",Direction::Download,SourceKind::RemoteAck,PayloadPlan::Chunks(vec![(2,8),(5,12)])).unwrap().unwrap();assert_eq!(s.total_bytes,Some(20));assert!(b.observe(&t,Evidence::ConfirmedChunk{index:1,bytes:8}).is_err());assert!(b.observe(&t,Evidence::ConfirmedChunk{index:2,bytes:7}).is_err());assert_eq!(b.observe(&t,Evidence::ConfirmedChunk{index:5,bytes:12}).unwrap().unwrap().completed_bytes,Some(12));assert!(b.observe(&t,Evidence::ConfirmedChunk{index:5,bytes:12}).unwrap().is_none());assert!(b.finish(&t,Finish::VerifiedCommit).is_err());assert_eq!(b.observe(&t,Evidence::ConfirmedChunk{index:2,bytes:8}).unwrap().unwrap().completed_bytes,Some(20));assert_eq!(b.finish(&t,Finish::VerifiedCommit).unwrap().phase,Phase::Complete);assert!(b.begin("a",Direction::Upload,SourceKind::RemoteAck,PayloadPlan::Chunks(vec![(2,8),(2,8)])).is_err());}
 #[test]fn retry_no_old_attempt_credit_or_false_complete(){let mut b=Book::default();let(t,_)=b.begin("a",Direction::Upload,SourceKind::RemoteAck,PayloadPlan::Continuous(10)).unwrap().unwrap();b.observe(&t,Evidence::ConfirmedCumulative(4)).unwrap();let x=b.finish(&t,Finish::TransferFailed).unwrap();assert_eq!(x.phase,Phase::Error);assert_eq!(x.completed_bytes,Some(4));let(t2,start)=b.begin("a",Direction::Upload,SourceKind::RemoteAck,PayloadPlan::Continuous(10)).unwrap().unwrap();assert_eq!(start.completed_bytes,Some(0));assert!(b.observe(&t,Evidence::ConfirmedCumulative(10)).is_err());assert!(b.finish(&t,Finish::VerifiedCommit).is_err());assert_eq!(b.finish(&t2,Finish::Cancelled).unwrap().phase,Phase::Error);}
 #[test]fn unknown_total_and_unrepresentable_numbers_not_fabricated(){let mut b=Book::default();let(t,s)=b.begin("a",Direction::Download,SourceKind::RemoteAck,PayloadPlan::Unknown).unwrap().unwrap();assert_eq!(s.total_bytes,None);let p=b.observe(&t,Evidence::ConfirmedCumulative(7)).unwrap().unwrap();assert_eq!(p.completed_bytes,Some(7));assert_eq!(p.total_bytes,None);let c=b.finish(&t,Finish::VerifiedCommit).unwrap();assert_eq!(c.total_bytes,None);let(t,s)=b.begin("big",Direction::Upload,SourceKind::RemoteAck,PayloadPlan::Continuous(JSON_EXACT_MAX+1)).unwrap().unwrap();assert_eq!(s.total_bytes,None);let p=b.observe(&t,Evidence::ConfirmedCumulative(JSON_EXACT_MAX+1)).unwrap().unwrap();assert_eq!(p.completed_bytes,None);assert_eq!(p.total_bytes,None);assert_eq!(b.finish(&t,Finish::VerifiedCommit).unwrap().phase,Phase::Complete);}
 #[test]fn path_and_event_never_raw_url_credential_or_temp_origin(){let mut b=Book::default();for p in ["https://server/x","D:/Users/test/file","/absolute","\\\\share\\a","a:stream","a\nline",".cloudsync-managed-state/index.sqlite",".cloudsync-direct/history/a.bin"]{assert!(b.begin(p,Direction::Upload,SourceKind::RemoteAck,PayloadPlan::Unknown).is_err(),"unexpected display path: {p}")};let(t,s)=b.begin("course/文件.bin",Direction::Download,SourceKind::RemoteAck,PayloadPlan::Continuous(10)).unwrap().unwrap();let line=s.line().unwrap();assert!(line.starts_with("TRANSFER "));let value:serde_json::Value=serde_json::from_str(line.strip_prefix("TRANSFER ").unwrap()).unwrap();assert_eq!(value.as_object().unwrap().len(),6);assert_eq!(value["source"],"remote_ack");assert_eq!(value["direction"],"download");assert_eq!(value["path"],"course/文件.bin");let err=b.finish(&t,Finish::TransferFailed).unwrap().line().unwrap();assert!(!err.contains("http"));assert!(!err.contains("credential"));}
 #[test]fn same_display_path_no_parallel_collision_and_stop_clears_all(){let mut b=Book::default();let(t,_)=b.begin("A.txt",Direction::Upload,SourceKind::RemoteAck,PayloadPlan::Unknown).unwrap().unwrap();assert!(b.begin("a.TXT",Direction::Download,SourceKind::RemoteAck,PayloadPlan::Unknown).is_err());let(t2,_)=b.begin("B.txt",Direction::Download,SourceKind::RemoteAck,PayloadPlan::Continuous(10)).unwrap().unwrap();let e=b.stop_all();assert_eq!(e.len(),2);assert!(e.iter().all(|x|x.phase==Phase::Error));assert!(b.observe(&t,Evidence::ConfirmedCumulative(1)).is_err());assert!(b.finish(&t2,Finish::VerifiedCommit).is_err());assert!(b.stop_all().is_empty());}
 #[test]fn local_and_unknown_sources_never_masquerade_as_remote_ack(){let mut b=Book::default();let(t,start)=b.begin("local.bin",Direction::Upload,SourceKind::LocalCheckedWrite,PayloadPlan::Continuous(8)).unwrap().unwrap();assert_eq!(start.source,SourceKind::LocalCheckedWrite);assert!(b.observe(&t,Evidence::ConfirmedCumulative(8)).is_err());assert!(b.observe(&t,Evidence::BufferedOrReused).unwrap().is_none());assert_eq!(b.observe(&t,Evidence::LocalCheckedCumulative(8)).unwrap().unwrap().completed_bytes,Some(8));assert_eq!(b.finish(&t,Finish::VerifiedCommit).unwrap().source,SourceKind::LocalCheckedWrite);assert!(b.begin("unknown",Direction::Upload,SourceKind::Unknown,PayloadPlan::Continuous(8)).is_err());let(t,event)=b.begin("unknown",Direction::Upload,SourceKind::Unknown,PayloadPlan::Unknown).unwrap().unwrap();assert_eq!(event.completed_bytes,None);assert_eq!(event.total_bytes,None);assert!(b.observe(&t,Evidence::ConfirmedCumulative(8)).is_err());assert!(b.observe(&t,Evidence::LocalCheckedCumulative(8)).is_err());assert_eq!(b.finish(&t,Finish::VerifiedCommit).unwrap().completed_bytes,None);}
 #[test]fn checked_chunk_sum_overflow_and_unknown_total_ignored_not_reset(){let mut b=Book::default();assert!(b.begin("overflow",Direction::Upload,SourceKind::RemoteAck,PayloadPlan::Chunks(vec![(1,u64::MAX),(2,1)])).is_err());let(t,_)=b.begin("a",Direction::Download,SourceKind::RemoteAck,PayloadPlan::Unknown).unwrap().unwrap();b.observe(&t,Evidence::ConfirmedCumulative(9)).unwrap();assert!(b.observe(&t,Evidence::BufferedOrReused).unwrap().is_none());assert!(b.observe(&t,Evidence::ConfirmedCumulative(8)).is_err());assert_eq!(b.finish(&t,Finish::Cancelled).unwrap().completed_bytes,Some(9));}
}
