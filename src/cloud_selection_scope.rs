use std::{collections::{BTreeMap,BTreeSet},path::PathBuf,sync::{Arc,Condvar,Mutex,OnceLock},time::{Duration,Instant}};
const MAX_PENDING:usize=256;
const MAX_PATH_UNITS:usize=1024;
const MAX_DEPTH:usize=32;
pub(super) fn scope_path_valid(root:&std::path::Path,path:&std::path::Path)->bool{
    use std::path::Component;
    let Ok(relative)=path.strip_prefix(root) else{return false};
    let mut count=0;
    for c in relative.components(){
        if !matches!(c,Component::Normal(_)){return false}
        count+=1;if count>MAX_DEPTH{return false}
    }
    count!=0&&path.to_string_lossy().encode_utf16().count()<=MAX_PATH_UNITS&&
      root.to_string_lossy().encode_utf16().count()<=MAX_PATH_UNITS
}
#[derive(Clone,Debug)]
pub(super) struct Witness {
    pub root:PathBuf,pub path:PathBuf,pub root_volume:u64,pub root_file:u64,pub volume:u64,pub file_id:u64,
    pub identity:Vec<u8>,pub excluded:bool,
}
#[derive(Clone)]
struct Job{epoch:u64,seq:u64,witness:Witness}
struct State{
    epoch:u64,seq:u64,rules:Option<[u8;32]>,pending:BTreeMap<PathBuf,Job>,
    running:Option<(PathBuf,u64)>,closing:bool,finished:bool,uncertain:bool,
}
impl State{
    fn new()->Self{Self{epoch:0,seq:0,rules:None,pending:BTreeMap::new(),running:None,closing:false,finished:false,uncertain:false}}
    fn snapshot(&mut self,rules:[u8;32])->Option<u64>{
        if self.closing{return None}
        if self.rules.as_ref()!=Some(&rules){
            if !self.pending.is_empty()||self.running.is_some(){self.uncertain=true;}
            self.pending.clear();let Some(next)=self.epoch.checked_add(1) else{self.closing=true;self.uncertain=true;return None};self.epoch=next;
            self.rules=Some(rules);
        }
        Some(self.epoch)
    }
    fn enqueue(&mut self,epoch:u64,witness:Witness)->bool{
        if self.closing||epoch!=self.epoch{return false}
        if witness.identity.is_empty()||witness.identity.len()>4096||!scope_path_valid(&witness.root,&witness.path){return false}
        if self.pending.len()>=MAX_PENDING&&!self.pending.contains_key(&witness.path){self.uncertain=true;return false}
        let Some(seq)=self.seq.checked_add(1) else{self.uncertain=true;return false};self.seq=seq;
        self.pending.insert(witness.path.clone(),Job{epoch,seq,witness});true
    }
    fn current(&self,j:&Job)->bool{
        !self.closing&&self.epoch==j.epoch&&self.running.as_ref()==Some(&(j.witness.path.clone(),j.seq))&&
        !self.pending.contains_key(&j.witness.path)
    }
}
type Shared=Arc<(Mutex<State>,Condvar)>;
static ROOTS:OnceLock<Mutex<BTreeSet<String>>>=OnceLock::new();
fn roots()->&'static Mutex<BTreeSet<String>>{ROOTS.get_or_init(||Mutex::new(BTreeSet::new()))}
struct RootLease(String);
impl Drop for RootLease{fn drop(&mut self){if let Ok(mut r)=roots().lock(){r.remove(&self.0);}}}
struct Finish(Shared);
impl Drop for Finish{fn drop(&mut self){if let Ok(mut s)=self.0.0.lock(){s.finished=true;s.running=None;self.0.1.notify_all();}}}
#[derive(Debug,PartialEq,Eq)]
pub(super) enum Drain{Completed,CancelledOrUncertain,StillRunningUnknown}
pub(super) struct ScopeQueue{shared:Shared}
impl ScopeQueue{
    // One worker per physical owned root. The root gate survives a timed-out
    // close until the actual worker exits; no raw provider/session pointer is retained.
    pub(super) fn start(root_key:String,publish:impl Fn(&Witness,&dyn Fn()->bool)->bool+Send+'static)->Option<Self>{
        {let mut roots=roots().lock().ok()?;if !roots.insert(root_key.clone()){return None}}
        let lease=RootLease(root_key);
        let shared=Arc::new((Mutex::new(State::new()),Condvar::new()));
        let child=shared.clone();
        std::thread::Builder::new().name("cloudsync-selection-scope".into()).spawn(move||{
            let _lease=lease;
            let _finish=Finish(child.clone());
            loop{
                let job={
                    let mut s=match child.0.lock(){Ok(s)=>s,Err(_)=>return};
                    while s.pending.is_empty()&&!s.closing{s=match child.1.wait(s){Ok(s)=>s,Err(_)=>return};}
                    if s.closing{return}
                    let Some((key,job))=s.pending.pop_first() else{continue};
                    s.running=Some((key,job.seq));job
                };
                let current=||child.0.lock().map(|s|s.current(&job)).unwrap_or(false);
                let applied=current()&&std::panic::catch_unwind(std::panic::AssertUnwindSafe(||publish(&job.witness,&current))).unwrap_or(false);
                if let Ok(mut s)=child.0.lock(){
                    if !applied||!s.current(&job){s.uncertain=true;}
                    s.running=None;child.1.notify_all();
                }else{return}
            }
        }).ok()?;
        Some(Self{shared})
    }
    pub(super) fn snapshot(&self,rules:[u8;32])->Option<u64>{self.shared.0.lock().ok()?.snapshot(rules)}
    pub(super) fn enqueue(&self,epoch:u64,witness:Witness)->bool{
        let Ok(mut s)=self.shared.0.lock() else{return false};let ok=s.enqueue(epoch,witness);
        if ok{self.shared.1.notify_one();}ok
    }
    pub(super) fn close(&self,limit:Duration)->Drain{
        let deadline=Instant::now()+limit;
        let Ok(mut s)=self.shared.0.lock() else{return Drain::StillRunningUnknown};
        s.closing=true;if !s.pending.is_empty()||s.running.is_some(){s.uncertain=true;}
        s.pending.clear();self.shared.1.notify_all();
        while !s.finished{
            let now=Instant::now();if now>=deadline{return Drain::StillRunningUnknown}
            s=match self.shared.1.wait_timeout(s,deadline-now){Ok((s,_))=>s,Err(_)=>return Drain::StillRunningUnknown};
        }
        if s.uncertain{Drain::CancelledOrUncertain}else{Drain::Completed}
    }
}
impl Drop for ScopeQueue{fn drop(&mut self){let _=self.close(Duration::from_millis(0));}}

#[cfg(test)]
mod tests{
    use super::*;
    fn witness(name:&str,excluded:bool)->Witness{
        Witness{root:PathBuf::from("synthetic-root"),path:PathBuf::from("synthetic-root").join(name),root_volume:1,root_file:1,volume:1,file_id:2,identity:vec![8],excluded}
    }
    #[test]
    fn scope_queue_coalesces_bounds_and_invalidates_epoch(){
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
        let root=PathBuf::from("synthetic-root");
        assert!(scope_path_valid(&root,&root.join("remote-group").join("nested").join("file")));
        assert!(!scope_path_valid(&root,&root));
        assert!(!scope_path_valid(&root,&root.join("..").join("outside")));
        assert!(!scope_path_valid(&root,&(0..33).fold(root.clone(),|p,_|p.join("a"))));
        assert!(s.enqueue(e,witness("a",true)));assert!(s.enqueue(e,witness("a",false)));
        assert_eq!(s.pending.len(),1);assert!(!s.pending.values().next().unwrap().witness.excluded);
        let (key,j)=s.pending.pop_first().unwrap();s.running=Some((key,j.seq));assert!(s.current(&j));
        assert!(s.enqueue(e,witness("a",true)));assert!(!s.current(&j));
        let n=s.snapshot([2;32]).unwrap();assert_ne!(e,n);assert!(!s.current(&j));assert!(s.pending.is_empty());
        assert!(!s.enqueue(e,witness("a",true)));
        for i in 0..MAX_PENDING{assert!(s.enqueue(n,witness(&format!("file{i}"),true)))}
        assert!(!s.enqueue(n,witness("overflow",true)));assert_eq!(s.pending.len(),MAX_PENDING);
    }
    #[test]
    fn scope_queue_close_reports_unknown_while_fake_publisher_is_held(){
        let (entered,ready)=std::sync::mpsc::sync_channel(1);
        let (release,held)=std::sync::mpsc::sync_channel(1);
        let key="pure-test-owned-root".to_owned();
        let q=ScopeQueue::start(key.clone(),move|_,current|{entered.send(()).unwrap();held.recv().unwrap();current()}).unwrap();
        let e=q.snapshot([1;32]).unwrap();assert!(q.enqueue(e,witness("a",true)));
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(q.close(Duration::from_millis(1)),Drain::StillRunningUnknown);
        assert!(ScopeQueue::start(key,|_,_|true).is_none());
        release.send(()).unwrap();assert_eq!(q.close(Duration::from_secs(2)),Drain::CancelledOrUncertain);
    }
}
