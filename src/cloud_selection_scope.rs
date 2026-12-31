use std::{collections::{BTreeMap,BTreeSet},path::PathBuf,sync::{Arc,Mutex,OnceLock},time::{Duration,Instant}};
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
#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct Witness {
    pub root:PathBuf,pub path:PathBuf,pub root_volume:u64,pub root_file:u64,pub volume:u64,pub file_id:u64,
    pub identity:Vec<u8>,pub excluded:bool,
}
#[derive(Clone,PartialEq,Eq)]
struct Job{epoch:u64,seq:u64,witness:Witness}
pub(super) struct ScopeScan{epoch:u64,cursor:Option<PathBuf>,next:BTreeMap<PathBuf,Witness>,running:Option<Job>,running_changed:bool}
impl ScopeScan{
    fn page_wants_path(&self,path:&std::path::Path)->bool{
        if self.cursor.as_ref().is_some_and(|p|path<=p.as_path()){return false}
        self.next.len()<MAX_PENDING||self.next.contains_key(path)||
            self.next.last_key_value().is_some_and(|(p,_)|path<p.as_path())
    }
    // Skip only witness construction for paths which this bounded page
    // cannot admit. Its largest key can only decrease once full. Always
    // observe the exact captured running path, even outside this page.
    pub(super) fn wants_path(&self,path:&std::path::Path)->bool{
        self.running.as_ref().is_some_and(|j|j.witness.path==path)||self.page_wants_path(path)
    }
    pub(super) fn offer(&mut self,witness:Witness){
        if witness.identity.is_empty()||witness.identity.len()>4096||!scope_path_valid(&witness.root,&witness.path){return}
        // Admission paging must not hide a changed in-flight witness. Keep
        // just the exact running job captured at scan start, independently
        // of the cursor and bounded page; do not admit extra work here.
        if self.running.as_ref().is_some_and(|j|j.witness.path==witness.path&&j.witness!=witness){
            self.running_changed=true;
        }
        if !self.page_wants_path(&witness.path){return}
        if self.next.len()>=MAX_PENDING&&!self.next.contains_key(&witness.path){
            self.next.pop_last();
        }
        self.next.insert(witness.path.clone(),witness);
    }
}
struct State{
    epoch:u64,seq:u64,rules:Option<[u8;32]>,pending:BTreeMap<PathBuf,Job>,
    running:Option<Job>,running_invalidated:bool,cursor:Option<PathBuf>,dispatch_cursor:Option<PathBuf>,closing:bool,finished:bool,uncertain:bool,
}
impl State{
    fn new()->Self{Self{epoch:0,seq:0,rules:None,pending:BTreeMap::new(),running:None,running_invalidated:false,cursor:None,dispatch_cursor:None,closing:false,finished:false,uncertain:false}}
    fn snapshot(&mut self,rules:[u8;32])->Option<u64>{
        if self.closing{return None}
        if self.rules.as_ref()!=Some(&rules){
            if !self.pending.is_empty()||self.running.is_some(){self.uncertain=true;}
            self.pending.clear();self.cursor=None;self.dispatch_cursor=None;let Some(next)=self.epoch.checked_add(1) else{self.closing=true;self.uncertain=true;return None};self.epoch=next;
            self.rules=Some(rules);
        }
        Some(self.epoch)
    }
    fn enqueue(&mut self,epoch:u64,witness:Witness)->bool{
        if self.closing||epoch!=self.epoch{return false}
        if witness.identity.is_empty()||witness.identity.len()>4096||!scope_path_valid(&witness.root,&witness.path){return false}
        // A scan can observe the exact same complete witness while a slow
        // publisher is in flight. Its repetition must not invalidate the
        // current job. Compare all fields, never just a path or state.
        if self.pending.get(&witness.path).is_some_and(|j|j.epoch==epoch&&j.witness==witness){return true}
        if let Some(running)=self.running.as_ref(){
            if running.epoch==epoch&&running.witness.path==witness.path{
                if !self.running_invalidated&&!self.pending.contains_key(&witness.path)&&running.witness==witness{return true}
                if running.witness!=witness{self.running_invalidated=true;}
            }
        }
        // A changed running witness has already been fenced, even if this
        // queue is too full to admit its replacement yet. Retrying a fresh
        // scan can admit it later; never restore an invalidated old job.
        if self.pending.len()>=MAX_PENDING&&!self.pending.contains_key(&witness.path){self.uncertain=true;return false}
        let Some(seq)=self.seq.checked_add(1) else{self.uncertain=true;return false};self.seq=seq;
        self.pending.insert(witness.path.clone(),Job{epoch,seq,witness});true
    }
    fn scan(&self,epoch:u64)->Option<ScopeScan>{
        if self.closing||epoch!=self.epoch{return None}
        Some(ScopeScan{epoch,cursor:self.cursor.clone(),next:BTreeMap::new(),running:self.running.clone(),running_changed:false})
    }
    fn admit_scan(&mut self,scan:ScopeScan)->bool{
        if self.closing||scan.epoch!=self.epoch||scan.cursor!=self.cursor{return false}
        // Only fence the same running job observed by this scan, not a
        // successor which might already have started. This is sticky even
        // when the replacement cannot be admitted in this page.
        if scan.running_changed&&scan.running.is_some()&&scan.running==self.running{
            self.running_invalidated=true;
        }
        if scan.next.is_empty(){self.cursor=None;return true}
        for (path,witness) in scan.next{
            if !self.enqueue(scan.epoch,witness){return false}
            self.cursor=Some(path);
        }
        true
    }
    // Separate rotating dispatch cursor: admission can wrap and requeue low
    // paths while older high paths are still pending. Choosing pop_first
    // indefinitely can starve those accepted paths under a slow publisher.
    fn dequeue(&mut self)->Option<Job>{
        if self.closing||self.running.is_some(){return None}
        let key=self.dispatch_cursor.as_ref().and_then(|p|{
            self.pending.range((std::ops::Bound::Excluded(p.clone()),std::ops::Bound::Unbounded))
                .next().map(|(key,_)|key.clone())
        }).or_else(||self.pending.first_key_value().map(|(key,_)|key.clone()))?;
        let job=self.pending.remove(&key)?;
        self.dispatch_cursor=Some(key.clone());
        self.running=Some(job.clone());self.running_invalidated=false;
        Some(job)
    }
    fn current(&self,j:&Job)->bool{
        !self.closing&&!self.running_invalidated&&self.epoch==j.epoch&&self.running.as_ref()==Some(j)&&
        !self.pending.contains_key(&j.witness.path)
    }
}
type Shared=Arc<(Mutex<State>,tokio::sync::Notify,tokio::sync::watch::Sender<bool>)>;
static ROOTS:OnceLock<Mutex<BTreeSet<String>>>=OnceLock::new();
fn roots()->&'static Mutex<BTreeSet<String>>{ROOTS.get_or_init(||Mutex::new(BTreeSet::new()))}
struct RootLease(String);
impl Drop for RootLease{fn drop(&mut self){if let Ok(mut r)=roots().lock(){r.remove(&self.0);}}}
struct Finish(Shared);
impl Drop for Finish{fn drop(&mut self){if let Ok(mut s)=self.0.0.lock(){s.finished=true;s.running=None;self.0.2.send_replace(true);}}}
#[derive(Debug,PartialEq,Eq)]
pub(super) enum Drain{Completed,CancelledOrUncertain,StillRunningUnknown}
pub(super) struct ScopeQueue{shared:Shared}
impl ScopeQueue{
    // One worker per physical owned root. The root gate survives a timed-out
    // close until the actual worker exits; no raw provider/session pointer is retained.
    #[cfg(test)]
    fn start(root_key:String,publish:impl Fn(&Witness,&dyn Fn()->bool)->bool+Send+'static)->Option<Self>{
        Self::start_with_guard(root_key,(),publish)
    }
    // An optional retained owner guard is transferred to the worker, not
    // borrowed from the provider. A timeout cannot release it prematurely.
    pub(super) fn start_with_guard(root_key:String,guard:impl Send+'static,publish:impl Fn(&Witness,&dyn Fn()->bool)->bool+Send+'static)->Option<Self>{
        {let mut roots=roots().lock().ok()?;if !roots.insert(root_key.clone()){return None}}
        let lease=RootLease(root_key);
        let shared=Arc::new((Mutex::new(State::new()),tokio::sync::Notify::new(),tokio::sync::watch::channel(false).0));
        let child=shared.clone();
        drop(crate::transfer::dispatch::service(move||async move{
            // Locals drop in reverse declaration order: release the held
            // root gate before Finish publishes the terminal acknowledgement.
            // A clean close can therefore immediately start its successor.
            let _finish=Finish(child.clone());
            let _lease=lease;
            // Both the publisher and its owner guard must drop before the
            // root gate is released and Finish signals terminal completion.
            let _guard=guard;
            let publish=publish;
            loop{
                let job={
                    let mut s=match child.0.lock(){Ok(s)=>s,Err(_)=>return};
                    if s.closing{return}
                    s.dequeue()
                };
                let Some(job)=job else{
                    child.1.notified().await;
                    continue;
                };
                let current=||child.0.lock().map(|s|s.current(&job)).unwrap_or(false);
                let applied=current()&&std::panic::catch_unwind(std::panic::AssertUnwindSafe(||publish(&job.witness,&current))).unwrap_or(false);
                if let Ok(mut s)=child.0.lock(){
                    if !applied||!s.current(&job){s.uncertain=true;}
                    s.running=None;
                }else{return}
                tokio::task::yield_now().await;
            }
        }));
        Some(Self{shared})
    }
    pub(super) fn snapshot(&self,rules:[u8;32])->Option<u64>{self.shared.0.lock().ok()?.snapshot(rules)}
    pub(super) fn scan(&self,epoch:u64)->Option<ScopeScan>{self.shared.0.lock().ok()?.scan(epoch)}
    pub(super) fn admit_scan(&self,scan:ScopeScan)->bool{
        let Ok(mut s)=self.shared.0.lock() else{return false};let ok=s.admit_scan(scan);
        self.shared.1.notify_one();ok
    }
    pub(super) fn enqueue(&self,epoch:u64,witness:Witness)->bool{
        let Ok(mut s)=self.shared.0.lock() else{return false};let ok=s.enqueue(epoch,witness);
        if ok{self.shared.1.notify_one();}ok
    }
    pub(super) fn close(&self,limit:Duration)->Drain{
        let mut finished=self.shared.2.subscribe();
        let Ok(mut s)=self.shared.0.lock() else{return Drain::StillRunningUnknown};
        s.closing=true;if !s.pending.is_empty()||s.running.is_some(){s.uncertain=true;}
        s.pending.clear();self.shared.1.notify_one();
        if !s.finished {
            drop(s);
            if limit.is_zero() || (!cloudsync_transfer_io::in_task() && tokio::runtime::Handle::try_current().is_ok()){
                return Drain::StillRunningUnknown
            }
            let done=cloudsync_transfer_io::wait(async{
                matches!(tokio::time::timeout(limit,finished.wait_for(|v|*v)).await,Ok(Ok(_)))
            });
            if !done{return Drain::StillRunningUnknown}
            s=match self.shared.0.lock(){Ok(s)=>s,Err(_)=>return Drain::StillRunningUnknown};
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
        let (_key,j)=s.pending.pop_first().unwrap();s.running=Some(j.clone());s.running_invalidated=false;assert!(s.current(&j));
        assert!(s.enqueue(e,witness("a",true)));assert!(!s.current(&j));
        let n=s.snapshot([2;32]).unwrap();assert_ne!(e,n);assert!(!s.current(&j));assert!(s.pending.is_empty());
        assert!(!s.enqueue(e,witness("a",true)));
        for i in 0..MAX_PENDING{assert!(s.enqueue(n,witness(&format!("file{i}"),true)))}
        assert!(!s.enqueue(n,witness("overflow",true)));assert_eq!(s.pending.len(),MAX_PENDING);
    }
    #[test]
    fn scope_scan_services_520_fresh_paths_and_discards_old_epoch(){
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();let mut seen=BTreeSet::new();
        for _ in 0..3{
            let mut scan=s.scan(e).unwrap();
            for i in (0..520).rev(){scan.offer(witness(&format!("file{i:04}"),true));}
            assert!(scan.next.len()<=MAX_PENDING);
            assert!(s.admit_scan(scan));assert!(s.pending.len()<=MAX_PENDING);
            while let Some((key,j))=s.pending.pop_first(){s.running=Some(j.clone());s.running_invalidated=false;assert!(s.current(&j));seen.insert(key);s.running=None;}
        }
        assert_eq!(seen.len(),520);
        let mut old=s.scan(e).unwrap();old.offer(witness("file9999",true));
        let fresh=s.snapshot([2;32]).unwrap();assert_ne!(e,fresh);assert!(!s.admit_scan(old));assert!(s.pending.is_empty());assert!(s.cursor.is_none());
        let mut fresh_scan=s.scan(fresh).unwrap();fresh_scan.offer(witness("file0000",false));assert!(s.admit_scan(fresh_scan));assert!(!s.pending.values().next().unwrap().witness.excluded);
    }
    #[test]
    fn witness_prefilter_preserves_sorted_unsorted_duplicates_running_and_wrap(){
        for reverse in [false,true]{
            let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
            let running=witness("zzzz",true);assert!(s.enqueue(e,running.clone()));let job=s.dequeue().unwrap();
            let mut paths:Vec<_>=(0..520).map(|i|witness(&format!("file{i:04}"),true)).collect();
            if reverse{paths.reverse();}
            let mut duplicate=witness("file0005",false);duplicate.identity=vec![9];
            let mut changed=running.clone();changed.file_id=44;
            paths.push(duplicate.clone());paths.push(changed.clone());
            // Independent reference: the first 256 unique paths, retaining the
            // last complete witness for each, irrespective of input order.
            let mut reference=BTreeMap::new();
            for w in &paths{reference.insert(w.path.clone(),w.clone());}
            let expected:BTreeMap<_,_>=reference.into_iter().take(MAX_PENDING).collect();
            let mut scan=s.scan(e).unwrap();let mut requests=0;
            for w in paths{
                if scan.wants_path(&w.path){requests+=1;scan.offer(w);}
            }
            assert!(scan.next==expected);
            assert_eq!(scan.next.get(&duplicate.path),Some(&duplicate));
            assert!(scan.running_changed);
            assert_eq!(requests,if reverse{522}else{MAX_PENDING+2});
            assert!(s.admit_scan(scan));assert!(!s.current(&job));
        }
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
        let a=witness("a",true);let z=witness("z",true);
        let mut first=s.scan(e).unwrap();assert!(first.wants_path(&a.path));first.offer(a.clone());
        assert!(s.admit_scan(first));s.pending.clear();
        let mut second=s.scan(e).unwrap();assert!(!second.wants_path(&a.path));assert!(second.wants_path(&z.path));second.offer(z);
        assert!(s.admit_scan(second));s.pending.clear();
        let end=s.scan(e).unwrap();assert!(!end.wants_path(&a.path));assert!(s.admit_scan(end));
        assert!(s.scan(e).unwrap().wants_path(&a.path));
    }
    #[test]
    fn scope_scan_partial_admission_resumes_after_accepted_cursor(){
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
        for i in 0..MAX_PENDING-1{assert!(s.enqueue(e,witness(&format!("prior{i:04}"),true)))}
        let mut scan=s.scan(e).unwrap();scan.offer(witness("a",true));scan.offer(witness("b",true));assert!(!s.admit_scan(scan));
        assert_eq!(s.cursor,Some(PathBuf::from("synthetic-root").join("a")));assert_eq!(s.pending.len(),MAX_PENDING);
        s.pending.clear();let mut next=s.scan(e).unwrap();next.offer(witness("a",false));next.offer(witness("b",false));assert!(s.admit_scan(next));assert_eq!(s.pending.len(),1);assert!(!s.pending.values().next().unwrap().witness.excluded);
    }
    #[test]
    fn scope_scan_dispatch_services_520_under_continuous_partial_drain(){
        let mut s=State::new();let old=s.snapshot([1;32]).unwrap();
        // Coalesce same path, retain latest whole witness, invalidate running
        // old job on a replacement and then on a rules/epoch transition.
        assert!(s.enqueue(old,witness("same-key",false)));
        assert!(s.enqueue(old,witness("same-key",true)));
        assert_eq!(s.pending.len(),1);
        let job=s.dequeue().unwrap();
        assert!(job.witness.excluded);assert!(s.current(&job));
        assert!(s.enqueue(old,witness("same-key",false)));assert!(!s.current(&job));
        let mut stale=s.scan(old).unwrap();stale.offer(witness("stale-scan",true));
        let epoch=s.snapshot([2;32]).unwrap();assert_ne!(old,epoch);assert!(!s.current(&job));
        assert!(!s.admit_scan(stale)&&!s.enqueue(old,witness("stale-enqueue",true)));
        s.running=None;assert!(s.pending.is_empty()&&s.dispatch_cursor.is_none());
        // The host periodically scans all selected roots, while the publisher
        // may complete only one item between scans. Admission cursor alone is
        // not a proof that every admitted trailing item is actually dispatched.
        let mut seen=BTreeSet::new();let mut deferred=0;
        for _ in 0..1700{
            let mut scan=s.scan(epoch).unwrap();
            for i in (0..520).rev(){scan.offer(witness(&format!("file{i:04}"),true));}
            assert!(scan.next.len()<=MAX_PENDING);
            if !s.admit_scan(scan){deferred+=1;}
            assert!(s.pending.len()<=MAX_PENDING);
            // Exercise the same rotating dispatch helper as ScopeQueue::start.
            if let Some(j)=s.dequeue(){
                let key=j.witness.path.clone();assert!(s.current(&j));
                assert_eq!(j.epoch,epoch);assert!(j.witness.excluded);
                assert_eq!(j.witness.root_file,1);assert_eq!(j.witness.file_id,2);
                seen.insert(key);s.running=None;
            }
            if seen.len()==520{break}
        }
        assert!(deferred>0,"fixture did not exercise pressure");
        assert_eq!(seen.len(),520,"continuous partial drain starved admitted trailing paths");
    }
    #[test]
    fn scope_dispatch_rotates_past_superseded_keys_and_keeps_latest_identity(){
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
        for name in ["a","b","z"]{assert!(s.enqueue(e,witness(name,false)));}
        let a=s.dequeue().unwrap();assert_eq!(a.witness.path.file_name().unwrap(),"a");assert!(s.current(&a));
        // A newer same-path witness invalidates the in-flight job; it does
        // not pull the dispatch cursor back and starve a distinct tail item.
        for id in [11,12,13]{let mut w=witness("a",true);w.file_id=id;w.identity=vec![id as u8];assert!(s.enqueue(e,w));}
        assert!(!s.current(&a));assert!(s.dequeue().is_none());s.running=None;
        let b=s.dequeue().unwrap();assert_eq!(b.witness.path.file_name().unwrap(),"b");
        let mut latest_b=witness("b",true);latest_b.file_id=21;latest_b.identity=vec![21];assert!(s.enqueue(e,latest_b));
        assert!(!s.current(&b));s.running=None;
        let z=s.dequeue().unwrap();assert_eq!(z.witness.path.file_name().unwrap(),"z");assert!(s.current(&z));s.running=None;
        let latest_a=s.dequeue().unwrap();assert_eq!(latest_a.witness.path.file_name().unwrap(),"a");assert_eq!((latest_a.witness.file_id,latest_a.witness.identity.as_slice(),latest_a.witness.excluded),(13,&[13u8][..],true));assert!(s.current(&latest_a));s.running=None;
        let latest_b=s.dequeue().unwrap();assert_eq!(latest_b.witness.path.file_name().unwrap(),"b");assert_eq!((latest_b.witness.file_id,latest_b.witness.identity.as_slice()),(21,&[21u8][..]));assert!(s.current(&latest_b));
        // Reset dispatch ordering with a new rules epoch, preserve exclusion
        // of in-flight old witness, and keep single-running-worker semantics.
        let mut stale=s.scan(e).unwrap();stale.offer(witness("za",true));
        let fresh=s.snapshot([2;32]).unwrap();assert_ne!(e,fresh);assert!(s.dispatch_cursor.is_none());assert!(!s.current(&latest_b));assert!(!s.admit_scan(stale));
        assert!(s.enqueue(fresh,witness("a",false)));assert!(s.enqueue(fresh,witness("z",false)));assert!(s.dequeue().is_none());s.running=None;
        let next=s.dequeue().unwrap();assert_eq!(next.witness.path.file_name().unwrap(),"a");assert_eq!(next.epoch,fresh);assert!(s.current(&next));
    }
    #[test]
    fn identical_scans_keep_running_witness_current_without_requeue(){
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
        let w=witness("a",true);
        assert!(s.enqueue(e,w.clone()));let seq=s.seq;
        for _ in 0..64{assert!(s.enqueue(e,w.clone()));}
        assert_eq!(s.seq,seq);assert_eq!(s.pending.len(),1);
        let j=s.dequeue().unwrap();assert!(s.current(&j));
        for _ in 0..128{
            let mut scan=s.scan(e).unwrap();scan.offer(w.clone());
            assert!(s.admit_scan(scan));assert!(s.enqueue(e,w.clone()));
            assert!(s.current(&j));assert!(s.pending.is_empty());assert_eq!(s.seq,seq);
        }
        // Changed physical identity must still invalidate the running job.
        let mut changed=w.clone();changed.file_id=99;changed.identity=vec![9];
        assert!(s.enqueue(e,changed.clone()));assert!(!s.current(&j));
        let new_seq=s.seq;assert!(s.enqueue(e,changed.clone()));assert_eq!(s.seq,new_seq);
        s.running=None;let next=s.dequeue().unwrap();
        assert_eq!(next.witness,changed);assert!(s.current(&next));
        let next_epoch=s.snapshot([2;32]).unwrap();assert!(!s.current(&next));
        assert!(s.enqueue(next_epoch,w));assert!(!s.current(&next));
    }
    #[test]
    fn changed_running_witness_fences_even_when_queue_full(){
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
        let w=witness("a",true);assert!(s.enqueue(e,w.clone()));
        let old=s.dequeue().unwrap();
        for i in 0..MAX_PENDING{assert!(s.enqueue(e,witness(&format!("other{i:04}"),false)))}
        assert!(s.enqueue(e,w.clone()));assert!(s.current(&old));
        let mut changed=w.clone();changed.excluded=false;
        assert!(!s.enqueue(e,changed.clone()));assert!(!s.current(&old));
        // Even an older-looking identical observation cannot resurrect the
        // superseded in-flight job while admission remains blocked.
        assert!(!s.enqueue(e,w));assert!(!s.current(&old));
        assert_eq!(s.pending.len(),MAX_PENDING);
        s.running=None;let other=s.dequeue().unwrap();assert!(s.current(&other));
        s.running=None;assert!(s.enqueue(e,changed.clone()));
        assert_eq!(s.pending.get(&changed.path).unwrap().witness,changed);
    }
    #[test]
    fn pending_changed_witness_then_old_equal_never_revives_running_job(){
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
        let a=witness("a",true);assert!(s.enqueue(e,a.clone()));
        let running=s.dequeue().unwrap();assert!(s.current(&running));
        let mut b=a.clone();b.file_id=99;b.identity=vec![9];b.excluded=false;
        assert!(s.enqueue(e,b.clone()));assert!(!s.current(&running));
        let changed_seq=s.seq;assert!(s.enqueue(e,b.clone()));assert_eq!(s.seq,changed_seq);
        assert_eq!(s.pending.get(&b.path).unwrap().witness,b);
        // A later old-equal observation is a new pending job, not a revival
        // of the already invalidated in-flight job.
        assert!(s.enqueue(e,a.clone()));assert!(s.seq>changed_seq);
        assert!(!s.current(&running));
        let latest=s.pending.get(&a.path).unwrap();assert_eq!(latest.witness,a);assert_eq!(latest.seq,s.seq);
        let new_seq=s.seq;assert!(s.enqueue(e,a.clone()));assert_eq!(s.seq,new_seq);
        assert!(!s.current(&running));s.running=None;
        let job=s.dequeue().unwrap();assert!(job.seq>running.seq);assert!(s.current(&job));
        assert_eq!(job.witness,a);
    }
    #[test]
    fn scan_cursor_cannot_hide_changed_running_witness(){
        let mut s=State::new();let e=s.snapshot([1;32]).unwrap();
        let a=witness("a",true);assert!(s.enqueue(e,a.clone()));let running=s.dequeue().unwrap();
        let mut page=s.scan(e).unwrap();
        for i in 0..MAX_PENDING{page.offer(witness(&format!("b{i:04}"),true));}
        assert!(s.admit_scan(page));assert_eq!(s.pending.len(),MAX_PENDING);
        let mut scan=s.scan(e).unwrap();let mut changed=a.clone();changed.file_id=99;changed.identity=vec![9];
        scan.offer(changed.clone()); // behind the current admission cursor
        scan.offer(witness("z",true)); // queue cannot admit it
        assert!(!scan.next.contains_key(&changed.path));assert!(!s.admit_scan(scan));
        assert!(!s.current(&running));assert_eq!(s.pending.len(),MAX_PENDING);
        // Old-equal observations must not revive the fenced attempt.
        let mut again=s.scan(e).unwrap();again.offer(a);assert!(s.admit_scan(again));
        assert!(!s.current(&running));
        // When a new job begins, an observation tied to the old job cannot
        // invalidate it, even if the same scan cursor remains current.
        let mut old=s.scan(e).unwrap();old.offer(changed);
        s.running=None;let successor=s.dequeue().unwrap();
        assert!(s.admit_scan(old));assert!(s.current(&successor));
    }
    #[test]
    fn completed_close_releases_root_gate_before_returning(){
        let key="pure-test-close-restart".to_owned();
        for _ in 0..32{
            let q=ScopeQueue::start(key.clone(),|_,_|true).expect("completed close must release root gate");
            assert!(ScopeQueue::start(key.clone(),|_,_|true).is_none());
            assert_eq!(q.close(Duration::from_secs(2)),Drain::Completed);
            // Test the actual gate, not a sleep or a probabilistic retry.
            assert!(!roots().lock().unwrap().contains(&key));
        }
    }
    #[test]
    fn uncertain_close_retains_owner_guard_until_worker_terminal(){
        let (entered,ready)=std::sync::mpsc::sync_channel(1);
        let (release,held)=std::sync::mpsc::sync_channel(1);
        let key="pure-test-shared-owner-guard".to_owned();
        let owner=Arc::new(());let weak=Arc::downgrade(&owner);
        let q=ScopeQueue::start_with_guard(key.clone(),owner.clone(),move|_,current|{
            entered.send(()).unwrap();held.recv().unwrap();current()
        }).unwrap();
        let e=q.snapshot([1;32]).unwrap();assert!(q.enqueue(e,witness("a",true)));
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(owner); // provider's lifetime ends while the publisher is held
        assert_eq!(q.close(Duration::from_millis(1)),Drain::StillRunningUnknown);
        assert!(weak.upgrade().is_some());
        assert!(ScopeQueue::start(key.clone(),|_,_|true).is_none());
        release.send(()).unwrap();
        assert_eq!(q.close(Duration::from_secs(2)),Drain::CancelledOrUncertain);
        assert!(weak.upgrade().is_none());
        // Idle successful close has exactly the same guard-before-ack order.
        let owner=Arc::new(());let weak=Arc::downgrade(&owner);
        let next=ScopeQueue::start_with_guard(key,owner,|_,_|true).unwrap();
        assert_eq!(next.close(Duration::from_secs(2)),Drain::Completed);
        assert!(weak.upgrade().is_none());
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
