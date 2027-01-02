//! Pure, advisory accounting for an ordinary native CloudSync file transfer.
//! No Shell or native hydration calls. A valid progress ledger says
//! nothing about a provider commit, baseline persistence, or file identity.
//! Upload callers supply the missing indices from the qualified
//! server preparation response; ordinary downloads supply indices after
//! validated stage/local reuse. An acknowledgement means a successful chunk
//! response (upload) or validated stage write (download), never bytes read.
use cloudsync_base::model::Manifest;
use super::transfer_advisory_v2_model::{self as v2,writer};
use std::sync::Arc;

pub(super) type ShellCallback = Box<dyn Fn(u64, u64, bool) + Send + Sync + 'static>;

pub(super) struct Session { publisher:Option<Arc<writer::Publisher>>,generation:v2::Generation,last_pass:u64,event_anchor:bool }
impl Session {
    pub(super) fn new<W:tokio::io::AsyncWrite+Unpin+Send+'static>(generation:v2::Generation,sink:W)->Self{
        Self{publisher:writer::Publisher::spawn(generation,sink).map(Arc::new),generation,last_pass:0,event_anchor:false}
    }
    pub(super) fn writer_started(&self)->bool{self.publisher.is_some()}
    pub(super) fn use_event_anchor(&mut self){self.event_anchor=true;}
    pub(super) fn open_pass(&mut self)->Option<PassGuard>{
        self.open_with(|generation,pass| write_pass_anchor(std::io::stdout().lock(),generation,pass).is_ok())
    }
    fn open_with(&mut self,legacy:impl FnOnce(v2::Generation,u64)->bool)->Option<PassGuard>{
        let next=self.last_pass.checked_add(1)?;
        self.last_pass=next;
        let publisher=self.publisher.as_ref()?.clone();
        if !publisher.open_pass(next){return None}
        let guard=PassGuard{publisher,pass:next};
        let announced=if self.event_anchor{
            // CSAE orders the authority stamp after SYNC START. CSAP data
            // remains independent of the bounded control queue.
            if cloudsync_base::sync_protocol::is_event_pipe_connected(){
                cloudsync_base::sync_protocol::emit_provider_notice("cloudsync","advisory-pass-v2",
                    &serde_json::json!({"generation":generation_hex(self.generation),"pass":next.to_string()}));
                !cloudsync_base::sync_protocol::is_event_pipe_failed()
            }else{false}
        }else{legacy(self.generation,next)};
        if !announced{
            drop(guard);self.publisher=None;return None
        }
        Some(guard)
    }
}
fn generation_hex(generation:v2::Generation)->String{
    let mut hex=String::with_capacity(32);
    const HEX:&[u8;16]=b"0123456789abcdef";
    for b in generation{hex.push(HEX[(b>>4) as usize] as char);hex.push(HEX[(b&15) as usize] as char);}
    hex
}
fn write_pass_anchor(mut ordered:impl std::io::Write,generation:v2::Generation,pass:u64)->std::io::Result<()>{
    writeln!(ordered,"ADVISORY V2 PASS {} {pass}",generation_hex(generation))?;
    ordered.flush()
}
pub(super) struct PassGuard{publisher:Arc<writer::Publisher>,pass:u64}
impl Drop for PassGuard{fn drop(&mut self){let _=self.publisher.close_pass(self.pass);}}
fn counts(s:Snapshot,reused:u64)->v2::Counts{
    v2::Counts{ready:s.completed,transferred:s.completed-reused,total:Some(s.total)}
}

// The existing desktop JSON reader admits exact integer values through 2^53-1.
const MAX_PRESENTABLE_BYTES: u64 = (1u64 << 53) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub(super) completed: u64,
    pub(super) total: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Acknowledge {
    Advanced(Snapshot),
    Unchanged,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Terminal {
    Complete(Snapshot),
    Error(Snapshot),
}

/// One attempt; an old attempt cannot acknowledge a new attempt's chunks.
/// Ownership/serialization and a coalesced presentation sink are the caller's
/// responsibility. This ledger never locks, emits events, or touches I/O.
#[derive(Debug)]
pub(super) struct Accounting<'a> {
    manifest: &'a Manifest,
    pending: Vec<bool>,
    completed: u64,
    closed: bool,
}

impl<'a> Accounting<'a> {
    /// Return None for non-presentable input without changing sync decisions.
    /// The complement of `missing` is already validated by the caller.
    /// Full reuse is still provisional until commit and local reconciliation.
    pub(super) fn new(manifest: &'a Manifest, missing: &[usize]) -> Option<Self> {
        if manifest.size == 0 || manifest.size > MAX_PRESENTABLE_BYTES ||
            !manifest.valid() || missing.len() > manifest.chunks.len() {
            return None;
        }
        let mut pending = Vec::new();
        // Advisory allocation failure should suppress display, not abort sync.
        pending.try_reserve_exact(manifest.chunks.len()).ok()?;
        pending.resize(manifest.chunks.len(), false);
        let mut remaining = 0u64;
        for &index in missing {
            let slot = pending.get_mut(index)?;
            if *slot { return None; }
            *slot = true;
            remaining = remaining.checked_add(u64::from(manifest.chunks[index].len))?;
        }
        let completed = manifest.size.checked_sub(remaining)?;
        Some(Self { manifest, pending, completed, closed: false })
    }

    /// A sink may emit a start at zero followed by this validated reuse basis.
    pub(super) fn snapshot(&self) -> Snapshot {
        Snapshot { completed: self.completed, total: self.manifest.size }
    }

    pub(super) fn acknowledge(&mut self, index: usize) -> Acknowledge {
        if self.closed { return Acknowledge::Unchanged; }
        let Some(slot) = self.pending.get_mut(index) else { return Acknowledge::Invalid; };
        if !*slot { return Acknowledge::Unchanged; }
        let Some(completed) = self.completed.checked_add(u64::from(self.manifest.chunks[index].len)) else {
            return Acknowledge::Invalid;
        };
        if completed > self.manifest.size { return Acknowledge::Invalid; }
        *slot = false;
        self.completed = completed;
        Acknowledge::Advanced(self.snapshot())
    }

    /// Only the external verified commit + local reconciliation caller may
    /// supply success. All chunk bytes ready is not itself completion.
    /// Closing twice never emits a second terminal; late acknowledgements
    /// are ignored. An accounting mismatch also cannot claim completion.
    pub(super) fn close(&mut self, verified_success: bool) -> Option<Terminal> {
        if self.closed { return None; }
        self.closed = true;
        let snapshot = self.snapshot();
        if verified_success && snapshot.completed == snapshot.total {
            Some(Terminal::Complete(snapshot))
        } else {
            Some(Terminal::Error(snapshot))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Direction { Upload, Download }
impl Direction { fn key(self)->&'static str { match self { Self::Upload=>"upload",Self::Download=>"download" } } }

// Terminal authority remains with the enclosing successful reconcile, after
// all transport workers have naturally joined. This state only drives display.
#[derive(Default)]
struct EventState { current: Option<Snapshot>, reused: u64, closed: bool }
impl EventState {
    fn start(&mut self,s:Snapshot)->bool {
        if self.closed||self.current.is_some(){return false}
        self.reused=s.completed;
        self.current=Some(s);true
    }
    fn update(&mut self,s:Snapshot)->bool {
        if self.closed||!self.current.is_some_and(|old|old.total==s.total&&old.completed<s.completed&&s.completed<=s.total){return false}
        self.current=Some(s);true
    }
    fn finish(&mut self,verified:bool)->Option<Terminal>{
        if self.closed{return None} self.closed=true;
        let s=self.current?;
        Some(if verified&&s.completed==s.total{Terminal::Complete(s)}else{Terminal::Error(s)})
    }
}
struct EventSlot { state:EventState, last:std::time::Instant, last_shell:std::time::Instant, binary:Option<writer::Attempt> }
/// Scope is qualified by Client before creation. Advisory Shell callbacks (when
/// attached for an Explorer-registered root) run outside `slot` and `Accounting`
/// locks so presentation never contends with chunk workers.
pub(super) struct Attempt<'a> {
    path:&'a str,
    direction:Direction,
    binary:Option<(Arc<writer::Publisher>,u64)>,
    shell:Option<ShellCallback>,
    slot:std::sync::Mutex<EventSlot>,
}
impl<'a> Attempt<'a> {
    pub(super) fn new(path:&'a str,direction:Direction)->Self{
        let now=std::time::Instant::now();
        Self{path,direction,binary:None,shell:None,slot:std::sync::Mutex::new(EventSlot{state:EventState::default(),last:now,last_shell:now,binary:None})}
    }
    pub(super) fn new_with(path:&'a str,direction:Direction,pass:Option<&PassGuard>,shell:Option<ShellCallback>)->Self{
        let mut attempt=Self::new(path,direction);
        if let Some(p)=pass{attempt.binary=Some((p.publisher.clone(),p.pass));}
        attempt.shell=shell;
        attempt
    }
    fn emit(&self,phase:&str,s:Snapshot,reused:u64){
        cloudsync_base::sync_protocol::emit_transfer(self.path,phase,Some(self.direction.key()),s.completed,Some(s.total),Some(reused));
    }
    fn publish_shell(&self,completed:u64,total:u64,active:bool){
        if let Some(cb)=&self.shell{cb(completed,total,active);}
    }
    fn start(&self,s:Snapshot){
        let emit_shell={
            let Ok(mut v)=self.slot.lock()else{return};
            if !v.state.start(s){return}
            let now=std::time::Instant::now();
            v.last_shell=now;
            if let Some((publisher,pass))=&self.binary{
                let direction=match self.direction{Direction::Upload=>v2::Direction::Upload,Direction::Download=>v2::Direction::Download};
                v.binary=publisher.admit(*pass,direction,self.path,counts(s,v.state.reused));
            }else{
                self.emit("start",Snapshot{completed:0,total:s.total},0);
                if s.completed>0{self.emit("progress",s,v.state.reused)}
                v.last=now;
            }
            s.total>0
        };
        if emit_shell{self.publish_shell(s.completed,s.total,true);}
    }
    fn update(&self,s:Snapshot){
        let emit_shell={
            let Ok(mut v)=self.slot.lock()else{return};
            if !v.state.update(s){return}
            let now=std::time::Instant::now();
            let shell_due=s.total>0&&(s.completed==s.total||v.last_shell.elapsed()>=std::time::Duration::from_millis(250));
            if shell_due{v.last_shell=now;}
            if self.binary.is_some(){
                if let Some(a)=&v.binary{let _=a.update(counts(s,v.state.reused));}
            }else if s.completed==s.total||v.last.elapsed()>=std::time::Duration::from_millis(250){
                self.emit("progress",s,v.state.reused);v.last=now;
            }
            shell_due
        };
        if emit_shell{self.publish_shell(s.completed,s.total,true);}
    }
    pub(super) fn finish(&self,verified:bool){
        let terminal_snapshot={
            let Ok(mut v)=self.slot.lock()else{return};
            let Some(t)=v.state.finish(verified)else{return};
            let (ok,s)=match t{Terminal::Complete(s)=>(true,s),Terminal::Error(s)=>(false,s)};
            if self.binary.is_some(){
                if let Some(a)=&v.binary{let _=a.finish(ok,counts(s,v.state.reused));}
            }else if ok{
                self.emit("complete",s,v.state.reused);
            }else{
                self.emit("error",s,v.state.reused);
            }
            s
        };
        self.publish_shell(terminal_snapshot.completed,terminal_snapshot.total,false);
    }
}
impl Drop for Attempt<'_>{fn drop(&mut self){self.finish(false)}}

// A single per-attempt ledger lock serializes accounting, not presentation.
// EventState independently ignores regressive/coalesced snapshots. The
// existing legacy sink may still block a publisher; never hold the accounting
// mutex while invoking that sink. A dedicated transport is a separate change.
#[doc(hidden)] pub fn begin<'a>(attempt:Option<&Attempt<'_>>,manifest:&'a Manifest,missing:&[usize])->Option<std::sync::Mutex<Accounting<'a>>>{
    let attempt=attempt?;let accounting=Accounting::new(manifest,missing)?;
    attempt.start(accounting.snapshot());Some(std::sync::Mutex::new(accounting))
}
fn acknowledged_snapshot(ledger:&std::sync::Mutex<Accounting<'_>>,index:usize)->Option<Snapshot>{
    let mut a=ledger.lock().ok()?;
    match a.acknowledge(index){Acknowledge::Advanced(s)=>Some(s),_=>None}
    // The guard is dropped before this copied snapshot reaches presentation.
}
pub(super) fn acknowledge(attempt:Option<&Attempt<'_>>,ledger:&Option<std::sync::Mutex<Accounting<'_>>>,index:usize){
    if let (Some(attempt),Some(ledger))=(attempt,ledger){
        if let Some(s)=acknowledged_snapshot(ledger,index){attempt.update(s)}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_base::model::{Chunk, digest};

    fn sample() -> Manifest {
        Manifest { size: 10, hash: digest(b"0123456789"), chunks: vec![
            Chunk { offset: 0, len: 2, hash: digest(b"01") },
            Chunk { offset: 2, len: 3, hash: digest(b"234") },
            Chunk { offset: 5, len: 5, hash: digest(b"56789") },
        ] }
    }
    fn snap(completed: u64) -> Snapshot { Snapshot { completed, total: 10 } }

    #[test]
    fn v2_mapping_and_shell_callback_follow_verified_lifecycle(){
        assert_eq!(counts(snap(3),3),v2::Counts{ready:3,transferred:0,total:Some(10)});
        assert_eq!(counts(snap(8),3),v2::Counts{ready:8,transferred:5,total:Some(10)});
        assert_eq!(counts(snap(10),3),v2::Counts{ready:10,transferred:7,total:Some(10)});
        let mut ordered=Vec::new();
        write_pass_anchor(&mut ordered,[0x2a;16],17).unwrap();
        assert_eq!(ordered,b"ADVISORY V2 PASS 2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a 17\n");
        let events=Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_events=events.clone();
        let mut session=Session::new([0x44;16],tokio::io::sink());
        assert!(session.writer_started());
        ordered.clear();
        let guard=session.open_with(|generation,pass|write_pass_anchor(&mut ordered,generation,pass).is_ok()).unwrap();
        let manifest=sample();
        {
            let attempt=Attempt::new_with("a.bin",Direction::Upload,Some(&guard),Some(Box::new(move|done,total,active|{
                sink_events.lock().unwrap().push((done,total,active));
            })));
            let ledger=begin(Some(&attempt),&manifest,&[0,2]);
            acknowledge(Some(&attempt),&ledger,0);
            acknowledge(Some(&attempt),&ledger,2);
            attempt.finish(true);
        }
        let log=events.lock().unwrap().clone();
        assert_eq!(log.first(),Some(&(3,10,true)));
        assert_eq!(log.last(),Some(&(10,10,false)));
    }

    #[test]
    fn reused_basis_and_out_of_order_acks_never_double_count() {
        let manifest = sample();
        let mut ledger = Accounting::new(&manifest, &[2, 0]).unwrap();
        assert_eq!(ledger.snapshot(), snap(3));
        assert_eq!(ledger.acknowledge(1), Acknowledge::Unchanged);
        assert_eq!(ledger.acknowledge(2), Acknowledge::Advanced(snap(8)));
        assert_eq!(ledger.acknowledge(2), Acknowledge::Unchanged);
        assert_eq!(ledger.acknowledge(3), Acknowledge::Invalid);
        assert_eq!(ledger.snapshot(), snap(8));
        assert_eq!(ledger.acknowledge(0), Acknowledge::Advanced(snap(10)));
        assert_eq!(ledger.close(true), Some(Terminal::Complete(snap(10))));
        assert_eq!(ledger.close(true), None);
        assert_eq!(ledger.acknowledge(0), Acknowledge::Unchanged);
    }

    #[test]
    fn malformed_or_nonpresentable_inputs_suppress_advisory_ledger() {
        let manifest = sample();
        assert!(Accounting::new(&manifest, &[0, 0]).is_none());
        assert!(Accounting::new(&manifest, &[3]).is_none());
        assert_eq!(Accounting::new(&manifest, &[]).unwrap().snapshot(),snap(10));
        let mut bad = sample(); bad.chunks[1].offset = 3;
        assert!(Accounting::new(&bad, &[0]).is_none());
        bad.size = MAX_PRESENTABLE_BYTES + 1;
        assert!(Accounting::new(&bad, &[0]).is_none());
        let empty = Manifest { size: 0, hash: digest(b""), chunks: vec![] };
        assert!(Accounting::new(&empty, &[]).is_none());
    }

    #[test]
    fn failure_or_incomplete_accounting_never_reports_complete() {
        let manifest = sample();
        let mut transport_done = Accounting::new(&manifest, &[0]).unwrap();
        assert_eq!(transport_done.acknowledge(0), Acknowledge::Advanced(snap(10)));
        assert_eq!(transport_done.close(false), Some(Terminal::Error(snap(10))));
        let mut partial = Accounting::new(&manifest, &[0, 1, 2]).unwrap();
        assert_eq!(partial.acknowledge(0), Acknowledge::Advanced(snap(2)));
        assert_eq!(partial.close(true), Some(Terminal::Error(snap(2))));
        assert_eq!(partial.acknowledge(1), Acknowledge::Unchanged);
        assert_eq!(partial.close(false), None);
    }

    #[test]
    fn fresh_attempt_uses_new_verified_basis_not_old_progress() {
        let manifest = sample();
        let mut old = Accounting::new(&manifest, &[0, 1, 2]).unwrap();
        assert_eq!(old.acknowledge(2), Acknowledge::Advanced(snap(5)));
        assert_eq!(old.close(false), Some(Terminal::Error(snap(5))));
        let mut fresh = Accounting::new(&manifest, &[0, 1, 2]).unwrap();
        assert_eq!(old.acknowledge(1), Acknowledge::Unchanged);
        assert_eq!(fresh.snapshot(), snap(0));
        assert_eq!(fresh.acknowledge(1), Acknowledge::Advanced(snap(3)));
        assert_eq!(fresh.close(false), Some(Terminal::Error(snap(3))));
    }
    #[test]
    fn copied_acknowledgements_release_ledger_and_coalesce_reordered_presentation(){
        let manifest=sample();
        let ledger=std::sync::Mutex::new(Accounting::new(&manifest,&[0,1,2]).unwrap());
        let mut events=EventState::default();assert!(events.start(snap(0)));
        let first=acknowledged_snapshot(&ledger,0).unwrap();assert_eq!(first,snap(2));assert!(ledger.try_lock().is_ok());
        let second=acknowledged_snapshot(&ledger,2).unwrap();assert_eq!(second,snap(7));assert!(ledger.try_lock().is_ok());
        // Presentation can race after the accounting guard is released. Only
        // the newer byte value may advance, not the delayed first snapshot.
        assert!(events.update(second));assert!(!events.update(first));assert_eq!(events.current,Some(snap(7)));
        assert_eq!(acknowledged_snapshot(&ledger,2),None);
        let final_snapshot=acknowledged_snapshot(&ledger,1).unwrap();assert_eq!(final_snapshot,snap(10));assert!(ledger.try_lock().is_ok());
        assert!(events.update(final_snapshot));assert!(!events.update(second));
        assert_eq!(events.finish(true),Some(Terminal::Complete(snap(10))));assert_eq!(events.finish(true),None);
    }
    #[test]
    fn event_state_requires_terminal_authority_and_never_resurrects(){
        let mut e=EventState::default();
        assert!(e.start(snap(3)));assert!(!e.start(snap(3)));
        assert!(e.update(snap(8)));assert!(!e.update(snap(3)));
        assert!(e.update(snap(10)));assert_eq!(e.reused,3);assert_eq!(e.finish(false),Some(Terminal::Error(snap(10))));
        assert!(!e.update(snap(10)));assert_eq!(e.finish(true),None);
        let mut next=EventState::default();assert!(next.start(snap(0)));
        assert!(next.update(snap(10)));assert_eq!(next.finish(true),Some(Terminal::Complete(snap(10))));
        let mut absent=EventState::default();assert_eq!(absent.finish(false),None);assert!(!absent.start(snap(0)));
    }
}
