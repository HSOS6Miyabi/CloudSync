//! Pure, advisory accounting for an ordinary native CloudSync file transfer.
//! No Shell or native hydration calls. A valid progress ledger says
//! nothing about a provider commit, baseline persistence, or file identity.
//! Upload callers supply the missing indices from the qualified
//! server preparation response; ordinary downloads supply indices after
//! validated stage/local reuse. An acknowledgement means a successful chunk
//! response (upload) or validated stage write (download), never bytes read.
use crate::model::Manifest;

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
struct EventSlot { state:EventState, last:std::time::Instant }
/// Scope is qualified by Client before creation. No filesystem/Shell work,
/// transfer authority, or retry is performed here. Broken stdout is advisory.
pub(super) struct Attempt<'a> { path:&'a str, direction:Direction, slot:std::sync::Mutex<EventSlot> }
impl<'a> Attempt<'a> {
    pub(super) fn new(path:&'a str,direction:Direction)->Self{
        Self{path,direction,slot:std::sync::Mutex::new(EventSlot{state:EventState::default(),last:std::time::Instant::now()})}
    }
    fn emit(&self,phase:&str,s:Snapshot,reused:u64){
        use std::io::Write;
        let _=writeln!(std::io::stdout().lock(),"TRANSFER {}",serde_json::json!({"path":self.path,"phase":phase,"direction":self.direction.key(),"completed_bytes":s.completed,"total_bytes":s.total,"reused_bytes":reused}));
    }
    fn start(&self,s:Snapshot){
        let Ok(mut v)=self.slot.lock()else{return};
        if !v.state.start(s){return}
        self.emit("start",Snapshot{completed:0,total:s.total},0);
        if s.completed>0{self.emit("progress",s,v.state.reused)}
        v.last=std::time::Instant::now();
    }
    fn update(&self,s:Snapshot){
        let Ok(mut v)=self.slot.lock()else{return};
        if !v.state.update(s){return}
        if s.completed==s.total||v.last.elapsed()>=std::time::Duration::from_millis(250){self.emit("progress",s,v.state.reused);v.last=std::time::Instant::now();}
    }
    pub(super) fn finish(&self,verified:bool){
        let Ok(mut v)=self.slot.lock()else{return};
        if let Some(t)=v.state.finish(verified){match t{Terminal::Complete(s)=>self.emit("complete",s,v.state.reused),Terminal::Error(s)=>self.emit("error",s,v.state.reused)}}
    }
}
impl Drop for Attempt<'_>{fn drop(&mut self){self.finish(false)}}

// A single per-attempt ledger lock serializes accounting, not presentation.
// EventState independently ignores regressive/coalesced snapshots. The
// existing legacy sink may still block a publisher; never hold the accounting
// mutex while invoking that sink. A dedicated transport is a separate change.
pub(super) fn begin<'a>(attempt:Option<&Attempt<'_>>,manifest:&'a Manifest,missing:&[usize])->Option<std::sync::Mutex<Accounting<'a>>>{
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
    use crate::model::{Chunk, digest};

    fn sample() -> Manifest {
        Manifest { size: 10, hash: digest(b"0123456789"), chunks: vec![
            Chunk { offset: 0, len: 2, hash: digest(b"01") },
            Chunk { offset: 2, len: 3, hash: digest(b"234") },
            Chunk { offset: 5, len: 5, hash: digest(b"56789") },
        ] }
    }
    fn snap(completed: u64) -> Snapshot { Snapshot { completed, total: 10 } }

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
