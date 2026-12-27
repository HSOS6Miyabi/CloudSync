//! Pure test model of a bounded advisory mailbox. No production callers,
//! stdout, locks, threads, provider, filesystem or transport operations.
//! A future writer may hold one copied event while the mailbox continues to
//! admit/update/close under a short state lock; it must release that lock
//! before real I/O. This model does not prove lock-free scheduling or delivery
//! through a permanently blocked pipe.
use std::collections::VecDeque;

const CAPACITY:usize=3;
const MAX_BYTES:u64=(1u64<<53)-1;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Generation(u64);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Phase { Start, Progress, Complete, Error }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Event { generation:Generation,phase:Phase,completed:u64,total:u64 }
struct Slot {
    generation:Generation,total:u64,latest:u64,sent:u64,
    start_sent:bool,terminal:Option<Phase>,
}
#[derive(Default)]
struct Mailbox {
    queue:VecDeque<Slot>,next:u64,in_flight:Option<Event>,disabled:bool,
}
impl Mailbox {
    // One slot reserves start, latest progress and terminal together. Never
    // evict an already admitted attempt to make room for a new attempt.
    fn admit(&mut self,total:u64,basis:u64)->Option<Generation>{
        if self.disabled||self.queue.len()>=CAPACITY||total==0||total>MAX_BYTES||basis>total{return None}
        let next=self.next.checked_add(1)?;
        self.next=next;
        let generation=Generation(next);
        self.queue.push_back(Slot{generation,total,latest:basis,sent:0,start_sent:false,terminal:None});
        Some(generation)
    }
    fn progress(&mut self,generation:Generation,completed:u64)->bool{
        let Some(slot)=self.queue.iter_mut().find(|s|s.generation==generation)else{return false};
        if slot.terminal.is_some()||completed<=slot.latest||completed>slot.total{return false}
        slot.latest=completed;
        true
    }
    // Close reserves no additional queue capacity and never waits for a writer.
    // Only the verified enclosing operation can pass true. A dropped attempt
    // is represented by false, even if all transport bytes were acknowledged.
    fn close(&mut self,generation:Generation,verified:bool)->bool{
        let Some(slot)=self.queue.iter_mut().find(|s|s.generation==generation)else{return false};
        if slot.terminal.is_some(){return false}
        slot.terminal=Some(if verified&&slot.latest==slot.total{Phase::Complete}else{Phase::Error});
        true
    }
    // Copy one event out; no reference/guard is held during sink I/O. While
    // in flight, producers may advance latest, close or admit other slots.
    // A second writer cannot obtain another in-flight event.
    fn take(&mut self)->Option<Event>{
        if self.disabled||self.in_flight.is_some(){return None}
        let s=self.queue.front()?;
        let (phase,completed)=if !s.start_sent{(Phase::Start,0)}
        else if s.latest>s.sent{(Phase::Progress,s.latest)}
        else{(s.terminal?,s.latest)};
        let event=Event{generation:s.generation,phase,completed,total:s.total};
        self.in_flight=Some(event);
        Some(event)
    }
    // Acknowledge only the exact copied event, never a generation or a stale
    // value by itself. On broken sink the entire advisory stream is disabled;
    // no transfer operation is rolled back and delivery is not claimed.
    fn acknowledge(&mut self,event:Event,written:bool)->bool{
        if self.in_flight!=Some(event){return false}
        if !written{
            self.disabled=true;self.queue.clear();self.in_flight=None;return true
        }
        let Some(s)=self.queue.front_mut()else{return false};
        if s.generation!=event.generation{return false}
        match event.phase{
            Phase::Start=>s.start_sent=true,
            Phase::Progress=>s.sent=event.completed,
            Phase::Complete|Phase::Error=>{self.queue.pop_front();}
        }
        self.in_flight=None;
        true
    }
}

#[test]
fn native_mailbox_saturation_reserves_all_admitted_terminals_and_order(){
    let mut m=Mailbox::default();
    let a=m.admit(100,20).unwrap();let b=m.admit(10,0).unwrap();let c=m.admit(20,0).unwrap();
    assert!(m.admit(1,0).is_none());
    let blocked=m.take().unwrap();assert_eq!((blocked.generation,blocked.phase,blocked.completed),(a,Phase::Start,0));
    assert!(m.take().is_none());
    for n in 21..=100{assert!(m.progress(a,n))}
    assert!(m.close(a,true));assert!(m.progress(b,10));assert!(m.close(b,false));
    assert!(m.close(c,true)); // Not all bytes ready: error, not completion.
    assert!(m.admit(1,0).is_none());assert!(!m.progress(a,99));assert!(!m.close(a,false));
    assert_eq!(m.queue.len(),CAPACITY);assert!(m.acknowledge(blocked,true));
    let mut phases=vec![(blocked.generation,blocked.phase,blocked.completed)];
    while let Some(event)=m.take(){phases.push((event.generation,event.phase,event.completed));assert!(m.acknowledge(event,true))}
    assert_eq!(phases,vec![(a,Phase::Start,0),(a,Phase::Progress,100),(a,Phase::Complete,100),
        (b,Phase::Start,0),(b,Phase::Progress,10),(b,Phase::Error,10),(c,Phase::Start,0),(c,Phase::Error,0)]);
    assert!(m.queue.is_empty());assert!(m.admit(1,0).unwrap().0>c.0);
}

#[test]
fn native_mailbox_inflight_snapshot_keeps_coalesced_update_and_exact_ack(){
    let mut m=Mailbox::default();let g=m.admit(100,20).unwrap();
    let start=m.take().unwrap();assert!(m.acknowledge(start,true));
    let p=m.take().unwrap();assert_eq!(p.completed,20);
    assert!(m.progress(g,30));assert!(m.progress(g,100));assert!(m.close(g,true));
    assert!(!m.progress(g,50));assert!(!m.acknowledge(start,true));assert!(m.take().is_none());
    assert!(m.acknowledge(p,true));
    let latest=m.take().unwrap();assert_eq!((latest.phase,latest.completed),(Phase::Progress,100));assert!(m.acknowledge(latest,true));
    let terminal=m.take().unwrap();assert_eq!((terminal.phase,terminal.completed),(Phase::Complete,100));
    assert!(m.acknowledge(terminal,true));assert!(!m.acknowledge(terminal,true));assert!(!m.close(g,false));
    let newer=m.admit(100,0).unwrap();assert_ne!(g,newer);assert!(!m.progress(g,100));assert!(!m.close(g,true));
    assert_eq!(m.take().unwrap().generation,newer);
}

#[test]
fn native_mailbox_broken_sink_does_not_claim_delivery_and_never_readmits(){
    let mut m=Mailbox::default();let g=m.admit(8,0).unwrap();
    assert!(m.progress(g,8));assert!(m.close(g,true));
    let event=m.take().unwrap();assert!(m.acknowledge(event,false));
    assert!(m.disabled);assert!(m.queue.is_empty());assert!(m.take().is_none());
    assert!(m.admit(1,0).is_none());assert!(!m.close(g,true));assert!(!m.acknowledge(event,true));
}

#[test]
fn native_mailbox_invalid_values_and_generation_exhaustion_do_not_admit(){
    let mut m=Mailbox::default();for (total,basis) in [(0,0),(1,2),(MAX_BYTES+1,0)]{assert!(m.admit(total,basis).is_none())}
    let g=m.admit(10,3).unwrap();assert!(!m.progress(g,2));assert!(!m.progress(g,3));assert!(!m.progress(g,11));
    m.next=u64::MAX;assert!(m.admit(1,0).is_none());assert!(m.close(g,false));
    assert_eq!(m.queue.len(),1);
}
