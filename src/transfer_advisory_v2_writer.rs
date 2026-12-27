//! Private CSAP V2 non-blocking writer adapter for an exclusively owned
//! write-only anonymous pipe endpoint. Never borrows stdout/stderr or blocks
//! synchronization workers when the reader is slow or stalled.
use super::{Counts,Direction,Event,Frame,Generation,logical_path,MAX_ACTIVE,MAX_FRAME};
use std::{collections::VecDeque,io::{self,Write},sync::{Arc,Condvar,Mutex,atomic::{AtomicBool,Ordering}},thread,time::Duration};
const CAPACITY:usize=MAX_ACTIVE;
const IDLE:Duration=Duration::from_millis(50);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Terminal{Complete,Error}
struct SlotState{latest:Counts,terminal:Option<Terminal>}
struct Slot{pass:u64,attempt:u64,direction:Direction,path:String,initial_total:Option<u64>,state:Mutex<SlotState>}
impl Slot{
    fn finish(&self,verified:bool,final_counts:Option<Counts>)->bool{
        let Ok(mut s)=self.state.lock()else{return false};
        if s.terminal.is_some(){return false}
        let valid=final_counts.is_none_or(|c|c.follows(s.latest));
        if valid{if let Some(c)=final_counts{s.latest=c;}}
        s.terminal=Some(if verified&&valid&&s.latest.total.is_none_or(|n|s.latest.ready==n){Terminal::Complete}else{Terminal::Error});
        true
    }
}
struct Queue{pass:Option<u64>,last_pass:u64,next_attempt:u64,slots:VecDeque<Arc<Slot>>}
struct Shared{disabled:AtomicBool,queue:Mutex<Queue>,wake:Condvar}
impl Shared{
    fn disable(&self){
        self.disabled.store(true,Ordering::Release);
        if let Ok(mut q)=self.queue.lock(){q.pass=None;q.slots.clear();}
        self.wake.notify_all();
    }
    fn is_disabled(&self)->bool{self.disabled.load(Ordering::Acquire)}
}
pub(crate) struct Publisher{shared:Arc<Shared>}
pub(crate) struct Attempt{shared:Arc<Shared>,slot:Arc<Slot>}
impl Publisher{
    pub(crate) fn spawn<W:Write+Send+'static>(generation:Generation,sink:W)->Option<Self>{
        if generation==[0;16]{return None}
        let shared=Arc::new(Shared{disabled:AtomicBool::new(false),queue:Mutex::new(Queue{pass:None,last_pass:0,next_attempt:0,slots:VecDeque::with_capacity(CAPACITY)}),wake:Condvar::new()});
        let owner=shared.clone();
        thread::Builder::new().name("csap-v2-owned-advisory".into()).spawn(move||{
            let _=writer(generation,sink,&owner);
            owner.disable();
        }).ok()?;
        Some(Self{shared})
    }
    pub(crate) fn open_pass(&self,pass:u64)->bool{
        if self.shared.is_disabled(){return false}
        let Ok(mut q)=self.shared.queue.lock()else{return false};
        if self.shared.is_disabled()||q.pass.is_some()||pass==0||pass<=q.last_pass{return false}
        q.pass=Some(pass);q.last_pass=pass;true
    }
    pub(crate) fn close_pass(&self,pass:u64)->bool{
        let Ok(mut q)=self.shared.queue.lock()else{return false};
        if q.pass!=Some(pass){return false}
        q.pass=None;
        for s in q.slots.iter().filter(|s|s.pass==pass){let _=s.finish(false,None);}
        self.shared.wake.notify_all();true
    }
    pub(crate) fn admit(&self,pass:u64,direction:Direction,path:&str,basis:Counts)->Option<Attempt>{
        if self.shared.is_disabled()||!logical_path(path)||!basis.valid(){return None}
        let mut q=self.shared.queue.try_lock().ok()?;
        if self.shared.is_disabled()||q.pass!=Some(pass)||q.slots.len()>=CAPACITY{return None}
        if q.slots.iter().any(|s|s.pass==pass&&s.path==path&&s.direction==direction){return None}
        let Some(next)=q.next_attempt.checked_add(1)else{drop(q);self.shared.disable();return None};
        let mut name=String::new();name.try_reserve_exact(path.len()).ok()?;name.push_str(path);
        let slot=Arc::new(Slot{pass,attempt:next,direction,path:name,initial_total:basis.total,state:Mutex::new(SlotState{latest:basis,terminal:None})});
        q.next_attempt=next;q.slots.push_back(slot.clone());self.shared.wake.notify_one();
        Some(Attempt{shared:self.shared.clone(),slot})
    }
    fn close(&self){self.shared.disable()}
}
impl Drop for Publisher{fn drop(&mut self){self.close()}}
impl Attempt{
    pub(crate) fn update(&self,next:Counts)->bool{
        if self.shared.is_disabled(){return false}
        let Ok(mut s)=self.slot.state.try_lock()else{return false};
        if s.terminal.is_some()||!next.follows(s.latest)||next==s.latest{return false}
        s.latest=next;self.shared.wake.notify_one();true
    }
    pub(crate) fn finish(&self,verified:bool,final_counts:Counts)->bool{
        if self.shared.is_disabled(){return false}
        if !self.slot.finish(verified,Some(final_counts)){return false}
        self.shared.wake.notify_one();true
    }
}
impl Drop for Attempt{fn drop(&mut self){let _=self.slot.finish(false,None);self.shared.wake.notify_one();}}
fn emit<W:Write>(sink:&mut W,frame:Frame)->io::Result<()> {
    let bytes=frame.encode().filter(|b|b.len()<=MAX_FRAME).ok_or_else(||io::Error::new(io::ErrorKind::InvalidData,"invalid advisory frame"))?;
    sink.write_all(&bytes)?;sink.flush()
}
fn wait(shared:&Shared)->Option<()> {
    let q=shared.queue.lock().ok()?;
    drop(shared.wake.wait_timeout(q,IDLE).ok()?);Some(())
}
fn writer<W:Write>(generation:Generation,mut sink:W,shared:&Shared)->Option<()> {
    if shared.is_disabled(){return Some(())}
    emit(&mut sink,Frame{generation,pass:0,attempt:0,seq:0,event:Event::Hello}).ok()?;
    while !shared.is_disabled(){
        let front={shared.queue.lock().ok()?.slots.front().cloned()};
        let Some(slot)=front else{wait(shared)?;continue};
        if shared.is_disabled(){return Some(())}
        let mut seq=1u64;
        emit(&mut sink,Frame{generation,pass:slot.pass,attempt:slot.attempt,seq,event:Event::Start{direction:slot.direction,path:slot.path.clone(),total:slot.initial_total}}).ok()?;
        let mut sent=Counts{ready:0,transferred:0,total:slot.initial_total};
        loop{
            if shared.is_disabled(){return Some(())}
            let (latest,terminal)={let s=slot.state.lock().ok()?;(s.latest,s.terminal)};
            if latest!=sent{
                if !latest.follows(sent){return None}
                seq=seq.checked_add(1)?;
                emit(&mut sink,Frame{generation,pass:slot.pass,attempt:slot.attempt,seq,event:Event::Progress(latest)}).ok()?;
                sent=latest;continue;
            }
            if let Some(t)=terminal{
                seq=seq.checked_add(1)?;
                let event=match t{Terminal::Complete=>Event::Complete(latest),Terminal::Error=>Event::Error(latest)};
                emit(&mut sink,Frame{generation,pass:slot.pass,attempt:slot.attempt,seq,event}).ok()?;
                if shared.is_disabled(){return Some(())}
                let mut q=shared.queue.lock().ok()?;
                if !q.slots.front().is_some_and(|s|Arc::ptr_eq(s,&slot)){return None}
                q.slots.pop_front();break;
            }
            wait(shared)?;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{sync::mpsc,time::Instant};
    const G:Generation=[0x31;16];
    struct HeldSink{first:bool,entered:mpsc::SyncSender<()>,release:mpsc::Receiver<()>,bytes:Arc<Mutex<Vec<u8>>>}
    impl Write for HeldSink{
        fn write(&mut self,b:&[u8])->io::Result<usize>{
            if self.first{self.first=false;let _=self.entered.try_send(());self.release.recv_timeout(Duration::from_secs(5)).map_err(|_|io::ErrorKind::BrokenPipe)?;}
            let mut data=self.bytes.lock().map_err(|_|io::ErrorKind::Other)?;
            if data.len()+b.len()>256*1024{return Err(io::ErrorKind::InvalidData.into())}
            data.extend_from_slice(b);Ok(b.len())
        }
        fn flush(&mut self)->io::Result<()>{Ok(())}
    }
    fn known(ready:u64,transferred:u64)->Counts{Counts{ready,transferred,total:Some(10)}}
    fn frames(raw:&[u8])->Vec<Frame>{
        let mut pos=0;let mut frames=Vec::new();
        while raw.len()-pos>=super::super::HEAD{
            let len=super::super::u32_at(&raw[pos..],8).unwrap() as usize+super::super::HEAD;
            if len>MAX_FRAME||len>raw.len()-pos{break}
            frames.push(Frame::parse(&raw[pos..pos+len]).unwrap());pos+=len;
        }frames
    }
    fn bounded_wait(mut f:impl FnMut()->bool){let until=Instant::now()+Duration::from_secs(5);while !f(){assert!(Instant::now()<until,"synthetic writer did not reach bounded condition");thread::sleep(Duration::from_millis(5));}}
    #[test]
    fn held_dedicated_sink_reserves_slots_and_orders_exact_frames(){
        let (entered_tx,entered_rx)=mpsc::sync_channel(1);let(release_tx,release_rx)=mpsc::channel();let bytes=Arc::new(Mutex::new(Vec::new()));
        let p=Publisher::spawn(G,HeldSink{first:true,entered:entered_tx,release:release_rx,bytes:bytes.clone()}).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();assert!(p.open_pass(7));
        for n in 0..CAPACITY{
            let a=p.admit(7,Direction::Upload,&format!("file-{n}.bin"),known(0,0)).unwrap();
            assert!(a.update(known(5,3)));assert!(a.finish(n!=1,known(10,8)));
        }
        assert!(p.admit(7,Direction::Upload,"suppressed.bin",known(0,0)).is_none());assert!(p.close_pass(7));
        assert!(p.open_pass(8));assert!(p.admit(8,Direction::Upload,"also-suppressed.bin",known(0,0)).is_none());
        assert!(bytes.lock().unwrap().is_empty());release_tx.send(()).unwrap();
        bounded_wait(||frames(&bytes.lock().unwrap()).len()==1+3*CAPACITY);
        bounded_wait(||p.shared.queue.lock().unwrap().slots.is_empty());
        let until=Instant::now()+Duration::from_secs(2);let second=loop{if let Some(a)=p.admit(8,Direction::Download,"next.bin",known(0,0)){break a}assert!(Instant::now()<until);thread::sleep(Duration::from_millis(5));};assert!(second.finish(true,known(10,10)));assert!(p.close_pass(8));
        bounded_wait(||frames(&bytes.lock().unwrap()).len()==1+3*(CAPACITY+1));
        let all=frames(&bytes.lock().unwrap());assert_eq!(all[0].event,Event::Hello);
        for (n,group) in all[1..].chunks_exact(3).enumerate(){
            assert_eq!(group.iter().map(|f|f.seq).collect::<Vec<_>>(),vec![1,2,3]);
            assert!(group.iter().all(|f|f.generation==G&&f.pass==(if n<CAPACITY{7}else{8})&&f.attempt==n as u64+1));
            assert!(matches!(&group[0].event,Event::Start{..}));assert!(matches!(&group[1].event,Event::Progress(_)));
            assert!(if n==1{matches!(&group[2].event,Event::Error(_))}else{matches!(&group[2].event,Event::Complete(_))});
        }
    }
    struct Broken;impl Write for Broken{fn write(&mut self,_:&[u8])->io::Result<usize>{Err(io::ErrorKind::BrokenPipe.into())}fn flush(&mut self)->io::Result<()>{Ok(())}}
    #[test]
    fn broken_sink_permanently_disables_admission(){let p=Publisher::spawn(G,Broken).unwrap();bounded_wait(||p.shared.is_disabled());assert!(!p.open_pass(1));assert!(p.admit(1,Direction::Upload,"x",known(0,0)).is_none());}
    #[test]
    fn close_before_writer_entry_suppresses_hello(){
        let shared=Arc::new(Shared{disabled:AtomicBool::new(false),queue:Mutex::new(Queue{pass:None,last_pass:0,next_attempt:0,slots:VecDeque::with_capacity(CAPACITY)}),wake:Condvar::new()});
        let p=Publisher{shared:shared.clone()};p.close();assert!(shared.is_disabled());
        let mut bytes=Vec::new();assert_eq!(writer(G,&mut bytes,&shared),Some(()));assert!(bytes.is_empty());
    }
    #[test]
    fn closing_publisher_does_not_wait_for_held_writer(){
        let(tx,rx)=mpsc::sync_channel(1);let(release,hold)=mpsc::channel();let bytes=Arc::new(Mutex::new(Vec::new()));
        let p=Publisher::spawn(G,HeldSink{first:true,entered:tx,release:hold,bytes}).unwrap();rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let state=p.shared.clone();p.close();assert!(state.is_disabled());assert!(state.queue.lock().unwrap().slots.is_empty());release.send(()).unwrap();
    }
}
