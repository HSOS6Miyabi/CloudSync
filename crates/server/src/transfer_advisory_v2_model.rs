//! Private wire model for the paired desktop CSAP V2 advisory channel.
use std::collections::BTreeMap;
pub(crate) const HEAD:usize=52;
pub(crate) const MAX_FRAME:usize=8192;
const MAX_PATH:usize=4096;
pub(crate) const MAX_ACTIVE:usize=64;
pub(crate) type Generation=[u8;16];

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Direction { Upload=1, Download=2 }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Counts { pub(crate) ready:u64,pub(crate) transferred:u64,pub(crate) total:Option<u64> }
impl Counts{
    fn valid(self)->bool{self.transferred<=self.ready&&self.total.is_none_or(|n|self.ready<=n)}
    fn follows(self,old:Self)->bool{
        self.valid()&&self.ready>=old.ready&&self.transferred>=old.transferred&&
            old.total.is_none_or(|n|self.total==Some(n))
    }
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) enum Event{Hello,Start{direction:Direction,path:String,total:Option<u64>},
    Progress(Counts),Complete(Counts),Error(Counts)}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct Frame{pub(crate) generation:Generation,pub(crate) pass:u64,pub(crate) attempt:u64,pub(crate) seq:u64,pub(crate) event:Event}
fn logical_path(path:&str)->bool{
    !path.is_empty()&&path.len()<=MAX_PATH&&cloudsync_base::model::valid_path(path)
}
fn get<const N:usize>(b:&[u8],at:usize)->Option<[u8;N]>{b.get(at..at.checked_add(N)?)?.try_into().ok()}
fn u64_at(b:&[u8],at:usize)->Option<u64>{Some(u64::from_le_bytes(get(b,at)?))}
pub(crate) fn u32_at(b:&[u8],at:usize)->Option<u32>{Some(u32::from_le_bytes(get(b,at)?))}
fn u16_at(b:&[u8],at:usize)->Option<u16>{Some(u16::from_le_bytes(get(b,at)?))}
fn total(flag:u8,raw:u64)->Option<Option<u64>>{
    match flag{0 if raw==0=>Some(None),1=>Some(Some(raw)),_=>None}
}
fn counts(p:&[u8])->Option<Counts>{
    if p.len()!=25{return None;}
    let c=Counts{ready:u64_at(p,0)?,transferred:u64_at(p,8)?,total:total(p[24],u64_at(p,16)?)?};
    c.valid().then_some(c)
}
impl Frame {
    fn valid(&self)->bool{
        if self.generation==[0;16]{return false;}
        if matches!(&self.event,Event::Hello){return self.pass==0&&self.attempt==0&&self.seq==0;}
        if self.pass==0||self.attempt==0||self.seq==0{return false;}
        match &self.event{
            Event::Start{path,..}=>self.seq==1&&logical_path(path),
            Event::Progress(c)|Event::Error(c)=>c.valid(),
            Event::Complete(c)=>c.valid()&&c.total.is_none_or(|n|c.ready==n),
            Event::Hello=>false,
        }
    }
    pub(crate) fn encode(&self)->Option<Vec<u8>>{
        if !self.valid(){return None;}
        let (kind,body)=match &self.event{
            Event::Hello=>{let mut p=Vec::new();p.extend((MAX_FRAME as u32).to_le_bytes());p.extend((MAX_ACTIVE as u16).to_le_bytes());(0,p)},
            Event::Start{direction,path,total}=>{
                let mut p=vec![*direction as u8,u8::from(total.is_some()),0,0];
                p.extend(total.unwrap_or(0).to_le_bytes());p.extend((path.len() as u16).to_le_bytes());p.extend(path.as_bytes());(1,p)
            },
            Event::Progress(c)|Event::Complete(c)|Event::Error(c)=>{
                let kind=match &self.event{Event::Progress(_)=>2,Event::Complete(_)=>3,_=>4};
                let mut p=Vec::new();p.extend(c.ready.to_le_bytes());p.extend(c.transferred.to_le_bytes());
                p.extend(c.total.unwrap_or(0).to_le_bytes());p.push(u8::from(c.total.is_some()));(kind,p)
            },
        };
        if HEAD+body.len()>MAX_FRAME{return None;}
        let mut out=Vec::with_capacity(HEAD+body.len());out.extend(b"CSAP");
        out.extend([2,kind,0,0]);out.extend((body.len() as u32).to_le_bytes());
        out.extend(self.generation);out.extend(self.pass.to_le_bytes());
        out.extend(self.attempt.to_le_bytes());out.extend(self.seq.to_le_bytes());out.extend(body);
        Some(out)
    }
    // Parse exactly one complete frame. Never resynchronize through garbage,
    // never allocate from an unvalidated length. Caller owns bounded framing.
    pub(crate) fn parse(b:&[u8])->Option<Self>{
        if b.len()<HEAD||b.len()>MAX_FRAME||b.get(..4)?!=b"CSAP"||b[4]!=2||b[6]!=0||b[7]!=0{return None;}
        if u32_at(b,8)? as usize!=b.len()-HEAD{return None;}
        let p=&b[HEAD..];
        let event=match b[5]{
            0 if p.len()==6&&u32_at(p,0)?==MAX_FRAME as u32&&u16_at(p,4)?==MAX_ACTIVE as u16=>Event::Hello,
            1 if p.len()>=14&&p[2]==0&&p[3]==0=>{
                let direction=match p[0]{1=>Direction::Upload,2=>Direction::Download,_=>return None};
                let total=total(p[1],u64_at(p,4)?)?;
                let len=u16_at(p,12)? as usize;
                if len==0||len>MAX_PATH||len!=p.len()-14{return None;}
                let path=std::str::from_utf8(&p[14..]).ok()?;
                if !logical_path(path){return None;}
                Event::Start{direction,path:path.to_owned(),total}
            },
            2=>Event::Progress(counts(p)?),
            3=>Event::Complete(counts(p)?),
            4=>Event::Error(counts(p)?),
            _=>return None,
        };
        let f=Self{generation:get(b,12)?,pass:u64_at(b,28)?,attempt:u64_at(b,36)?,seq:u64_at(b,44)?,event};
        f.valid().then_some(f)
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Admission{Accepted,Ignored,Closed}
struct Active{seq:u64,counts:Counts}
// One per verified child generation. open_pass is from the ordered
// authoritative stdout anchor, not from arbitrary advisory messages.
struct Gate{
    generation:Generation,hello:bool,pass:Option<u64>,last_pass:u64,
    high_attempt:u64,active:BTreeMap<u64,Active>,closed:bool,
}
impl Gate{
    fn new(generation:Generation)->Self{
        Self{generation,hello:false,pass:None,last_pass:0,high_attempt:0,active:BTreeMap::new(),closed:generation==[0;16]}
    }
    fn open_pass(&mut self,pass:u64)->bool{
        if self.closed||!self.hello||pass<=self.last_pass||pass==0{return false;}
        self.last_pass=pass;self.pass=Some(pass);self.high_attempt=0;self.active.clear();true
    }
    fn close_pass(&mut self){self.pass=None;self.active.clear();}
    fn disconnect(&mut self){self.close_pass();self.closed=true;}
    fn feed(&mut self,raw:&[u8])->Admission{
        if self.closed{return Admission::Closed;}
        let Some(f)=Frame::parse(raw) else{self.disconnect();return Admission::Closed;};
        if f.generation!=self.generation{return Admission::Ignored;}
        if matches!(&f.event,Event::Hello){
            if self.hello{return Admission::Ignored;}
            self.hello=true;return Admission::Accepted;
        }
        if !self.hello||self.pass!=Some(f.pass){return Admission::Ignored;}
        let terminal=matches!(&f.event,Event::Complete(_)|Event::Error(_));
        match f.event{
            Event::Start{total,..}=>{
                if f.attempt<=self.high_attempt{return Admission::Ignored;}
                self.high_attempt=f.attempt;
                if self.active.len()>=MAX_ACTIVE{return Admission::Ignored;}
                self.active.insert(f.attempt,Active{seq:f.seq,counts:Counts{ready:0,transferred:0,total}});
                Admission::Accepted
            },
            Event::Progress(c)|Event::Complete(c)|Event::Error(c)=>{
                let Some(a)=self.active.get_mut(&f.attempt)else{return Admission::Ignored;};
                if f.seq<=a.seq||!c.follows(a.counts){return Admission::Ignored;}
                if terminal{self.active.remove(&f.attempt);}else{a.seq=f.seq;a.counts=c;}
                Admission::Accepted
            },
            Event::Hello=>unreachable!(),
        }
    }
}

pub(crate) fn parse_generation_hex(raw:&str)->Option<Generation>{
    if raw.len()!=32{return None;}
    let mut out=[0u8;16];
    let bytes=raw.as_bytes();
    for i in 0..16{
        let hi=match bytes[2*i]{b'0'..=b'9'=>bytes[2*i]-b'0',b'a'..=b'f'=>bytes[2*i]-b'a'+10,_=>return None};
        let lo=match bytes[2*i+1]{b'0'..=b'9'=>bytes[2*i+1]-b'0',b'a'..=b'f'=>bytes[2*i+1]-b'a'+10,_=>return None};
        out[i]=(hi<<4)|lo;
    }
    (out!=[0;16]).then_some(out)
}

#[cfg(test)]
mod tests{
    use super::*;
    const G:Generation=[0x11;16];
    fn hello()->Frame{Frame{generation:G,pass:0,attempt:0,seq:0,event:Event::Hello}}
    fn start(p:u64,a:u64)->Frame{Frame{generation:G,pass:p,attempt:a,seq:1,event:Event::Start{direction:Direction::Upload,path:"a.txt".into(),total:Some(10)}}}
    fn progress(p:u64,a:u64,seq:u64,ready:u64,transferred:u64)->Frame{
        Frame{generation:G,pass:p,attempt:a,seq,event:Event::Progress(Counts{ready,transferred,total:Some(10)})}
    }
    fn feed(g:&mut Gate,f:Frame)->Admission{g.feed(&f.encode().unwrap())}
    #[test]
    fn exact_little_endian_wire_and_full_frame_roundtrip(){
        let h=hello();
        let mut fixed=vec![b'C',b'S',b'A',b'P',2,0,0,0,6,0,0,0];
        fixed.extend([0x11;16]);fixed.extend([0;24]);fixed.extend([0,32,0,0,64,0]);
        assert_eq!(h.encode().unwrap(),fixed);assert_eq!(Frame::parse(&fixed),Some(h));
        let s=start(1,2);let wire=s.encode().unwrap();
        assert_eq!(&wire[28..52],&[1,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0]);
        assert_eq!(&wire[52..],&[1,1,0,0,10,0,0,0,0,0,0,0,5,0,b'a',b'.',b't',b'x',b't']);
        assert_eq!(Frame::parse(&wire),Some(s));
        let p=progress(1,2,3,7,2);assert_eq!(Frame::parse(&p.encode().unwrap()),Some(p));
        assert_eq!(parse_generation_hex("11111111111111111111111111111111"),Some(G));
        assert!(parse_generation_hex("00000000000000000000000000000000").is_none());
        assert!(parse_generation_hex("1111111111111111111111111111111A").is_none());
    }
    #[test]
    fn malformed_sizes_fields_and_paths_fail_closed(){
        let wire=start(1,2).encode().unwrap();
        for n in 0..wire.len(){assert!(Frame::parse(&wire[..n]).is_none());}
        for (at,byte) in [(0,0),(4,3),(5,99),(6,1),(8,0),(12,0),(53,2),(54,1),(66,0xff)]{
            let mut bad=wire.clone();bad[at]=byte;
            if at==12{bad[12..28].fill(0);}
            assert!(Frame::parse(&bad).is_none(),"{at}");
        }
        let mut bad=wire.clone();bad.push(0);assert!(Frame::parse(&bad).is_none());
        assert!(Frame::parse(&vec![0;MAX_FRAME+1]).is_none());
        let mut bad=start(1,2);bad.event=Event::Start{direction:Direction::Download,path:"../bad".into(),total:None};
        assert!(bad.encode().is_none());
        let mut bad=progress(1,2,3,5,6);assert!(bad.encode().is_none());
        bad.event=Event::Complete(Counts{ready:9,transferred:9,total:Some(10)});assert!(bad.encode().is_none());
        let mut g=Gate::new(G);assert_eq!(g.feed(&[0]),Admission::Closed);assert!(!g.open_pass(1));
    }
    #[test]
    fn unknown_total_never_invents_percent_and_known_total_does_not_change(){
        let mut g=Gate::new(G);assert_eq!(feed(&mut g,hello()),Admission::Accepted);assert!(g.open_pass(1));
        let mut s=start(1,1);s.event=Event::Start{direction:Direction::Download,path:"folder/a.bin".into(),total:None};
        assert_eq!(feed(&mut g,s),Admission::Accepted);
        let mut p=progress(1,1,2,3,2);p.event=Event::Progress(Counts{ready:3,transferred:2,total:None});
        assert_eq!(feed(&mut g,p),Admission::Accepted);assert_eq!(g.active[&1].counts.total,None);
        assert_eq!(feed(&mut g,progress(1,1,3,4,3)),Admission::Accepted);
        let mut changed=progress(1,1,4,5,4);changed.event=Event::Progress(Counts{ready:5,transferred:4,total:Some(11)});
        assert_eq!(feed(&mut g,changed),Admission::Ignored);assert_eq!(g.active[&1].counts.total,Some(10));
        let huge=Frame{generation:G,pass:1,attempt:2,seq:2,event:Event::Progress(Counts{ready:u64::MAX,transferred:u64::MAX,total:Some(u64::MAX)})};
        assert_eq!(Frame::parse(&huge.encode().unwrap()),Some(huge));
    }
    #[test]
    fn pass_generation_sequence_terminal_and_saturation_never_resurrect(){
        let mut g=Gate::new(G);
        assert_eq!(feed(&mut g,start(1,1)),Admission::Ignored);assert!(!g.open_pass(1));
        assert_eq!(feed(&mut g,hello()),Admission::Accepted);assert!(g.open_pass(1));
        let mut foreign=start(1,1);foreign.generation=[2;16];assert_eq!(feed(&mut g,foreign),Admission::Ignored);
        assert_eq!(feed(&mut g,start(1,1)),Admission::Accepted);
        assert_eq!(feed(&mut g,progress(1,1,3,6,2)),Admission::Accepted);
        assert_eq!(feed(&mut g,progress(1,1,2,7,3)),Admission::Ignored);
        assert_eq!(feed(&mut g,progress(1,1,4,5,2)),Admission::Ignored);
        let mut terminal=progress(1,1,5,10,6);terminal.event=Event::Complete(Counts{ready:10,transferred:6,total:Some(10)});
        assert_eq!(feed(&mut g,terminal),Admission::Accepted);
        assert_eq!(feed(&mut g,start(1,1)),Admission::Ignored);
        assert_eq!(feed(&mut g,progress(1,1,6,10,6)),Admission::Ignored);
        for a in 2..=65{assert_eq!(feed(&mut g,start(1,a)),Admission::Accepted);}
        assert_eq!(feed(&mut g,start(1,66)),Admission::Ignored);
        assert_eq!(g.active.len(),MAX_ACTIVE);
        let mut error=progress(1,2,2,0,0);error.event=Event::Error(Counts{ready:0,transferred:0,total:Some(10)});
        assert_eq!(feed(&mut g,error),Admission::Accepted);
        assert_eq!(feed(&mut g,start(1,66)),Admission::Ignored);
        g.close_pass();assert!(g.active.is_empty());assert!(!g.open_pass(1));assert!(g.open_pass(2));
        assert_eq!(feed(&mut g,start(1,67)),Admission::Ignored);
        assert_eq!(feed(&mut g,start(2,1)),Admission::Accepted);
        g.disconnect();assert!(g.active.is_empty());assert_eq!(feed(&mut g,start(2,2)),Admission::Closed);
    }
}

#[path = "transfer_advisory_v2_writer.rs"]
pub(crate) mod writer;
