//! Bounded Rateless IBLT recovery of expired change journals.
//! The decoded difference is verified against the server snapshot summaries.
//! See Yang, Gilad and Alizadeh, Practical Rateless Set Reconciliation,
//! ACM SIGCOMM 2024, doi:10.1145/3651890.3672219.
use crate::{index::Index,index::Ranges};
use cloudsync_base::model::{Entry,Entries,valid_hash,valid_path,summaries};
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,params,OptionalExtension};
use serde::{Deserialize,Serialize};
use std::{cmp::Reverse,collections::{BTreeMap,BTreeSet,BinaryHeap,VecDeque}};

pub const CELL_BYTES:usize=48;
pub const MAX_CELLS:usize=8192;
pub const MAX_SYMBOLS:usize=2_000_000;
// Cells stride by 48 B, so alternate symbols cannot be 32 B aligned.
// Padding Token grows both Cell and each queue entry to 64 B. The fixed XOR
// already compiles to a 256-bit operation. See docs/CPU-ACCELERATION-ZH.md.
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord)]
pub struct Token([u8;32]);
impl Token{
    fn zero()->Self{Self([0;32])}
    fn xor(&self,b:&Self)->Self{let mut a=self.0;for(i,x)in a.iter_mut().enumerate(){*x^=b.0[i];}Self(a)}
    fn hash(&self)->u64{
        let h=blake3::derive_key("CloudSync RIBLT mapping v1",&self.0);
        // The mapping PRNG must not be initialized with zero.
        u64::from_le_bytes(h[..8].try_into().unwrap())|1
    }
}
impl Token{
    pub fn text(self)->String{blake3::Hash::from_bytes(self.0).to_hex().to_string()}
    pub fn parse(s:&str)->Result<Self>{ensure!(valid_hash(s),"invalid sketch token");Ok(Self(*blake3::Hash::from_hex(s)?.as_bytes()))}
}
// Each symbol belongs to cell zero and an infinite deterministic sequence
// of subsequent cells. The sampling distribution follows the rateless IBLT
// mapping: p(index) = 1/(1+index/2). Only cells within the wire budget are
// materialized. Separate 256-bit symbol and 64-bit check hashes are used.
fn next_index(index:usize,seed:&mut u64)->usize{
    *seed=seed.wrapping_mul(0xda942042e4dd58b5);
    let step=((index as f64+1.5)*(4294967296.0/((*seed as f64)+1.0).sqrt()-1.0)).ceil() as usize;
    index.saturating_add(step.max(1))
}
#[derive(Clone,Copy)]
struct Cell{symbol:Token,hash:u64,count:i64}
impl Cell{
    fn empty()->Self{Self{symbol:Token::zero(),hash:0,count:0}}
    fn apply(&mut self,t:Token,sign:i64){
        self.symbol=self.symbol.xor(&t);self.hash^=t.hash();self.count+=sign;
    }
    fn pure(&self)->bool{matches!(self.count,-1|1)&&self.hash==self.symbol.hash()}
    fn zero(&self)->bool{self.count==0&&self.hash==0&&self.symbol==Token::zero()}
}
struct Encoder{queue:BinaryHeap<Reverse<(usize,Token,u64)>>,index:usize}
impl Encoder{
    fn new()->Self{Self{queue:BinaryHeap::new(),index:0}}
    fn add(&mut self,t:Token){self.queue.push(Reverse((0,t,t.hash())));}
    fn next(&mut self)->Cell{
        let mut c=Cell::empty();
        while self.queue.peek().is_some_and(|x|x.0.0==self.index){
            let Reverse((i,t,mut seed))=self.queue.pop().unwrap();
            c.apply(t,1);
            let next=next_index(i,&mut seed);
            if next<MAX_CELLS{self.queue.push(Reverse((next,t,seed)));}
        }
        self.index+=1;c
    }
}
fn peel(cells:&[Cell])->Option<(BTreeSet<Token>,BTreeSet<Token>)>{
    let mut cells=cells.to_vec();
    let mut queue:VecDeque<_>=cells.iter().enumerate().filter_map(|(i,c)|c.pure().then_some(i)).collect();
    let mut local=BTreeSet::new();let mut remote=BTreeSet::new();
    while let Some(i)=queue.pop_front(){
        let c=cells[i];if !c.pure(){continue;}
        let set=if c.count==1{&mut remote}else{&mut local};
        if !set.insert(c.symbol)||local.len()+remote.len()>cells.len(){return None;}
        let mut index=0;let mut seed=c.symbol.hash();
        while index<cells.len(){
            cells[index].apply(c.symbol,-c.count);
            if cells[index].pure(){queue.push_back(index);}
            index=next_index(index,&mut seed);
        }
    }
    if cells.iter().all(Cell::zero)&&local.is_disjoint(&remote){Some((local,remote))}else{None}
}
pub fn token(path:&str,e:&Entry)->Token{
    let mut v=e.wire();v.modified=0;
    let mut h=blake3::Hasher::new_derive_key("CloudSync snapshot symbol v1");
    h.update(&(path.len() as u64).to_le_bytes());h.update(path.as_bytes());
    serde_json::to_writer(&mut h,&v).expect("entry serialization");
    Token(*h.finalize().as_bytes())
}
pub fn init(db:&Connection)->Result<()>{
    db.execute_batch("CREATE TABLE IF NOT EXISTS snapshot_symbols(path TEXT PRIMARY KEY,token BLOB UNIQUE NOT NULL);")?;
    let version:Option<String>=db.query_row("SELECT value FROM meta WHERE key='sketch_version'",[],|r|r.get(0)).optional()?;
    if version.as_deref()!=Some("1"){
        let t=db.unchecked_transaction()?;t.execute("DELETE FROM snapshot_symbols",[])?;
        {
            let mut q=t.prepare("SELECT path,entry FROM entries")?;let mut rows=q.query([])?;
            while let Some(r)=rows.next()?{let p:String=r.get(0)?;let e:Entry=serde_json::from_str(&r.get::<_,String>(1)?)?;set(&t,&p,&e)?;}
        }
        t.execute("INSERT INTO meta VALUES ('sketch_version','1') ON CONFLICT(key) DO UPDATE SET value=excluded.value",[])?;t.commit()?;
    }
    Ok(())
}
pub fn set(db:&Connection,p:&str,e:&Entry)->Result<()>{
    if e.exists(){db.prepare_cached("INSERT INTO snapshot_symbols VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET token=excluded.token")?.execute(params![p,token(p,e).0.as_slice()])?;}
    else{db.prepare_cached("DELETE FROM snapshot_symbols WHERE path=?1")?.execute([p])?;}
    Ok(())
}
fn read_tokens(db:&Connection)->Result<Vec<Token>>{
    let count:u64=db.query_row("SELECT COUNT(*) FROM snapshot_symbols",[],|r|r.get(0))?;
    ensure!(count<=MAX_SYMBOLS as u64,"snapshot is too large for sketch recovery");
    let mut q=db.prepare("SELECT token FROM snapshot_symbols")?;
    let rows=q.query_map([],|r|r.get::<_,Vec<u8>>(0))?;
    let mut out=Vec::with_capacity(count as usize);
    for b in rows{out.push(Token(b?.try_into().map_err(|_|anyhow::anyhow!("invalid stored symbol"))?));}
    Ok(out)
}
#[derive(Debug,Deserialize)]
pub struct SketchQuery{pub epoch:String,pub seq:u64,pub start:usize,pub count:usize}
#[derive(Debug,Serialize,Deserialize)]
pub struct Lookup{pub epoch:String,pub seq:u64,pub tokens:Vec<String>}
pub struct SketchCache{epoch:String,seq:u64,encoder:Encoder,cells:Vec<u8>}
impl SketchCache{
    pub fn new(db:&Index)->Result<Self>{
        let mut encoder=Encoder::new();
        for x in read_tokens(&db.db)?{encoder.add(x);}
        Ok(Self{epoch:db.epoch()?,seq:db.seq()?,encoder,cells:Vec::new()})
    }
    pub fn matches(&self,q:&SketchQuery)->bool{self.epoch==q.epoch&&self.seq==q.seq}
    pub fn get(&mut self,q:&SketchQuery)->Result<Vec<u8>>{
        let end=q.start.checked_add(q.count).context("sketch range overflow")?;
        ensure!(q.count>0&&end<=MAX_CELLS&&self.matches(q),"invalid sketch range");
        while self.cells.len()/CELL_BYTES<end{
            let c=self.encoder.next();
            self.cells.extend_from_slice(&c.symbol.0);self.cells.extend_from_slice(&c.hash.to_le_bytes());self.cells.extend_from_slice(&c.count.to_le_bytes());
        }
        Ok(self.cells[q.start*CELL_BYTES..end*CELL_BYTES].to_vec())
    }
}
pub fn lookup(db:&Index,q:Lookup)->Result<Entries>{
    ensure!(q.epoch==db.epoch()?&&q.seq==db.seq()?,"snapshot changed");
    ensure!(q.tokens.len()<=MAX_CELLS,"too many sketch tokens");
    let mut out=Entries::new();let mut stmt=db.db.prepare_cached("SELECT path FROM snapshot_symbols WHERE token=?1")?;
    for id in q.tokens{
        let id=Token::parse(&id)?;
        let p:String=stmt.query_row([id.0.as_slice()],|r|r.get(0))?;
        let e=db.entry(&p)?.wire();ensure!(e.exists()&&token(&p,&e)==id,"snapshot symbol changed");
        ensure!(out.insert(p,e).is_none(),"duplicate sketch symbol");
    }
    Ok(out)
}
// Validate the complete bounded page before advancing either decoder's
// cursor. A failed response must not consume only a prefix of the page or
// leave an older decoded result paired with newer, partial cells.
fn validate_page(data:&[u8],count:usize,used:usize)->Result<()> {
    ensure!(count>0&&count<=MAX_CELLS-used&&data.len()==count*CELL_BYTES,"invalid sketch response size");
    for cell in data.chunks_exact(CELL_BYTES) {
        let n=i64::from_le_bytes(cell[40..48].try_into().unwrap());
        ensure!(n>=0&&n<=MAX_SYMBOLS as i64,"invalid sketch count");
    }
    Ok(())
}
pub struct Recovery{
    encoder:Encoder,
    local:BTreeMap<Token,String>,
    cells:Vec<Cell>,
    decoded:Option<(BTreeSet<Token>,BTreeSet<Token>)>,
}
impl Recovery{
    pub fn new(old:&Entries)->Result<Self>{
        ensure!(old.len()<=MAX_SYMBOLS,"local snapshot is too large for sketch recovery");
        let mut encoder=Encoder::new();let mut local=BTreeMap::new();
        for(p,e)in old{let t=token(p,e);ensure!(local.insert(t,p.clone()).is_none(),"duplicate local symbol");encoder.add(t);}
        Ok(Self{encoder,local,cells:Vec::new(),decoded:None})
    }
    pub fn add(&mut self,data:&[u8],count:usize)->Result<bool>{
        validate_page(data,count,self.cells.len())?;
        for cell in data.chunks_exact(CELL_BYTES){
            let n=i64::from_le_bytes(cell[40..48].try_into().unwrap());
            let own=self.encoder.next();
            self.cells.push(Cell{symbol:Token(cell[..32].try_into().unwrap()).xor(&own.symbol),hash:u64::from_le_bytes(cell[32..40].try_into().unwrap())^own.hash,count:n-own.count});
        }
        self.decoded=peel(&self.cells);
        Ok(self.decoded.is_some())
    }
    pub fn finish(self,old:&Entries)->Result<(Entries,Vec<String>)>{
        let (removed,added)=self.decoded.context("sketch is incomplete")?;
        let mut next=old.clone();
        for t in removed{
            let p=self.local.get(&t).context("decoded unknown local symbol")?;
            ensure!(next.remove(p).is_some(),"duplicate local difference");
        }
        Ok((next,added.into_iter().map(Token::text).collect()))
    }
}
pub struct DiskRecovery{
    own:Vec<Cell>,
    cells:Vec<Cell>,
    decoded:Option<(BTreeSet<Token>,BTreeSet<Token>)>,
}
impl DiskRecovery{
    pub fn new(db:&Index)->Result<Self>{
        ensure!(crate::clientdb::count(db,1)?<=MAX_SYMBOLS as u64,"local snapshot is too large for sketch recovery");
        let mut own=vec![Cell::empty();MAX_CELLS];
        crate::clientdb::for_remote(db,|p,e|{
            let t=token(&p,&e);let hash=t.hash();let mut seed=hash;let mut at=0;
            while at<MAX_CELLS{
                let c=&mut own[at];c.symbol=c.symbol.xor(&t);c.hash^=hash;c.count+=1;
                at=next_index(at,&mut seed);
            }
            Ok(())
        })?;
        Ok(Self{own,cells:Vec::new(),decoded:None})
    }
    pub fn add(&mut self,data:&[u8],count:usize)->Result<bool>{
        validate_page(data,count,self.cells.len())?;
        for cell in data.chunks_exact(CELL_BYTES){
            let n=i64::from_le_bytes(cell[40..48].try_into().unwrap());
            let own=self.own[self.cells.len()];
            self.cells.push(Cell{symbol:Token(cell[..32].try_into().unwrap()).xor(&own.symbol),hash:u64::from_le_bytes(cell[32..40].try_into().unwrap())^own.hash,count:n-own.count});
        }
        self.decoded=peel(&self.cells);
        Ok(self.decoded.is_some())
    }
    pub fn finish(self,db:&Index)->Result<(Vec<String>,Vec<String>)>{
        let (mut removed,added)=self.decoded.context("sketch is incomplete")?;
        let mut paths=Vec::with_capacity(removed.len());
        if !removed.is_empty(){
            crate::clientdb::for_remote(db,|p,e|{
                if removed.remove(&token(&p,&e)){paths.push(p);}
                Ok(())
            })?;
        }
        ensure!(removed.is_empty(),"decoded unknown local symbol");
        Ok((paths,added.into_iter().map(Token::text).collect()))
    }
}
pub fn verify_lookup(requested:&[String],received:&Entries)->Result<()>{
    let expected:BTreeSet<_>=requested.iter().cloned().collect();
    let actual:BTreeSet<_>=received.iter().map(|(p,e)|token(p,e).text()).collect();
    ensure!(expected==actual&&received.len()==expected.len(),"sketch lookup mismatch");Ok(())
}
pub fn complete(mut entries:Entries,requested:&[String],received:Entries,summary:&Ranges)->Result<Entries>{
    let expected:BTreeSet<_>=requested.iter().cloned().collect();
    let actual:BTreeSet<_>=received.iter().map(|(p,e)|token(p,e).text()).collect();
    ensure!(expected==actual&&received.len()==expected.len(),"sketch lookup mismatch");
    for(p,e)in received{
        ensure!(valid_path(&p)&&e.valid()&&e.exists()&&!entries.contains_key(&p),"invalid recovered entry");
        entries.insert(p,e);
    }
    ensure!(summaries(&entries)==summary.groups,"sketch snapshot verification failed");
    Ok(entries)
}
#[cfg(test)]
mod tests{
    use super::*;
    use cloudsync_base::model::digest;
    fn fixture(n:usize)->Entries{(0..n).map(|i|(format!("file-{i:06}"),Entry{kind:"file".into(),hash:digest(&i.to_le_bytes()),size:8,revision:i as u64+1,..Entry::default()})).collect()}
    #[test]
    fn rejected_page_does_not_advance_either_recovery_cursor(){
        let old=Entries::new();
        let mut memory=Recovery::new(&old).unwrap();
        let mut disk=DiskRecovery{own:vec![Cell::empty();MAX_CELLS],cells:Vec::new(),decoded:None};
        let valid=vec![0u8;2*CELL_BYTES];
        let mut rejected=valid.clone();
        rejected[CELL_BYTES+40..CELL_BYTES+48].copy_from_slice(&(-1i64).to_le_bytes());
        assert!(memory.add(&rejected,2).is_err());
        assert!(disk.add(&rejected,2).is_err());
        assert!(memory.cells.is_empty()&&memory.encoder.index==0&&memory.decoded.is_none());
        assert!(disk.cells.is_empty()&&disk.decoded.is_none());
        assert!(memory.add(&valid,2).unwrap());
        assert!(disk.add(&valid,2).unwrap());
        assert_eq!(memory.encoder.index,2);
        assert_eq!(memory.cells.len(),2);
        assert_eq!(disk.cells.len(),2);
        assert_eq!(memory.decoded,disk.decoded);
        let before=memory.decoded.clone();
        assert!(memory.add(&rejected,2).is_err());
        assert!(disk.add(&rejected,2).is_err());
        assert_eq!(memory.encoder.index,2);
        assert_eq!(memory.cells.len(),2);
        assert_eq!(disk.cells.len(),2);
        assert_eq!(memory.decoded,before);
        assert_eq!(disk.decoded,before);
    }
    #[test]
    fn sparse_difference_extends_without_resending_symbols(){
        let t=tempfile::tempdir().unwrap();
        let mut db=Index::open(&t.path().join("index.db"),t.path()).unwrap();
        db.observe_scan(fixture(4096)).unwrap();
        let old=db.snapshot().unwrap().entries;let mut next=old.clone();
        for i in 0..50{next.remove(&format!("file-{i:06}"));}
        next.extend(fixture(4150).into_iter().skip(4096));
        db.observe_scan(next).unwrap();
        let snap=db.snapshot().unwrap();let summary=db.ranges().unwrap();
        let mut enc=SketchCache::new(&db).unwrap();let mut dec=Recovery::new(&old).unwrap();
        let mut start=0;let mut count=16;let mut done=false;
        while start<MAX_CELLS{
            count=count.min(MAX_CELLS-start);
            let b=enc.get(&SketchQuery{epoch:snap.epoch.clone(),seq:snap.seq,start,count}).unwrap();
            start+=count;
            if dec.add(&b,count).unwrap(){done=true;break;}
            count*=2;
        }
        assert!(done&&start<1024);
        let (next,ids)=dec.finish(&old).unwrap();
        let got=lookup(&db,Lookup{epoch:snap.epoch,seq:snap.seq,tokens:ids.clone()}).unwrap();
        assert_eq!(complete(next,&ids,got,&summary).unwrap(),snap.entries);
    }
}
