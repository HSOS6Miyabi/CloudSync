//! Bounded Rateless IBLT recovery of expired change journals.
//! The decoded difference is verified against the server snapshot summaries.
//! See Yang, Gilad and Alizadeh, Practical Rateless Set Reconciliation,
//! ACM SIGCOMM 2024, doi:10.1145/3651890.3672219.
use crate::{index::Index,model::{digest,Entry,Entries,valid_hash,valid_path,summaries},index::Ranges};
use anyhow::{ensure,Context,Result};
use riblt::{Symbol,Encoder,Decoder,CodedSymbol};
use rusqlite::{Connection,params,OptionalExtension};
use serde::{Deserialize,Serialize};
use std::collections::{BTreeMap,BTreeSet};

pub const CELL_BYTES:usize=48;
pub const MAX_CELLS:usize=8192;
pub const MAX_SYMBOLS:usize=2_000_000;
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord)]
pub struct Token([u8;32]);
impl Symbol for Token{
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
pub fn token(path:&str,e:&Entry)->Token{
    let mut v=e.wire();v.modified=0;
    let mut h=blake3::Hasher::new_derive_key("CloudSync snapshot symbol v1");
    h.update(&(path.len() as u64).to_le_bytes());h.update(path.as_bytes());
    h.update(&serde_json::to_vec(&v).expect("entry serialization"));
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
    if e.exists(){db.execute("INSERT INTO snapshot_symbols VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET token=excluded.token",params![p,token(p,e).0.as_slice()])?;}
    else{db.execute("DELETE FROM snapshot_symbols WHERE path=?1",[p])?;}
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
pub struct SketchCache{epoch:String,seq:u64,encoder:Encoder<Token>,cells:Vec<u8>}
impl SketchCache{
    pub fn new(db:&Index)->Result<Self>{
        let mut encoder=Encoder::<Token>::new();
        for x in read_tokens(&db.db)?{encoder.add_symbol(&x);}
        Ok(Self{epoch:db.epoch()?,seq:db.seq()?,encoder,cells:Vec::new()})
    }
    pub fn matches(&self,q:&SketchQuery)->bool{self.epoch==q.epoch&&self.seq==q.seq}
    pub fn get(&mut self,q:&SketchQuery)->Result<Vec<u8>>{
        let end=q.start.checked_add(q.count).context("sketch range overflow")?;
        ensure!(q.count>0&&end<=MAX_CELLS&&self.matches(q),"invalid sketch range");
        while self.cells.len()/CELL_BYTES<end{
            let c=self.encoder.produce_next_coded_symbol();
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
pub struct Recovery{
    decoder:Decoder<Token>,
    local:BTreeMap<Token,String>,
    cells:usize,
}
impl Recovery{
    pub fn new(old:&Entries)->Result<Self>{
        ensure!(old.len()<=MAX_SYMBOLS,"local snapshot is too large for sketch recovery");
        let mut decoder=Decoder::<Token>::new();let mut local=BTreeMap::new();
        for(p,e)in old{let t=token(p,e);ensure!(local.insert(t,p.clone()).is_none(),"duplicate local symbol");decoder.add_symbol(&t);}
        Ok(Self{decoder,local,cells:0})
    }
    pub fn add(&mut self,data:&[u8],count:usize)->Result<bool>{
        ensure!(count>0&&count<=MAX_CELLS-self.cells&&data.len()==count*CELL_BYTES,"invalid sketch response size");
        // Reject impossible counts before entering the decoder.
        for cell in data.chunks_exact(CELL_BYTES){
            let n=i64::from_le_bytes(cell[40..48].try_into().unwrap());
            ensure!(n>=0&&n<=MAX_SYMBOLS as i64,"invalid sketch count");
            let s=CodedSymbol{symbol:Token(cell[..32].try_into().unwrap()),hash:u64::from_le_bytes(cell[32..40].try_into().unwrap()),count:n};
            self.decoder.add_coded_symbol(&s);
        }
        self.cells+=count;
        self.decoder.try_decode().map_err(|_|anyhow::anyhow!("sketch decoding failed"))?;
        Ok(self.decoder.decoded())
    }
    pub fn finish(self,old:&Entries)->Result<(Entries,Vec<String>)>{
        ensure!(self.decoder.decoded(),"sketch is incomplete");
        let mut next=old.clone();let mut remote=BTreeSet::new();
        for v in self.decoder.get_local_symbols(){
            let p=self.local.get(&v.symbol).context("decoded unknown local symbol")?;
            ensure!(next.remove(p).is_some(),"duplicate local difference");
        }
        for v in self.decoder.get_remote_symbols(){ensure!(remote.insert(v.symbol.text()),"duplicate remote difference");}
        Ok((next,remote.into_iter().collect()))
    }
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
    fn fixture(n:usize)->Entries{(0..n).map(|i|(format!("file-{i:06}"),Entry{kind:"file".into(),hash:digest(&i.to_le_bytes()),size:8,revision:i as u64+1,..Entry::default()})).collect()}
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
