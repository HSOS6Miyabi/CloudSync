//! Bounded read/replay for transformed Store objects. A private first decode
//! records each real wire block's BLAKE3 plus exact decoded extent/digest.
//! A second wire read verifies those pins before returning a private slice or
//! emitting an already-qualified logical stream. No raw/decoded file spool,
//! no full plaintext cache, and no claim that weak remote stat is an atomic
//! immutable generation. Compressed random access still replays from start.
use crate::remote_store::Stat;
use anyhow::{ensure,Context,Result};
use std::io::{self,Read,Write};
use wps365_sdk::transform::BoundedDecodeBudget;
#[cfg(windows)] pub(crate) mod verified_group;

const BLOCK_BYTES:u64=4*1024*1024;
const MAX_PIN_COUNT:u64=2*1024*1024; // up to 8 TiB wire; 64 MiB proof metadata
pub(crate) const MAX_PRIVATE_RANGE:u64=128*1024*1024;

type FetchResult=Result<Vec<u8>>;
type StatResult=Result<Option<Stat>>;

enum ProofMode<'a>{Capture(&'a mut Vec<blake3::Hash>),Replay(&'a [blake3::Hash])}
struct StoreExactReader<'a,F>{
    fetch:&'a mut F,mode:ProofMode<'a>,total:u64,loaded:u64,
    pos:usize,buffer:Vec<u8>,index:usize,failed:bool,wire_hash:blake3::Hasher,
}
impl<'a,F:FnMut(u64,u64)->FetchResult> StoreExactReader<'a,F>{
    fn new(fetch:&'a mut F,mode:ProofMode<'a>,total:u64)->Self{
        Self{fetch,mode,total,loaded:0,pos:0,buffer:Vec::new(),index:0,failed:false,wire_hash:blake3::Hasher::new()}
    }
    fn verify_end(&mut self)->Result<()>{
        ensure!(!self.failed&&self.loaded==self.total&&self.pos==self.buffer.len(),"incomplete transformed wire read");
        match &self.mode{
            ProofMode::Capture(p)=>ensure!(self.index==p.len(),"wire proof count differs"),
            ProofMode::Replay(p)=>ensure!(self.index==p.len(),"wire replay proof count differs"),
        }
        Ok(())
    }
}
impl<F:FnMut(u64,u64)->FetchResult> Read for StoreExactReader<'_,F>{
    fn read(&mut self,out:&mut[u8])->io::Result<usize>{
        if out.is_empty(){return Ok(0)}
        if self.failed{return Err(io::Error::other("transformed wire read already failed"))}
        let result=(||->Result<usize>{
            if self.pos==self.buffer.len(){
                if self.loaded==self.total{return Ok(0)}
                let want=(self.total-self.loaded).min(BLOCK_BYTES);
                // Drop previous block before fetching another. Decoder-sized
                // reads never turn into a network request per byte.
                self.buffer=Vec::new();self.pos=0;
                let bytes=(self.fetch)(self.loaded,want)?;
                ensure!(bytes.len() as u64==want,"short transformed wire read");
                let hash=blake3::hash(&bytes);
                match &mut self.mode{
                    ProofMode::Capture(p)=>{p.push(hash);self.wire_hash.update(&bytes);},
                    ProofMode::Replay(p)=>ensure!(p.get(self.index)==Some(&hash),"transformed wire generation changed"),
                }
                self.index+=1;self.loaded+=want;self.buffer=bytes;
            }
            let n=(self.buffer.len()-self.pos).min(out.len());
            out[..n].copy_from_slice(&self.buffer[self.pos..self.pos+n]);
            self.pos+=n;Ok(n)
        })();
        if result.is_err(){self.failed=true;}
        result.map_err(io::Error::other)
    }
}

/// Output only requested logical interval, but all actual logical bytes are
/// counted and hashed. A private slice cannot be returned before proof.
struct RangeOutput<'a,W>{output:&'a mut W,start:u64,end:u64,total:u64,selected:u64,hash:blake3::Hasher,max_total:u64,failed:bool}
impl<'a,W:Write> RangeOutput<'a,W>{
    fn new(output:&'a mut W,start:u64,len:u64)->Result<Self>{
        Ok(Self{output,start,end:start.checked_add(len).context("invalid logical range")?,total:0,selected:0,hash:blake3::Hasher::new(),max_total:u64::MAX,failed:false})
    }
}
impl<W:Write> Write for RangeOutput<'_,W>{
    fn write(&mut self,data:&[u8])->io::Result<usize>{
        let Some(end)=self.total.checked_add(data.len() as u64).filter(|n|!self.failed&&*n<=self.max_total)else{
            self.failed=true;return Err(io::Error::other("logical extent exceeded or output already failed"))};
        let lo=self.total.max(self.start);let hi=end.min(self.end);
        if lo<hi{
            if let Err(error)=self.output.write_all(&data[(lo-self.total) as usize..(hi-self.total) as usize]){
                self.failed=true;return Err(error);}
            self.selected+=hi-lo;
        }
        self.hash.update(data);self.total=end;Ok(data.len())
    }
    fn flush(&mut self)->io::Result<()>{
        if self.failed{return Err(io::Error::other("logical output already failed"))}
        if let Err(e)=self.output.flush(){self.failed=true;return Err(e)}Ok(())}
}

pub(crate) struct StoreDecodePlan{stat:Stat,pins:Vec<blake3::Hash>,logical:u64,codec:&'static str,logical_hash:blake3::Hash,wire_hash:blake3::Hash}
impl StoreDecodePlan{
    pub(crate) fn logical_len(&self)->u64{self.logical}
    pub(crate) fn codec(&self)->&'static str{self.codec}
    pub(crate) fn wire_len(&self)->u64{self.stat.size}
    pub(crate) fn wire_digest(&self)->blake3::Hash{self.wire_hash}
    pub(crate) fn logical_digest(&self)->blake3::Hash{self.logical_hash}
    fn check_stat(&self,mut stat:impl FnMut()->StatResult)->Result<()>{
        ensure!(stat()?.as_ref()==Some(&self.stat),"transformed storage object changed");Ok(())
    }
    /// Verify the first-pass generation's real bytes independently when its
    /// private range is already captured. Weak stat alone never proves bytes.
    pub(crate) fn verify_wire(&self,mut fetch:impl FnMut(u64,u64)->FetchResult,mut stat:impl FnMut()->StatResult)->Result<()>{
        self.check_stat(&mut stat)?;
        let mut reader=StoreExactReader::new(&mut fetch,ProofMode::Replay(&self.pins),self.stat.size);
        io::copy(&mut reader,&mut io::sink())?;reader.verify_end()?;self.check_stat(stat)
    }
    /// By proving each wire block before feeding the second decoder, output
    /// is an exact replay of the already validated first decode, not partial
    /// unauthenticated output from a new mutable source. A late failure still
    /// aborts a streaming response; do not turn it into successful short EOF.
    pub(crate) fn replay<W:Write>(
        &self,mut fetch:impl FnMut(u64,u64)->FetchResult,mut stat:impl FnMut()->StatResult,
        pos:u64,len:u64,out:&mut W,
        decode:impl FnOnce(&mut dyn Read,&mut dyn Write)->Result<(u64,&'static str)>,
    )->Result<()>{
        ensure!(pos.checked_add(len).is_some_and(|end|end<=self.logical),"range beyond decoded plaintext");
        self.check_stat(&mut stat)?;
        let mut reader=StoreExactReader::new(&mut fetch,ProofMode::Replay(&self.pins),self.stat.size);
        let mut range=RangeOutput::new(out,pos,len)?;
        let (logical,codec)=decode(&mut reader,&mut range)?;
        reader.verify_end()?;
        ensure!(logical==self.logical&&logical==range.total&&codec==self.codec&&range.hash.finalize()==self.logical_hash&&range.selected==len,
            "transformed plaintext replay differs");
        range.flush()?;
        self.check_stat(stat)
    }
}

/// First decode into a private range or sink. Subsequent serving must verify
/// the retained wire pins (verify_wire) or use the pinned replay. The only
/// retained per-object data are small block hashes and metadata, not a file.
pub(crate) fn plan_decode<W:Write>(
    expected:&Stat,mut fetch:impl FnMut(u64,u64)->FetchResult,mut stat:impl FnMut()->StatResult,
    pos:u64,len:u64,out:&mut W,
    decode:impl FnOnce(&mut dyn Read,&mut dyn Write)->Result<(u64,&'static str)>,
)->Result<StoreDecodePlan>{
    ensure!(expected.file&&stat()?.as_ref()==Some(expected),"transformed storage object changed");
    let blocks=expected.size.div_ceil(BLOCK_BYTES);
    ensure!(blocks<=MAX_PIN_COUNT,"transformed object proof exceeds bounded metadata limit");
    let mut pins=Vec::new();pins.try_reserve_exact(blocks as usize)?;
    let mut reader=StoreExactReader::new(&mut fetch,ProofMode::Capture(&mut pins),expected.size);
    let mut range=RangeOutput::new(out,pos,len)?;
    let (logical,codec)=decode(&mut reader,&mut range)?;
    reader.verify_end()?;let wire_hash=reader.wire_hash.finalize();drop(reader);
    ensure!(logical==range.total,"decoded extent differs");range.flush()?;
    ensure!(stat()?.as_ref()==Some(expected),"transformed storage object changed");
    Ok(StoreDecodePlan{stat:expected.clone(),pins,logical,codec,logical_hash:range.hash.finalize(),wire_hash})
}

pub(crate) fn stream_decode_budget(stored:u64)->BoundedDecodeBudget{
    // No whole-file buffer exists here. Preserve old unbounded logical extent
    // behavior except representable arithmetic and bounded zstd working window.
    BoundedDecodeBudget{max_cipher_bytes:stored,max_decoded_bytes:u64::MAX-stored,
        max_intermediate_bytes:stored,max_peak_bytes:u64::MAX,max_zstd_window_log:27}
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::cell::RefCell;
    #[test]
    fn checked_store_replay_keeps_only_range_and_rejects_same_stat_wire_change(){
        let n=BLOCK_BYTES as usize+327;let bytes=RefCell::new((0..n).map(|x|(x%251) as u8).collect::<Vec<_>>());
        let stat=Stat{file:true,size:n as u64,modified:None};
        let fetch=|pos:u64,len:u64|Ok(bytes.borrow()[pos as usize..(pos+len) as usize].to_vec());
        let stamp=||Ok(Some(stat.clone()));
        let decode=|r:&mut dyn Read,w:&mut dyn Write|Ok((io::copy(r,w)?,"plain"));
        let mut range=Vec::new();
        let plan=plan_decode(&stat,fetch,stamp,29,459,&mut range,decode).unwrap();
        assert_eq!(range,bytes.borrow()[29..488]);assert_eq!(plan.logical_len(),n as u64);assert_eq!(plan.wire_digest(),blake3::hash(&bytes.borrow()));assert_eq!(plan.logical_digest(),blake3::hash(&bytes.borrow()));
        plan.verify_wire(fetch,stamp).unwrap();let mut out=Vec::new();
        plan.replay(fetch,stamp,29,459,&mut out,decode).unwrap();assert_eq!(out,range);
        // Same size and even absent mtime cannot hide changed actual bytes.
        bytes.borrow_mut()[BLOCK_BYTES as usize+1]^=1;
        assert!(plan.verify_wire(fetch,stamp).is_err());
        assert!(plan.replay(fetch,stamp,29,459,&mut io::sink(),decode).is_err());
        let short=|_:u64,len:u64|Ok(vec![0;(len-1) as usize]);
        assert!(plan_decode(&stat,short,stamp,0,0,&mut io::sink(),decode).is_err());
    }
}
