//! Private bounded logical range sink shared by transformed Store, WPS
//! hydration and VFS reads. All decoded bytes are counted/digested; only the
//! selected interval reaches the supplied sink. A receipt is an observation,
//! not proof of the source revision; callers must qualify wire/metadata first.
use anyhow::{ensure,Context,Result};
use std::io::{self,Write};
use protocol_digest::Digest;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct LogicalRangeReceipt {
    pub total:u64,
    pub selected:u64,
    pub digest:blake3::Hash,
    pub sha1:Option<[u8;20]>,
}

pub struct LogicalRangeSink<W>{
    output:W,start:u64,end:u64,total:u64,selected:u64,
    hash:blake3::Hasher,sha1:Option<protocol_digest::Sha1>,max_total:u64,failed:bool,
}
impl<W:Write> LogicalRangeSink<W>{
    pub fn new(output:W,start:u64,len:u64)->Result<Self>{
        Ok(Self{output,start,end:start.checked_add(len).context("invalid logical range")?,total:0,selected:0,
            hash:blake3::Hasher::new(),sha1:None,max_total:u64::MAX,failed:false})
    }
    pub fn with_max_total(mut self,limit:u64)->Self{if self.total>limit{self.failed=true;}self.max_total=limit;self}
    pub fn with_sha1(mut self)->Self{if self.total!=0{self.failed=true;}else{self.sha1=Some(protocol_digest::Sha1::new());}self}
    pub fn receipt(&self)->Result<LogicalRangeReceipt>{
        ensure!(!self.failed,"logical output already failed");
        Ok(LogicalRangeReceipt{total:self.total,selected:self.selected,digest:self.hash.finalize(),sha1:self.sha1.as_ref().map(|sha|{let mut bytes=[0u8;20];bytes.copy_from_slice(&sha.clone().finalize());bytes})})
    }
    /// Caller must first finish the entire authenticated decoder. An exact
    /// receipt alone cannot confer authority to publish a range.
    pub fn finish(&mut self,decoded_total:u64)->Result<LogicalRangeReceipt>{
        self.flush()?;
        let r=self.receipt()?;ensure!(r.total==decoded_total,"decoded extent differs");Ok(r)
    }
    pub fn verify_exact(&mut self,expected_len:u64,expected_digest:blake3::Hash)->Result<LogicalRangeReceipt>{
        let r=self.finish(expected_len)?;
        ensure!(r.digest==expected_digest&&r.selected==self.end-self.start,"logical range or digest differs");Ok(r)
    }
}
impl<W:Write> Write for LogicalRangeSink<W>{
    fn write(&mut self,data:&[u8])->io::Result<usize>{
        let Some(end)=self.total.checked_add(data.len() as u64).filter(|n|!self.failed&&*n<=self.max_total)else{
            self.failed=true;return Err(io::Error::other("logical extent exceeded or output already failed"))};
        let lo=self.total.max(self.start);let hi=end.min(self.end);
        if lo<hi{
            if let Err(error)=self.output.write_all(&data[(lo-self.total) as usize..(hi-self.total) as usize]){
                self.failed=true;return Err(error);}
            self.selected+=hi-lo;
        }
        self.hash.update(data);if let Some(sha)=&mut self.sha1{sha.update(data);}self.total=end;Ok(data.len())
    }
    fn flush(&mut self)->io::Result<()>{
        if self.failed{return Err(io::Error::other("logical output already failed"));}
        if let Err(e)=self.output.flush(){self.failed=true;return Err(e);}Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_logical_window_and_full_digest_without_full_buffer()->Result<()>{
        let mut out=Vec::new();let mut digest=blake3::Hasher::new();
        let mut sink=LogicalRangeSink::new(&mut out,4*1024*1024-7,23)?.with_max_total(8*1024*1024);
        let block=vec![0x5a;1024*1024];
        for _ in 0..8{sink.write_all(&block)?;digest.update(&block);}
        let receipt=sink.verify_exact(8*1024*1024,digest.finalize())?;
        assert_eq!(receipt.selected,23);drop(sink);
        assert_eq!(out,vec![0x5a;23]);Ok(())
    }
    #[test]
    fn digest_only_zero_range_retains_no_logical_bytes()->Result<()>{
        let mut out=Vec::new();let mut sink=LogicalRangeSink::new(&mut out,0,0)?.with_sha1();
        sink.write_all(b"observed bytes")?;let receipt=sink.finish(14)?;drop(sink);
        let expected=protocol_digest::Sha1::digest(b"observed bytes");
        assert_eq!(receipt.sha1.unwrap().as_slice(),expected.as_slice());
        assert_eq!(receipt.digest,blake3::hash(b"observed bytes"));assert_eq!(receipt.selected,0);assert!(out.is_empty());Ok(())
    }
    #[test]
    fn bound_and_writer_failure_are_sticky()->Result<()>{
        let mut out=Vec::new();let mut sink=LogicalRangeSink::new(&mut out,1,2)?.with_max_total(4);
        sink.write_all(b"abcd")?;assert!(sink.write_all(b"e").is_err());assert!(sink.receipt().is_err());assert!(sink.finish(4).is_err());
        struct Reject;
        impl Write for Reject{fn write(&mut self,_:&[u8])->io::Result<usize>{Err(io::Error::other("fixture write failed"))}fn flush(&mut self)->io::Result<()>{Ok(())}}
        let mut sink=LogicalRangeSink::new(Reject,1,2)?;
        assert!(sink.write_all(b"abcd").is_err());assert!(sink.receipt().is_err());assert!(sink.flush().is_err());Ok(())
    }
}
