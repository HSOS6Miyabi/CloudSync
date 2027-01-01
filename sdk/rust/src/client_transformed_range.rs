//! WPS transformed random reads. A non-seekable compressed stream is decoded
//! from its beginning, but no stored, intermediate, decoded or plaintext cache
//! file is created. Retain only the requested <=4 MiB private window.
use super::*;
use crate::transform::{LogicalRangeSink, RcloneCrypt, SelfDescribingKind};
use std::io;

struct WireRangeDigest<R>{
    input:R,expected:u64,total:u64,hash:blake3::Hasher,sha:protocol_digest::Sha1,
    prefix:[u8;32],prefix_len:usize,read_error:bool,short_eof:bool,overflow:bool,
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct WireRangeReceipt{hash:blake3::Hash,sha1:String,kind:SelfDescribingKind}
impl<R:Read> WireRangeDigest<R>{
    fn new(input:R,expected:u64)->Self{Self{input,expected,total:0,hash:blake3::Hasher::new(),sha:protocol_digest::Sha1::new(),
        prefix:[0;32],prefix_len:0,read_error:false,short_eof:false,overflow:false}}
    fn finish(mut self)->Result<WireRangeReceipt>{
        ensure!(self.total==self.expected&&!self.overflow,"WPS transformed stored extent differs");
        let mut extra=[0u8;1];ensure!(self.read(&mut extra)?==0,"WPS transformed stored extent has trailing bytes");
        ensure!(!self.read_error&&!self.short_eof&&!self.overflow,"WPS transformed stored extent unavailable");
        Ok(WireRangeReceipt{hash:self.hash.finalize(),sha1:hex(&self.sha.finalize()),
            kind:crate::transform::probe_self_describing_header(&self.prefix[..self.prefix_len])})
    }
}
impl<R:Read> Read for WireRangeDigest<R>{
    fn read(&mut self,out:&mut[u8])->io::Result<usize>{
        if out.is_empty(){return Ok(0);}
        if self.read_error||self.overflow{return Err(io::Error::other("WPS transformed stored reader already failed"));}
        let cap=(self.expected-self.total).saturating_add(1).min(out.len() as u64) as usize;
        let n=match self.input.read(&mut out[..cap]){Ok(n)=>n,Err(e)=>{self.read_error=true;return Err(e)}};
        if n==0{if self.total!=self.expected{self.short_eof=true;}return Ok(0);}
        if n as u64>self.expected-self.total{self.overflow=true;return Err(io::Error::new(io::ErrorKind::InvalidData,"WPS transformed stored extent overflow"));}
        let keep=(self.prefix.len()-self.prefix_len).min(n);
        self.prefix[self.prefix_len..self.prefix_len+keep].copy_from_slice(&out[..keep]);self.prefix_len+=keep;
        self.hash.update(&out[..n]);self.sha.update(&out[..n]);self.total+=n as u64;
        Ok(n)
    }
}
fn wire_budget(stored:u64,expected_logical:Option<u64>)->BoundedDecodeBudget{
    BoundedDecodeBudget{max_cipher_bytes:stored,max_decoded_bytes:expected_logical.unwrap_or(u64::MAX-stored),
        max_intermediate_bytes:stored,max_peak_bytes:u64::MAX,max_zstd_window_log:27}
}
fn check_revision(file:&WpsFile,group:i64,id:i64)->Result<u64>{
    ensure!(file.groupid==group&&file.id==id&&!file.deleted&&file.ftype.eq_ignore_ascii_case("file")&&file.fver>0,
        "WPS transformed range has no exact current file revision");
    u64::try_from(file.fsize).context("WPS transformed range has invalid stored length")
}
fn terminal(e:anyhow::Error)->CompleteDownloadAttemptError{CompleteDownloadAttemptError::Terminal(e)}
fn decode_failure<R>(reader:&WireRangeDigest<R>,e:anyhow::Error)->CompleteDownloadAttemptError{
    if reader.read_error||reader.short_eof{CompleteDownloadAttemptError::Retry(e)}else{terminal(e)}
}
impl WpsClient{
    pub(super) fn read_transformed_range_verified(&self,group:i64,id:i64,path:Option<&str>,offset:u64,len:usize,
        expected_size:Option<u64>,legacy:&TransformV2,policy:Option<&TransformPolicyV2>)->Result<Vec<u8>>{
        ensure!(!self.seed_only_ephemeral,"saved-seed transformed range is not authorized");
        let end=offset.checked_add(len as u64).context("WPS transformed logical range overflow")?;
        ensure!(len<=4*1024*1024,"WPS transformed range exceeds bounded window");
        let version=self.metadata(id)?;
        let stored=check_revision(&version,group,id)?;
        // Historical API accepts either the stored or logical expected extent.
        // When it denotes the logical size, make it a hard output bound.
        let logical_limit=expected_size.filter(|n|*n!=stored);
        let budget=wire_budget(stored,logical_limit);
        let eff=TransformEffectiveV2{encrypt:legacy.config().encrypt,compress:legacy.config().compress};
        let key=if policy.is_none()&&eff.encrypt{Some(RcloneCrypt::new(&legacy.config().crypt_password,legacy.config().crypt_password2.as_deref())?)}else{None};
        let (private_window,receipt)=self.download_complete_with_consumer(group,id,None,None,|response,advertised,_|{
            if advertised.is_some_and(|n|n!=stored){return Err(terminal(anyhow!("WPS transformed response extent differs from revision")));}
            let mut wire=WireRangeDigest::new(response,stored);
            let mut window=Vec::new();window.try_reserve_exact(len).map_err(|e|terminal(e.into()))?;
            let mut sink=LogicalRangeSink::new(&mut window,offset,len as u64).map_err(terminal)?
                .with_max_total(logical_limit.unwrap_or(u64::MAX-stored));
            let decoded=match policy{
                Some(p)=>p.decode_auto_reader_bounded(path,None,&mut wire,stored,&mut sink,budget),
                None=>crate::transform::decode_self_describing_reader_bounded(&mut wire,stored,&mut sink,key.as_ref(),Some(eff),budget),
            };
            let (logical,codec)=decoded.map_err(|e|decode_failure(&wire,e))?;
            let logical_receipt=sink.finish(logical).map_err(terminal)?;drop(sink);
            ensure_range_receipt(logical,logical_receipt.selected,window.len(),end,len,expected_size,stored).map_err(terminal)?;
            let receipt=wire.finish().map_err(terminal)?;
            // Without an auto-policy, legacy unframed operations historically
            // require their selected transform; self-describing envelopes may
            // override that hint, but plain malformed/wrong codec must not pass.
            if policy.is_none()&&matches!(receipt.kind,SelfDescribingKind::Plain)&&codec!=eff.codec_tag(){
                return Err(terminal(anyhow!("WPS transformed legacy codec differs")));
            }
            Ok((window,receipt))
        })?;
        ensure!(self.metadata(id)?==version,"WPS transformed range revision changed");
        let has_sha=version.fsha.len()==40&&version.fsha.bytes().all(|b|b.is_ascii_hexdigit());
        if has_sha{
            ensure!(receipt.sha1.eq_ignore_ascii_case(&version.fsha),"WPS transformed range stored SHA-1 differs");
        }else{
            // A weak metadata tuple alone does not prove current wire bytes.
            // Independently stream the whole object into a digest-only sink;
            // no second decode, body buffer or file is needed.
            let replay=self.download_complete_with_consumer(group,id,None,None,|response,advertised,_|{
                if advertised.is_some_and(|n|n!=stored){return Err(terminal(anyhow!("WPS transformed replay extent differs")));}
                let mut wire=WireRangeDigest::new(response,stored);
                if let Err(e)=io::copy(&mut wire,&mut io::sink()){return Err(decode_failure(&wire,e.into()));}
                if wire.short_eof{return Err(CompleteDownloadAttemptError::Retry(anyhow!("WPS transformed replay ended early")));}
                wire.finish().map_err(terminal)
            })?;
            ensure!(replay.hash==receipt.hash&&replay.sha1==receipt.sha1&&self.metadata(id)?==version,"WPS transformed range wire revision changed");
        }
        Ok(private_window)
    }
}
fn ensure_range_receipt(logical:u64,selected:u64,actual:usize,end:u64,len:usize,expected:Option<u64>,stored:u64)->Result<()>{
    ensure!(expected.is_none_or(|n|n==logical||n==stored),"WPS transformed range expected extent differs");
    ensure!(end<=logical&&selected==len as u64&&actual==len,"WPS transformed logical range beyond verified extent");Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn transformed_wire_digest_rejects_short_and_trailing_and_keeps_only_header()->Result<()>{
        let full=vec![0x27;4096];let mut reader=WireRangeDigest::new(io::Cursor::new(&full),4096);
        io::copy(&mut reader,&mut io::sink())?;let r=reader.finish()?;assert_eq!(r.hash,blake3::hash(&full));
        let mut short=WireRangeDigest::new(io::Cursor::new(&full[..4095]),4096);io::copy(&mut short,&mut io::sink())?;
        assert!(short.short_eof&&short.finish().is_err());
        let mut extra=WireRangeDigest::new(io::Cursor::new(&full),4095);assert!(io::copy(&mut extra,&mut io::sink()).is_err());
        assert!(extra.finish().is_err());Ok(())
    }
}
