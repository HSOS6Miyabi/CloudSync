//! Shared exact-length streamed body. No extra payload file, buffer copy,
//! retries of whole responses or commit authority. The consumer retains its
//! checksum, version proof, unpublished stage and disposal obligations.
use anyhow::{ensure,Context,Result};
use std::io::{self,Read};

/// Existing fixed, non-secret diagnostic strings. Reader errors can contain
/// bearer/signed URLs; do not retain their details in process output.
#[derive(Clone,Copy)]
#[doc(hidden)]
pub struct ExactBodyMessages{
    pub interrupted:&'static str,
    pub oversize:&'static str,
    pub short:&'static str,
}
/// Both legacy adapters require EOF and reject an entire offending chunk
/// before consumption. The const parameters preserve their existing I/O:
/// BOUNDED_PROBE limits read to remaining + one; otherwise a full buffer.
/// RETRY_INTERRUPTED permits only the pre-existing Interrupted read retry.
/// Monomorphized at each caller; no runtime provider branch or heap buffer.
#[inline]
#[doc(hidden)]
pub fn exact_body_chunks<const BOUNDED_PROBE:bool,const RETRY_INTERRUPTED:bool>(
    mut source:impl Read,size:u64,messages:ExactBodyMessages,
    mut consume:impl FnMut(&[u8])->Result<()>,
)->Result<()>{
    let mut left=size;
    let mut buf=[0u8;64*1024];
    loop{
        let limit=if BOUNDED_PROBE{left.saturating_add(1).min(buf.len() as u64) as usize}else{buf.len()};
        let n=match source.read(&mut buf[..limit]){
            Ok(n)=>n,
            Err(e) if RETRY_INTERRUPTED&&e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(_)=>anyhow::bail!(messages.interrupted),
        };
        if n==0{ensure!(left==0,messages.short);return Ok(())}
        left=left.checked_sub(n as u64).context(messages.oversize)?;
        consume(&buf[..n])?;
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    const M:ExactBodyMessages=ExactBodyMessages{interrupted:"body read failed",oversize:"body exceeds size",short:"short body"};
    struct Script<'a>{bytes:&'a[u8],interrupt:bool,sizes:&'a mut Vec<usize>}
    impl Read for Script<'_>{
        fn read(&mut self,out:&mut[u8])->io::Result<usize>{
            self.sizes.push(out.len());
            if std::mem::take(&mut self.interrupt){return Err(io::Error::new(io::ErrorKind::Interrupted,"synthetic signed-url secret"))}
            self.bytes.read(out)
        }
    }
    #[test]
    fn exact_body_preserves_legacy_read_lengths_and_eof(){
        let mut bounded=vec![];let mut full=vec![];let mut a=vec![];let mut b=vec![];
        exact_body_chunks::<true,false>(Script{bytes:b"abc",interrupt:false,sizes:&mut bounded},3,M,|v|{a.extend_from_slice(v);Ok(())}).unwrap();
        exact_body_chunks::<false,true>(Script{bytes:b"abc",interrupt:false,sizes:&mut full},3,M,|v|{b.extend_from_slice(v);Ok(())}).unwrap();
        assert_eq!(a,b"abc");assert_eq!(a,b);assert_eq!(bounded,[4,1]);assert_eq!(full,[65536,65536]);
    }
    #[test]
    fn eof_short_excess_and_writer_failure_do_not_pass(){
        for bytes in [&b""[..],&b"ab"[..],&b"abcd"[..]]{
            let mut bounded=vec![];let mut full=vec![];
            assert!(exact_body_chunks::<true,false>(bytes,3,M,|v|{bounded.extend_from_slice(v);Ok(())}).is_err());
            assert!(exact_body_chunks::<false,true>(bytes,3,M,|v|{full.extend_from_slice(v);Ok(())}).is_err());
            assert_eq!(bounded,full);if bytes.len()>3{assert!(bounded.is_empty())}
        }
        let result=exact_body_chunks::<true,false>(&b"abc"[..],3,M,|_|anyhow::bail!("consumer failure"));
        assert_eq!(result.unwrap_err().to_string(),"consumer failure");
        assert!(exact_body_chunks::<true,false>(&b""[..],0,M,|_|panic!("no data")).is_ok());
        assert!(exact_body_chunks::<false,true>(&b"x"[..],0,M,|_|panic!("excess not consumed")).is_err());
    }
    #[test]
    fn interrupted_policy_and_reader_error_redaction_are_preserved(){
        let mut trace=vec![];let mut consumed=vec![];
        let interrupted=exact_body_chunks::<true,false>(Script{bytes:b"abc",interrupt:true,sizes:&mut trace},3,M,|_|panic!("failed read not delivered")).unwrap_err();
        assert_eq!(interrupted.to_string(),M.interrupted);assert_eq!(trace,[4]);trace.clear();
        exact_body_chunks::<false,true>(Script{bytes:b"abc",interrupt:true,sizes:&mut trace},3,M,|v|{consumed.extend_from_slice(v);Ok(())}).unwrap();
        assert_eq!(consumed,b"abc");assert_eq!(trace,[65536,65536,65536]);
    }
}
