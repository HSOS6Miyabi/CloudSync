//! Push encoder -> bounded pull body. Private protocol: a final chunk is
//! emitted only after the producer returned success and its exact B3/extent
//! were checked. Partial body or an unknown transport result cannot publish.
//! The reader steps the producer, so there is no thread: an encoder that reads
//! local files runs only while the body is read, one chunk ahead at most.
use std::io::{self,Read,Write};
use cloudsync_transfer_io::{Pull,Push};
const CHUNK:usize=256*1024;
enum Message{Data(Vec<u8>),Final(Vec<u8>),Failed(io::Error)}
struct Producer<'a>{out:&'a Push<Message>,pending:Vec<u8>,total:u64,expected:u64,hash:blake3::Hasher,failed:bool}
impl Producer<'_>{
 fn finish(mut self,digest:blake3::Hash)->io::Result<()>{
  if self.failed||self.total!=self.expected||self.hash.finalize()!=digest{return Err(invalid("producer extent/digest differs"))}
  let tail=std::mem::take(&mut self.pending);self.out.send(Message::Final(tail));Ok(())
 }
}
fn invalid(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
impl Write for Producer<'_>{
 fn write(&mut self,b:&[u8])->io::Result<usize>{
  if self.failed{return Err(invalid("producer already failed"))} if b.is_empty(){return Ok(0)}
  if self.total.checked_add(b.len() as u64).is_none_or(|n|n>self.expected){self.failed=true;return Err(invalid("producer exceeds planned length"))}
  if self.pending.len()==CHUNK{
   let full=std::mem::replace(&mut self.pending,Vec::with_capacity(CHUNK));
   self.out.send(Message::Data(full));
  }
  let n=(CHUNK-self.pending.len()).min(b.len());self.pending.extend_from_slice(&b[..n]);self.hash.update(&b[..n]);self.total+=n as u64;Ok(n)
 }
 // An encoder may flush midstream including at exact planned length: retain
 // the pending tail. Only finish after its full closure is authoritative.
 fn flush(&mut self)->io::Result<()>{if self.failed{Err(invalid("producer already failed"))}else{Ok(())}}
}
pub struct Body{job:Pull<Message>,pending:io::Cursor<Vec<u8>>,total:u64,expected:u64,terminal:bool,failed:bool}
impl Read for Body{
 fn read(&mut self,b:&mut[u8])->io::Result<usize>{
  if b.is_empty(){return Ok(0)} if self.failed{return Err(invalid("body already failed"))}
  let result=(||{
   let n=self.pending.read(b)?;if n!=0{return Ok(n)}if self.terminal{return Ok(0)}
   let (chunk,last)=match self.job.next()?{Some(Message::Data(v))=>(v,false),Some(Message::Final(v))=>(v,true),Some(Message::Failed(e))=>return Err(e),None=>return Err(io::Error::new(io::ErrorKind::UnexpectedEof,"producer exited without proof"))};
   self.total=self.total.checked_add(chunk.len() as u64).ok_or_else(||invalid("body length overflow"))?;
   if self.total>self.expected||last!=(self.total==self.expected)||(!last&&chunk.is_empty()){return Err(invalid("invalid body terminal extent"))}
   self.terminal=last;self.pending=io::Cursor::new(chunk);self.pending.read(b)
  })();if result.is_err(){self.failed=true}result
 }
}
/// Callback must perform any required source identity/content fence before
/// returning success. It may wait for local files only, not for the network.
/// Once reading has started, read and drop the body on the same thread.
/// Dropping it early unwinds the callback at its current chunk.
pub fn start(expected:u64,digest:blake3::Hash,produce:impl FnOnce(&mut dyn Write)->anyhow::Result<()>+Send+'static)->io::Result<Body>{
 let job=Pull::new(move|out:&Push<Message>|{
  let mut writer=Producer{out,pending:Vec::with_capacity(CHUNK),total:0,expected,hash:blake3::Hasher::new(),failed:false};
  let result=produce(&mut writer).map_err(io::Error::other).and_then(|_|writer.finish(digest));
  if let Err(e)=result{out.send(Message::Failed(e));}
 });
 Ok(Body{job,pending:io::Cursor::new(Vec::new()),total:0,expected,terminal:false,failed:false})
}
#[cfg(test)]mod tests{
 use super::*;use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
 fn bytes(n:usize)->Vec<u8>{(0..n).map(|i|(i%251)as u8).collect()}
 #[test]fn exact_final_after_success_and_zero()->anyhow::Result<()>{
  let data=bytes(CHUNK*3);let expected=data.clone();let mut body=start(data.len()as u64,blake3::hash(&data),move|w|{w.write_all(&data)?;w.flush()?;Ok(())})?;
  let mut actual=Vec::new();body.read_to_end(&mut actual)?;assert_eq!(actual,expected);assert_eq!(body.read(&mut[0u8;1])?,0);
  let mut zero=start(0,blake3::hash(b""),|_|Ok(()))?;assert_eq!(zero.read(&mut[0;1])?,0);Ok(())
 }
 #[test]fn content_length_only_consumer_never_gets_failed_tail()->anyhow::Result<()>{
  let data=bytes(CHUNK*3);let mut body=start(data.len()as u64,blake3::hash(&data),move|w|{w.write_all(&data)?;w.flush()?;anyhow::bail!("late source proof failed")})?;
  let mut actual=Vec::new();assert!(body.read_to_end(&mut actual).is_err());assert_eq!(actual.len(),CHUNK*2);assert!(body.read(&mut[0;1]).is_err());
  for (len,wire) in [(4,b"bad!".as_slice()),(5,b"short".get(..4).unwrap()),(4,b"excess".as_slice())]{
   let mut body=start(len,blake3::hash(b"good"),move|w|{w.write_all(wire)?;Ok(())})?;let mut out=[0;6];assert!(body.read(&mut out).is_err());
  }Ok(())
 }
 #[test]fn backpressure_and_cancel_no_full_buffer()->anyhow::Result<()>{
  struct Ended(Arc<AtomicUsize>);impl Drop for Ended{fn drop(&mut self){self.0.fetch_add(1,Ordering::SeqCst);}}
  let count=Arc::new(AtomicUsize::new(0));let p=count.clone();let ended=Arc::new(AtomicUsize::new(0));let guard=Ended(ended.clone());
  let mut body=start((CHUNK*100)as u64,blake3::hash(b"not used"),move|w|{let _guard=guard;let block=vec![0u8;CHUNK];for _ in 0..100{w.write_all(&block)?;p.fetch_add(1,Ordering::SeqCst);}Ok(())})?;
  assert_eq!(count.load(Ordering::SeqCst),0);
  // One chunk handed over, one pending: nothing runs further ahead.
  for read in 1..4{body.read_exact(&mut vec![0u8;CHUNK])?;assert_eq!(count.load(Ordering::SeqCst),read);}
  assert_eq!(ended.load(Ordering::SeqCst),0);drop(body);assert_eq!((count.load(Ordering::SeqCst),ended.load(Ordering::SeqCst)),(3,1));Ok(())
 }
 #[test]fn large_real_non_sparse_file_no_intermediate()->anyhow::Result<()>{
  let dir=tempfile::tempdir()?;let p=dir.path().join("source.bin");let mut input=std::fs::File::create(&p)?;let block=bytes(CHUNK);let mut h=blake3::Hasher::new();let repeat=512*1024*1024/CHUNK;
  for _ in 0..repeat{input.write_all(&block)?;h.update(&block);}input.sync_all()?;drop(input);let digest=h.finalize();let n=std::fs::metadata(&p)?.len();let source=p.clone();
  let mut body=start(n,digest,move|w|{let mut file=std::fs::File::open(source)?;assert_eq!(io::copy(&mut file,w)?,n);Ok(())})?;let mut h=blake3::Hasher::new();let mut consumed=0;let mut b=vec![0;CHUNK];loop{let z=body.read(&mut b)?;if z==0{break}h.update(&b[..z]);consumed+=z as u64;}
  assert_eq!(consumed,n);assert_eq!(h.finalize(),digest);assert_eq!(dir.path().read_dir()?.count(),1);println!("real_bytes={n} no_extra_files=1 max_buffer={} digest={digest}",2*CHUNK);Ok(())
 }
 #[test]fn measured_gzip_push_replay_512m_and_late_mutation()->anyhow::Result<()>{
  struct CountHash{len:u64,h:blake3::Hasher}
  impl Write for CountHash{fn write(&mut self,b:&[u8])->io::Result<usize>{self.len+=b.len()as u64;self.h.update(b);Ok(b.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}
  fn encode(path:&std::path::Path,w:&mut dyn Write,expected:blake3::Hash,n:u64)->anyhow::Result<()>{
   let mut f=std::fs::File::open(path)?;let mut encoder=flate2::GzBuilder::new().mtime(0).write(w,flate2::Compression::fast());
   let mut h=blake3::Hasher::new();let mut b=vec![0;CHUNK];let mut seen=0u64;loop{let k=f.read(&mut b)?;if k==0{break}encoder.write_all(&b[..k])?;h.update(&b[..k]);seen+=k as u64;}
   encoder.finish()?;anyhow::ensure!(seen==n&&h.finalize()==expected,"actual logical replay differs");Ok(())
  }
  let dir=tempfile::tempdir()?;let p=dir.path().join("source.bin");let mut f=std::fs::File::create(&p)?;let mut logical=blake3::Hasher::new();let mut block=bytes(CHUNK);let n=512*1024*1024u64;
  // Non-sparse and compressible but block-specific content.
  for i in 0..n/CHUNK as u64{block[..8].copy_from_slice(&i.to_le_bytes());f.write_all(&block)?;logical.update(&block);}f.sync_all()?;drop(f);let expected=logical.finalize();
  let mut plan=CountHash{len:0,h:blake3::Hasher::new()};encode(&p,&mut plan,expected,n)?;let wire_len=plan.len;let wire_hash=plan.h.finalize();assert!(wire_len<n/10);assert_eq!(dir.path().read_dir()?.count(),1);
  let src=p.clone();let mut body=start(wire_len,wire_hash,move|w|encode(&src,w,expected,n))?;
  // This is a private final destination stage, not a source/wire shadow.
  let final_path=dir.path().join("encoded.gz");let mut final_file=std::fs::OpenOptions::new().create_new(true).write(true).open(&final_path)?;assert_eq!(io::copy(&mut body,&mut final_file)?,wire_len);final_file.sync_all()?;drop(final_file);
  let mut decoder=flate2::read::GzDecoder::new(std::fs::File::open(&final_path)?);let mut h=CountHash{len:0,h:blake3::Hasher::new()};assert_eq!(io::copy(&mut decoder,&mut h)?,n);assert_eq!(h.h.finalize(),expected);assert_eq!(dir.path().read_dir()?.count(),2);
  // Same-length mutation after plan; late proof prevents a complete body.
  use std::io::{Seek,SeekFrom};let mut f=std::fs::OpenOptions::new().write(true).open(&p)?;f.seek(SeekFrom::Start(n-7))?;f.write_all(b"mutated")?;f.sync_all()?;drop(f);
  let mut body=start(wire_len,wire_hash,move|w|encode(&p,w,expected,n))?;let mut sink=CountHash{len:0,h:blake3::Hasher::new()};assert!(io::copy(&mut body,&mut sink).is_err());assert!(sink.len<wire_len);assert_eq!(dir.path().read_dir()?.count(),2);
  println!("gzip_real_logical={n} measured_replay_wire={wire_len} exact_wire_b3={wire_hash} late_mutation_bytes_released={} files=2(one source+final)",sink.len);Ok(())
 }
}
