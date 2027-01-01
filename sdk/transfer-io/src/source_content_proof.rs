//! Shared logical content evidence for non-exclusive upload sources.
use super::{StableSource,SourceGenerationToken,UploadSourceError,Result};
use std::io::Read;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ContentDigest{pub bytes:u64,pub blake3:[u8;32]}
impl ContentDigest{
    pub fn new(bytes:u64,hash:blake3::Hash)->Self{Self{bytes,blake3:*hash.as_bytes()}}
}
/// Only a byte observer can produce this witness; a precomputed digest
/// cannot be re-labelled as transmitted bytes. Callers must feed the real
/// logical body, once per actual consumed byte, using the protocol adapter.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ActualConsumedContent(ContentDigest);
impl ActualConsumedContent { pub fn digest(&self)->ContentDigest{self.0} }
pub struct ContentProofObserver{expected:u64,bytes:u64,hash:blake3::Hasher,failed:bool}
impl ContentProofObserver{
    pub fn new(expected:u64)->Self{Self{expected,bytes:0,hash:blake3::Hasher::new(),failed:false}}
    pub fn observe(&mut self,bytes:&[u8])->Result<()>{
        let Some(n)=self.bytes.checked_add(bytes.len() as u64)else{self.failed=true;return Err(UploadSourceError::Changed)};
        if self.failed||n>self.expected{self.failed=true;return Err(UploadSourceError::Changed);}
        self.hash.update(bytes);self.bytes=n;Ok(())
    }
    /// Fixed-length protocols verify exact consumption here. EOF of a source
    /// read is a separate fact; the independent readback below checks it.
    pub fn finish(self)->Result<ActualConsumedContent>{
        if self.failed||self.bytes!=self.expected{return Err(UploadSourceError::Changed);}
        Ok(ActualConsumedContent(ContentDigest::new(self.bytes,self.hash.finalize())))
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ContentProofMode {
    /// Trusted real scan / preplanned logical digest, never a weak metadata key.
    ExpectedContentDigest(ContentDigest),
    /// No trusted expected digest: independently re-open same admitted source.
    NeedsIndependentReadback,
}
impl StableSource {
    /// Actual byte witness, never a declaration. No-body publications use
    /// verify_no_body_content instead, which cannot select the known shortcut.
    /// Invoke before finalize where possible; already visible publication
    /// must instead retain candidate and reconcile on failure.
    pub fn verify_consumed_content(&self,mode:ContentProofMode,witness:ActualConsumedContent)->Result<()>{
        let actual=witness.digest();
        if actual.bytes!=self.len(){return Err(UploadSourceError::Changed);}
        self.verify_unchanged()?;
        let expected=match mode{
            ContentProofMode::ExpectedContentDigest(expected)=>expected,
            ContentProofMode::NeedsIndependentReadback=>self.readback_content_digest()?,
        };
        if actual!=expected{return Err(UploadSourceError::Changed);}
        self.verify_unchanged()
    }
    /// Rapid-hit/all-chunks-present path: no actual source bytes were sent.
    /// A trusted expected hash cannot substitute for a current independent
    /// readback, even when every native metadata value remains unchanged.
    pub fn verify_no_body_content(&self,expected:ContentDigest)->Result<()>{
        if expected.bytes!=self.len(){return Err(UploadSourceError::Changed);}
        let actual=self.readback_content_digest()?;
        if actual!=expected{return Err(UploadSourceError::Changed);}
        self.verify_unchanged()
    }
    /// For compact per-file receipts: independently re-open the authorized
    /// path, compare full identity and original scope, then read actual bytes.
    /// Never treat a matching legacy key or token as a replacement for BLAKE3.
    pub fn verify_generation_content(&self,token:&SourceGenerationToken,expected:ContentDigest)->Result<()>{
        self.verify_generation_token(token)?;
        self.verify_no_body_content(expected)?;
        self.verify_generation_token(token)
    }
    /// Bounded second read, same source/identity/scope; explicit EOF is
    /// required. No temporary file, no exclusive/read-denying handle.
    fn readback_content_digest(&self)->Result<ContentDigest>{
        let reader=self.open_reader()?;
        let digest=bounded_digest(reader,self.len(),||self.verify_identity_only())?;
        self.verify_unchanged()?;
        Ok(digest)
    }
}
/// Bounded count+EOF digest, callback remains source-policy-aware.
pub(crate) fn bounded_digest(mut reader:impl Read,len:u64,mut fence:impl FnMut()->Result<()>)->Result<ContentDigest>{
    let mut buf=vec![0u8;1024*1024];
    let mut h=blake3::Hasher::new();
    let mut total=0u64;
    loop {
        let remaining=len-total;
        let limit=if remaining==0{1}else{remaining.min(buf.len() as u64) as usize};
        let n=match reader.read(&mut buf[..limit]){
            Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(e.into()),
            Ok(n)=>n,
        };
        if n==0{if total!=len{return Err(UploadSourceError::Changed);}break;}
        if remaining==0{return Err(UploadSourceError::Changed);}
        total+=n as u64;
        h.update(&buf[..n]);
        fence()?;
    }
    Ok(ContentDigest::new(total,h.finalize()))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn witness_count_and_reader_eof() {
        let mut witness=ContentProofObserver::new(3);
        witness.observe(b"ab").unwrap();witness.observe(b"c").unwrap();
        assert_eq!(witness.finish().unwrap().digest(),ContentDigest::new(3,blake3::hash(b"abc")));
        let empty=ContentProofObserver::new(0).finish().unwrap();
        assert_eq!(empty.digest(),ContentDigest::new(0,blake3::hash(b"")));
        let mut short=ContentProofObserver::new(3);
        short.observe(b"ab").unwrap();assert!(matches!(short.finish(),Err(UploadSourceError::Changed)));
        let mut excess=ContentProofObserver::new(2);
        excess.observe(b"ab").unwrap();assert!(matches!(excess.observe(b"c"),Err(UploadSourceError::Changed)));
        assert!(matches!(excess.finish(),Err(UploadSourceError::Changed)));
        let f=||Ok(());
        assert!(matches!(bounded_digest(Cursor::new(b"abc"),4,f),Err(UploadSourceError::Changed)));
        assert!(matches!(bounded_digest(Cursor::new(b"abc"),2,f),Err(UploadSourceError::Changed)));
        assert_eq!(bounded_digest(Cursor::new(b"abc"),3,f).unwrap(),ContentDigest::new(3,blake3::hash(b"abc")));
    }
    #[cfg(any(unix,windows))]
    #[test]
    fn actual_source_known_and_independent_and_no_body() {
        let d=tempfile::tempdir().unwrap();let path=d.path().join("source.bin");std::fs::write(&path,b"real").unwrap();
        let source=StableSource::open(&path).unwrap();
        let mut reader=source.open_reader().unwrap();let mut bytes=[0u8;4];reader.read_exact(&mut bytes).unwrap();
        let mut observer=ContentProofObserver::new(4);observer.observe(&bytes).unwrap();
        let actual=observer.finish().unwrap();let good=actual.digest();
        source.verify_consumed_content(ContentProofMode::ExpectedContentDigest(good),actual).unwrap();
        source.verify_consumed_content(ContentProofMode::NeedsIndependentReadback,actual).unwrap();
        source.verify_no_body_content(good).unwrap();
        let bad=ContentDigest::new(4,blake3::hash(b"fake"));
        assert!(matches!(source.verify_consumed_content(ContentProofMode::ExpectedContentDigest(bad),actual),Err(UploadSourceError::Changed)));
        assert!(matches!(source.verify_no_body_content(bad),Err(UploadSourceError::Changed)));
        assert_eq!(d.path().read_dir().unwrap().count(),1);
    }
    #[cfg(any(unix,windows))]
    #[test]
    fn generation_token_reopen_scope_and_replacement(){
        use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
        let dir=tempfile::tempdir().unwrap();let p=dir.path().join("source.bin");
        std::fs::write(&p,b"data").unwrap();let digest=ContentDigest::new(4,blake3::hash(b"data"));
        let first=StableSource::open(&p).unwrap();let token=first.generation_token().unwrap();drop(first);
        let renewed=StableSource::open(&p).unwrap();renewed.verify_generation_content(&token,digest).unwrap();drop(renewed);
        std::fs::rename(&p,dir.path().join("previous.bin")).unwrap();std::fs::write(&p,b"data").unwrap();
        let replacement=StableSource::open(&p).unwrap();
        assert!(matches!(replacement.verify_generation_content(&token,digest),Err(UploadSourceError::Changed)));drop(replacement);
        let alias=dir.path().join("alias.bin");std::fs::hard_link(&p,&alias).unwrap();
        let approved=Arc::new(AtomicBool::new(true));let gate=approved.clone();
        let first=StableSource::open_special(&p,super::super::SpecialKind::ApprovedHardlink,move|_,_,_|{
            if gate.load(Ordering::Acquire){Ok(())}else{Err(UploadSourceError::Changed)}
        }).unwrap();let token=first.generation_token().unwrap();drop(first);
        let renewed=StableSource::open_special(&p,super::super::SpecialKind::ApprovedHardlink,|_,_,_|Ok(())).unwrap();
        renewed.verify_generation_content(&token,digest).unwrap();
        approved.store(false,Ordering::Release);
        assert!(matches!(renewed.verify_generation_content(&token,digest),Err(UploadSourceError::Changed)));
        let alias_guard=StableSource::open_special(&alias,super::super::SpecialKind::ApprovedHardlink,|_,_,_|Ok(())).unwrap();
        assert!(matches!(alias_guard.verify_generation_content(&token,digest),Err(UploadSourceError::Changed)));
    }
    #[cfg(windows)]
    mod windows_live {
        use super::*;
        use std::{fs::{File,OpenOptions},io::{self,BufRead,BufReader,Read,Write,Seek,SeekFrom},os::windows::{fs::OpenOptionsExt,io::AsRawHandle},path::{Path,PathBuf},process::{Child,ChildStdout,Command,Stdio}};
        use windows_sys::Win32::{Foundation::CloseHandle,Storage::FileSystem::{LockFileEx,UnlockFileEx,LOCKFILE_EXCLUSIVE_LOCK,LOCKFILE_FAIL_IMMEDIATELY},System::{IO::OVERLAPPED,Memory::{CreateFileMappingW,MapViewOfFile,FlushViewOfFile,UnmapViewOfFile,PAGE_READWRITE,FILE_MAP_WRITE}}};
        const M:usize=1024*1024;const LEN:u64=64*M as u64;
        fn write_block(file:&mut File,offset:u64,len:usize,value:u8){
            file.seek(SeekFrom::Start(offset)).unwrap();let bytes=vec![value;M];
            for _ in 0..len/M {file.write_all(&bytes).unwrap();}file.sync_all().unwrap();
        }
        fn signal(s:&str){println!("{s}");io::stdout().flush().unwrap();}
        fn wait_parent()->bool{let mut byte=[0];io::stdin().read(&mut byte).unwrap()==1}
        #[test]
        fn fixture_hold_writer(){
            let Some(p)=std::env::var_os("CS_PROOF_FIXTURE_PATH")else{return};
            let p=PathBuf::from(p);let parent=p.parent().unwrap();
            assert_eq!(p.file_name().and_then(|x|x.to_str()),Some("source.bin"));
            assert!(parent.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("cloudsync-proof-fixture-")));
            assert_eq!(parent.parent().and_then(|x|std::fs::canonicalize(x).ok()),std::fs::canonicalize(std::env::temp_dir()).ok());
            let mut writer=OpenOptions::new().read(true).write(true).share_mode(7).open(&p).unwrap();
            match std::env::var("CS_PROOF_FIXTURE_MODE").unwrap().as_str(){
                "mapped"=>{
                    let mapping=unsafe{CreateFileMappingW(writer.as_raw_handle() as _,std::ptr::null(),PAGE_READWRITE,0,0,std::ptr::null())};assert!(!mapping.is_null());
                    let view=unsafe{MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,LEN as usize)};assert!(!view.Value.is_null());
                    unsafe{std::ptr::write_bytes(view.Value.cast::<u8>(),b'B',M);assert_ne!(FlushViewOfFile(view.Value,M),0);}
                    signal("PROOF-FIXTURE-READY");
                    if wait_parent(){unsafe{let offset=view.Value.cast::<u8>().add(32*M);std::ptr::write_bytes(offset,b'C',2*M);assert_ne!(FlushViewOfFile(offset.cast(),2*M),0);}
                        signal("PROOF-FIXTURE-CHANGED");let _=wait_parent();}
                    unsafe{assert_ne!(UnmapViewOfFile(view),0);assert_ne!(CloseHandle(mapping),0);}
                }
                "write"=>{
                    write_block(&mut writer,0,M,b'B');signal("PROOF-FIXTURE-READY");
                    if wait_parent(){write_block(&mut writer,(32*M) as u64,2*M,b'C');signal("PROOF-FIXTURE-CHANGED");let _=wait_parent();}
                }
                "range"=>{
                    let mut ov:OVERLAPPED=unsafe{std::mem::zeroed()};
                    assert_ne!(unsafe{LockFileEx(writer.as_raw_handle() as _,LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,0,4096,0,&mut ov)},0);
                    signal("PROOF-FIXTURE-READY");let _=wait_parent();
                    assert_ne!(unsafe{UnlockFileEx(writer.as_raw_handle() as _,0,4096,0,&mut ov)},0);
                }
                _=>panic!("unknown test mode")
            }
        }
        struct Holder{child:Child,reader:BufReader<ChildStdout>}
        impl Holder{
            fn open(path:&Path,mode:&str)->Self{
                let mut child=Command::new(std::env::current_exe().unwrap())
                    .args(["--exact","source::content_proof::tests::windows_live::fixture_hold_writer","--nocapture"])
                    .env("CS_PROOF_FIXTURE_PATH",path).env("CS_PROOF_FIXTURE_MODE",mode)
                    .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
                let reader=BufReader::new(child.stdout.take().unwrap());let mut h=Self{child,reader};h.expect("PROOF-FIXTURE-READY");h
            }
            fn expect(&mut self,event:&str){assert!(self.reader.by_ref().lines().any(|l|l.is_ok_and(|s|s.ends_with(event))));}
            fn change(&mut self){self.child.stdin.as_mut().unwrap().write_all(b"x").unwrap();self.expect("PROOF-FIXTURE-CHANGED");}
        }
        impl Drop for Holder{
            fn drop(&mut self){drop(self.child.stdin.take());let success=self.child.wait().is_ok_and(|s|s.success());if !std::thread::panicking(){assert!(success);}}
        }
        fn observe(source:&StableSource)->ActualConsumedContent{
            let mut reader=source.open_reader().unwrap();let mut observe=ContentProofObserver::new(source.len());let mut bytes=vec![0;M];
            loop{let n=reader.read(&mut bytes).unwrap();if n==0{break;}observe.observe(&bytes[..n]).unwrap();}
            observe.finish().unwrap()
        }
        #[test]
        fn repeated_real_mapped_and_write_generation_no_body_and_range(){
            for mode in ["mapped","write"]{
                let dir=tempfile::Builder::new().prefix("cloudsync-proof-fixture-").tempdir().unwrap();let path=dir.path().join("source.bin");
                let mut file=File::create(&path).unwrap();write_block(&mut file,0,LEN as usize,b'A');drop(file);
                let mut writer=Holder::open(&path,mode);
                let source=StableSource::open(&path).unwrap();let known=observe(&source);let expected=known.digest();let token=source.generation_token().unwrap();
                source.verify_consumed_content(ContentProofMode::ExpectedContentDigest(expected),known).unwrap();
                source.verify_consumed_content(ContentProofMode::NeedsIndependentReadback,known).unwrap();
                source.verify_no_body_content(expected).unwrap();
                let mut reader=source.open_reader().unwrap();let mut observer=ContentProofObserver::new(LEN);let mut bytes=vec![0;M];
                for _ in 0..33{reader.read_exact(&mut bytes).unwrap();observer.observe(&bytes).unwrap();}
                writer.change();
                for _ in 33..64{reader.read_exact(&mut bytes).unwrap();observer.observe(&bytes).unwrap();}
                assert_eq!(reader.read(&mut bytes).unwrap(),0);let mixed=observer.finish().unwrap();drop(reader);
                assert_ne!(mixed.digest(),expected);
                // No assumption that native metadata always changes OR always
                // coalesces. The same content guard must reject in both cases.
                let native=source.verify_unchanged();eprintln!("{mode} native fence={native:?}");
                assert!(matches!(source.verify_consumed_content(ContentProofMode::ExpectedContentDigest(expected),mixed),Err(UploadSourceError::Changed)));
                assert!(matches!(source.verify_consumed_content(ContentProofMode::NeedsIndependentReadback,mixed),Err(UploadSourceError::Changed)));
                assert!(matches!(source.verify_no_body_content(expected),Err(UploadSourceError::Changed)));
                drop(source);let same_path=StableSource::open(&path).unwrap();
                assert!(matches!(same_path.verify_generation_content(&token,expected),Err(UploadSourceError::Changed)));
                drop(same_path);drop(writer);
                let source=StableSource::open(&path).unwrap();let current=observe(&source);source.verify_no_body_content(current.digest()).unwrap();
                assert_ne!(current.digest(),mixed.digest());
                let range=Holder::open(&path,"range");
                assert!(matches!(source.verify_no_body_content(current.digest()),Err(UploadSourceError::Busy)));
                drop(range);
                assert_eq!(dir.path().read_dir().unwrap().count(),1);
            }
        }
    }
}