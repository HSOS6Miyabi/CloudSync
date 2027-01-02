//! Streaming ordinary file staging and verified publication candidate.
//! No real provider or coordinator is wired. The transfer layer never publishes
//! a partially-read object or overwrites a local destination.
use std::{fs::{self,File,OpenOptions},io::{self,Read,Seek,Write},path::{Path,PathBuf},sync::atomic::{AtomicU64,Ordering}};
use anyhow::{bail,ensure,Context,Result};
use crate::upload_source::StableUploadSource;
#[derive(Debug,Clone,PartialEq,Eq,Hash)]
pub struct Identity{pub size:u64,pub digest:String}
fn ordinary(p:&Path)->Result<()>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_file()&&!m.file_type().is_symlink(),"not an ordinary local file");
    #[cfg(windows)] {use std::os::windows::fs::MetadataExt; ensure!(m.file_attributes()&0x400==0,"reparse file requires provider-specific hydration");}
    Ok(())
}
pub struct Stage{path:PathBuf,id:Identity,source:Option<StableUploadSource>}
impl Stage{
    pub fn identity(&self)->&Identity{&self.id}
    /// A local-source stage keeps its original identity admitted through the
    /// publication boundary. Received provider bytes have no local user source.
    #[doc(hidden)] pub fn verify_source(&self)->Result<()>{
        if let Some(source)=&self.source{source.verify_unchanged()?;}
        Ok(())
    }
    /// Writes only to an unpublished candidate sink; caller must not expose it before Ok.
    pub fn read_verified(&self,writer:&mut impl Write)->Result<()>{
        self.verify_source()?;
        ordinary(&self.path)?;
        let mut reader=cloudsync_transfer_io::file::input(&File::open(&self.path)?)?;
        let actual=copy_checked(&mut reader,writer,self.id.size)?;
        ensure!(actual==self.id,"stage changed"); self.verify_source()
    }
}
impl Drop for Stage{fn drop(&mut self){let _=fs::remove_file(&self.path);}}
static NEXT:AtomicU64=AtomicU64::new(1);
pub struct StagingArea{root:PathBuf}
impl StagingArea{
    // Only an independent owned directory, not a sync root or provider namespace.
    pub fn create(root:&Path)->Result<Self>{
        fs::create_dir(root)?;
        let md=fs::symlink_metadata(root)?;
        ensure!(md.is_dir()&&!md.file_type().is_symlink(),"stage root is not ordinary");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt; ensure!(md.file_attributes()&0x400==0,"reparse stage root");}
        Ok(Self{root:root.canonicalize()?})
    }
    fn stage_file(&self)->Result<(PathBuf,File)>{
        let this=self.root.join(format!("stage-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
        let file=OpenOptions::new().write(true).read(true).create_new(true).open(&this)?;
        Ok((this,file))
    }
    pub fn snapshot(&self,source:&Path,limit:u64)->Result<Stage>{
        // This local candidate is the sole future destination inode, never a
        // second source snapshot followed by another destination copy. The
        // shared guard admits compatible shared reads and denies no sharing.
        let source=StableUploadSource::open(source)?;
        ensure!(source.len()<=limit,"source exceeds transfer budget");
        let src=source.open_reader()?;
        let (path,out)=self.stage_file()?;
        let result=(||{
            let identity=copy_checked(&mut cloudsync_transfer_io::file::input(&src)?,&mut cloudsync_transfer_io::file::Writer::new(&out,0)?,limit)?;
            ensure!(identity.size==source.len(),"source changed during stage");
            out.sync_all()?;
            // The actual streamed BLAKE3 is compared to the planned identity
            // by callers. Native identity/ChangeTime checks avoid hashing the
            // same source a second time just to prove this read.
            source.verify_unchanged()?;
            Ok(identity)
        })();
        drop(out);drop(src);
        match result {Ok(id)=>Ok(Stage{path,id,source:Some(source)}),Err(err)=>{let _=fs::remove_file(&path);Err(err)}}
    }
    pub fn receive(&self,input:&mut impl Read,expected:&Identity,limit:u64)->Result<Stage>{
        ensure!(expected.size<=limit&&valid_digest(&expected.digest),"invalid committed object identity");
        let (path,out)=self.stage_file()?;
        let result=(||{
            let actual=copy_checked(input,&mut cloudsync_transfer_io::file::Writer::new(&out,0)?,expected.size)?;
            ensure!(&actual==expected,"committed object integrity mismatch");
            out.sync_all()?; Ok(actual)
        })();
        drop(out);
        match result{Ok(id)=>Ok(Stage{path,id,source:None}),Err(err)=>{let _=fs::remove_file(&path);Err(err)}}
    }
    // Destination must be an exact independently authorized ordinary local
    // directory, established by the caller's root/scope guard. Preserve any
    // existing version rather than replacing it. No weak cross-volume fallback.
    pub fn publish_new(&self,stage:Stage,dest:&Path)->Result<()>{
        ensure!(stage.path.parent()==Some(self.root.as_path()),"foreign stage");
        let parent=dest.parent().context("destination parent")?;
        let md=fs::symlink_metadata(parent)?;
        ensure!(md.is_dir()&&!md.file_type().is_symlink(),"untrusted destination parent");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt; ensure!(md.file_attributes()&0x400==0,"reparse destination parent");}
        stage.read_verified(&mut io::sink())?;
        stage.verify_source()?;
        fs::hard_link(&stage.path,dest)?;
        Ok(())
    }
}
pub fn valid_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
pub fn copy_checked(input:&mut impl Read,output:&mut impl Write,limit:u64)->Result<Identity>{
    let mut buf=[0u8;64*1024]; let mut h=blake3::Hasher::new();let mut total=0u64;
    loop{let n=input.read(&mut buf)?;if n==0{break}
      total=total.checked_add(n as u64).context("transfer size overflow")?;
      if total>limit{bail!("transfer exceeds committed size or budget")}
      h.update(&buf[..n]);output.write_all(&buf[..n])?;
    }
    Ok(Identity{size:total,digest:h.finalize().to_hex().to_string()})
}
/// Copy one exact extent, never writing a byte beyond the admitted size.
/// This does NOT prove content. Used only in the combined held-candidate
/// readback path below; it must not replace copy_checked on streaming or
/// remote publications that need actual consumed-byte evidence.
fn copy_exact_extent(input:&mut impl Read,output:&mut impl Write,expected:u64)->Result<()>{
    let mut buf=[0u8;64*1024];
    let mut remaining=expected;
    while remaining>0{
        let n=remaining.min(buf.len() as u64) as usize;
        input.read_exact(&mut buf[..n]).context("held source shorter than admitted extent")?;
        output.write_all(&buf[..n])?;
        remaining-=n as u64;
    }
    let mut extra=[0u8;1];
    let n=loop{
        match input.read(&mut extra){
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            result=>break result?,
        }
    };
    ensure!(n==0,"held source exceeds admitted extent");
    Ok(())
}

/// The caller already authorized two distinct held ordinary file handles:
/// an observed source with a trusted BLAKE3 identity and a newly created,
/// unpublished sole destination inode. Read the source once for this copy,
/// enforce exact extent and EOF, flush the candidate, then hash only the
/// actual independent candidate readback. The returned Identity is from that
/// readback, not a claim about precomputed or assumed consumed bytes.
///
/// This helper grants no namespace/ACL/move authority and opens no new file
/// or staging path. The caller retains its source/owner generation checks,
/// later publication and independent post-publication verification. On any
/// error the unpublished candidate may contain partial or unexpected bytes;
/// only the owner may clean it by its exact held identity.
pub fn copy_to_verified_held_candidate(source:&mut File,candidate:&mut File,expected:&Identity)->Result<Identity>{
    ensure!(valid_digest(&expected.digest),"invalid held candidate expected digest");
    let before=source.metadata()?;
    let modified=before.modified()?;
    let empty=candidate.metadata()?;
    ensure!(before.is_file()&&before.len()==expected.size&&empty.is_file()&&empty.len()==0,
        "held source extent or empty candidate changed");
    source.rewind()?;
    candidate.rewind()?;
    copy_exact_extent(source,candidate,expected.size)?;
    candidate.sync_all()?;

    ensure!(candidate.metadata()?.len()==expected.size,"held candidate extent changed");
    candidate.rewind()?;
    let actual=copy_checked(candidate,&mut io::sink(),expected.size)?;
    ensure!(&actual==expected&&candidate.metadata()?.len()==expected.size,
        "held candidate independent readback differs");
    let after=source.metadata()?;
    ensure!(after.is_file()&&after.len()==expected.size&&after.modified()?==modified,
        "held source metadata changed before candidate publication");
    Ok(actual)
}
#[cfg(test)] mod tests{
use super::*;
use std::io::Cursor;
fn fixture()->tempfile::TempDir{tempfile::tempdir().unwrap()}
#[test]fn exact_extent_copy_checks_short_and_long_without_overflow(){
    let mut out=Vec::new();
    assert!(copy_exact_extent(&mut Cursor::new(b"ab"),&mut out,3).is_err());
    assert!(out.len()<=3);
    out.clear();
    assert!(copy_exact_extent(&mut Cursor::new(b"abcd"),&mut out,3).is_err());
    assert_eq!(out,b"abc");
    out.clear();
    copy_exact_extent(&mut Cursor::new(b"abc"),&mut out,3).unwrap();
    assert_eq!(out,b"abc");
    out.clear();
    copy_exact_extent(&mut Cursor::new(b""),&mut out,0).unwrap();
    assert!(out.is_empty());
    assert!(copy_exact_extent(&mut Cursor::new(b"x"),&mut out,0).is_err());
    assert!(out.is_empty());
}
#[test]fn verified_held_candidate_retains_readback_identity_and_rejects_same_size_change(){
    let root=fixture();
    let source_path=root.path().join("held-source");
    let known=(0..(3*64*1024+19)).map(|i|((i*39+7)%251) as u8).collect::<Vec<_>>();
    fs::write(&source_path,&known).unwrap();
    let expected=Identity{size:known.len() as u64,digest:blake3::hash(&known).to_hex().to_string()};
    let mut source=File::open(&source_path).unwrap();
    let stage_path=root.path().join("owned-final-stage");
    let mut candidate=OpenOptions::new().read(true).write(true).create_new(true).open(&stage_path).unwrap();
    assert_eq!(copy_to_verified_held_candidate(&mut source,&mut candidate,&expected).unwrap(),expected);
    assert_eq!(fs::read(&stage_path).unwrap(),known);
    assert!(copy_to_verified_held_candidate(&mut source,&mut candidate,&expected).is_err(),"nonempty candidate reused");
    assert_eq!(fs::read(&stage_path).unwrap(),known);
    drop(candidate);drop(source);

    // Same-size change after the initially observed source identity: the
    // destination readback must reject this, even though extent is exact.
    let mut changed=known;
    changed[123]^=1;
    fs::write(&source_path,&changed).unwrap();
    let mut source=File::open(&source_path).unwrap();
    let rejected=root.path().join("unpublished-rejected-stage");
    let mut candidate=OpenOptions::new().read(true).write(true).create_new(true).open(&rejected).unwrap();
    let error=copy_to_verified_held_candidate(&mut source,&mut candidate,&expected).unwrap_err();
    assert!(error.to_string().contains("independent readback differs"));
    assert_eq!(fs::read(&rejected).unwrap(),changed);
    assert!(!root.path().join("published").exists());
}
#[test]fn verified_held_candidate_handles_empty_and_extent_mismatch(){
    let root=fixture();
    for (name,bytes,size) in [("empty",b"".as_slice(),0u64),("short",b"a".as_slice(),2),("long",b"ab".as_slice(),1)]{
        let src=root.path().join(format!("{name}-source"));
        let dest=root.path().join(format!("{name}-candidate"));
        fs::write(&src,bytes).unwrap();
        let mut source=File::open(&src).unwrap();
        let mut candidate=OpenOptions::new().read(true).write(true).create_new(true).open(&dest).unwrap();
        let expected=Identity{size,digest:blake3::hash(bytes).to_hex().to_string()};
        if name=="empty"{
            assert_eq!(copy_to_verified_held_candidate(&mut source,&mut candidate,&expected).unwrap(),expected);
        }else{
            assert!(copy_to_verified_held_candidate(&mut source,&mut candidate,&expected).is_err());
            assert_eq!(candidate.metadata().unwrap().len(),0);
        }
    }
}
#[test]fn real_large_snapshot_and_publish_no_overwrite(){
 let root=fixture();let src=root.path().join("original");let area=StagingArea::create(&root.path().join("stage")).unwrap();
 let bytes=(0..(8*1024*1024+43)).map(|i|((i*31+9)%253) as u8).collect::<Vec<_>>();
 fs::write(&src,&bytes).unwrap();
 let staged=area.snapshot(&src,16*1024*1024).unwrap();
 assert_eq!(staged.identity().size,bytes.len() as u64);
 let dest=root.path().join("result");area.publish_new(staged,&dest).unwrap();
 fs::write(&src,b"modify later").unwrap();assert_eq!(fs::read(&dest).unwrap(),bytes);
 let conflict=area.snapshot(&src,16*1024*1024).unwrap(); assert!(area.publish_new(conflict,&dest).is_err());
 assert_eq!(fs::read(&dest).unwrap(),bytes);
 assert_eq!(fs::read_dir(root.path().join("stage")).unwrap().count(),0);
}
#[cfg(windows)]
#[test]fn source_changed_after_stage_is_not_published(){
 let root=fixture();let src=root.path().join("original");let area=StagingArea::create(&root.path().join("stage")).unwrap();
 fs::write(&src,b"original").unwrap();
 let staged=area.snapshot(&src,1024).unwrap();
 // Non-interfering source handle must permit the external-style edit.
 fs::write(&src,b"modified").unwrap();
 let dest=root.path().join("result");assert!(area.publish_new(staged,&dest).is_err());
 assert!(!dest.exists());assert_eq!(fs::read(&src).unwrap(),b"modified");
 assert_eq!(fs::read_dir(root.path().join("stage")).unwrap().count(),0);
}
#[test]fn reject_truncated_corrupt_or_oversized_before_local_publication(){
 let root=fixture();let area=StagingArea::create(&root.path().join("stage")).unwrap();
 let input=b"exact committed revision";let expected=copy_checked(&mut Cursor::new(input),&mut io::sink(),1024).unwrap();
 for bad in [b"short".as_slice(), b"exact committed revisioX".as_slice(), b"exact committed revision + extra".as_slice()]{
    assert!(area.receive(&mut Cursor::new(bad),&expected,1024).is_err());
    assert_eq!(fs::read_dir(root.path().join("stage")).unwrap().count(),0);
 }
 let staged=area.receive(&mut Cursor::new(input),&expected,1024).unwrap();
 let dest=root.path().join("out");area.publish_new(staged,&dest).unwrap();assert_eq!(fs::read(&dest).unwrap(),input);
}
#[test]fn committed_reader_budget_zero_and_interrupt(){
 let root=fixture();let area=StagingArea::create(&root.path().join("stage")).unwrap();
 let empty=copy_checked(&mut Cursor::new(b""),&mut io::sink(),0).unwrap();
 assert!(area.receive(&mut Cursor::new(b"x"),&empty,0).is_err());
 let staged=area.receive(&mut Cursor::new(b""),&empty,0).unwrap();let dest=root.path().join("empty");
 area.publish_new(staged,&dest).unwrap();assert_eq!(fs::metadata(dest).unwrap().len(),0);
 struct Broken(bool);impl Read for Broken{fn read(&mut self,b:&mut [u8])->io::Result<usize>{if self.0{return Err(io::Error::other("synthetic connection loss"))}self.0=true;b[0]=7;Ok(1)}}
 let expected=copy_checked(&mut Cursor::new(b"abc"),&mut io::sink(),3).unwrap();
 assert!(area.receive(&mut Broken(false),&expected,3).is_err());
 assert_eq!(fs::read_dir(root.path().join("stage")).unwrap().count(),0);
}
}



/// Ordinary streaming provider bridge. Implementors must bind every operation
/// to the already authorized scope. No production provider is registered here.
pub mod coordinated {
 use super::*;
 use crate::sync_coordinator::{Coordinator,Lease,ScopeAuthority,ProviderVerifier,Request,Outcome,FileVersion};
 pub trait ObjectStore:ProviderVerifier {
   fn permits(&self,_scope:&str,_logical:&str,_path:&str)->bool{false}
   /// Store behind an allocated, never-reused opaque id. Retrying the same id
   /// may accept exact existing bytes only; never repair-overwrite a candidate.
   fn publish_candidate(&self,request:&Request,stage:&Stage)->Result<()>;
   fn open_committed(&self,scope:&str,version:&FileVersion)->Result<Box<dyn Read>>;
 }
 pub fn put(c:&mut Coordinator,lease:&Lease,idempotency:&str,logical:&str,expected:i64,path:&str,stage:&Stage,provider:&impl ObjectStore,authority:&impl ScopeAuthority)->Result<Outcome>{
   ensure!(provider.permits(&lease.scope,logical,path),"provider scope not authorized");
   let id=stage.identity();
   let request=c.prepare(lease,idempotency,logical,expected,"put",&id.digest,Some(id.size),path,authority)?;
   let object=request.object.as_ref().context("coordinator omitted immutable allocation")?;
   ensure!(valid_digest(object),"invalid immutable allocation");
   provider.publish_candidate(&request,stage)?;
   // complete also performs verified readback and atomic authoritative CAS.
   c.complete(&request,provider,authority)
 }
 pub fn read_current(c:&Coordinator,scope:&str,session:&str,logical:&str,area:&StagingArea,limit:u64,provider:&impl ObjectStore,authority:&impl ScopeAuthority)->Result<(FileVersion,Stage)>{
   // current_version independently checks authoritative permission and exact
   // object size/hash. A provider error does not return a readable version.
   struct WithLimit<'a,P>{provider:&'a P,limit:u64}
   impl<P:ProviderVerifier> ProviderVerifier for WithLimit<'_,P>{
     fn verify(&self,id:&str,digest:&str,size:u64)->Result<()>{ensure!(size<=self.limit,"file exceeds read budget");self.provider.verify(id,digest,size)}
   }
   let bounded=WithLimit{provider,limit};
   let before=c.current_version(scope,session,logical,authority,&bounded)?;
   ensure!(provider.permits(scope,logical,&before.path),"provider scope not authorized");
   let expected=Identity{size:before.size,digest:before.digest.clone()};
   let mut stream=provider.open_committed(scope,&before)?;
   let stage=area.receive(&mut stream,&expected,limit)?;
   // Nothing is visible at the destination before both version checks succeed.
   let after=c.current_version(scope,session,logical,authority,&bounded)?;
   ensure!(before==after&&provider.permits(scope,logical,&after.path),"version or scope changed during read");
   Ok((before,stage))
 }
 #[cfg(test)] mod tests{
   use super::*;
   struct LocalProvider{root:PathBuf}
   impl LocalProvider{
      fn path(&self,id:&str)->Result<PathBuf>{ensure!(valid_digest(id),"opaque candidate only");Ok(self.root.join(id))}
   }
   impl ProviderVerifier for LocalProvider{
      fn verify(&self,id:&str,digest:&str,size:u64)->Result<()>{
        let p=self.path(id)?;ordinary(&p)?;
        let mut f=File::open(p)?;ensure!(f.metadata()?.len()==size,"stored size changed");
        let actual=copy_checked(&mut f,&mut io::sink(),size)?;
        ensure!(actual==Identity{size,digest:digest.to_owned()},"stored revision changed");Ok(())
      }
   }
   impl ObjectStore for LocalProvider{
      fn permits(&self,scope:&str,logical:&str,path:&str)->bool{scope=="test-scope"&&logical=="doc"&&matches!(path,"doc.bin"|"renamed/doc.bin")}
      fn publish_candidate(&self,r:&Request,stage:&Stage)->Result<()>{
        ensure!(self.permits(&r.scope,&r.logical,&r.path),"test scope mismatch");
        let id=r.object.as_ref().context("missing allocation")?;
        let p=self.path(id)?;
        let size=r.size.context("missing length")?;
        ensure!(stage.identity()==&Identity{size,digest:r.digest.clone()},"candidate differs from request");
        match OpenOptions::new().write(true).create_new(true).open(&p){
          Ok(mut f)=>{stage.read_verified(&mut f)?; f.sync_all()?;drop(f);self.verify(id,&r.digest,size)}
          Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>self.verify(id,&r.digest,size),
          Err(e)=>Err(e.into())
        }
      }
      fn open_committed(&self,scope:&str,v:&FileVersion)->Result<Box<dyn Read>>{
        ensure!(scope=="test-scope","read denied");let p=self.path(&v.object)?; ordinary(&p)?;Ok(Box::new(File::open(p)?))
      }
   }
   struct Auth;
   impl ScopeAuthority for Auth{
     fn permits(&self,scope:&str,session:&str,logical:Option<&str>,path:Option<&str>,_:&str)->bool{
       scope=="test-scope"&&matches!(session,"A"|"B")&&logical.is_none_or(|x|x=="doc")&&path.is_none_or(|x|matches!(x,"doc.bin"|"renamed/doc.bin"))
     }
   }
   #[test] fn actual_coordinated_large_conflicts_versioned_rename_delete_and_restart(){
      let root=tempfile::tempdir().unwrap();let p=root.path();let db=p.join("state.db");Coordinator::initialize(&db).unwrap();
      let objects=p.join("objects");fs::create_dir(&objects).unwrap();let provider=LocalProvider{root:objects};
      let area=StagingArea::create(&p.join("stage")).unwrap();let left=p.join("left");let right=p.join("right");
      let a_bytes=vec![0x31;8*1024*1024+13];let b_bytes=vec![0x32;8*1024*1024+29];
      fs::write(&left,&a_bytes).unwrap();fs::write(&right,&b_bytes).unwrap();
      let a_stage=area.snapshot(&left,16*1024*1024).unwrap();let b_stage=area.snapshot(&right,16*1024*1024).unwrap();
      let mut a=Coordinator::open(&db).unwrap();let mut b=Coordinator::open(&db).unwrap();
      let lease_a=a.acquire("test-scope","A",100,&Auth).unwrap();
      let first=put(&mut a,&lease_a,"request-a","doc",0,"doc.bin",&a_stage,&provider,&Auth).unwrap();
      assert_eq!(first.status,"committed");assert_eq!(first.size,Some(a_bytes.len() as u64));
      assert_eq!(put(&mut a,&lease_a,"request-a","doc",0,"doc.bin",&a_stage,&provider,&Auth).unwrap(),first);
      assert!(b.acquire("test-scope","B",100,&Auth).is_err());assert!(a.release(&lease_a,&Auth).unwrap());
      let lease_b=b.acquire("test-scope","B",100,&Auth).unwrap();
      let conflict=put(&mut b,&lease_b,"request-b","doc",0,"doc.bin",&b_stage,&provider,&Auth).unwrap();
      assert_eq!(conflict.status,"conflict");
      let candidate=conflict.object.as_ref().unwrap();
      // Both previously complete and losing candidate bytes physically exist.
      assert_eq!(fs::read(provider.path(candidate).unwrap()).unwrap(),b_bytes);
      assert_eq!(fs::read(provider.path(first.object.as_ref().unwrap()).unwrap()).unwrap(),a_bytes);
      let (old,received)=read_current(&b,"test-scope","B","doc",&area,16*1024*1024,&provider,&Auth).unwrap();
      let download=p.join("verified-download");area.publish_new(received,&download).unwrap();assert_eq!(fs::read(&download).unwrap(),a_bytes);
      assert!(read_current(&b,"test-scope","B","doc",&area,1,&provider,&Auth).is_err());
      assert!(read_current(&b,"unauthorized","B","doc",&area,16*1024*1024,&provider,&Auth).is_err());
      // Normal move changes only the authoritative path, never copies/mutates bytes.
      let rename=b.prepare(&lease_b,"move-1","doc",old.revision,"move","",None,"renamed/doc.bin",&Auth).unwrap();
      assert_eq!(b.complete(&rename,&provider,&Auth).unwrap().status,"committed");
      let now=b.current_version("test-scope","B","doc",&Auth,&provider).unwrap();
      assert_eq!(now.object,old.object);assert_eq!(now.size,old.size);assert_eq!(now.path,"renamed/doc.bin");
      // An external direct mutation is detected before returning readable data.
      fs::write(provider.path(&now.object).unwrap(),b"external").unwrap();
      assert!(read_current(&b,"test-scope","B","doc",&area,16*1024*1024,&provider,&Auth).is_err());
      // Restore only a self-created synthetic object for the deletion test.
      fs::write(provider.path(&now.object).unwrap(),&a_bytes).unwrap();
      let delete=b.prepare(&lease_b,"delete-1","doc",now.revision,"delete","",None,"renamed/doc.bin",&Auth).unwrap();
      assert_eq!(b.complete(&delete,&provider,&Auth).unwrap().status,"committed");
      assert!(b.release(&lease_b,&Auth).unwrap());drop(a);drop(b);
      let restarted=Coordinator::open(&db).unwrap();
      assert!(read_current(&restarted,"test-scope","A","doc",&area,16*1024*1024,&provider,&Auth).is_err());
      assert_eq!(fs::read(provider.path(&old.object).unwrap()).unwrap(),a_bytes);
      assert_eq!(fs::read(provider.path(candidate).unwrap()).unwrap(),b_bytes);
   }
 }
}
