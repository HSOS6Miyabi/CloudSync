// Detached Windows-only child of remote_store.rs. Do not register in normal
// builds: durable owner/consent journal, restart and version fence remain HOLD.
// No Store methods or ordinary Direct semantics are changed.
use super::{direct_local_file_id,direct_local_path_lease};
use cloudsync_base::{managed_local_security as security,ordinary_file::{self,Identity}};
use anyhow::{ensure,Context,Result};
use std::{fs::{self,File},io::{Seek,SeekFrom},path::{Path,PathBuf}};
use std::os::windows::{io::AsRawHandle,fs::MetadataExt};
use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO};

#[derive(Debug,Clone,PartialEq,Eq)]
struct DirectoryId { volume:u64, id:[u8;16] }
fn directory_id(handle:&File)->Result<DirectoryId>{
    let md=handle.metadata()?;
    ensure!(md.is_dir()&&md.file_attributes()&0x400==0,"invalid held directory");
    let mut info:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(handle.as_raw_handle() as _,FileIdInfo,
        (&mut info as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&info.FileId.Identifier!=[0;16],"held directory FILE_ID_INFO unavailable");
    Ok(DirectoryId{volume:info.VolumeSerialNumber,id:info.FileId.Identifier})
}
fn chain_ids(chain:&[File])->Result<Vec<DirectoryId>> {
    ensure!(!chain.is_empty(),"missing held ancestors");
    chain.iter().map(directory_id).collect()
}
fn exact_hex(s:&str,n:usize)->bool {
    s.len()==n&&s.bytes().all(|v|v.is_ascii_digit()||(b'a'..=b'f').contains(&v))
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum Direction{Retain,Restore}
#[derive(Debug,Clone,PartialEq,Eq)]
struct Binding{
    root:PathBuf,
    workspace:String,
    destination:String,
    operation:String,
    original:String,
    // Supplied by a separate authenticated, explicitly provisioned owner scope;
    // production qualification/authorization is intentionally not implemented.
    live_ancestors:Vec<DirectoryId>,
    tomb_ancestors:Vec<DirectoryId>,
}
impl Binding{
    fn paths(&self)->Result<(String,String)>{
        ensure!(self.root.is_absolute()&&self.root.canonicalize()?==self.root&&
            exact_hex(&self.workspace,32)&&exact_hex(&self.destination,64)&&exact_hex(&self.operation,32)
            &&cloudsync_base::model::valid_path(&self.original),"invalid owner binding");
        Ok((format!("files/{}",self.original),
            format!(".cloudsync-direct/{}/recycle-v1/{}/object",self.workspace,self.operation)))
    }
}
#[derive(Debug,Clone,PartialEq,Eq)]
struct Witness{physical:String,content:Identity,acl:String}
#[derive(Debug,Clone,PartialEq,Eq)]
struct Intent{
    binding:Binding,direction:Direction,consent_nonce:String,witness:Witness,
}
impl Intent {
    fn validate(&self)->Result<()> {
        self.binding.paths()?;
        ensure!(exact_hex(&self.consent_nonce,32)&&exact_hex(&self.witness.content.digest,64)
            &&!self.witness.physical.is_empty()&&!self.witness.acl.is_empty(),"invalid exact move intent");
        Ok(())
    }
}
// Production must durably consume exact phase-domain consent and expected
// baseline in arm(), then atomically commit receipt+baseline in complete().
// No production implementation is selected or supplied. Armed reread is HOLD,
// never permission to prepare a second move. No power-loss claim from this API.
trait ExactJournal{
    fn arm(&mut self,intent:&Intent)->Result<()>;
    fn complete(&mut self,intent:&Intent,receipt:&Receipt)->Result<()>;
}
#[derive(Debug,Clone,PartialEq,Eq)]
struct Receipt{intent:Intent, same_physical:Witness}
struct HeldMove{
    intent:Intent,source:PathBuf,target:PathBuf,
    source_chain:Vec<File>,target_chain:Vec<File>,file:File,
}
fn absent(path:&Path)->Result<()> {
    match fs::symlink_metadata(path){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Ok(_)=>anyhow::bail!("move target is occupied"),
        Err(e)=>Err(e.into()),
    }
}
fn held_witness(file:&mut File,expected_size:u64)->Result<Witness>{
    security::private_file_locked(file)?;
    let physical=direct_local_file_id(file)?;
    let acl=security::acl_fingerprint_handle(file)?;
    file.seek(SeekFrom::Start(0))?;
    let content=ordinary_file::copy_checked(file,&mut std::io::sink(),expected_size)?;
    ensure!(direct_local_file_id(file)?==physical&&security::acl_fingerprint_handle(file)?==acl,
        "held object identity or ACL changed");
    Ok(Witness{physical,content,acl})
}
impl HeldMove{
    fn chains_match(&self)->Result<()> {
        let (source,target)=match self.intent.direction {
            Direction::Retain=>(&self.intent.binding.live_ancestors,&self.intent.binding.tomb_ancestors),
            Direction::Restore=>(&self.intent.binding.tomb_ancestors,&self.intent.binding.live_ancestors),
        };
        ensure!(&chain_ids(&self.source_chain)?==source&&&chain_ids(&self.target_chain)?==target,
            "held source/destination ancestor identity changed");
        Ok(())
    }
    // Does not create a directory or file. Owner scope/consent must have
    // been independently qualified, and existing Direct writer exclusivity
    // is required for production integration (currently absent).
    fn prepare(intent:Intent)->Result<Self>{
        intent.validate()?;
        let(live,tomb)=intent.binding.paths()?;
        let root=&intent.binding.root;
        let(source_key,target_key)=match intent.direction{
            Direction::Retain=>(&live,&tomb),Direction::Restore=>(&tomb,&live)
        };
        let(source,source_chain)=direct_local_path_lease(root,source_key)?.context("source ancestor absent")?;
        let(target,target_chain)=direct_local_path_lease(root,target_key)?.context("target ancestor absent")?;
        let tomb_path=match intent.direction{Direction::Retain=>&target,Direction::Restore=>&source};
        security::private_dir(tomb_path.parent().context("tombstone parent missing")?)?;
        let a=directory_id(source_chain.last().context("source parent missing")?)?;
        let b=directory_id(target_chain.last().context("target parent missing")?)?;
        ensure!(a.volume==b.volume,"cross-volume move refused");
        absent(&target)?;
        let mut file=security::open_move_locked(&source,false)?;
        let witness=held_witness(&mut file,intent.witness.content.size)?;
        ensure!(witness==intent.witness&&witness.physical.starts_with(&format!("{:016x}:",a.volume)),
            "source physical/content/ACL witness changed");
        let result=Self{intent,source,target,source_chain,target_chain,file};
        result.chains_match()?;
        Ok(result)
    }
    // Consume this live held lease exactly once. Arm before native syscall;
    // on any error leave journal armed. No fallback, no retry, no cleanup.
    fn commit(mut self,journal:&mut impl ExactJournal)->Result<Receipt>{
        self.chains_match()?;
        ensure!(held_witness(&mut self.file,self.intent.witness.content.size)?==self.intent.witness,
            "held source witness changed");
        absent(&self.target)?;
        journal.arm(&self.intent)?;
        security::rename_locked(&self.file,&self.target)?;
        self.chains_match()?;
        let same_physical=held_witness(&mut self.file,self.intent.witness.content.size)?;
        ensure!(same_physical==self.intent.witness,"renamed object witness changed");
        let tomb_path=match self.intent.direction{Direction::Retain=>&self.target,Direction::Restore=>&self.source};
        security::private_dir(tomb_path.parent().context("tombstone parent missing")?)?;
        absent(&self.source)?; // unknown error or a newly appeared object is HOLD
        let receipt=Receipt{intent:self.intent.clone(),same_physical};
        journal.complete(&self.intent,&receipt)?; // handles still alive here
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[derive(Default)]
    struct FakeJournal{armed:Option<Intent>,done:Option<Receipt>,deny_arm:bool,deny_complete:bool}
    impl ExactJournal for FakeJournal{
        fn arm(&mut self,i:&Intent)->Result<()>{
            ensure!(!self.deny_arm&&self.armed.is_none(),"fake arm denied");
            self.armed=Some(i.clone());Ok(())
        }
        fn complete(&mut self,i:&Intent,r:&Receipt)->Result<()>{
            ensure!(!self.deny_complete&&self.armed.as_ref()==Some(i)&&&r.intent==i,"fake complete denied");
            self.done=Some(r.clone());Ok(())
        }
    }
    // These are locally owned synthetic physical fixtures only, future exact
    // test registration gated externally. No real profile, network or restore.
    #[test]
    #[ignore="requires explicit independent owned NTFS synthetic fixture slot"]
    fn direct_local_recycle_held_rename_original_and_no_clobber()->Result<()>{
        let temp=tempfile::tempdir()?.keep(); // preserve independently owned fixture evidence
        let root=temp.canonicalize()?.join("private");
        security::create_private(&root)?;
        let root=root.canonicalize()?;
        let files=root.join("files");
        security::create_private(&files)?;
        let mut dir=root.clone();
        for name in [".cloudsync-direct",&"a".repeat(32),"recycle-v1",&"b".repeat(32)]{
            dir=dir.join(name);security::create_private(&dir)?;
        }
        let live=files.join("original");let neighbor=files.join("neighbor");
        let tomb=dir.join("object");
        fs::write(&live,b"exact synthetic original")?;fs::write(&neighbor,b"untouched sibling")?;
        let witness={let mut f=security::open_move_locked(&live,false)?;held_witness(&mut f,24)?};
        let live_chain={let (_,hs)=direct_local_path_lease(&root,"files/original")?.unwrap();chain_ids(&hs)?};
        let tomb_key=format!(".cloudsync-direct/{}/recycle-v1/{}/object","a".repeat(32),"b".repeat(32));
        let tomb_chain={let (_,hs)=direct_local_path_lease(&root,&tomb_key)?.unwrap();chain_ids(&hs)?};
        let bind=Binding{root,workspace:"a".repeat(32),destination:"c".repeat(64),operation:"b".repeat(32),
            original:"original".into(),live_ancestors:live_chain,tomb_ancestors:tomb_chain};
        let retain=Intent{binding:bind.clone(),direction:Direction::Retain,consent_nonce:"d".repeat(32),witness:witness.clone()};
        // Fail pre-arm: no actual move or new destination.
        let mut denied=FakeJournal{deny_arm:true,..Default::default()};
        assert!(HeldMove::prepare(retain.clone())?.commit(&mut denied).is_err());
        assert!(live.is_file()&&!tomb.exists()&&denied.armed.is_none());
        let mut j=FakeJournal::default();
        let retained=HeldMove::prepare(retain)?.commit(&mut j)?;
        assert_eq!(retained.same_physical,witness);assert_eq!(j.done,Some(retained));
        absent(&live)?;assert_eq!(fs::read(&tomb)?,b"exact synthetic original");
        let restore=Intent{binding:bind,direction:Direction::Restore,consent_nonce:"e".repeat(32),witness:witness.clone()};
        fs::write(&live,b"occupied fixture")?;
        assert!(HeldMove::prepare(restore.clone()).is_err());
        assert_eq!(fs::read(&live)?,b"occupied fixture");assert_eq!(fs::read(&tomb)?,b"exact synthetic original");
        // Fixture-owned collision removed only by test setup, never adapter.
        fs::remove_file(&live)?;
        let mut restored=FakeJournal::default();
        let result=HeldMove::prepare(restore)?.commit(&mut restored)?;
        assert_eq!(result.same_physical,witness);assert_eq!(restored.done,Some(result));
        absent(&tomb)?;
        assert_eq!(fs::read(&live)?,b"exact synthetic original");
        assert_eq!(fs::read(&neighbor)?,b"untouched sibling");
        Ok(())
    }
}
#[cfg(test)]
#[path="direct_recycle_sqlite.rs"]
mod journal_fixture;