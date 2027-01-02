//! Same tagged absent-create transaction as Windows. Unix has no
//! share-deny guarantee: descriptor-relative no-clobber names and exact
//! verified native receipts protect the owned stage, never assert file locks.
#![cfg(any(target_os="linux",target_os="macos"))]
use anyhow::{ensure,Context,Result};
use std::{ffi::CString,fs::{File,Metadata,OpenOptions},io::{Read,ErrorKind},os::{fd::{AsRawFd,FromRawFd},unix::{fs::{MetadataExt,OpenOptionsExt},ffi::OsStrExt}},path::{Path,PathBuf,Component}};
use cloudsync_base::{model::{Workspace,Entry,Manifest},upload_source::StableUploadSource};
use crate::index::Pending;
use super::server_upload_state::StageOwner;
#[doc(hidden)] pub use super::server_single_stage_intent::NewCreateIntent;
use super::server_single_stage_intent::Witness;

fn native(m:&Metadata)->Result<String>{
    ensure!(m.ino()!=0,"Unix native identity unavailable");
    Ok(format!("{}:{}",m.dev(),m.ino()))
}
fn directory_id(file:&File)->Result<String>{
    let m=file.metadata()?;
    ensure!(m.is_dir()&&m.uid()==unsafe{libc::geteuid()}&&m.mode()&0o022==0,
        "Unix publication parent must be an ordinary current-owner directory not writable by others");
    native(&m)
}
fn open_directory(path:&Path)->Result<File>{
    let f=OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path)?;
    directory_id(&f)?;Ok(f)
}
fn leaf(name:&std::ffi::OsStr)->Result<CString>{
    let raw=name.as_bytes();
    ensure!(!raw.is_empty()&&raw!=b"."&&raw!=b".."&&!raw.contains(&b'/'),"Unix publication leaf escaped scope");
    Ok(CString::new(raw)?)
}
fn open_at(dir:&File,name:&CString,flags:libc::c_int)->Result<Option<File>>{
    let fd=unsafe{libc::openat(dir.as_raw_fd(),name.as_ptr(),flags|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd>=0{return Ok(Some(unsafe{File::from_raw_fd(fd)}))}
    let err=std::io::Error::last_os_error();
    if err.kind()==ErrorKind::NotFound{Ok(None)}else{Err(err.into())}
}
struct Parents{
    work:File,
    target_chain:Vec<File>,
    root_id:String,
    work_id:String,
    chain:Vec<(String,String)>,
    source:CString,target:CString,target_path:PathBuf,
}
impl Parents{
    fn capture(w:&Workspace,target:&str,upload:&str)->Result<Self>{
        w.require_exclusive_owner()?;w.verify()?;
        let target_path=w.path(target)?;
        let parent=target_path.parent().context("Unix publication parent missing")?;
        let relative=parent.strip_prefix(&w.root)?;
        let root=open_directory(&w.root)?;
        let root_id=directory_id(&root)?;
        let mut current_path=w.root.clone();
        let mut chain=vec![(current_path.to_str().context("Unix root Unicode unavailable")?.to_owned(),root_id.clone())];
        let mut target_chain=vec![root];
        for part in relative.components(){
            let Component::Normal(part)=part else{anyhow::bail!("Unix publication parent escaped root")};
            let name=leaf(part)?;
            let f=open_at(target_chain.last().context("Unix root missing")?,&name,libc::O_RDONLY|libc::O_DIRECTORY)?
                .context("Unix publication parent absent")?;
            current_path.push(part);
            let id=directory_id(&f)?;
            chain.push((current_path.to_str().context("Unix parent Unicode unavailable")?.to_owned(),id));
            target_chain.push(f);
            ensure!(target_chain.len()<=256,"Unix publication parent chain exceeds bound");
        }
        let work=open_directory(&w.work)?;
        let work_id=directory_id(&work)?;
        ensure!(work.metadata()?.dev()==target_chain.last().context("Unix parent missing")?.metadata()?.dev(),
            "Unix upload and target parent must share actual native volume");
        let source=leaf(std::ffi::OsStr::new(upload))?;
        let target=leaf(target_path.file_name().context("Unix publication target missing")?)?;
        w.verify()?;
        Ok(Self{work,target_chain,root_id,work_id,chain,source,target,target_path})
    }
    fn destination(&self)->Result<&File>{self.target_chain.last().context("Unix destination parent missing")}
    fn check(&self,w:&Workspace,i:&NewCreateIntent)->Result<()>{
        let now=Self::capture(w,&i.target,&i.upload_name())?;
        ensure!(w.root.to_str()==Some(i.root.as_str())&&self.root_id==i.root_id&&self.work_id==i.work_id
            &&self.chain==i.parent_chain&&now.root_id==self.root_id&&now.work_id==self.work_id&&now.chain==self.chain,
            "Unix publication root/parent generation changed");
        ensure!(directory_id(&self.work)?==self.work_id&&self.target_chain.len()==self.chain.len(),
            "Unix publication held source parent changed");
        for (file,(_,id)) in self.target_chain.iter().zip(&self.chain){
            ensure!(&directory_id(file)?==id,"Unix publication held destination parent changed");
        }
        Ok(())
    }
    fn source_file(&self)->Result<Option<File>>{open_at(&self.work,&self.source,libc::O_RDONLY)}
    fn target_file(&self)->Result<Option<File>>{open_at(self.destination()?,&self.target,libc::O_RDONLY)}
}
fn exact_owner(file:&File,expected:&StageOwner,size:u64)->Result<()>{
    expected.verify(file)?;
    let m=file.metadata()?;
    ensure!(m.len()==size&&m.uid()==unsafe{libc::geteuid()}&&m.mode()&0o022==0,
        "Unix stage owner/size/access changed");
    Ok(())
}
fn require_source(file:&File,i:&NewCreateIntent)->Result<()>{
    let owner=i.source_owner.as_ref().context("Unix stage has no durable DB ownership")?;
    ensure!(owner.physical==i.source.physical&&owner.acl==i.source.acl,"Unix receipt source owner differs");
    exact_owner(file,owner,i.source.size)
}
fn verify_body(file:&File,i:&NewCreateIntent)->Result<()>{
    require_source(file,i)?;
    let before=file.metadata()?;
    let read=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(file)?,&mut std::io::sink(),i.source.size)?;
    let after=file.metadata()?;
    ensure!(read.size==i.source.size&&read.digest==i.source.digest
        &&(before.dev(),before.ino(),before.len(),before.mtime(),before.mtime_nsec(),before.ctime(),before.ctime_nsec())
        ==(after.dev(),after.ino(),after.len(),after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec()),
        "Unix upload content/generation changed; preserve evidence");
    require_source(file,i)
}
pub fn prepare_new_create(w:&Workspace,p:&Pending,manifest:&Manifest,expected:Option<&StageOwner>)->Result<NewCreateIntent>{
    let m=p.mutation.as_ref().context("native creation mutation missing")?;
    let owner=expected.context("Unix upload has no durable ownership")?;
    let parents=Parents::capture(w,&p.apply.path,&format!("upload-{}",m.id))?;
    ensure!(parents.target_file()?.is_none(),"Unix creation target occupied");
    let file=parents.source_file()?.context("Unix upload stage absent")?;
    ensure!(manifest.valid()&&manifest.entry().same(&p.apply.new),"Unix upload manifest differs");
    exact_owner(&file,owner,manifest.size)?;
    let intent=NewCreateIntent{version:2,upload_id:m.id.clone(),target:m.path.clone(),
        root:w.root.to_str().context("Unix root Unicode unavailable")?.to_owned(),
        root_id:parents.root_id.clone(),work_id:parents.work_id.clone(),parent_chain:parents.chain.clone(),
        source:Witness{physical:owner.physical.clone(),acl:owner.acl.clone(),size:manifest.size,digest:manifest.hash.clone()},
        source_owner:Some(owner.clone())};
    intent.validate(p)?;
    let before=file.metadata()?;
    let mut input=cloudsync_transfer_io::file::input(&file)?;
    let mut hash=blake3::Hasher::new();let mut chunk=Vec::new();
    for part in &manifest.chunks{
        chunk.resize(part.len as usize,0);input.read_exact(&mut chunk)?;
        ensure!(cloudsync_base::model::digest(&chunk)==part.hash,"Unix upload chunk differs");hash.update(&chunk);
    }
    let mut probe=[0u8;1];ensure!(input.read(&mut probe)?==0&&hash.finalize().to_hex().as_str()==manifest.hash,"Unix upload digest differs");
    drop(input);
    let after=file.metadata()?;
    ensure!((before.dev(),before.ino(),before.len(),before.mtime(),before.mtime_nsec(),before.ctime(),before.ctime_nsec())
        ==(after.dev(),after.ino(),after.len(),after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec()),
        "Unix upload changed during verification");
    require_source(&file,&intent)?;
    parents.check(w,&intent)?;
    require_source(&parents.source_file()?.context("Unix upload leaf lost")?,&intent)?;
    ensure!(parents.target_file()?.is_none(),"Unix creation target appeared");
    Ok(intent)
}
#[cfg(any(test,feature="test-fixtures"))]
#[derive(Clone,Copy,PartialEq,Eq)]
#[doc(hidden)] pub enum TestUnixCreateCut{AfterRename,BeforeRecoveryTargetSync}
#[cfg(any(test,feature="test-fixtures"))]
thread_local!{static TEST_UNIX_CREATE_CUT:std::cell::Cell<Option<TestUnixCreateCut>>=const{std::cell::Cell::new(None)};}
#[cfg(any(test,feature="test-fixtures"))]
#[doc(hidden)] pub fn arm_test_unix_create_cut(cut:TestUnixCreateCut){
    TEST_UNIX_CREATE_CUT.with(|c|{assert!(c.replace(Some(cut)).is_none());});
}
#[cfg(any(test,feature="test-fixtures"))]
fn check_test_unix_create_cut(cut:TestUnixCreateCut)->Result<()>{
    if TEST_UNIX_CREATE_CUT.with(|c|if c.get()==Some(cut){c.set(None);true}else{false}){
        anyhow::bail!("owned fixture simulated interruption before Unix directory sync");
    }
    Ok(())
}
#[doc(hidden)] pub fn apply_new_create(w:&Workspace,p:&Pending,i:&NewCreateIntent)->Result<()>{
    i.validate(p)?;
    let parents=Parents::capture(w,&i.target,&i.upload_name())?;
    parents.check(w,i)?;
    match (parents.source_file()?,parents.target_file()?){
        (None,Some(target))=>{
            // A visible exact inode is not evidence that a prior process
            // completed both directory fsyncs. Recover only this verified
            // moved file, and repeat durability before the Index receipt.
            verify_body(&target,i)?;
            target.sync_all()?;
            parents.work.sync_all()?;
            #[cfg(any(test,feature="test-fixtures"))] check_test_unix_create_cut(TestUnixCreateCut::BeforeRecoveryTargetSync)?;
            parents.destination()?.sync_all()?;
            parents.check(w,i)?;
            ensure!(parents.source_file()?.is_none(),"Unix source name unexpectedly recreated");
            require_source(&target,i)?;
            require_source(&parents.target_file()?.context("Unix recovered publication target absent")?,i)?;
            // Index's actual final held content proof and receipt still follow.
            Ok(())
        }
        (Some(source),None)=>{
            verify_body(&source,i)?;source.sync_all()?;
            parents.check(w,i)?;
            require_source(&parents.source_file()?.context("Unix upload leaf lost")?,i)?;
            ensure!(parents.target_file()?.is_none(),"Unix destination occupied");
            cloudsync_base::rename::rename_no_replace_at(parents.work.as_raw_fd(),&parents.source,parents.destination()?.as_raw_fd(),&parents.target)?;
            #[cfg(any(test,feature="test-fixtures"))] check_test_unix_create_cut(TestUnixCreateCut::AfterRename)?;
            // A foreign source-name race is never acknowledged or deleted.
            // Directory sharing is not excluded by an advisory file lock.
            parents.work.sync_all()?;parents.destination()?.sync_all()?;
            ensure!(parents.source_file()?.is_none(),"Unix source name unexpectedly recreated");
            require_source(&parents.target_file()?.context("Unix publication target absent")?,i)?;
            require_source(&source,i)?;
            parents.check(w,i)?;
            Ok(())
        }
        _=>anyhow::bail!("Unix publication state ambiguous; preserve all names"),
    }
}
#[doc(hidden)] pub struct CreateReadbackLease{held:StableUploadSource,file:File,parents:Parents,intent:NewCreateIntent}
impl CreateReadbackLease{
    pub(crate) fn verify(&self,w:&Workspace)->Result<()>{
        self.parents.check(w,&self.intent)?;
        ensure!(self.parents.source_file()?.is_none(),"Unix upload name recreated");
        require_source(&self.file,&self.intent)?;
        require_source(&self.parents.target_file()?.context("Unix target missing")?,&self.intent)?;
        self.held.verify_unchanged()?;
        self.held.verify_no_body_content(cloudsync_base::upload_source::ContentDigest::new(self.intent.source.size,blake3::Hash::from_hex(&self.intent.source.digest)?))?;
        self.held.verify_unchanged()?;
        self.parents.check(w,&self.intent)?;
        require_source(&self.parents.target_file()?.context("Unix target changed")?,&self.intent)?;
        Ok(())
    }
}
#[doc(hidden)] pub fn verify_new_create(w:&Workspace,p:&Pending,i:&NewCreateIntent,e:&Entry)->Result<CreateReadbackLease>{
    i.validate(p)?;
    let parents=Parents::capture(w,&i.target,&i.upload_name())?;
    parents.check(w,i)?;
    ensure!(parents.source_file()?.is_none(),"Unix upload name recreated");
    let file=parents.target_file()?.context("Unix publication target missing")?;
    require_source(&file,i)?;
    let held=StableUploadSource::open(&parents.target_path)?;
    require_source(&held.open_reader()?,i)?;
    held.verify_unchanged()?;
    ensure!(e.same(&p.apply.new)&&e.file_key==held.legacy_file_key(),"Unix index readback differs");
    Ok(CreateReadbackLease{held,file,parents,intent:i.clone()})
}
