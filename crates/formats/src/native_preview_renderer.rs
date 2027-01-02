// DETACHED optional Windows trusted renderer. No production provision source
// or automatic fallback is installed. Only an authenticated owner can supply
// the independently verified isolated worker installation and exact read lease.
use super::*;
use std::{cell::Cell,os::windows::{fs::OpenOptionsExt,io::AsRawHandle},sync::Mutex};
use windows_sys::Win32::{Foundation::HANDLE,Storage::FileSystem::{
 FileIdInfo,FILE_ID_INFO,GetFileInformationByHandleEx,DELETE,FILE_GENERIC_READ,
 FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_BACKUP_SEMANTICS,
}};
use cloudsync_base::managed_local_security as secure;
use crate::immutable_pack::ObservedPreviewAuthority;

unsafe extern "C"{
 fn cs_resident_worker_render_v4(exe:HANDLE,stage:HANDLE,exe_id:*const u8,exe_len:u64,
    stage_id:*const u8,stage_len:u64,sid:*const u8,sid_len:u32,kind:u32,edge:u32,
    deadline_ms:u32,memory_limit:u64,source_budget:u64,decoded_budget:u64,
    output:*mut u8,output_cap:u32,output_len:*mut u32,cleanup:*mut u32,phase:*mut u32,child_state:*mut u32,collect_subphase:*mut u32,exit_known:*mut u32,exit_code:*mut u32,wire_bytes:*mut u32,job_api_error:*mut u32,job_active_known:*mut u32,job_active_count:*mut u32)->i32;
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct HandleIdentity{wire:[u8;24],len:u64}
fn full_identity(file:&File)->Result<HandleIdentity>{
 use std::os::windows::fs::MetadataExt;
 let metadata=file.metadata()?;
 const UNSAFE:u32=0x10|0x400|0x1000|0x40000|0x400000;
 ensure!(metadata.is_file()&&metadata.file_attributes()&UNSAFE==0,"native ordinary resident handle unavailable");
 let mut raw:FILE_ID_INFO=unsafe{std::mem::zeroed()};
 ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as HANDLE,FileIdInfo,
    (&mut raw as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0,"native file identity unavailable");
 let mut wire=[0u8;24];wire[..8].copy_from_slice(&raw.VolumeSerialNumber.to_le_bytes());
 wire[8..].copy_from_slice(&raw.FileId.Identifier);
 Ok(HandleIdentity{wire,len:metadata.len()})
}

// Existing NamedTempFile has WRITE and DELETE access. Close the synced
// writer only inside its verified private directory, re-open the same identity
// with read-only share, then recheck full ID, existing locked ID, ACL and hash.
pub struct NativePreviewReadLease<'a>{
 stage:&'a PrivateRenderStage,path:std::path::PathBuf,reader:Option<File>,
 locked_id:String,identity:HandleIdentity,extension:String,cleanup:Cell<bool>,
}
impl<'a> NativePreviewReadLease<'a>{
 pub(super) fn transition(input:&mut PrivateRenderInput<'a>,extension:&str,n:u64,h:blake3::Hash)->Result<Self>{
  let stage=input.stage;let writer=input.file();stage.verify_input_permissions(writer)?;
  let path=writer.path().to_owned();let locked_id=secure::locked_id(writer.as_file())?;
  let identity=full_identity(writer.as_file())?;ensure!(identity.len==n,"native stage length mismatch");
  let mut named=input.file.take().context("private writer unavailable")?;
  named.disable_cleanup(true);let (file,mut temporary_path)=named.into_parts();
  temporary_path.disable_cleanup(true);drop(file);drop(temporary_path);
  stage.verify()?;
  ensure!(path.parent()==Some(stage.path.as_path())&&secure::identity(&path,false)?==locked_id,"native stage name changed");
  let reader=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ)
   .share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
  let mut lease=Self{stage,path,reader:Some(reader),locked_id,identity,extension:extension.to_ascii_lowercase(),cleanup:Cell::new(true)};
  lease.verify_digest(n,h)?;
  Ok(lease)
 }
 fn reader(&self)->Result<&File>{self.reader.as_ref().context("native read lease unavailable")}
 fn verify(&self)->Result<()>{
  self.stage.verify()?;
  ensure!(self.path.parent()==Some(self.stage.path.as_path()),"native stage outside private directory");
  let file=self.reader()?;secure::private_file_locked(file)?;
  ensure!(secure::locked_id(file)?==self.locked_id&&secure::identity(&self.path,false)?==self.locked_id&&
   full_identity(file)?==self.identity,"native read lease identity changed");
  Ok(())
 }
 pub(super) fn verify_digest(&mut self,n:u64,h:blake3::Hash)->Result<()>{
  self.verify()?;
  // Read the held object without moving the cursor passed to the worker.
  let reader=cloudsync_transfer_io::file::input(self.reader()?)?;
  let after=read_source_digest(reader,std::io::sink(),n)?;
  ensure!(after==(n,h),"native stage source digest changed");
  self.verify()?;
  Ok(())
 }
}
impl Drop for NativePreviewReadLease<'_>{
 fn drop(&mut self){
  let verified=self.verify().is_ok()&&self.cleanup.get();
  drop(self.reader.take());
  if !verified{return}
  let clear=||->Result<()>{
   self.stage.verify()?;
   ensure!(secure::identity(&self.path,false)?==self.locked_id,"native cleanup identity unavailable");
   let f=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ|DELETE)
    .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&self.path)?;
   secure::private_file_locked(&f)?;
   ensure!(secure::locked_id(&f)?==self.locked_id&&full_identity(&f)?==self.identity&&
    secure::identity(&self.path,false)?==self.locked_id,"native cleanup identity changed");
   secure::delete_locked(&f)
  };
  let _=clear();
 }
}

// No UI/config parser/receipt deserializer grants this owner-scoped deployment.
// Provider must independently establish immutable install root, exact executable
// hash and length, existing AppContainer SID, ACL/network isolation and budgets.
pub struct OwnerNativeWorkerInstall{
 pub executable:File,pub executable_blake3:[u8;32],pub executable_len:u64,pub approved_sid:Vec<u8>,
 pub deadline_ms:u32,pub memory_limit:u64,pub max_source_bytes:u64,pub max_decoded_bytes:u64,
}
// Owner reference is an explicit authenticated *current* package installation
// witness, not an arbitrary config path or grant from possession of a SID/key.
// Owner must separately establish installation ACL/import provenance, AppContainer
// zero capabilities/no network exemption and exact package generation. No owner
// implementation exists by default.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct NativeWorkerInstallReference{
 pub owner_incarnation:String,pub package_digest:String,pub package_generation:u64,
 pub shared_publication_scope:String,pub shared_publication_generation:u64,pub shared_policy_digest:String,
 pub install_root:std::path::PathBuf,pub install_root_identity:String,
 pub executable_id:[u8;24],pub executable_len:u64,pub executable_blake3:[u8;32],pub approved_sid:Vec<u8>,
 pub deadline_ms:u32,pub memory_limit:u64,pub max_source_bytes:u64,pub max_decoded_bytes:u64,
}
fn native_owner_opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn native_appcontainer_sid_shape(s:&[u8])->bool{
 // SID revision 1, AppPackage identifier authority 15, base RID 2;
 // exact token SID/capabilities are still independently checked by supervisor.
 s.len()>=16&&s.len()<=68&&s[0]==1&&(2..=15).contains(&s[1])&&s.len()==8+4*s[1] as usize&&
  s[2..8]==[0,0,0,0,0,15]&&s[8..12]==[2,0,0,0]
}
// Directory handles exclude share-delete for the whole renderer lease (including
// FFI). Holding just the EXE leaf cannot prevent ancestor replacement/rename.
struct NativeInstallAncestor{path:std::path::PathBuf,id:[u8;24],handle:File}
fn directory_identity(file:&File)->Result<[u8;24]>{
 use std::os::windows::fs::MetadataExt;
 let m=file.metadata()?;ensure!(m.is_dir()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"native install ancestor not ordinary");
 let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
 ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as HANDLE,FileIdInfo,(&mut id as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0,"native install ancestor identity unavailable");
 let mut wire=[0u8;24];wire[..8].copy_from_slice(&id.VolumeSerialNumber.to_le_bytes());wire[8..].copy_from_slice(&id.FileId.Identifier);Ok(wire)
}
fn open_install_ancestor(path:&Path)->Result<File>{
 secure::ordinary(path,true)?;
 Ok(fs::OpenOptions::new().read(true)
  .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
  .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?)
}
fn hold_install_ancestors(root:&Path)->Result<Vec<NativeInstallAncestor>>{
 let mut paths:Vec<_>=root.ancestors().filter(|p|p.has_root()).collect();
 ensure!(!paths.is_empty()&&paths.len()<=64&&paths[0]==root,"native install ancestor chain unavailable");
 paths.reverse();
 let mut chain=Vec::with_capacity(paths.len());
 for path in paths{
  let f=open_install_ancestor(path)?;let id=directory_identity(&f)?;
  if let Some(parent)=chain.last(){let parent:&NativeInstallAncestor=parent;ensure!(parent.id[..8]==id[..8],"native install crossed volume");}
  chain.push(NativeInstallAncestor{path:path.to_owned(),id,handle:f});
 }
 verify_install_ancestors(&chain,root)?;Ok(chain)
}
fn verify_install_ancestors(chain:&[NativeInstallAncestor],root:&Path)->Result<()>{
 ensure!(chain.last().is_some_and(|a|a.path==root),"native install root lease missing");
 for ancestor in chain{
  ensure!(directory_identity(&ancestor.handle)?==ancestor.id&&directory_identity(&open_install_ancestor(&ancestor.path)?)?==ancestor.id,"native install ancestor replaced");
 }
 Ok(())
}
impl NativeWorkerInstallReference{
 // Opaque continuity identity; native rendered bytes are bound to the entire
 // approved package generation, installation and policy, not just renderer v.
 #[doc(hidden)] pub fn local_publication_reference(&self)->Result<[u8;32]>{
  use std::os::windows::ffi::OsStrExt;
  ensure!(self.valid(),"native worker approval reference invalid");
  let path:Vec<u16>=self.install_root.as_os_str().encode_wide().collect();
  let fields=("CloudSync/native-preview-worker-local-authority/blake3/v2",&self.owner_incarnation,&self.package_digest,self.package_generation,
   (&self.shared_publication_scope,self.shared_publication_generation,&self.shared_policy_digest),path,&self.install_root_identity,self.executable_id,self.executable_len,self.executable_blake3,&self.approved_sid,
   self.deadline_ms,self.memory_limit,self.max_source_bytes,self.max_decoded_bytes);
  Ok(*blake3::hash(&serde_json::to_vec(&fields)?).as_bytes())
 }
 // Portable owner-authenticated generation shared by all authorized devices.
 // Local file ID/path/SID are intentionally absent from the packed identity.
 #[doc(hidden)] pub fn shared_publication_reference(&self)->Result<[u8;32]>{
  ensure!(self.valid(),"native worker shared approval reference invalid");
  native_shared_publication_reference(&self.shared_publication_scope,self.shared_publication_generation,&self.shared_policy_digest,&self.package_digest)
 }
 fn valid(&self)->bool{
  use std::path::Component;
  native_owner_opaque(&self.owner_incarnation)&&native_owner_opaque(&self.package_digest)&&self.package_generation>0&&
  native_owner_opaque(&self.shared_publication_scope)&&self.shared_publication_generation>0&&native_owner_opaque(&self.shared_policy_digest)&&
  self.install_root.is_absolute()&&self.install_root.file_name().is_some()&&
  !self.install_root.components().any(|c|matches!(c,Component::CurDir|Component::ParentDir))&&
  !self.install_root_identity.is_empty()&&self.executable_id!=[0;24]&&self.executable_blake3!=[0;32]&&
  self.executable_len>0&&self.executable_len<=128*1024*1024&&native_appcontainer_sid_shape(&self.approved_sid)&&
  self.deadline_ms>0&&self.deadline_ms<=120000&&self.memory_limit>0&&self.max_source_bytes>0&&self.max_decoded_bytes>0
 }
 fn matches_facts(&self,id:&HandleIdentity,digest:&[u8;32],sid:&[u8],root_identity:&str)->bool{
  self.valid()&&self.executable_id==id.wire&&self.executable_len==id.len&&self.executable_blake3==*digest&&
  self.approved_sid.as_slice()==sid&&self.install_root_identity==root_identity
 }
 fn verify_root(&self)->Result<()>{
  self.valid().then_some(()).context("invalid native worker installation reference")?;
  // The root must be a canonical, ordinary, fixed local NTFS directory.
  // Owner supplies an already qualified root, never a UI path. Reject lexical
  // reparse ancestors and require the original root object on every render.
  ensure!(self.install_root.canonicalize()?==self.install_root,"native worker installation path not canonical");
  for p in self.install_root.ancestors().filter(|p|p.has_root()){secure::ordinary(p,true)?;}
  secure::local_ntfs(&self.install_root)?;
  ensure!(secure::identity(&self.install_root,true)?==self.install_root_identity,"native worker installation root changed");
  Ok(())
 }
 fn path(&self)->std::path::PathBuf{self.install_root.join("CloudSyncResidentWorker.exe")}
 fn verify_path(&self,identity:&HandleIdentity)->Result<()>{
  self.verify_root()?;let path=self.path();secure::ordinary(&path,false)?;
  ensure!(path.canonicalize()?==path,"native worker executable path not canonical");
  let f=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ)
   .share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
  ensure!(full_identity(&f)?==*identity,"native worker executable path identity changed");self.verify_root()
 }
}
#[doc(hidden)] pub trait TrustedNativeWorkerProvision{
 fn current_native_worker_reference(&self)->Option<NativeWorkerInstallReference>{None}
 fn approved_native_worker(&self)->Option<OwnerNativeWorkerInstall>{None}
}
#[doc(hidden)] pub struct NativeRenderer<'a>{
 owner:&'a dyn TrustedNativeWorkerProvision,reference:NativeWorkerInstallReference,ancestors:Vec<NativeInstallAncestor>,authority:ObservedPreviewAuthority,
 executable:Mutex<File>,identity:HandleIdentity,executable_blake3:[u8;32],sid:Vec<u8>,
 deadline_ms:u32,memory_limit:u64,max_source_bytes:u64,max_decoded_bytes:u64,
}
fn installed_digest(file:&File,expected:&HandleIdentity)->Result<[u8;32]>{
 ensure!(full_identity(file)?==*expected&&expected.len>0,"native worker binary identity unavailable");
 let digest=worker_blake3_exact(file,expected.len)?;
 ensure!(full_identity(file)?==*expected,"native worker executable changed");
 Ok(digest)
}

// Read only the held object. A matching prefix is never enough for admission.
#[doc(hidden)] pub fn worker_blake3_exact(file:&File,expected_len:u64)->Result<[u8;32]>{
 ensure!(expected_len>0&&file.metadata()?.len()==expected_len,"native worker file length mismatch");
 let mut reader=cloudsync_transfer_io::file::input(file)?;
 let mut hash=blake3::Hasher::new();let mut buffer=[0u8;65536];let mut total=0u64;
 while total<expected_len{
  let nmax=(expected_len-total).min(buffer.len() as u64) as usize;
  let n=reader.read(&mut buffer[..nmax])?;ensure!(n>0,"truncated native worker executable");
  hash.update(&buffer[..n]);total+=n as u64;
 }
 let mut extra=[0u8;1];ensure!(reader.read(&mut extra)?==0,"native worker grew during digest");
 Ok(*hash.finalize().as_bytes())
}
impl<'a> NativeRenderer<'a>{
 #[doc(hidden)] pub fn source_limit(&self)->u64{self.max_source_bytes}
 #[doc(hidden)] pub fn from_owner(owner:&'a impl TrustedNativeWorkerProvision)->Result<Self>{
  let reference=owner.current_native_worker_reference().context("approved current native worker package reference unavailable")?;
  ensure!(reference.valid(),"invalid native worker package reference");
  let p=owner.approved_native_worker().context("approved native renderer installation unavailable")?;
  let identity=full_identity(&p.executable)?;
  ensure!(reference.matches_facts(&identity,&p.executable_blake3,&p.approved_sid,&reference.install_root_identity)&&
   p.executable_len==reference.executable_len&&p.deadline_ms==reference.deadline_ms&&p.memory_limit==reference.memory_limit&&
   p.max_source_bytes==reference.max_source_bytes&&p.max_decoded_bytes==reference.max_decoded_bytes,
   "native worker installation grant differs from current package reference");
  reference.verify_path(&identity)?;
  let ancestors=hold_install_ancestors(&reference.install_root)?;
  // Replace the owner's supplied file object with an exact readonly,
  // non-delete/non-write shared lease on the approved package path.
  let executable=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ)
   .share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(reference.path())?;
  ensure!(full_identity(&executable)?==identity&&installed_digest(&executable,&identity)?==p.executable_blake3,
   "native renderer immutable executable digest mismatch");
  reference.verify_path(&identity)?;
  verify_install_ancestors(&ancestors,&reference.install_root)?;
  ensure!(owner.current_native_worker_reference().as_ref()==Some(&reference),"native worker owner reference changed");
  Ok(Self{owner,reference,ancestors,authority:ObservedPreviewAuthority::default(),executable:Mutex::new(executable),identity,executable_blake3:p.executable_blake3,sid:p.approved_sid,
   deadline_ms:p.deadline_ms,memory_limit:p.memory_limit,max_source_bytes:p.max_source_bytes,max_decoded_bytes:p.max_decoded_bytes})
 }
 fn verify_current_reference(&self)->Result<()>{
  self.authority.check_result(||{
   ensure!(self.owner.current_native_worker_reference().as_ref()==Some(&self.reference),"native worker package approval revoked or changed");
   verify_install_ancestors(&self.ancestors,&self.reference.install_root)?;
   self.reference.verify_path(&self.identity)
  },||anyhow::anyhow!("native worker installation lease retired"))
 }
 fn verify_executable_digest(&self,exe:&File)->Result<()>{
  self.authority.check_result(||{
   ensure!(installed_digest(exe,&self.identity)?==self.executable_blake3,"native worker executable digest changed");
   Ok(())
  },||anyhow::anyhow!("native worker installation lease retired"))
 }
}
impl TrustedRenderer for NativeRenderer<'_>{
 fn render_private(&self,_input:&Path,_max_edge:u32)->Result<RenderedBytes>{anyhow::bail!("native renderer requires verified readonly stage lease")}
 fn needs_readonly_stage(&self)->bool{true}
 fn native_worker_publication_reference(&self)->Option<NativeWorkerPublicationReference>{self.verify_current_reference().ok()?;Some(NativeWorkerPublicationReference{local:self.reference.local_publication_reference().ok()?,shared:self.reference.shared_publication_reference().ok()?})}
 fn render_verified_readonly(&self,input:&NativePreviewReadLease<'_>,max_edge:u32)->Result<RenderedBytes>{
  self.verify_current_reference()?;
  input.verify()?;
  let kind=match input.extension.as_str(){"pdf"=>1,"mp4"=>2,"docx"=>3,"xlsx"=>4,"pptx"=>5,_=>anyhow::bail!("unsupported native preview source extension")};
  ensure!(input.identity.len>0&&input.identity.len<=self.max_source_bytes&&
   (desktop_preview::MIN_EDGE..=desktop_preview::MAX_EDGE).contains(&max_edge),"native preview exceeds owner budget");
  let exe=self.executable.lock().map_err(|_|anyhow::anyhow!("native renderer lease unavailable"))?;
  self.verify_executable_digest(&exe)?;
  let mut bytes=vec![0u8;desktop_preview::MAX_PREVIEW_BYTES];let mut n=0u32;let mut cleanup=0u32;let mut phase=0u32;let mut child_state=0u32;let mut collect_subphase=0u32;let mut exit_known=0u32;let mut exit_code=0u32;let mut wire_bytes=0u32;let mut job_api_error=0u32;let mut job_active_known=0u32;let mut job_active_count=0u32;
  let stage_handle=input.reader()?.as_raw_handle() as HANDLE;
  let sid_len=u32::try_from(self.sid.len())?;
  self.verify_current_reference()?;
  input.cleanup.set(false);
  let hr=unsafe{cs_resident_worker_render_v4(exe.as_raw_handle() as HANDLE,stage_handle,
   self.identity.wire.as_ptr(),self.identity.len,input.identity.wire.as_ptr(),input.identity.len,
   self.sid.as_ptr(),sid_len,kind,max_edge,self.deadline_ms,self.memory_limit,
   self.max_source_bytes,if kind==1{0}else{self.max_decoded_bytes},
   bytes.as_mut_ptr(),bytes.len() as u32,&mut n,&mut cleanup,&mut phase,&mut child_state,&mut collect_subphase,&mut exit_known,&mut exit_code,&mut wire_bytes,&mut job_api_error,&mut job_active_known,&mut job_active_count)};
  input.cleanup.set(cleanup==1);
  ensure!(cleanup==1,"native renderer child cleanup unconfirmed; private stage retained (kind={},phase={},child_state={},hr=0x{:08x},output_bytes={},cleanup={},collect_subphase={},worker_exit_known={},worker_exit_code=0x{:08x},reply_wire_bytes={},job_api_error={},job_active_known={},job_active_count={})",kind,phase,child_state,hr as u32,n,cleanup,collect_subphase,exit_known,exit_code,wire_bytes,job_api_error,job_active_known,job_active_count);
  ensure!(hr==0&&n>0&&(n as usize)<=bytes.len()&&phase==22&&child_state==2,"native renderer failed (kind={},phase={},child_state={},hr=0x{:08x},output_bytes={},cleanup={},collect_subphase={},worker_exit_known={},worker_exit_code=0x{:08x},reply_wire_bytes={},job_api_error={},job_active_known={},job_active_count={})",kind,phase,child_state,hr as u32,n,cleanup,collect_subphase,exit_known,exit_code,wire_bytes,job_api_error,job_active_known,job_active_count);
  self.verify_executable_digest(&exe)?;
  self.verify_current_reference()?;
  bytes.truncate(n as usize);
  input.verify()?;
  validate_native_rendered_preview(&bytes,"image/png",max_edge,&input.extension)?;
  Ok(RenderedBytes{bytes,mime:"image/png".into()})
 }
}

#[cfg(test)]
#[test]
fn native_worker_blake3_matches_locked_desktop_verifier()->Result<()>{
 unsafe extern "C" { fn cs_check_locked_blake3(file:HANDLE,length:u64,expected:*const u8)->i32; }
 let dir=tempfile::tempdir()?;
 let path=dir.path().join("fixture.bin");
 for n in [1usize,64,1024,8192,65535,65536,65537,262151]{
  let data:Vec<u8>=(0..n).map(|i|(i%251) as u8).collect();
  fs::write(&path,&data)?;
  let expected=blake3::hash(&data);
  let held=File::open(&path)?;
  assert_eq!(worker_blake3_exact(&held,n as u64)?,*expected.as_bytes());
  assert!(worker_blake3_exact(&held,n as u64+1).is_err());
  let check=|len:u64,hex:&str|->Result<i32>{
   assert_eq!(hex.len(),64);
   let f=File::open(&path)?;
   Ok(unsafe{cs_check_locked_blake3(f.as_raw_handle() as HANDLE,len,hex.as_ptr())})
  };
  assert_eq!(check(n as u64,&expected.to_hex())?,0);
  assert_ne!(check(n as u64,&"0".repeat(64))?,0);
  assert_ne!(check(n as u64-1,&blake3::hash(&data[..n-1]).to_hex())?,0);
  assert_ne!(check(n as u64+1,&expected.to_hex())?,0);
 }
 Ok(())
}

#[cfg(test)]
#[test]
fn native_worker_reference_refuses_stale_identity_root_sid_and_default_owner(){
 struct Absent;impl TrustedNativeWorkerProvision for Absent{}
 assert!(NativeRenderer::from_owner(&Absent).is_err());
 let sid=vec![1,2,0,0,0,0,0,15,2,0,0,0,8,0,0,0];
 let reference=NativeWorkerInstallReference{owner_incarnation:"1".repeat(64),package_digest:"2".repeat(64),package_generation:1,shared_publication_scope:"3".repeat(64),shared_publication_generation:1,shared_policy_digest:"4".repeat(64),
  install_root:std::path::PathBuf::from(r"D:\synthetic-owner-fixture"),install_root_identity:"synthetic-root-id".into(),
  executable_id:[3;24],executable_len:1234,executable_blake3:[4;32],approved_sid:sid.clone(),deadline_ms:1000,memory_limit:64*1024*1024,max_source_bytes:1024,max_decoded_bytes:1024};
 let id=HandleIdentity{wire:[3;24],len:1234};
 assert!(reference.matches_facts(&id,&[4;32],&sid,"synthetic-root-id"));
 let original_ref=reference.local_publication_reference().unwrap();let shared=reference.shared_publication_reference().unwrap();
 let mut newer=reference.clone();newer.package_generation+=1;assert_ne!(newer.local_publication_reference().unwrap(),original_ref);
 let mut device=reference.clone();device.install_root_identity="other-device-root".into();device.executable_id=[8;24];device.approved_sid[12]^=1;
 assert_ne!(device.local_publication_reference().unwrap(),original_ref);assert_eq!(device.shared_publication_reference().unwrap(),shared);
 device.shared_publication_generation+=1;assert_ne!(device.shared_publication_reference().unwrap(),shared);
 assert!(!reference.matches_facts(&id,&[9;32],&sid,"synthetic-root-id"));
 assert!(!reference.matches_facts(&id,&[4;32],&sid,"other-root"));
 assert!(!reference.matches_facts(&HandleIdentity{wire:[5;24],len:1234},&[4;32],&sid,"synthetic-root-id"));
 let mut wrong_sid=sid.clone();wrong_sid[12]^=1;assert!(!reference.matches_facts(&id,&[4;32],&wrong_sid,"synthetic-root-id"));
 let mut invalid=reference.clone();invalid.approved_sid[8]=1;assert!(!invalid.valid());
 invalid=reference.clone();invalid.package_generation=0;assert!(!invalid.valid());
 invalid=reference.clone();invalid.install_root=std::path::PathBuf::from(r"D:\fixture\..\other");assert!(!invalid.valid());
}
