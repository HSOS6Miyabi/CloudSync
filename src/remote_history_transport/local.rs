//! Windows Local transport: actual native same-volume no-copy primitives.
//! No provider is marked Qualified here; caller needs scoped measured
//! capabilities and journal-armed single-use operation tickets.
use super::*;
use crate::managed_local_security as security;
use crate::remote_history_journal::{FreshHistoryRootReservation,HistoryJournal,HistoryDirectoryReservation};
use crate::remote_store::{Store,direct_local_path_lease,local_path,direct_local_file_id};
use cloudsync_base::remote_history::{archive_path,HISTORY_ROOT};
use anyhow::{Context,bail};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},os::windows::fs::OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};

const MARKER:&str=".cloudsync-history-owner-v1";
const MAX_MARKER:u64=1024;
const MAX_HISTORY_ENTRIES:usize=1_000_000;
#[derive(Clone,Copy)]
enum LocalOwnedNamespace { History, Trash }
impl LocalOwnedNamespace {
 fn directory(self)->&'static str {match self{Self::History=>HISTORY_ROOT,Self::Trash=>".cloudsync-trash"}}
 fn marker(self)->&'static str { match self{Self::History=>MARKER,Self::Trash=>".cloudsync-trash-owner-v1"} }
 fn label(self)->&'static str {match self{Self::History=>"history",Self::Trash=>"trash"}}
 fn marker_relative(self)->String {format!("{}/{}",self.directory(),self.marker())}
}
fn marker_prefix(namespace:LocalOwnedNamespace,scope:[u8;32],owner:[u8;32])->String{
 format!("CloudSync remote {} marker v1\nscope={}\nowner={}\nnonce=",namespace.label(),::hex::encode(scope),::hex::encode(owner))
}
fn marker_bytes(namespace:LocalOwnedNamespace,scope:[u8;32],owner:[u8;32],nonce:&str)->Result<Vec<u8>>{
 ensure!(scope!=[0;32]&&owner!=[0;32]&&!nonce.is_empty()&&nonce.len()<=128&&nonce.bytes().all(|b|b.is_ascii_hexdigit()),"invalid history marker reservation");
 Ok(format!("{}{nonce}\n",marker_prefix(namespace,scope,owner)).into_bytes())
}
fn root_for(store:&Store)->Result<PathBuf>{
 let Store::Local(root)=store else{bail!("native local history adapter unavailable")};
 ensure!(root.is_absolute()&&root.canonicalize()?==*root,"local history root not canonical");
 security::ordinary(root,true)?;security::local_ntfs(root)?;Ok(root.clone())
}
fn absent(path:&Path)->Result<bool>{
 match path.symlink_metadata(){Ok(_)=>Ok(false),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),Err(e)=>Err(e.into())}
}
fn open_observe(path:&Path)->Result<File>{
 security::ordinary(path,false)?;
 let f=OpenOptions::new().access_mode(FILE_GENERIC_READ)
   .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
   .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
 security::locked_path_matches(&f,path)?;Ok(f)
}
/// The final native mutation uses a very short no-write/no-delete-sharing
/// handle, sharing readers. No payload read, waiting or retry under it.
fn open_mutation(path:&Path)->Result<File>{
 security::ordinary(path,false)?;
 let f=OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE)
   .share_mode(FILE_SHARE_READ)
   .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
 security::locked_path_matches(&f,path)?;Ok(f)
}
fn receipt(file:&File,relative:&str)->Result<HistoryObjectReceipt>{
 let id=direct_local_file_id(file)?;
 let version=cloudsync_transfer_io::source::ordinary_generation_handle(file)?;
 let size=file.metadata()?.len();
 let out=HistoryObjectReceipt{relative:relative.into(),object_id:id,object_version:version,stored_bytes:Some(size)};
 out.validate()?;Ok(out)
}
/// Private shared primitive, never a user-facing or journal authorization.
/// Typed callers hold actual namespace root/marker leases and qualify both
/// exact parent ledgers before this helper; no fallback copy or overwrite.
/// All parent leases remain held over single native rename and readback.
fn move_exact_leaf(root:&Path,source_rel:&str,target_rel:&str,
 source_parent:Option<&str>,target_parent:&str,expected_id:&str,expected_version:&str,
 expected_bytes:Option<u64>)->Result<(HistoryObjectReceipt,HistoryObjectReceipt)>{
 ensure!(source_rel.to_lowercase()!=target_rel.to_lowercase(),"native move requires distinct paths");
 let(source,source_parents)=direct_local_path_lease(root,source_rel)?.context("native move source ancestor missing")?;
 let(target,target_parents)=direct_local_path_lease(root,target_rel)?.context("native move target ancestor missing")?;
 let sid=crate::model::ordinary_directory_full_identity_handle(source_parents.last().context("native source parent")?)?;
 let tid=crate::model::ordinary_directory_full_identity_handle(target_parents.last().context("native target parent")?)?;
 ensure!(source_parent.is_none_or(|p|p==sid)&&tid==target_parent&&absent(&target)?,
  "native move parent changed or destination occupied");
 let file=open_mutation(&source)?;
 let old=receipt(&file,source_rel)?;
 ensure!(old.object_id==expected_id&&old.object_version==expected_version&&expected_bytes.is_none_or(|v|old.stored_bytes==Some(v)),
  "native move source generation changed");
 security::locked_path_matches(&file,&source)?;
 security::rename_locked(&file,&target)?;
 security::locked_path_matches(&file,&target)?;
 ensure!(direct_local_file_id(&file)?==old.object_id,"native move physical identity changed");
 let held=receipt(&file,target_rel)?;
 drop(file);
 crate::model::sync_dir(source.parent().context("native source parent path")?)?;
 crate::model::sync_dir(target.parent().context("native destination parent path")?)?;
 ensure!(absent(&source)?,"native move original path not absent");
 let file=open_observe(&target)?;
 let object=receipt(&file,target_rel)?;
 security::locked_path_matches(&file,&target)?;
 ensure!(object==held&&object.object_id==old.object_id&&object.stored_bytes==old.stored_bytes,
  "native move post-dispatch generation or extent changed");
 Ok((old,object))
}

/// Shared single-file native irreversible disposition. The caller provides
/// the actual held namespace/parent qualification and an armed exact ticket;
/// this helper itself cannot authorize deletion and never uses OS recycle,
/// recursive deletion, payload copies or retries.
fn delete_exact_leaf(root:&Path,relative:&str,expected_parent:&str,
 expected_id:&str,expected_version:&str,expected_bytes:Option<u64>)->Result<HistoryObjectReceipt>{
 let(path,parents)=direct_local_path_lease(root,relative)?.context("permanent leaf ancestor absent")?;
 ensure!(crate::model::ordinary_directory_full_identity_handle(parents.last().context("permanent held parent")?)?==expected_parent,
  "permanent leaf parent changed");
 let file=open_mutation(&path)?;let old=receipt(&file,relative)?;
 ensure!(old.object_id==expected_id&&old.object_version==expected_version&&expected_bytes.is_none_or(|n|old.stored_bytes==Some(n)),
  "permanent leaf generation changed");
 security::locked_path_matches(&file,&path)?;
 security::delete_locked(&file)?;drop(file);
 crate::model::sync_dir(path.parent().context("permanent leaf parent path")?)?;
 ensure!(absent(&path)?,"permanent leaf absence unconfirmed");
 Ok(old)
}

/// Create and receive the actual new directory handle atomically. CreateDirectoryW
/// followed by a new path lookup could adopt a same-name replacement in between.
fn create_directory(parent:&File,leaf:&std::ffi::OsStr)->Result<File>{
 use std::{ffi::c_void,os::windows::{ffi::OsStrExt,io::{AsRawHandle,FromRawHandle}},ptr::{null,null_mut}};
 #[repr(C)] struct UnicodeString{length:u16,maximum_length:u16,buffer:*mut u16}
 #[repr(C)] struct ObjectAttributes{length:u32,root:*mut c_void,name:*const UnicodeString,attributes:u32,descriptor:*const c_void,qos:*const c_void}
 #[repr(C)] struct IoStatusBlock{status_or_pointer:usize,information:usize}
 #[link(name="ntdll")] unsafe extern "system"{
  fn NtCreateFile(file:*mut *mut c_void,access:u32,attributes:*const ObjectAttributes,io:*mut IoStatusBlock,
   allocation:*const i64,file_attributes:u32,share:u32,disposition:u32,options:u32,ea:*const c_void,ea_len:u32)->i32;
  fn RtlNtStatusToDosError(status:i32)->u32;
 }
 let _=crate::model::ordinary_directory_full_identity_handle(parent)?;
 let mut name=leaf.encode_wide().collect::<Vec<u16>>();
 ensure!(!name.is_empty()&&name.len()<=255&&!name.contains(&0)&&!name.contains(&(b'/' as u16))&&!name.contains(&(b'\\' as u16))&&leaf!=std::ffi::OsStr::new(".")&&leaf!=std::ffi::OsStr::new(".."),"invalid history directory leaf");
 let len=u16::try_from(name.len()*2)?;let native=UnicodeString{length:len,maximum_length:len,buffer:name.as_mut_ptr()};
 let attrs=ObjectAttributes{length:size_of::<ObjectAttributes>()as u32,root:parent.as_raw_handle(),name:&native,attributes:0x40,descriptor:null(),qos:null()};
 let mut io=IoStatusBlock{status_or_pointer:0,information:0};let mut handle=null_mut();
 // FILE_GENERIC_READ, FILE_SHARE_READ|WRITE, FILE_CREATE,
 // FILE_DIRECTORY_FILE|FILE_SYNCHRONOUS_IO_NONALERT|FILE_OPEN_REPARSE_POINT.
 let status=unsafe{NtCreateFile(&mut handle,FILE_GENERIC_READ,&attrs,&mut io,null(),0x10,FILE_SHARE_READ|FILE_SHARE_WRITE,2,1|32|0x00200000,null(),0)};
 if status!=0{return Err(std::io::Error::from_raw_os_error(unsafe{RtlNtStatusToDosError(status)}as i32).into())}
 ensure!(!handle.is_null(),"native directory create returned no handle");
 let file=unsafe{File::from_raw_handle(handle)};
 ensure!(io.information==2,"native directory create disposition not FILE_CREATED");
 let _=crate::model::ordinary_directory_full_identity_handle(&file)?;Ok(file)
}
/// Marker and exact ancestor handles remain held across the short operation.
struct RootLease{_parents:Vec<File>,_marker:File}
struct NativeNamespaceProof {
 root_id:String,namespace_id:String,marker_id:String,marker_version:String,marker_b3:[u8;32],
}
impl NativeNamespaceProof {
 fn into_history(self)->ScopeProof {ScopeProof{root_id:self.root_id,history_folder_id:self.namespace_id,marker_id:self.marker_id,marker_version:self.marker_version,marker_b3:self.marker_b3}}
}
fn inspect_namespace_marker(namespace:LocalOwnedNamespace,root:&Path,scope:[u8;32],owner:[u8;32],expected_nonce:Option<&str>)->Result<(NativeNamespaceProof,RootLease)>{
 let marker_rel=namespace.marker_relative();
 let(path,parents)=direct_local_path_lease(root,&marker_rel)?.context("history root parent unavailable")?;
 let mut marker=OpenOptions::new().access_mode(FILE_GENERIC_READ)
   .share_mode(FILE_SHARE_READ)
   .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
 security::locked_path_matches(&marker,&path)?;
 let before=receipt(&marker,&marker_rel)?;
 ensure!(before.stored_bytes.is_some_and(|n|n<=MAX_MARKER),"history marker too large");
 let mut bytes=Vec::new();(&mut marker).take(MAX_MARKER+1).read_to_end(&mut bytes)?;
 let after=receipt(&marker,&marker_rel)?;
 ensure!(before==after&&before.stored_bytes==Some(bytes.len()as u64),"history marker changed");
 let prefix=marker_prefix(namespace,scope,owner);let value=std::str::from_utf8(&bytes)?;
 let nonce=value.strip_prefix(&prefix).and_then(|v|v.strip_suffix('\n')).context("history marker owner/scope differs")?;
 ensure!(marker_bytes(namespace,scope,owner,nonce)?==bytes&&expected_nonce.is_none_or(|n|n==nonce),"history marker nonce differs");
 let proof=NativeNamespaceProof{root_id:crate::model::ordinary_directory_full_identity(root)?,
   namespace_id:crate::model::ordinary_directory_full_identity(path.parent().context("owned marker parent")?)?,
   marker_id:before.object_id,marker_version:before.object_version,marker_b3:*blake3::hash(&bytes).as_bytes()};
 Ok((proof,RootLease{_parents:parents,_marker:marker}))
}
fn inspect_marker(root:&Path,scope:[u8;32],owner:[u8;32],expected_nonce:Option<&str>)->Result<(ScopeProof,RootLease)>{
 let (native,lease)=inspect_namespace_marker(LocalOwnedNamespace::History,root,scope,owner,expected_nonce)?;
 Ok((native.into_history(),lease))
}
/// Pure observation before the journal reserves a new root. No create/open
/// existing marker as owner. Exact current root generation accompanies absence.
fn observe_fresh_namespace(store:&Store,namespace:LocalOwnedNamespace)->Result<Option<String>>{
 let root=root_for(store)?;
 let(path,_parents)=direct_local_path_lease(&root,namespace.directory())?.context("owned root ancestor unavailable")?;
 if absent(&path)?{Ok(Some(crate::model::ordinary_directory_full_identity(&root)?))}else{Ok(None)}
}
pub(crate) fn observe_fresh_root(store:&Store)->Result<Option<String>>{
 observe_fresh_namespace(store,LocalOwnedNamespace::History)
}
/// Caller retains the armed ticket for its journal CAS. Create-only native
/// directory+marker, no adoption or cleanup of uncertain existing evidence.
fn create_fresh_namespace(store:&Store,namespace:LocalOwnedNamespace,scope:[u8;32],owner:[u8;32],root_id:&str,nonce:&str)->Result<NativeNamespaceProof>{
 let root=root_for(store)?;
 let(path,parents)=direct_local_path_lease(&root,namespace.directory())?.context("owned root ancestor unavailable")?;
 let parent=parents.last().context("history root held parent")?;
 ensure!(crate::model::ordinary_directory_full_identity_handle(parent)?==root_id&&absent(&path)?,"history fresh root no longer absent/exact");
 let created=create_directory(parent,path.file_name().context("history root leaf")?)?;
 let history_id=crate::model::ordinary_directory_full_identity_handle(&created)?;
 ensure!(crate::model::ordinary_directory_full_identity(&path)?==history_id,"new history directory path differs from returned native handle");
 let marker_rel=namespace.marker_relative();
 let(marker_path,_history_parents)=direct_local_path_lease(&root,&marker_rel)?.context("fresh history directory unavailable")?;
 ensure!(crate::model::ordinary_directory_full_identity(&path)?==history_id,"fresh history directory replaced");
 let bytes=marker_bytes(namespace,scope,owner,nonce)?;
 let mut marker=security::open_move_locked(&marker_path,true)?;
 let id=direct_local_file_id(&marker)?;
 marker.write_all(&bytes)?;marker.sync_all()?;drop(marker);
 crate::model::sync_dir(&path)?;crate::model::sync_dir(&root)?;
 let(proof,_lease)=inspect_namespace_marker(namespace,&root,scope,owner,Some(nonce))?;
 ensure!(proof.root_id==root_id&&proof.namespace_id==history_id&&proof.marker_id==id,"fresh history root receipt changed");
 Ok(proof)
}
pub(crate) fn create_fresh_root(store:&Store,ticket:&FreshHistoryRootReservation)->Result<ScopeProof>{
 Ok(create_fresh_namespace(store,LocalOwnedNamespace::History,ticket.scope(),ticket.owner(),ticket.root_id(),ticket.marker_nonce())?.into_history())
}
/// Reconcile only a known pending root creation with exact nonce. Caller
/// must compare to its armed SQL reservation; never discover/adopt by name.
pub(crate) fn inspect_reserved_root(store:&Store,scope:[u8;32],owner:[u8;32],root_id:&str,nonce:&str)->Result<ScopeProof>{
 let root=root_for(store)?;
 let(proof,_lease)=inspect_marker(&root,scope,owner,Some(nonce))?;
 ensure!(proof.root_id==root_id,"reserved history root changed");Ok(proof)
}
pub(crate) struct LocalHistoryTransport{root:PathBuf,proof:ScopeProof,scope:[u8;32],owner:[u8;32]}
impl LocalHistoryTransport{
 pub(crate) fn open(store:&Store,journal:&HistoryJournal,proof:&ScopeProof,scope:[u8;32],owner:[u8;32])->Result<Self>{
  journal.require_owned_root(proof)?;
  let root=root_for(store)?;
  let(current,_lease)=inspect_marker(&root,scope,owner,None)?;
  ensure!(&current==proof,"owned history root generation changed");
  Ok(Self{root,proof:proof.clone(),scope,owner})
 }
 fn lease(&self)->Result<RootLease>{
  let(actual,lease)=inspect_marker(&self.root,self.scope,self.owner,None)?;
  ensure!(actual==self.proof,"owned history marker/root changed");Ok(lease)
 }
 fn source_path(&self,relative:&str)->Result<PathBuf>{
  // Validate logical user path independent of generated history notation.
  let _=archive_path(relative,0)?;
  local_path(&self.root,relative)
 }
 fn archive_path(&self,relative:&str)->Result<PathBuf>{
  let tail=relative.strip_prefix(&format!("{HISTORY_ROOT}/")).context("archive outside owned root")?;
  ensure!(tail!=MARKER&&!tail.is_empty()&&crate::model::valid_path(tail)&&!crate::model::has_reserved_dot_segment(tail),"not a history file leaf");
  local_path(&self.root,relative)
 }
 fn verify_directory(&self,journal:&HistoryJournal,relative:&str)->Result<String>{
  journal.require_owned_root(&self.proof)?;
  if relative.is_empty(){return Ok(self.proof.history_folder_id.clone());}
  ensure!(crate::model::valid_path(relative)&&!crate::model::has_reserved_dot_segment(relative)&&relative.split('/').count()<=128,"invalid archive directory");
  let mut parent=self.proof.history_folder_id.clone();let mut current=String::new();
  for segment in relative.split('/'){
    if !current.is_empty(){current.push('/');}current.push_str(segment);
    let p=local_path(&self.root,&format!("{HISTORY_ROOT}/{current}"))?;
    let id=crate::model::ordinary_directory_full_identity(&p)?;
    journal.require_directory(&self.proof,&current,&id,&parent)?;parent=id;
  }
  Ok(parent)
 }
 fn verify_archive_parent(&self,journal:&HistoryJournal,relative:&str)->Result<String>{
  let tail=relative.strip_prefix(&format!("{HISTORY_ROOT}/")).context("archive outside history root")?;
  self.verify_directory(journal,tail.rsplit_once('/').map_or("",|(parent,_)|parent))
 }
 /// Positive absence under a held, exactly bound parent before journaling.
 pub(crate) fn observe_fresh_directory(&self,journal:&HistoryJournal,relative:&str)->Result<Option<String>>{
  ensure!(crate::model::valid_path(relative)&&!crate::model::has_reserved_dot_segment(relative),"invalid history directory");
  let _owner=self.lease()?;let full=format!("{HISTORY_ROOT}/{relative}");
  let(path,parents)=direct_local_path_lease(&self.root,&full)?.context("history directory parent missing")?;
  let parent=self.verify_directory(journal,relative.rsplit_once('/').map_or("",|(p,_)|p))?;
  ensure!(crate::model::ordinary_directory_full_identity_handle(parents.last().context("held history parent")?)?==parent,"history directory parent identity changed");
  Ok(absent(&path)?.then_some(parent))
 }
 pub(crate) fn create_owned_directory(&self,journal:&HistoryJournal,ticket:&HistoryDirectoryReservation)->Result<String>{
  self.require_ticket(ticket.scope(),ticket.owner())?;
  let relative=ticket.relative();
  let _owner=self.lease()?;let full=format!("{HISTORY_ROOT}/{relative}");
  let(path,parents)=direct_local_path_lease(&self.root,&full)?.context("history directory parent unavailable")?;
  let held=parents.last().context("held archive parent")?;
  let parent=self.verify_directory(journal,relative.rsplit_once('/').map_or("",|(p,_)|p))?;
  ensure!(parent==ticket.parent_id()&&crate::model::ordinary_directory_full_identity_handle(held)?==parent&&absent(&path)?,"history directory create target/parent differs");
  let created=create_directory(held,path.file_name().context("history directory leaf")?)?;
  let id=crate::model::ordinary_directory_full_identity_handle(&created)?;
  ensure!(crate::model::ordinary_directory_full_identity(&path)?==id,"new history child name changed");
  crate::model::sync_dir(path.parent().context("archive child parent")?)?;Ok(id)
 }
 fn observe(&self,relative:&str,path:&Path,journal:Option<&HistoryJournal>)->Result<Option<HistoryObjectReceipt>>{
  let _owner=self.lease()?;
  let Some((actual,_parents))=direct_local_path_lease(&self.root,relative)? else{return Ok(None)};
  ensure!(&actual==path,"history observation path changed");
  if let Some(journal)=journal{let parent=self.verify_archive_parent(journal,relative)?;ensure!(crate::model::ordinary_directory_full_identity_handle(_parents.last().context("archive parent")?)?==parent,"archive observation parent changed");}
  if absent(path)?{return Ok(None)}
  let f=open_observe(path)?;let r=receipt(&f,relative)?;
  security::locked_path_matches(&f,path)?;
  ensure!(receipt(&f,relative)?==r,"history observation changed");Ok(Some(r))
 }
 fn require_ticket(&self,scope:[u8;32],owner:[u8;32])->Result<()>{
  ensure!(scope==self.scope&&owner==self.owner,"history armed ticket scope changed");Ok(())
 }
}
impl HistoryTransport for LocalHistoryTransport{
 fn root(&self)->&ScopeProof{&self.proof}
 fn scope(&self)->[u8;32]{self.scope}
 fn owner(&self)->[u8;32]{self.owner}
 fn observe_original(&self,relative:&str)->Result<Option<HistoryObjectReceipt>>{self.observe(relative,&self.source_path(relative)?,None)}
 fn observe_archive(&self,journal:&HistoryJournal,relative:&str)->Result<Option<HistoryObjectReceipt>>{self.observe(relative,&self.archive_path(relative)?,Some(journal))}
 fn list_complete(&self,journal:&HistoryJournal)->Result<Vec<HistoryObjectReceipt>>{
  let _owner=self.lease()?;journal.require_owned_root(&self.proof)?;
  // Two bounded metadata observations. Not a content hash or snapshot, and
  // not a license to delete a newly arriving entry. Every later mutation
  // rechecks durable receipt and exact held native generation.
  fn census(this:&LocalHistoryTransport,journal:&HistoryJournal,inside:&str,depth:usize,rows:&mut Vec<HistoryObjectReceipt>,seen:&mut usize)->Result<()>{
   ensure!(depth<=128,"history census depth exceeds bound");
   let relative=if inside.is_empty(){HISTORY_ROOT.to_owned()}else{format!("{HISTORY_ROOT}/{inside}")};
   let expected=this.verify_directory(journal,inside)?;
   let(folder,_parents)=direct_local_path_lease(&this.root,&relative)?.context("history census parent unavailable")?;
   let held=crate::model::ordinary_directory_lease(&folder)?;
   ensure!(crate::model::ordinary_directory_full_identity_handle(&held)?==expected,"history census directory changed");
   for entry in fs::read_dir(&folder)?{
    let entry=entry?;let leaf=entry.file_name().into_string().map_err(|_|anyhow::anyhow!("non-Unicode history entry"))?;
    if inside.is_empty()&&leaf==MARKER{continue;}
    *seen=seen.checked_add(1).context("history census count overflow")?;
    ensure!(*seen<=MAX_HISTORY_ENTRIES,"history census count exceeds bound");
    let child=if inside.is_empty(){leaf}else{format!("{inside}/{leaf}")};
    ensure!(crate::model::valid_path(&child)&&!crate::model::has_reserved_dot_segment(&child),"unrecognized history entry");
    let child_rel=format!("{HISTORY_ROOT}/{child}");
    if entry.file_type()?.is_dir(){census(this,journal,&child,depth+1,rows,seen)?;}
    else{rows.push(this.observe_archive(journal,&child_rel)?.context("history census file vanished")?);}
   }
   ensure!(crate::model::ordinary_directory_full_identity(&folder)?==expected,"history census directory replaced");Ok(())
  }
  let read=||->Result<Vec<HistoryObjectReceipt>>{let mut rows=Vec::new();let mut seen=0;census(self,journal,"",0,&mut rows,&mut seen)?;rows.sort_by(|a,b|a.relative.cmp(&b.relative));Ok(rows)};
  let first=read()?;let second=read()?;
  ensure!(first==second,"history census changed; no purge preview");let _=self.lease()?;Ok(second)
 }
 fn move_old(&self,journal:&HistoryJournal,ticket:ArmedHistoryMove,qualification:&QualifiedHistoryMove)->Result<VerifiedNativeArchive>{
  self.require_ticket(ticket.scope(),ticket.owner())?;qualification.require_scope(self.scope)?;journal.require_owned_root(&self.proof)?;
  let intent=ticket.intent();
  ensure!(matches!(intent.after,crate::remote_history_journal::AfterArchive::Replace),"only replacement creates history; deletion uses separate recycle route");
  ensure!(archive_path(&intent.original_relative,intent.unix_ms)?==intent.archive_relative,"archive path differs from armed intent");
  let _owner=self.lease()?;
  let _=self.source_path(&intent.original_relative)?;
  let _=self.archive_path(&intent.archive_relative)?;
  let expected_parent=self.verify_archive_parent(journal,&intent.archive_relative)?;
  let (old,object)=move_exact_leaf(&self.root,&intent.original_relative,&intent.archive_relative,None,
   &expected_parent,&intent.old_id,&intent.old_version,intent.stored_bytes)?;
  let _=self.lease()?;
  let native_move_proof=*blake3::hash(&serde_json::to_vec(&("native-history-move-v1",self.scope,self.owner,ticket.op(),old,&object))?).as_bytes();
  Ok(VerifiedNativeArchive{object,native_move_proof})
 }
 fn purge_version(&self,journal:&HistoryJournal,ticket:ArmedPermanentPurge,qualification:&QualifiedPermanentDelete)->Result<[u8;32]>{
  self.require_ticket(ticket.scope(),ticket.owner())?;qualification.require_scope(self.scope)?;journal.require_owned_root(&self.proof)?;
  let _owner=self.lease()?;let old=ticket.record();
  let _=self.archive_path(&old.archive_relative)?;
  let expected_parent=self.verify_archive_parent(journal,&old.archive_relative)?;
  let current=delete_exact_leaf(&self.root,&old.archive_relative,&expected_parent,&old.object_id,&old.object_version,old.stored_bytes)?;
  let _=self.lease()?;
  Ok(*blake3::hash(&serde_json::to_vec(&("native-history-permanent-absence-v1",self.scope,self.owner,ticket.op(),current))?).as_bytes())
 }
}

#[cfg(test)]mod tests{
 use super::*;
 #[test]fn native_history_root_create_receipt_no_adoption()->Result<()>{
  let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("state");
  fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;
  let store=Store::Local(root.clone());let scope=[11;32];let owner=[12;32];
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
  let actual=observe_fresh_root(&store)?.context("fresh root")?;
  let nonce="0123456789abcdef0123456789abcdef";
  journal.reserve_root(&actual,nonce)?;
  let ticket=journal.arm_root_create(&actual,nonce)?;
  let proof=create_fresh_root(&store,&ticket)?;
  journal.verify_created_root(ticket,&proof)?;
  let transport=LocalHistoryTransport::open(&store,&journal,&proof,scope,owner)?;
  assert_eq!(transport.root(),&proof);
  assert!(transport.list_complete(&journal)?.is_empty());
  let parent=transport.observe_fresh_directory(&journal,"Docs")?.context("fresh child")?;
  journal.reserve_directory(&proof,"Docs",&parent)?;
  let ticket=journal.arm_directory_create(&proof,"Docs",&parent)?;
  let id=transport.create_owned_directory(&journal,&ticket)?;
  journal.verify_created_directory(&proof,ticket,&id)?;
  assert!(transport.observe_fresh_directory(&journal,"Docs/Sub")?.is_some());
  fs::create_dir(root.join(HISTORY_ROOT).join("unowned"))?;
  assert!(transport.observe_fresh_directory(&journal,"unowned/Sub").is_err());
  assert!(transport.list_complete(&journal).is_err());
  assert!(observe_fresh_root(&store)?.is_none());
  assert!(inspect_reserved_root(&store,scope,owner,&actual,"fedcba9876543210").is_err());
  Ok(())
 }
}

#[cfg(test)]
#[test]
fn owned_namespace_marker_domains_are_disjoint_and_history_unchanged()->Result<()>{
 let h=marker_bytes(LocalOwnedNamespace::History,[1;32],[2;32],"1234")?;
 let t=marker_bytes(LocalOwnedNamespace::Trash,[1;32],[2;32],"1234")?;
 assert!(h.starts_with(b"CloudSync remote history marker v1\n"));
 assert!(t.starts_with(b"CloudSync remote trash marker v1\n"));
 assert_ne!(h,t);
 assert_ne!(LocalOwnedNamespace::History.marker_relative(),LocalOwnedNamespace::Trash.marker_relative());
 Ok(())
}

#[cfg(test)]
#[test]
fn common_native_move_no_clobber_and_exact_file_identity()->Result<()>{
 let d=tempfile::tempdir()?;let root=d.path().canonicalize()?;
 fs::create_dir(root.join("source"))?;fs::create_dir(root.join("target"))?;
 fs::write(root.join("source/a"),b"synthetic source")?;
 fs::write(root.join("target/a"),b"foreign")?;
 let src=crate::model::ordinary_directory_full_identity(&root.join("source"))?;
 let dst=crate::model::ordinary_directory_full_identity(&root.join("target"))?;
 let f=open_observe(&root.join("source/a"))?;let before=receipt(&f,"source/a")?;drop(f);
 assert!(move_exact_leaf(&root,"source/a","target/a",Some(&src),&dst,&before.object_id,&before.object_version,before.stored_bytes).is_err());
 assert_eq!(fs::read(root.join("target/a"))?,b"foreign");
 assert_eq!(fs::read(root.join("source/a"))?,b"synthetic source");
 assert!(move_exact_leaf(&root,"source/a","target/b",Some(&src),&dst,&before.object_id,"stale",before.stored_bytes).is_err());
 let (old,new)=move_exact_leaf(&root,"source/a","target/b",Some(&src),&dst,&before.object_id,&before.object_version,before.stored_bytes)?;
 assert_eq!(old.object_id,new.object_id);assert_eq!(old.stored_bytes,new.stored_bytes);
 assert_eq!(fs::read(root.join("target/b"))?,b"synthetic source");
 assert!(!root.join("source/a").exists());
 Ok(())
}

#[cfg(test)]
#[test]
fn common_native_permanent_leaf_stale_refuses_unrelated_survives()->Result<()>{
 let d=tempfile::tempdir()?;let root=d.path().canonicalize()?;
 fs::write(root.join("owned.bin"),b"owned synthetic bytes")?;
 fs::write(root.join("foreign.bin"),b"foreign")?;
 let parent=crate::model::ordinary_directory_full_identity(&root)?;
 let file=open_observe(&root.join("owned.bin"))?;let expected=receipt(&file,"owned.bin")?;drop(file);
 assert!(delete_exact_leaf(&root,"owned.bin",&parent,&expected.object_id,"stale",expected.stored_bytes).is_err());
 assert_eq!(fs::read(root.join("owned.bin"))?,b"owned synthetic bytes");
 assert_eq!(delete_exact_leaf(&root,"owned.bin",&parent,&expected.object_id,&expected.object_version,expected.stored_bytes)?,expected);
 assert!(absent(&root.join("owned.bin"))?);
 assert_eq!(fs::read(root.join("foreign.bin"))?,b"foreign");
 Ok(())
}
