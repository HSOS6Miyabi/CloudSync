//! Narrow native same-stage replacement candidate. No Win32 rename/ACL
//! algorithms live here; reuse the shared security and source proof APIs.
//! No file content is written, copied or unlinked. Scope caller owns a
//! durable shared state.db connection and must project the receipt to Index.
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize,de::DeserializeOwned};
use std::{fs::{self,File,OpenOptions},os::windows::fs::{OpenOptionsExt,MetadataExt},path::{Path,PathBuf}};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_READ_ATTRIBUTES,FILE_LIST_DIRECTORY,
    FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,
};
use crate::{managed_local_security as security,model, native_replacement_journal::{ReplacementJournal,Phase}};
use cloudsync_transfer_io::source::{StableSource,ContentDigest};

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryWitness{path:String,id:String,acl:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileWitness{
    id:String,full_id:String,legacy_key:String,acl:String,bytes:u64,b3:String,
    #[serde(default,skip_serializing_if="Option::is_none")] generation:Option<String>,
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
pub enum StageLocation{
    #[default] Work,TargetParent,
    // Client finished its existing work-stage download before exact apply.
    // The locator key is derived from target/new B3, not from the unique
    // replacement operation ID; a repeated download never reuses a receipt.
    ClientDownload([u8;32]),
}
impl StageLocation{
    fn is_work(&self)->bool{*self==Self::Work}
    fn leaf(self,op:&str)->String{match self{
        Self::Work=>format!("upload-{op}"),
        Self::ClientDownload(key)=>format!("download-{}",blake3::Hash::from_bytes(key).to_hex()),
        Self::TargetParent=>format!(".cloudsync-localapply-stage-{op}.tmp"),
    }}
    fn quarantine_leaf(self,op:&str)->String{match self{
        Self::Work|Self::ClientDownload(_)=>format!("replace-quarantine-{op}"),
        Self::TargetParent=>format!(".cloudsync-localapply-quarantine-{op}.tmp"),
    }}
    fn path(self,target:&Path,work:&Path,stage_leaf:&str)->Result<PathBuf>{
        Ok(match self{Self::Work|Self::ClientDownload(_)=>work.join(stage_leaf),
            Self::TargetParent=>target.parent().context("replacement stage parent missing")?.join(stage_leaf)})
    }
}
/// Actual immutable standalone root-control authority, obtained once from
/// the already-held marker and positive durable marker digest of the owner.
/// It is not another filesystem lock or an arbitrary caller-supplied work
/// directory. The app owns the same state.db and full family/marker binding.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeStandaloneControlProof{
    root_full:String,control_full:String,marker_full:String,marker_b3:String,
}
impl NativeStandaloneControlProof{
    pub fn from_held_marker(root:&Path,marker:&File,expected_b3:&str)->Result<Self>{
        use std::io::{Read,Seek,SeekFrom};
        ensure!(hex(expected_b3,64),"standalone replacement marker digest invalid");
        let root=root.canonicalize()?;let control=root.join(".cloudsync-direct");let path=control.join("owner.json");
        let r=ordinary_directory(&root)?;let w=ordinary_directory(&control)?;
        security::private_dir(&control)?;security::private_file_locked(marker)?;security::locked_path_matches(marker,&path)?;
        let mut reader=marker;reader.seek(SeekFrom::Start(0))?;
        let mut bytes=Vec::new();reader.take(4097).read_to_end(&mut bytes)?;
        ensure!(bytes.len()<=4096&&blake3::hash(&bytes).to_hex().as_str()==expected_b3,"standalone replacement owner marker bytes changed");
        let value:serde_json::Value=serde_json::from_slice(&bytes)?;
        ensure!(value.get("version").and_then(serde_json::Value::as_u64)==Some(2)
            &&value.get("role").and_then(serde_json::Value::as_str)==Some("standalone-local-processor")
            &&value.get("binding").and_then(serde_json::Value::as_str).is_some_and(|v|hex(v,64)),"standalone replacement marker role unknown");
        Ok(Self{root_full:model::ordinary_directory_full_identity_handle(&r)?,
            control_full:model::ordinary_directory_full_identity_handle(&w)?,
            marker_full:security::full_file_identity_handle(marker)?,marker_b3:expected_b3.into()})
    }
}
#[derive(Clone,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
enum ReplacementControl{
    #[default] WorkspaceWork,
    Standalone(NativeStandaloneControlProof),
}
impl ReplacementControl{
    fn is_workspace(&self)->bool{matches!(self,Self::WorkspaceWork)}
    fn verify_paths(&self,root:&Path,work:&Path,root_handle:&File,work_handle:&File)->Result<()>{
        ensure!(work.parent()==Some(root),"replacement control outside actual root");
        match self{
            Self::WorkspaceWork=>ensure!(work.file_name().and_then(|v|v.to_str())==Some(model::WORK),"replacement work scope changed"),
            Self::Standalone(proof)=>{
                ensure!(work.file_name().and_then(|v|v.to_str())==Some(".cloudsync-direct")&&native_id(&proof.marker_full)&&hex(&proof.marker_b3,64)
                    &&model::ordinary_directory_full_identity_handle(root_handle)?==proof.root_full
                    &&model::ordinary_directory_full_identity_handle(work_handle)?==proof.control_full,"standalone replacement control identity changed");
            }
        }Ok(())
    }
}

/// Metadata produced by an actual completed provider download/decoder.
/// Logical size/BLAKE3 already live in the sealed native FileWitness; never
/// duplicate or copy payload. The remote basis is bound to the exact canonical
/// reservation metadata, not re-inferred from a provider path on restart.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDownloadProjection{
    remote_basis_b3:String,stored_bytes:u64,codec:String,
}
impl NativeDownloadProjection{
    fn from_verified_remote(remote:&impl Serialize,stored_bytes:u64,codec:&str)->Result<Self>{
        let result=Self{remote_basis_b3:blake3::hash(&serde_json::to_vec(remote)?).to_hex().to_string(),
            stored_bytes,codec:codec.into()};
        result.validate()?;Ok(result)
    }
    fn validate(&self)->Result<()>{
        ensure!(hex(&self.remote_basis_b3,64)&&matches!(self.codec.as_str(),
            "plain"|"gzip"|"zstd"|"crypt"|"gzip+crypt"|"zstd+crypt"),"invalid native download projection metadata");
        Ok(())
    }
    pub fn stored_bytes(&self)->u64{self.stored_bytes}
    pub fn codec(&self)->&str{&self.codec}
}
// The state.db receipt must identify the exact client Apply, including
// old index metadata. On restart after derived Index commit the positive
// history row is independently matched; pathname presence never suffices.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientReplacementProjection{pending_b3:String,old_wire_b3:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReplacementIntent{
    version:u32,scope:String,op:String,target:String,
    #[serde(default,skip_serializing_if="StageLocation::is_work")] stage_location:StageLocation,
    root:DirectoryWitness,work:DirectoryWitness,parents:Vec<DirectoryWitness>,
    #[serde(default,skip_serializing_if="ReplacementControl::is_workspace")] control:ReplacementControl,
    stage_leaf:String,quarantine_leaf:String,history_leaf:String,
    old:FileWitness,new:FileWitness,old_acl:security::HistoryAclTransition,
    #[serde(default,skip_serializing_if="Option::is_none")] download_projection:Option<NativeDownloadProjection>,
    #[serde(default,skip_serializing_if="Option::is_none")] client_projection:Option<ClientReplacementProjection>,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReplacementReceipt{
    intent_b3:String,target:String,old_history_leaf:String,old_archived:FileWitness,new_visible:FileWitness,
}
/// Actual durable native replacement event for a standalone processor. This
/// is a historical positive commit receipt, not an assertion that a later
/// external modification still has the same bytes. The caller projects the
/// mounted logical representation in its existing state.db.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct NativeStandaloneWireReceipt{
 scope:String,op:String,target:String,receipt_b3:String,
 prior_native:String,prior_wire_len:u64,prior_wire_b3:String,
 wire_native:String,wire_len:u64,wire_b3:String,
}
impl NativeStandaloneWireReceipt{
 pub fn scope(&self)->&str{&self.scope}
 pub fn op(&self)->&str{&self.op}
 pub fn target(&self)->&str{&self.target}
 pub fn receipt_b3(&self)->&str{&self.receipt_b3}
 pub fn prior_native(&self)->&str{&self.prior_native}
 pub fn prior_wire_len(&self)->u64{self.prior_wire_len}
 pub fn prior_wire_b3(&self)->&str{&self.prior_wire_b3}
 pub fn wire_native(&self)->&str{&self.wire_native}
 pub fn wire_len(&self)->u64{self.wire_len}
 pub fn wire_b3(&self)->&str{&self.wire_b3}
}
fn present(p:&Path)->Result<bool>{
    match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}
}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn native_id(s:&str)->bool{s.split_once(':').is_some_and(|(v,i)|hex(v,16)&&hex(i,32))}
fn leaf(s:&str)->bool{model::valid_path(s)&&!s.contains('/')&&s.len()<=240}
fn utf8(p:&Path)->Result<String>{Ok(p.to_str().context("native replacement Unicode path unavailable")?.to_owned())}
fn ordinary_directory(p:&Path)->Result<File>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink()&&m.file_attributes()&0x400==0,"replacement directory is not ordinary");
    security::local_ntfs(p)?;
    let f=OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|0x00020000)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    ensure!(model::ordinary_handle_identity(&f,true)?==security::identity(p,true)?,
        "replacement directory handle/path generation mismatch");
    Ok(f)
}
fn retained_directory(p:&Path,cloud_root:Option<&Path>)->Result<(File,String)>{
    let Some(root)=cloud_root else{
        let f=ordinary_directory(p)?;
        let id=model::ordinary_handle_identity(&f,true)?;
        return Ok((f,id));
    };
    let m=fs::symlink_metadata(p)?;
    let is_reparse=m.file_attributes()&0x400!=0;
    ensure!(m.is_dir()&&!m.file_type().is_symlink()&&(!is_reparse||crate::cloud_native::owned_root(root).unwrap_or(false)),
        "replacement directory is not ordinary");
    security::local_ntfs(p)?;
    let f=OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|0x00020000)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    if is_reparse{
        ensure!(model::has_cloud_filter_tag(&f),"replacement directory is not ordinary");
    }
    let id=model::directory_handle_identity_in_cloud_root(&f,root)?;
    Ok((f,id))
}
impl DirectoryWitness{
    fn capture(p:&Path)->Result<Self>{
        let f=ordinary_directory(p)?;
        Ok(Self{path:utf8(p)?,id:model::ordinary_handle_identity(&f,true)?,
            acl:security::wps_replace_directory_acl(&f)?})
    }
    fn capture_retained(p:&Path,cloud_root:Option<&Path>)->Result<Self>{
        let (f,id)=retained_directory(p,cloud_root)?;
        let acl=match cloud_root{
            Some(root)=>security::wps_replace_directory_acl_in_cloud_root(&f,root)?,
            None=>security::wps_replace_directory_acl(&f)?,
        };
        Ok(Self{path:utf8(p)?,id,acl})
    }
    fn open(&self)->Result<File>{
        let p=Path::new(&self.path);let f=ordinary_directory(p)?;
        ensure!(model::ordinary_handle_identity(&f,true)?==self.id&&security::wps_replace_directory_acl(&f)?==self.acl,
            "replacement directory identity/ACL changed");
        Ok(f)
    }
    fn open_retained(&self,cloud_root:Option<&Path>)->Result<File>{
        let p=Path::new(&self.path);let (f,id)=retained_directory(p,cloud_root)?;
        let acl=match cloud_root{
            Some(root)=>security::wps_replace_directory_acl_in_cloud_root(&f,root)?,
            None=>security::wps_replace_directory_acl(&f)?,
        };
        ensure!(id==self.id&&acl==self.acl,
            "replacement directory identity/ACL changed");
        Ok(f)
    }
}
// Only native file-open boundaries of an exact replacement witness use
// this conversion. Retain the actual OS cause; no generic IO, schema, ACL,
// identity or ambiguous rename error can become a retryable file-local HOLD.
fn replacement_file_open_error(error:anyhow::Error)->anyhow::Error{
    match cloudsync_transfer_io::source::deferred_error(error.as_ref()){
        Some(cloudsync_transfer_io::source::UploadSourceError::Busy)=>
            error.context(cloudsync_transfer_io::source::UploadSourceError::Busy),
        _=>error,
    }
}
impl FileWitness{
    fn observe(p:&Path,bytes:u64,b3:&str,prior_id:Option<&str>)->Result<Self>{
        Self::observe_inner(p,bytes,b3,prior_id,false)
    }
    // Only existing-target reservation admission. An ordinary shared read
    // does not prove that a foreign handle allows DELETE access. The native
    // move handle is opened with READ|WRITE|DELETE sharing, bound to the
    // exact old object/ACL, then closed *before* digesting or network work.
    // This is a current capability observation, never a future move permit.
    fn observe_replaceable(p:&Path,bytes:u64,b3:&str,prior_id:&str)->Result<Self>{
        security::take_over_from_administrators(p,bytes,b3,prior_id)?;
        Self::observe_inner(p,bytes,b3,Some(prior_id),true)
    }
    fn observe_inner(p:&Path,bytes:u64,b3:&str,prior_id:Option<&str>,probe_move:bool)->Result<Self>{
        ensure!(hex(b3,64),"invalid replacement B3");
        let held=StableSource::open(p)?;
        ensure!(held.len()==bytes&&prior_id.is_none_or(|k|held.legacy_file_key()==k),"replacement basis identity/length differs");
        let f=if probe_move{security::open_history_move_file(p).map_err(|error|{
            // A real sharing/lock violation is retryable. Permission or
            // identity/ACL errors are not reclassified as an occupied file.
            match cloudsync_transfer_io::source::deferred_error(error.as_ref()){
                Some(cloudsync_transfer_io::source::UploadSourceError::Busy)=>
                    anyhow::Error::from(cloudsync_transfer_io::source::UploadSourceError::Busy),
                _=>error,
            }
        })?}else{held.open_reader()?};
        let mut result=Self{id:security::locked_id(&f)?,full_id:security::full_file_identity_handle(&f)?,
            legacy_key:held.legacy_file_key().to_owned(),acl:security::acl_fingerprint_handle(&f)?,
            bytes,b3:b3.to_owned(),generation:None};
        result.verify_handle(&f,&result.acl)?;
        // Preserve the previous ordinary shared-file path unchanged. For
        // preflight, drop DELETE access before full B3 and verify ACL/ID
        // again using the ordinary shared reader, not a second move probe.
        let f=if probe_move{drop(f);None}else{Some(f)};
        held.verify_no_body_content(ContentDigest::new(bytes,blake3::Hash::from_hex(b3)?))?;
        let f=match f{Some(f)=>f,None=>held.open_reader()?};
        result.verify_handle(&f,&result.acl)?;security::locked_path_matches(&f,p)?;
        result.generation=cloudsync_transfer_io::source::ordinary_generation_handle(&f).ok();
        held.verify_unchanged()?;
        Ok(result)
    }
    fn verify_handle(&self,f:&File,acl:&str)->Result<()>{
        ensure!(native_id(&self.full_id)&&security::locked_id(f)?==self.id
            &&security::full_file_identity_handle(f)?==self.full_id&&security::acl_fingerprint_handle(f)?==acl
            &&f.metadata()?.len()==self.bytes,"replacement native identity/ACL/extent differs");
        Ok(())
    }
    // Never read the body of a foreign same-name/same-byte candidate.
    fn acquire(&self,p:&Path,acl:&str,move_access:bool)->Result<(StableSource,File)>{
        let held=StableSource::open(p)?;
        let f=if move_access{security::open_history_move_file(p).map_err(replacement_file_open_error)?}else{held.open_reader()?};
        self.verify_handle(&f,acl)?;security::locked_path_matches(&f,p)?;
        ensure!(held.legacy_file_key()==self.legacy_key&&held.len()==self.bytes,"replacement source guard differs");
        held.verify_no_body_content(ContentDigest::new(self.bytes,blake3::Hash::from_hex(&self.b3)?))?;
        self.verify_handle(&f,acl)?;security::locked_path_matches(&f,p)?;
        Ok((held,f))
    }
    // Reuse the already-verified share-all B3 when the exact NTFS kernel
    // generation witness (USN + FileId + extent + timestamps + links=1) is
    // unchanged; otherwise fall back to full share-all B3 verification.
    fn acquire_verified_for_create(&self,p:&Path)->Result<(StableSource,File)>{
        if let Some(expected_gen)=self.generation.as_deref(){
            let held=StableSource::open(p).map_err(|e|replacement_file_open_error(e.into()))?;
            let f=held.open_reader().map_err(|e|replacement_file_open_error(e.into()))?;
            self.verify_handle(&f,&self.acl)?;security::locked_path_matches(&f,p)?;
            ensure!(held.legacy_file_key()==self.legacy_key&&held.len()==self.bytes,"replacement source guard differs");
            if cloudsync_transfer_io::source::ordinary_generation_handle(&f).ok().as_deref()==Some(expected_gen){
                held.verify_unchanged().map_err(|e|replacement_file_open_error(e.into()))?;
                return Ok((held,f))
            }
        }
        self.acquire(p,&self.acl,false)
    }
    fn with_acl(&self,acl:&str)->Self{let mut out=self.clone();out.acl=acl.to_owned();out}
}

/// Verified same-inode move of an ordinary retained local version. This does
/// not copy content, grant generic pathname mutation authority, or acquire a
/// write fence during body verification. The caller owns the durable intent
/// and supplies its exact scope/owner check and pre-dispatch arm.
pub struct NativeRetainedMove{
    destination:PathBuf,source:StableSource,full:String,legacy:String,bytes:u64,b3:String,
}
impl NativeRetainedMove{
    pub fn verify_current(&self,destination:&Path,full:&str,old:&model::Entry)->Result<()>{
        ensure!(self.destination==destination&&self.full==full&&self.legacy==old.file_key
            &&self.bytes==old.size&&self.b3==old.hash,"retained move witness differs");
        self.source.verify_unchanged()?;
        ensure!(self.source.cached_ordinary_native_id().as_deref()==Some(full),"retained move destination changed");
        Ok(())
    }
}
fn retained_directory_chain(root:&Path,path:&Path,cloud_root:Option<&Path>)->Result<Vec<DirectoryWitness>>{
    let parent=path.parent().context("retained parent unavailable")?;
    ensure!(parent.starts_with(root),"retained path outside owned root");
    let mut paths=Vec::new();let mut cur=parent;
    loop{
        paths.push(cur);
        if cur==root{break}
        cur=cur.parent().context("retained root ancestor unavailable")?;
        ensure!(paths.len()<64,"retained directory chain too deep");
    }
    paths.into_iter().rev().map(|p|DirectoryWitness::capture_retained(p,cloud_root)).collect()
}
/// The exact workspace native journal's internal old-version location.
/// Generic Workspace::path deliberately rejects .cloudsync-work. Never
/// relax it or admit an arbitrary internal path: only this fixed retired
/// UUID leaf beneath the already registered, verified work directory may
/// be resolved by a caller that has a matching native replacement receipt.
pub fn retained_archive_path(w:&model::Workspace,name:&str)->Result<PathBuf>{
    let nonce=name.strip_prefix(&format!("{}/retired-",model::WORK)).context("retained native archive name invalid")?;
    ensure!(hex(nonce,32),"retained native archive UUID invalid");
    w.verify()?;
    ensure!(w.work.parent()==Some(w.root.as_path())&&w.work.file_name().and_then(|v|v.to_str())==Some(model::WORK),
        "retained native archive workspace control differs");
    let held=ordinary_directory(&w.work)?;
    ensure!(model::ordinary_handle_identity(&held,true)?==security::identity(&w.work,true)?,
        "retained native archive directory changed");
    w.verify()?;
    Ok(w.work.join(format!("retired-{nonce}")))
}
/// No native movement of an uncertain or foreign source, even if the
/// replacement bytes and name are identical. An unverified postcondition
/// leaves the already-armed durable operation for exact restart inspection.
pub fn move_verified_retained_ordinary(w:&model::Workspace,from:&str,to:&str,
    full:&str,old:&model::Entry,owner:&dyn Fn()->Result<()>,arm:&dyn Fn()->Result<()>)->Result<NativeRetainedMove>{
    owner()?;w.verify()?;
    ensure!(native_id(full)&&old.kind=="file"&&old.valid()&&!old.file_key.is_empty(),"retained old proof invalid");
    let resolve_source=||->Result<PathBuf>{
        if from.starts_with(&format!("{}/",model::WORK)){retained_archive_path(w,from)}
        else{w.path(from)}
    };
    let from_path=resolve_source()?;let to_path=w.path(to)?;
    ensure!(from_path!=to_path,"retained source/destination alias");
    let cloud_root=crate::cloud_native::owned_root(&w.root).unwrap_or(false).then_some(w.root.as_path());
    let from_chain=retained_directory_chain(&w.root,&from_path,cloud_root)?;
    let to_chain=retained_directory_chain(&w.root,&to_path,cloud_root)?;
    let verify_paths=||->Result<()>{
        w.verify()?;
        ensure!(resolve_source()?==from_path&&w.path(to)?==to_path,"retained workspace path changed");
        for dir in from_chain.iter().chain(&to_chain){let _=dir.open_retained(cloud_root)?;}
        Ok(())
    };
    let guard=StableSource::open(&from_path)?;
    ensure!(guard.cached_ordinary_native_id().as_deref()==Some(full)&&guard.legacy_file_key()==old.file_key
        &&guard.len()==old.size,"retained old source is not the recorded native object");
    let file=security::open_history_move_file_in_cloud_root(&from_path,cloud_root).map_err(replacement_file_open_error)?;
    let acl=security::acl_fingerprint_handle(&file)?;let id=security::locked_id(&file)?;
    ensure!(security::full_file_identity_handle(&file)?==full&&file.metadata()?.len()==old.size,
        "retained move handle is not the recorded old object");
    security::locked_path_matches_in_cloud_root(&file,&from_path,cloud_root)?;
    // Native proof rejects foreign generations before the only body read.
    guard.verify_no_body_content(ContentDigest::new(old.size,blake3::Hash::from_hex(&old.hash)?))?;
    guard.verify_unchanged()?;owner()?;verify_paths()?;
    let dest=to_chain.last().context("retained destination directory witness missing")?;
    let parent=dest.open_retained(cloud_root)?;
    ensure!(!present(&to_path)?,"retained destination already occupied");
    arm()?;guard.verify_unchanged()?;owner()?;verify_paths()?;
    // No network, digest or retry sleeps under the narrowly scoped write
    // fence. Readers remain permitted. The source file handle itself was
    // opened with full R/W/D sharing and the rename never overwrites.
    let fence=guard.acquire_replacement_write_fence()?;
    security::locked_path_matches_in_cloud_root(&file,&from_path,cloud_root)?;
    ensure!(security::full_file_identity_handle(&file)?==full&&file.metadata()?.len()==old.size,
        "retained source changed at final dispatch");
    if let Some(root)=cloud_root{
        security::rename_into_verified_directory_in_cloud_root(&file,&parent,to_path.file_name().context("retained leaf missing")?,
            &id,&acl,&dest.id,Some(&dest.acl),root)?;
    }else{
        security::rename_into_verified_directory(&file,&parent,to_path.file_name().context("retained leaf missing")?,
            &id,&acl,&dest.id,Some(&dest.acl))?;
    }
    security::locked_path_matches_in_cloud_root(&file,&to_path,cloud_root)?;
    let published=StableSource::open(&to_path)?;
    ensure!(published.cached_ordinary_native_id().as_deref()==Some(full)&&published.legacy_file_key()==old.file_key
        &&published.len()==old.size,"retained destination identity differs");
    published.verify_unchanged()?;
    drop(fence);drop(guard);
    owner()?;verify_paths()?;
    let receipt=NativeRetainedMove{destination:to_path,source:published,full:full.into(),
        legacy:old.file_key.clone(),bytes:old.size,b3:old.hash.clone()};
    receipt.verify_current(&receipt.destination,full,old)?;
    Ok(receipt)
}

pub struct ReplacementPaths{target:PathBuf,stage:PathBuf,quarantine:PathBuf,archive:PathBuf}
/// Backend-neutral reservation. Remote/representation evidence is supplied
/// by the authoritative driver as its concrete serializable exact revision;
/// no provider API or credential is stored by this native layer.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReplacementReservation<R>{
    scope:String,op:String,target:String,
    root:DirectoryWitness,work:DirectoryWitness,parents:Vec<DirectoryWitness>,
    #[serde(default,skip_serializing_if="ReplacementControl::is_workspace")] control:ReplacementControl,
    stage_leaf:String,quarantine_leaf:String,history_leaf:String,
    old:FileWitness, remote:R,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeBoundCandidate{
    reservation_b3:String,physical:String,private_acl:String,parent:DirectoryWitness,
    // Only an alias filter; never substitutes for full physical/ACL proof.
    #[serde(default,skip_serializing_if="Option::is_none")] scan_key:Option<String>,
}
impl NativeBoundCandidate{
    pub fn physical(&self)->&str{&self.physical}
    pub fn private_acl(&self)->&str{&self.private_acl}
    pub fn scan_key(&self)->Option<&str>{self.scan_key.as_deref()}
    pub fn matches_bound_identity(&self,id:&str,acl:&str)->bool{
        self.physical==id&&self.private_acl==acl
    }
}
/// Exact reserved existing-target operation, for an independently owned
/// acknowledged logical write source. Construction does not confer generic
/// replace permission: the app must match this reservation in the same
/// durable state authority before native source creation.
#[derive(Clone,Debug)]
pub struct NativeReplacementSourceAdmission{scope:String,op:String,target:String,reserved_b3:String,old_native:String}
impl NativeReplacementSourceAdmission{
    pub fn scope(&self)->&str{&self.scope}
    pub fn op(&self)->&str{&self.op}
    pub fn target(&self)->&str{&self.target}
    pub fn reservation_b3(&self)->&str{&self.reserved_b3}
    pub fn old_native(&self)->&str{&self.old_native}
}
impl<R:Serialize> NativeReplacementReservation<R>{
    pub fn capture(root:&Path,work:&Path,scope:&str,op:&str,target:&str,history_id:&str,
        old:&model::Entry,remote:R,owner:&dyn Fn()->Result<()>)->Result<Self>{
        Self::capture_control(root,work,scope,op,target,history_id,old,remote,ReplacementControl::WorkspaceWork,owner)
    }
    /// Same native replacement state machine and same target-parent stage;
    /// only its actual qualified old-generation private control location
    /// differs. The standalone owner retains the marker capability and calls
    /// require_standalone_control on every loaded reservation/intent.
    pub fn capture_standalone(root:&Path,scope:&str,op:&str,target:&str,history_id:&str,
        old:&model::Entry,remote:R,proof:&NativeStandaloneControlProof,owner:&dyn Fn()->Result<()>)->Result<Self>{
        Self::capture_control(root,&root.join(".cloudsync-direct"),scope,op,target,history_id,old,remote,ReplacementControl::Standalone(proof.clone()),owner)
    }
    /// Standalone existing mounted admission must also match its prior
    /// durable full native stored identity. The capture already verifies
    /// old stored extent/B3 under a real native source guard; do not add
    /// another whole-file proof or infer identity from a legacy key alone.
    pub fn capture_standalone_exact_old(root:&Path,scope:&str,op:&str,target:&str,history_id:&str,
        old:&model::Entry,expected_native:&str,remote:R,proof:&NativeStandaloneControlProof,owner:&dyn Fn()->Result<()>)->Result<Self>{
        ensure!(native_id(expected_native),"standalone prior native identity invalid");
        let reservation=Self::capture_standalone(root,scope,op,target,history_id,old,remote,proof,owner)?;
        ensure!(reservation.old.full_id==expected_native,"standalone replacement prior full native identity differs");Ok(reservation)
    }
    pub fn require_standalone_control(&self,proof:&NativeStandaloneControlProof)->Result<()>{
        ensure!(self.control==ReplacementControl::Standalone(proof.clone()),"standalone replacement owner proof differs");Ok(())
    }
    fn capture_control(root:&Path,work:&Path,scope:&str,op:&str,target:&str,history_id:&str,
        old:&model::Entry,remote:R,control:ReplacementControl,owner:&dyn Fn()->Result<()>)->Result<Self>{
        owner()?;
        ensure!(old.kind=="file"&&old.valid()&&!old.file_key.is_empty()&&hex(history_id,32)
            &&hex(scope,64)&&hex(op,64)&&model::valid_path(target),"invalid replacement reservation");
        let root=root.canonicalize()?;let work=work.canonicalize()?;
        if control.is_workspace(){
            ensure!(work.parent()==Some(&root)&&work.file_name().and_then(|v|v.to_str())==Some(model::WORK),"invalid replacement owner work");
        }else{
            let r=ordinary_directory(&root)?;let w=ordinary_directory(&work)?;
            control.verify_paths(&root,&work,&r,&w)?;
        }
        let active=root.join(target.replace('/',std::path::MAIN_SEPARATOR_STR));
        ensure!(active.canonicalize()?==active&&!active.starts_with(&work),"replacement target scope differs");
        let mut parents=vec![DirectoryWitness::capture(&root)?];let mut cursor=root.clone();
        let parts=target.split('/').collect::<Vec<_>>();
        for part in &parts[..parts.len()-1]{cursor.push(part);parents.push(DirectoryWitness::capture(&cursor)?);}
        let reservation=Self{scope:scope.into(),op:op.into(),target:target.into(),
            root:DirectoryWitness::capture(&root)?,work:DirectoryWitness::capture(&work)?,parents,control,
            stage_leaf:StageLocation::TargetParent.leaf(op),quarantine_leaf:StageLocation::TargetParent.quarantine_leaf(op),
            history_leaf:format!("retired-{history_id}"),old:FileWitness::observe_replaceable(&active,old.size,&old.hash,&old.file_key)?,remote};
        let paths=reservation.qualified_paths(owner)?;
        ensure!(!present(&paths.stage)?&&!present(&paths.quarantine)?&&!present(&paths.archive)?,"reserved replacement name already occupied");
        Ok(reservation)
    }
    pub fn standalone_source_admission(&self,proof:&NativeStandaloneControlProof,expected_old_native:&str)->Result<NativeReplacementSourceAdmission>{
        self.require_standalone_control(proof)?;
        ensure!(self.old.full_id==expected_old_native,"standalone source old native proof differs");
        Ok(NativeReplacementSourceAdmission{scope:self.scope.clone(),op:self.op.clone(),target:self.target.clone(),
            reserved_b3:self.digest()?,old_native:self.old.full_id.clone()})
    }
    pub fn reserve_name(&self,journal:&mut ReplacementJournal)->Result<()>{journal.reserve_name(&self.op,&self.target,self)}
    /// The actual candidate returned by create/open_bound_candidate is in
    /// this exact target parent. Expose its companion quarantine locator to
    /// the caller's metadata owner without a second ancestry scan or copied
    /// driver-specific naming rules. No namespace operation occurs here.
    pub fn bound_quarantine_path(&self,stage:&Path)->Result<PathBuf>{
        let parent=Path::new(&self.parents.last().context("replacement candidate parent absent")?.path);
        ensure!(stage.parent()==Some(parent)&&stage.file_name().and_then(|n|n.to_str())==Some(self.stage_leaf.as_str()),"replacement candidate locator differs");
        Ok(parent.join(&self.quarantine_leaf))
    }
    pub fn op(&self)->&str{&self.op}
    fn digest(&self)->Result<String>{Ok(blake3::hash(&serde_json::to_vec(self)?).to_hex().to_string())}
    fn qualified_paths(&self,owner:&dyn Fn()->Result<()>)->Result<ReplacementPaths>{
        owner()?;let r=self.root.open()?;let w=self.work.open()?;
        let root=Path::new(&self.root.path);let work=Path::new(&self.work.path);
        self.control.verify_paths(root,work,&r,&w)?;drop(r);drop(w);
        ensure!(hex(&self.scope,64)&&hex(&self.op,64)&&model::valid_path(&self.target)
            &&self.stage_leaf==StageLocation::TargetParent.leaf(&self.op)
            &&self.quarantine_leaf==StageLocation::TargetParent.quarantine_leaf(&self.op)
            &&hex(self.history_leaf.strip_prefix("retired-").unwrap_or_default(),32),"replacement reservation scope changed");
        let target=root.join(self.target.replace('/',std::path::MAIN_SEPARATOR_STR));
        let mut chain=vec![DirectoryWitness::capture(root)?];let mut cursor=root.to_owned();
        let parts=self.target.split('/').collect::<Vec<_>>();
        for part in &parts[..parts.len()-1]{cursor.push(part);chain.push(DirectoryWitness::capture(&cursor)?);}
        ensure!(chain==self.parents&&target.parent()==Some(&cursor)&&!target.starts_with(work),"replacement reserved parent generation changed");
        let stage=StageLocation::TargetParent.path(&target,work,&self.stage_leaf)?;
        let quarantine=StageLocation::TargetParent.path(&target,work,&self.quarantine_leaf)?;
        Ok(ReplacementPaths{target,stage,quarantine,archive:work.join(&self.history_leaf)})
    }
    /// Only after metadata-only reserve_name committed. Old source is held
    /// shared for this short create; no lock is retained across the GET.
    pub fn create_candidate(&self,journal:&mut ReplacementJournal,owner:&dyn Fn()->Result<()>)
        ->Result<(cloudsync_transfer_io::file::Exclusive,NativeBoundCandidate,PathBuf)>
        where R:DeserializeOwned+PartialEq{
        let (saved,bound,phase)=journal.inspect_candidate::<Self,NativeBoundCandidate>(&self.op,&self.target)?;
        ensure!(&saved==self&&bound.is_none()&&phase==-2,"replacement name reservation absent or already bound");
        let paths=self.qualified_paths(owner)?;
        ensure!(!present(&paths.stage)?&&!present(&paths.quarantine)?&&!present(&paths.archive)?,"replacement own name occupied");
        let (held,old)=self.old.acquire_verified_for_create(&paths.target)?;
        let file=security::create_private_final_replacement_stage_io(&old,&paths.target,&paths.stage,&self.old.full_id,&self.old.acl)?;
        held.verify_unchanged()?;
        self.qualified_paths(owner)?;
        let candidate=NativeBoundCandidate{reservation_b3:self.digest()?,physical:security::full_file_identity_handle(&file)?,
            private_acl:security::acl_fingerprint_handle(&file)?,parent:DirectoryWitness::capture(paths.stage.parent().context("stage parent missing")?)?,
            scan_key:Some(model::ordinary_handle_identity(&file,false)?)};
        ensure!(candidate.physical!=self.old.full_id,"replacement candidate aliases old generation");
        journal.bind_candidate(&self.op,&self.target,self,&candidate)?;
        Ok((file,candidate,paths.stage))
    }
    /// Reopen the exact durable CandidateBound object between independent
    /// requests (e.g. Server chunk upload). No ownership from path spelling,
    /// no replay after sealing or unknown physical creation.
    pub fn open_bound_candidate(&self,journal:&ReplacementJournal,owner:&dyn Fn()->Result<()>)
        ->Result<(cloudsync_transfer_io::file::Exclusive,NativeBoundCandidate,PathBuf)>
        where R:DeserializeOwned+PartialEq{
        let(saved,bound,phase)=journal.inspect_candidate::<Self,NativeBoundCandidate>(&self.op,&self.target)?;
        ensure!(&saved==self&&phase==-1,"replacement candidate is not durably bound and writable");
        let bound=bound.context("bound replacement candidate missing")?;
        let paths=self.qualified_paths(owner)?;
        let file=security::reopen_private_replacement_stage_io(&paths.stage,&bound.physical,&bound.private_acl)?;
        self.verify_private_candidate(&bound,&paths.stage,&file,owner)?;
        Ok((file,bound,paths.stage))
    }
    /// Known-unpublished retention cleanup after caller independently
    /// proves no pending/committed index effect. Only the exact private
    /// bound candidate may be disposed, never the old user generation.
    /// Crash after disposition but before journal settlement remains HOLD;
    /// pathname absence alone cannot fabricate the terminal receipt.
    pub fn discard_bound_unpublished(&self,journal:&mut ReplacementJournal,
        expected_id:&str,expected_acl:&str,owner:&dyn Fn()->Result<()>)->Result<()>
        where R:DeserializeOwned+PartialEq{
        let (file,bound,path)=self.open_bound_candidate(journal,owner)?;
        ensure!(bound.matches_bound_identity(expected_id,expected_acl),"replacement discard owner differs");
        let paths=self.qualified_paths(owner)?;
        ensure!(paths.stage==path&&!present(&paths.quarantine)?&&!present(&paths.archive)?,
            "replacement discard has prior publication evidence; retain");
        self.verify_private_candidate(&bound,&path,&file,owner)?;
        security::delete_locked(&file)?;
        drop(file);
        ensure!(!present(&path)?,"replacement discard name not proven absent");
        self.qualified_paths(owner)?;
        let discard=serde_json::json!({
            "kind":"native-held-unpublished-disposition-v1",
            "reservation":self.digest()?,
            "physical":expected_id,
            "private_acl":expected_acl,
            "path":utf8(&path)?,
            "actual_disposition_succeeded":true,
            "exact_name_observed_absent":true
        });
        journal.abandon_bound_unpublished(&self.op,&self.target,self,&bound,&discard)
    }
    pub fn require_remote(&self,remote:&R)->Result<()> where R:PartialEq{
        ensure!(&self.remote==remote,"replacement remote descriptor changed");
        Ok(())
    }
    pub fn history_leaf(&self)->&str{&self.history_leaf}
    /// Existing actual old generation, already verified by native reservation.
    /// A derived retention journal can persist this identity without reading
    /// its content a second time. Not permission to move any later path.
    pub fn retained_old_native(&self,old:&model::Entry)->Result<&str>{
        ensure!(self.control.is_workspace()&&old.kind=="file"&&old.file_key==self.old.legacy_key
            &&old.size==self.old.bytes&&old.hash==self.old.b3&&native_id(&self.old.full_id),
            "retained old generation differs from native reservation");
        Ok(&self.old.full_id)
    }
    /// The actual old native object was captured with full B3, and the
    /// already-durable bound operation must archive that SAME inode. This
    /// can avoid a redundant payload copy of an independently confirmed
    /// prior revision. No namespace mutation occurs here; seal still
    /// rechecks the old actual content before the short final rename fence.
    pub fn prove_bound_old_retention(&self,journal:&ReplacementJournal,bound:&NativeBoundCandidate,
        bytes:u64,b3:&str,legacy_key:&str,owner:&dyn Fn()->Result<()>)->Result<()>
        where R:DeserializeOwned+PartialEq{
        ensure!(self.old.bytes==bytes&&self.old.b3==b3&&self.old.legacy_key==legacy_key,"retained prior revision differs from captured old native content");
        let(saved,actual,phase)=journal.inspect_candidate::<Self,NativeBoundCandidate>(&self.op,&self.target)?;
        ensure!(&saved==self&&actual.as_ref()==Some(bound)&&phase==-1,"retained old object lacks exact durable bound operation");
        let paths=self.qualified_paths(owner)?;
        ensure!(!present(&paths.quarantine)?&&!present(&paths.archive)?,"reserved old retention destination changed");
        let stable=StableSource::open(&paths.target)?;let file=stable.open_reader()?;
        ensure!(stable.legacy_file_key()==legacy_key&&stable.len()==bytes,"retained old object generation changed");
        self.old.verify_handle(&file,&self.old.acl)?;
        security::locked_path_matches(&file,&paths.target)?;stable.verify_unchanged()?;
        Ok(())
    }
    pub fn remote_basis(&self)->&R{&self.remote}
    /// Return the physical candidate extent only if this exact journal
    /// operation owns the actual native file. A missing candidate is legal
    /// only before creation or after publication was armed.
    pub fn candidate_extent(&self,journal:&ReplacementJournal,w:&model::Workspace,phase:i64,
        owner:&dyn Fn()->Result<()>)->Result<Option<u64>>{
        let paths=self.qualified_paths(owner)?;
        match fs::symlink_metadata(&paths.stage){
            Ok(_)=>{
                ensure!(phase>=-1&&phase<=3,"unexpected candidate in replacement phase");
                // The generic canonical JSON reservation is used by both
                // scanner and Server. No second native recognition algorithm.
                ensure!(recognize_target_parent_candidate(journal,w,&paths.stage,owner)?==NativeCandidateProvenance::OwnedActive,
                    "replacement quota candidate not owned; retain");
                let source=StableSource::open(&paths.stage)?;let bytes=source.len();source.verify_unchanged()?;
                ensure!(recognize_target_parent_candidate(journal,w,&paths.stage,owner)?==NativeCandidateProvenance::OwnedActive,
                    "replacement quota candidate changed");
                Ok(Some(bytes))
            }
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>{
                ensure!(phase==-2||phase>=3,"bound replacement candidate missing; retain");
                Ok(None)
            }
            Err(error)=>Err(error.into()),
        }
    }
    pub fn verify_private_candidate(&self,candidate:&NativeBoundCandidate,path:&Path,file:&File,owner:&dyn Fn()->Result<()>)->Result<()>{
        let paths=self.qualified_paths(owner)?;
        ensure!(paths.stage==path&&candidate.reservation_b3==self.digest()?
            &&candidate.parent==DirectoryWitness::capture(path.parent().context("candidate parent unavailable")?)?
            &&security::full_file_identity_handle(file)?==candidate.physical&&security::acl_fingerprint_handle(file)?==candidate.private_acl,
            "bound replacement candidate changed");
        security::locked_path_matches(file,path)
    }
    /// Only an opaque live exact native discard receipt can release a
    /// Bound candidate before sealing. Verify parent and absence again.
    pub fn abandon_bound_unpublished(&self,journal:&mut ReplacementJournal,bound:&NativeBoundCandidate,
        discard:&crate::owned_native_final_stage::NativeDiscardWitness,owner:&dyn Fn()->Result<()>)->Result<()>
        where R:DeserializeOwned+PartialEq{
        let(saved,actual,phase)=journal.inspect_candidate::<Self,NativeBoundCandidate>(&self.op,&self.target)?;
        ensure!(&saved==self&&actual.as_ref()==Some(bound)&&phase==-1,"unpublished candidate phase/identity differs");
        let paths=self.qualified_paths(owner)?;
        ensure!(bound.reservation_b3==self.digest()?&&bound.parent==DirectoryWitness::capture(paths.stage.parent().context("candidate parent missing")?)?,
            "unpublished candidate parent differs");
        discard.prove(&paths.stage,&bound.physical)?;
        let proof=serde_json::json!({"native":bound.physical,"reservation":bound.reservation_b3,"absent":true,"native_discard":true});
        journal.abandon_bound_unpublished(&self.op,&self.target,self,bound,&proof)
    }
    /// SDK consumed stream and independently verified physical readback.
    /// Verify actual held full B3 again, then exact old generation under a
    /// share-all StableSource + NTFS USN witness + brief write fence (never
    /// share_mode(0) during whole-file hashing). No payload copy.
    pub fn seal_candidate(&self,journal:&mut ReplacementJournal,bound:&NativeBoundCandidate,
        candidate:&cloudsync_transfer_io::file::Exclusive,digest:&str,len:u64,owner:&dyn Fn()->Result<()>)
        ->Result<NativeReplacementIntent> where R:DeserializeOwned+PartialEq{
        ensure!(hex(digest,64),"replacement sealed digest unqualified");
        Ok(self.seal_candidate_content(journal,bound,candidate,Some(digest),len,None,None,owner)?.0)
    }
    /// Measure the held random-write candidate ONCE under its exclusive handle
    /// (verifying exact extent, EOF, native ID/ACL, and owner proof) and seal
    /// it into the durable replacement intent. Avoids redundant full-file
    /// hashing for raw/no-op random writes. Never trusts a client digest.
    pub fn seal_measured_candidate(&self,journal:&mut ReplacementJournal,bound:&NativeBoundCandidate,
        candidate:&cloudsync_transfer_io::file::Exclusive,len:u64,owner:&dyn Fn()->Result<()>)
        ->Result<(NativeReplacementIntent,String)> where R:DeserializeOwned+PartialEq{
        self.seal_candidate_content(journal,bound,candidate,None,len,None,None,owner)
    }
    /// Multi-request upload already carries a canonical chunk manifest.
    /// One held-stage pass proves *both* each chunk and the whole BLAKE3.
    pub fn seal_candidate_manifest(&self,journal:&mut ReplacementJournal,bound:&NativeBoundCandidate,
        candidate:&cloudsync_transfer_io::file::Exclusive,manifest:&model::Manifest,owner:&dyn Fn()->Result<()>)
        ->Result<NativeReplacementIntent> where R:DeserializeOwned+PartialEq{
        ensure!(manifest.valid(),"invalid replacement manifest");
        Ok(self.seal_candidate_content(journal,bound,candidate,Some(&manifest.hash),manifest.size,Some(manifest),None,owner)?.0)
    }
    /// Called only by a provider owner after exact stored bytes/version and
    /// logical decode completion have been confirmed. Its actual codec and
    /// stored length are sealed in the same durable native intent, before
    /// any rename. Recovery cannot reconstruct these facts from a path.
    pub fn seal_download_candidate(&self,journal:&mut ReplacementJournal,bound:&NativeBoundCandidate,
        candidate:&cloudsync_transfer_io::file::Exclusive,digest:&str,len:u64,
        stored_bytes:u64,codec:&str,owner:&dyn Fn()->Result<()>)
        ->Result<NativeReplacementIntent> where R:DeserializeOwned+PartialEq{
        ensure!(hex(digest,64),"replacement sealed digest unqualified");
        let projection=NativeDownloadProjection::from_verified_remote(&self.remote,stored_bytes,codec)?;
        ensure!(codec!="plain"||stored_bytes==len,"plain download stored/logical extent mismatch");
        Ok(self.seal_candidate_content(journal,bound,candidate,Some(digest),len,None,Some(projection),owner)?.0)
    }
    fn seal_candidate_content(&self,journal:&mut ReplacementJournal,bound:&NativeBoundCandidate,
        candidate:&cloudsync_transfer_io::file::Exclusive,digest:Option<&str>,len:u64,manifest:Option<&model::Manifest>,
        download_projection:Option<NativeDownloadProjection>,owner:&dyn Fn()->Result<()>)->Result<(NativeReplacementIntent,String)> where R:DeserializeOwned+PartialEq{
        let (saved,actual,phase)=journal.inspect_candidate::<Self,NativeBoundCandidate>(&self.op,&self.target)?;
        ensure!(&saved==self&&actual.as_ref()==Some(bound)&&phase==-1,"replacement binding unqualified");
        if let Some(d)=digest{ensure!(hex(d,64),"replacement sealed digest unqualified");}
        let paths=self.qualified_paths(owner)?;
        self.verify_private_candidate(bound,&paths.stage,candidate,owner)?;
        ensure!(candidate.metadata()?.len()==len,"replacement candidate extent differs");
        let verified_digest=if let Some(manifest)=manifest{
            let expected=digest.context("replacement manifest digest missing")?;
            ensure!(manifest.size==len&&manifest.hash==expected,"replacement manifest proof differs");
            model::verify_valid_manifest_stream(candidate.reader(),manifest)?;
            expected.to_owned()
        }else{
            let measured=crate::ordinary_file::copy_checked(&mut candidate.reader(),&mut std::io::sink(),len)?;
            ensure!(measured.size==len,"replacement physical candidate extent differs");
            if let Some(expected)=digest{ensure!(measured.digest==expected,"replacement physical candidate bytes differ");}
            measured.digest
        };
        ensure!(candidate.metadata()?.len()==len,"replacement physical candidate extent changed");
        // Share-all verification of the old visible file: never hold a
        // share_mode(0) lock across whole-file hashing. Require an actual
        // NTFS kernel change witness (USN + FileId + extent + timestamps)
        // and only acquire a brief write-denying fence (RO/shared readers
        // still permitted) for the exact ACL copy and metadata seal.
        let held_old=StableSource::open(&paths.target).map_err(|e|replacement_file_open_error(e.into()))?;
        let old=security::open_history_move_file(&paths.target).map_err(replacement_file_open_error)?;
        self.old.verify_handle(&old,&self.old.acl)?;
        security::locked_path_matches(&old,&paths.target)?;
        ensure!(held_old.legacy_file_key()==self.old.legacy_key&&held_old.len()==self.old.bytes,"replacement old source guard differs");
        let old_gen=cloudsync_transfer_io::source::ordinary_generation_handle(&old).map_err(|e|replacement_file_open_error(e.into()))?;
        if self.old.generation.as_deref()!=Some(old_gen.as_str()){
            held_old.verify_no_body_content(ContentDigest::new(self.old.bytes,blake3::Hash::from_hex(&self.old.b3)?))
                .map_err(|e|replacement_file_open_error(e.into()))?;
            ensure!(cloudsync_transfer_io::source::ordinary_generation_handle(&old).map_err(|e|replacement_file_open_error(e.into()))?==old_gen,
                "replacement old generation changed during share-all verification");
            held_old.verify_unchanged().map_err(|e|replacement_file_open_error(e.into()))?;
        }else{
            held_old.verify_unchanged().map_err(|e|replacement_file_open_error(e.into()))?;
        }
        let fence=held_old.acquire_replacement_write_fence().map_err(|e|replacement_file_open_error(e.into()))?;
        ensure!(cloudsync_transfer_io::source::ordinary_generation_handle(&old).map_err(|e|replacement_file_open_error(e.into()))?==old_gen,
            "replacement old generation changed before ACL seal fence");
        self.old.verify_handle(&old,&self.old.acl)?;
        security::locked_path_matches(&old,&paths.target)?;
        let old_acl=security::history_acl_plan(&old)?;
        self.qualified_paths(owner)?;
        security::finalize_private_replacement_acl(&old,&paths.target,candidate,&paths.stage,
            &self.old.full_id,&self.old.acl,&bound.physical,&bound.private_acl)?;
        let new=FileWitness{id:security::locked_id(candidate)?,full_id:bound.physical.clone(),
            legacy_key:model::file_key(&paths.stage,&candidate.metadata()?),acl:self.old.acl.clone(),bytes:len,b3:verified_digest.clone(),generation:None};
        new.verify_handle(candidate,&self.old.acl)?;
        self.old.verify_handle(&old,&self.old.acl)?;
        ensure!(cloudsync_transfer_io::source::ordinary_generation_handle(&old).map_err(|e|replacement_file_open_error(e.into()))?==old_gen,
            "replacement old generation changed during ACL copy");
        drop(fence);drop(old);drop(held_old);
        let intent=NativeReplacementIntent{version:3,scope:self.scope.clone(),op:self.op.clone(),target:self.target.clone(),
            stage_location:StageLocation::TargetParent,root:self.root.clone(),work:self.work.clone(),parents:self.parents.clone(),control:self.control.clone(),
            stage_leaf:self.stage_leaf.clone(),quarantine_leaf:self.quarantine_leaf.clone(),history_leaf:self.history_leaf.clone(),
            old:self.old.clone(),new,old_acl,download_projection,client_projection:None};
        intent.paths(owner)?;
        journal.seal_candidate(&self.op,&self.target,self,bound,&intent)?;
        Ok((intent,verified_digest))
    }
}
/// Recognition is not an exclusion instruction, deletion right or
/// recovery policy. The caller may skip a proved owned internal object;
/// a same-name stranger or unbound CREATE_NEW gap remains HOLD/retain.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum NativeCandidateProvenance{NotTransactionName,OwnedActive,UnqualifiedRetain}
pub fn is_target_parent_candidate_name(path:&Path)->bool{
    let Some(leaf)=path.file_name().and_then(|s|s.to_str()) else{return false};
    // Ordinary leaf names never allocate a lowercase String.
    if !leaf.as_bytes().first().is_some_and(|b|*b==b'.'){return false}
    let leaf=leaf.to_ascii_lowercase();
    [".cloudsync-localapply-stage-",".cloudsync-localapply-quarantine-"].iter().any(|prefix|
        leaf.strip_prefix(prefix).and_then(|x|x.strip_suffix(".tmp")).is_some_and(|op|hex(op,64)))
}
pub fn inspect_existing_target_parent_candidate(w:&model::Workspace,scope:&str,path:&Path)
    ->Result<NativeCandidateProvenance>{
    if !is_target_parent_candidate_name(path){return Ok(NativeCandidateProvenance::NotTransactionName)}
    let Some(conn)=crate::owned_workspace_state::open_owned_workspace_state(w,false)?
        else{return Ok(NativeCandidateProvenance::UnqualifiedRetain)};
    let Some(journal)=ReplacementJournal::open_existing_module(conn,scope)?
        else{return Ok(NativeCandidateProvenance::UnqualifiedRetain)};
    recognize_target_parent_candidate(&journal,w,path,&||w.verify())
}
pub fn recognize_target_parent_candidate(journal:&ReplacementJournal,w:&model::Workspace,path:&Path,
    owner:&dyn Fn()->Result<()>)->Result<NativeCandidateProvenance>{
    use NativeCandidateProvenance::*;
    owner()?;w.verify()?;
    let Some(leaf)=path.file_name().and_then(|s|s.to_str()) else{return Ok(NotTransactionName)};
    let leaf_lower=leaf.to_ascii_lowercase();
    let(stage,op)=if let Some(op)=leaf_lower.strip_prefix(".cloudsync-localapply-stage-").and_then(|s|s.strip_suffix(".tmp")){
        (true,op)
    }else if let Some(op)=leaf_lower.strip_prefix(".cloudsync-localapply-quarantine-").and_then(|s|s.strip_suffix(".tmp")){
        (false,op)
    }else{return Ok(NotTransactionName)};
    if !hex(op,64){return Ok(NotTransactionName)}
    let Some(target)=journal.lookup_active_target(op)? else{return Ok(UnqualifiedRetain)};
    // WPS exact remote basis is already canonical serde_json::Value.
    let (reservation,bound,phase)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(op,&target)?;
    let paths=reservation.qualified_paths(owner)?;
    if reservation.root.path!=utf8(&w.root)?||reservation.work.path!=utf8(&w.work)?||
        path!=if stage{paths.stage.as_path()}else{paths.quarantine.as_path()}{
        return Ok(UnqualifiedRetain)
    }
    let Some(bound)=bound else{return Ok(UnqualifiedRetain)};
    let (want_id,want_acl)=if stage{
        if phase==-1{(bound.physical.as_str(),bound.private_acl.as_str())}
        else if (0..=3).contains(&phase){(bound.physical.as_str(),reservation.old.acl.as_str())}
        else{return Ok(UnqualifiedRetain)}
    }else if (1..=5).contains(&phase){
        (reservation.old.full_id.as_str(),reservation.old.acl.as_str())
    }else{return Ok(UnqualifiedRetain)};
    let source=match StableSource::open(path){Ok(v)=>v,Err(_)=>return Ok(UnqualifiedRetain)};
    let file=source.open_reader()?;
    // No full payload read during scanning. Physical ownership is separate
    // from logical content verification; the publisher performs full B3.
    if security::full_file_identity_handle(&file)?!=want_id||security::acl_fingerprint_handle(&file)?!=want_acl{
        return Ok(UnqualifiedRetain)
    }
    security::locked_path_matches(&file,path)?;source.verify_unchanged()?;
    reservation.qualified_paths(owner)?;
    Ok(OwnedActive)
}
/// Standalone owner provenance proof for target-parent replacement candidates
/// and quarantines. Never hides a foreign file by name prefix alone; requires
/// matching durable ReplacementJournal row, standalone control proof, exact
/// full native ID, and exact ACL fingerprint.
pub fn recognize_standalone_target_parent_candidate<R:DeserializeOwned+Serialize>(journal:&ReplacementJournal,root:&Path,path:&Path,
    proof:&NativeStandaloneControlProof,owner:&dyn Fn()->Result<()>)->Result<NativeCandidateProvenance>{
    use NativeCandidateProvenance::*;
    owner()?;
    let Some(leaf)=path.file_name().and_then(|s|s.to_str()) else{return Ok(NotTransactionName)};
    let leaf_lower=leaf.to_ascii_lowercase();
    let(stage,op)=if let Some(op)=leaf_lower.strip_prefix(".cloudsync-localapply-stage-").and_then(|s|s.strip_suffix(".tmp")){
        (true,op)
    }else if let Some(op)=leaf_lower.strip_prefix(".cloudsync-localapply-quarantine-").and_then(|s|s.strip_suffix(".tmp")){
        (false,op)
    }else{return Ok(NotTransactionName)};
    if !hex(op,64){return Ok(NotTransactionName)}
    let Some(target)=journal.lookup_active_target(op)? else{return Ok(UnqualifiedRetain)};
    let (reservation,bound,phase)=match journal.inspect_candidate::<NativeReplacementReservation<R>,NativeBoundCandidate>(op,&target){
        Ok(v)=>v,Err(_)=>return Ok(UnqualifiedRetain),
    };
    if reservation.require_standalone_control(proof).is_err(){return Ok(UnqualifiedRetain)}
    let paths=match reservation.qualified_paths(owner){Ok(p)=>p,Err(_)=>return Ok(UnqualifiedRetain)};
    let root_canon=root.canonicalize()?;
    let control=root_canon.join(".cloudsync-direct");
    if reservation.root.path!=utf8(&root_canon)?||reservation.work.path!=utf8(&control)?||
        path!=if stage{paths.stage.as_path()}else{paths.quarantine.as_path()}{
        return Ok(UnqualifiedRetain)
    }
    let Some(bound)=bound else{return Ok(UnqualifiedRetain)};
    let (want_id,want_acl)=if stage{
        if phase==-1{(bound.physical.as_str(),bound.private_acl.as_str())}
        else if (0..=3).contains(&phase){(bound.physical.as_str(),reservation.old.acl.as_str())}
        else{return Ok(UnqualifiedRetain)}
    }else if (1..=5).contains(&phase){
        (reservation.old.full_id.as_str(),reservation.old.acl.as_str())
    }else{return Ok(UnqualifiedRetain)};
    // Use attribute + security-descriptor-only access (FILE_READ_ATTRIBUTES | READ_CONTROL)
    // so provenance verification succeeds even while our own writer holds the
    // exclusive data handle on the active candidate, without ever reading data.
    let file=match OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|0x00020000)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path){
        Ok(f)=>f,Err(_)=>return Ok(UnqualifiedRetain),
    };
    if security::full_file_identity_handle(&file).ok().as_deref()!=Some(want_id)
        ||security::acl_fingerprint_handle(&file).ok().as_deref()!=Some(want_acl){
        return Ok(UnqualifiedRetain)
    }
    if security::locked_path_matches(&file,path).is_err(){
        return Ok(UnqualifiedRetain)
    }
    reservation.qualified_paths(owner)?;
    Ok(OwnedActive)
}
/// Both exact native file generations remain held only through the short
/// derived baseline/index commit. This is not an upload/source lock, and
/// dropping it cannot remove either published file or archive.
pub struct NativeReplacementProjectionHold{
    previous:model::Entry,current:model::Entry,
    _visible:File,_archive:File,
}
impl NativeReplacementProjectionHold{
    pub fn previous(&self)->&model::Entry{&self.previous}
    pub fn current(&self)->&model::Entry{&self.current}
}
pub struct NativeDownloadProjectionHold{
    files:NativeReplacementProjectionHold,metadata:NativeDownloadProjection,
}
impl NativeDownloadProjectionHold{
    pub fn previous(&self)->&model::Entry{self.files.previous()}
    pub fn current(&self)->&model::Entry{self.files.current()}
    pub fn metadata(&self)->&NativeDownloadProjection{&self.metadata}
}
/// Metadata-only full native ID of a resident single-link Cloud Files
/// handle. It does not authorize a path, a pin, a provider reparse tag
/// outside CldFlt, or any data operation. Used at the explicit CF fence.
#[doc(hidden)]
pub fn resident_cf_native_id(file:&File,size:u64)->Result<String>{
        use std::{io,os::windows::io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileBasicInfo,FileIdInfo,FileStandardInfo,
            FileAttributeTagInfo,FILE_BASIC_INFO,FILE_ID_INFO,FILE_STANDARD_INFO,FILE_ATTRIBUTE_TAG_INFO,FILE_ATTRIBUTE_REPARSE_POINT};
        use windows_sys::Win32::System::SystemServices::{IO_REPARSE_TAG_CLOUD,IO_REPARSE_TAG_CLOUD_MASK};
            let mut basic:FILE_BASIC_INFO=unsafe{std::mem::zeroed()};let mut native:FILE_ID_INFO=unsafe{std::mem::zeroed()};
            let mut standard:FILE_STANDARD_INFO=unsafe{std::mem::zeroed()};let mut tag:FILE_ATTRIBUTE_TAG_INFO=unsafe{std::mem::zeroed()};
            let h=file.as_raw_handle() as _;
            if !unsafe{
                GetFileInformationByHandleEx(h,FileBasicInfo,(&mut basic as *mut FILE_BASIC_INFO).cast(),std::mem::size_of::<FILE_BASIC_INFO>() as u32)!=0
                &&GetFileInformationByHandleEx(h,FileIdInfo,(&mut native as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)!=0
                &&GetFileInformationByHandleEx(h,FileStandardInfo,(&mut standard as *mut FILE_STANDARD_INFO).cast(),std::mem::size_of::<FILE_STANDARD_INFO>() as u32)!=0
                &&GetFileInformationByHandleEx(h,FileAttributeTagInfo,(&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)!=0
            }{return Err(io::Error::last_os_error().into())}
            let mut id=format!("{:016x}:",native.VolumeSerialNumber);
            use std::fmt::Write as _;
            for byte in native.FileId.Identifier{write!(&mut id,"{byte:02x}").expect("format native ID");}
            ensure!(native.VolumeSerialNumber!=0&&native.FileId.Identifier!=[0;16]
                &&standard.Directory==0&&standard.DeletePending==0&&standard.NumberOfLinks==1&&standard.EndOfFile>=0
                &&standard.EndOfFile as u64==size&&basic.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT!=0
                &&basic.FileAttributes&(0x1000|0x40000|0x400000)==0
                &&(tag.ReparseTag&!IO_REPARSE_TAG_CLOUD_MASK)==IO_REPARSE_TAG_CLOUD,
                "native Client pinned visible generation differs");
    Ok(id)
}
fn projection_readback(witness:&FileWitness,path:&Path,acl:&str)->Result<(File,model::Entry)>{
    // A short, final read-only publication fence (not used while receiving).
    // Same old history/readback primitive as native Server projection.
    let file=model::open_history_read(path).map_err(replacement_file_open_error)?;
    witness.verify_handle(&file,acl)?;security::locked_path_matches(&file,path)?;
    let before=file.metadata()?;
    let measured=crate::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),witness.bytes)?;
    let after=file.metadata()?;
    ensure!(measured.size==witness.bytes&&measured.digest==witness.b3
        &&before.len()==after.len()&&before.modified()?==after.modified()?,"native download projection bytes changed");
    witness.verify_handle(&file,acl)?;security::locked_path_matches(&file,path)?;
    let modified=after.modified()?.duration_since(std::time::UNIX_EPOCH).ok()
        .map(|d|d.as_nanos().min(u64::MAX as u128)as u64).unwrap_or_default();
    let entry=model::Entry{kind:"file".into(),size:witness.bytes,hash:witness.b3.clone(),
        file_key:witness.legacy_key.clone(),modified,..model::Entry::default()};
    Ok((file,entry))
}
impl NativeReplacementIntent{
    /// Return only a positively committed actual durable receipt for this
    /// exact intent and original standalone marker. No extra body read here:
    /// the native actor already verified old/new identity, extent and B3 at
    /// its physical transaction boundary. Never manufacture a receipt from
    /// current target path existence or a caller-supplied digest.
    pub fn standalone_committed_wire_receipt(&self,journal:&ReplacementJournal,proof:&NativeStandaloneControlProof)->Result<(NativeStandaloneWireReceipt,NativeReplacementReceipt)>{
        self.require_standalone_control(proof)?;
        let record=journal.load::<Self,NativeReplacementReceipt>(&self.op,&self.target)?;
        ensure!(record.intent==*self&&matches!(record.phase,Phase::Committed|Phase::Projected),"standalone native replacement is not positively committed");
        let receipt=record.receipt.context("standalone native replacement receipt absent")?;
        ensure!(receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target&&receipt.new_visible==self.new
            &&receipt.old_archived==self.old.with_acl(&self.old_acl.archive_acl)&&receipt.old_history_leaf==self.history_leaf,
            "standalone native replacement receipt identity differs");
        let wire=NativeStandaloneWireReceipt{
            scope:self.scope.clone(),op:self.op.clone(),target:self.target.clone(),
            receipt_b3:blake3::hash(&serde_json::to_vec(&receipt)?).to_hex().to_string(),
            prior_native:self.old.full_id.clone(),prior_wire_len:self.old.bytes,prior_wire_b3:self.old.b3.clone(),
            wire_native:self.new.full_id.clone(),wire_len:self.new.bytes,wire_b3:self.new.b3.clone()
        };Ok((wire,receipt))
    }
    pub fn require_standalone_control(&self,proof:&NativeStandaloneControlProof)->Result<()>{
        ensure!(self.control==ReplacementControl::Standalone(proof.clone()),"standalone replacement intent owner proof differs");Ok(())
    }
    /// A committed projection is meaningful only for the exact provider
    /// remote basis originally reserved. The caller independently qualifies
    /// this remote generation and the actual visible/archived native files,
    /// then commits its own durable baseline before projected phase.
    pub fn download_projection_for_remote(&self,remote:&impl Serialize)->Result<(&NativeDownloadProjection,u64,&str)>{
        let projection=self.download_projection.as_ref().context("native download projection metadata absent")?;
        projection.validate()?;
        ensure!(projection.remote_basis_b3==blake3::hash(&serde_json::to_vec(remote)?).to_hex().as_str()
            &&(projection.codec!="plain"||projection.stored_bytes==self.new.bytes),"native download projection remote or extent differs");
        Ok((projection,self.new.bytes,&self.new.b3))
    }
    /// Metadata-only summary of a positively committed native receipt. No
    /// claim that a later visible generation is still current. Driver uses it
    /// to construct a pending baseline row, then hold_download_projection
    /// must requalify both actual native files at the durable baseline commit.
    pub fn download_receipt_entry(&self,receipt:&NativeReplacementReceipt,
        remote:&impl Serialize)->Result<model::Entry>{
        self.download_projection_for_remote(remote)?;
        ensure!(receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target
            &&receipt.new_visible==self.new&&receipt.old_archived==self.old.with_acl(&self.old_acl.archive_acl)
            &&receipt.old_history_leaf==self.history_leaf,"native download receipt summary differs");
        Ok(model::Entry{kind:"file".into(),file_key:self.new.legacy_key.clone(),size:self.new.bytes,
            hash:self.new.b3.clone(),..model::Entry::default()})
    }
    /// Shared driver projection after native commit. Provider owner must
    /// independently requalify the exact reserved remote version first.
    /// Read each actual visible/archive generation once under the existing
    /// short publication fence; no extra scan or pathname-only receipt.
    pub fn hold_download_projection(&self,receipt:&NativeReplacementReceipt,w:&model::Workspace,
        remote:&impl Serialize,owner:&dyn Fn()->Result<()>)->Result<NativeDownloadProjectionHold>{
        ensure!(receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target
            &&receipt.new_visible==self.new&&receipt.old_archived==self.old.with_acl(&self.old_acl.archive_acl)
            &&receipt.old_history_leaf==self.history_leaf,"native download projection receipt differs");
        let (metadata,_,_)=self.download_projection_for_remote(remote)?;
        let files=self.hold_projection_files(w,owner)?;
        Ok(NativeDownloadProjectionHold{files,metadata:metadata.clone()})
    }
    /// One independent actual visible/archive readback at the projection
    /// boundary, retaining the exact read-deny-write/delete handles until
    /// the caller's derived index transaction has committed.
    fn hold_projection_files(&self,w:&model::Workspace,owner:&dyn Fn()->Result<()>)->Result<NativeReplacementProjectionHold>{
        w.require_exclusive_owner()?;
        let paths=self.paths(owner)?;
        ensure!(self.root.path==utf8(&w.root)?&&self.work.path==utf8(&w.work)?,"native replacement projection owner differs");
        let (visible,current)=projection_readback(&self.new,&paths.target,&self.new.acl)?;
        let(archive,previous)=projection_readback(&self.old,&paths.archive,&self.old_acl.archive_acl)?;
        security::history_acl_verify(&archive,&self.old_acl)?;
        self.paths(owner)?;w.verify()?;
        Ok(NativeReplacementProjectionHold{previous,current,_visible:visible,_archive:archive})
    }
    fn paths(&self,owner:&dyn Fn()->Result<()>)->Result<ReplacementPaths>{
        owner()?;
        if let Some(projection)=&self.download_projection{
            projection.validate()?;
            ensure!(projection.codec!="plain"||projection.stored_bytes==self.new.bytes,"native download projection extent differs");
        }
        match (self.stage_location,&self.client_projection){
            (StageLocation::ClientDownload(key),Some(c))=>{
                ensure!(self.download_projection.is_none()&&self.control.is_workspace()
                    &&hex(&c.pending_b3,64)&&hex(&c.old_wire_b3,64)
                    &&key==*blake3::hash(format!("{}\0{}",self.target,self.new.b3).as_bytes()).as_bytes(),
                    "replacement client stage/receipt identity differs");
            }
            (StageLocation::ClientDownload(_),None)|(_,Some(_))=>anyhow::bail!("replacement client projection unbound"),
            _=>{}
        }
        ensure!(self.version==3&&hex(&self.scope,64)&&hex(&self.op,64)&&model::valid_path(&self.target)
            &&leaf(&self.stage_leaf)&&leaf(&self.quarantine_leaf)&&leaf(&self.history_leaf)
            &&self.stage_leaf==self.stage_location.leaf(&self.op)
            &&self.quarantine_leaf==self.stage_location.quarantine_leaf(&self.op)
            &&self.history_leaf.starts_with("retired-")
            &&hex(self.history_leaf.strip_prefix("retired-").unwrap_or_default(),32)
            &&self.old.full_id!=self.new.full_id&&self.old.acl==self.new.acl
            &&self.old_acl.original_acl==self.old.acl,"unqualified replacement intent");
        let root_handle=self.root.open()?;let work_handle=self.work.open()?;
        let r=Path::new(&self.root.path);let w=Path::new(&self.work.path);
        self.control.verify_paths(r,w,&root_handle,&work_handle)?;drop(root_handle);drop(work_handle);
        let target=r.join(self.target.replace('/',std::path::MAIN_SEPARATOR_STR));
        let mut chain=Vec::new();let mut cursor=r.to_owned();
        let parts=self.target.split('/').collect::<Vec<_>>();
        chain.push(DirectoryWitness::capture(r)?);
        for part in &parts[..parts.len()-1]{
            cursor.push(part);chain.push(DirectoryWitness::capture(&cursor)?);
        }
        ensure!(chain==self.parents&&target.parent()==Some(cursor.as_path()),"replacement target ancestry changed");
        ensure!(!target.starts_with(w),"replacement target is internal work path");
        let stage=self.stage_location.path(&target,w,&self.stage_leaf)?;
        let quarantine=self.stage_location.path(&target,w,&self.quarantine_leaf)?;
        let paths=ReplacementPaths{target,stage,quarantine,archive:w.join(&self.history_leaf)};
        ensure!(paths.stage!=paths.quarantine&&paths.stage!=paths.archive&&paths.quarantine!=paths.archive,"replacement names alias");
        Ok(paths)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(root:&Path,work:&Path,scope:&str,op:&str,target:&str,history_id:&str,
        old:&model::Entry,new:&model::Entry,expected_stage_full_id:&str,expected_stage_acl:&str,
        owner:&dyn Fn()->Result<()>)->Result<Self>{
        Self::prepare_existing(root,work,scope,op,target,history_id,old,new,expected_stage_full_id,expected_stage_acl,
            StageLocation::Work,None,owner)
    }
    /// Existing, already-completed native client download. The caller
    /// supplies the original held output's full physical ID and ACL,
    /// not evidence obtained merely from a generated pathname after close.
    /// No stage allocation, copy, or permission to change the old pathname
    /// occurs in this preparation. The common journal precedes every move.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_client_download(root:&Path,work:&Path,scope:&str,op:&str,target:&str,history_id:&str,
        old:&model::Entry,new:&model::Entry,expected_stage_full_id:&str,expected_stage_acl:&str,
        pending:&impl Serialize,owner:&dyn Fn()->Result<()>)->Result<Self>{
        let key=*blake3::hash(format!("{target}\0{}",new.hash).as_bytes()).as_bytes();
        let projection=ClientReplacementProjection{
            pending_b3:blake3::hash(&serde_json::to_vec(pending)?).to_hex().to_string(),
            old_wire_b3:blake3::hash(&serde_json::to_vec(&old.wire())?).to_hex().to_string(),
        };
        Self::prepare_existing(root,work,scope,op,target,history_id,old,new,expected_stage_full_id,expected_stage_acl,
            StageLocation::ClientDownload(key),Some(projection),owner)
    }
    #[allow(clippy::too_many_arguments)]
    fn prepare_existing(root:&Path,work:&Path,scope:&str,op:&str,target:&str,history_id:&str,
        old:&model::Entry,new:&model::Entry,expected_stage_full_id:&str,expected_stage_acl:&str,
        stage_location:StageLocation,client_projection:Option<ClientReplacementProjection>,owner:&dyn Fn()->Result<()>)->Result<Self>{
        owner()?;
        ensure!(old.kind=="file"&&new.kind=="file"&&old.valid()&&new.valid()&&!old.same(new)
            &&!old.file_key.is_empty()&&hex(history_id,32)&&hex(scope,64)&&hex(op,64)&&model::valid_path(target),
            "replacement requires distinct existing ordinary file and actual committed basis");
        let root=root.canonicalize()?;let work=work.canonicalize()?;
        let target_path=root.join(target.replace('/',std::path::MAIN_SEPARATOR_STR));
        ensure!(target_path.canonicalize()?==target_path,"replacement target path spelling changed");
        let mut parents=vec![DirectoryWitness::capture(&root)?];let mut cursor=root.clone();
        let parts=target.split('/').collect::<Vec<_>>();
        for part in &parts[..parts.len()-1]{cursor.push(part);parents.push(DirectoryWitness::capture(&cursor)?);}
        let stage_leaf=stage_location.leaf(op);let quarantine_leaf=stage_location.quarantine_leaf(op);let history_leaf=format!("retired-{history_id}");
        let stage=work.join(&stage_leaf);
        ensure!(!present(&work.join(&quarantine_leaf))?&&!present(&work.join(&history_leaf))?,"replacement private namespace occupied");
        let old_file=FileWitness::observe(&target_path,old.size,&old.hash,Some(&old.file_key))?;
        let new_file=if matches!(stage_location,StageLocation::ClientDownload(_)){
            // The original receiving handle's full identity precedes this
            // independent readback. Never hash a foreign same-name stage.
            let held=StableSource::open(&stage)?;let f=held.open_reader()?;
            ensure!(security::full_file_identity_handle(&f)?==expected_stage_full_id
                &&security::acl_fingerprint_handle(&f)?==expected_stage_acl&&held.len()==new.size,
                "replacement native Client download identity differs");
            let witness=FileWitness{id:security::locked_id(&f)?,full_id:expected_stage_full_id.into(),
                legacy_key:held.legacy_file_key().to_owned(),acl:expected_stage_acl.into(),bytes:new.size,b3:new.hash.clone(),generation:None};
            witness.verify_handle(&f,&witness.acl)?;security::locked_path_matches(&f,&stage)?;
            held.verify_no_body_content(ContentDigest::new(new.size,blake3::Hash::from_hex(&new.hash)?))?;
            witness.verify_handle(&f,&witness.acl)?;security::locked_path_matches(&f,&stage)?;
            held.verify_unchanged()?;witness
        }else{FileWitness::observe(&stage,new.size,&new.hash,None)?};
        // Narrow first production qualification: preserve exact old ACL,
        // no arbitrary new-stage security rewrite. Unknown/different ACL is
        // HOLD, no silent fallback to copying.
        ensure!(new_file.full_id==expected_stage_full_id&&new_file.acl==expected_stage_acl
            &&old_file.acl==new_file.acl&&old_file.full_id!=new_file.full_id,
            "replacement stage owner or exact old/new ACL is not qualified");
        let old_acl=if matches!(stage_location,StageLocation::ClientDownload(_)){
            // The preceding native observation already hashed this old
            // inode. Qualify the short move/ACL handle without hashing it
            // back-to-back; the durable Prepared/move path independently
            // checks actual source bytes before any mutation.
            let f=security::open_history_move_file(&target_path).map_err(replacement_file_open_error)?;
            old_file.verify_handle(&f,&old_file.acl)?;security::locked_path_matches(&f,&target_path)?;
            let plan=security::history_acl_plan(&f)?;
            old_file.verify_handle(&f,&old_file.acl)?;plan
        }else{
            let (held,f)=old_file.acquire(&target_path,&old_file.acl,true)?;
            let plan=security::history_acl_plan(&f)?;held.verify_unchanged()?;plan
        };
        let intent=Self{version:3,scope:scope.into(),op:op.into(),target:target.into(),
            root:DirectoryWitness::capture(&root)?,work:DirectoryWitness::capture(&work)?,parents,control:ReplacementControl::WorkspaceWork,
            stage_location,stage_leaf,quarantine_leaf,history_leaf,old:old_file,new:new_file,old_acl,download_projection:None,client_projection};
        intent.paths(owner)?;
        Ok(intent)
    }
    /// Match the adapter's typed persisted operation, prior Index generation
    /// and replacement target. The marker is metadata, never a stage path.
    pub fn validate_projection(&self,op:&str,target:&str,history:&str,old:&model::Entry,new:&model::Entry)->Result<()>{
        ensure!(self.stage_location==StageLocation::TargetParent&&self.op==op&&self.target==target
            &&self.history_leaf==history&&old.kind=="file"&&new.kind=="file"&&!old.same(new)
            &&self.old.legacy_key==old.file_key&&self.old.bytes==old.size&&self.old.b3==old.hash
            &&self.new.bytes==new.size&&self.new.b3==new.hash,"replacement Index basis differs");
        Ok(())
    }
    pub fn validate_client_projection(&self,op:&str,target:&str,history:&str,old:&model::Entry,new:&model::Entry,
        pending:&impl Serialize)->Result<()>{
        let c=self.client_projection.as_ref().context("native client replacement projection not bound")?;
        ensure!(matches!(self.stage_location,StageLocation::ClientDownload(_))&&self.op==op&&self.target==target
            &&self.history_leaf==history&&old.kind=="file"&&new.kind=="file"&&!old.same(new)
            &&self.old.legacy_key==old.file_key&&self.old.bytes==old.size&&self.old.b3==old.hash
            &&self.new.bytes==new.size&&self.new.b3==new.hash
            &&c.pending_b3==blake3::hash(&serde_json::to_vec(pending)?).to_hex().as_str()
            &&c.old_wire_b3==blake3::hash(&serde_json::to_vec(&old.wire())?).to_hex().as_str(),
            "replacement client exact Index basis differs");Ok(())
    }
    /// Positive derived history row proof only; does not re-read/overwrite
    /// a potentially edited successor after the physical receipt committed.
    pub fn client_history_projection(&self,op:&str,target:&str,history:&str,entry:&model::Entry)->Result<String>{
        let c=self.client_projection.as_ref().context("native client history projection absent")?;
        ensure!(matches!(self.stage_location,StageLocation::ClientDownload(_))&&self.op==op&&self.target==target&&self.history_leaf==history
            &&entry.kind=="file"&&entry.size==self.old.bytes&&entry.hash==self.old.b3
            &&c.old_wire_b3==blake3::hash(&serde_json::to_vec(&entry.wire())?).to_hex().as_str(),"native client derived history changed");
        Ok(blake3::hash(&serde_json::to_vec(&("native-client-history-projection-v1",self.intent_b3()?,c.old_wire_b3.as_str()))?).to_hex().to_string())
    }
    pub fn client_download_stage_name(&self)->Option<&str>{
        matches!(self.stage_location,StageLocation::ClientDownload(_)).then_some(self.stage_leaf.as_str())
    }
    pub fn require_client_receiving_identity(&self,physical:&str,acl:&str)->Result<()>{
        ensure!(self.client_download_stage_name().is_some()&&self.new.full_id==physical&&self.new.acl==acl,
            "native Client receiving identity differs");Ok(())
    }
    pub fn require_client_original_identity(&self,physical:&str)->Result<()>{
        ensure!(self.client_download_stage_name().is_some()&&self.old.full_id==physical,
            "native Client original physical identity differs");Ok(())
    }
    pub fn history_leaf_for_projection(&self)->&str{&self.history_leaf}
    /// Authenticate the old generation of the exact committed native
    /// replacement before a separate owner relocates its archive. Receipt
    /// existence or an occupied matching name alone is never authority.
    pub fn verify_retained_old_receipt(&self,receipt:&NativeReplacementReceipt,op:&str,target:&str,
        history:&str,old:&model::Entry,full:&str)->Result<()>{
        ensure!(self.control.is_workspace()&&self.op==op&&self.target==target&&self.history_leaf==history
            &&old.kind=="file"&&self.old.full_id==full&&self.old.legacy_key==old.file_key
            &&self.old.bytes==old.size&&self.old.b3==old.hash
            &&receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target
            &&receipt.new_visible==self.new&&receipt.old_archived==self.old.with_acl(&self.old_acl.archive_acl)
            &&receipt.old_history_leaf==self.history_leaf,"native retained old receipt differs");
        Ok(())
    }
    pub fn validate_receipt_entry(&self,op:&str,target:&str,new:&model::Entry)->Result<()>{
        ensure!(self.stage_location==StageLocation::TargetParent&&self.op==op&&self.target==target
            &&new.kind=="file"&&self.new.bytes==new.size&&self.new.b3==new.hash,
            "replacement Index receipt differs");
        Ok(())
    }
    /// Hold exact last-good archive and exact visible new inode during only
    /// the derived Index transaction. Native shared journal already owns
    /// publication. No independent history copy or generic path recovery.
    pub fn hold_projection(&self,receipt:&NativeReplacementReceipt,w:&model::Workspace,
        old:&model::Entry,new:&model::Entry,observed:&model::Entry,owner:&dyn Fn()->Result<()>)->Result<(File,File)>{
        let held=self.hold_projection_current(receipt,w,old,new,owner)?;
        ensure!(observed.same(held.current())&&observed.file_key==held.current().file_key
            &&observed.modified==held.current().modified,"replacement final observed generation differs");
        Ok((held._visible,held._archive))
    }
    /// The only actual current entry is derived from the held final readback,
    /// never from a historical phase7 receipt or an intermediate scan.
    /// Caller must keep the opaque hold through its Index transaction.
    pub fn hold_projection_current(&self,receipt:&NativeReplacementReceipt,w:&model::Workspace,
        old:&model::Entry,new:&model::Entry,owner:&dyn Fn()->Result<()>)->Result<NativeReplacementProjectionHold>{
        self.validate_projection(&self.op,&self.target,&self.history_leaf,old,new)?;
        self.hold_exact_projection(receipt,w,old,new,owner)
    }
    pub fn hold_client_projection(&self,receipt:&NativeReplacementReceipt,w:&model::Workspace,
        old:&model::Entry,new:&model::Entry,pending:&impl Serialize,owner:&dyn Fn()->Result<()>)->Result<NativeReplacementProjectionHold>{
        self.validate_client_projection(&self.op,&self.target,&self.history_leaf,old,new,pending)?;
        self.hold_exact_projection(receipt,w,old,new,owner)
    }
    /// The CF execution layer has independently verified actual resident
    /// pinned content and retains its read-sharing-only handle. Verify that
    /// exact handle's full native identity, extent, ACL and Cloud tag against
    /// the same receiving receipt without a second whole-body hash. Only
    /// the ordinary archived original needs shared projection readback.
    pub fn hold_client_pinned_archive(&self,receipt:&NativeReplacementReceipt,w:&model::Workspace,
        old:&model::Entry,new:&model::Entry,pending:&impl Serialize,held_visible:&File,
        owner:&dyn Fn()->Result<()>)->Result<File>{
        self.validate_client_projection(&self.op,&self.target,&self.history_leaf,old,new,pending)?;
        ensure!(receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target&&receipt.new_visible==self.new
            &&receipt.old_archived==self.old.with_acl(&self.old_acl.archive_acl)&&receipt.old_history_leaf==self.history_leaf,
            "native Client pinned projection receipt differs");
        let paths=self.paths(owner)?;w.require_exclusive_owner()?;w.verify()?;
        ensure!(self.root.path==utf8(&w.root)?&&self.work.path==utf8(&w.work)?,"pinned projection owner changed");
        let check=||->Result<()>{
            ensure!(resident_cf_native_id(held_visible,self.new.bytes)?==self.new.full_id,"native Client pinned visible ID differs");
            security::locked_path_matches(held_visible,&paths.target)?;
            ensure!(security::acl_fingerprint_handle(held_visible)?==self.new.acl,"native Client pinned visible ACL differs");Ok(())
        };
        check()?;
        let(archive,previous)=projection_readback(&self.old,&paths.archive,&self.old_acl.archive_acl)?;
        security::history_acl_verify(&archive,&self.old_acl)?;
        ensure!(previous.same(old)&&previous.file_key==self.old.legacy_key,"native Client pinned history differs");
        self.paths(owner)?;w.verify()?;check()?;Ok(archive)
    }
    fn hold_exact_projection(&self,receipt:&NativeReplacementReceipt,w:&model::Workspace,
        old:&model::Entry,new:&model::Entry,owner:&dyn Fn()->Result<()>)->Result<NativeReplacementProjectionHold>{
        ensure!(receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target
            &&receipt.new_visible==self.new&&receipt.old_archived==self.old.with_acl(&self.old_acl.archive_acl)
            &&receipt.old_history_leaf==self.history_leaf,"replacement projection receipt differs");
        let held=self.hold_projection_files(w,owner)?;
        ensure!(held.current().same(new)&&held.previous().same(old)
            &&held.current().file_key==self.new.legacy_key&&held.previous().file_key==self.old.legacy_key,
            "replacement actual projection differs");
        Ok(held)
    }
    /// After native receipt commit, qualify actual final bytes/identity for
    /// the caller's derived index projection. A later user edit is never
    /// silently adopted as the previous replacement receipt.
    pub fn verify_visible_entry(&self,receipt:&NativeReplacementReceipt,w:&model::Workspace,
        owner:&dyn Fn()->Result<()>)->Result<model::Entry>{
        ensure!(receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target&&receipt.new_visible==self.new,
            "replacement projection receipt differs");
        let p=self.paths(owner)?;
        let (held,file)=self.new.acquire(&p.target,&self.new.acl,false)?;
        let entry=w.inspect(&self.target,None,true)?;
        self.new.verify_handle(&file,&self.new.acl)?;held.verify_unchanged()?;
        ensure!(entry.kind=="file"&&entry.size==self.new.bytes&&entry.hash==self.new.b3&&entry.file_key==self.new.legacy_key,
            "replacement final index projection differs");
        Ok(entry)
    }
    fn intent_b3(&self)->Result<String>{Ok(blake3::hash(&serde_json::to_vec(self)?).to_hex().to_string())}
    /// Gives up a sealed replacement that has not moved anything, for example
    /// because the user changed the file after the process had stopped. Only
    /// the own candidate is deleted, never the file of the user.
    pub fn withdraw_unmoved(&self,journal:&mut ReplacementJournal,owner:&dyn Fn()->Result<()>)->Result<()>{
        let record=journal.load::<Self,NativeReplacementReceipt>(&self.op,&self.target)?;
        ensure!(&record.intent==self&&matches!(record.phase,Phase::Prepared|Phase::OldMoveArmed),"replacement has already moved a file");
        let p=self.paths(owner)?;
        ensure!(!present(&p.quarantine)?&&!present(&p.archive)?,"replacement has already moved the old file");
        let file=security::open_move_io(&p.stage,false)?;
        self.new.verify_handle(&file,&self.new.acl)?;security::locked_path_matches(&file,&p.stage)?;
        security::delete_locked(&file)?;drop(file);
        ensure!(!present(&p.stage)?,"replacement candidate is still present");
        journal.withdraw_unmoved(&self.op,self,&serde_json::json!({
            "kind":"native-sealed-unmoved-withdrawal-v1","physical":self.new.full_id,"path":utf8(&p.stage)?,"absent":true}))
    }
    /// Bounded replacement state machine. No content copies, no deletes, no
    /// rollback onto a potentially user-created replacement. Each destructive
    /// edge is armed durably before dispatch; exact occupancy/identity
    /// classification on restart may continue only the same generation.
    pub fn recover(&self,journal:&mut ReplacementJournal,owner:&dyn Fn()->Result<()>,
        after_phase:&mut dyn FnMut(Phase)->Result<()>)->Result<NativeReplacementReceipt>{
        loop{
            let record=journal.load::<Self,NativeReplacementReceipt>(&self.op,&self.target)?;
            ensure!(&record.intent==self,"replacement durable intent changed");
            if let Some(receipt)=record.receipt{
                ensure!(receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target,"replacement receipt differs");
                // Later visible user edits are independent. Never apply again.
                return Ok(receipt)
            }
            let p=self.paths(owner)?;
            let (target,stage,quarantine,archive)=(present(&p.target)?,present(&p.stage)?,present(&p.quarantine)?,present(&p.archive)?);
            match record.phase{
                Phase::Prepared=>{
                    ensure!(target&&stage&&!quarantine&&!archive,"replacement initial positions unknown");
                    self.old.acquire(&p.target,&self.old.acl,false)?;
                    self.new.acquire(&p.stage,&self.new.acl,false)?;
                    journal.advance(&self.op,self,Phase::Prepared,Phase::OldMoveArmed)?;
                    after_phase(Phase::OldMoveArmed)?;
                }
                Phase::OldMoveArmed=>{
                    ensure!(stage&&!archive,"replacement stage/archive positions unknown");
                    self.new.acquire(&p.stage,&self.new.acl,false)?;
                    if target&&!quarantine{
                        let dir=match self.stage_location{
                            StageLocation::Work|StageLocation::ClientDownload(_)=>&self.work,
                            StageLocation::TargetParent=>self.parents.last().context("replacement quarantine parent missing")?,
                        };
                        // TargetParent quarantines the inherited original in
                        // its same actual parent. Its ACL cannot be changed by
                        // different-directory inheritance before new publication.
                        // ArchiveArmed later applies the verified private
                        // history descriptor before moving into work.
                        self.move_one_unsettled(&p.target,&p.quarantine,&self.old,&self.old.acl,dir,owner,false)?;
                    }else{ensure!(!target&&quarantine,"replacement old rename completion ambiguous; preserve all");}
                    self.old.acquire(&p.quarantine,&self.old.acl,false)?;
                    ensure!(!present(&p.target)?,"replacement user occupied gap; preserve stage and old");
                    journal.advance(&self.op,self,Phase::OldMoveArmed,Phase::OldQuarantined)?;
                    after_phase(Phase::OldQuarantined)?;
                }
                Phase::OldQuarantined=>{
                    ensure!(!target&&stage&&quarantine&&!archive,"replacement gap changed before dispatch");
                    self.old.acquire(&p.quarantine,&self.old.acl,false)?;
                    self.new.acquire(&p.stage,&self.new.acl,false)?;
                    journal.advance(&self.op,self,Phase::OldQuarantined,Phase::NewMoveArmed)?;
                    after_phase(Phase::NewMoveArmed)?;
                }
                Phase::NewMoveArmed=>{
                    ensure!(quarantine&&!archive,"replacement old history position changed");
                    self.old.acquire(&p.quarantine,&self.old.acl,false)?;
                    if !target&&stage{
                        let parent=self.parents.last().context("replacement target parent missing")?;
                        self.move_one_unsettled(&p.stage,&p.target,&self.new,&self.new.acl,parent,owner,false)?;
                    }else{ensure!(target&&!stage,"replacement new rename unknown/foreign occupied gap; preserve all");}
                    self.new.acquire(&p.target,&self.new.acl,false)?;
                    ensure!(!present(&p.stage)?,"replacement new stage pathname reoccupied");
                    journal.advance(&self.op,self,Phase::NewMoveArmed,Phase::NewVerified)?;
                    after_phase(Phase::NewVerified)?;
                }
                Phase::NewVerified=>{
                    ensure!(target&&!stage&&quarantine&&!archive,"replacement verified generation positions changed");
                    self.new.acquire(&p.target,&self.new.acl,false)?;
                    self.old.acquire(&p.quarantine,&self.old.acl,false)?;
                    journal.advance(&self.op,self,Phase::NewVerified,Phase::ArchiveArmed)?;
                    after_phase(Phase::ArchiveArmed)?;
                }
                Phase::ArchiveArmed=>{
                    ensure!(target&&!stage,"replacement new generation no longer exact");
                    self.new.acquire(&p.target,&self.new.acl,false)?;
                    if quarantine&&!archive{
                        let f=security::open_history_move_file(&p.quarantine)?;
                        let current=security::acl_fingerprint_handle(&f)?;
                        ensure!(current==self.old_acl.original_acl||current==self.old_acl.archive_acl,
                            "replacement quarantine ACL not recognized");
                        drop(f);
                        self.move_one_unsettled(&p.quarantine,&p.archive,&self.old,&current,&self.work,owner,true)?;
                    }else{ensure!(!quarantine&&archive,"replacement archive rename completion ambiguous");}
                    let (_,archive_file)=self.old.acquire(&p.archive,&self.old_acl.archive_acl,false)?;
                    security::history_acl_verify(&archive_file,&self.old_acl)?;
                    journal.advance(&self.op,self,Phase::ArchiveArmed,Phase::Archived)?;
                    after_phase(Phase::Archived)?;
                }
                Phase::Archived=>{
                    ensure!(target&&!stage&&!quarantine&&archive,"replacement final positions unknown");
                    let (new_guard,new_file)=self.new.acquire(&p.target,&self.new.acl,false)?;
                    let (old_guard,old_file)=self.old.acquire(&p.archive,&self.old_acl.archive_acl,false)?;
                    security::history_acl_verify(&old_file,&self.old_acl)?;
                    self.paths(owner)?;
                    // Independent actual B3 was consumed in acquire. Continue
                    // to retain both exact shared guards through metadata CAS.
                    new_guard.verify_unchanged()?;old_guard.verify_unchanged()?;
                    self.new.verify_handle(&new_file,&self.new.acl)?;
                    self.old.verify_handle(&old_file,&self.old_acl.archive_acl)?;
                    security::locked_path_matches(&new_file,&p.target)?;
                    security::locked_path_matches(&old_file,&p.archive)?;
                    let receipt=NativeReplacementReceipt{intent_b3:self.intent_b3()?,target:self.target.clone(),
                        old_history_leaf:self.history_leaf.clone(),old_archived:self.old.with_acl(&self.old_acl.archive_acl),new_visible:self.new.clone()};
                    journal.commit(&self.op,self,&receipt)?;
                    return Ok(receipt)
                }
                Phase::Committed|Phase::Projected=>anyhow::bail!("replacement phase has no receipt"),
            }
        }
    }
    // Native dispatch only. This helper does not authorize a durable phase
    // advance. All three callers perform one *later*, full destination B3
    // read under FileWitness::acquire before their respective journal CAS,
    // including after restart. Do not cache the pre-rename digest across
    // fence release, and do not hash the same destination twice back-to-back.
    fn move_one_unsettled(&self,from:&Path,to:&Path,witness:&FileWitness,acl:&str,dir:&DirectoryWitness,
        owner:&dyn Fn()->Result<()>,archive_acl:bool)->Result<()>{
        self.paths(owner)?;
        let (guard,file)=witness.acquire(from,acl,true)?;
        let parent=dir.open()?;
        ensure!(to.parent()==Some(Path::new(&dir.path))&&!present(to)?,"replacement destination occupied");
        // Only the destructive namespace switch is write-fenced; normal
        // source admission/read and unrelated applications remain shared.
        let fence=guard.acquire_replacement_write_fence()?;
        security::locked_path_matches(&file,from)?;
        if archive_acl{security::history_acl_apply(&file,&self.old_acl)?;}
        let desired=if archive_acl{&self.old_acl.archive_acl}else{acl};
        witness.verify_handle(&file,desired)?;
        security::rename_into_verified_directory(&file,&parent,to.file_name().context("replacement leaf")?,
            &witness.id,desired,&dir.id,Some(&dir.acl))?;
        drop(fence);drop(guard);
        security::locked_path_matches(&file,to)?;
        witness.verify_handle(&file,desired)?;
        model::sync_dir(to.parent().context("replacement parent")?)?;
        self.paths(owner)?;
        // The caller still independently acquires and reads the full exact
        // destination before CAS, even if the writer changed same-size
        // bytes after this native handle/fence was released.
        Ok(())
    }
}

#[cfg(test)]
mod same_parent_replacement_tests{
    use super::*;
    use std::io::Write;


    #[test]
    fn retained_native_archive_exact_work_leaf_only_and_actual_move()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let w=model::Workspace::open(&root,&state)?;
        let name=format!("{}/retired-{}",model::WORK,"a".repeat(32));
        ensure!(w.path(&name).is_err(),"generic workspace path must still refuse the work directory");
        for invalid in ["retired-short",".cloudsync-work/retired-aaa",".cloudsync-work/retired-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/child",
            ".cloudsync-work/upload-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",".cloudsync-work/../foreign",".CLOUDSYNC-WORK/retired-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]{
            assert!(retained_archive_path(&w,invalid).is_err(),"{invalid}");
        }
        let archive=retained_archive_path(&w,&name)?;
        assert_eq!(archive,w.work.join(format!("retired-{}","a".repeat(32))));
        fs::write(&archive,b"exact retained synthetic bytes")?;
        let file=File::open(&archive)?;
        let full=security::full_file_identity_handle(&file)?;
        let old=model::Entry{kind:"file".into(),size:24,hash:blake3::hash(b"exact retained synthetic bytes").to_hex().to_string(),
            file_key:model::history_handle_key(&file)?.0,..model::Entry::default()};
        // Derive actual extent rather than relying on the fixture literal.
        let old=model::Entry{size:file.metadata()?.len(),..old};drop(file);
        let owner=||w.verify();
        let moved=move_verified_retained_ordinary(&w,&name,"visible.bin",&full,&old,&owner,&||Ok(()))?;
        let dest=w.root.join("visible.bin");
        moved.verify_current(&dest,&full,&old)?;
        assert_eq!(security::full_file_identity_handle(&File::open(&dest)?)?,full);
        assert_eq!(fs::read(dest)?,b"exact retained synthetic bytes");
        assert!(!archive.exists());Ok(())
    }

    #[test]
    fn retained_move_rejects_same_bytes_foreign_inode_after_arm_and_no_clobber()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let w=model::Workspace::open(&root,&state)?;
        fs::create_dir(w.root.join("retained"))?;
        let path=w.root.join("old.bin");let target=w.root.join("retained/old.bin");
        let saved=t.path().join("actual-original");
        fs::write(&path,b"same fixture bytes")?;
        let old=w.inspect("old.bin",None,true)?;
        let id=security::full_file_identity_handle(&File::open(&path)?)?;
        let owner=||w.verify();
        let changed=||->Result<()>{
            fs::rename(&path,&saved)?;
            fs::write(&path,b"same fixture bytes")?;
            Ok(())
        };
        assert!(move_verified_retained_ordinary(&w,"old.bin","retained/old.bin",&id,&old,&owner,&changed).is_err());
        assert_eq!(security::full_file_identity_handle(&File::open(&saved)?)?,id);
        let foreign=security::full_file_identity_handle(&File::open(&path)?)?;
        assert_ne!(foreign,id);assert!(!target.exists());
        assert_eq!(fs::read(&path)?,b"same fixture bytes");
        assert!(move_verified_retained_ordinary(&w,"old.bin","retained/old.bin",&id,&old,&owner,&||Ok(())).is_err());
        fs::rename(&path,t.path().join("fixture-foreign"))?;
        fs::rename(&saved,&path)?;
        fs::write(&target,b"occupied")?;
        assert!(move_verified_retained_ordinary(&w,"old.bin","retained/old.bin",&id,&old,&owner,&||Ok(())).is_err());
        assert_eq!(fs::read(&target)?,b"occupied");
        assert_eq!(security::full_file_identity_handle(&File::open(&path)?)?,id);
        fs::remove_file(&target)?; // exact own synthetic occupied fixture
        let external_reader=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&path)?;
        let moved=move_verified_retained_ordinary(&w,"old.bin","retained/old.bin",&id,&old,&owner,&||Ok(()))?;
        moved.verify_current(&target,&id,&old)?;
        assert_eq!(security::full_file_identity_handle(&external_reader)?,id);
        assert_eq!(security::full_file_identity_handle(&File::open(&target)?)?,id);
        assert!(!path.exists());assert_eq!(fs::read(&target)?,b"same fixture bytes");Ok(())
    }

    #[test]
    fn native_standalone_control_actual_target_parent_replacement_without_work_dir()->Result<()>{
        let t=tempfile::tempdir()?;let base=t.path().canonicalize()?;
        let root=base.join("owned-store");security::create_private(&root)?;
        let control=root.join(".cloudsync-direct");security::create_private(&control)?;
        let state=base.join("state");security::create_private(&state)?;
        let marker_path=control.join("owner.json");
        let bytes=serde_json::to_vec(&serde_json::json!({"version":2,"role":"standalone-local-processor","binding":"f".repeat(64)}))?;
        let marker=security::create_private_final_stage_io(&marker_path)?;
        marker.writer().write_all(&bytes)?;marker.sync_all()?;drop(marker);
        let held_marker=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&marker_path)?;
        let marker_b3=blake3::hash(&bytes).to_hex().to_string();
        let proof=NativeStandaloneControlProof::from_held_marker(&root,&held_marker,&marker_b3)?;
        assert!(NativeStandaloneControlProof::from_held_marker(&root,&held_marker,&"0".repeat(64)).is_err());
        let owner=||->Result<()>{
            security::locked_path_matches(&held_marker,&marker_path)?;
            ensure!(security::full_file_identity_handle(&held_marker)?==proof.marker_full,"fixture actual marker identity changed");Ok(())
        };
        let target=root.join("file.bin");fs::write(&target,b"old actual stored bytes")?;
        let original=StableSource::open(&target)?;
        let old= model::Entry{kind:"file".into(),size:original.len(),hash:blake3::hash(b"old actual stored bytes").to_hex().to_string(),
            file_key:original.legacy_file_key().to_owned(),..model::Entry::default()};
        let original_id=security::full_file_identity_handle(&original.open_reader()?)?;drop(original);
        let scope="a".repeat(64);let op="b".repeat(64);let history="c".repeat(32);
        let basis=serde_json::json!({"scope":scope,"actual_marker":marker_b3,"old_stored_b3":old.hash});
        let mut journal=ReplacementJournal::open(cloudsync_workspace_state::open(&state)?,&scope)?;
        let reservation=NativeReplacementReservation::capture_standalone(&root,&scope,&op,"file.bin",&history,&old,basis,&proof,&owner)?;
        reservation.require_standalone_control(&proof)?;
        let mut foreign=proof.clone();foreign.marker_full="1".repeat(16)+":" + &"2".repeat(32);
        assert!(reservation.require_standalone_control(&foreign).is_err());
        reservation.reserve_name(&mut journal)?;
        let (new,bound,stage)=reservation.create_candidate(&mut journal,&owner)?;
        let native=security::full_file_identity_handle(&new)?;
        let body=b"new actual final wire bytes";
        new.writer().write_all(body)?;new.sync_all()?;
        let digest=blake3::hash(body).to_hex().to_string();
        let intent=reservation.seal_candidate(&mut journal,&bound,&new,&digest,body.len()as u64,&owner)?;
        intent.require_standalone_control(&proof)?;drop(new);
        let receipt=intent.recover(&mut journal,&owner,&mut |_|Ok(()))?;
        assert_eq!(fs::read(&target)?,body);assert_eq!(security::full_file_identity_handle(&File::open(&target)?)?,native);
        let old_archive=control.join(format!("retired-{history}"));
        assert_eq!(fs::read(&old_archive)?,b"old actual stored bytes");assert_eq!(security::full_file_identity_handle(&File::open(&old_archive)?)?,original_id);
        assert!(!stage.exists()&&!root.join(model::WORK).exists());drop(journal);
        let mut journal=ReplacementJournal::open(cloudsync_workspace_state::open_existing(&state)?,&scope)?;
        let durable=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,"file.bin")?;
        durable.intent.require_standalone_control(&proof)?;assert_eq!(durable.receipt.as_ref(),Some(&receipt));
        assert_eq!(durable.intent.recover(&mut journal,&owner,&mut |_|Ok(()))?,receipt);
        assert_eq!(fs::read(&target)?,body);Ok(())
    }
    #[test]
    fn native_existing_target_denied_delete_admission_has_no_reservation_or_stage()->Result<()>{
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE};
        let t=tempfile::tempdir()?;let root=t.path().join("workspace");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let w=model::Workspace::open(&root,&state)?;
        let path=w.root.join("file.bin");fs::write(&path,b"old exact")?;
        let old=w.inspect("file.bin",None,true)?;
        let owner=||w.verify();
        let scope="a".repeat(64);let op="b".repeat(64);let history="c".repeat(32);
        let foreign=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).open(&path)?;
        // Ordinary shared read still works; only requested DELETE admission
        // must fail. This is a benign foreign editor handle, not an upload lock.
        assert_eq!(w.inspect("file.bin",None,true)?.hash,old.hash);
        let capture=||NativeReplacementReservation::capture(&w.root,&w.work,&scope,&op,"file.bin",&history,
            &old,serde_json::json!({"synthetic_remote_revision":1}),&owner);
        let denied=match capture(){Ok(_)=>anyhow::bail!("DELETE-denied target was admitted"),Err(e)=>e};
        assert!(cloudsync_transfer_io::source::is_deferred(denied.as_ref()),"{denied:#}");
        assert!(!w.root.join(StageLocation::TargetParent.leaf(&op)).exists());
        assert!(!w.root.join(StageLocation::TargetParent.quarantine_leaf(&op)).exists());
        assert!(!w.work.join(format!("retired-{history}")).exists());
        assert_eq!(fs::read(&path)?,b"old exact");
        // Capture is read-only and has no durable journal reservation yet.
        drop(foreign);let reservation=capture()?;
        // The probe cannot hold DELETE access after returning: an ordinary
        // editor with the same sharing policy can reopen immediately.
        let foreign=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).open(&path)?;
        assert_eq!(reservation.op(),op);
        drop(foreign);assert_eq!(fs::read(&path)?,b"old exact");
        Ok(())
    }

    #[test]
    fn native_target_parent_reserve_bind_seal_64mib_same_stage_and_old_inode()->Result<()>{native_target_parent_reserve_bind_seal_at_size(64)}
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn native_target_parent_reserve_bind_seal_512mib_same_stage_and_old_inode()->Result<()>{native_target_parent_reserve_bind_seal_at_size(512)}
    fn native_target_parent_reserve_bind_seal_at_size(mib:u64)->Result<()>{
        let size=mib*1024*1024;
        let t=tempfile::tempdir()?;let root=t.path().join("workspace");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let w=model::Workspace::open(&root,&state)?;
        let target=w.root.join("file.bin");fs::write(&target,b"old owned actual bytes")?;
        let old=w.inspect("file.bin",None,true)?;let old_handle=File::open(&target)?;
        let old_id=security::full_file_identity_handle(&old_handle)?;
        let old_acl=security::acl_fingerprint_handle(&old_handle)?;drop(old_handle);
        let scope="a".repeat(64);let op="b".repeat(64);let history="c".repeat(32);
        let conn=crate::owned_workspace_state::open_owned_workspace_state(&w,true)?.context("fixture shared state missing")?;
        let mut journal=ReplacementJournal::open(conn,&scope)?;
        let owner=||w.verify();
        let reservation=NativeReplacementReservation::capture(&w.root,&w.work,&scope,&op,"file.bin",&history,
            &old,serde_json::json!({"synthetic_remote_revision":7}),&owner)?;
        reservation.reserve_name(&mut journal)?;
        let (file,bound,stage_path)=reservation.create_candidate(&mut journal,&owner)?;
        assert_eq!(stage_path.parent(),target.parent());
        let actual_id=security::full_file_identity_handle(&file)?;
        let mut h=blake3::Hasher::new();let block=vec![0x7bu8;1024*1024];
        for _ in 0..mib{file.writer_at(file.metadata()?.len()).write_all(&block)?;h.update(&block);}
        file.sync_all()?;let b3=h.finalize().to_hex().to_string();
        let intent=reservation.seal_download_candidate(&mut journal,&bound,&file,&b3,size,size,"plain",&owner)?;
        assert_eq!(security::full_file_identity_handle(&file)?,actual_id);
        assert_eq!(security::acl_fingerprint_handle(&file)?,old_acl);drop(file);
        let receipt=intent.recover(&mut journal,&owner,&mut |_|Ok(()))?;
        let entry=intent.verify_visible_entry(&receipt,&w,&owner)?;
        assert_eq!(entry.size,size);assert_eq!(entry.hash,b3);
        let current=File::open(&target)?;
        assert_eq!(security::full_file_identity_handle(&current)?,actual_id);
        assert_eq!(security::acl_fingerprint_handle(&current)?,old_acl);drop(current);
        let archived=File::open(w.work.join(format!("retired-{history}")))?;
        assert_eq!(security::full_file_identity_handle(&archived)?,old_id);
        assert!(!stage_path.exists());assert!(!w.root.join(format!(".cloudsync-localapply-quarantine-{op}.tmp")).exists());
        drop(archived);drop(journal);
        let conn=crate::owned_workspace_state::open_owned_workspace_state(&w,false)?.context("fixture existing state missing")?;
        let mut journal=ReplacementJournal::open(conn,&scope)?;
        let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,"file.bin")?;
        assert_eq!(record.phase,Phase::Committed);assert_eq!(record.receipt.as_ref(),Some(&receipt));
        let projection_hold=record.intent.hold_download_projection(&receipt,&w,reservation.remote_basis(),&owner)?;
        assert_eq!(projection_hold.previous().hash,old.hash);
        assert_eq!(projection_hold.current().hash,b3);
        let (projection,logical_size,logical_b3)=record.intent.download_projection_for_remote(reservation.remote_basis())?;
        assert_eq!(projection.codec(),"plain");assert_eq!(projection.stored_bytes(),size);
        assert_eq!(logical_size,size);assert_eq!(logical_b3,b3.as_str());
        assert!(record.intent.download_projection_for_remote(&serde_json::json!({"synthetic_remote_revision":8})).is_err());
        journal.projected(&op,&receipt,&"d".repeat(64))?;Ok(())
    }

    #[test]
    fn native_unsettled_move_same_size_external_edit_holds_before_verified_phase()->Result<()>{
        use std::cell::Cell;
        let t=tempfile::tempdir()?;let root=t.path().join("workspace");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let w=model::Workspace::open(&root,&state)?;
        let target=w.root.join("file.bin");fs::write(&target,b"old!")?;
        let old=w.inspect("file.bin",None,true)?;
        let old_id=security::full_file_identity_handle(&File::open(&target)?)?;
        let scope="1".repeat(64);let op="2".repeat(64);let history="3".repeat(32);
        let conn=crate::owned_workspace_state::open_owned_workspace_state(&w,true)?.context("fixture state missing")?;
        let mut journal=ReplacementJournal::open(conn,&scope)?;
        let owner=||w.verify();
        let reservation=NativeReplacementReservation::capture(&w.root,&w.work,&scope,&op,"file.bin",&history,
            &old,serde_json::json!({"synthetic_remote_revision":1}),&owner)?;
        reservation.reserve_name(&mut journal)?;
        let(file,bound,stage)=reservation.create_candidate(&mut journal,&owner)?;
        file.writer().write_all(b"new!")?;file.sync_all()?;
        let b3=blake3::hash(b"new!").to_hex().to_string();
        let new_id=security::full_file_identity_handle(&file)?;
        let intent=reservation.seal_download_candidate(&mut journal,&bound,&file,&b3,4,4,"plain",&owner)?;
        drop(file);
        let changed=Cell::new(false);
        let quarantine=w.root.join(StageLocation::TargetParent.quarantine_leaf(&op));
        let racing_owner=||->Result<()>{
            w.verify()?;
            // First owner callback after same-inode new publication and
            // short move fence release, before caller's final B3/CAS.
            if !changed.get()&&!stage.exists()&&quarantine.exists()&&target.exists(){
                let held=File::open(&target)?;
                if security::full_file_identity_handle(&held)?==new_id{
                    let stamp=held.metadata()?.modified()?;drop(held);
                    let mut external=OpenOptions::new().write(true).open(&target)?;
                    external.write_all(b"edit")?;external.sync_all()?;external.set_modified(stamp)?;
                    let after=external.metadata()?;
                    ensure!(after.len()==4&&after.modified()?==stamp,"fixture failed to preserve extent/mtime");
                    changed.set(true);
                }
            }
            Ok(())
        };
        assert!(intent.recover(&mut journal,&racing_owner,&mut |_|Ok(())).is_err());
        assert!(changed.get(),"fixture did not mutate at the actual native boundary");
        let row=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,"file.bin")?;
        assert_eq!(row.phase,Phase::NewMoveArmed);assert!(row.receipt.is_none());
        assert_eq!(fs::read(&target)?,b"edit");
        assert_eq!(security::full_file_identity_handle(&File::open(&target)?)?,new_id);
        assert_eq!(fs::read(&quarantine)?,b"old!");
        assert_eq!(security::full_file_identity_handle(&File::open(&quarantine)?)?,old_id);
        assert!(!w.work.join(format!("retired-{history}")).exists());
        // Restart/re-entry reacquires and rehashes. It cannot reuse an
        // earlier in-process digest, even though extent and mtime match.
        drop(journal);
        let conn=crate::owned_workspace_state::open_owned_workspace_state(&w,false)?.context("fixture state missing")?;
        let mut journal=ReplacementJournal::open(conn,&scope)?;
        assert!(intent.recover(&mut journal,&owner,&mut |_|Ok(())).is_err());
        assert_eq!(journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,"file.bin")?.phase,Phase::NewMoveArmed);
        Ok(())
    }
}

#[cfg(test)]
mod scan_provenance_tests{
    use super::*;
    #[test]
    fn replacement_scan_generated_leaf_requires_durable_native_provenance()->Result<()>{
        let temp=tempfile::tempdir()?;let root=temp.path().join("workspace");let state=temp.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;let w=model::Workspace::open(&root,&state)?;
        fs::write(w.root.join("file.bin"),b"old")?;
        let scope="a".repeat(64);let op="b".repeat(64);let history="c".repeat(32);let owner=||w.verify();
        let conn=crate::owned_workspace_state::open_owned_workspace_state(&w,true)?.context("fixture state missing")?;
        let mut journal=ReplacementJournal::open(conn,&scope)?;
        let old=w.inspect("file.bin",None,true)?;
        let r=NativeReplacementReservation::capture(&w.root,&w.work,&scope,&op,"file.bin",&history,&old,
            serde_json::json!({"fixture":1}),&owner)?;
        let expected=w.root.join(StageLocation::TargetParent.leaf(&op));
        fs::write(&expected,b"foreign name not owned")?;
        assert_eq!(recognize_target_parent_candidate(&journal,&w,&expected,&owner)?,NativeCandidateProvenance::UnqualifiedRetain);
        assert_eq!(fs::read(&expected)?,b"foreign name not owned");
        fs::remove_file(&expected)?;r.reserve_name(&mut journal)?;
        fs::write(&expected,b"unbound candidate must remain")?;
        assert_eq!(recognize_target_parent_candidate(&journal,&w,&expected,&owner)?,NativeCandidateProvenance::UnqualifiedRetain);
        assert_eq!(fs::read(&expected)?,b"unbound candidate must remain");
        assert_eq!(recognize_target_parent_candidate(&journal,&w,&w.root.join("ordinary.txt"),&owner)?,NativeCandidateProvenance::NotTransactionName);
        Ok(())
    }

    #[test]
    fn native_seal_no_long_exclusive_lock_allows_concurrent_ro_shared_opens_and_rejects_writer()->Result<()>{
        use std::io::{Read,Write};
        use std::sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}};
        use std::time::Instant;
        let t=tempfile::tempdir()?;let root=t.path().join("workspace");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let w=model::Workspace::open(&root,&state)?;
        let target=w.root.join("big.bin");
        let mib=32u64;let size=mib*1024*1024;
        {
            let mut f=File::create(&target)?;let blk=vec![0x3au8;1024*1024];
            for _ in 0..mib{f.write_all(&blk)?;}
            f.sync_all()?;
        }
        let old=w.inspect("big.bin",None,true)?;
        let scope="a".repeat(64);let op="b".repeat(64);let history="c".repeat(32);
        let conn=crate::owned_workspace_state::open_owned_workspace_state(&w,true)?.context("fixture state")?;
        let mut journal=ReplacementJournal::open(conn,&scope)?;
        let owner=||w.verify();
        let reservation=NativeReplacementReservation::capture(&w.root,&w.work,&scope,&op,"big.bin",&history,
            &old,serde_json::json!({"rev":1}),&owner)?;
        reservation.reserve_name(&mut journal)?;
        let (candidate,bound,_stage)=reservation.create_candidate(&mut journal,&owner)?;
        let blk=vec![0x9cu8;1024*1024];
        for i in 0..mib{candidate.writer_at(i*1024*1024).write_all(&blk)?;}
        candidate.sync_all()?;
        // Hold a concurrent external RO/shared reader thread hammering the old visible file across seal_measured_candidate!
        let stop=Arc::new(AtomicBool::new(false));
        let opens=Arc::new(AtomicU64::new(0));
        let failures=Arc::new(AtomicU64::new(0));
        let max_open_us=Arc::new(AtomicU64::new(0));
        let (stop_c,opens_c,fail_c,max_c,target_c)=(stop.clone(),opens.clone(),failures.clone(),max_open_us.clone(),target.clone());
        let reader_thread=std::thread::spawn(move||{
            let mut buf=[0u8;4096];
            while !stop_c.load(Ordering::Relaxed){
                let t0=Instant::now();
                match OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&target_c){
                    Ok(mut f)=>{
                        let _=f.read(&mut buf);
                        opens_c.fetch_add(1,Ordering::Relaxed);
                        let us=t0.elapsed().as_micros() as u64;
                        max_c.fetch_max(us,Ordering::Relaxed);
                    }
                    Err(_)=>{fail_c.fetch_add(1,Ordering::Relaxed);}
                }
            }
        });
        // Wait until reader thread has started opening the file.
        while opens.load(Ordering::Relaxed)<5{std::thread::yield_now();}
        // Active writer handle must cause Busy/HOLD during seal (write fence denies concurrent writers).
        let writer_handle=OpenOptions::new().write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&target)?;
        let busy_err=reservation.seal_measured_candidate(&mut journal,&bound,&candidate,size,&owner).unwrap_err();
        assert!(cloudsync_transfer_io::source::is_deferred(busy_err.as_ref()),"active writer must defer seal: {busy_err:#}");
        drop(writer_handle);
        // Now with only RO/shared reader thread active, seal_measured_candidate MUST succeed without blocking RO opens!
        let seal_start=Instant::now();
        let (intent,measured_b3)=reservation.seal_measured_candidate(&mut journal,&bound,&candidate,size,&owner)?;
        let seal_ms=seal_start.elapsed().as_millis();
        stop.store(true,Ordering::Relaxed);
        reader_thread.join().unwrap();
        assert_eq!(failures.load(Ordering::Relaxed),0,"RO/shared opens were blocked during seal!");
        assert!(opens.load(Ordering::Relaxed)>=5,"reader thread did not observe concurrent opens");
        let mut expected=blake3::Hasher::new();
        for _ in 0..mib{expected.update(&blk);}
        assert_eq!(measured_b3,expected.finalize().to_hex().as_str());
        drop(candidate);
        let _receipt=intent.recover(&mut journal,&owner,&mut |_|Ok(()))?;
        eprintln!("no_long_lock seal evidence: size={size} seal_ms={seal_ms} concurrent_ro_opens={} ro_failures=0 max_open_us={}",
            opens.load(Ordering::Relaxed),max_open_us.load(Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn standalone_target_parent_candidate_provenance_hides_only_owned_never_foreign()->Result<()>{
        use std::io::Write;
        let t=tempfile::tempdir()?;let base=t.path().canonicalize()?;
        let root=base.join("owned-store");security::create_private(&root)?;
        let control=root.join(".cloudsync-direct");security::create_private(&control)?;
        let state=base.join("state");security::create_private(&state)?;
        let marker_path=control.join("owner.json");
        let bytes=serde_json::to_vec(&serde_json::json!({"version":2,"role":"standalone-local-processor","binding":"f".repeat(64)}))?;
        let marker=security::create_private_final_stage_io(&marker_path)?;
        marker.writer().write_all(&bytes)?;marker.sync_all()?;drop(marker);
        let held_marker=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&marker_path)?;
        let marker_b3=blake3::hash(&bytes).to_hex().to_string();
        let proof=NativeStandaloneControlProof::from_held_marker(&root,&held_marker,&marker_b3)?;
        let owner=||->Result<()>{
            security::locked_path_matches(&held_marker,&marker_path)?;
            ensure!(security::full_file_identity_handle(&held_marker)?==proof.marker_full,"marker changed");Ok(())
        };
        let target=root.join("file.bin");fs::write(&target,b"old")?;
        let original=StableSource::open(&target)?;
        let old=model::Entry{kind:"file".into(),size:3,hash:blake3::hash(b"old").to_hex().to_string(),file_key:original.legacy_file_key().to_owned(),..Default::default()};
        drop(original);
        let scope="a".repeat(64);let op="b".repeat(64);let history="c".repeat(32);
        let mut journal=ReplacementJournal::open(cloudsync_workspace_state::open(&state)?,&scope)?;
        let reservation=NativeReplacementReservation::capture_standalone(&root,&scope,&op,"file.bin",&history,&old,serde_json::json!({"v":1}),&proof,&owner)?;
        reservation.reserve_name(&mut journal)?;
        let (candidate,bound,stage)=reservation.create_candidate(&mut journal,&owner)?;
        assert_eq!(recognize_standalone_target_parent_candidate::<serde_json::Value>(&journal,&root,&stage,&proof,&owner)?,NativeCandidateProvenance::OwnedActive);
        // Foreign file with exact same prefix pattern must NEVER be reported OwnedActive.
        let foreign_stage=root.join(format!(".cloudsync-localapply-stage-{}.tmp","e".repeat(64)));
        let foreign_quarantine=root.join(format!(".cloudsync-localapply-quarantine-{}.tmp","d".repeat(64)));
        fs::write(&foreign_stage,b"foreign stage")?;fs::write(&foreign_quarantine,b"foreign quarantine")?;
        assert_eq!(recognize_standalone_target_parent_candidate::<serde_json::Value>(&journal,&root,&foreign_stage,&proof,&owner)?,NativeCandidateProvenance::UnqualifiedRetain);
        assert_eq!(recognize_standalone_target_parent_candidate::<serde_json::Value>(&journal,&root,&foreign_quarantine,&proof,&owner)?,NativeCandidateProvenance::UnqualifiedRetain);
        assert_eq!(fs::read(&foreign_stage)?,b"foreign stage");assert_eq!(fs::read(&foreign_quarantine)?,b"foreign quarantine");
        // After seal (phase 0), ACL changed to old ACL -> still OwnedActive!
        candidate.writer().write_all(b"new")?;candidate.sync_all()?;
        let _intent=reservation.seal_measured_candidate(&mut journal,&bound,&candidate,3,&owner)?;
        assert_eq!(recognize_standalone_target_parent_candidate::<serde_json::Value>(&journal,&root,&stage,&proof,&owner)?,NativeCandidateProvenance::OwnedActive);
        drop(candidate);
        Ok(())
    }
}
