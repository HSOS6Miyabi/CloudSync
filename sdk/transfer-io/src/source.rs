//! Shared, non-interfering upload-source admission across storage drivers.
//!
//! This is not a snapshot or a write-denying lease. We never create a second
//! copy, deny READ/WRITE/DELETE sharing, or ask another application to close.
//! A source whose actual shared read is blocked is deferred. Compatible open
//! handles are not evidence of a write, and must not prevent an upload.
//! This is not a promise of exclusive/idle access. Identity is rechecked on the
//! actual handle and the current path before consumption and publication.
//!
//! Callers retain their existing content verification: compare the already
//! observed BLAKE3 (or protocol digest) of the actual streamed bytes with the
//! scan/intent. If no trustworthy expected digest exists, use the actual
//! consumed-byte witness plus independent readback. No-body publications
//! always independently re-read. Shared observations never prove no ABA.
use std::{fmt, fs::{File, OpenOptions}, io, path::{Path, PathBuf}};
#[path = "source_content_proof.rs"] mod content_proof;
pub use content_proof::{ActualConsumedContent,ContentDigest,ContentProofMode,ContentProofObserver};

#[derive(Debug)]
pub enum UploadSourceError {
    /// Actual sharing/byte-range violation; compatible handles are allowed.
    Busy,
    /// The OS could not establish the required observation or file identity.
    Unknown(String),
    /// The admitted file version, path, or approved link scope has changed.
    Changed,
    /// The file has a second name that no approval covers. A lasting state,
    /// unlike the others: it ends when that other name is removed.
    Linked,
    /// Ordinary I/O failure; not evidence of another application's file use.
    Io(io::Error),
}
impl fmt::Display for UploadSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("upload source is in use; wait for it to become available"),
            Self::Unknown(s) => write!(f, "upload source availability or identity cannot be verified: {s}"),
            Self::Changed => f.write_str("upload source changed; rescan before publication"),
            Self::Linked => f.write_str("file has another hard link that CloudSync did not create; it stays on hold until that link is removed, and nothing is deleted"),
            Self::Io(e) => write!(f, "upload source I/O: {e}"),
        }
    }
}
impl std::error::Error for UploadSourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self { Self::Io(e) => Some(e), _ => None }
    }
}
impl From<UploadSourceError> for io::Error {
    fn from(error: UploadSourceError) -> Self {
        match error {
            UploadSourceError::Io(e) => e,
            UploadSourceError::Busy => io::Error::new(io::ErrorKind::WouldBlock, error),
            UploadSourceError::Changed | UploadSourceError::Linked => io::Error::new(io::ErrorKind::InvalidData, error),
            UploadSourceError::Unknown(_) => io::Error::other(error),
        }
    }
}
impl From<io::Error> for UploadSourceError{
    fn from(error:io::Error)->Self{map_io(error)}
}
pub type Result<T> = std::result::Result<T, UploadSourceError>;

/// A typed deferred source is a file-local outcome, not a provider outage.
/// Follow both standard error context and an io::Error's stored payload;
/// the latter need not expose that payload itself via Error::source().
/// Ordinary I/O failures and unrelated WouldBlock errors remain distinct.
pub fn is_deferred(mut error:&(dyn std::error::Error+'static))->bool{
    loop{
        if let Some(source)=error.downcast_ref::<UploadSourceError>(){
            return matches!(source,UploadSourceError::Busy|UploadSourceError::Unknown(_)|UploadSourceError::Changed|UploadSourceError::Linked);
        }
        let next=error.downcast_ref::<io::Error>().and_then(io::Error::get_ref)
            .map(|e|e as &(dyn std::error::Error+'static)).or_else(||error.source());
        let Some(next)=next else{return false};
        error=next;
    }
}

/// Classify a scanner's early native sharing failure or typed source defer.
pub fn deferred_error(mut error:&(dyn std::error::Error+'static))->Option<UploadSourceError>{
    loop{
        if let Some(source)=error.downcast_ref::<UploadSourceError>(){
            match source{
                UploadSourceError::Busy=>return Some(UploadSourceError::Busy),
                UploadSourceError::Changed=>return Some(UploadSourceError::Changed),
                UploadSourceError::Linked=>return Some(UploadSourceError::Linked),
                UploadSourceError::Unknown(s)=>return Some(UploadSourceError::Unknown(s.clone())),
                UploadSourceError::Io(_)=>{},
            }
        }
        #[cfg(windows)]
        if error.downcast_ref::<io::Error>().is_some_and(|e|matches!(e.raw_os_error(),Some(32|33))){
            return Some(UploadSourceError::Busy);
        }
        let next=error.downcast_ref::<io::Error>().and_then(io::Error::get_ref)
            .map(|e|e as &(dyn std::error::Error+'static)).or_else(||error.source());
        let Some(next)=next else{return None};error=next;
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity {
    volume: u64,
    object: [u8; 16],
    size: u64,
    modified: i128,
    changed: i128,
    created: i128,
    links: u64,
    cloud_tag: u32,
}

/// Full identity of an already opened, ordinary, single-link file handle.
/// Used for new identity-bound Server/Managed receipts. This is additive:
/// never rewrite an old legacy file-key format to this string. On Windows
/// the exact 64-bit volume and raw 128-bit FileId bytes are preserved.
/// On Unix these are the native dev and inode encoded in the same fixed-width
/// transport representation. It is a handle fact, not path authorization:
/// callers must themselves prove no-follow opening, owned path and policy.
pub fn full_file_identity_handle(file:&File)->Result<String>{
    let id=identity(file,false)?;
    if id.links!=1{return Err(UploadSourceError::Changed)}
    Ok(format_native_identity(&id))
}

fn format_native_identity(id:&Identity)->String{
    use std::fmt::Write as _;
    let mut out=format!("{:016x}:",id.volume);
    for byte in id.object{write!(&mut out,"{byte:02x}").expect("write to String");}
    out
}

/// Explicit extension for a caller that owns the provider-specific scope.
/// This does not bypass native type, hardlink count, or Cloud-tag validation.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum SpecialKind { ApprovedHardlink, ResidentCloud }
type ScopeCheck=std::sync::Arc<dyn Fn(&File,&Path,u64)->Result<()>+Send+Sync>;
struct Scope {kind:SpecialKind,check:ScopeCheck}
fn generation_digest(id:&Identity,scope:Option<SpecialKind>,caller_path:bool,usn:Option<i64>)->String{
    let mut h=blake3::Hasher::new();
    h.update(b"cloudsync-stable-source-generation-v1\0");
    h.update(&id.volume.to_le_bytes());h.update(&id.object);
    h.update(&id.size.to_le_bytes());h.update(&id.modified.to_le_bytes());
    h.update(&id.changed.to_le_bytes());h.update(&id.created.to_le_bytes());
    h.update(&id.links.to_le_bytes());h.update(&id.cloud_tag.to_le_bytes());
    h.update(&[match scope{None=>0,Some(SpecialKind::ApprovedHardlink)=>1,Some(SpecialKind::ResidentCloud)=>2},u8::from(caller_path)]);
    match usn{Some(value)=>{h.update(&[1]);h.update(&value.to_le_bytes());},None=>{h.update(&[0]);}}
    h.finalize().to_hex().to_string()
}

/// Strict metadata-only native generation observation on an already-held
/// ordinary synchronous handle. No path open, payload read or namespace grant.
/// Actual positive per-file USN is mandatory for this conditional history
/// proof; NTFS unsupported/unavailable handle or non-NTFS is UNKNOWN. Even a
/// genuine matching USN/identity cannot prove content B3 or exclude all
/// mapped-write ABA; caller must retain the actual held move/owner authority.
pub fn ordinary_generation_handle(file:&File)->Result<String>{
    let before=identity(file,false)?;
    if before.links!=1||before.created==0||before.cloud_tag!=0{return Err(UploadSourceError::Changed)}
    let usn=source_usn(file).ok_or_else(||UploadSourceError::Unknown("actual native generation USN unavailable".into()))?;
    let after=identity(file,false)?;
    let after_usn=source_usn(file).ok_or_else(||UploadSourceError::Unknown("actual native generation USN readback unavailable".into()))?;
    if before!=after||usn!=after_usn{return Err(UploadSourceError::Changed)}
    Ok(generation_digest(&before,None,false,Some(usn)))
}
/// Combined strict metadata-only native identity + generation + logical length
/// on an already-held ordinary synchronous handle. Performs the exact same
/// before/after identity and USN readback stability proof as
/// `ordinary_generation_handle` without redundant extra handle queries.
pub fn ordinary_identity_and_generation_handle(file:&File)->Result<(String,String,u64)>{
    let before=identity(file,false)?;
    if before.links!=1||before.created==0||before.cloud_tag!=0{return Err(UploadSourceError::Changed)}
    let usn=source_usn(file).ok_or_else(||UploadSourceError::Unknown("actual native generation USN unavailable".into()))?;
    let after=identity(file,false)?;
    let after_usn=source_usn(file).ok_or_else(||UploadSourceError::Unknown("actual native generation USN readback unavailable".into()))?;
    if before!=after||usn!=after_usn{return Err(UploadSourceError::Changed)}
    Ok((format_native_identity(&before),generation_digest(&before,None,false,Some(usn)),before.size))
}
/// Compact, handle-free witness for reopening a previously admitted source.
/// Private native identity includes full file ID and volume, kind, length and
/// timestamps. This alone is NOT a content proof; use verify_generation_content
/// to verify the actual prior streamed digest on the newly admitted source.
#[derive(Clone)]
pub struct SourceGenerationToken{
    path:PathBuf,identity:Identity,original_usn:Option<i64>,
    scope_kind:Option<SpecialKind>,scope_check:Option<ScopeCheck>,caller_path:bool,
}
impl fmt::Debug for SourceGenerationToken{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.debug_struct("SourceGenerationToken").field("path",&self.path)
            .field("identity",&self.identity).field("scope",&self.scope_kind).finish_non_exhaustive()
    }
}

/// Attribute-only held identity, no full-file snapshot and no UI dependency.
/// The ordinary constructor accepts only a single ordinary file. An explicit
/// special scope owns its caller's policy callback until the last commit fence.
pub struct StableSource {
    path:PathBuf,held:File,identity:Identity,original_usn:Option<i64>,
    legacy_file_key:String,scope:Option<Scope>,caller_path:bool,
}
impl fmt::Debug for StableSource{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.debug_struct("StableSource").field("path",&self.path).field("identity",&self.identity)
            .field("scope",&self.scope.as_ref().map(|s|s.kind)).field("caller_path",&self.caller_path).finish_non_exhaustive()
    }
}
/// A tiny final destructive-replacement sharing fence, never an upload lock.
/// Readers and FILE_SHARE_DELETE remain permitted. Existing data writers
/// cause Busy; a new writer cannot acquire write-data access only while this
/// handle is alive. Hold solely across an immediately dispatched,
/// identity-bound atomic rename/metadata transition; no body read, transfer,
/// digest, retry delay or remote I/O while held. Dropping it restores ordinary
/// shared R/W/D admission. This type intentionally exposes no data handle.
pub struct ReplacementWriteFence<'a>{_handle:File,_source:&'a StableSource}
impl StableSource{
    pub fn open(path:&Path)->Result<Self>{Self::open_inner(path,None,false)}
    /// Legacy standalone SDK: the caller explicitly supplied this ordinary
    /// file path, and may intentionally name one of its hardlinks. This is
    /// not a workspace selection or an authorization for a reparse target.
    /// Keep the original physical file ID/link count and verify the exact same
    /// path on every read/commit. CloudSync workspace uploads must instead use
    /// open() or the approved-hardlink policy callback.
    pub fn open_caller_path(path:&Path)->Result<Self>{Self::open_inner(path,None,true)}
    /// Callers such as a Cloud Files provider must supply a real owned-scope
    /// witness; it is rechecked before actual reads and final publication.
    pub fn open_special(path:&Path,kind:SpecialKind,check:impl Fn(&File,&Path,u64)->Result<()>+Send+Sync+'static)->Result<Self>{
        Self::open_inner(path,Some(Scope{kind,check:std::sync::Arc::new(check)}),false)
    }
    fn open_inner(path:&Path,scope:Option<Scope>,caller_path:bool)->Result<Self>{
        let path=std::path::absolute(path).map_err(map_io)?;
        let held=open_handle(&path,false)?;
        let allow_cloud=scope.as_ref().is_some_and(|s|s.kind==SpecialKind::ResidentCloud);
        let identity=identity(&held,allow_cloud)?;
        let original_usn=source_usn(&held);
        let legacy_file_key=legacy_key(&held)?;
        let source=Self{path,held,identity,original_usn,legacy_file_key,scope,caller_path};
        source.verify_unchanged_inner()?;
        Ok(source)
    }
    fn resident(&self)->bool{self.scope.as_ref().is_some_and(|s|s.kind==SpecialKind::ResidentCloud)}
    pub fn path(&self) -> &Path { &self.path }
    pub fn len(&self) -> u64 { self.identity.size }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    /// The same legacy key representation as model::file_key/cloud::file_id.
    /// This value came from the admitted handle, not a second path lookup.
    pub fn legacy_file_key(&self)->&str { &self.legacy_file_key }
    /// Optional native ordinary identity already obtained during admission.
    /// This is a cached handle fact, not proof that the path remains current.
    /// Callers may record it ONLY alongside the actual successful content
    /// and generation fence; no syscall, second reader or payload hash.
    #[inline]
    pub fn cached_ordinary_native_id(&self)->Option<String>{
        let id=&self.identity;
        (self.scope.is_none()&&!self.caller_path&&id.links==1&&id.cloud_tag==0&&id.volume!=0&&id.object!=[0;16])
            .then(||format_native_identity(id))
    }
    /// Same nanoseconds-since-Unix-epoch representation as model::Entry.
    pub fn modified_ns(&self)->u64{
        #[cfg(windows)]
        let nanos=(self.identity.modified-116_444_736_000_000_000)*100;
        #[cfg(not(windows))]
        let nanos=self.identity.modified;
        nanos.clamp(0,u64::MAX as i128) as u64
    }

    fn check_scope(&self,file:&File)->Result<()>{
        match self.scope.as_ref(){
            None if self.identity.cloud_tag==0&&(self.identity.links==1||(self.caller_path&&self.identity.links>0))=>Ok(()),
            Some(s) if (s.kind==SpecialKind::ApprovedHardlink&&self.identity.links>1&&self.identity.cloud_tag==0)
                ||(s.kind==SpecialKind::ResidentCloud&&self.identity.links==1&&self.identity.cloud_tag!=0)=>
                (s.check)(file,&self.path,self.identity.size),
            None if self.identity.cloud_tag==0&&self.identity.links>1=>Err(UploadSourceError::Linked),
            _=>Err(UploadSourceError::Changed),
        }
    }
    fn check_identity(&self, file: &File) -> Result<()> {
        if identity(file,self.resident())? == self.identity { Ok(()) } else { Err(UploadSourceError::Changed) }
    }
    fn check_usn(&self)->Result<()>{
        // NTFS can report a mapped-data write while mtime and ChangeTime
        // remain unchanged. Compare only two genuine per-file observations;
        // unsupported or unavailable USN is optional, not a separate gate.
        if let (Some(original),Some(current))=(self.original_usn,source_usn(&self.held)){
            if original!=current{return Err(UploadSourceError::Changed)}
        }
        Ok(())
    }

    /// The SDK/transport may need an independent cursor, including a retry of
    /// a known-uncommitted request. Reopen the *same* identity, not a path that
    /// merely has the same length. Never clone a Windows file handle and assume
    /// its seek position is independent. The caller must still verify the
    /// source before the remote finalization and retain streamed digest checks.
    pub fn open_reader(&self) -> Result<File> {
        self.check_identity(&self.held)?;
        self.check_usn()?;
        let reader=if self.resident(){
            self.verify_unchanged_inner()?;
            // CF ReOpenFile+NO_RECALL can return Win32 87. Open this same
            // no-follow/no-recall path and check the actual returned identity.
            reopen_current(&self.path,true)?
        }else{reopen_current(&self.path,true)?};
        self.check_identity(&reader)?;
        self.check_scope(&reader)?;
        self.check_identity(&reader)?;
        self.check_usn()?;
        if self.resident(){self.verify_unchanged_inner()?;}
        Ok(reader)
    }
    /// Compare two independently qualified admissions around the caller's own
    /// metadata-only update, before any body is consumed. This is deliberately
    /// NOT a generation/unchanged-content proof: the second admission captures
    /// new ChangeTime/USN, which may include unrelated concurrent changes.
    /// Require identical physical identity, path, data extent/mtime, creation,
    /// link/tag and both scope policies; callers still owe actual BLAKE3 proof.
    pub fn verify_same_admission_after_owned_metadata_change(&self,fresh:&StableSource)->Result<()>{
        let a=&self.identity;let b=&fresh.identity;
        if self.path!=fresh.path||self.caller_path!=fresh.caller_path
            ||self.scope.as_ref().map(|s|s.kind)!=fresh.scope.as_ref().map(|s|s.kind)
            ||a.volume!=b.volume||a.object!=b.object||a.size!=b.size||a.modified!=b.modified
            ||a.created!=b.created||a.links!=b.links||a.cloud_tag!=b.cloud_tag
        {return Err(UploadSourceError::Changed)}
        // The original retained handle must still name the new admission's
        // exact current native object; cannot accidentally re-admit a path
        // replacement or discard the original special scope authorization.
        if identity(&self.held,self.resident())?!=fresh.identity{return Err(UploadSourceError::Changed)}
        self.check_scope(&fresh.held)?;
        fresh.verify_unchanged_inner()
    }

    /// Capture admitted full identity and retained original scope policy, not
    /// just a truncated legacy key. No source handle is retained directly;
    /// the special policy callback is caller-owned (core captures roots only).
    pub fn generation_token(&self)->Result<SourceGenerationToken>{
        self.verify_unchanged_inner()?;
        Ok(SourceGenerationToken{path:self.path.clone(),identity:self.identity.clone(),
            original_usn:self.original_usn,scope_kind:self.scope.as_ref().map(|s|s.kind),
            scope_check:self.scope.as_ref().map(|s|s.check.clone()),caller_path:self.caller_path})
    }
    /// Persistable observation of the already-admitted native generation.
    /// This does not serialize authority or grant a later open, and must be
    /// accompanied by the actual logical digest and a renewed approved scope.
    /// Missing versus present USN remains distinct (conservative HOLD).
    pub fn generation_fingerprint(&self)->Result<String>{
        self.verify_unchanged_inner()?;
        let result=generation_digest(&self.identity,self.scope.as_ref().map(|s|s.kind),self.caller_path,self.original_usn);
        self.verify_unchanged_inner()?;
        Ok(result)
    }
    /// Compare a renewed admission against the exact original path, native
    /// identity and scope. Optional USN is compared only if genuine both times;
    /// a token never authorizes opening an otherwise ineligible file.
    pub fn verify_generation_token(&self,token:&SourceGenerationToken)->Result<()>{
        if self.path!=token.path||self.identity!=token.identity||self.caller_path!=token.caller_path
            ||self.scope.as_ref().map(|s|s.kind)!=token.scope_kind{return Err(UploadSourceError::Changed);}
        if let (Some(a),Some(b))=(token.original_usn,self.original_usn){if a!=b{return Err(UploadSourceError::Changed);}}
        self.verify_unchanged_inner()?;
        if let Some(original_check)=&token.scope_check{
            // Even if a new admission uses a different callback (moved root
            // policy), the ORIGINAL policy must still authorize this file.
            (original_check)(&self.held,&self.path,self.identity.size)?;
        }
        self.verify_unchanged_inner()
    }
    pub fn verify_unchanged(&self)->Result<()>{self.verify_unchanged_inner()}
    /// Qualify a still-current physical object for a destructive local name
    /// switch, not for upload/read access. Caller already consumed/verified
    /// the bytes, holds required parent/path authority and must drop this
    /// fence immediately after the atomic namespace operation. Windows
    /// sharing is the actual kernel write-access witness; no PID guessing.
    #[cfg(windows)]
    pub fn acquire_replacement_write_fence(&self)->Result<ReplacementWriteFence<'_>>{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_NO_RECALL,FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_READ,FILE_SHARE_DELETE,
        };
        self.verify_unchanged_inner()?;
        // Request read-data rights so the kernel actually participates in
        // share checks; attribute-only opens can bypass them.
        let handle=OpenOptions::new().read(true)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL)
            .open(&self.path).map_err(map_io)?;
        self.check_identity(&handle)?;
        self.check_scope(&handle)?;
        self.check_identity(&self.held)?;
        self.check_usn()?;
        self.check_identity(&reopen_current(&self.path,false)?)?;
        Ok(ReplacementWriteFence{_handle:handle,_source:self})
    }
    #[cfg(not(windows))]
    pub fn acquire_replacement_write_fence(&self)->Result<ReplacementWriteFence<'_>>{
        Err(UploadSourceError::Unknown("destructive replacement write fence unsupported".into()))
    }
    /// Lightweight in-flight block fence, not an admission or commit check.
    /// It verifies exact current/held native identity and metadata without a
    /// fresh data-access probe or a provider/root query per small block.
    /// Call open_reader and verify_unchanged at the operation's boundaries.
    pub fn verify_identity_only(&self)->Result<()>{
        self.check_identity(&self.held)?;
        self.check_identity(&reopen_current(&self.path,false)?)
    }

    fn verify_unchanged_inner(&self) -> Result<()> {
        self.check_identity(&self.held)?;
        let current = reopen_current(&self.path, false)?;
        self.check_identity(&current)?;
        self.check_scope(&current)?;
        // A short actual shared-data open detects real incompatible sharing,
        // not all other PIDs. Read-only external handles and compatible idle
        // writers must not block a transfer. The caller's streaming digest
        // and exact native metadata fence detect actual edits, never promise
        // that no future mutation can occur. CF scope was qualified above.
        let reader=reopen_current(&self.path,true)?;
        self.check_identity(&reader)?;
        drop(reader);
        self.check_identity(&current)?;
        self.check_identity(&self.held)?;
        self.check_usn()?;
        // Re-resolve the name after the probe too: both old handles may still
        // describe the original file if another program replaced its path.
        self.check_identity(&reopen_current(&self.path,false)?)
    }
}

#[cfg(windows)]
fn source_usn(file:&File)->Option<i64>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::{IO::DeviceIoControl,Ioctl::{FSCTL_READ_FILE_USN_DATA,READ_FILE_USN_DATA}};
    // Query only this already held file. Never open the volume or enumerate
    // its journal. Synchronous stack buffers, naturally aligned for USN_V3.
    let input=READ_FILE_USN_DATA{MinMajorVersion:2,MaxMajorVersion:3};
    let mut buf=[0u64;256];let mut got=0;
    if unsafe{DeviceIoControl(file.as_raw_handle() as _,FSCTL_READ_FILE_USN_DATA,
        (&input as *const READ_FILE_USN_DATA).cast(),std::mem::size_of_val(&input) as u32,
        buf.as_mut_ptr().cast(),std::mem::size_of_val(&buf) as u32,&mut got,std::ptr::null_mut())}==0{return None}
    decode_file_usn(&buf,got)
}
#[cfg(windows)]
#[inline]
fn decode_file_usn(buf:&[u64],got:u32)->Option<i64>{
    let got=got as usize;if got<8||got>std::mem::size_of_val(buf){return None}
    // The kernel completed the request on the synchronous handle. Validate
    // record length/version before accessing the fixed USN field.
    let bytes=unsafe{std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(),got)};
    let len=u32::from_le_bytes(bytes[..4].try_into().ok()?) as usize;
    let major=u16::from_le_bytes(bytes[4..6].try_into().ok()?);
    let offset=match major{2=>24,3=>40,_=>return None};
    if len>got||len<offset+8{return None}
    let usn=i64::from_le_bytes(bytes[offset..offset+8].try_into().ok()?);
    (usn>0).then_some(usn)
}
/// Metadata-only per-file USN on the existing exclusive IOCP file. Tag the
/// event's low bit so this one explicit synchronous metadata observation
/// does not enqueue a completion into the payload IOCP callback. The stack
/// buffers live until GetOverlappedResult reports terminal completion.
/// Microsoft: GetQueuedCompletionStatus hEvent low-bit suppression contract.
#[cfg(windows)]
fn source_usn_exclusive(file:&File)->Option<i64>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{Foundation::{CloseHandle,ERROR_IO_PENDING,GetLastError,HANDLE},
        System::{IO::{DeviceIoControl,GetOverlappedResult,OVERLAPPED},Ioctl::{FSCTL_READ_FILE_USN_DATA,READ_FILE_USN_DATA},Threading::CreateEventW}};
    struct Event(HANDLE);
    impl Drop for Event{fn drop(&mut self){unsafe{CloseHandle(self.0)};}}
    let event=Event(unsafe{CreateEventW(std::ptr::null(),1,0,std::ptr::null())});
    if event.0.is_null(){return None}
    let mut ov:OVERLAPPED=unsafe{std::mem::zeroed()};
    ov.hEvent=((event.0 as usize)|1) as HANDLE;
    let input=READ_FILE_USN_DATA{MinMajorVersion:2,MaxMajorVersion:3};
    let mut buf=[0u64;256];let mut got=0u32;
    let h=file.as_raw_handle() as HANDLE;
    let issued=unsafe{DeviceIoControl(h,FSCTL_READ_FILE_USN_DATA,
        (&input as *const READ_FILE_USN_DATA).cast(),std::mem::size_of_val(&input) as u32,
        buf.as_mut_ptr().cast(),std::mem::size_of_val(&buf) as u32,std::ptr::null_mut(),&mut ov)};
    if issued==0&&unsafe{GetLastError()}!=ERROR_IO_PENDING{return None}
    if unsafe{GetOverlappedResult(h,&ov,&mut got,1)}==0{return None}
    decode_file_usn(&buf,got)
}
/// Strict held generation for a newly published exclusive overlapped file.
/// No pathname reopen, payload reread or change to the ordinary source gate.
#[cfg(windows)]
pub fn ordinary_generation_exclusive(file:&crate::file::Exclusive)->Result<String>{
    let before=identity(file,false)?;
    if before.links!=1||before.created==0||before.cloud_tag!=0{return Err(UploadSourceError::Changed)}
    let usn=source_usn_exclusive(file).ok_or_else(||UploadSourceError::Unknown("actual held IOCP file generation USN unavailable".into()))?;
    let after=identity(file,false)?;
    let after_usn=source_usn_exclusive(file).ok_or_else(||UploadSourceError::Unknown("actual held IOCP file generation readback unavailable".into()))?;
    if before!=after||usn!=after_usn{return Err(UploadSourceError::Changed)}
    Ok(generation_digest(&before,None,false,Some(usn)))
}
#[cfg(not(windows))]
fn source_usn(_:&File)->Option<i64>{None}

fn reopen_current(path: &Path, read_data: bool) -> Result<File> {
    open_handle(path, read_data).map_err(|error| match error {
        UploadSourceError::Io(ref e) if e.kind() == io::ErrorKind::NotFound => UploadSourceError::Changed,
        other => other,
    })
}

fn map_io(e: io::Error) -> UploadSourceError {
    #[cfg(windows)]
    if matches!(e.raw_os_error(), Some(32 | 33)) {
        // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION. Permission denied,
        // path ambiguity, and arbitrary I/O errors are NOT busy.
        return UploadSourceError::Busy;
    }
    UploadSourceError::Io(e)
}

#[cfg(windows)]
fn open_handle(path: &Path, read_data: bool) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE,
    };
    let mut options = OpenOptions::new();
    options.read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL);
    if !read_data {
        // An attribute-only handle pins the old identity but does not request
        // the data access rights that can prevent another exclusive opener.
        options.access_mode(FILE_READ_ATTRIBUTES);
    }
    options.open(path).map_err(map_io)
}

#[cfg(windows)]
fn identity(file: &File,allow_resident_cloud:bool) -> Result<Identity> {
    use std::{mem::{size_of, zeroed}, os::windows::io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandleEx, FileBasicInfo, FileIdInfo, FileStandardInfo,FileAttributeTagInfo,
        FILE_BASIC_INFO, FILE_ID_INFO, FILE_STANDARD_INFO, FILE_ATTRIBUTE_TAG_INFO, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let mut basic: FILE_BASIC_INFO = unsafe { zeroed() };
    let mut id: FILE_ID_INFO = unsafe { zeroed() };
    let mut standard: FILE_STANDARD_INFO = unsafe { zeroed() };
    let h = file.as_raw_handle() as _;
    let ok = unsafe {
        GetFileInformationByHandleEx(h, FileBasicInfo, (&mut basic as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) != 0 &&
        GetFileInformationByHandleEx(h, FileIdInfo, (&mut id as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 &&
        GetFileInformationByHandleEx(h, FileStandardInfo, (&mut standard as *mut FILE_STANDARD_INFO).cast(), size_of::<FILE_STANDARD_INFO>() as u32) != 0
    };
    if !ok {
        return Err(UploadSourceError::Unknown(format!("file identity: {}", io::Error::last_os_error())));
    }
    if standard.Directory != 0 ||
        standard.DeletePending != 0 || standard.EndOfFile < 0 || standard.NumberOfLinks == 0 {
        return Err(UploadSourceError::Changed);
    }
    let mut cloud_tag=0;
    if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        if !allow_resident_cloud{return Err(UploadSourceError::Changed)}
        use windows_sys::Win32::System::SystemServices::{IO_REPARSE_TAG_CLOUD,IO_REPARSE_TAG_CLOUD_MASK};
        let mut tag:FILE_ATTRIBUTE_TAG_INFO=unsafe{zeroed()};
        if unsafe{GetFileInformationByHandleEx(h,FileAttributeTagInfo,(&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)}==0 {
            return Err(UploadSourceError::Unknown("cannot verify native cloud reparse tag".into()));
        }
        if (tag.ReparseTag & !IO_REPARSE_TAG_CLOUD_MASK)!=IO_REPARSE_TAG_CLOUD{return Err(UploadSourceError::Changed)}
        cloud_tag=tag.ReparseTag;
    }else if basic.FileAttributes&(0x1000|0x40000|0x400000)!=0 {
        return Err(UploadSourceError::Unknown("ordinary source may recall nonlocal data".into()));
    }
    if id.VolumeSerialNumber == 0 || id.FileId.Identifier == [0; 16] ||
        basic.LastWriteTime == 0 || basic.ChangeTime == 0 {
        return Err(UploadSourceError::Unknown("incomplete native file identity".into()));
    }
    Ok(Identity {
        volume: id.VolumeSerialNumber, object: id.FileId.Identifier,
        size: standard.EndOfFile as u64, modified: basic.LastWriteTime as i128,
        changed: basic.ChangeTime as i128, created: basic.CreationTime as i128,
        links: standard.NumberOfLinks as u64,cloud_tag,
    })
}

#[cfg(windows)]
fn legacy_key(file:&File)->Result<String>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
    let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    if unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}==0||
        info.dwVolumeSerialNumber==0||(info.nFileIndexHigh==0&&info.nFileIndexLow==0){
        return Err(UploadSourceError::Unknown("legacy scan file identity unavailable".into()));
    }
    Ok(format!("{:x}:{:x}",info.dwVolumeSerialNumber,(u64::from(info.nFileIndexHigh)<<32)|u64::from(info.nFileIndexLow)))
}

#[cfg(not(windows))]
fn open_handle(path: &Path, _read_data: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)] {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path).map_err(map_io)
}
#[cfg(unix)]
fn identity(file: &File,_allow_resident_cloud:bool) -> Result<Identity> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata().map_err(map_io)?;
    if !m.is_file() || m.nlink() == 0 { return Err(UploadSourceError::Changed); }
    let mut object = [0; 16];
    object[..8].copy_from_slice(&m.ino().to_le_bytes());
    Ok(Identity { volume: m.dev(), object, size:m.len(),
        modified:m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128,
        changed:m.ctime() as i128 * 1_000_000_000 + m.ctime_nsec() as i128,
        created:0, links:m.nlink(),cloud_tag:0 })
}
#[cfg(unix)]
fn legacy_key(file:&File)->Result<String>{
    use std::os::unix::fs::MetadataExt;
    let m=file.metadata().map_err(map_io)?;
    Ok(format!("{}:{}",m.dev(),m.ino()))
}
#[cfg(not(any(windows,unix)))]
fn identity(_file: &File,_allow_resident_cloud:bool) -> Result<Identity> {
    Err(UploadSourceError::Unknown("native file identity unsupported".into()))
}
#[cfg(not(any(windows,unix)))]
fn legacy_key(_file:&File)->Result<String>{Err(UploadSourceError::Unknown("legacy file identity unavailable".into()))}
#[cfg(all(test,windows))]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        os::windows::fs::OpenOptionsExt,
        process::{Child, ChildStdout, Command, Stdio},
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};

    /// An actual separate process owns a real ordinary test file. No handles
    /// from real user applications are opened or changed by this fixture.
    #[test]
    fn fixture_hold() {
        let Some(path) = std::env::var_os("CLOUDSYNC_UPLOAD_SOURCE_TEST_PATH") else { return };
        let path=PathBuf::from(path);
        let parent=path.parent().expect("fixture directory");
        assert!(parent.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("cloudsync-source-fixture-")));
        assert_eq!(path.file_name().and_then(|x|x.to_str()),Some("source.bin"));
        assert_eq!(parent.parent().and_then(|x|std::fs::canonicalize(x).ok()),
            std::fs::canonicalize(std::env::temp_dir()).ok(),"only private test temp directory");
        let mode = std::env::var("CLOUDSYNC_UPLOAD_SOURCE_TEST_MODE").unwrap();
        assert!(matches!(mode.as_str(),"read"|"write"|"exclusive"|"directory"));
        let mut options = OpenOptions::new();
        options.read(true).write(matches!(mode.as_str(),"write"|"exclusive"))
            .share_mode(if mode == "exclusive" { 0 } else { FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE });
        let file = if mode=="directory"{
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
            options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(parent)
        }else{options.open(path)}.expect("external process opens real fixture");
        println!("UPLOAD-SOURCE-FIXTURE-READY");
        io::stdout().flush().unwrap();
        // Parent drops the pipe to allow natural closure, including panic.
        let mut byte = [0;1];
        let _ = io::stdin().read(&mut byte);
        drop(file);
    }
    struct Holder { child:Child, _stdout:BufReader<ChildStdout> }
    impl Holder {
        fn open(path: &Path, mode: &str) -> Self {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact","source::tests::fixture_hold","--nocapture"])
                .env("CLOUDSYNC_UPLOAD_SOURCE_TEST_PATH",path)
                .env("CLOUDSYNC_UPLOAD_SOURCE_TEST_MODE",mode)
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
                .spawn().expect("spawn actual external test process");
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            let ready = reader.by_ref().lines().any(|l| l.is_ok_and(|x| x.ends_with("UPLOAD-SOURCE-FIXTURE-READY")));
            if !ready {
                drop(child.stdin.take());
                let _ = child.wait();
                panic!("external test process could not establish requested file handle");
            }
            Self { child, _stdout:reader }
        }
    }
    impl Drop for Holder {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            // The child only waits for the fixture stdin; normal EOF closes
            // its handle. Do not terminate an unrelated process.
            let success=self.child.wait().is_ok_and(|status|status.success());
            if !std::thread::panicking() { assert!(success,"fixture child natural exit"); }
        }
    }

    #[test]
    fn owned_metadata_refresh_requires_actual_same_file_and_fresh_guard(){
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW,SetFileAttributesW,FILE_ATTRIBUTE_HIDDEN};
        let d=tempfile::tempdir().unwrap();let p=d.path().join("source.bin");
        std::fs::write(&p,b"same").unwrap();
        let old=StableSource::open(&p).unwrap();let old_token=old.generation_token().unwrap();
        let w=p.as_os_str().encode_wide().chain(std::iter::once(0)).collect::<Vec<_>>();
        let attrs=unsafe{GetFileAttributesW(w.as_ptr())};assert_ne!(attrs,u32::MAX);
        assert_ne!(unsafe{SetFileAttributesW(w.as_ptr(),attrs^FILE_ATTRIBUTE_HIDDEN)},0);
        let fresh=StableSource::open(&p).unwrap();
        old.verify_same_admission_after_owned_metadata_change(&fresh).unwrap();
        fresh.verify_no_body_content(ContentDigest::new(4,blake3::hash(b"same"))).unwrap();
        // The ordinary generation contract is still strict; an actual
        // metadata refresh is a distinct fresh admission, not a bypass.
        if old.identity!=fresh.identity||old.original_usn!=fresh.original_usn{
            assert!(matches!(fresh.verify_generation_token(&old_token),Err(UploadSourceError::Changed)));
        }
        std::fs::rename(&p,d.path().join("old.bin")).unwrap();std::fs::write(&p,b"same").unwrap();
        let replacement=StableSource::open(&p).unwrap();
        assert!(matches!(fresh.verify_same_admission_after_owned_metadata_change(&replacement),Err(UploadSourceError::Changed)));
    }

    #[test]
    fn actual_full_native_handle_identity_no_legacy_rewrite(){
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO,FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT};
        let d=tempfile::tempdir().unwrap();let p=d.path().join("source.bin");let q=d.path().join("renamed.bin");
        std::fs::write(&p,b"same bytes").unwrap();
        let file=OpenOptions::new().read(true).share_mode(7).open(&p).unwrap();let id=full_file_identity_handle(&file).unwrap();
        let mut native:FILE_ID_INFO=unsafe{std::mem::zeroed()};
        assert_ne!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,(&mut native as *mut FILE_ID_INFO).cast(),std::mem::size_of_val(&native) as u32)},0);
        assert_eq!(id,format!("{:016x}:{}",native.VolumeSerialNumber,native.FileId.Identifier.iter().map(|b|format!("{b:02x}")).collect::<String>()));
        assert_eq!(id.len(),49);
        std::fs::rename(&p,&q).unwrap();assert_eq!(full_file_identity_handle(&File::open(&q).unwrap()).unwrap(),id);
        std::fs::write(&p,b"same bytes").unwrap();assert_ne!(full_file_identity_handle(&File::open(&p).unwrap()).unwrap(),id);
        assert_eq!(full_file_identity_handle(&file).unwrap(),id);drop(file);
        let alias=d.path().join("alias.bin");std::fs::hard_link(&q,&alias).unwrap();
        assert!(matches!(full_file_identity_handle(&File::open(&q).unwrap()),Err(UploadSourceError::Changed)));
        assert!(matches!(full_file_identity_handle(&File::open(&alias).unwrap()),Err(UploadSourceError::Changed)));
        std::fs::remove_file(alias).unwrap();assert_eq!(full_file_identity_handle(&File::open(&q).unwrap()).unwrap(),id);
        let dir=OpenOptions::new().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).share_mode(7).open(d.path()).unwrap();
        assert!(full_file_identity_handle(&dir).is_err());
    }

    #[test]
    fn idle_source_is_original_no_staging_and_readers_have_independent_positions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.bin");
        let bytes = b"0123456789abcdef";
        std::fs::write(&path,bytes).unwrap();
        let source = StableSource::open(&path).unwrap();
        assert_eq!(source.len(),bytes.len() as u64);
        assert_eq!(source.legacy_file_key(),legacy_key(&File::open(&path).unwrap()).unwrap());
        assert_eq!(source.modified_ns(),std::fs::metadata(&path).unwrap().modified().unwrap()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64);
        let mut first = source.open_reader().unwrap();
        let mut piece=[0;4];
        first.read_exact(&mut piece).unwrap();assert_eq!(&piece,b"0123");
        let mut second=source.open_reader().unwrap();
        second.read_exact(&mut piece).unwrap();assert_eq!(&piece,b"0123");
        first.read_exact(&mut piece).unwrap();assert_eq!(&piece,b"4567");
        source.verify_unchanged().unwrap();
        assert_eq!(dir.path().read_dir().unwrap().count(),1,"no secondary source");
    }

    #[test]
    fn shared_external_and_directory_handles_do_not_block_but_exclusive_defers() {
        for mode in ["read","write","directory","exclusive"] {
            let dir=tempfile::Builder::new().prefix("cloudsync-source-fixture-").tempdir().unwrap();
            let path=dir.path().join("source.bin");
            std::fs::write(&path,b"real").unwrap();
            let holder=Holder::open(&path,mode);
            if mode=="exclusive"{
                assert!(matches!(StableSource::open(&path),Err(UploadSourceError::Busy)));
            }else{
                let source=StableSource::open(&path).expect("compatible external handle must not block");
                let mut read=source.open_reader().unwrap();let mut bytes=Vec::new();
                read.read_to_end(&mut bytes).unwrap();assert_eq!(bytes,b"real");
                source.verify_unchanged().unwrap();
            }
            drop(holder);
            let source=StableSource::open(&path).expect("same file is admissible after close");
            source.verify_unchanged().unwrap();
        }
    }

    #[test]
    fn admitted_source_does_not_prevent_external_open_or_block_compatible_access() {
        let dir=tempfile::Builder::new().prefix("cloudsync-source-fixture-").tempdir().unwrap();
        let path=dir.path().join("source.bin");
        std::fs::write(&path,b"real").unwrap();
        let source=StableSource::open(&path).unwrap();
        // The retained handle requests only attributes: even a user program
        // that asks for an exclusive data handle can still open this file.
        let holder=Holder::open(&path,"exclusive");
        assert!(matches!(source.open_reader(),Err(UploadSourceError::Busy)));
        drop(holder);
        let reader=source.open_reader().unwrap();
        // During streamed reads we never deny *any* sharing; a normal external
        // writer can open/write/delete-sharing beside the reader.
        let holder=Holder::open(&path,"write");
        source.verify_unchanged().unwrap();
        drop(holder);drop(reader);
        source.verify_unchanged().unwrap();
    }

    #[test]
    fn same_length_mutation_and_path_replacement_abort() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("source.bin");
        std::fs::write(&path,b"abcd").unwrap();
        let source=StableSource::open(&path).unwrap();
        let reader=source.open_reader().unwrap();
        // Actual same-length replacement of data, restore mtime to show that
        // a size/mtime-only guard is insufficient.
        let mtime=std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut writer=OpenOptions::new().write(true)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&path).unwrap();
        writer.write_all(b"wxyz").unwrap();writer.sync_all().unwrap();
        writer.set_times(std::fs::FileTimes::new().set_modified(mtime)).unwrap();
        drop(writer);
        assert!(matches!(source.verify_unchanged(),Err(UploadSourceError::Changed)));
        drop(reader);drop(source);
        let source=StableSource::open(&path).unwrap();
        std::fs::rename(&path,dir.path().join("previous.bin")).unwrap();
        std::fs::write(&path,b"wxyz").unwrap();
        assert!(matches!(source.verify_unchanged(),Err(UploadSourceError::Changed)));
        assert!(matches!(source.open_reader(),Err(UploadSourceError::Changed)));
    }

    #[test]
    fn optional_usn_detects_active_mapped_write_without_full_reread(){
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{Foundation::CloseHandle,System::Memory::{
            CreateFileMappingW,MapViewOfFile,FlushViewOfFile,UnmapViewOfFile,PAGE_READWRITE,FILE_MAP_WRITE}};
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("source.bin");
        std::fs::write(&path,vec![65u8;4096]).unwrap();
        let source=StableSource::open(&path).unwrap();
        let Some(before)=source.original_usn else{
            // The observation is optional on non-NTFS or unavailable journals.
            assert_ne!(std::env::var("CLOUDSYNC_REQUIRE_USN_TEST").as_deref(),Ok("1"),"the change journal must be readable on this runner");
            eprintln!("optional USN unavailable on fixture volume; not a positive USN test");
            return
        };
        let writer=OpenOptions::new().read(true).write(true)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&path).unwrap();
        let mapping=unsafe{CreateFileMappingW(writer.as_raw_handle() as _,std::ptr::null(),
            PAGE_READWRITE,0,0,std::ptr::null())};assert!(!mapping.is_null());
        let view=unsafe{MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,4096)};assert!(!view.Value.is_null());
        unsafe{*view.Value.cast::<u8>()=66;assert_ne!(FlushViewOfFile(view.Value,4096),0);}
        let after=source_usn(&source.held);
        let metadata_same=identity(&source.held,false).unwrap()==source.identity;
        let verified=source.verify_unchanged();
        unsafe{assert_ne!(UnmapViewOfFile(view),0);assert_ne!(CloseHandle(mapping),0);}
        drop(writer);
        eprintln!("mapped-write witness: USN {before} -> {after:?}; native metadata unchanged={metadata_same}");
        assert!(matches!(after,Some(usn) if usn!=before));
        assert!(matches!(verified,Err(UploadSourceError::Changed)));
    }

    #[test]
    fn unapproved_hardlink_is_not_an_ordinary_source() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("source.bin");
        std::fs::write(&path,b"real").unwrap();
        std::fs::hard_link(&path,dir.path().join("other.bin")).unwrap();
        assert!(matches!(StableSource::open(&path),Err(UploadSourceError::Linked)));
    }

    #[test]
    fn scoped_hardlink_check_is_mandatory_and_revocation_blocks_reopen(){
        use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("source.bin");
        std::fs::write(&path,b"same original").unwrap();
        assert!(matches!(StableSource::open_special(&path,SpecialKind::ApprovedHardlink,|_,_,_|Ok(())),Err(UploadSourceError::Changed)));
        std::fs::hard_link(&path,dir.path().join("approved-link.bin")).unwrap();
        assert!(matches!(StableSource::open_special(&path,SpecialKind::ApprovedHardlink,|_,_,_|Err(UploadSourceError::Changed)),Err(UploadSourceError::Changed)));
        let approved=Arc::new(AtomicBool::new(true));let live=approved.clone();
        let source=StableSource::open_special(&path,SpecialKind::ApprovedHardlink,move|_,_,_|{
            if live.load(Ordering::Acquire){Ok(())}else{Err(UploadSourceError::Changed)}
        }).unwrap();
        source.open_reader().unwrap();
        approved.store(false,Ordering::Release);
        assert!(matches!(source.open_reader(),Err(UploadSourceError::Changed)));
        assert!(matches!(source.verify_unchanged(),Err(UploadSourceError::Changed)));
    }

    #[test]
    fn caller_supplied_ordinary_hardlink_preserves_legacy_path_read_but_not_workspace_policy(){
        let d=tempfile::tempdir().unwrap();let p=d.path().join("source.bin");let alias=d.path().join("alias.bin");
        std::fs::write(&p,b"original").unwrap();std::fs::hard_link(&p,&alias).unwrap();
        assert!(matches!(StableSource::open(&alias),Err(UploadSourceError::Linked)));
        let source=StableSource::open_caller_path(&alias).unwrap();
        let mut data=Vec::new();source.open_reader().unwrap().read_to_end(&mut data).unwrap();assert_eq!(data,b"original");
        // Replacing the named alias is not accepted merely because its bytes
        // are identical. The original physical inode continues to exist.
        std::fs::remove_file(&alias).unwrap();std::fs::write(&alias,b"original").unwrap();
        assert!(matches!(source.verify_unchanged(),Err(UploadSourceError::Changed)));
    }

    #[test]
    fn deferred_classification_preserves_typed_source_context(){
        for e in [UploadSourceError::Busy,UploadSourceError::Changed,
                  UploadSourceError::Unknown("test".into())]{
            assert!(is_deferred(&e));
            assert!(is_deferred(&io::Error::from(e)));
        }
        assert!(!is_deferred(&UploadSourceError::Io(io::Error::other("unrelated"))));
        assert!(!is_deferred(&io::Error::new(io::ErrorKind::WouldBlock,"network backpressure")));

        assert!(matches!(deferred_error(&io::Error::from_raw_os_error(32)),Some(UploadSourceError::Busy)));
        assert!(matches!(deferred_error(&io::Error::from_raw_os_error(33)),Some(UploadSourceError::Busy)));
        assert!(deferred_error(&io::Error::from_raw_os_error(5)).is_none());
        assert!(deferred_error(&io::Error::new(io::ErrorKind::WouldBlock,"network")).is_none());
        assert!(matches!(deferred_error(&UploadSourceError::Changed),Some(UploadSourceError::Changed)));
    }
}

#[cfg(all(test,windows))]
#[test]
fn replacement_write_fence_compatible_upload_and_reader_but_existing_writer_busy(){
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
    const ALL:u32=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
    let d=tempfile::tempdir().unwrap();let path=d.path().join("owned-fence.bin");
    std::fs::write(&path,b"owned synthetic data").unwrap();
    let writer=OpenOptions::new().write(true).share_mode(ALL).open(&path).unwrap();
    let source=StableSource::open(&path).unwrap();
    assert!(source.open_reader().is_ok(),"compatible upload must keep working");
    assert!(matches!(source.acquire_replacement_write_fence(),Err(UploadSourceError::Busy)));
    drop(writer);
    let reader=OpenOptions::new().read(true).share_mode(ALL).open(&path).unwrap();
    let source=StableSource::open(&path).unwrap();
    let fence=source.acquire_replacement_write_fence().unwrap();
    assert!(OpenOptions::new().read(true).share_mode(ALL).open(&path).is_ok());
    assert_eq!(OpenOptions::new().write(true).share_mode(ALL).open(&path).unwrap_err().raw_os_error(),Some(32));
    drop(fence);
    assert!(OpenOptions::new().write(true).share_mode(ALL).open(&path).is_ok());
    drop(reader);
}

#[cfg(all(test,windows))]
#[test]
fn ordinary_held_generation_required_usn_matches_shared_source_and_rejects_new_inode(){
    let d=tempfile::tempdir().unwrap();let p=d.path().join("actual-native-generation.bin");
    std::fs::write(&p,b"actual synthetic generation").unwrap();
    let file=File::open(&p).unwrap();let expected=ordinary_generation_handle(&file).expect("actual NTFS USN required");
    let admitted=StableSource::open(&p).unwrap();assert_eq!(admitted.generation_fingerprint().unwrap(),expected);
    drop(admitted);drop(file);
    let parked=d.path().join("parked.bin");std::fs::rename(&p,&parked).unwrap();
    std::fs::write(&p,b"actual synthetic generation").unwrap();
    let fresh=File::open(&p).unwrap();
    assert_ne!(ordinary_generation_handle(&fresh).expect("actual distinct NTFS USN"),expected);
}

#[cfg(all(test,windows))]
#[test]
fn exclusive_native_generation_uses_same_held_object_and_no_iocp_payload_collision()->Result<()>{
    use std::{io::Write,os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
    let d=tempfile::tempdir().map_err(map_io)?;
    let file=d.path().join("synthetic-held");
    let raw=File::options().create_new(true).read(true).write(true).share_mode(0).custom_flags(FILE_FLAG_OVERLAPPED).open(&file).map_err(map_io)?;
    let exclusive=unsafe{crate::file::Exclusive::from_overlapped(raw)}.map_err(map_io)?;
    exclusive.writer().write_all(b"synthetic bytes").map_err(map_io)?;exclusive.sync_all().map_err(map_io)?;
    let id=full_file_identity_handle(&exclusive)?;let held=ordinary_generation_exclusive(&exclusive)?;
    // The ordinary IOCP payload API must still work after metadata query.
    let mut actual=Vec::new();std::io::Read::read_to_end(&mut exclusive.reader(),&mut actual).map_err(map_io)?;
    assert_eq!(actual,b"synthetic bytes");assert_eq!(ordinary_generation_exclusive(&exclusive)?,held);
    drop(exclusive);
    let fresh=File::open(&file).map_err(map_io)?;
    assert_eq!(full_file_identity_handle(&fresh)?,id);
    // Write-handle CLOSE can advance USN. A fresh read-only generation,
    // rather than the provisional held value, is the committed observation.
    let committed=ordinary_generation_handle(&fresh)?;
    drop(fresh);
    let fresh=File::open(&file).map_err(map_io)?;
    assert_eq!(ordinary_generation_handle(&fresh)?,committed);
    Ok(())
}
