//! In-process boundary for a trusted package and repository authority.
//! Neither the CLI parser nor repository data can supply an implementation.
use crate::immutable_pack::ObservedPreviewAuthority;
use crate::local_managed_repository::{ManagedNativePreviewWorkerGrant, ManagedPreviewWitness};
#[cfg(all(windows, feature = "resident-preview-worker"))]
use crate::preview_pack::{
    NativeWorkerInstallReference, OwnerNativeWorkerInstall, TrustedNativeWorkerProvision,
};
use anyhow::{ensure, Context, Result};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

fn opaque_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

#[derive(Clone, Debug)]
pub struct RevocationGate(Arc<AtomicBool>);
impl Default for RevocationGate {
    fn default() -> Self {
        Self::new()
    }
}
impl RevocationGate {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }
    pub fn is_active(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    pub fn revoke(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SharedNativePublicationGrant {
    pub repository: String,
    pub shared_scope: String,
    pub generation: u64,
    pub shared_policy_digest: String,
    pub package_digest: String,
}
impl SharedNativePublicationGrant {
    pub fn shared_reference(&self) -> Result<[u8; 32]> {
        ensure!(
            opaque_hex64(&self.repository),
            "invalid native preview repository grant"
        );
        crate::preview_pack::native_shared_publication_reference(
            &self.shared_scope,
            self.generation,
            &self.shared_policy_digest,
            &self.package_digest,
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ItemRequest {
    pub session: String,
    pub epoch: String,
    pub repository: String,
    pub workspace_identity: String,
    pub catalog_generation: u64,
    pub key_version: u32,
    pub policy_digest: String,
    pub path: String,
    pub logical_id: String,
    pub content_version: String,
    pub directory_id: String,
    pub parent_id: String,
    pub digest: String,
    pub size: u64,
    pub publish: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub struct ItemApproval {
    pub request: ItemRequest,
    pub shared_scope: String,
    pub generation: u64,
    pub shared_policy_digest: String,
    pub package_digest: String,
}
/// Implemented by the already authenticated product host. Re-observe the
/// independent repository policy each time, including logout/revocation.
/// A read approval must not imply permission to publish. The local package
/// owner must verify signing/import provenance, protected installation,
/// AppContainer membership, zero capabilities and no network exemptions.
pub trait ResidentPreviewHost: Send + Sync {
    fn current_approval(&self, request: &ItemRequest) -> Option<ItemApproval>;
    #[cfg(all(windows, feature = "resident-preview-worker"))]
    fn current_installation(
        &self,
        _approval: &ItemApproval,
    ) -> Option<NativeWorkerInstallReference> {
        None
    }
    #[cfg(all(windows, feature = "resident-preview-worker"))]
    fn acquire_installation(&self, _approval: &ItemApproval) -> Option<OwnerNativeWorkerInstall> {
        None
    }
}

/// Read-only receiver host for a device with zero local Worker installation.
/// Denies all publication requests and permanently retires upon revocation.
pub struct ReadOnlyResidentPreviewHost {
    grant: SharedNativePublicationGrant,
    gate: RevocationGate,
    fence: ObservedPreviewAuthority,
}
impl ReadOnlyResidentPreviewHost {
    pub fn new(grant: SharedNativePublicationGrant, gate: RevocationGate) -> Result<Self> {
        let _ = grant.shared_reference()?;
        ensure!(gate.is_active(), "resident preview read grant already revoked");
        Ok(Self {
            grant,
            gate,
            fence: ObservedPreviewAuthority::default(),
        })
    }
}
impl ResidentPreviewHost for ReadOnlyResidentPreviewHost {
    fn current_approval(&self, request: &ItemRequest) -> Option<ItemApproval> {
        if request.publish
            || request.repository != self.grant.repository
            || request.catalog_generation == 0
            || request.key_version == 0
            || request.size == 0
            || !opaque_hex64(&request.session)
            || !opaque_hex64(&request.epoch)
            || !opaque_hex64(&request.policy_digest)
        {
            return None;
        }
        if !self.fence.check(|| self.gate.is_active()) {
            return None;
        }
        Some(ItemApproval {
            request: request.clone(),
            shared_scope: self.grant.shared_scope.clone(),
            generation: self.grant.generation,
            shared_policy_digest: self.grant.shared_policy_digest.clone(),
            package_digest: self.grant.package_digest.clone(),
        })
    }
}

pub(crate) struct ItemLease<'a> {
    host: &'a dyn ResidentPreviewHost,
    grant: ItemApproval,
    shared: [u8; 32],
    fence: ObservedPreviewAuthority,
    #[cfg(all(windows, feature = "resident-preview-worker"))]
    installation: std::sync::OnceLock<NativeWorkerInstallReference>,
}
impl<'a> ItemLease<'a> {
    pub(crate) fn acquire(host: &'a dyn ResidentPreviewHost, request: ItemRequest) -> Result<Self> {
        let grant = host
            .current_approval(&request)
            .context("resident item authorization absent")?;
        ensure!(
            grant.request == request,
            "resident item authorization changed"
        );
        let shared = crate::preview_pack::native_shared_publication_reference(
            &grant.shared_scope,
            grant.generation,
            &grant.shared_policy_digest,
            &grant.package_digest,
        )?;
        let lease = Self {
            host,
            grant,
            shared,
            fence: ObservedPreviewAuthority::default(),
            #[cfg(all(windows, feature = "resident-preview-worker"))]
            installation: std::sync::OnceLock::new(),
        };
        ensure!(lease.current(), "resident item authorization retired");
        Ok(lease)
    }
    pub(crate) fn shared_reference(&self) -> [u8; 32] {
        self.shared
    }
    pub(crate) fn current(&self) -> bool {
        self.fence
            .check(|| self.host.current_approval(&self.grant.request).as_ref() == Some(&self.grant))
    }
    pub(crate) fn witness(
        &self,
        w: &ManagedPreviewWitness,
        policy: &str,
    ) -> Option<ManagedNativePreviewWorkerGrant> {
        let r = &self.grant.request;
        let c = &w.current;
        if r.session != w.scope.owner_session
            || r.epoch != w.scope.owner_epoch
            || r.repository != w.repo_id
            || r.workspace_identity != w.scope.profile.root_identity
            || r.catalog_generation != w.catalog_generation
            || r.key_version != c.key_version
            || r.policy_digest != policy
            || r.path != c.relative_path
            || r.logical_id != c.logical_id
            || r.content_version != c.content_version
            || r.directory_id != c.directory_id
            || r.parent_id != c.parent_id
            || r.digest != c.source.hash
            || r.size != c.source.size
            || !self.current()
        {
            return None;
        }
        Some(ManagedNativePreviewWorkerGrant {
            witness: w.clone(),
            active_policy_digest: policy.into(),
            shared_publication_scope: self.grant.shared_scope.clone(),
            shared_publication_generation: self.grant.generation,
            shared_policy_digest: self.grant.shared_policy_digest.clone(),
            package_digest: self.grant.package_digest.clone(),
        })
    }
}
#[cfg(all(windows, feature = "resident-preview-worker"))]
impl TrustedNativeWorkerProvision for ItemLease<'_> {
    fn current_native_worker_reference(&self) -> Option<NativeWorkerInstallReference> {
        if !self.grant.request.publish || !self.current() {
            return None;
        }
        let reference = self.host.current_installation(&self.grant);
        if !self.fence.check(|| {
            reference
                .as_ref()
                .and_then(|r| r.shared_publication_reference().ok())
                == Some(self.shared)
                && reference
                    .as_ref()
                    .is_some_and(|r| self.installation.get_or_init(|| r.clone()) == r)
        }) || !self.current()
        {
            return None;
        }
        reference
    }
    fn approved_native_worker(&self) -> Option<OwnerNativeWorkerInstall> {
        let before = self.current_native_worker_reference()?;
        let file = self.host.acquire_installation(&self.grant);
        if !self.fence.check(|| file.is_some()) {
            return None;
        }
        let file = file?;
        (self.current_native_worker_reference().as_ref() == Some(&before)).then_some(file)
    }
}

#[cfg(all(windows, feature = "resident-preview-worker"))]
mod windows_qualified_host {
    use super::*;
    use crate::managed_local_security as security;
    use sha2::{Digest, Sha256};
    use std::{
        ffi::{c_void, OsStr},
        fs::{self, File},
        io::{Read, Seek, SeekFrom, Write},
        os::windows::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
            io::{AsRawHandle, FromRawHandle},
        },
        path::{Path, PathBuf},
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            EqualSid, GetAce, GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation,
            IsValidSid, IsWellKnownSid, TokenUser, WinLocalSystemSid, ACCESS_ALLOWED_ACE,
            ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID,
            SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, FileIdInfo, GetFileInformationByHandleEx, CREATE_NEW,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
            FILE_SHARE_WRITE, READ_CONTROL, DELETE, FILE_LIST_DIRECTORY,
        },
        System::{
            SystemServices::ACCESS_ALLOWED_ACE_TYPE,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    #[link(name = "userenv")]
    extern "system" {
        fn CreateAppContainerProfile(
            name: *const u16,
            display: *const u16,
            description: *const u16,
            capabilities: *const c_void,
            capability_count: u32,
            sid: *mut PSID,
        ) -> i32;
        fn DeleteAppContainerProfile(name: *const u16) -> i32;
        fn DeriveAppContainerSidFromAppContainerName(name: *const u16, sid: *mut PSID) -> i32;
        fn GetAppContainerFolderPath(sid_str: *const u16, path: *mut *mut u16) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn FreeSid(sid: PSID) -> *mut c_void;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *const c_void);
    }

    struct RawHandle(HANDLE);
    impl Drop for RawHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }
    struct FreeSidGuard(PSID);
    impl Drop for FreeSidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeSid(self.0);
                }
            }
        }
    }
    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    struct CoMemGuard(*mut u16);
    impl Drop for CoMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CoTaskMemFree(self.0.cast());
                }
            }
        }
    }

    fn wide_nul(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }
    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    unsafe fn wide_ptr_to_string(ptr: *const u16) -> Result<String> {
        ensure!(!ptr.is_null(), "null wide string pointer");
        let mut len = 0usize;
        while len < 32768 && *ptr.add(len) != 0 {
            len += 1;
        }
        ensure!(len > 0 && len < 32768, "wide string length out of bounds");
        Ok(String::from_utf16(std::slice::from_raw_parts(ptr, len))?)
    }
    fn sid_to_string(sid: PSID) -> Result<String> {
        unsafe {
            let mut ptr: *mut u16 = null_mut();
            ensure!(
                ConvertSidToStringSidW(sid, &mut ptr) != 0 && !ptr.is_null(),
                "cannot encode SID string"
            );
            let _guard = LocalGuard(ptr.cast());
            wide_ptr_to_string(ptr)
        }
    }
    fn current_user_sid_string() -> Result<String> {
        unsafe {
            let mut token: HANDLE = null_mut();
            ensure!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0,
                "cannot open process token"
            );
            let token = RawHandle(token);
            let mut n = 0u32;
            GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut n);
            ensure!(n > 0 && n <= 65536, "unexpected token user buffer size");
            let words = (n as usize + size_of::<usize>() - 1) / size_of::<usize>();
            let mut buf = vec![0usize; words];
            ensure!(
                GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), n, &mut n) != 0,
                "cannot query token user"
            );
            let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
            ensure!(!sid.is_null() && IsValidSid(sid) != 0, "invalid user SID");
            sid_to_string(sid)
        }
    }
    fn derive_appcontainer_sid(profile_name: &str) -> Result<(Vec<u8>, String)> {
        ensure!(
            !profile_name.is_empty()
                && profile_name.len() <= 64
                && profile_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
            "invalid AppContainer profile name"
        );
        let name_w = wide_nul(OsStr::new(profile_name));
        let mut raw_sid: PSID = null_mut();
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut raw_sid) };
        let guard = FreeSidGuard(raw_sid);
        ensure!(
            hr == 0 && !guard.0.is_null() && unsafe { IsValidSid(guard.0) } != 0,
            "cannot derive AppContainer SID"
        );
        let len = unsafe { GetLengthSid(guard.0) } as usize;
        ensure!((16..=68).contains(&len), "AppContainer SID size out of range");
        let bytes = unsafe { std::slice::from_raw_parts(guard.0.cast::<u8>(), len) }.to_vec();
        let text = sid_to_string(guard.0)?;
        Ok((bytes, text))
    }
    fn verify_appcontainer_temp_exists(ac_sid_str: &str) -> Result<PathBuf> {
        let sid_w = wide_nul(OsStr::new(ac_sid_str));
        let mut folder_ptr: *mut u16 = null_mut();
        let hr = unsafe { GetAppContainerFolderPath(sid_w.as_ptr(), &mut folder_ptr) };
        let _guard = CoMemGuard(folder_ptr);
        ensure!(
            hr == 0 && !folder_ptr.is_null(),
            "AppContainer profile folder unavailable (hr=0x{:08x})",
            hr as u32
        );
        let folder = PathBuf::from(unsafe { wide_ptr_to_string(folder_ptr)? });
        let temp = folder.join("Temp");
        let meta = fs::symlink_metadata(&temp)
            .context("AppContainer Temp directory missing from profile folder")?;
        ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "AppContainer Temp path is not an ordinary directory"
        );
        Ok(temp)
    }
    fn file_id_24(file: &File) -> Result<[u8; 24]> {
        let mut id: FILE_ID_INFO = unsafe { std::mem::zeroed() };
        ensure!(
            unsafe {
                GetFileInformationByHandleEx(
                    file.as_raw_handle() as HANDLE,
                    FileIdInfo,
                    (&mut id as *mut FILE_ID_INFO).cast(),
                    size_of::<FILE_ID_INFO>() as u32,
                )
            } != 0
                && id.VolumeSerialNumber != 0
                && id.FileId.Identifier != [0; 16],
            "native worker physical file ID unavailable"
        );
        let mut out = [0u8; 24];
        out[..8].copy_from_slice(&id.VolumeSerialNumber.to_le_bytes());
        out[8..].copy_from_slice(&id.FileId.Identifier);
        Ok(out)
    }
    fn sha256_exact(file: &File, expected_len: u64) -> Result<[u8; 32]> {
        let mut reader = file;
        reader.seek(SeekFrom::Start(0))?;
        ensure!(
            reader.metadata()?.len() == expected_len && expected_len > 0,
            "native worker file length mismatch"
        );
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        let mut total = 0u64;
        while total < expected_len {
            let step = (expected_len - total).min(buf.len() as u64) as usize;
            let n = reader.read(&mut buf[..step])?;
            ensure!(n > 0, "unexpected EOF reading native worker");
            hasher.update(&buf[..n]);
            total += n as u64;
        }
        let mut extra = [0u8; 1];
        ensure!(reader.read(&mut extra)? == 0, "native worker grew during digest");
        Ok(hasher.finalize().into())
    }
    fn verify_qualified_install_acl(file: &File, approved_sid: &[u8]) -> Result<()> {
        let _ = security::acl_fingerprint_handle(file)?;
        ensure!((16..=68).contains(&approved_sid.len()), "approved SID length invalid");
        let mut aligned = [0u32; 17];
        unsafe {
            std::ptr::copy_nonoverlapping(
                approved_sid.as_ptr(),
                aligned.as_mut_ptr().cast::<u8>(),
                approved_sid.len(),
            );
            let pkg_sid: PSID = aligned.as_mut_ptr().cast();
            ensure!(IsValidSid(pkg_sid) != 0, "approved AppContainer SID invalid");
            let (mut owner, mut acl, mut sd): (PSID, *mut ACL, *mut c_void) =
                (null_mut(), null_mut(), null_mut());
            let err = GetSecurityInfo(
                file.as_raw_handle() as _,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut sd,
            );
            let _sd = LocalGuard(sd);
            ensure!(
                err == 0 && !owner.is_null() && !acl.is_null() && !sd.is_null(),
                "install security descriptor unavailable"
            );
            let (mut control, mut revision) = (0u16, 0u32);
            ensure!(
                GetSecurityDescriptorControl(sd, &mut control, &mut revision) != 0
                    && control & SE_DACL_PROTECTED != 0
                    && (*acl).AceCount == 3,
                "install DACL must be protected with exact 3 ACEs"
            );
            let (mut own, mut sys, mut pkg) = (0u32, 0u32, 0u32);
            for idx in 0..3 {
                let mut ace_ptr = null_mut();
                ensure!(
                    GetAce(acl, idx, &mut ace_ptr) != 0 && !ace_ptr.is_null(),
                    "cannot read install ACE"
                );
                let hdr = &*(ace_ptr as *const ACE_HEADER);
                ensure!(
                    hdr.AceType as u32 == ACCESS_ALLOWED_ACE_TYPE
                        && hdr.AceFlags == 0
                        && hdr.AceSize as usize >= size_of::<ACCESS_ALLOWED_ACE>(),
                    "unexpected install ACE header"
                );
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                let who: PSID = std::ptr::addr_of!(ace.SidStart).cast_mut().cast();
                ensure!(
                    IsValidSid(who) != 0
                        && GetLengthSid(who) as usize
                            + std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart)
                            <= hdr.AceSize as usize,
                    "install ACE SID out of bounds"
                );
                if EqualSid(who, owner) != 0 {
                    ensure!(ace.Mask == 0x1f01ff, "install owner ACE mask mismatch");
                    own += 1;
                } else if IsWellKnownSid(who, WinLocalSystemSid) != 0 {
                    ensure!(ace.Mask == 0x1f01ff, "install SYSTEM ACE mask mismatch");
                    sys += 1;
                } else if EqualSid(who, pkg_sid) != 0 {
                    ensure!(ace.Mask == 0x1200a9, "install AppContainer ACE must be RX-only");
                    pkg += 1;
                } else {
                    anyhow::bail!("install DACL grants unexpected principal");
                }
            }
            ensure!(
                (own, sys, pkg) == (1, 1, 1),
                "install DACL missing required principal"
            );
        }
        Ok(())
    }
    fn verify_ordinary_ancestors(path: &Path, dir: bool) -> Result<()> {
        security::ordinary(path, dir)?;
        security::local_ntfs(path)?;
        for ancestor in path.ancestors().skip(1).filter(|p| p.has_root()) {
            security::ordinary(ancestor, true)?;
        }
        Ok(())
    }

    #[derive(Clone, Debug)]
    pub struct WorkerResourceBudgets {
        pub deadline_ms: u32,
        pub memory_limit: u64,
        pub max_source_bytes: u64,
        pub max_decoded_bytes: u64,
    }
    impl Default for WorkerResourceBudgets {
        fn default() -> Self {
            Self {
                deadline_ms: 45_000,
                memory_limit: 512 * 1024 * 1024,
                max_source_bytes: 32 * 1024 * 1024,
                max_decoded_bytes: 64 * 1024 * 1024,
            }
        }
    }

    /// The ordinary release may omit the native Worker. This observation
    /// neither issues a repository grant nor installs an AppContainer.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum MachineWorkerStatus {
        Portable,
        Missing,
        Unverified,
        SignedPresent,
    }
    impl MachineWorkerStatus {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Portable => "portable_install",
                Self::Missing => "worker_not_installed",
                Self::Unverified => "worker_verification_unavailable",
                Self::SignedPresent => "signed_worker_present_owner_policy_required",
            }
        }
    }

    struct SignedMachineWorker {
        path: PathBuf,
        digest: String,
        _admission: File,
        _desktop: File,
        _worker: File,
    }
    fn probe_signed_machine_worker() -> Result<(MachineWorkerStatus, Option<SignedMachineWorker>)> {
        unsafe extern "C" {
            fn cs_lock_verified_update(desktop: *const u16, path: *const u16,
                expected: *const u8, locked: *mut HANDLE) -> i32;
        }
        let Some(admission) = crate::cloud::machine_runtime_admission()? else {
            return Ok((MachineWorkerStatus::Portable, None));
        };
        let running = std::env::current_exe()?.canonicalize()?;
        let root = running.parent().context("machine product executable has no parent")?;
        ensure!(running == root.join("cloudsync.exe") || running == root.join("CloudSyncDesktop.exe"),
            "unexpected machine product executable");
        let desktop = root.join("CloudSyncDesktop.exe");
        let path = root.join("CloudSyncResidentWorker.exe");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((MachineWorkerStatus::Missing, None)),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        // Lock both exact ordinary files before the existing native signature
        // verifier opens them by name. Machine admission excludes maintenance.
        for p in [&desktop, &path] {
            verify_ordinary_ancestors(p, false)?;
            ensure!(p.canonicalize()? == *p, "machine package path changed");
        }
        let open = |p: &Path| -> Result<File> {
            Ok(fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ)
                .share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?)
        };
        let desktop_file = open(&desktop)?;
        let desktop_identity = file_id_24(&desktop_file)?;
        let observed = open(&path)?;
        let identity = file_id_24(&observed)?;
        let len = observed.metadata()?.len();
        ensure!(len > 0 && len <= 128 * 1024 * 1024, "machine worker file size out of range");
        let digest = hex_lower(&sha256_exact(&observed, len)?);
        let mut locked: HANDLE = null_mut();
        let hr = unsafe { cs_lock_verified_update(wide_nul(desktop.as_os_str()).as_ptr(),
            wide_nul(path.as_os_str()).as_ptr(), digest.as_ptr(), &mut locked) };
        ensure!(hr == 0 && !locked.is_null(), "machine worker publisher verification unavailable");
        let worker = unsafe { File::from_raw_handle(locked as _) };
        ensure!(file_id_24(&worker)? == identity && file_id_24(&open(&path)?)? == identity
            && file_id_24(&open(&desktop)?)? == desktop_identity
            && hex_lower(&sha256_exact(&worker, len)?) == digest, "machine package observation changed");
        Ok((MachineWorkerStatus::SignedPresent, Some(SignedMachineWorker {
            path, digest, _admission: admission, _desktop: desktop_file, _worker: worker,
        })))
    }

    /// Fixed local installation observation. Errors mean unknown/unverified,
    /// not a missing file; no renderer is started and no repository is changed.
    pub fn machine_worker_status() -> MachineWorkerStatus {
        match probe_signed_machine_worker() {
            Ok((status, _)) => status,
            Err(_) => MachineWorkerStatus::Unverified,
        }
    }
    pub struct QualifiedAppContainerPreviewHost {
        profile_name: String,
        ac_sid_str: String,
        grant: SharedNativePublicationGrant,
        reference: NativeWorkerInstallReference,
        gate: RevocationGate,
        fence: ObservedPreviewAuthority,
    }
    impl QualifiedAppContainerPreviewHost {
        pub fn open(
            install_root: &Path,
            profile_name: &str,
            owner_incarnation: &str,
            package_generation: u64,
            grant: SharedNativePublicationGrant,
            budgets: WorkerResourceBudgets,
            gate: RevocationGate,
        ) -> Result<Self> {
            ensure!(gate.is_active(), "worker host revocation gate inactive");
            ensure!(
                opaque_hex64(owner_incarnation) && package_generation > 0,
                "invalid owner incarnation or package generation"
            );
            let _ = grant.shared_reference()?;
            verify_ordinary_ancestors(install_root, true)?;
            let canonical_root = install_root.canonicalize()?;
            ensure!(
                canonical_root == install_root,
                "worker install root must be canonical"
            );
            let (approved_sid, ac_sid_str) = derive_appcontainer_sid(profile_name)?;
            let _ = verify_appcontainer_temp_exists(&ac_sid_str)?;
            let root_handle = fs::OpenOptions::new()
                .read(true)
                .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&canonical_root)?;
            verify_qualified_install_acl(&root_handle, &approved_sid)?;
            let root_identity = security::identity(&canonical_root, true)?;
            let exe_path = canonical_root.join("CloudSyncResidentWorker.exe");
            verify_ordinary_ancestors(&exe_path, false)?;
            ensure!(
                exe_path.canonicalize()? == exe_path,
                "worker executable path not canonical"
            );
            let exe_file = fs::OpenOptions::new()
                .read(true)
                .access_mode(FILE_GENERIC_READ)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&exe_path)?;
            let _ = security::locked_id(&exe_file)?;
            verify_qualified_install_acl(&exe_file, &approved_sid)?;
            let exe_len = exe_file.metadata()?.len();
            let exe_id = file_id_24(&exe_file)?;
            let sha = sha256_exact(&exe_file, exe_len)?;
            ensure!(
                hex_lower(&sha) == grant.package_digest,
                "worker SHA-256 does not match approved grant package_digest"
            );
            let reference = NativeWorkerInstallReference {
                owner_incarnation: owner_incarnation.into(),
                package_digest: grant.package_digest.clone(),
                package_generation,
                shared_publication_scope: grant.shared_scope.clone(),
                shared_publication_generation: grant.generation,
                shared_policy_digest: grant.shared_policy_digest.clone(),
                install_root: canonical_root,
                install_root_identity: root_identity,
                executable_id: exe_id,
                executable_len: exe_len,
                sha256: sha,
                approved_sid,
                deadline_ms: budgets.deadline_ms,
                memory_limit: budgets.memory_limit,
                max_source_bytes: budgets.max_source_bytes,
                max_decoded_bytes: budgets.max_decoded_bytes,
            };
            let host = Self {
                profile_name: profile_name.into(),
                ac_sid_str,
                grant,
                reference,
                gate,
                fence: ObservedPreviewAuthority::default(),
            };
            let _ = host
                .open_verified_executable()
                .context("initial qualified worker verification failed")?;
            Ok(host)
        }
        pub fn shared_grant(&self) -> &SharedNativePublicationGrant {
            &self.grant
        }
        pub fn install_reference(&self) -> &NativeWorkerInstallReference {
            &self.reference
        }
        fn open_verified_executable(&self) -> Result<File> {
            if !self.fence.check(|| self.gate.is_active()) {
                anyhow::bail!("qualified worker host retired");
            }
            let (sid, sid_str) = derive_appcontainer_sid(&self.profile_name)?;
            ensure!(
                sid == self.reference.approved_sid && sid_str == self.ac_sid_str,
                "AppContainer derived SID changed"
            );
            let _ = verify_appcontainer_temp_exists(&self.ac_sid_str)?;
            let root = &self.reference.install_root;
            verify_ordinary_ancestors(root, true)?;
            ensure!(
                root.canonicalize()? == *root
                    && security::identity(root, true)? == self.reference.install_root_identity,
                "qualified install root changed"
            );
            let dir = fs::OpenOptions::new()
                .read(true)
                .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(root)?;
            verify_qualified_install_acl(&dir, &self.reference.approved_sid)?;
            let exe_path = root.join("CloudSyncResidentWorker.exe");
            security::ordinary(&exe_path, false)?;
            let file = fs::OpenOptions::new()
                .read(true)
                .access_mode(FILE_GENERIC_READ)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&exe_path)?;
            let _ = security::locked_id(&file)?;
            verify_qualified_install_acl(&file, &self.reference.approved_sid)?;
            ensure!(
                exe_path.canonicalize()? == exe_path
                    && file_id_24(&file)? == self.reference.executable_id
                    && sha256_exact(&file, self.reference.executable_len)?
                        == self.reference.sha256,
                "qualified worker executable changed"
            );
            Ok(file)
        }
    }
    impl ResidentPreviewHost for QualifiedAppContainerPreviewHost {
        fn current_approval(&self, request: &ItemRequest) -> Option<ItemApproval> {
            if request.repository != self.grant.repository
                || request.catalog_generation == 0
                || request.key_version == 0
                || request.size == 0
                || !opaque_hex64(&request.session)
                || !opaque_hex64(&request.epoch)
                || !opaque_hex64(&request.policy_digest)
            {
                return None;
            }
            if !self.fence.check(|| self.gate.is_active()) {
                return None;
            }
            Some(ItemApproval {
                request: request.clone(),
                shared_scope: self.grant.shared_scope.clone(),
                generation: self.grant.generation,
                shared_policy_digest: self.grant.shared_policy_digest.clone(),
                package_digest: self.grant.package_digest.clone(),
            })
        }
        fn current_installation(
            &self,
            approval: &ItemApproval,
        ) -> Option<NativeWorkerInstallReference> {
            if !approval.request.publish
                || approval.request.repository != self.grant.repository
                || approval.shared_scope != self.grant.shared_scope
                || approval.generation != self.grant.generation
                || approval.shared_policy_digest != self.grant.shared_policy_digest
                || approval.package_digest != self.grant.package_digest
            {
                return None;
            }
            if !self.fence.check(|| self.gate.is_active()) {
                return None;
            }
            let _ = self.open_verified_executable().ok()?;
            Some(self.reference.clone())
        }
        fn acquire_installation(
            &self,
            approval: &ItemApproval,
        ) -> Option<OwnerNativeWorkerInstall> {
            let r = self.current_installation(approval)?;
            let executable = self.open_verified_executable().ok()?;
            Some(OwnerNativeWorkerInstall {
                executable,
                sha256: r.sha256,
                executable_len: r.executable_len,
                approved_sid: r.approved_sid,
                deadline_ms: r.deadline_ms,
                memory_limit: r.memory_limit,
                max_source_bytes: r.max_source_bytes,
                max_decoded_bytes: r.max_decoded_bytes,
            })
        }
    }

    // Cleanup operates on the original physical identity checked on the
    // actual opened deletion handle. Unknown/replaced objects stay intact.
    fn open_cleanup_identity(path: &Path, directory: bool, access: u32, expected: [u8; 24]) -> Result<File> {
        security::ordinary(path, directory)?;
        let flags = FILE_FLAG_OPEN_REPARSE_POINT | if directory { FILE_FLAG_BACKUP_SEMANTICS } else { 0 };
        let f = fs::OpenOptions::new().read(true).access_mode(access)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE).custom_flags(flags).open(path)?;
        let meta = f.metadata()?;
        ensure!(meta.is_dir() == directory && meta.file_attributes() & 0x400 == 0
            && file_id_24(&f)? == expected, "native worker cleanup identity changed");
        if !directory { let _ = security::locked_id(&f)?; }
        Ok(f)
    }
    fn cleanup_owned_install(root: &Path, root_id: Option<[u8; 24]>, worker_id: Option<[u8; 24]>) -> Result<()> {
        let Some(root_id) = root_id else { return Ok(()) };
        // Hold the original ordinary root against replacement while
        // acquiring and disposing the exact child. Never follow a replacement.
        let root_lease = open_cleanup_identity(root, true, FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY, root_id)?;
        if let Some(worker_id) = worker_id {
            let worker_path = root.join("CloudSyncResidentWorker.exe");
            match fs::symlink_metadata(&worker_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
                Ok(_) => {
                    let child = open_cleanup_identity(&worker_path, false, FILE_READ_ATTRIBUTES | DELETE, worker_id)?;
                    security::delete_locked(&child)?;
                }
            }
        }
        drop(root_lease);
        // Root is again compared on its own delete handle. Windows refuses
        // disposition of a nonempty directory; no recursive removal.
        let root = open_cleanup_identity(root, true, FILE_READ_ATTRIBUTES | DELETE, root_id)?;
        security::delete_locked(&root)
    }
    pub struct QualifiedWorkerDeployment {
        profile_name: String,
        install_root: PathBuf,
        install_root_id: [u8; 24],
        installed_worker_id: [u8; 24],
        owner_incarnation: String,
        package_generation: u64,
        grant: SharedNativePublicationGrant,
        budgets: WorkerResourceBudgets,
        cleaned: bool,
    }
    impl QualifiedWorkerDeployment {
        /// Product host entry for an independently issued repository grant and
        /// the machine distribution's signed worker. The locked observed
        /// binary remains unchanged through the existing isolated provisioning
        /// transaction. Does not manufacture a grant from a local session.
        pub fn provision_signed_machine(
            install_parent: &Path,
            profile_name: &str,
            grant: &SharedNativePublicationGrant,
            package_generation: u64,
            budgets: WorkerResourceBudgets,
        ) -> Result<Self> {
            let _ = grant.shared_reference()?;
            let (_, signed) = probe_signed_machine_worker()?;
            let signed = signed.context("signed machine native worker unavailable")?;
            ensure!(signed.digest == grant.package_digest, "installed worker differs from independently approved package");
            let deployment = Self::provision_fresh(&signed.path, install_parent, profile_name,
                &grant.repository, &grant.shared_scope, grant.generation,
                &grant.shared_policy_digest, package_generation, budgets)?;
            ensure!(deployment.shared_grant() == grant, "provisioned worker differs from approved package");
            Ok(deployment)
        }

        pub fn provision_fresh(
            source_worker_exe: &Path,
            install_parent: &Path,
            profile_name: &str,
            repository: &str,
            shared_scope: &str,
            shared_generation: u64,
            shared_policy_digest: &str,
            package_generation: u64,
            budgets: WorkerResourceBudgets,
        ) -> Result<Self> {
            verify_ordinary_ancestors(install_parent, true)?;
            let parent = install_parent.canonicalize()?;
            let requested_root = parent.join("install");
            match fs::symlink_metadata(&requested_root) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
                Ok(_) => anyhow::bail!("install root already exists"),
            }
            let mut created_root_id = None;
            let mut created_worker_id = None;
            let mut src = security::open_regular_read(source_worker_exe)?;
            let src_len = src.metadata()?.len();
            ensure!(
                src_len > 0 && src_len <= 128 * 1024 * 1024,
                "worker source executable size out of range"
            );
            let mut worker_bytes = Vec::with_capacity(src_len as usize);
            src.read_to_end(&mut worker_bytes)?;
            drop(src);
            ensure!(
                worker_bytes.len() as u64 == src_len,
                "worker source executable read incomplete"
            );
            let package_digest = hex_lower(&Sha256::digest(&worker_bytes));
            let name_w = wide_nul(OsStr::new(profile_name));
            let display_w = wide_nul(OsStr::new("CloudSync Resident Preview Worker"));
            let desc_w = wide_nul(OsStr::new(
                "Zero-capability AppContainer for CloudSync resident preview rendering",
            ));
            let mut created_sid: PSID = null_mut();
            let hr = unsafe {
                CreateAppContainerProfile(
                    name_w.as_ptr(),
                    display_w.as_ptr(),
                    desc_w.as_ptr(),
                    null(),
                    0,
                    &mut created_sid,
                )
            };
            let created_guard = FreeSidGuard(created_sid);
            ensure!(
                hr == 0 && !created_guard.0.is_null(),
                "CreateAppContainerProfile failed (hr=0x{:08x})",
                hr as u32
            );
            let result = (|| -> Result<Self> {
                let (_, ac_sid_str) = derive_appcontainer_sid(profile_name)?;
                let sid_w = wide_nul(OsStr::new(&ac_sid_str));
                let mut folder_ptr: *mut u16 = null_mut();
                let folder_hr =
                    unsafe { GetAppContainerFolderPath(sid_w.as_ptr(), &mut folder_ptr) };
                let _folder_guard = CoMemGuard(folder_ptr);
                ensure!(
                    folder_hr == 0 && !folder_ptr.is_null(),
                    "GetAppContainerFolderPath failed (hr=0x{:08x})",
                    folder_hr as u32
                );
                let ac_folder = PathBuf::from(unsafe { wide_ptr_to_string(folder_ptr)? });
                fs::create_dir_all(ac_folder.join("Temp"))?;
                let _ = verify_appcontainer_temp_exists(&ac_sid_str)?;

                let owner_sid_str = current_user_sid_string()?;
                let sddl = format!(
                    "D:P(A;;FA;;;SY)(A;;FA;;;{owner_sid_str})(A;;0x1200a9;;;{ac_sid_str})"
                );
                let sddl_w = wide_nul(OsStr::new(&sddl));
                let mut sd: *mut c_void = null_mut();
                ensure!(
                    unsafe {
                        ConvertStringSecurityDescriptorToSecurityDescriptorW(
                            sddl_w.as_ptr(),
                            SDDL_REVISION_1,
                            &mut sd,
                            null_mut(),
                        )
                    } != 0
                        && !sd.is_null(),
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed"
                );
                let _sd_guard = LocalGuard(sd);
                let attrs = SECURITY_ATTRIBUTES {
                    nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd,
                    bInheritHandle: 0,
                };
                let install_root = parent.join("install");
                ensure!(!install_root.exists(), "install root already exists");
                let root_w = wide_nul(install_root.as_os_str());
                ensure!(
                    unsafe { CreateDirectoryW(root_w.as_ptr(), &attrs) } != 0,
                    "CreateDirectoryW failed for qualified worker install root"
                );
                let install_root = install_root.canonicalize()?;
                let root_lease = fs::OpenOptions::new().read(true).access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | FILE_LIST_DIRECTORY)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&install_root)?;
                verify_qualified_install_acl(&root_lease, &derive_appcontainer_sid(profile_name)?.0)?;
                let root_id = file_id_24(&root_lease)?;
                created_root_id = Some(root_id);
                let exe_path = install_root.join("CloudSyncResidentWorker.exe");
                let exe_w = wide_nul(exe_path.as_os_str());
                let raw_file = unsafe {
                    CreateFileW(
                        exe_w.as_ptr(),
                        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                        0,
                        &attrs,
                        CREATE_NEW,
                        FILE_FLAG_OPEN_REPARSE_POINT,
                        null_mut(),
                    )
                };
                if raw_file == INVALID_HANDLE_VALUE {
                    return Err(std::io::Error::last_os_error().into());
                }
                let mut writer = unsafe { File::from_raw_handle(raw_file as _) };
                let worker_id = file_id_24(&writer)?;
                created_worker_id = Some(worker_id);
                writer.write_all(&worker_bytes)?;
                writer.sync_all()?;
                drop(writer);

                let owner_incarnation = blake3::hash(
                    format!("CloudSync/qualified-worker-owner/{profile_name}").as_bytes(),
                )
                .to_hex()
                .to_string();
                let grant = SharedNativePublicationGrant {
                    repository: repository.into(),
                    shared_scope: shared_scope.into(),
                    generation: shared_generation,
                    shared_policy_digest: shared_policy_digest.into(),
                    package_digest,
                };
                let probe_gate = RevocationGate::new();
                let _ = QualifiedAppContainerPreviewHost::open(
                    &install_root,
                    profile_name,
                    &owner_incarnation,
                    package_generation,
                    grant.clone(),
                    budgets.clone(),
                    probe_gate,
                )?;
                Ok(Self {
                    profile_name: profile_name.into(),
                    install_root,
                    install_root_id: root_id,
                    installed_worker_id: worker_id,
                    owner_incarnation,
                    package_generation,
                    grant,
                    budgets,
                    cleaned: false,
                })
            })();
            if result.is_err() {
                let _ = cleanup_owned_install(&requested_root, created_root_id, created_worker_id);
                unsafe {
                    let _ = DeleteAppContainerProfile(name_w.as_ptr());
                }
            }
            result
        }
        pub fn shared_grant(&self) -> &SharedNativePublicationGrant {
            &self.grant
        }
        pub fn install_root(&self) -> &Path {
            &self.install_root
        }
        pub fn profile_name(&self) -> &str {
            &self.profile_name
        }
        pub fn host(&self, gate: RevocationGate) -> Result<QualifiedAppContainerPreviewHost> {
            QualifiedAppContainerPreviewHost::open(
                &self.install_root,
                &self.profile_name,
                &self.owner_incarnation,
                self.package_generation,
                self.grant.clone(),
                self.budgets.clone(),
                gate,
            )
        }
        pub fn teardown(mut self) -> Result<()> {
            self.cleanup_inner()
        }
        fn cleanup_inner(&mut self) -> Result<()> {
            if self.cleaned {
                return Ok(());
            }
            self.cleaned = true;
            let cleanup = cleanup_owned_install(&self.install_root, Some(self.install_root_id), Some(self.installed_worker_id));
            let name_w = wide_nul(OsStr::new(&self.profile_name));
            let hr = unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
            ensure!(
                hr == 0,
                "DeleteAppContainerProfile failed for {} (hr=0x{:08x})",
                self.profile_name,
                hr as u32
            );
            cleanup
        }
    }
    #[cfg(test)]
    #[test]
    fn fresh_worker_provision_keeps_existing_install_untouched() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent = temp.path().canonicalize()?;
        let existing = parent.join("install");
        fs::create_dir(&existing)?;
        let marker = existing.join("existing-data");
        fs::write(&marker, b"retained")?;
        let err = QualifiedWorkerDeployment::provision_fresh(
            &parent.join("must-not-be-opened"), &parent, "not-created",
            "", "", 0, "", 0, WorkerResourceBudgets::default(),
        ).err().context("existing install should reject fresh provisioning")?;
        assert_eq!(err.to_string(), "install root already exists");
        assert_eq!(fs::read(marker)?, b"retained");
        assert_eq!(fs::read_dir(&existing)?.count(), 1);
        Ok(())
    }
    #[cfg(test)]
    #[test]
    fn owned_worker_cleanup_rejects_replacement_and_disposes_only_matching_ids() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let make = |name: &str| -> Result<(PathBuf, [u8; 24], [u8; 24])> {
            let root = temp.path().join(name);
            fs::create_dir(&root)?;
            let lease = fs::OpenOptions::new().read(true).access_mode(FILE_READ_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(&root)?;
            let id = file_id_24(&lease)?;
            let exe = root.join("CloudSyncResidentWorker.exe");
            fs::write(&exe, b"original worker bytes")?;
            let exe_id = file_id_24(&File::open(exe)?)?;
            Ok((root, id, exe_id))
        };
        let (root, id, exe_id) = make("replacement")?;
        let exe = root.join("CloudSyncResidentWorker.exe");
        let held = root.join("retained-original.exe");
        fs::rename(&exe, &held)?;
        fs::write(&exe, b"replacement user bytes")?;
        assert!(cleanup_owned_install(&root, Some(id), Some(exe_id)).is_err());
        assert_eq!(fs::read(&exe)?, b"replacement user bytes");
        assert_eq!(fs::read(&held)?, b"original worker bytes");

        let (root, id, exe_id) = make("matching")?;
        cleanup_owned_install(&root, Some(id), Some(exe_id))?;
        assert!(!root.exists());
        Ok(())
    }
    impl Drop for QualifiedWorkerDeployment {
        fn drop(&mut self) {
            let _ = self.cleanup_inner();
        }
    }
}
#[cfg(all(windows, feature = "resident-preview-worker"))]
pub use windows_qualified_host::{
    machine_worker_status, MachineWorkerStatus, QualifiedAppContainerPreviewHost, QualifiedWorkerDeployment, WorkerResourceBudgets,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    struct ReadOnly(AtomicBool);
    impl ResidentPreviewHost for ReadOnly {
        fn current_approval(&self, r: &ItemRequest) -> Option<ItemApproval> {
            if r.publish || !self.0.load(Ordering::SeqCst) {
                return None;
            }
            Some(ItemApproval {
                request: r.clone(),
                shared_scope: "1".repeat(64),
                generation: 3,
                shared_policy_digest: "2".repeat(64),
                package_digest: "3".repeat(64),
            })
        }
        #[cfg(all(windows, feature = "resident-preview-worker"))]
        fn current_installation(&self, _: &ItemApproval) -> Option<NativeWorkerInstallReference> {
            panic!("read approval attempted installation access")
        }
    }
    // Test-only independently supplied read approvals. Architecture labels
    // are synthetic package identities, not actual CPU binaries or authority.
    #[test]
    fn per_item_read_only_publisher_references_survive_distinct_local_package_identity() -> Result<()> {
        struct PublisherReads {
            first_request: ItemRequest,
            second_request: ItemRequest,
            first: ReadOnlyResidentPreviewHost,
            second: ReadOnlyResidentPreviewHost,
            first_publisher_changed: AtomicBool,
        }
        impl ResidentPreviewHost for PublisherReads {
            fn current_approval(&self, r: &ItemRequest) -> Option<ItemApproval> {
                if r.publish { return None; }
                if r == &self.first_request {
                    // Simulate an independent owner changing its publisher
                    // approval, rather than deriving it from a local key.
                    if self.first_publisher_changed.load(Ordering::SeqCst) {
                        self.second.current_approval(r)
                    } else {
                        self.first.current_approval(r)
                    }
                } else if r == &self.second_request {
                    self.second.current_approval(r)
                } else { None }
            }
            #[cfg(all(windows, feature = "resident-preview-worker"))]
            fn current_installation(&self, _: &ItemApproval) -> Option<NativeWorkerInstallReference> {
                panic!("read-only publisher routing requested local installation")
            }
            #[cfg(all(windows, feature = "resident-preview-worker"))]
            fn acquire_installation(&self, _: &ItemApproval) -> Option<OwnerNativeWorkerInstall> {
                panic!("read-only publisher routing requested local execution")
            }
        }
        let first_request = ItemRequest {
            session: "a".repeat(64), epoch: "b".repeat(64), repository: "c".repeat(64),
            workspace_identity: "synthetic-independent-receiver".into(), catalog_generation: 7,
            key_version: 1, policy_digest: "d".repeat(64), path: "Projects/Docs/a.pdf".into(),
            logical_id: "e".repeat(64), content_version: "f".repeat(64),
            directory_id: "4".repeat(64), parent_id: "5".repeat(64), digest: "6".repeat(64),
            size: 128, publish: false,
        };
        let second_request = ItemRequest {
            path: "Projects/Docs/b.mp4".into(), logical_id: "7".repeat(64),
            content_version: "8".repeat(64), digest: "9".repeat(64),
            ..first_request.clone()
        };
        let first_grant = SharedNativePublicationGrant {
            repository: first_request.repository.clone(), shared_scope: "1".repeat(64),
            generation: 3, shared_policy_digest: "2".repeat(64), package_digest: "3".repeat(64),
        };
        let second_grant = SharedNativePublicationGrant {
            package_digest: "4".repeat(64), ..first_grant.clone()
        };
        // A local receiver build can have a third digest, e.g. ARM64 rather
        // than x64. Its identity cannot substitute for either publisher.
        let local_reference = crate::preview_pack::native_shared_publication_reference(
            &first_grant.shared_scope, first_grant.generation, &first_grant.shared_policy_digest,
            &"5".repeat(64),
        )?;
        let first_gate = RevocationGate::new();
        let second_gate = RevocationGate::new();
        let host = PublisherReads {
            first_request: first_request.clone(), second_request: second_request.clone(),
            first: ReadOnlyResidentPreviewHost::new(first_grant.clone(), first_gate.clone())?,
            second: ReadOnlyResidentPreviewHost::new(second_grant.clone(), second_gate.clone())?,
            first_publisher_changed: AtomicBool::new(false),
        };
        let a = ItemLease::acquire(&host, first_request.clone())?;
        let b = ItemLease::acquire(&host, second_request.clone())?;
        assert_eq!(a.shared_reference(), first_grant.shared_reference()?);
        assert_eq!(b.shared_reference(), second_grant.shared_reference()?);
        assert_ne!(a.shared_reference(), b.shared_reference());
        assert_ne!(a.shared_reference(), local_reference);
        assert_ne!(b.shared_reference(), local_reference);
        #[cfg(all(windows, feature = "resident-preview-worker"))]
        {
            assert!(a.approved_native_worker().is_none());
            assert!(b.approved_native_worker().is_none());
        }
        for denied in [
            ItemRequest { publish: true, ..first_request.clone() },
            ItemRequest { publish: true, ..second_request.clone() },
            ItemRequest { content_version: "0".repeat(64), ..first_request.clone() },
            ItemRequest { path: second_request.path.clone(), ..first_request.clone() },
            ItemRequest { catalog_generation: 8, ..second_request.clone() },
        ] {
            assert!(ItemLease::acquire(&host, denied).is_err());
        }
        // Existing in-flight read authorization cannot silently switch to
        // a different package digest (nor recover if the owner switches back).
        host.first_publisher_changed.store(true, Ordering::SeqCst);
        assert!(!a.current());
        assert!(b.current());
        host.first_publisher_changed.store(false, Ordering::SeqCst);
        assert!(!a.current());
        let fresh_a = ItemLease::acquire(&host, first_request.clone())?;
        assert_eq!(fresh_a.shared_reference(), first_grant.shared_reference()?);
        first_gate.revoke();
        assert!(!fresh_a.current());
        assert!(ItemLease::acquire(&host, first_request).is_err());
        assert!(b.current());
        assert_eq!(ItemLease::acquire(&host, second_request)?.shared_reference(), second_grant.shared_reference()?);
        second_gate.revoke();
        assert!(!b.current());
        Ok(())
    }

    #[test]
    fn read_approval_never_installs_and_observed_logout_is_final() -> Result<()> {
        let request = ItemRequest {
            session: "a".repeat(64),
            epoch: "b".repeat(64),
            repository: "c".repeat(64),
            workspace_identity: "fixture".into(),
            catalog_generation: 7,
            key_version: 1,
            policy_digest: "d".repeat(64),
            path: "Projects/Docs/file.pdf".into(),
            logical_id: "e".repeat(64),
            content_version: "f".repeat(64),
            directory_id: "4".repeat(64),
            parent_id: "5".repeat(64),
            digest: "6".repeat(64),
            size: 128,
            publish: false,
        };
        let host = ReadOnly(AtomicBool::new(true));
        let lease = ItemLease::acquire(&host, request.clone())?;
        assert!(lease.current());
        #[cfg(all(windows, feature = "resident-preview-worker"))]
        assert!(lease.approved_native_worker().is_none());
        assert!(ItemLease::acquire(
            &host,
            ItemRequest {
                publish: true,
                ..request.clone()
            }
        )
        .is_err());
        host.0.store(false, Ordering::SeqCst);
        assert!(!lease.current());
        host.0.store(true, Ordering::SeqCst);
        assert!(!lease.current());

        let gate = RevocationGate::new();
        let ro_host = ReadOnlyResidentPreviewHost::new(
            SharedNativePublicationGrant {
                repository: "c".repeat(64),
                shared_scope: "1".repeat(64),
                generation: 3,
                shared_policy_digest: "2".repeat(64),
                package_digest: "3".repeat(64),
            },
            gate.clone(),
        )?;
        let ro_lease = ItemLease::acquire(&ro_host, request.clone())?;
        assert!(ro_lease.current());
        assert!(ItemLease::acquire(
            &ro_host,
            ItemRequest {
                publish: true,
                ..request
            }
        )
        .is_err());
        gate.revoke();
        assert!(!ro_lease.current());
        Ok(())
    }
}
