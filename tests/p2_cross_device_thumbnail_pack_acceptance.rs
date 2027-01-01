//! Work Package P2 cross-device document/video thumbnail, Zstd+RcloneCrypt
//! plain-filename encrypted pack, version non-mixing (v1 -> v2), selective
//! scope isolation, and read-only Device B acceptance driver.

#![cfg(windows)]

use anyhow::{anyhow, bail, ensure, Context, Result};
use cloudsync::{
    allow_roots::{Binding, Selection},
    desktop_preview::{
        Current, CurrentIndex, Failure, FixedProvider, LocalSecret, ProfileBinding, ProviderReply,
        Proxy, Request, Source, Version,
    },
    local_managed_repository::{preview_access_telemetry, reset_preview_access_telemetry},
    managed_local_profile::{
        resident_owner::{
            ItemApproval, ItemRequest, ReadOnlyResidentPreviewHost, ResidentPreviewHost,
            RevocationGate, SharedNativePublicationGrant,
        },
        run, Action, Compression as ManagedCompression, ManagedSession, ManagedWorkspaceContext,
        ManagedWorkspaceSelectionDraft, ManagedWorkspaceSelectionPreview, MASTER_ENV,
    },
    processor_policy::{self, Compression, Effective, Kind, NameMode, Patch, Policy, Rule},
    server::Server,
};
use serde::{Deserialize, Serialize};
use protocol_digest::{Digest, Sha256};
use std::{
    ffi::c_void,
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::null_mut,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, UNIX_EPOCH},
};
use wps365_sdk::transform::CRYPT_MAGIC;

const ORDERED_P2_FILES: &[(&str, &str)] = &[
    ("pdf_4p", "spec-multipage-4p.pdf"),
    ("docx_3p", "handbook-3p.docx"),
    ("xlsx_3s", "telemetry-3sheets.xlsx"),
    ("pptx_3sl", "architecture-3slides.pptx"),
    ("mp4_base_720p24", "clip-h264-720p24.mp4"),
    ("mp4_high_540p30", "clip-high-540p30.mp4"),
    ("png_cover", "diagram-cover.png"),
];

const NEIGHBOR_REL: &str = "Projects/Neighbors/keep-untouched.txt";
const EXCLUDED_FILES: &[(&str, &[u8])] = &[
    (
        "Excluded/excluded-doc.pdf",
        b"%PDF-1.4\n% Excluded scope PDF fixture must never publish preview\n%%EOF\n",
    ),
    (
        "Excluded/excluded-clip.mp4",
        b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41\x00\x00\x00\x20mdatexcluded-video-bytes-0000",
    ),
];

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn with_master<T>(master: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
    std::env::set_var(MASTER_ENV, master);
    f()
}

fn mean_rgb(png_bytes: &[u8]) -> Result<([u8; 3], (u32, u32))> {
    let img = image::load_from_memory(png_bytes)?.to_rgb8();
    let (w, h) = img.dimensions();
    ensure!(w > 0 && h > 0, "empty preview dimensions");
    let total = u64::from(w) * u64::from(h);
    let (mut r, mut g, mut b) = (0u64, 0u64, 0u64);
    for px in img.pixels() {
        r += u64::from(px.0[0]);
        g += u64::from(px.0[1]);
        b += u64::from(px.0[2]);
    }
    Ok((
        [(r / total) as u8, (g / total) as u8, (b / total) as u8],
        (w, h),
    ))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PublishedItemRecord {
    label: String,
    relative_path: String,
    logical_id: String,
    source_version: String,
    directory_id: String,
    parent_id: String,
    original_bytes: u64,
    original_sha256: String,
    original_blake3: String,
    snapshot_modified_ns: u64,
    preview_png_bytes: usize,
    preview_sha256: String,
    preview_width: u32,
    preview_height: u32,
    preview_mean_rgb: [u8; 3],
    pack_id: String,
    pack_total_bytes: u64,
    pack_record_offset: u64,
    pack_record_stored_bytes: u64,
    pack_encrypted: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NeighborWitness {
    relative_path: String,
    bytes: u64,
    sha256: String,
    modified_ns: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RawCipherAudit {
    logical_object_files: usize,
    rclone_crypt_header_objects: usize,
    pack_files: usize,
    plaintext_magic_leaks: usize,
    plaintext_filename_leaks_in_packs: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct P2BundleManifest {
    schema: u32,
    version_tag: String,
    device_a_hostname: String,
    repository_id: String,
    catalog_generation: u64,
    pack_generation: u64,
    worker_exe_bytes: u64,
    worker_exe_blake3: String,
    shared_grant: SharedNativePublicationGrant,
    neighbor: NeighborWitness,
    raw_cipher_audit: RawCipherAudit,
    whole_dead_packs: Vec<String>,
    files: Vec<PublishedItemRecord>,
}

struct ScopedPreviewHost {
    inner: Box<dyn ResidentPreviewHost>,
    allowed_prefix: String,
    denied_paths: Arc<Mutex<Vec<String>>>,
}

impl ResidentPreviewHost for ScopedPreviewHost {
    fn current_approval(&self, req: &ItemRequest) -> Option<ItemApproval> {
        if !req.path.starts_with(&self.allowed_prefix) {
            self.denied_paths.lock().unwrap().push(req.path.clone());
            return None;
        }
        self.inner.current_approval(req)
    }
    #[cfg(all(windows, feature = "resident-preview-worker"))]
    fn current_installation(
        &self,
        approval: &ItemApproval,
    ) -> Option<cloudsync::preview_pack::NativeWorkerInstallReference> {
        if !approval.request.path.starts_with(&self.allowed_prefix) {
            return None;
        }
        self.inner.current_installation(approval)
    }
    #[cfg(all(windows, feature = "resident-preview-worker"))]
    fn acquire_installation(
        &self,
        approval: &ItemApproval,
    ) -> Option<cloudsync::preview_pack::OwnerNativeWorkerInstall> {
        if !approval.request.path.starts_with(&self.allowed_prefix) {
            return None;
        }
        self.inner.acquire_installation(approval)
    }
}

fn audit_raw_encrypted_repo(repo: &Path) -> Result<RawCipherAudit> {
    let forbidden_magics: &[&[u8]] = &[
        b"%PDF-",
        b"PK\x03\x04",
        b"ftypisom",
        b"\x89PNG\r\n\x1a\n",
        b"keep-untouched-neighbor",
    ];
    let forbidden_names: &[&[u8]] = &[
        b"spec-multipage-4p.pdf",
        b"handbook-3p.docx",
        b"telemetry-3sheets.xlsx",
        b"architecture-3slides.pptx",
        b"clip-h264-720p24.mp4",
        b"clip-high-540p30.mp4",
        b"diagram-cover.png",
    ];
    let mut logical_files = 0usize;
    let mut crypt_headers = 0usize;
    let mut magic_leaks = 0usize;
    let logical_dir = repo.join("logical");
    if logical_dir.is_dir() {
        for entry in walkdir::WalkDir::new(&logical_dir) {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            logical_files += 1;
            let raw = fs::read(entry.path())?;
            if raw.starts_with(CRYPT_MAGIC) {
                crypt_headers += 1;
            }
            for needle in forbidden_magics {
                if raw.windows(needle.len()).any(|w| w == *needle) {
                    magic_leaks += 1;
                }
            }
        }
    }
    let mut pack_files = 0usize;
    let mut pack_name_leaks = 0usize;
    let packs_dir = repo.join("packs");
    if packs_dir.is_dir() {
        for entry in fs::read_dir(&packs_dir)? {
            let p = entry?.path();
            if !p.is_file() {
                continue;
            }
            pack_files += 1;
            let raw = fs::read(&p)?;
            if raw.windows(8).any(|w| w == b"\x89PNG\r\n\x1a\n") {
                magic_leaks += 1;
            }
            for needle in forbidden_names {
                if raw.windows(needle.len()).any(|w| w == *needle) {
                    pack_name_leaks += 1;
                }
            }
        }
    }
    ensure!(magic_leaks == 0, "plaintext magic leaked in encrypted repo");
    ensure!(
        pack_name_leaks == 0,
        "plaintext logical filename leaked in encrypted pack"
    );
    Ok(RawCipherAudit {
        logical_object_files: logical_files,
        rclone_crypt_header_objects: crypt_headers,
        pack_files,
        plaintext_magic_leaks: magic_leaks,
        plaintext_filename_leaks_in_packs: pack_name_leaks,
    })
}

fn current_user_sid_string() -> Result<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree, HANDLE},
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, IsValidSid, TokenUser,
            TOKEN_QUERY, TOKEN_USER,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token: HANDLE = null_mut();
        ensure!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0,
            "OpenProcessToken failed"
        );
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        ensure!(len > 0 && len <= 65536, "invalid TokenUser length");
        let mut buf = vec![0usize; (len as usize + size_of::<usize>() - 1) / size_of::<usize>()];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
        CloseHandle(token);
        ensure!(ok != 0, "GetTokenInformation(TokenUser) failed");
        let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
        ensure!(!sid.is_null() && IsValidSid(sid) != 0, "invalid user SID");
        let mut str_ptr: *mut u16 = null_mut();
        ensure!(
            ConvertSidToStringSidW(sid, &mut str_ptr) != 0 && !str_ptr.is_null(),
            "ConvertSidToStringSidW failed"
        );
        let mut n = 0usize;
        while n < 512 && *str_ptr.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16(std::slice::from_raw_parts(str_ptr, n))?;
        LocalFree(str_ptr.cast::<c_void>());
        Ok(s)
    }
}

fn create_private_ntfs_dir(p: &Path, user_sid: &str) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{CreateDirectoryW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN},
    };
    let sddl = format!("O:{user_sid}D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let path_w: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        let mut sd = null_mut();
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut()
            ) != 0
                && !sd.is_null(),
            "SDDL conversion failed"
        );
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let created = CreateDirectoryW(path_w.as_ptr(), &attrs);
        LocalFree(sd);
        if created == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if p.file_name().and_then(|n| n.to_str()) == Some(".index") {
            ensure!(
                SetFileAttributesW(path_w.as_ptr(), FILE_ATTRIBUTE_HIDDEN) != 0,
                "failed to mark .index hidden"
            );
        }
    }
    Ok(())
}

fn write_private_ntfs_file(p: &Path, bytes: &[u8], user_sid: &str) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{CreateFileW, WriteFile, CREATE_NEW, FILE_ATTRIBUTE_NORMAL},
    };
    let sddl = format!("O:{user_sid}D:P(A;;FA;;;{user_sid})(A;;FA;;;SY)(A;;FA;;;BA)");
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let path_w: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        let mut sd = null_mut();
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut()
            ) != 0
                && !sd.is_null(),
            "file SDDL conversion failed"
        );
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let h = CreateFileW(
            path_w.as_ptr(),
            GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        LocalFree(sd);
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut offset = 0usize;
        while offset < bytes.len() {
            let chunk = (bytes.len() - offset).min(1024 * 1024) as u32;
            let mut written = 0u32;
            let ok = WriteFile(
                h,
                bytes[offset..].as_ptr(),
                chunk,
                &mut written,
                null_mut(),
            );
            if ok == 0 || written == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(h);
                return Err(err.into());
            }
            offset += written as usize;
        }
        CloseHandle(h);
    }
    Ok(())
}

fn materialize_private_repo_copy(src: &Path, dst: &Path) -> Result<()> {
    let sid = current_user_sid_string()?;
    create_private_ntfs_dir(dst, &sid)?;
    for entry in walkdir::WalkDir::new(src).min_depth(1) {
        let entry = entry?;
        let rel = entry.path().strip_prefix(src)?;
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            create_private_ntfs_dir(&target, &sid)?;
        } else if entry.file_type().is_file() {
            let data = fs::read(entry.path())?;
            write_private_ntfs_file(&target, &data, &sid)?;
        }
    }
    Ok(())
}

fn copy_plain_tree(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in walkdir::WalkDir::new(src).min_depth(1) {
        let entry = entry?;
        let rel = entry.path().strip_prefix(src)?;
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn verify_http_206_slice(repo_root: &Path, pack_id: &str, offset: u64, len: u64) -> Result<(usize, String)> {
    let pack_bytes = fs::read(repo_root.join("packs").join(pack_id))?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let end = offset + len - 1;
    let expected_range = format!("bytes={offset}-{end}");
    let srv = std::thread::spawn(move || -> Result<String> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while req.len() < 8192 {
            if stream.read(&mut b)? == 0 {
                break;
            }
            req.push(b[0]);
            if req.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&req);
        let range_hdr = text
            .lines()
            .find_map(|l| l.strip_prefix("Range: ").or_else(|| l.strip_prefix("range: ")))
            .unwrap_or("")
            .trim()
            .to_owned();
        let slice = &pack_bytes[offset as usize..(offset + len) as usize];
        let hdr = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {offset}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            pack_bytes.len(),
            slice.len()
        );
        stream.write_all(hdr.as_bytes())?;
        stream.write_all(slice)?;
        Ok(range_hdr)
    });
    let client = reqwest::blocking::Client::builder().no_proxy().build()?;
    let resp = client
        .get(format!("http://{addr}/packs/{pack_id}"))
        .header("Range", &expected_range)
        .send()?;
    ensure!(resp.status().as_u16() == 206, "expected HTTP 206");
    let body = resp.bytes()?;
    let seen_hdr = srv.join().map_err(|_| anyhow!("206 thread panicked"))??;
    ensure!(body.len() as u64 == len && seen_hdr == expected_range, "206 slice mismatch");
    Ok((body.len(), seen_hdr))
}

#[test]
#[ignore = "explicit Work Package P2 Device A / Device B cross-device thumbnail driver"]
fn p2_two_device_acceptance_driver() -> Result<()> {
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
    let role = std::env::var("CLOUDSYNC_P2_ROLE")
        .context("CLOUDSYNC_P2_ROLE (device_a_publish | device_b_verify | device_b_serve_http) required")?;
    let bundle_root = PathBuf::from(
        std::env::var_os("CLOUDSYNC_P2_BUNDLE_ROOT")
            .context("CLOUDSYNC_P2_BUNDLE_ROOT required")?,
    );
    let master = std::env::var("CLOUDSYNC_P2_SHARED_MASTER")
        .unwrap_or_else(|_| "CloudSync-P2-TwoDevice-SharedMaster-20261228".into());

    match role.as_str() {
        "device_a_publish" => {
            #[cfg(not(feature = "resident-preview-worker"))]
            bail!("device_a_publish requires --features resident-preview-worker");
            #[cfg(feature = "resident-preview-worker")]
            {
                use cloudsync::managed_local_profile::resident_owner::{
                    QualifiedWorkerDeployment, WorkerResourceBudgets,
                };
                let worker_exe = PathBuf::from(
                    std::env::var_os("CLOUDSYNC_P2_WORKER_EXE")
                        .context("CLOUDSYNC_P2_WORKER_EXE required")?,
                );
                let media_root = PathBuf::from(
                    std::env::var_os("CLOUDSYNC_P2_SYNTHETIC_MEDIA_DIR")
                        .context("CLOUDSYNC_P2_SYNTHETIC_MEDIA_DIR required")?,
                );
                // P2 future fixture only: never delete/reuse an env-selected root.
                // Historical Device A receipts remain those of the original driver.
                use std::os::windows::fs::MetadataExt;
                let parent = bundle_root.parent().context("fresh P2 bundle parent required")?;
                let temp = std::env::temp_dir().canonicalize()?;
                ensure!(bundle_root.is_absolute() && parent.canonicalize()? == temp,
                    "P2 bundle must be an immediate child of the qualified temporary root");
                for ancestor in parent.ancestors() {
                    let metadata = fs::symlink_metadata(ancestor)?;
                    ensure!(metadata.is_dir() && metadata.file_attributes() & 0x400 == 0,
                        "P2 bundle ancestor is not an ordinary directory");
                }
                let leaf = bundle_root.file_name().and_then(|s| s.to_str()).context("P2 bundle leaf")?;
                let nonce = leaf.strip_prefix("p2-device-a-").context("P2 bundle requires fresh nonce leaf")?;
                ensure!(nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "P2 bundle nonce invalid");
                let bundle_root = temp.join(leaf);
                ensure!(fs::symlink_metadata(&bundle_root).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                    "P2 existing bundle is retained without modification");
                fs::create_dir(&bundle_root)?; // atomic create-new; no recursive creation/deletion.
                let metadata = fs::symlink_metadata(&bundle_root)?;
                ensure!(metadata.is_dir() && metadata.file_attributes() & 0x400 == 0 && bundle_root.canonicalize()? == bundle_root,
                    "P2 fresh bundle identity unqualified");

                // Verify combined processor policy contract: Zstd + content_crypt + NameMode::Plain -> EncryptedSelfHosted.
                let pol_binding = Binding::new("wps", "acct-p2", "vault-p2")
                    .map_err(|e| anyhow!("binding: {e:?}"))?;
                let pol = Policy::new(
                    pol_binding.clone(),
                    Effective::default(),
                    vec![Rule {
                        kind: Kind::Directory,
                        path: "Projects/Media".into(),
                        patch: Patch {
                            content_crypt: Some(true),
                            name: Some(NameMode::Plain),
                            compress: Some(Compression::Zstd),
                            pack: None,
                            self_preview: Some(true),
                        },
                    }],
                )?;
                ensure!(
                    pol.resolve(&pol_binding, "Projects/Media/spec-multipage-4p.pdf", true, false)
                        == Err(processor_policy::Error::MissingKey),
                    "missing key must reject encrypted self-hosted preview"
                );
                let eff = pol.resolve(
                    &pol_binding,
                    "Projects/Media/spec-multipage-4p.pdf",
                    true,
                    true,
                )?;
                ensure!(
                    eff.content_crypt
                        && eff.name == NameMode::Plain
                        && eff.compress == Compression::Zstd
                        && processor_policy::preview(eff, true)
                            == processor_policy::Preview::EncryptedSelfHosted,
                    "unexpected combined processor policy resolution"
                );

                let scratch_tmp = tempfile::Builder::new().prefix("p2-deva-").tempdir()?;
                let scratch = scratch_tmp.path().canonicalize()?;
                let ws_a = scratch.join("workspace-a");
                let st_a = scratch.join("state-a");
                let repo_a = scratch.join("repo-live");
                let deploy_dir = scratch.join("worker-deploy");
                fs::create_dir_all(&ws_a)?;
                fs::create_dir_all(&deploy_dir)?;

                let init = with_master(&master, || {
                    run(
                        &st_a,
                        Action::Init {
                            workspace: ws_a.clone(),
                            repository: repo_a.clone(),
                            compression: ManagedCompression::Zstd,
                            content_crypt: true,
                        },
                    )
                })?;
                let repo_id = init["repository_id"].as_str().unwrap().to_owned();

                let media_ws = ws_a.join("Projects").join("Media");
                let neigh_ws = ws_a.join("Projects").join("Neighbors");
                let excl_ws = ws_a.join("Excluded");
                fs::create_dir_all(&media_ws)?;
                fs::create_dir_all(&neigh_ws)?;
                fs::create_dir_all(&excl_ws)?;

                let neighbor_bytes =
                    b"keep-untouched-neighbor-payload-20261228\nline2-immutable-witness\n";
                let neighbor_path = ws_a.join("Projects/Neighbors/keep-untouched.txt");
                fs::write(&neighbor_path, neighbor_bytes)?;
                let neighbor_mtime_before = neighbor_path
                    .metadata()?
                    .modified()?
                    .duration_since(UNIX_EPOCH)?
                    .as_nanos() as u64;
                let neighbor_witness = NeighborWitness {
                    relative_path: NEIGHBOR_REL.into(),
                    bytes: neighbor_bytes.len() as u64,
                    sha256: sha256_hex(neighbor_bytes),
                    modified_ns: neighbor_mtime_before,
                };

                for (rel, body) in EXCLUDED_FILES {
                    let mut p = ws_a.clone();
                    p.extend(rel.split('/'));
                    fs::write(p, body)?;
                }

                let v1_dir = media_root.join("v1");
                let mut v1_sources = Vec::new();
                for (label, name) in ORDERED_P2_FILES {
                    let raw = fs::read(v1_dir.join(name))?;
                    v1_sources.push((
                        (*label).to_owned(),
                        (*name).to_owned(),
                        raw.len() as u64,
                        sha256_hex(&raw),
                        blake3::hash(&raw).to_hex().to_string(),
                    ));
                    fs::write(media_ws.join(name), &raw)?;
                }

                let worker_raw = fs::read(&worker_exe)?;
                let worker_digest = blake3::hash(&worker_raw).to_hex().to_string();
                let worker_len = worker_raw.len() as u64;
                let profile_tag =
                    format!("Dot.CloudSync.P2A.{:08x}", std::process::id() ^ 0x52A1_0001);
                let shared_scope = blake3::hash(b"CloudSync/P2/TwoDevice/scope-v1")
                    .to_hex()
                    .to_string();
                let shared_policy = blake3::hash(b"CloudSync/P2/TwoDevice/policy-v1")
                    .to_hex()
                    .to_string();

                let deployment = QualifiedWorkerDeployment::provision_fresh(
                    &worker_exe,
                    &deploy_dir,
                    &profile_tag,
                    &repo_id,
                    &shared_scope,
                    1,
                    &shared_policy,
                    1,
                    WorkerResourceBudgets::default(),
                )?;
                let shared_grant = deployment.shared_grant().clone();

                let outcome = (|| -> Result<serde_json::Value> {
                    let denied_v1 = Arc::new(Mutex::new(Vec::new()));
                    let gate_v1 = RevocationGate::new();
                    let sync_v1 = with_master(&master, || {
                        let host = ScopedPreviewHost {
                            inner: Box::new(deployment.host(gate_v1.clone())?),
                            allowed_prefix: "Projects/Media/".into(),
                            denied_paths: denied_v1.clone(),
                        };
                        let s = ManagedSession::open_with_preview_host(&st_a, Box::new(host))?;
                        s.execute(Action::SyncOnceWithPreviews)
                    })?;
                    ensure!(
                        sync_v1["uploaded"] == 10
                            && sync_v1["previews"]["published"] == 7
                            && sync_v1["previews"]["deferred"] == 2,
                        "unexpected v1 SyncOnceWithPreviews report: {sync_v1}"
                    );

                    // Verify plain filenames in authenticated catalog list.
                    let list_v1 = with_master(&master, || run(&st_a, Action::List))?;
                    let listed_paths: Vec<String> = list_v1["files"]
                        .as_array()
                        .context("list files array")?
                        .iter()
                        .filter_map(|v| v["path"].as_str().map(str::to_owned))
                        .collect();
                    for (_, name) in ORDERED_P2_FILES {
                        let rel = format!("Projects/Media/{name}");
                        ensure!(
                            listed_paths.contains(&rel),
                            "plain logical filename missing in catalog: {rel}"
                        );
                    }

                    let cipher_v1 = audit_raw_encrypted_repo(&repo_a)?;
                    let sess_v1 = with_master(&master, || {
                        ManagedSession::open_with_preview_host(
                            &st_a,
                            Box::new(deployment.host(gate_v1.clone())?),
                        )
                    })?;
                    let summary_v1 = sess_v1.inspect_preview_pack_summary()?;
                    let snap_v1 = sess_v1.preview_catalog_snapshot_entries()?;
                    ensure!(
                        snap_v1.len() == 7
                            && !snap_v1.contains_key("Excluded/excluded-doc.pdf")
                            && !snap_v1.contains_key("Excluded/excluded-clip.mp4"),
                        "excluded files leaked into stamped snapshot"
                    );

                    let b_v1 = bundle_root.join("bundle-v1");
                    let thumbs_a_v1 = b_v1.join("device-a-thumbnails");
                    fs::create_dir_all(&thumbs_a_v1)?;
                    copy_plain_tree(&repo_a, &b_v1.join("repo"))?;

                    let mut records_v1 = Vec::new();
                    for (label, name, orig_len, orig_sha, orig_b3) in &v1_sources {
                        let rel = format!("Projects/Media/{name}");
                        let prev = sess_v1.read_packed_preview(&rel)?;
                        fs::write(thumbs_a_v1.join(format!("{name}.v1.preview.png")), &prev.bytes)?;
                        let (rgb, (w, h)) = mean_rgb(&prev.bytes)?;
                        ensure!(w == prev.width && h == prev.height);
                        let entry = summary_v1["entries"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|e| e["live_path"].as_str() == Some(rel.as_str()))
                            .context("missing v1 pack summary entry")?;
                        let snap_item = snap_v1.get(&rel).context("missing v1 snapshot item")?;
                        records_v1.push(PublishedItemRecord {
                            label: label.clone(),
                            relative_path: rel,
                            logical_id: entry["logical_id"].as_str().unwrap().to_owned(),
                            source_version: entry["source_version"].as_str().unwrap().to_owned(),
                            directory_id: entry["directory_id"].as_str().unwrap().to_owned(),
                            parent_id: entry["parent_id"].as_str().unwrap().to_owned(),
                            original_bytes: *orig_len,
                            original_sha256: orig_sha.clone(),
                            original_blake3: orig_b3.clone(),
                            snapshot_modified_ns: snap_item.modified,
                            preview_png_bytes: prev.bytes.len(),
                            preview_sha256: sha256_hex(&prev.bytes),
                            preview_width: prev.width,
                            preview_height: prev.height,
                            preview_mean_rgb: rgb,
                            pack_id: entry["pack_id"].as_str().unwrap().to_owned(),
                            pack_total_bytes: entry["pack_len"].as_u64().unwrap(),
                            pack_record_offset: entry["offset"].as_u64().unwrap(),
                            pack_record_stored_bytes: entry["stored_len"].as_u64().unwrap(),
                            pack_encrypted: entry["encrypted"].as_bool().unwrap(),
                        });
                    }
                    let manifest_v1 = P2BundleManifest {
                        schema: 1,
                        version_tag: "v1".into(),
                        device_a_hostname: std::env::var("COMPUTERNAME")
                            .unwrap_or_else(|_| "DeviceA".into()),
                        repository_id: repo_id.clone(),
                        catalog_generation: summary_v1["catalog_generation"].as_u64().unwrap(),
                        pack_generation: summary_v1["pack_generation"].as_u64().unwrap(),
                        worker_exe_bytes: worker_len,
                        worker_exe_blake3: worker_digest.clone(),
                        shared_grant: shared_grant.clone(),
                        neighbor: neighbor_witness.clone(),
                        raw_cipher_audit: cipher_v1,
                        whole_dead_packs: vec![],
                        files: records_v1.clone(),
                    };
                    fs::write(
                        b_v1.join("device-a-manifest.json"),
                        serde_json::to_vec_pretty(&manifest_v1)?,
                    )?;

                    // Update all 7 media files to v2; keep neighbor untouched.
                    std::thread::sleep(Duration::from_millis(25));
                    let v2_dir = media_root.join("v2");
                    let mut v2_sources = Vec::new();
                    for (label, name) in ORDERED_P2_FILES {
                        let raw = fs::read(v2_dir.join(name))?;
                        v2_sources.push((
                            (*label).to_owned(),
                            (*name).to_owned(),
                            raw.len() as u64,
                            sha256_hex(&raw),
                            blake3::hash(&raw).to_hex().to_string(),
                        ));
                        fs::write(media_ws.join(name), &raw)?;
                    }

                    // Step 2a: Ordinary SyncOnce BEFORE v2 preview publication -> must invalidate v1 stamp (no stale v1 reuse).
                    let sync_v2_plain = with_master(&master, || run(&st_a, Action::SyncOnce))?;
                    ensure!(
                        sync_v2_plain["uploaded"] == 7,
                        "expected 7 v2 updates on SyncOnce, got {sync_v2_plain}"
                    );
                    let sess_unstamped = with_master(&master, || {
                        ManagedSession::open_with_preview_host(
                            &st_a,
                            Box::new(deployment.host(gate_v1.clone())?),
                        )
                    })?;
                    for (_, name) in ORDERED_P2_FILES {
                        let rel = format!("Projects/Media/{name}");
                        ensure!(
                            sess_unstamped.read_packed_preview(&rel).is_err(),
                            "stale v1 preview leaked after v2 content update for {rel}"
                        );
                    }
                    let b_v2_unstamped = bundle_root.join("bundle-v2-unstamped");
                    copy_plain_tree(&repo_a, &b_v2_unstamped.join("repo"))?;

                    // Step 2b: Publish v2 previews.
                    let denied_v2 = Arc::new(Mutex::new(Vec::new()));
                    let sync_v2_prev = with_master(&master, || {
                        let host = ScopedPreviewHost {
                            inner: Box::new(deployment.host(gate_v1.clone())?),
                            allowed_prefix: "Projects/Media/".into(),
                            denied_paths: denied_v2.clone(),
                        };
                        let s = ManagedSession::open_with_preview_host(&st_a, Box::new(host))?;
                        s.execute(Action::SyncOnceWithPreviews)
                    })?;
                    ensure!(
                        sync_v2_prev["uploaded"] == 0
                            && sync_v2_prev["previews"]["published"] == 7
                            && sync_v2_prev["previews"]["deferred"] == 2,
                        "unexpected v2 SyncOnceWithPreviews report: {sync_v2_prev}"
                    );

                    // Neighbor file must remain 100% untouched.
                    let neigh_after = fs::read(&neighbor_path)?;
                    let neigh_mtime_after = neighbor_path
                        .metadata()?
                        .modified()?
                        .duration_since(UNIX_EPOCH)?
                        .as_nanos() as u64;
                    ensure!(
                        sha256_hex(&neigh_after) == neighbor_witness.sha256
                            && neigh_mtime_after == neighbor_witness.modified_ns,
                        "neighbor file was mutated during preview/sync passes"
                    );

                    let cipher_v2 = audit_raw_encrypted_repo(&repo_a)?;
                    let sess_v2 = with_master(&master, || {
                        ManagedSession::open_with_preview_host(
                            &st_a,
                            Box::new(deployment.host(gate_v1.clone())?),
                        )
                    })?;
                    let summary_v2 = sess_v2.inspect_preview_pack_summary()?;
                    let snap_v2 = sess_v2.preview_catalog_snapshot_entries()?;
                    let whole_dead: Vec<String> = summary_v2["prune_plan"]["whole_dead"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                    ensure!(
                        !whole_dead.is_empty(),
                        "superseded v1 pack must appear in whole_dead prune plan"
                    );

                    let b_v2 = bundle_root.join("bundle-v2");
                    let thumbs_a_v2 = b_v2.join("device-a-thumbnails");
                    fs::create_dir_all(&thumbs_a_v2)?;
                    copy_plain_tree(&repo_a, &b_v2.join("repo"))?;

                    let mut records_v2 = Vec::new();
                    for (idx, (label, name, orig_len, orig_sha, orig_b3)) in
                        v2_sources.iter().enumerate()
                    {
                        let rel = format!("Projects/Media/{name}");
                        let prev = sess_v2.read_packed_preview(&rel)?;
                        fs::write(thumbs_a_v2.join(format!("{name}.v2.preview.png")), &prev.bytes)?;
                        let v2_sha = sha256_hex(&prev.bytes);
                        ensure!(
                            v2_sha != records_v1[idx].preview_sha256,
                            "v2 preview SHA-256 unexpectedly equaled v1 for {rel}"
                        );
                        let (rgb, _) = mean_rgb(&prev.bytes)?;
                        let entry = summary_v2["entries"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|e| e["live_path"].as_str() == Some(rel.as_str()))
                            .context("missing v2 pack summary entry")?;
                        let snap_item = snap_v2.get(&rel).context("missing v2 snapshot item")?;
                        records_v2.push(PublishedItemRecord {
                            label: label.clone(),
                            relative_path: rel,
                            logical_id: entry["logical_id"].as_str().unwrap().to_owned(),
                            source_version: entry["source_version"].as_str().unwrap().to_owned(),
                            directory_id: entry["directory_id"].as_str().unwrap().to_owned(),
                            parent_id: entry["parent_id"].as_str().unwrap().to_owned(),
                            original_bytes: *orig_len,
                            original_sha256: orig_sha.clone(),
                            original_blake3: orig_b3.clone(),
                            snapshot_modified_ns: snap_item.modified,
                            preview_png_bytes: prev.bytes.len(),
                            preview_sha256: v2_sha,
                            preview_width: prev.width,
                            preview_height: prev.height,
                            preview_mean_rgb: rgb,
                            pack_id: entry["pack_id"].as_str().unwrap().to_owned(),
                            pack_total_bytes: entry["pack_len"].as_u64().unwrap(),
                            pack_record_offset: entry["offset"].as_u64().unwrap(),
                            pack_record_stored_bytes: entry["stored_len"].as_u64().unwrap(),
                            pack_encrypted: entry["encrypted"].as_bool().unwrap(),
                        });
                    }
                    let manifest_v2 = P2BundleManifest {
                        schema: 1,
                        version_tag: "v2".into(),
                        device_a_hostname: std::env::var("COMPUTERNAME")
                            .unwrap_or_else(|_| "DeviceA".into()),
                        repository_id: repo_id,
                        catalog_generation: summary_v2["catalog_generation"].as_u64().unwrap(),
                        pack_generation: summary_v2["pack_generation"].as_u64().unwrap(),
                        worker_exe_bytes: worker_len,
                        worker_exe_blake3: worker_digest,
                        shared_grant,
                        neighbor: neighbor_witness,
                        raw_cipher_audit: cipher_v2,
                        whole_dead_packs: whole_dead,
                        files: records_v2,
                    };
                    fs::write(
                        b_v2.join("device-a-manifest.json"),
                        serde_json::to_vec_pretty(&manifest_v2)?,
                    )?;

                    Ok(serde_json::json!({
                        "status": "PASS",
                        "v1": manifest_v1,
                        "v2": manifest_v2,
                        "excluded_denied_v1": *denied_v1.lock().unwrap(),
                        "excluded_denied_v2": *denied_v2.lock().unwrap(),
                    }))
                })();
                deployment.teardown()?;
                let receipt = outcome?;
                fs::write(
                    bundle_root.join("device-a-p2-receipt.json"),
                    serde_json::to_vec_pretty(&receipt)?,
                )?;
                println!(
                    "P2_DEVICE_A_PUBLISH_PASS repo_id={} v1_pack_gen={} v2_pack_gen={}",
                    receipt["v2"]["repository_id"],
                    receipt["v1"]["pack_generation"],
                    receipt["v2"]["pack_generation"]
                );
            }
        }
        "device_b_verify" => {
            let out_dir = PathBuf::from(
                std::env::var_os("CLOUDSYNC_P2_DEVICE_B_OUT")
                    .context("CLOUDSYNC_P2_DEVICE_B_OUT required")?,
            );
            fs::create_dir_all(&out_dir)?;
            let out_dir = out_dir.canonicalize()?;
            let bundle_root = bundle_root.canonicalize()?;

            let manifest_v1: P2BundleManifest = serde_json::from_slice(&fs::read(
                bundle_root.join("bundle-v1/device-a-manifest.json"),
            )?)?;
            let manifest_v2: P2BundleManifest = serde_json::from_slice(&fs::read(
                bundle_root.join("bundle-v2/device-a-manifest.json"),
            )?)?;

            let scratch_tmp = tempfile::Builder::new().prefix("p2-devb-").tempdir()?;
            let root_b = scratch_tmp.path().canonicalize()?;
            let repo_v1 = root_b.join("repo-v1");
            let repo_v2_unstamped = root_b.join("repo-v2-unstamped");
            let repo_v2 = root_b.join("repo-v2");
            materialize_private_repo_copy(&bundle_root.join("bundle-v1/repo"), &repo_v1)?;
            materialize_private_repo_copy(
                &bundle_root.join("bundle-v2-unstamped/repo"),
                &repo_v2_unstamped,
            )?;
            materialize_private_repo_copy(&bundle_root.join("bundle-v2/repo"), &repo_v2)?;

            let cipher_b_v1 = audit_raw_encrypted_repo(&repo_v1)?;
            let cipher_b_v2 = audit_raw_encrypted_repo(&repo_v2)?;

            // 1) Wrong shared master key MUST fail closed before creating state or leaking data.
            let ws_wrong = root_b.join("ws-wrong");
            let st_wrong = root_b.join("st-wrong");
            fs::create_dir_all(&ws_wrong)?;
            let wrong_key_rejected = with_master("Wrong-Shared-Master-Key-P2-20261228", || {
                run(
                    &st_wrong,
                    Action::Attach {
                        workspace: ws_wrong.clone(),
                        repository: repo_v1.clone(),
                    },
                )
            })
            .is_err();
            ensure!(wrong_key_rejected, "wrong master key unexpectedly attached");
            ensure!(fs::read_dir(&ws_wrong)?.next().is_none());

            // 2) Attach v1 repo with correct key; verify zero originals, wrong grant denied, cold/warm/206 reads, excluded scope denied.
            let ws_v1 = root_b.join("ws-v1");
            let st_v1 = root_b.join("st-v1");
            fs::create_dir_all(&ws_v1)?;
            with_master(&master, || {
                run(
                    &st_v1,
                    Action::Attach {
                        workspace: ws_v1.clone(),
                        repository: repo_v1.clone(),
                    },
                )
            })?;

            // Wrong grant check on native document.
            let mut bad_grant = manifest_v1.shared_grant.clone();
            bad_grant.package_digest = "f".repeat(64);
            let bad_gate = RevocationGate::new();
            let bad_sess = with_master(&master, || {
                ManagedSession::open_with_preview_host_and_gate(
                    &st_v1,
                    Box::new(ReadOnlyResidentPreviewHost::new(bad_grant, bad_gate.clone())?),
                    bad_gate,
                )
            })?;
            reset_preview_access_telemetry();
            let wrong_grant_rejected = bad_sess
                .read_packed_preview("Projects/Media/spec-multipage-4p.pdf")
                .is_err();
            ensure!(
                wrong_grant_rejected && preview_access_telemetry().pack_range_requests == 0,
                "wrong grant must reject native preview with 0 pack range reads"
            );

            let thumbs_b_v1 = out_dir.join("device-b-thumbnails-v1");
            fs::create_dir_all(&thumbs_b_v1)?;
            let mut v1_reports = Vec::new();
            let gate_v1 = RevocationGate::new();
            let sess_b_v1 = with_master(&master, || {
                ManagedSession::open_with_preview_host_and_gate(
                    &st_v1,
                    Box::new(ReadOnlyResidentPreviewHost::new(
                        manifest_v1.shared_grant.clone(),
                        gate_v1.clone(),
                    )?),
                    gate_v1.clone(),
                )
            })?;
            let deploy_status = sess_b_v1.native_preview_deployment_status()?;
            ensure!(
                deploy_status["native_worker_ready"] == false,
                "Device B must not require a local worker: {deploy_status}"
            );

            for f in &manifest_v1.files {
                reset_preview_access_telemetry();
                let t0 = Instant::now();
                let cold = sess_b_v1.read_packed_preview(&f.relative_path)?;
                let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let cold_tel = preview_access_telemetry();
                ensure!(
                    cold_tel.original_open_attempts == 0 && cold_tel.original_bytes_read == 0,
                    "v1 cold preview read original bytes on Device B"
                );
                let got_sha = sha256_hex(&cold.bytes);
                ensure!(
                    got_sha == f.preview_sha256
                        && cold.width == f.preview_width
                        && cold.height == f.preview_height,
                    "Device B v1 preview mismatch for {}",
                    f.relative_path
                );
                reset_preview_access_telemetry();
                let t1 = Instant::now();
                let warm = sess_b_v1.read_packed_preview(&f.relative_path)?;
                let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;
                ensure!(
                    warm.bytes == cold.bytes && preview_access_telemetry().original_bytes_read == 0
                );
                let (http206_bytes, http206_hdr) = verify_http_206_slice(
                    &repo_v1,
                    &f.pack_id,
                    f.pack_record_offset,
                    f.pack_record_stored_bytes,
                )?;
                let leaf = Path::new(&f.relative_path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy();
                fs::write(thumbs_b_v1.join(format!("{leaf}.v1.preview.png")), &cold.bytes)?;
                v1_reports.push(serde_json::json!({
                    "label": f.label,
                    "relative_path": f.relative_path,
                    "logical_id": f.logical_id,
                    "source_version": f.source_version,
                    "preview_sha256": got_sha,
                    "width": cold.width,
                    "height": cold.height,
                    "original_bytes_read": cold_tel.original_bytes_read,
                    "pack_range_bytes_read": cold_tel.pack_range_bytes_read,
                    "http_206_bytes": http206_bytes,
                    "http_206_header": http206_hdr,
                    "cold_ms": cold_ms,
                    "warm_ms": warm_ms,
                }));
            }

            // Excluded selective-scope files must have zero preview stamps & zero range reads.
            for (excl_rel, _) in EXCLUDED_FILES {
                reset_preview_access_telemetry();
                ensure!(sess_b_v1.read_packed_preview(excl_rel).is_err());
                ensure!(
                    preview_access_telemetry().pack_range_requests == 0
                        && preview_access_telemetry().original_open_attempts == 0
                );
            }

            // Read-only selective sync workspace preview on Device B must NOT trigger sync or write files.
            let tree_json = sess_b_v1.workspace_selection_tree_json("", None, 0, 50)?;
            let tree_ctx: ManagedWorkspaceContext =
                serde_json::from_value(tree_json["context"].clone())?;
            let sel_preview: ManagedWorkspaceSelectionPreview =
                sess_b_v1.preview_workspace_selection(ManagedWorkspaceSelectionDraft {
                    context: tree_ctx,
                    selection: Selection::Only(vec!["Projects/Media".into()]),
                })?;
            ensure!(
                fs::read_dir(&ws_v1)?.next().is_none(),
                "workspace-b-v1 must remain completely empty after previewing & selection preview"
            );

            // 3) Unstamped v2 non-mixing check on Device B: old v1 previews must NEVER be served for updated v2 files.
            let ws_v2_un = root_b.join("ws-v2-unstamped");
            let st_v2_un = root_b.join("st-v2-unstamped");
            fs::create_dir_all(&ws_v2_un)?;
            with_master(&master, || {
                run(
                    &st_v2_un,
                    Action::Attach {
                        workspace: ws_v2_un.clone(),
                        repository: repo_v2_unstamped.clone(),
                    },
                )
            })?;
            let gate_un = RevocationGate::new();
            let sess_un = with_master(&master, || {
                ManagedSession::open_with_preview_host_and_gate(
                    &st_v2_un,
                    Box::new(ReadOnlyResidentPreviewHost::new(
                        manifest_v2.shared_grant.clone(),
                        gate_un.clone(),
                    )?),
                    gate_un,
                )
            })?;
            for f in &manifest_v2.files {
                reset_preview_access_telemetry();
                ensure!(
                    sess_un.read_packed_preview(&f.relative_path).is_err(),
                    "Device B mixed stale v1 preview into unstamped v2 for {}",
                    f.relative_path
                );
                ensure!(preview_access_telemetry().original_bytes_read == 0);
            }

            // 4) Published v2 verification on Device B + loopback HTTP + stale v1 ticket rejection + cache scope isolation + full Zstd+RcloneCrypt restore.
            let ws_v2 = root_b.join("ws-v2");
            let st_v2 = root_b.join("st-v2");
            let srv_st_v2 = root_b.join("srv-st-v2");
            fs::create_dir_all(&ws_v2)?;
            fs::create_dir_all(&srv_st_v2)?;
            with_master(&master, || {
                run(
                    &st_v2,
                    Action::Attach {
                        workspace: ws_v2.clone(),
                        repository: repo_v2.clone(),
                    },
                )
            })?;

            let thumbs_b_v2 = out_dir.join("device-b-thumbnails-v2");
            fs::create_dir_all(&thumbs_b_v2)?;
            let gate_v2 = RevocationGate::new();
            let sess_b_v2 = with_master(&master, || {
                ManagedSession::open_with_preview_host_and_gate(
                    &st_v2,
                    Box::new(ReadOnlyResidentPreviewHost::new(
                        manifest_v2.shared_grant.clone(),
                        gate_v2.clone(),
                    )?),
                    gate_v2.clone(),
                )
            })?;

            let mut v2_reports = Vec::new();
            for (idx, f) in manifest_v2.files.iter().enumerate() {
                reset_preview_access_telemetry();
                let t0 = Instant::now();
                let cold = sess_b_v2.read_packed_preview(&f.relative_path)?;
                let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let cold_tel = preview_access_telemetry();
                ensure!(
                    cold_tel.original_open_attempts == 0 && cold_tel.original_bytes_read == 0,
                    "v2 cold preview touched original on Device B"
                );
                let got_sha = sha256_hex(&cold.bytes);
                ensure!(
                    got_sha == f.preview_sha256
                        && got_sha != manifest_v1.files[idx].preview_sha256,
                    "v2 preview SHA mismatch or mixed with v1 for {}",
                    f.relative_path
                );
                let (http206_bytes, http206_hdr) = verify_http_206_slice(
                    &repo_v2,
                    &f.pack_id,
                    f.pack_record_offset,
                    f.pack_record_stored_bytes,
                )?;
                let leaf = Path::new(&f.relative_path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy();
                fs::write(thumbs_b_v2.join(format!("{leaf}.v2.preview.png")), &cold.bytes)?;
                v2_reports.push(serde_json::json!({
                    "label": f.label,
                    "relative_path": f.relative_path,
                    "logical_id": f.logical_id,
                    "source_version": f.source_version,
                    "preview_sha256": got_sha,
                    "v1_preview_sha256": manifest_v1.files[idx].preview_sha256,
                    "differs_from_v1": got_sha != manifest_v1.files[idx].preview_sha256,
                    "width": cold.width,
                    "height": cold.height,
                    "original_bytes_read": cold_tel.original_bytes_read,
                    "pack_range_bytes_read": cold_tel.pack_range_bytes_read,
                    "http_206_bytes": http206_bytes,
                    "http_206_header": http206_hdr,
                    "cold_ms": cold_ms,
                }));
            }

            // Profile/root cache isolation check via desktop_preview::Proxy.
            struct StaticIdx(Current);
            impl CurrentIndex for StaticIdx {
                fn current(&self, path: &str) -> Option<Current> {
                    (path == "Projects/Media/diagram-cover.png").then(|| self.0.clone())
                }
            }
            struct CountingProv(Arc<AtomicUsize>, Vec<u8>);
            impl FixedProvider for CountingProv {
                fn fetch(&self, _: &str, _: &Version, _: u32) -> std::result::Result<ProviderReply, Failure> {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    Ok(ProviderReply {
                        bytes: self.1.clone(),
                        mime: "image/png".into(),
                        source: Source::Cloud,
                    })
                }
            }
            let fetches = Arc::new(AtomicUsize::new(0));
            let binding_alpha = ProfileBinding {
                profile: "p2-alpha".into(),
                root_identity: "vol1:root-alpha".into(),
            };
            let ver = Version {
                modified: manifest_v2.files[6].snapshot_modified_ns.to_string(),
                size: manifest_v2.files[6].original_bytes,
                hash: manifest_v2.files[6].original_blake3.clone(),
            };
            let sample_png = fs::read(thumbs_b_v2.join("diagram-cover.png.v2.preview.png"))?;
            let proxy = Proxy::new(
                binding_alpha,
                LocalSecret::new("P2_CACHE_SCOPE_ISOLATION_SECRET_20261228".into())
                    .map_err(|e| anyhow!("{e:?}"))?,
                StaticIdx(Current {
                    binding: ProfileBinding {
                        profile: "p2-alpha".into(),
                        root_identity: "vol1:root-alpha".into(),
                    },
                    version: ver.clone(),
                }),
                CountingProv(fetches.clone(), sample_png),
            )
            .map_err(|e| anyhow!("{e:?}"))?;
            let cross_profile_err = proxy.preview(
                "P2_CACHE_SCOPE_ISOLATION_SECRET_20261228",
                &Request {
                    profile: "p2-beta".into(),
                    path: "Projects/Media/diagram-cover.png".into(),
                    version: ver,
                    max_edge: 256,
                },
            );
            ensure!(
                cross_profile_err == Err(Failure::WrongScope)
                    && fetches.load(Ordering::SeqCst) == 0,
                "cross-profile request bypassed cache scope isolation"
            );

            // Loopback HTTP /v1/snapshot + /v1/thumbnail + stale v1 ticket rejection + logout revocation.
            let token = "p2-device-b-loopback-bearer-token-20261228";
            let server_b = Server::open(&ws_v2, &srv_st_v2, token.into())?;
            let http_gate = RevocationGate::new();
            let http_sess = with_master(&master, || {
                ManagedSession::open_with_preview_host(
                    &st_v2,
                    Box::new(ReadOnlyResidentPreviewHost::new(
                        manifest_v2.shared_grant.clone(),
                        http_gate.clone(),
                    )?),
                )
            })?;
            let http_host = http_sess.into_resident_thumbnail_http_host(
                server_b,
                Some("p2-devb-http"),
                http_gate.clone(),
            )?;
            let logout = http_host.logout_handle();
            let router = http_host.router();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
                let base_url = format!("http://{}", listener.local_addr()?);
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                let srv = tokio::spawn(async move {
                    axum::serve(cloudsync::listener::low_latency(listener), router)
                        .with_graceful_shutdown(async {
                            let _ = rx.await;
                        })
                        .await
                });
                let client = reqwest::Client::builder().no_proxy().build()?;
                let snap: serde_json::Value = client
                    .get(format!("{base_url}/v1/snapshot"))
                    .bearer_auth(token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                ensure!(
                    snap["entries"]["Excluded/excluded-doc.pdf"].is_null()
                        && snap["entries"][NEIGHBOR_REL].is_null(),
                    "excluded or non-media item appeared in HTTP preview snapshot"
                );
                for (idx, f) in manifest_v2.files.iter().enumerate() {
                    let old_v1 = &manifest_v1.files[idx];
                    reset_preview_access_telemetry();
                    let stale_resp = client
                        .get(format!("{base_url}/v1/thumbnail"))
                        .bearer_auth(token)
                        .query(&[
                            ("path", f.relative_path.as_str()),
                            ("modified", &old_v1.snapshot_modified_ns.to_string()),
                            ("size", &old_v1.original_bytes.to_string()),
                            ("hash", old_v1.original_blake3.as_str()),
                            ("max_edge", "256"),
                        ])
                        .send()
                        .await?;
                    ensure!(
                        stale_resp.status().as_u16() != 200
                            && preview_access_telemetry().pack_range_requests == 0,
                        "v2 HTTP server accepted stale v1 ticket for {}",
                        f.relative_path
                    );

                    let item = &snap["entries"][&f.relative_path];
                    reset_preview_access_telemetry();
                    let ok_resp = client
                        .get(format!("{base_url}/v1/thumbnail"))
                        .bearer_auth(token)
                        .query(&[
                            ("path", f.relative_path.as_str()),
                            ("modified", &item["modified"].as_u64().unwrap().to_string()),
                            ("size", &item["size"].as_u64().unwrap().to_string()),
                            ("hash", item["hash"].as_str().unwrap()),
                            ("max_edge", "256"),
                        ])
                        .send()
                        .await?
                        .error_for_status()?;
                    ensure!(
                        ok_resp
                            .headers()
                            .get("x-cloudsync-thumbnail-source")
                            .and_then(|v| v.to_str().ok())
                            == Some("managed")
                    );
                    let bytes = ok_resp.bytes().await?;
                    ensure!(
                        sha256_hex(&bytes) == f.preview_sha256
                            && preview_access_telemetry().original_bytes_read == 0
                    );
                }
                http_gate.revoke();
                logout.revoke();
                for f in &manifest_v2.files {
                    let item = &snap["entries"][&f.relative_path];
                    reset_preview_access_telemetry();
                    let denied = client
                        .get(format!("{base_url}/v1/thumbnail"))
                        .bearer_auth(token)
                        .query(&[
                            ("path", f.relative_path.as_str()),
                            ("modified", &item["modified"].as_u64().unwrap().to_string()),
                            ("size", &item["size"].as_u64().unwrap().to_string()),
                            ("hash", item["hash"].as_str().unwrap()),
                            ("max_edge", "256"),
                        ])
                        .send()
                        .await?;
                    ensure!(
                        denied.status().as_u16() == 404
                            && preview_access_telemetry().pack_range_requests == 0
                    );
                }
                let _ = tx.send(());
                srv.await??;
                Ok::<(), anyhow::Error>(())
            })?;

            for entry in fs::read_dir(&ws_v2)? {
                let name = entry?.file_name();
                ensure!(
                    name == std::ffi::OsStr::new(".cloudsync-work"),
                    "workspace-b-v2 unexpectedly contained user entry {:?} before explicit SyncOnce",
                    name
                );
            }
            if ws_v2.join(".cloudsync-work").exists() {
                fs::remove_dir_all(ws_v2.join(".cloudsync-work"))?;
            }

            // 5) Explicit SyncOnce on Device B decodes Zstd+RcloneCrypt with plain filenames preserved.
            let sync_b = with_master(&master, || run(&st_v2, Action::SyncOnce))?;
            ensure!(
                sync_b["downloaded"] == 10,
                "expected 10 plain-filename files restored on Device B, got {sync_b}"
            );
            for (idx, f) in manifest_v2.files.iter().enumerate() {
                let mut disk = ws_v2.clone();
                disk.extend(f.relative_path.split('/'));
                let restored = fs::read(&disk)?;
                let restored_sha = sha256_hex(&restored);
                ensure!(
                    restored.len() as u64 == f.original_bytes && restored_sha == f.original_sha256,
                    "restored v2 file mismatch on Device B for {}",
                    f.relative_path
                );
                v2_reports[idx]["restored_plain_filename_exists"] = serde_json::json!(true);
                v2_reports[idx]["restored_sha256"] = serde_json::json!(restored_sha);
            }
            let restored_neighbor = fs::read(ws_v2.join("Projects/Neighbors/keep-untouched.txt"))?;
            ensure!(
                sha256_hex(&restored_neighbor) == manifest_v2.neighbor.sha256,
                "restored neighbor SHA-256 mismatch"
            );

            let receipt = serde_json::json!({
                "schema": 1,
                "status": "PASS",
                "device_a_hostname": manifest_v2.device_a_hostname,
                "device_b_hostname": std::env::var("COMPUTERNAME").unwrap_or_else(|_| "DeviceB".into()),
                "device_b_arch": std::env::consts::ARCH,
                "native_worker_compiled_on_device_b": cfg!(feature = "resident-preview-worker"),
                "local_worker_present_on_device_b": false,
                "wrong_master_key_rejected": true,
                "wrong_native_grant_rejected_zero_range": true,
                "unstamped_v2_stale_v1_non_mixing": true,
                "stale_v1_http_ticket_rejected_on_v2": true,
                "cross_profile_cache_scope_isolated": true,
                "preview_left_workspace_empty": true,
                "selective_preview_counts": {
                    "remote_files_included": sel_preview.files.remote.included,
                    "remote_files_excluded": sel_preview.files.remote.excluded,
                    "selection_commit": sel_preview.selection_commit,
                    "synced_or_deleted": sel_preview.synced_or_deleted,
                },
                "raw_cipher_audit_v1": cipher_b_v1,
                "raw_cipher_audit_v2": cipher_b_v2,
                "v1_files": v1_reports,
                "v2_files": v2_reports,
                "neighbor_restored_sha256": sha256_hex(&restored_neighbor),
            });
            fs::write(
                out_dir.join("device-b-p2-receipt.json"),
                serde_json::to_vec_pretty(&receipt)?,
            )?;
            println!(
                "P2_DEVICE_B_VERIFY_PASS host={} arch={} v1=7 v2=7 original_reads=0",
                receipt["device_b_hostname"], receipt["device_b_arch"]
            );
        }
        "device_b_serve_http" => {
            let version_sub =
                std::env::var("CLOUDSYNC_P2_SERVE_BUNDLE_SUBDIR").unwrap_or_else(|_| "bundle-v2".into());
            let ready_file = PathBuf::from(
                std::env::var_os("CLOUDSYNC_P2_HTTP_READY_FILE")
                    .context("CLOUDSYNC_P2_HTTP_READY_FILE required")?,
            );
            let stop_file = PathBuf::from(
                std::env::var_os("CLOUDSYNC_P2_HTTP_STOP_FILE")
                    .context("CLOUDSYNC_P2_HTTP_STOP_FILE required")?,
            );
            let revoke_file = std::env::var_os("CLOUDSYNC_P2_HTTP_REVOKE_FILE").map(PathBuf::from);
            let telemetry_file =
                std::env::var_os("CLOUDSYNC_P2_HTTP_TELEMETRY_FILE").map(PathBuf::from);
            let ws_b = PathBuf::from(
                std::env::var_os("CLOUDSYNC_P2_WORKSPACE_B")
                    .context("CLOUDSYNC_P2_WORKSPACE_B required")?,
            );
            let token = std::env::var("CLOUDSYNC_P2_HTTP_TOKEN")
                .context("CLOUDSYNC_P2_HTTP_TOKEN required")?;
            let profile_name =
                std::env::var("CLOUDSYNC_P2_HTTP_PROFILE").unwrap_or_else(|_| "p2-devb".into());

            let sub_dir = bundle_root.canonicalize()?.join(&version_sub);
            let manifest_a: P2BundleManifest =
                serde_json::from_slice(&fs::read(sub_dir.join("device-a-manifest.json"))?)?;
            let scratch_tmp = tempfile::Builder::new().prefix("p2-http-").tempdir()?;
            let root_b = scratch_tmp.path().canonicalize()?;
            let private_repo = root_b.join("repo");
            let st_b = root_b.join("state-b");
            let srv_st_b = root_b.join("srv-state-b");
            materialize_private_repo_copy(&sub_dir.join("repo"), &private_repo)?;
            fs::create_dir_all(&ws_b)?;
            fs::create_dir_all(&srv_st_b)?;
            with_master(&master, || {
                run(
                    &st_b,
                    Action::Attach {
                        workspace: ws_b.clone(),
                        repository: private_repo.clone(),
                    },
                )
            })?;
            let server_b = Server::open(&ws_b, &srv_st_b, token)?;
            let http_gate = RevocationGate::new();
            let http_sess = with_master(&master, || {
                ManagedSession::open_with_preview_host(
                    &st_b,
                    Box::new(ReadOnlyResidentPreviewHost::new(
                        manifest_a.shared_grant.clone(),
                        http_gate.clone(),
                    )?),
                )
            })?;
            let http_host = http_sess.into_resident_thumbnail_http_host(
                server_b,
                Some(&profile_name),
                http_gate.clone(),
            )?;
            let logout = http_host.logout_handle();
            let snap_hits = Arc::new(AtomicUsize::new(0));
            let thumb_hits = Arc::new(AtomicUsize::new(0));
            let snap_c = snap_hits.clone();
            let thumb_c = thumb_hits.clone();
            let tel_path = telemetry_file.clone();
            let router = http_host.router().layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let p = req.uri().path().to_owned();
                    let sc = snap_c.clone();
                    let tc = thumb_c.clone();
                    let tp = tel_path.clone();
                    async move {
                        if p == "/v1/snapshot" {
                            sc.fetch_add(1, Ordering::SeqCst);
                        } else if p == "/v1/thumbnail" {
                            tc.fetch_add(1, Ordering::SeqCst);
                        }
                        if let Some(out) = &tp {
                            let _ = fs::write(
                                out,
                                serde_json::json!({
                                    "snapshot_hits": sc.load(Ordering::SeqCst),
                                    "thumbnail_hits": tc.load(Ordering::SeqCst),
                                    "original_bytes_read": preview_access_telemetry().original_bytes_read,
                                    "pack_range_requests": preview_access_telemetry().pack_range_requests,
                                })
                                .to_string(),
                            );
                        }
                        next.run(req).await
                    }
                },
            ));
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;
            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
                let port = listener.local_addr()?.port();
                if let Some(out) = &telemetry_file {
                    let _ = fs::write(
                        out,
                        r#"{"snapshot_hits":0,"thumbnail_hits":0,"original_bytes_read":0,"pack_range_requests":0}"#,
                    );
                }
                let endpoint_json = serde_json::json!({
                    "version": 1,
                    "port": port,
                    "pid": std::process::id(),
                    "profile": profile_name,
                    "root": ws_b.to_string_lossy(),
                });
                fs::write(&ready_file, serde_json::to_vec_pretty(&endpoint_json)?)?;
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                let srv = tokio::spawn(async move {
                    axum::serve(cloudsync::listener::low_latency(listener), router)
                        .with_graceful_shutdown(async {
                            let _ = rx.await;
                        })
                        .await
                });
                let mut revoked = false;
                while !stop_file.exists() {
                    if !revoked && revoke_file.as_ref().is_some_and(|p| p.exists()) {
                        http_gate.revoke();
                        logout.revoke();
                        revoked = true;
                    }
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                let _ = tx.send(());
                srv.await??;
                Ok::<(), anyhow::Error>(())
            })?;
        }
        other => bail!("unsupported CLOUDSYNC_P2_ROLE: {other}"),
    }
    Ok(())
}
