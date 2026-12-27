//! Task D end-to-end acceptance suite:
//! - Recursive directory & per-file preprocessor policy + missing-key refusal
//! - Compress-before-encrypt + rclone/OpenList Zstd (mode=4) & Crypt (RCLONE\0\0) wire format
//! - Cross-device (Device A -> real loopback HTTP 206 Range server -> cold Device B)
//!   self-hosted encrypted thumbnails for 4 file types: PNG, PDF, Office DOCX, Video MP4
//! - Negative & lifecycle matrix: wrong key, corrupt pack/manifest, content update invalidation,
//!   same-extension rename, directory move/relocation, deletion tombstone & GC plan.

use anyhow::{anyhow, ensure, Context, Result};
use axum::{
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, put},
    Router,
};
use cloudsync::{
    allow_roots::Binding,
    desktop_preview::{ProfileBinding, Source, Version},
    immutable_pack::{
        self, Domain, Format, GroupMode, PackBuilder, PackClass, PackInfo, PackStore, Placement,
    },
    preview_pack::{
        self, AuthorizedPreviewIndex, CurrentPreview, HydratedSource, PreviewWorkerAuthority,
        RenderedBytes, TrustedRenderer,
    },
    processor_policy::{self, Compression, Effective, Kind, NameMode, Patch, Policy, Rule},
    repository_key_codec::{self, KeySuite, PublicParameters},
};
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read},
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use wps365_sdk::transform::{
    compress_rclone_zstd_parts, decompress_rclone_parts, RcloneCrypt, CRYPT_MAGIC,
    RCLONE_COMPRESS_MODE_ZSTD,
};

fn h(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

fn make_png(w: u32, h_px: u32, r: u8, g: u8, b: u8) -> Vec<u8> {
    let mut img = image::RgbImage::new(w, h_px);
    for (x, y, px) in img.enumerate_pixels_mut() {
        *px = image::Rgb([
            r.wrapping_add((x % 16) as u8),
            g.wrapping_add((y % 16) as u8),
            b,
        ]);
    }
    let mut out = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
        .expect("encode png");
    out
}

fn make_synthetic_pdf() -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n\
2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj\n\
3 0 obj<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>endobj\n\
4 0 obj<< /Length 64 >>stream\nBT /F1 12 Tf 10 100 Td (CloudSync Task D PDF fixture) Tj ET\nendstream\nendobj\n"
        .to_vec();
    // Add compressible comment block so Zstd compression ratio easily exceeds 10% savings.
    for _ in 0..120 {
        pdf.extend_from_slice(b"% CloudSync synthetic PDF compressible padding line\n");
    }
    pdf.extend_from_slice(b"%%EOF\n");
    pdf
}

fn make_synthetic_docx() -> Vec<u8> {
    // Minimal valid uncompressed ZIP archive containing OOXML parts ([Content_Types].xml,
    // _rels/.rels, word/document.xml) so the bytes carry genuine ZIP/OOXML structure.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let body = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:body></w:document>"#,
        "CloudSync Task D Office DOCX acceptance document. ".repeat(120)
    );
    let entries: &[(&str, &[u8])] = &[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        ),
        ("word/document.xml", body.as_bytes()),
    ];
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;
        let name_b = name.as_bytes();
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_b);
    }
    let cd_offset = out.len() as u32;
    let cd_len = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn make_synthetic_mp4() -> Vec<u8> {
    // Minimal ISO BMFF container (ftyp + mdat) for wire/pack tests.
    let mut out = Vec::new();
    let ftyp: &[u8] = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41";
    out.extend_from_slice(ftyp);
    let payload = b"CloudSync Task D synthetic MP4 mdat payload ".repeat(150);
    let mdat_len = (8 + payload.len()) as u32;
    out.extend_from_slice(&mdat_len.to_be_bytes());
    out.extend_from_slice(b"mdat");
    out.extend_from_slice(&payload);
    out
}

#[test]
fn preprocessor_policy_matrix_and_rclone_zstd_crypt_wire_compatibility() -> Result<()> {
    let binding = Binding::new("s3", "acct-taskD", "vault-root")
        .map_err(|e| anyhow!("invalid binding: {e:?}"))?;
    let policy = Policy::new(
        binding.clone(),
        Effective::default(),
        vec![
            Rule {
                kind: Kind::Directory,
                path: "docs".into(),
                patch: Patch {
                    content_crypt: Some(true),
                    name: Some(NameMode::Plain),
                    compress: Some(Compression::Zstd),
                    pack: None,
                    self_preview: Some(true),
                },
            },
            Rule {
                kind: Kind::File,
                path: "docs/raw-override.pdf".into(),
                patch: Patch {
                    content_crypt: Some(false),
                    compress: Some(Compression::Off),
                    self_preview: Some(false),
                    ..Default::default()
                },
            },
            Rule {
                kind: Kind::Directory,
                path: "media".into(),
                patch: Patch {
                    content_crypt: Some(true),
                    name: Some(NameMode::Plain),
                    compress: Some(Compression::Off),
                    pack: None,
                    self_preview: Some(true),
                },
            },
            Rule {
                kind: Kind::Directory,
                path: "zstd-only".into(),
                patch: Patch {
                    content_crypt: Some(false),
                    name: Some(NameMode::Plain),
                    compress: Some(Compression::Zstd),
                    pack: None,
                    self_preview: Some(false),
                },
            },
        ],
    )?;

    // 1) Missing key must block encrypted/self-hosted policy before enabling.
    assert_eq!(
        policy.resolve(&binding, "docs/report.docx", true, false),
        Err(processor_policy::Error::MissingKey)
    );
    assert_eq!(
        policy.resolve(&binding, "media/clip.mp4", true, false),
        Err(processor_policy::Error::MissingKey)
    );
    // Untransformed paths succeed without key and use Provider preview.
    let raw_eff = policy.resolve(&binding, "docs/raw-override.pdf", true, false)?;
    assert_eq!(
        processor_policy::preview(raw_eff, false),
        processor_policy::Preview::Provider
    );
    // Zstd-only preprocessor disables vendor cloud thumbnail even when content_crypt is false.
    let zstd_eff = policy.resolve(&binding, "zstd-only/spec.pdf", true, false)?;
    assert_eq!(
        processor_policy::preview(zstd_eff, false),
        processor_policy::Preview::UnavailableMissingKey
    );
    assert_eq!(
        processor_policy::preview(zstd_eff, true),
        processor_policy::Preview::EncryptedSelfHosted
    );

    // 2) With key configured: recursive directory policy applies to nested files; content-only encryption.
    let docx_eff = policy.resolve(&binding, "docs/q4/report.docx", true, true)?;
    assert!(docx_eff.content_crypt);
    assert_eq!(docx_eff.name, NameMode::Plain);
    assert_eq!(docx_eff.compress, Compression::Zstd);
    assert_eq!(
        processor_policy::preview(docx_eff, true),
        processor_policy::Preview::EncryptedSelfHosted
    );

    // 3) Real compress-before-encrypt + rclone Zstd(mode=4) + RcloneCrypt wire roundtrip across 4 file types.
    let crypt = RcloneCrypt::new("taskD-master-passphrase-2026", Some("taskD-salt-v1"))?;
    let wrong_crypt = RcloneCrypt::new("wrong-passphrase", Some("taskD-salt-v1"))?;
    let samples: [(&str, Vec<u8>, &[u8], bool); 4] = [
        ("photo.png", make_png(48, 36, 20, 120, 210), b"\x89PNG", false),
        ("spec.pdf", make_synthetic_pdf(), b"%PDF-", true),
        ("report.docx", make_synthetic_docx(), b"PK\x03\x04", true),
        ("clip.mp4", make_synthetic_mp4(), b"ftyp", true),
    ];
    for (name, plain, magic, expect_zstd_savings) in &samples {
        let parts = compress_rclone_zstd_parts(name, plain, 3)?;
        if *expect_zstd_savings {
            assert_eq!(
                parts.metadata_struct.mode, RCLONE_COMPRESS_MODE_ZSTD,
                "{name} should compress with rclone Zstd mode=4"
            );
            assert!(
                parts.data.len() < plain.len(),
                "{name} compressed stream must be smaller than plaintext"
            );
        }
        // Encrypt compressed payload (compress BEFORE encrypt).
        let mut wire = Vec::new();
        crypt.encrypt(&parts.data[..], &mut wire)?;
        assert_eq!(&wire[..8], CRYPT_MAGIC, "{name} missing RCLONE\\0\\0 header");
        assert!(
            !wire.windows(magic.len()).any(|w| w == *magic),
            "{name} ciphertext leaked plaintext magic"
        );
        assert!(
            !wire.windows(9).any(|w| w == b"CloudSync"),
            "{name} ciphertext leaked plaintext content"
        );
        // Compress-before-encrypt vs raw encrypt size check on compressible files.
        if *expect_zstd_savings {
            let mut raw_enc = Vec::new();
            crypt.encrypt(&plain[..], &mut raw_enc)?;
            assert!(
                wire.len() < raw_enc.len(),
                "{name}: compress-before-encrypt ({}) must beat raw encrypt ({})",
                wire.len(),
                raw_enc.len()
            );
        }
        // Wrong key must fail.
        let mut bad = Vec::new();
        assert!(
            wrong_crypt.decrypt(&wire[..], &mut bad).is_err(),
            "{name} wrong key unexpectedly decrypted"
        );
        // Correct key decrypt -> decompress -> exact original bytes.
        let mut decrypted = Vec::new();
        crypt.decrypt(&wire[..], &mut decrypted)?;
        let restored = decompress_rclone_parts(&parts.data_name, &decrypted, &parts.metadata)?;
        assert_eq!(
            restored, *plain,
            "{name} decrypt+decompress roundtrip mismatch"
        );
    }
    println!(
        "TASK_D_POLICY_AND_WIRE_PASS types=4 zstd_mode=4 rclone_crypt_magic=1 compress_before_encrypt=1 wrong_key_refused=4"
    );
    Ok(())
}

#[derive(Default)]
struct RemoteServerState {
    packs: Mutex<BTreeMap<String, Vec<u8>>>,
    manifests: Mutex<BTreeMap<u64, Vec<u8>>>,
    pack_range_requests: AtomicUsize,
    pack_full_requests: AtomicUsize,
    pack_range_bytes_served: AtomicUsize,
    manifest_get_requests: AtomicUsize,
    original_fetch_attempts: AtomicUsize,
}

async fn put_pack(
    State(st): State<Arc<RemoteServerState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> StatusCode {
    let mut packs = st.packs.lock().unwrap();
    if packs.contains_key(&id) {
        return StatusCode::PRECONDITION_FAILED;
    }
    packs.insert(id, body.to_vec());
    StatusCode::CREATED
}

async fn get_pack(
    State(st): State<Arc<RemoteServerState>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let data = match st.packs.lock().unwrap().get(&id).cloned() {
        Some(v) => v,
        None => return (StatusCode::NOT_FOUND, HeaderMap::new(), Vec::new()),
    };
    if let Some(range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(spec) = range.strip_prefix("bytes=") {
            if let Some((a, b)) = spec.split_once('-') {
                if let (Ok(start), Ok(end)) = (a.parse::<usize>(), b.parse::<usize>()) {
                    if start <= end && end < data.len() {
                        let slice = data[start..=end].to_vec();
                        st.pack_range_requests.fetch_add(1, Ordering::SeqCst);
                        st.pack_range_bytes_served
                            .fetch_add(slice.len(), Ordering::SeqCst);
                        let mut out_h = HeaderMap::new();
                        out_h.insert(
                            header::CONTENT_RANGE,
                            format!("bytes {start}-{end}/{}", data.len())
                                .parse()
                                .unwrap(),
                        );
                        return (StatusCode::PARTIAL_CONTENT, out_h, slice);
                    }
                }
            }
        }
        return (
            StatusCode::RANGE_NOT_SATISFIABLE,
            HeaderMap::new(),
            Vec::new(),
        );
    }
    st.pack_full_requests.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, HeaderMap::new(), data)
}

async fn put_manifest(
    State(st): State<Arc<RemoteServerState>>,
    AxumPath(gen): AxumPath<u64>,
    body: Bytes,
) -> StatusCode {
    let mut m = st.manifests.lock().unwrap();
    if m.contains_key(&gen) {
        return StatusCode::PRECONDITION_FAILED;
    }
    m.insert(gen, body.to_vec());
    StatusCode::CREATED
}

async fn get_manifest(
    State(st): State<Arc<RemoteServerState>>,
    AxumPath(gen): AxumPath<u64>,
) -> impl IntoResponse {
    st.manifest_get_requests.fetch_add(1, Ordering::SeqCst);
    match st.manifests.lock().unwrap().get(&gen).cloned() {
        Some(v) => (StatusCode::OK, v),
        None => (StatusCode::NOT_FOUND, Vec::new()),
    }
}

async fn get_original(
    State(st): State<Arc<RemoteServerState>>,
    AxumPath(_id): AxumPath<String>,
) -> StatusCode {
    st.original_fetch_attempts.fetch_add(1, Ordering::SeqCst);
    StatusCode::FORBIDDEN
}

struct LoopbackHttpPackStore {
    base_url: String,
    http: reqwest::blocking::Client,
    allowed_binding: String,
    allow_rebuild: bool,
}

impl PackStore for LoopbackHttpPackStore {
    fn verified_range_and_conditional_commit(&self) -> bool {
        true
    }
    fn permits(&self, binding: &str, _directory: &str) -> bool {
        binding == self.allowed_binding
    }
    fn permits_binding(&self, binding: &str) -> bool {
        binding == self.allowed_binding
    }
    fn may_rebuild_index(&self, class: &PackClass) -> bool {
        self.allow_rebuild && class.binding_id == self.allowed_binding
    }
    fn create_immutable(&self, p: &PackInfo, source: &Path) -> Result<()> {
        let bytes = fs::read(source)?;
        ensure!(bytes.len() as u64 == p.len, "pack size mismatch");
        let resp = self
            .http
            .put(format!("{}/packs/{}", self.base_url, p.id))
            .body(bytes)
            .send()?;
        ensure!(
            resp.status() == StatusCode::CREATED,
            "create_immutable failed: {}",
            resp.status()
        );
        Ok(())
    }
    fn read_range(&self, p: &PackInfo, offset: u64, len: u64) -> Result<Vec<u8>> {
        ensure!(len > 0, "empty range");
        let end = offset
            .checked_add(len - 1)
            .context("range overflow")?;
        let resp = self
            .http
            .get(format!("{}/packs/{}", self.base_url, p.id))
            .header(header::RANGE, format!("bytes={offset}-{end}"))
            .send()?;
        ensure!(
            resp.status() == StatusCode::PARTIAL_CONTENT,
            "expected 206 Partial Content, got {}",
            resp.status()
        );
        let bytes = resp.bytes()?.to_vec();
        ensure!(bytes.len() as u64 == len, "short range read");
        Ok(bytes)
    }
    fn publish_manifest(&self, expected_generation: u64, sealed: &[u8]) -> Result<()> {
        let next = expected_generation + 1;
        let resp = self
            .http
            .put(format!("{}/manifests/{next}", self.base_url))
            .body(sealed.to_vec())
            .send()?;
        ensure!(
            resp.status() == StatusCode::CREATED,
            "publish_manifest CAS failed: {}",
            resp.status()
        );
        Ok(())
    }
    fn read_manifest(&self, generation: u64) -> Result<Vec<u8>> {
        let resp = self
            .http
            .get(format!("{}/manifests/{generation}", self.base_url))
            .send()?;
        ensure!(
            resp.status() == StatusCode::OK,
            "read_manifest failed: {}",
            resp.status()
        );
        Ok(resp.bytes()?.to_vec())
    }
}

struct DeviceIndex {
    items: BTreeMap<String, CurrentPreview>,
    shared_native_ref: Option<[u8; 32]>,
    local_native_ref: Option<[u8; 32]>,
}

impl AuthorizedPreviewIndex for DeviceIndex {
    fn current(&self, profile: &ProfileBinding, relative_path: &str) -> Option<CurrentPreview> {
        self.items
            .get(relative_path)
            .filter(|c| &c.profile == profile)
            .cloned()
    }
    fn current_preview_worker_authority(
        &self,
        profile: &ProfileBinding,
        path: &str,
    ) -> PreviewWorkerAuthority {
        if self.current(profile, path).is_none() {
            return PreviewWorkerAuthority::NotAuthorized;
        }
        let ext = Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("png" | "jpg" | "jpeg") => PreviewWorkerAuthority::Ordinary,
            Some("pdf" | "mp4" | "docx" | "xlsx" | "pptx") => {
                PreviewWorkerAuthority::NativeRequired(self.shared_native_ref)
            }
            _ => PreviewWorkerAuthority::NotAuthorized,
        }
    }
    fn current_native_worker_local_reference(
        &self,
        profile: &ProfileBinding,
        path: &str,
    ) -> Option<[u8; 32]> {
        self.current(profile, path)?;
        self.local_native_ref
    }
}

struct LocalHydratedFiles {
    files: BTreeMap<String, Vec<u8>>,
}
impl HydratedSource for LocalHydratedFiles {
    fn open_complete_local(&self, ticket: &preview_pack::PreviewTicket) -> Result<Box<dyn Read>> {
        let req = ticket.request();
        let bytes = self
            .files
            .get(&req.path)
            .cloned()
            .ok_or_else(|| anyhow!("local source missing for {}", req.path))?;
        Ok(Box::new(Cursor::new(bytes)))
    }
}

struct PngPassthroughRenderer;
impl TrustedRenderer for PngPassthroughRenderer {
    fn render_private(&self, input: &Path, max_edge: u32) -> Result<RenderedBytes> {
        let raw = fs::read(input)?;
        let img = image::load_from_memory(&raw)?;
        let thumb = img.thumbnail(max_edge, max_edge);
        let mut out = Vec::new();
        thumb.write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)?;
        Ok(RenderedBytes {
            bytes: out,
            mime: "image/png".into(),
        })
    }
}

fn native_source_identity(ticket: &preview_pack::PreviewTicket, shared_ref: [u8; 32]) -> Result<String> {
    let base = preview_pack::source_identity(ticket)?;
    Ok(blake3::hash(&serde_json::to_vec(&(
        "CloudSync/native-preview-content/v1",
        base,
        shared_ref,
    ))?)
    .to_hex()
    .to_string())
}

#[test]
fn cross_device_four_media_types_encrypted_pack_http_range_and_lifecycle() -> Result<()> {
    // 1) Start real loopback HTTP range server.
    let state = Arc::new(RemoteServerState::default());
    let router = Router::new()
        .route("/packs/{id}", put(put_pack).get(get_pack))
        .route("/manifests/{gen}", put(put_manifest).get(get_manifest))
        .route("/originals/{id}", get(get_original))
        .with_state(state.clone());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let (base_url, shutdown_tx) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        Ok::<_, anyhow::Error>((format!("http://{addr}"), tx))
    })?;

    // 2) Shared repository key suite (Device A and Device B independently derive from shared master + salt).
    let binding = Binding::new("s3", "acct-taskD", "vault-root")
        .map_err(|e| anyhow!("invalid binding: {e:?}"))?;
    let binding_id = repository_key_codec::pack_binding(&binding)?;
    let params = PublicParameters::generate(1)?;
    let codec_a = KeySuite::new("shared-device-master-key-2026", &params, &binding)?;
    let codec_b = KeySuite::new("shared-device-master-key-2026", &params, &binding)?;
    let wrong_codec_b = KeySuite::new("wrong-device-master-key", &params, &binding)?;

    let store_a = LoopbackHttpPackStore {
        base_url: base_url.clone(),
        http: reqwest::blocking::Client::new(),
        allowed_binding: binding_id.clone(),
        allow_rebuild: true,
    };
    let store_b = LoopbackHttpPackStore {
        base_url: base_url.clone(),
        http: reqwest::blocking::Client::new(),
        allowed_binding: binding_id.clone(),
        allow_rebuild: false,
    };

    // Completely separate local roots/staging dirs for Device A and Device B (no shared local DB).
    let device_a_stage = tempfile::tempdir()?;
    let _device_b_root = tempfile::tempdir()?; // Device B holds ZERO original files.

    let profile_a = ProfileBinding {
        profile: "device-a".into(),
        root_identity: "root-a".into(),
    };
    let profile_b = ProfileBinding {
        profile: "device-b".into(),
        root_identity: "root-b".into(),
    };

    let dir_docs = h(b"dir:Documents");
    let dir_videos = h(b"dir:Videos");
    let dir_archive = h(b"dir:Archive");
    let shared_worker_ref = *blake3::hash(b"taskD-shared-native-worker-authority-v1").as_bytes();
    let local_worker_ref = *blake3::hash(b"taskD-device-a-local-worker-v1").as_bytes();

    // 3) Synthetic 4 media types on Device A.
    let png_orig = make_png(96, 64, 40, 160, 220);
    let pdf_orig = make_synthetic_pdf();
    let docx_orig = make_synthetic_docx();
    let mp4_orig = make_synthetic_mp4();

    let thumb_pdf = make_png(64, 64, 200, 40, 40);
    let thumb_docx = make_png(64, 64, 40, 80, 220);
    let thumb_docx_v2 = make_png(64, 64, 220, 180, 30);
    let thumb_mp4 = make_png(64, 36, 40, 200, 90);

    let make_item = |profile: &ProfileBinding,
                     path: &str,
                     dir: &str,
                     logical_seed: &[u8],
                     orig: &[u8],
                     ver_tag: &str|
     -> CurrentPreview {
        let digest = h(orig);
        CurrentPreview {
            profile: profile.clone(),
            relative_path: path.into(),
            binding_id: binding_id.clone(),
            directory_id: dir.into(),
            parent_id: dir.into(),
            logical_id: h(logical_seed),
            content_version: h(format!("{ver_tag}:{digest}").as_bytes()),
            source: Version {
                modified: match ver_tag {
                    "v1" => "1000".into(),
                    "v2" => "2000".into(),
                    other => other.into(),
                },
                size: orig.len() as u64,
                hash: digest,
            },
            policy_revision: 1,
            key_version: 1,
            renderer_version: 1,
            max_edge: 64,
            self_hosted: true,
        }
    };

    let mut idx_a = DeviceIndex {
        items: BTreeMap::new(),
        shared_native_ref: Some(shared_worker_ref),
        local_native_ref: Some(local_worker_ref),
    };
    idx_a.items.insert(
        "Documents/photo.png".into(),
        make_item(&profile_a, "Documents/photo.png", &dir_docs, b"id:png", &png_orig, "v1"),
    );
    idx_a.items.insert(
        "Documents/spec.pdf".into(),
        make_item(&profile_a, "Documents/spec.pdf", &dir_docs, b"id:pdf", &pdf_orig, "v1"),
    );
    idx_a.items.insert(
        "Documents/report.docx".into(),
        make_item(&profile_a, "Documents/report.docx", &dir_docs, b"id:docx", &docx_orig, "v1"),
    );
    idx_a.items.insert(
        "Videos/clip.mp4".into(),
        make_item(&profile_a, "Videos/clip.mp4", &dir_videos, b"id:mp4", &mp4_orig, "v1"),
    );

    // 4) Device A renders PNG via preview_pack::render_verified + publish_preview (gen 1).
    let png_ticket_a = preview_pack::capture(&idx_a, &profile_a, "Documents/photo.png")?;
    let mut local_files = BTreeMap::new();
    local_files.insert("Documents/photo.png".into(), png_orig.clone());
    let rendered_png = preview_pack::render_verified(
        &idx_a,
        &png_ticket_a,
        &LocalHydratedFiles { files: local_files },
        &PngPassthroughRenderer,
        1024 * 1024,
        device_a_stage.path(),
    )?;
    let expected_png_thumb = rendered_png.preview().bytes.clone();
    let pub1 = preview_pack::publish_preview(
        &store_a,
        &idx_a,
        &png_ticket_a,
        &rendered_png,
        0,
        &codec_a,
        device_a_stage.path(),
    )?;
    assert!(pub1.still_current);
    assert_eq!(pub1.manifest.generation, 1);

    // 5) Device A packs PDF + DOCX into one Documents/ directory-grouped encrypted preview pack (gen 2),
    // and MP4 into a separate Videos/ directory-grouped encrypted preview pack (gen 3).
    let pdf_ticket_a = preview_pack::capture(&idx_a, &profile_a, "Documents/spec.pdf")?;
    let docx_ticket_a = preview_pack::capture(&idx_a, &profile_a, "Documents/report.docx")?;
    let mp4_ticket_a = preview_pack::capture(&idx_a, &profile_a, "Videos/clip.mp4")?;

    let rec_pdf = immutable_pack::prepare_scoped(
        h(b"id:pdf"),
        native_source_identity(&pdf_ticket_a, shared_worker_ref)?,
        1,
        1,
        binding_id.clone(),
        dir_docs.clone(),
        Placement {
            parent_id: dir_docs.clone(),
            temperature: 1,
        },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &thumb_pdf,
        &codec_a,
    )?;
    let rec_docx = immutable_pack::prepare_scoped(
        h(b"id:docx"),
        native_source_identity(&docx_ticket_a, shared_worker_ref)?,
        1,
        1,
        binding_id.clone(),
        dir_docs.clone(),
        Placement {
            parent_id: dir_docs.clone(),
            temperature: 1,
        },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &thumb_docx,
        &codec_a,
    )?;
    let builder = PackBuilder::new(
        device_a_stage.path().to_path_buf(),
        immutable_pack::DEFAULT_PREVIEW_SOFT,
    )?;
    let (stages_docs, entries_docs) =
        builder.build(Domain::Preview, &[rec_pdf, rec_docx], GroupMode::Directory, &codec_a)?;
    assert_eq!(
        stages_docs.len(),
        1,
        "PDF and DOCX in same directory should pack together into 1 directory pack"
    );
    let m2 = immutable_pack::append_generation(
        &store_a,
        &pub1.manifest,
        &stages_docs,
        entries_docs,
        &codec_a,
    )?;
    assert_eq!(m2.generation, 2);

    let rec_mp4 = immutable_pack::prepare_scoped(
        h(b"id:mp4"),
        native_source_identity(&mp4_ticket_a, shared_worker_ref)?,
        1,
        1,
        binding_id.clone(),
        dir_videos.clone(),
        Placement {
            parent_id: dir_videos.clone(),
            temperature: 1,
        },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &thumb_mp4,
        &codec_a,
    )?;
    let (stages_vid, entries_vid) =
        builder.build(Domain::Preview, &[rec_mp4], GroupMode::Directory, &codec_a)?;
    let m3 = immutable_pack::append_generation(
        &store_a,
        &m2,
        &stages_vid,
        entries_vid,
        &codec_a,
    )?;
    assert_eq!(m3.generation, 3);

    // 6) Verify ciphertext-only guarantee on remote HTTP server (no plaintext PNG magic or original text).
    {
        let packs = state.packs.lock().unwrap();
        assert_eq!(packs.len(), 3);
        for (pid, bytes) in packs.iter() {
            assert!(
                !bytes.windows(8).any(|w| w == b"\x89PNG\r\n\x1a\n"),
                "pack {pid} leaked plaintext PNG header"
            );
            assert!(
                !bytes.windows(9).any(|w| w == b"CloudSync"),
                "pack {pid} leaked plaintext content"
            );
        }
        let manifests = state.manifests.lock().unwrap();
        for (gen, bytes) in manifests.iter() {
            assert!(
                !bytes.windows(8).any(|w| w == b"\x89PNG\r\n\x1a\n"),
                "manifest gen {gen} leaked PNG header"
            );
            assert!(
                !bytes.windows(10).any(|w| w == b"report.docx"),
                "manifest gen {gen} leaked filename"
            );
        }
    }

    // 7) Device B (cold, dehydrated, separate profile/root, ZERO local DB, ZERO original bytes)
    // reads all 4 types via exact HTTP 206 Range requests.
    let mut idx_b = DeviceIndex {
        items: BTreeMap::new(),
        shared_native_ref: Some(shared_worker_ref),
        local_native_ref: None, // Cold read needs only shared authority, never local install!
    };
    idx_b.items.insert(
        "Documents/photo.png".into(),
        make_item(&profile_b, "Documents/photo.png", &dir_docs, b"id:png", &png_orig, "v1"),
    );
    idx_b.items.insert(
        "Documents/spec.pdf".into(),
        make_item(&profile_b, "Documents/spec.pdf", &dir_docs, b"id:pdf", &pdf_orig, "v1"),
    );
    idx_b.items.insert(
        "Documents/report.docx".into(),
        make_item(&profile_b, "Documents/report.docx", &dir_docs, b"id:docx", &docx_orig, "v1"),
    );
    idx_b.items.insert(
        "Videos/clip.mp4".into(),
        make_item(&profile_b, "Videos/clip.mp4", &dir_videos, b"id:mp4", &mp4_orig, "v1"),
    );

    let before_ranges = state.pack_range_requests.load(Ordering::SeqCst);
    let before_bytes = state.pack_range_bytes_served.load(Ordering::SeqCst);

    let expectations: [(&str, &[u8]); 4] = [
        ("Documents/photo.png", &expected_png_thumb),
        ("Documents/spec.pdf", &thumb_pdf),
        ("Documents/report.docx", &thumb_docx),
        ("Videos/clip.mp4", &thumb_mp4),
    ];
    for (path, expected_bytes) in expectations {
        let ticket_b = preview_pack::capture(&idx_b, &profile_b, path)?;
        let prev = preview_pack::read_preview(&store_b, &idx_b, &ticket_b, 3, &codec_b)?;
        assert_eq!(prev.source, Source::Cloud);
        assert_eq!(prev.mime, "image/png");
        assert_eq!(prev.bytes, expected_bytes, "Device B mismatch on {path}");
    }

    let cold_ranges = state.pack_range_requests.load(Ordering::SeqCst) - before_ranges;
    let cold_bytes = state.pack_range_bytes_served.load(Ordering::SeqCst) - before_bytes;
    assert_eq!(cold_ranges, 4, "4 items should issue exactly 4 pack range reads");
    assert_eq!(
        state.pack_full_requests.load(Ordering::SeqCst),
        0,
        "must never issue full-pack GET"
    );
    assert_eq!(
        state.original_fetch_attempts.load(Ordering::SeqCst),
        0,
        "must never hydrate original file"
    );

    // 8) Negative case: wrong key on Device B fails closed.
    let docx_ticket_b = preview_pack::capture(&idx_b, &profile_b, "Documents/report.docx")?;
    assert!(preview_pack::read_preview(&store_b, &idx_b, &docx_ticket_b, 3, &wrong_codec_b).is_err());

    // 9) Negative case: missing shared native worker authority for DOCX/PDF/MP4 fails closed before range read.
    let mut idx_b_no_worker = DeviceIndex {
        items: idx_b.items.clone(),
        shared_native_ref: None,
        local_native_ref: None,
    };
    let ranges_before_denied = state.pack_range_requests.load(Ordering::SeqCst);
    assert!(preview_pack::read_preview(&store_b, &idx_b_no_worker, &docx_ticket_b, 3, &codec_b).is_err());
    assert_eq!(
        state.pack_range_requests.load(Ordering::SeqCst),
        ranges_before_denied,
        "denied native worker must not issue any range read"
    );
    idx_b_no_worker.shared_native_ref = Some(shared_worker_ref);

    // 10) Negative case: corrupt pack byte -> target slice rejected, sibling slice in same pack unaffected (exact range isolation), then restored.
    let docx_entry = m3
        .entries
        .get(&format!("preview:{}", h(b"id:docx")))
        .unwrap()
        .clone();
    let docx_corrupt_pos = (docx_entry.offset as usize) + 10;
    {
        let mut packs = state.packs.lock().unwrap();
        let buf = packs.get_mut(&docx_entry.pack_id).unwrap();
        buf[docx_corrupt_pos] ^= 0xFF;
    }
    assert!(
        preview_pack::read_preview(&store_b, &idx_b, &docx_ticket_b, 3, &codec_b).is_err(),
        "corrupted pack slice must fail authentication"
    );
    let pdf_ticket_b_check = preview_pack::capture(&idx_b, &profile_b, "Documents/spec.pdf")?;
    assert_eq!(
        preview_pack::read_preview(&store_b, &idx_b, &pdf_ticket_b_check, 3, &codec_b)?.bytes,
        thumb_pdf,
        "sibling record in same pack must still succeed via exact HTTP 206 range isolation"
    );
    {
        let mut packs = state.packs.lock().unwrap();
        let buf = packs.get_mut(&docx_entry.pack_id).unwrap();
        buf[docx_corrupt_pos] ^= 0xFF;
    }

    // 11) Negative case: tampered manifest -> rejected, then restored.
    {
        let mut ms = state.manifests.lock().unwrap();
        let buf = ms.get_mut(&3).unwrap();
        buf[20] ^= 0xAA;
    }
    assert!(
        preview_pack::read_preview(&store_b, &idx_b, &docx_ticket_b, 3, &codec_b).is_err(),
        "tampered manifest must fail authentication"
    );
    {
        let mut ms = state.manifests.lock().unwrap();
        let buf = ms.get_mut(&3).unwrap();
        buf[20] ^= 0xAA;
    }

    // 12) Content update on Device A (report.docx v1 -> v2): old v1 rejected against gen 4, new v2 served.
    let mut docx_orig_v2 = docx_orig.clone();
    docx_orig_v2.extend_from_slice(b"v2-update");
    idx_a.items.insert(
        "Documents/report.docx".into(),
        make_item(&profile_a, "Documents/report.docx", &dir_docs, b"id:docx", &docx_orig_v2, "v2"),
    );
    let docx_ticket_a_v2 = preview_pack::capture(&idx_a, &profile_a, "Documents/report.docx")?;
    let rec_docx_v2 = immutable_pack::prepare_scoped(
        h(b"id:docx"),
        native_source_identity(&docx_ticket_a_v2, shared_worker_ref)?,
        2,
        1,
        binding_id.clone(),
        dir_docs.clone(),
        Placement {
            parent_id: dir_docs.clone(),
            temperature: 1,
        },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &thumb_docx_v2,
        &codec_a,
    )?;
    let (stages_v2, entries_v2) =
        builder.build(Domain::Preview, &[rec_docx_v2], GroupMode::Directory, &codec_a)?;
    let m4 = immutable_pack::append_generation(&store_a, &m3, &stages_v2, entries_v2, &codec_a)?;
    assert_eq!(m4.generation, 4);

    // Device B still holding stale v1 ticket must be rejected on gen 4.
    assert!(
        preview_pack::read_preview(&store_b, &idx_b, &docx_ticket_b, 4, &codec_b).is_err(),
        "stale v1 ticket must be rejected against v2 manifest"
    );
    // Device B refreshes to v2 metadata -> gets updated v2 thumbnail!
    idx_b.items.insert(
        "Documents/report.docx".into(),
        make_item(&profile_b, "Documents/report.docx", &dir_docs, b"id:docx", &docx_orig_v2, "v2"),
    );
    let docx_ticket_b_v2 = preview_pack::capture(&idx_b, &profile_b, "Documents/report.docx")?;
    let prev_v2 = preview_pack::read_preview(&store_b, &idx_b, &docx_ticket_b_v2, 4, &codec_b)?;
    assert_eq!(prev_v2.bytes, thumb_docx_v2);

    // 13) Same-extension rename in same directory: lookup succeeds without re-rendering or hydrating original.
    idx_b.items.remove("Documents/report.docx");
    idx_b.items.insert(
        "Documents/report-renamed.docx".into(),
        make_item(
            &profile_b,
            "Documents/report-renamed.docx",
            &dir_docs,
            b"id:docx",
            &docx_orig_v2,
            "v2",
        ),
    );
    let renamed_ticket_b = preview_pack::capture(&idx_b, &profile_b, "Documents/report-renamed.docx")?;
    let prev_renamed = preview_pack::read_preview(&store_b, &idx_b, &renamed_ticket_b, 4, &codec_b)?;
    assert_eq!(prev_renamed.bytes, thumb_docx_v2);

    // 14a) Directory parent relocation (Videos folder moved under Archive parent: directory_id unchanged,
    // parent_id updated) via copy_committed_live_record + relocate_generation (ciphertext preserved without re-encrypt).
    let mut relocated_mp4_item = make_item(&profile_b, "Archive/Videos/clip.mp4", &dir_videos, b"id:mp4", &mp4_orig, "v1");
    relocated_mp4_item.parent_id = dir_archive.clone();
    idx_b.items.remove("Videos/clip.mp4");
    idx_b.items.insert("Archive/Videos/clip.mp4".into(), relocated_mp4_item);
    let reloc_ticket_b = preview_pack::capture(&idx_b, &profile_b, "Archive/Videos/clip.mp4")?;
    assert!(
        preview_pack::read_preview(&store_b, &idx_b, &reloc_ticket_b, 4, &codec_b).is_err(),
        "relocated parent must not match old parent placement before relocate_generation"
    );
    let copied_mp4 = immutable_pack::copy_committed_live_record(
        &store_a,
        &binding_id,
        4,
        &h(b"id:mp4"),
        Domain::Preview,
        &codec_a,
    )?
    .with_placement(Placement {
        parent_id: dir_archive.clone(),
        temperature: 1,
    })?;
    let (stages_reloc, entries_reloc) =
        builder.build(Domain::Preview, &[copied_mp4], GroupMode::Directory, &codec_a)?;
    let m5 = immutable_pack::relocate_generation(
        &store_a,
        &m4,
        &stages_reloc,
        entries_reloc,
        &codec_a,
    )?;
    assert_eq!(m5.generation, 5);
    assert_eq!(
        preview_pack::read_preview(&store_b, &idx_b, &reloc_ticket_b, 5, &codec_b)?.bytes,
        thumb_mp4
    );

    // 14b) Cross-directory file move (Archive/Videos/clip.mp4 -> Archive/clip.mp4, directory_id changes to dir_archive).
    idx_b.items.remove("Archive/Videos/clip.mp4");
    idx_b.items.insert(
        "Archive/clip.mp4".into(),
        make_item(&profile_b, "Archive/clip.mp4", &dir_archive, b"id:mp4", &mp4_orig, "v1"),
    );
    let moved_ticket_b = preview_pack::capture(&idx_b, &profile_b, "Archive/clip.mp4")?;
    assert!(
        preview_pack::read_preview(&store_b, &idx_b, &moved_ticket_b, 5, &codec_b).is_err(),
        "cross-directory moved file must not match old directory_id before update"
    );
    let rec_mp4_moved = immutable_pack::prepare_scoped(
        h(b"id:mp4"),
        native_source_identity(&moved_ticket_b, shared_worker_ref)?,
        2,
        1,
        binding_id.clone(),
        dir_archive.clone(),
        Placement {
            parent_id: dir_archive.clone(),
            temperature: 1,
        },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &thumb_mp4,
        &codec_a,
    )?;
    let (stages_moved, entries_moved) =
        builder.build(Domain::Preview, &[rec_mp4_moved], GroupMode::Directory, &codec_a)?;
    let m6 = immutable_pack::append_generation(
        &store_a,
        &m5,
        &stages_moved,
        entries_moved,
        &codec_a,
    )?;
    assert_eq!(m6.generation, 6);
    let prev_moved = preview_pack::read_preview(&store_b, &idx_b, &moved_ticket_b, 6, &codec_b)?;
    assert_eq!(prev_moved.bytes, thumb_mp4);

    // 15) Deletion tombstone + no revival + GC prune plan (dead packs identified, live siblings preserved).
    let m7 = immutable_pack::delete_entry(&store_a, &m6, &h(b"id:pdf"), Domain::Preview, 1, &codec_a)?;
    assert_eq!(m7.generation, 7);
    assert!(m7.tombstones.contains_key(&format!("preview:{}", h(b"id:pdf"))));

    let pdf_ticket_b = preview_pack::capture(&idx_b, &profile_b, "Documents/spec.pdf")?;
    assert!(
        preview_pack::read_preview(&store_b, &idx_b, &pdf_ticket_b, 7, &codec_b).is_err(),
        "deleted item must not be readable"
    );
    // Live siblings remain readable on gen 7.
    let png_ticket_b = preview_pack::capture(&idx_b, &profile_b, "Documents/photo.png")?;
    assert_eq!(
        preview_pack::read_preview(&store_b, &idx_b, &png_ticket_b, 7, &codec_b)?.bytes,
        expected_png_thumb
    );

    // GC plan with only latest manifest (m7) pinned:
    // - Superseded Documents/ PDF+DOCX pack (PDF deleted, DOCX updated to v2) is whole-dead.
    // - Superseded Videos/ packs (gen 3 and gen 5) are whole-dead!
    let mut all_packs = BTreeMap::new();
    for m in [&pub1.manifest, &m2, &m3, &m4, &m5, &m6, &m7] {
        for (id, info) in &m.packs {
            all_packs.insert(id.clone(), info.clone());
        }
    }
    let prune = immutable_pack::global_prune_plan(
        &all_packs,
        std::slice::from_ref(&m7),
        true,
        30,
        8 * 1024 * 1024,
        8 * 1024 * 1024,
    )?;
    assert!(
        prune.whole_dead.len() >= 3,
        "expected >=3 whole-dead packs, got {:?}",
        prune.whole_dead
    );
    // Live packs referenced by m7 must NEVER appear in whole_dead.
    for entry in m7.entries.values() {
        assert!(
            !prune.whole_dead.contains(&entry.pack_id),
            "live pack {} must not be scheduled for deletion",
            entry.pack_id
        );
    }

    let _ = shutdown_tx.send(());
    println!(
        "TASK_D_CROSS_DEVICE_PASS types=4 cold_ranges={} cold_range_bytes={} full_pack_reads=0 original_reads=0 wrong_key=1 missing_worker=1 corrupt_pack=1 corrupt_manifest=1 update_stale_rejected=1 rename_hit=1 dir_relocated=1 cross_dir_moved=1 tombstone_gc_dead_packs={}",
        cold_ranges,
        cold_bytes,
        prune.whole_dead.len()
    );
    Ok(())
}
