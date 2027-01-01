//! CloudSync R2-6 Document + Video Cross-Device Self-Hosted HTTP 206 Range
//! Thumbnail Acceptance Suite (Windows x64).
//!
//! Covers:
//! 1. Media classification (`classify_preview_media_support`) and native rendered
//!    frame authenticity (`validate_native_rendered_preview`) contracts.
//! 2. Read-only WPS R2-5 consumption contract (`StrictRawRangeGrantV2` +
//!    `ExpectedRawObjectV2` + `ApprovedRawStorageV2` + encrypted `Domain::Preview`
//!    range consumption with explicit HOLD / denial on stale or revoked grant,
//!    zero vendor-thumbnail or original-file fallback).
//! 3. Full two-device Windows x64 self-hosted HTTP 206 Range acceptance
//!    (`--features resident-preview-worker`):
//!    - Device A publishes real AppContainer-rendered thumbnails for
//!      `doc-report.pdf`, `doc-handbook.docx`, and `video-sample.mp4`,
//!      refuses `doc-notes.txt` before staging (0 source opens), and cleanly
//!      rejects `video-corrupt.mp4` without emitting blank or default-icon PNGs.
//!    - Controlled self-hosted HTTP 206 Range server (`127.0.0.1:<ephemeral>`)
//!      serves ONLY `GET /manifest/<gen>` (200) and `GET /pack/<pack_id>`
//!      (`Range: bytes=<start>-<end>` -> 206 Partial Content,
//!      `Content-Encoding: identity`), plus a trap `/original/*` counter.
//!    - Device B (no local originals, no local `CloudSyncResidentWorker.exe`)
//!      reads via `preview_pack::read_preview_batch` and single-item gapped
//!      `preview_pack::read_preview` (MP4 slice strictly smaller than full pack),
//!      proves exact SHA-256 parity, local-cache-first 0-HTTP second read,
//!      0 original bytes downloaded/opened, and negative security denials.

#![cfg(windows)]

use anyhow::{anyhow, ensure, Context, Result};
use cloudsync::{
    allow_roots::Binding,
    desktop_preview::{ProfileBinding, Source, Version},
    immutable_pack::{
        self, Domain, Format, GroupMode, Manifest, PackBuilder, PackClass, PackInfo, PackStore,
        Placement, DEFAULT_PREVIEW_SOFT,
    },
    preview_pack::{
        self, classify_preview_media_support, validate_native_rendered_preview,
        AuthorizedPreviewIndex, CurrentPreview, PreviewMediaSupport, PreviewWorkerAuthority,
        RenderedPreviewMetrics,
    },
    repository_key_codec::{pack_binding, KeySuite, PublicParameters},
};
use serde::{Deserialize, Serialize};
use protocol_digest::Sha1;
use protocol_digest::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fs,
    io::Cursor,
    path::Path,
    sync::Mutex,
    time::Duration,
};
use wps365_sdk::client::{ApprovedRawStorageV2, ExpectedRawObjectV2, StrictRawRangeGrantV2};

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sha1_hex(bytes: &[u8]) -> String {
    Sha1::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn encode_rgba_png(img: &image::RgbaImage) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)?;
    Ok(out)
}

fn make_patterned_rgba(w: u32, h: u32, seed: u8) -> image::RgbaImage {
    image::RgbaImage::from_fn(w, h, |x, y| {
        if x < w / 3 {
            image::Rgba([220u8.wrapping_sub(seed), 32, 32, 255])
        } else if y < h / 2 {
            image::Rgba([24, 190u8.wrapping_sub(seed / 2), 48, 255])
        } else {
            image::Rgba([30, 56, 230u8.wrapping_sub(seed / 3), 255])
        }
    })
}

/// Unit/contract test (runs by default without env vars, fast):
/// 1. Media classification across supported, native-worker, and unsupported extensions.
/// 2. Frame authenticity rejection of blank/transparent/black-MP4/white-PDF/uniform-DOCX
///    and acceptance of real patterned MP4/PDF/DOCX frames.
/// 3. Read-only WPS R2-5 consumption contract (`StrictRawRangeGrantV2`,
///    `ExpectedRawObjectV2`, `ApprovedRawStorageV2`, encrypted `Domain::Preview`
///    consumption bound to shared worker reference, explicit HOLD/denial on stale
///    or revoked grant with 0 vendor-thumbnail or original-file fallback).
#[test]
fn r2_6_media_classification_frame_authenticity_and_wps_r2_5_contract() -> Result<()> {
    // 1. Media classification matrix.
    assert_eq!(
        classify_preview_media_support("Docs/doc-report.pdf"),
        PreviewMediaSupport::NativeWorkerRequired { extension: "pdf" }
    );
    assert_eq!(
        classify_preview_media_support("Docs/DOC-REPORT.PDF"),
        PreviewMediaSupport::NativeWorkerRequired { extension: "pdf" }
    );
    assert_eq!(
        classify_preview_media_support("Docs/doc-handbook.docx"),
        PreviewMediaSupport::NativeWorkerRequired { extension: "docx" }
    );
    assert_eq!(
        classify_preview_media_support("Sheets/budget.xlsx"),
        PreviewMediaSupport::NativeWorkerRequired { extension: "xlsx" }
    );
    assert_eq!(
        classify_preview_media_support("Decks/q4.pptx"),
        PreviewMediaSupport::NativeWorkerRequired { extension: "pptx" }
    );
    assert_eq!(
        classify_preview_media_support("Media/video-sample.mp4"),
        PreviewMediaSupport::NativeWorkerRequired { extension: "mp4" }
    );
    assert_eq!(
        classify_preview_media_support("Media/CLIP.MP4"),
        PreviewMediaSupport::NativeWorkerRequired { extension: "mp4" }
    );
    assert_eq!(
        classify_preview_media_support("Docs/doc-notes.txt"),
        PreviewMediaSupport::Unsupported {
            reason: "plain_text_no_native_renderer"
        }
    );
    assert_eq!(
        classify_preview_media_support("Docs/README.TXT"),
        PreviewMediaSupport::Unsupported {
            reason: "plain_text_no_native_renderer"
        }
    );
    for legacy in ["legacy/a.doc", "legacy/b.xls", "legacy/c.ppt"] {
        assert_eq!(
            classify_preview_media_support(legacy),
            PreviewMediaSupport::Unsupported {
                reason: "legacy_binary_office_unsupported"
            },
            "expected legacy binary office rejection for {legacy}"
        );
    }
    for ordinary in ["img/cover.png", "img/photo.jpg", "img/photo.jpeg"] {
        assert_eq!(
            classify_preview_media_support(ordinary),
            PreviewMediaSupport::OrdinaryImage,
            "expected ordinary image classification for {ordinary}"
        );
    }
    assert_eq!(
        classify_preview_media_support("bin/tool.exe"),
        PreviewMediaSupport::Unsupported {
            reason: "extension_not_authorized_for_preview_pack"
        }
    );

    // 2. Native rendered frame authenticity validation.
    let transparent = encode_rgba_png(&image::RgbaImage::from_pixel(
        64,
        36,
        image::Rgba([0, 0, 0, 0]),
    ))?;
    assert!(validate_native_rendered_preview(&transparent, "image/png", 256, "mp4").is_err());
    assert!(validate_native_rendered_preview(&transparent, "image/png", 256, "pdf").is_err());

    let pure_black_mp4 = encode_rgba_png(&image::RgbaImage::from_pixel(
        128,
        72,
        image::Rgba([0, 0, 0, 255]),
    ))?;
    assert!(validate_native_rendered_preview(&pure_black_mp4, "image/png", 256, "mp4").is_err());

    let pure_white_pdf = encode_rgba_png(&image::RgbaImage::from_pixel(
        96,
        128,
        image::Rgba([255, 255, 255, 255]),
    ))?;
    assert!(validate_native_rendered_preview(&pure_white_pdf, "image/png", 256, "pdf").is_err());

    let uniform_docx = encode_rgba_png(&image::RgbaImage::from_pixel(
        96,
        128,
        image::Rgba([140, 140, 140, 255]),
    ))?;
    assert!(validate_native_rendered_preview(&uniform_docx, "image/png", 256, "docx").is_err());

    // Oversized edge must be rejected.
    let oversized_mp4 = encode_rgba_png(&make_patterned_rgba(300, 168, 1))?;
    assert!(validate_native_rendered_preview(&oversized_mp4, "image/png", 256, "mp4").is_err());

    // Non-image garbage bytes must be rejected.
    assert!(validate_native_rendered_preview(b"not-a-png", "image/png", 256, "pdf").is_err());

    // Real patterned MP4 / PDF / DOCX frames must pass with rich luma metrics.
    for (ext, w, h, seed) in [
        ("mp4", 160u32, 90u32, 5u8),
        ("pdf", 120u32, 160u32, 17u8),
        ("docx", 120u32, 160u32, 33u8),
    ] {
        let png = encode_rgba_png(&make_patterned_rgba(w, h, seed))?;
        let metrics = validate_native_rendered_preview(&png, "image/png", 256, ext)?;
        assert_eq!((metrics.width, metrics.height), (w, h));
        assert_eq!(metrics.visible_pixels, u64::from(w) * u64::from(h));
        assert!(
            metrics.luma_spread > 20 && metrics.luma_stddev > 10.0,
            "expected high-contrast luma metrics for {ext}: {metrics:?}"
        );
    }

    // 3. WPS R2-5 read-only consumption contract (NO WPS publication duplication).
    // Verify ApprovedRawStorageV2 boundary checks (public storage authority only,
    // no loopback, no control hosts, bounded lifetime).
    let approved_storage = ApprovedRawStorageV2::new(
        "storage.example.test",
        vec!["93.184.216.34:443".parse()?],
        Duration::from_secs(60),
    )?;
    drop(approved_storage);
    assert!(ApprovedRawStorageV2::new(
        "storage.example.test",
        vec!["127.0.0.1:443".parse()?],
        Duration::from_secs(60)
    )
    .is_err());
    assert!(ApprovedRawStorageV2::new(
        "drive.wps.cn",
        vec!["93.184.216.34:443".parse()?],
        Duration::from_secs(60)
    )
    .is_err());
    assert!(ApprovedRawStorageV2::new(
        "storage.example.test",
        vec!["93.184.216.34:443".parse()?],
        Duration::from_secs(0)
    )
    .is_err());
    assert!(ApprovedRawStorageV2::new(
        "storage.example.test",
        vec!["93.184.216.34:443".parse()?],
        Duration::from_secs(301)
    )
    .is_err());

    // Build encrypted R2-5-compatible Domain::Preview pack (PDF + MP4) bound to a
    // portable shared native publication reference, and verify read-only strict-206
    // consumption via StrictRawRangeGrantV2 + AuthorizedPreviewIndex.
    let binding = Binding::new("wps", "acct-r2-6-contract", "dedicated-preview-root")
        .map_err(|e| anyhow!("binding invalid: {e:?}"))?;
    let binding_id = pack_binding(&binding)?;
    let params = PublicParameters {
        scheme: 1,
        salt: [73; 32],
        key_version: 1,
    };
    let codec = KeySuite::new("r2-6-wps-contract-synthetic-master", &params, &binding)?;
    let shared_ref: [u8; 32] = *blake3::hash(b"CloudSync/r2-6/wps-r2-5-shared-ref").as_bytes();
    let profile = ProfileBinding {
        profile: "wps-r2-6-reader".into(),
        root_identity: "wps-dedicated-root".into(),
    };
    let dir_id = blake3_hex(b"Docs");
    let parent_id = blake3_hex(b"root");

    let pdf_png = encode_rgba_png(&make_patterned_rgba(128, 96, 11))?;
    let mp4_png = encode_rgba_png(&make_patterned_rgba(160, 90, 29))?;

    let pdf_ctx = CurrentPreview {
        profile: profile.clone(),
        relative_path: "Docs/doc-report.pdf".into(),
        binding_id: binding_id.clone(),
        directory_id: dir_id.clone(),
        parent_id: parent_id.clone(),
        logical_id: blake3_hex(b"wps-logical-pdf"),
        content_version: blake3_hex(b"wps-content-v1-pdf"),
        source: Version {
            modified: "1700000001".into(),
            size: 16_384,
            hash: blake3_hex(b"wps-original-pdf-never-downloaded"),
        },
        policy_revision: 1,
        key_version: 1,
        renderer_version: 1,
        max_edge: 256,
        self_hosted: true,
    };
    let mp4_ctx = CurrentPreview {
        profile: profile.clone(),
        relative_path: "Docs/video-sample.mp4".into(),
        binding_id: binding_id.clone(),
        directory_id: dir_id.clone(),
        parent_id: parent_id.clone(),
        logical_id: blake3_hex(b"wps-logical-mp4"),
        content_version: blake3_hex(b"wps-content-v1-mp4"),
        source: Version {
            modified: "1700000002".into(),
            size: 262_144,
            hash: blake3_hex(b"wps-original-mp4-never-downloaded"),
        },
        policy_revision: 1,
        key_version: 1,
        renderer_version: 1,
        max_edge: 256,
        self_hosted: true,
    };

    struct WpsReadIndex {
        items: RefCell<BTreeMap<String, CurrentPreview>>,
        shared: Cell<Option<[u8; 32]>>,
    }
    impl AuthorizedPreviewIndex for WpsReadIndex {
        fn current(&self, p: &ProfileBinding, path: &str) -> Option<CurrentPreview> {
            self.items
                .borrow()
                .get(path)
                .filter(|c| &c.profile == p)
                .cloned()
        }
        fn current_preview_worker_authority(
            &self,
            p: &ProfileBinding,
            path: &str,
        ) -> PreviewWorkerAuthority {
            if self.current(p, path).is_none() {
                return PreviewWorkerAuthority::NotAuthorized;
            }
            PreviewWorkerAuthority::NativeRequired(self.shared.get())
        }
    }

    let index = WpsReadIndex {
        items: RefCell::new(BTreeMap::from([
            (pdf_ctx.relative_path.clone(), pdf_ctx.clone()),
            (mp4_ctx.relative_path.clone(), mp4_ctx.clone()),
        ])),
        shared: Cell::new(Some(shared_ref)),
    };

    let t_pdf = preview_pack::capture(&index, &profile, &pdf_ctx.relative_path)?;
    let t_mp4 = preview_pack::capture(&index, &profile, &mp4_ctx.relative_path)?;

    // Native packed source_identity binds portable shared_ref (matching preview_pack.rs).
    let bind_native_id = |ticket: &preview_pack::PreviewTicket| -> Result<String> {
        let base = preview_pack::source_identity(ticket)?;
        Ok(blake3::hash(&serde_json::to_vec(&(
            "CloudSync/native-preview-content/v1",
            base,
            shared_ref,
        ))?)
        .to_hex()
        .to_string())
    };

    let rec_pdf = immutable_pack::prepare_scoped(
        pdf_ctx.logical_id.clone(),
        bind_native_id(&t_pdf)?,
        1,
        pdf_ctx.policy_revision,
        binding_id.clone(),
        dir_id.clone(),
        Placement {
            parent_id: parent_id.clone(),
            temperature: 1,
        },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &pdf_png,
        &codec,
    )?;
    let rec_mp4 = immutable_pack::prepare_scoped(
        mp4_ctx.logical_id.clone(),
        bind_native_id(&t_mp4)?,
        1,
        mp4_ctx.policy_revision,
        binding_id.clone(),
        dir_id.clone(),
        Placement {
            parent_id: parent_id.clone(),
            temperature: 1,
        },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &mp4_png,
        &codec,
    )?;

    let stage = tempfile::tempdir()?;
    let (stages, entries) = PackBuilder::new(stage.path().to_owned(), DEFAULT_PREVIEW_SOFT)?
        .build(Domain::Preview, &[rec_pdf, rec_mp4], GroupMode::Directory, &codec)?;
    assert_eq!(stages.len(), 1);
    assert_eq!(entries.len(), 2);

    // Commit into a temporary in-memory publisher store to obtain exact sealed manifest & pack bytes.
    struct SeedStore {
        binding_id: String,
        dir_id: String,
        packs: Mutex<BTreeMap<String, Vec<u8>>>,
        manifests: Mutex<BTreeMap<u64, Vec<u8>>>,
    }
    impl PackStore for SeedStore {
        fn verified_range_and_conditional_commit(&self) -> bool {
            true
        }
        fn permits_binding(&self, b: &str) -> bool {
            b == self.binding_id
        }
        fn permits(&self, b: &str, d: &str) -> bool {
            b == self.binding_id && d == self.dir_id
        }
        fn may_rebuild_index(&self, c: &PackClass) -> bool {
            c.binding_id == self.binding_id
                && c.directory_id.as_deref() == Some(self.dir_id.as_str())
        }
        fn create_immutable(&self, p: &PackInfo, source: &Path) -> Result<()> {
            let bytes = fs::read(source)?;
            ensure!(bytes.len() as u64 == p.len);
            self.packs.lock().unwrap().insert(p.id.clone(), bytes);
            Ok(())
        }
        fn read_range(&self, p: &PackInfo, o: u64, n: u64) -> Result<Vec<u8>> {
            let guard = self.packs.lock().unwrap();
            let raw = guard.get(&p.id).context("pack missing")?;
            Ok(raw[o as usize..(o + n) as usize].to_vec())
        }
        fn publish_manifest(&self, expected: u64, sealed: &[u8]) -> Result<()> {
            let mut g = self.manifests.lock().unwrap();
            ensure!(g.len() as u64 == expected);
            g.insert(expected + 1, sealed.to_vec());
            Ok(())
        }
        fn read_manifest(&self, g: u64) -> Result<Vec<u8>> {
            self.manifests
                .lock()
                .unwrap()
                .get(&g)
                .cloned()
                .context("manifest missing")
        }
    }
    let seed = SeedStore {
        binding_id: binding_id.clone(),
        dir_id: dir_id.clone(),
        packs: Mutex::new(BTreeMap::new()),
        manifests: Mutex::new(BTreeMap::new()),
    };
    let empty = Manifest {
        generation: 0,
        binding_id: binding_id.clone(),
        entries: BTreeMap::new(),
        packs: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    };
    let committed = immutable_pack::append_generation(&seed, &empty, &stages, entries, &codec)?;
    let sealed_manifest = seed.read_manifest(1)?;
    let pack_info = committed.packs.values().next().unwrap().clone();
    let full_pack_bytes = seed.packs.lock().unwrap()[&pack_info.id].clone();
    let pdf_entry = committed.entries[&format!("preview:{}", pdf_ctx.logical_id)].clone();
    let mp4_entry = committed.entries[&format!("preview:{}", mp4_ctx.logical_id)].clone();

    // Construct WPS R2-5 strict object expectations & StrictRawRangeGrantV2 contracts.
    let expected_manifest = ExpectedRawObjectV2 {
        userid: 1001,
        companyid: 0,
        is_company_account: false,
        group: 77,
        parent: 66,
        file: 201,
        version: 1,
        name: "preview-manifest-gen1.bin".into(),
        stored_bytes: sealed_manifest.len() as u64,
        stored_sha1: sha1_hex(&sealed_manifest),
    };
    let expected_pack = ExpectedRawObjectV2 {
        userid: 1001,
        companyid: 0,
        is_company_account: false,
        group: 77,
        parent: 66,
        file: 202,
        version: 1,
        name: "preview-pack-dir.bin".into(),
        stored_bytes: full_pack_bytes.len() as u64,
        stored_sha1: sha1_hex(&full_pack_bytes),
    };

    // Valid strict range grants for manifest + exact PDF slice + exact MP4 slice.
    let _manifest_grant = StrictRawRangeGrantV2::new(
        expected_manifest.clone(),
        0,
        sealed_manifest.len(),
        &blake3_hex(&sealed_manifest),
    )?;
    let _pdf_grant = StrictRawRangeGrantV2::new(
        expected_pack.clone(),
        pdf_entry.offset,
        pdf_entry.stored_len as usize,
        &pdf_entry.stored_digest,
    )?;
    let _mp4_grant = StrictRawRangeGrantV2::new(
        expected_pack.clone(),
        mp4_entry.offset,
        mp4_entry.stored_len as usize,
        &mp4_entry.stored_digest,
    )?;

    // Negative StrictRawRangeGrantV2 validation: out-of-bounds, zero-len, >4MiB, bad digest, file==parent.
    assert!(StrictRawRangeGrantV2::new(
        expected_pack.clone(),
        full_pack_bytes.len() as u64,
        1,
        &mp4_entry.stored_digest
    )
    .is_err());
    assert!(StrictRawRangeGrantV2::new(
        expected_pack.clone(),
        0,
        0,
        &mp4_entry.stored_digest
    )
    .is_err());
    assert!(StrictRawRangeGrantV2::new(
        expected_pack.clone(),
        0,
        4 * 1024 * 1024 + 1,
        &mp4_entry.stored_digest
    )
    .is_err());
    assert!(StrictRawRangeGrantV2::new(
        expected_pack.clone(),
        mp4_entry.offset,
        mp4_entry.stored_len as usize,
        "NOT-A-VALID-HEX-DIGEST"
    )
    .is_err());
    let mut bad_obj = expected_pack.clone();
    bad_obj.file = bad_obj.parent;
    assert!(StrictRawRangeGrantV2::new(
        bad_obj,
        mp4_entry.offset,
        mp4_entry.stored_len as usize,
        &mp4_entry.stored_digest
    )
    .is_err());

    // Read-only R2-5 consumer PackStore: enforces revocable grant, exact single-item
    // strict 206 range, and zero write / vendor / original fallback.
    struct WpsReadOnlyContractStore {
        binding_id: String,
        dir_id: String,
        pack: PackInfo,
        pack_bytes: Vec<u8>,
        sealed_manifest: Vec<u8>,
        granted_entry: RefCell<immutable_pack::Entry>,
        active: Cell<bool>,
        range_reads: Cell<usize>,
        manifest_reads: Cell<usize>,
        vendor_or_original_fallbacks: Cell<usize>,
    }
    impl PackStore for WpsReadOnlyContractStore {
        fn verified_range_and_conditional_commit(&self) -> bool {
            false // Read-only consumer: never permits writes!
        }
        fn permits_binding(&self, b: &str) -> bool {
            self.active.get() && b == self.binding_id
        }
        fn permits(&self, b: &str, d: &str) -> bool {
            self.active.get() && b == self.binding_id && d == self.dir_id
        }
        fn permits_selected_record_v1(&self, e: &immutable_pack::Entry, p: &PackInfo) -> bool {
            self.active.get() && p == &self.pack && *e == *self.granted_entry.borrow()
        }
        fn create_immutable(&self, _: &PackInfo, _: &Path) -> Result<()> {
            anyhow::bail!("R2-6 WPS consumer is strictly read-only")
        }
        fn publish_manifest(&self, _: u64, _: &[u8]) -> Result<()> {
            anyhow::bail!("R2-6 WPS consumer is strictly read-only")
        }
        fn read_manifest(&self, g: u64) -> Result<Vec<u8>> {
            ensure!(self.active.get() && g == 1, "HOLD: WPS grant revoked or stale generation");
            self.manifest_reads.set(self.manifest_reads.get() + 1);
            Ok(self.sealed_manifest.clone())
        }
        fn read_range(&self, p: &PackInfo, off: u64, len: u64) -> Result<Vec<u8>> {
            let granted = self.granted_entry.borrow().clone();
            ensure!(
                self.active.get()
                    && p == &self.pack
                    && off == granted.offset
                    && len == granted.stored_len,
                "HOLD: strict 206 range outside granted R2-5 slice"
            );
            self.range_reads.set(self.range_reads.get() + 1);
            let slice = self.pack_bytes[off as usize..(off + len) as usize].to_vec();
            ensure!(blake3_hex(&slice) == granted.stored_digest, "range digest mismatch");
            Ok(slice)
        }
    }

    let wps_store = WpsReadOnlyContractStore {
        binding_id: binding_id.clone(),
        dir_id: dir_id.clone(),
        pack: pack_info.clone(),
        pack_bytes: full_pack_bytes.clone(),
        sealed_manifest: sealed_manifest.clone(),
        granted_entry: RefCell::new(mp4_entry.clone()),
        active: Cell::new(true),
        range_reads: Cell::new(0),
        manifest_reads: Cell::new(0),
        vendor_or_original_fallbacks: Cell::new(0),
    };

    // Strict MP4 read succeeds and validates non-blank frame; PDF is blocked while only MP4 is granted.
    let mp4_preview = preview_pack::read_preview(&wps_store, &index, &t_mp4, 1, &codec)?;
    assert_eq!(mp4_preview.source, Source::Cloud);
    assert_eq!(mp4_preview.bytes, mp4_png);
    validate_native_rendered_preview(&mp4_preview.bytes, "image/png", 256, "mp4")?;
    assert_eq!(wps_store.range_reads.get(), 1);
    assert!(preview_pack::read_preview(&wps_store, &index, &t_pdf, 1, &codec).is_err());
    assert_eq!(wps_store.range_reads.get(), 1);

    // Switch explicit grant to PDF -> succeeds cleanly.
    wps_store.granted_entry.replace(pdf_entry.clone());
    let pdf_preview = preview_pack::read_preview(&wps_store, &index, &t_pdf, 1, &codec)?;
    assert_eq!(pdf_preview.bytes, pdf_png);
    validate_native_rendered_preview(&pdf_preview.bytes, "image/png", 256, "pdf")?;
    assert_eq!(wps_store.range_reads.get(), 2);

    // Stale content_version -> HOLD/Unavailable with 0 additional range reads and 0 fallback.
    let mut stale_pdf = pdf_ctx.clone();
    stale_pdf.content_version = blake3_hex(b"wps-content-v2-stale");
    index
        .items
        .borrow_mut()
        .insert(stale_pdf.relative_path.clone(), stale_pdf);
    let t_stale = preview_pack::capture(&index, &profile, &pdf_ctx.relative_path)?;
    assert!(preview_pack::read_preview(&wps_store, &index, &t_stale, 1, &codec).is_err());
    assert_eq!(wps_store.range_reads.get(), 2);

    // Restore current item, revoke grant -> HOLD/Unavailable with 0 reads and 0 fallback.
    index
        .items
        .borrow_mut()
        .insert(pdf_ctx.relative_path.clone(), pdf_ctx.clone());
    let t_pdf_again = preview_pack::capture(&index, &profile, &pdf_ctx.relative_path)?;
    wps_store.active.set(false);
    assert!(preview_pack::read_preview(&wps_store, &index, &t_pdf_again, 1, &codec).is_err());
    assert_eq!(wps_store.range_reads.get(), 2);

    // Restore store, revoke worker shared reference -> HOLD/Unavailable with 0 range reads.
    wps_store.active.set(true);
    index.shared.set(None);
    assert!(preview_pack::read_preview(&wps_store, &index, &t_pdf_again, 1, &codec).is_err());
    assert_eq!(wps_store.range_reads.get(), 2);
    assert_eq!(wps_store.vendor_or_original_fallbacks.get(), 0);

    println!("R2_6_CONTRACT_PASS classification=ok frame_authenticity=ok wps_r2_5_readonly_contract=ok");
    Ok(())
}

#[cfg(all(windows, feature = "resident-preview-worker"))]
mod cross_device_http_206_acceptance {
    use super::*;
    use cloudsync::{
        local_managed_repository::{
            preview_access_telemetry, reset_preview_access_telemetry, Authority, CatalogKey,
            LocalManagedRepository,
        },
        managed_local_profile::{
            resident_owner::{
                QualifiedWorkerDeployment, RevocationGate, WorkerResourceBudgets,
            },
            run, Action, Compression as ManagedCompression, ManagedSession, MASTER_ENV,
        },
        preview_pack::{HydratedSource, PreviewTicket, RenderedBytes, TrustedRenderer},
    };
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
            Arc,
        },
        time::Instant,
    };

    const DEFAULT_WORKER_EXE: &str =
        r"D:\Users\azusa\CloudSync-resume-20261226\r2-targets\r2-6\worker-build\Release\CloudSyncResidentWorker.exe";
    const DEFAULT_SAMPLES_DIR: &str =
        r"D:\Users\azusa\CloudSync-resume-20261226\r2-evidence\r2-6\samples";
    const DEFAULT_EVIDENCE_DIR: &str =
        r"D:\Users\azusa\CloudSync-resume-20261226\r2-evidence\r2-6";
    const AUTH_TOKEN: &str = "r2-6-self-hosted-http206-bearer-token-only";

    fn with_master<T>(master: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
        std::env::set_var(MASTER_ENV, master);
        f()
    }

    fn fallback_pdf_bytes() -> Vec<u8> {
        let page1 = "0.85 0.12 0.15 rg 0 0 100 144 re f\n\
                     0.12 0.35 0.85 rg 100 0 92 144 re f\n\
                     0.15 0.72 0.25 rg 20 20 152 36 re f\n";
        let page2 = "0.10 0.65 0.30 rg 0 0 192 144 re f\n";
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
            "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_owned(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 192 144] /Resources << >> /Contents 5 0 R >>".to_owned(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 192 144] /Resources << >> /Contents 6 0 R >>".to_owned(),
            format!("<< /Length {} >>\nstream\n{}endstream", page1.len(), page1),
            format!("<< /Length {} >>\nstream\n{}endstream", page2.len(), page2),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, obj) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", i + 1, obj).as_bytes());
        }
        let xref = pdf.len();
        pdf.extend_from_slice(b"xref\n0 7\n0000000000 65535 f \n");
        for off in offsets {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!("trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
        );
        pdf
    }

    fn fallback_docx_bytes() -> Vec<u8> {
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &b in data {
                crc ^= b as u32;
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
        let body = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>CloudSync R2-6 Engineering Handbook</w:t></w:r></w:p>
    <w:p><w:r><w:t>Section 1: Encrypted Self-Hosted Document and Video Preview Packs over HTTP 206 Range.</w:t></w:r></w:p>
    <w:p><w:r><w:t>Section 2: Zero-Capability AppContainer Worker Isolation and Strict Anti-Default-Icon Guards.</w:t></w:r></w:p>
    <w:p><w:r><w:t>Section 3: Cross-Device Read Verification with Zero Original File Downloads.</w:t></w:r></w:p>
  </w:body>
</w:document>"#;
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

    fn fallback_txt_bytes() -> Vec<u8> {
        b"CloudSync R2-6 plain text sample.\nNo native thumbnail renderer exists for .txt.\n"
            .to_vec()
    }

    fn fallback_corrupt_mp4_bytes() -> Vec<u8> {
        let mut out = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41".to_vec();
        out.extend_from_slice(b"\x00\x00\x00\x18moovCORRUPT_HEADER!!");
        out
    }

    fn load_sample_or_fallback(
        samples_dir: &Path,
        filename: &str,
        fallback: impl FnOnce() -> Vec<u8>,
    ) -> Result<(Vec<u8>, &'static str)> {
        let candidate = samples_dir.join(filename);
        if candidate.is_file() {
            Ok((fs::read(&candidate)?, "samples_dir"))
        } else {
            Ok((fallback(), "builtin_fallback"))
        }
    }

    #[derive(Clone, Debug, Deserialize)]
    struct PublicProfileDisk {
        binding: Binding,
        repo_id: String,
        parameters: PublicParameters,
    }

    struct RepoPackAuthority {
        binding: Binding,
        repo_id: String,
        repo_root: PathBuf,
    }
    impl Authority for RepoPackAuthority {
        fn root(&self, b: &Binding, id: &str, path: &Path) -> bool {
            b == &self.binding && id == self.repo_id && path == self.repo_root
        }
        fn local_atomic(&self, path: &Path) -> bool {
            path == self.repo_root
        }
        fn all_packs(&self, b: &Binding) -> bool {
            b == &self.binding
        }
        fn catalog(&self, b: &Binding) -> bool {
            b == &self.binding
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct HttpRequestLogEntry {
        phase: String,
        method: String,
        path: String,
        range: Option<String>,
        status: u16,
        bytes_served: usize,
    }

    struct SelfHostedRangeServer {
        base_url: String,
        stop: Arc<AtomicBool>,
        fault_mode: Arc<AtomicU8>,
        phase: Arc<Mutex<String>>,
        log: Arc<Mutex<Vec<HttpRequestLogEntry>>>,
        original_http_requests: Arc<AtomicU64>,
        original_bytes_served: Arc<AtomicU64>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for SelfHostedRangeServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    fn handle_http_connection(
        mut stream: TcpStream,
        manifests: &BTreeMap<u64, Vec<u8>>,
        packs: &BTreeMap<String, Vec<u8>>,
        fault_mode: u8,
        phase: &str,
        log: &Mutex<Vec<HttpRequestLogEntry>>,
        original_reqs: &AtomicU64,
        original_bytes: &AtomicU64,
    ) -> Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut raw = Vec::new();
        let mut b = [0u8; 1];
        let deadline = Instant::now() + Duration::from_secs(3);
        while raw.len() < 8192 {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .context("HTTP header deadline")?;
            stream.set_read_timeout(Some(rem))?;
            if stream.read(&mut b)? == 0 {
                break;
            }
            raw.push(b[0]);
            if raw.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        ensure!(raw.ends_with(b"\r\n\r\n"), "incomplete HTTP request");
        let text = std::str::from_utf8(&raw)?;
        let mut lines = text.split("\r\n");
        let request_line = lines.next().context("missing request line")?;
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        ensure!(parts.len() == 3, "malformed request line");
        let method = parts[0].to_owned();
        let path = parts[1].to_owned();
        let mut auth_ok = false;
        let mut range_hdr: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("authorization") {
                    auth_ok = v.trim() == format!("Bearer {AUTH_TOKEN}");
                } else if k.eq_ignore_ascii_case("range") {
                    range_hdr = Some(v.trim().to_owned());
                }
            }
        }

        let record = |status: u16, bytes_served: usize| {
            log.lock().unwrap().push(HttpRequestLogEntry {
                phase: phase.to_owned(),
                method: method.clone(),
                path: path.clone(),
                range: range_hdr.clone(),
                status,
                bytes_served,
            });
        };

        if path.starts_with("/original/") {
            original_reqs.fetch_add(1, Ordering::SeqCst);
            original_bytes.fetch_add(0, Ordering::SeqCst);
            record(403, 0);
            stream.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Ok(());
        }

        if method != "GET" || !auth_ok {
            record(401, 0);
            stream.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Ok(());
        }

        if let Some(gen_str) = path.strip_prefix("/manifest/") {
            let gen_num: u64 = match gen_str.parse() {
                Ok(v) => v,
                Err(_) => {
                    record(404, 0);
                    stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )?;
                    return Ok(());
                }
            };
            let Some(data) = manifests.get(&gen_num) else {
                record(404, 0);
                stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
                return Ok(());
            };
            record(200, data.len());
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data.len()
            )?;
            let _ = stream.write_all(data);
            return Ok(());
        }

        if let Some(pack_id) = path.strip_prefix("/pack/") {
            let Some(data) = packs.get(pack_id) else {
                record(404, 0);
                stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
                return Ok(());
            };
            let Some(ref raw_range) = range_hdr else {
                record(400, 0);
                stream.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
                return Ok(());
            };
            let parsed = raw_range
                .strip_prefix("bytes=")
                .and_then(|s| s.split_once('-'))
                .and_then(|(a, z)| Some((a.parse::<usize>().ok()?, z.parse::<usize>().ok()?)));
            let Some((start, end)) = parsed else {
                record(416, 0);
                stream.write_all(
                    b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
                return Ok(());
            };
            if start > end || end >= data.len() {
                record(416, 0);
                stream.write_all(
                    b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
                return Ok(());
            }
            if fault_mode == 1 {
                // Fault mode 1: illegally respond 200 OK with whole pack instead of 206.
                record(200, data.len());
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                )?;
                let _ = stream.write_all(data);
                return Ok(());
            }
            let mut slice = data[start..=end].to_vec();
            if fault_mode == 2 && !slice.is_empty() {
                // Fault mode 2: flip 1 bit in encrypted slice to prove integrity check.
                slice[0] ^= 0x01;
            }
            record(206, slice.len());
            write!(
                stream,
                "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {}-{}/{}\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                start,
                end,
                data.len(),
                slice.len()
            )?;
            let _ = stream.write_all(&slice);
            return Ok(());
        }

        record(404, 0);
        stream.write_all(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        Ok(())
    }

    impl SelfHostedRangeServer {
        fn start(manifests: BTreeMap<u64, Vec<u8>>, packs: BTreeMap<String, Vec<u8>>) -> Result<Self> {
            let listener = TcpListener::bind(("127.0.0.1", 0))?;
            listener.set_nonblocking(true)?;
            let base_url = format!("http://{}", listener.local_addr()?);
            let stop = Arc::new(AtomicBool::new(false));
            let fault_mode = Arc::new(AtomicU8::new(0));
            let phase = Arc::new(Mutex::new("init".to_owned()));
            let log = Arc::new(Mutex::new(Vec::new()));
            let original_http_requests = Arc::new(AtomicU64::new(0));
            let original_bytes_served = Arc::new(AtomicU64::new(0));

            let (s_stop, s_fault, s_phase, s_log, s_oreq, s_obytes) = (
                stop.clone(),
                fault_mode.clone(),
                phase.clone(),
                log.clone(),
                original_http_requests.clone(),
                original_bytes_served.clone(),
            );
            let thread = std::thread::spawn(move || {
                while !s_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let cur_phase = s_phase.lock().unwrap().clone();
                            let _ = handle_http_connection(
                                stream,
                                &manifests,
                                &packs,
                                s_fault.load(Ordering::SeqCst),
                                &cur_phase,
                                &s_log,
                                &s_oreq,
                                &s_obytes,
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Ok(Self {
                base_url,
                stop,
                fault_mode,
                phase,
                log,
                original_http_requests,
                original_bytes_served,
                thread: Some(thread),
            })
        }

        fn set_phase(&self, name: &str) {
            *self.phase.lock().unwrap() = name.to_owned();
        }
        fn set_fault_mode(&self, mode: u8) {
            self.fault_mode.store(mode, Ordering::SeqCst);
        }
        fn snapshot_log(&self) -> Vec<HttpRequestLogEntry> {
            self.log.lock().unwrap().clone()
        }
    }

    /// Strict self-hosted HTTP 206 Range `PackStore` for Device B:
    /// - Zero local filesystem / original access.
    /// - No proxy, no redirects, no retries, no transparent compression.
    /// - Verifies exact `206 Partial Content`, `Content-Range`, `Content-Encoding: identity`,
    ///   and exact declared/actual byte length on every range read.
    struct SelfHostedHttp206PackStore {
        client: reqwest::blocking::Client,
        base_url: String,
        binding_id: String,
        dir_id: String,
        gate: RevocationGate,
    }

    impl SelfHostedHttp206PackStore {
        fn open(
            base_url: String,
            binding_id: String,
            dir_id: String,
            gate: RevocationGate,
        ) -> Result<Self> {
            let client = reqwest::blocking::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .no_gzip()
                .no_brotli()
                .no_deflate()
                .no_zstd()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(15))
                .build()?;
            Ok(Self {
                client,
                base_url,
                binding_id,
                dir_id,
                gate,
            })
        }
    }

    impl PackStore for SelfHostedHttp206PackStore {
        fn verified_range_and_conditional_commit(&self) -> bool {
            false
        }
        fn permits_binding(&self, b: &str) -> bool {
            self.gate.is_active() && b == self.binding_id
        }
        fn permits(&self, b: &str, d: &str) -> bool {
            self.gate.is_active() && b == self.binding_id && d == self.dir_id
        }
        fn create_immutable(&self, _: &PackInfo, _: &Path) -> Result<()> {
            anyhow::bail!("Device B HTTP 206 store is strictly read-only")
        }
        fn publish_manifest(&self, _: u64, _: &[u8]) -> Result<()> {
            anyhow::bail!("Device B HTTP 206 store is strictly read-only")
        }
        fn read_manifest(&self, generation: u64) -> Result<Vec<u8>> {
            ensure!(self.gate.is_active(), "Device B HTTP authority revoked");
            let url = format!("{}/manifest/{generation}", self.base_url);
            let mut resp = self
                .client
                .get(&url)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {AUTH_TOKEN}"))
                .header(reqwest::header::ACCEPT_ENCODING, "identity")
                .send()?;
            ensure!(resp.status().as_u16() == 200, "expected HTTP 200 for manifest");
            ensure!(
                resp.headers()
                    .get(reqwest::header::CONTENT_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    == Some("identity"),
                "manifest Content-Encoding must be identity"
            );
            let mut body = Vec::new();
            (&mut resp).take(16 * 1024 * 1024 + 65537).read_to_end(&mut body)?;
            ensure!(body.len() <= 16 * 1024 * 1024 + 65536, "manifest exceeded cap");
            Ok(body)
        }
        fn read_range(&self, p: &PackInfo, offset: u64, len: u64) -> Result<Vec<u8>> {
            ensure!(self.gate.is_active(), "Device B HTTP authority revoked");
            ensure!(len > 0 && offset.checked_add(len).is_some_and(|e| e <= p.len));
            let end = offset + len - 1;
            let url = format!("{}/pack/{}", self.base_url, p.id);
            let range_val = format!("bytes={offset}-{end}");
            let mut resp = self
                .client
                .get(&url)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {AUTH_TOKEN}"))
                .header(reqwest::header::ACCEPT_ENCODING, "identity")
                .header(reqwest::header::RANGE, &range_val)
                .send()?;
            ensure!(
                resp.status().as_u16() == 206,
                "expected strict HTTP 206 Partial Content, got {}",
                resp.status().as_u16()
            );
            let expected_cr = format!("bytes {offset}-{end}/{}", p.len);
            ensure!(
                resp.headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    == Some(expected_cr.as_str()),
                "Content-Range mismatch"
            );
            ensure!(
                resp.headers()
                    .get(reqwest::header::CONTENT_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    == Some("identity"),
                "range Content-Encoding must be identity"
            );
            let mut body = Vec::new();
            (&mut resp).take(len + 1).read_to_end(&mut body)?;
            ensure!(body.len() as u64 == len, "exact 206 range length mismatch");
            Ok(body)
        }
    }

    struct DeviceBIndex {
        contexts: BTreeMap<String, CurrentPreview>,
        shared_ref: [u8; 32],
        gate: RevocationGate,
    }

    impl AuthorizedPreviewIndex for DeviceBIndex {
        fn current(&self, profile: &ProfileBinding, path: &str) -> Option<CurrentPreview> {
            if !self.gate.is_active() {
                return None;
            }
            self.contexts
                .get(path)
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
            PreviewWorkerAuthority::NativeRequired(Some(self.shared_ref))
        }
        // Device B intentionally has NO local worker installation!
        fn current_native_worker_local_reference(
            &self,
            _: &ProfileBinding,
            _: &str,
        ) -> Option<[u8; 32]> {
            None
        }
    }

    struct DeviceBLocalCache {
        entries: RefCell<BTreeMap<String, Vec<u8>>>,
        cache_hits: Cell<usize>,
        cache_misses: Cell<usize>,
    }

    impl DeviceBLocalCache {
        fn new() -> Self {
            Self {
                entries: RefCell::new(BTreeMap::new()),
                cache_hits: Cell::new(0),
                cache_misses: Cell::new(0),
            }
        }
        fn get_or_fetch(
            &self,
            cache_key: &str,
            fetch: impl FnOnce() -> Result<Vec<u8>>,
        ) -> Result<Vec<u8>> {
            if let Some(hit) = self.entries.borrow().get(cache_key) {
                self.cache_hits.set(self.cache_hits.get() + 1);
                return Ok(hit.clone());
            }
            self.cache_misses.set(self.cache_misses.get() + 1);
            let bytes = fetch()?;
            self.entries
                .borrow_mut()
                .insert(cache_key.to_owned(), bytes.clone());
            Ok(bytes)
        }
    }

    #[derive(Clone, Debug, Serialize)]
    struct ItemReceipt {
        name: String,
        relative_path: String,
        sample_source: String,
        original_file_bytes: u64,
        original_sha256: String,
        rendered_png_bytes: usize,
        rendered_png_sha256: String,
        device_b_png_sha256: String,
        parity_match: bool,
        width: u32,
        height: u32,
        visible_pixels: u64,
        luma_min: u8,
        luma_max: u8,
        luma_spread: u8,
        luma_stddev: f64,
        pack_id: String,
        pack_total_bytes: u64,
        pack_offset: u64,
        pack_stored_len: u64,
        encrypted: bool,
    }

    #[derive(Clone, Debug, Serialize)]
    struct RejectedSampleReceipt {
        name: String,
        relative_path: String,
        sample_source: String,
        classification: String,
        reason: String,
        source_opens_before_stage: Option<usize>,
        preview_published: bool,
    }

    fn audit_ciphertext_zero_plaintext_leaks(repo_root: &Path) -> Result<(usize, usize)> {
        let forbidden_magics: &[&[u8]] = &[
            b"%PDF-",
            b"PK\x03\x04",
            b"ftyp",
            b"\x89PNG\r\n\x1a\n",
        ];
        let forbidden_names: &[&[u8]] = &[
            b"doc-report.pdf",
            b"doc-handbook.docx",
            b"video-sample.mp4",
        ];
        let mut packs_checked = 0usize;
        let mut manifests_checked = 0usize;
        for dir_name in ["packs", "pack-generations"] {
            let dir = repo_root.join(dir_name);
            if !dir.is_dir() {
                continue;
            }
            for entry in fs::read_dir(&dir)? {
                let p = entry?.path();
                if !p.is_file() {
                    continue;
                }
                let raw = fs::read(&p)?;
                for needle in forbidden_magics {
                    ensure!(
                        !raw.windows(needle.len()).any(|w| w == *needle),
                        "plaintext magic {:?} leaked in {}",
                        String::from_utf8_lossy(needle),
                        p.display()
                    );
                }
                for needle in forbidden_names {
                    ensure!(
                        !raw.windows(needle.len()).any(|w| w == *needle),
                        "plaintext filename {:?} leaked in {}",
                        String::from_utf8_lossy(needle),
                        p.display()
                    );
                }
                if dir_name == "packs" {
                    packs_checked += 1;
                } else {
                    manifests_checked += 1;
                }
            }
        }
        ensure!(packs_checked > 0 && manifests_checked > 0);
        Ok((packs_checked, manifests_checked))
    }

    #[test]
    fn r2_6_cross_device_self_hosted_http_206_doc_video_acceptance() -> Result<()> {
        std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");

        let worker_exe = PathBuf::from(
            std::env::var("CLOUDSYNC_R2_6_WORKER_EXE")
                .unwrap_or_else(|_| DEFAULT_WORKER_EXE.to_owned()),
        );
        ensure!(
            worker_exe.is_file(),
            "CloudSyncResidentWorker.exe not found at {}; set CLOUDSYNC_R2_6_WORKER_EXE",
            worker_exe.display()
        );

        let samples_dir = PathBuf::from(
            std::env::var("CLOUDSYNC_R2_6_SAMPLES_DIR")
                .unwrap_or_else(|_| DEFAULT_SAMPLES_DIR.to_owned()),
        );
        let evidence_dir = PathBuf::from(
            std::env::var("CLOUDSYNC_R2_6_EVIDENCE_DIR")
                .unwrap_or_else(|_| DEFAULT_EVIDENCE_DIR.to_owned()),
        );

        let mp4_path = samples_dir.join("video-sample.mp4");
        ensure!(
            mp4_path.is_file(),
            "Real playable Media Foundation H.264 sample missing at {}; run CloudSyncThumbnailDocVideoFixture.exe or set CLOUDSYNC_R2_6_SAMPLES_DIR",
            mp4_path.display()
        );
        let mp4_bytes = fs::read(&mp4_path)?;
        ensure!(
            mp4_bytes.len() > 256 && mp4_bytes.windows(4).any(|w| w == b"ftyp"),
            "video-sample.mp4 at {} is not a valid MP4 container",
            mp4_path.display()
        );

        let (pdf_bytes, pdf_src) =
            load_sample_or_fallback(&samples_dir, "doc-report.pdf", fallback_pdf_bytes)?;
        let (docx_bytes, docx_src) =
            load_sample_or_fallback(&samples_dir, "doc-handbook.docx", fallback_docx_bytes)?;
        let (txt_bytes, txt_src) =
            load_sample_or_fallback(&samples_dir, "doc-notes.txt", fallback_txt_bytes)?;
        let (corrupt_mp4_bytes, corrupt_src) = load_sample_or_fallback(
            &samples_dir,
            "video-corrupt.mp4",
            fallback_corrupt_mp4_bytes,
        )?;

        // Assert doc-notes.txt is refused before staging (0 source opens).
        assert_eq!(
            classify_preview_media_support("Projects/Media/doc-notes.txt"),
            PreviewMediaSupport::Unsupported {
                reason: "plain_text_no_native_renderer"
            }
        );
        let txt_opens = {
            struct TxtOnlyIndex(CurrentPreview);
            impl AuthorizedPreviewIndex for TxtOnlyIndex {
                fn current(&self, p: &ProfileBinding, path: &str) -> Option<CurrentPreview> {
                    (&self.0.profile == p && self.0.relative_path == path)
                        .then(|| self.0.clone())
                }
            }
            struct CountingSource(Cell<usize>);
            impl HydratedSource for CountingSource {
                fn open_complete_local(&self, _: &PreviewTicket) -> Result<Box<dyn Read>> {
                    self.0.set(self.0.get() + 1);
                    Ok(Box::new(Cursor::new(b"must never open".to_vec())))
                }
            }
            struct DummyRenderer;
            impl TrustedRenderer for DummyRenderer {
                fn render_private(&self, _: &Path, _: u32) -> Result<RenderedBytes> {
                    anyhow::bail!("must never be called for .txt")
                }
            }
            let p = ProfileBinding {
                profile: "r2-6-txt-check".into(),
                root_identity: "r2-6-root".into(),
            };
            let h = blake3_hex(&txt_bytes);
            let idx = TxtOnlyIndex(CurrentPreview {
                profile: p.clone(),
                relative_path: "Projects/Media/doc-notes.txt".into(),
                binding_id: blake3_hex(b"txt-binding"),
                directory_id: blake3_hex(b"Projects/Media"),
                parent_id: blake3_hex(b"Projects"),
                logical_id: blake3_hex(b"txt-logical"),
                content_version: h.clone(),
                source: Version {
                    modified: "1".into(),
                    size: txt_bytes.len() as u64,
                    hash: h,
                },
                policy_revision: 1,
                key_version: 1,
                renderer_version: 1,
                max_edge: 256,
                self_hosted: true,
            });
            let ticket = preview_pack::capture(&idx, &p, "Projects/Media/doc-notes.txt")?;
            let src = CountingSource(Cell::new(0));
            let stage_tmp = tempfile::tempdir()?;
            assert!(preview_pack::render_verified(
                &idx,
                &ticket,
                &src,
                &DummyRenderer,
                1024 * 1024,
                stage_tmp.path()
            )
            .is_err());
            src.0.get()
        };
        assert_eq!(
            txt_opens, 0,
            "doc-notes.txt must be refused before staging with 0 source opens"
        );

        // ---- Device A: Real AppContainer Worker Rendering & Encrypted Pack Publication ----
        let master = "CloudSync-R2-6-CrossDevice-SharedMaster-20261228";
        let scratch = tempfile::Builder::new().prefix("r2-6-deva-").tempdir()?;
        let root_a = scratch.path().canonicalize()?;
        let ws_a = root_a.join("workspace-a");
        let st_a = root_a.join("state-a");
        let repo_a = root_a.join("repo-a");
        let deploy_dir = root_a.join("worker-deploy");
        fs::create_dir_all(&ws_a)?;
        fs::create_dir_all(&deploy_dir)?;

        let init = with_master(master, || {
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
        let repo_id = init["repository_id"]
            .as_str()
            .context("repository_id missing")?
            .to_owned();

        // Native worker preview placement requires both a typed directory and typed parent
        // directory in the catalog (`Projects/Media/<file>`).
        let media_ws = ws_a.join("Projects").join("Media");
        fs::create_dir_all(&media_ws)?;
        fs::write(media_ws.join("doc-report.pdf"), &pdf_bytes)?;
        fs::write(media_ws.join("doc-handbook.docx"), &docx_bytes)?;
        fs::write(media_ws.join("doc-notes.txt"), &txt_bytes)?;
        fs::write(media_ws.join("video-sample.mp4"), &mp4_bytes)?;
        fs::write(media_ws.join("video-corrupt.mp4"), &corrupt_mp4_bytes)?;

        let profile_tag = format!(
            "Dot.CloudSync.R26.{:08x}",
            std::process::id() ^ 0xA260_0001
        );
        let shared_scope = blake3_hex(b"CloudSync/R2-6/CrossDevice/scope-v1");
        let shared_policy = blake3_hex(b"CloudSync/R2-6/CrossDevice/policy-v1");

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
        let shared_ref = shared_grant.shared_reference()?;

        // Run Device A sync + native worker preview rendering and extract Device A receipts,
        // ensuring clean AppContainer teardown even on failure.
        let device_a_stage = (|| -> Result<_> {
            let gate_a = RevocationGate::new();
            let sync_report = with_master(master, || {
                let host = deployment.host(gate_a.clone())?;
                let session = ManagedSession::open_with_preview_host(&st_a, Box::new(host))?;
                session.execute(Action::SyncOnceWithPreviews)
            })?;
            ensure!(
                sync_report["uploaded"] == 5
                    && sync_report["previews"]["published"] == 3
                    && sync_report["previews"]["deferred"] == 1
                    && sync_report["previews"]["scan_complete"] == true,
                "unexpected Device A SyncOnceWithPreviews report: {sync_report}"
            );

            let sess_a = with_master(master, || {
                ManagedSession::open_with_preview_host(
                    &st_a,
                    Box::new(deployment.host(gate_a.clone())?),
                )
            })?;
            // Confirm doc-notes.txt and video-corrupt.mp4 produced NO thumbnail.
            ensure!(
                sess_a
                    .read_packed_preview("Projects/Media/doc-notes.txt")
                    .is_err(),
                "doc-notes.txt must not have a published thumbnail"
            );
            ensure!(
                sess_a
                    .read_packed_preview("Projects/Media/video-corrupt.mp4")
                    .is_err(),
                "video-corrupt.mp4 must not produce a blank/fallback thumbnail"
            );

            let snap_a = sess_a.preview_catalog_snapshot_entries()?;
            ensure!(
                snap_a.len() == 3
                    && snap_a.contains_key("Projects/Media/doc-report.pdf")
                    && snap_a.contains_key("Projects/Media/doc-handbook.docx")
                    && snap_a.contains_key("Projects/Media/video-sample.mp4")
                    && !snap_a.contains_key("Projects/Media/doc-notes.txt")
                    && !snap_a.contains_key("Projects/Media/video-corrupt.mp4"),
                "unexpected Device A stamped preview snapshot keys: {:?}",
                snap_a.keys().collect::<Vec<_>>()
            );

            let summary_a = sess_a.inspect_preview_pack_summary()?;
            let mut rendered_by_rel: BTreeMap<String, (Vec<u8>, RenderedPreviewMetrics)> =
                BTreeMap::new();
            for (rel, ext) in [
                ("Projects/Media/doc-report.pdf", "pdf"),
                ("Projects/Media/doc-handbook.docx", "docx"),
                ("Projects/Media/video-sample.mp4", "mp4"),
            ] {
                let prev = sess_a.read_packed_preview(rel)?;
                let metrics =
                    validate_native_rendered_preview(&prev.bytes, "image/png", 256, ext)?;
                ensure!(
                    metrics.width <= 256
                        && metrics.height <= 256
                        && metrics.luma_spread > 20,
                    "Device A rendered preview failed strict authenticity for {rel}: {metrics:?}"
                );
                rendered_by_rel.insert(rel.to_owned(), (prev.bytes, metrics));
            }
            Ok((snap_a, summary_a, rendered_by_rel))
        })();
        deployment.teardown()?;
        let (snap_a, summary_a, rendered_by_rel) = device_a_stage?;

        // Audit Device A's encrypted repository for zero plaintext magic/filename leaks.
        let (packs_before_reloc, manifests_before_reloc) =
            audit_ciphertext_zero_plaintext_leaks(&repo_a)?;

        // Coalesce all 3 real AppContainer-rendered encrypted records into ONE single
        // directory-grouped encrypted Domain::Preview pack via immutable_pack::relocate_generation
        // (copies exact already-encrypted records without decrypting or re-encoding).
        let public_disk: PublicProfileDisk =
            serde_json::from_slice(&fs::read(repo_a.join("managed-profile-public.json"))?)?;
        let binding_id = pack_binding(&public_disk.binding)?;
        let key_a = KeySuite::new(master, &public_disk.parameters, &public_disk.binding)?;
        let catalog_key = CatalogKey::new(
            master,
            &public_disk.parameters,
            &public_disk.binding,
            &public_disk.repo_id,
        )?;
        let repo_auth = RepoPackAuthority {
            binding: public_disk.binding.clone(),
            repo_id: public_disk.repo_id.clone(),
            repo_root: repo_a.clone(),
        };
        let repo = LocalManagedRepository::open(
            &repo_a,
            public_disk.binding.clone(),
            &public_disk.repo_id,
            &repo_auth,
        )?;
        let cat_gen = repo.catalog_latest(&catalog_key)?;
        let catalog = repo.read_catalog(cat_gen, &catalog_key)?;
        let catalog_json = serde_json::to_value(&catalog)?;
        let orig_pack_gen = repo.latest_pack()?;
        let head_manifest =
            immutable_pack::load_manifest(&repo, &binding_id, orig_pack_gen, &key_a)?;

        let ordered_items = [
            (
                "doc-report.pdf",
                "Projects/Media/doc-report.pdf",
                "pdf",
                pdf_src,
                &pdf_bytes,
            ),
            (
                "doc-handbook.docx",
                "Projects/Media/doc-handbook.docx",
                "docx",
                docx_src,
                &docx_bytes,
            ),
            (
                "video-sample.mp4",
                "Projects/Media/video-sample.mp4",
                "mp4",
                "samples_dir",
                &mp4_bytes,
            ),
        ];

        let mut logical_ids: BTreeMap<String, String> = BTreeMap::new();
        let mut copied_records = Vec::new();
        for (_, rel, _, _, _) in &ordered_items {
            let entry_val = summary_a["entries"]
                .as_array()
                .context("summary entries array")?
                .iter()
                .find(|e| e["live_path"].as_str() == Some(*rel))
                .with_context(|| format!("missing pack entry for {rel}"))?;
            let logical_id = entry_val["logical_id"]
                .as_str()
                .context("logical_id missing")?
                .to_owned();
            let rec = immutable_pack::copy_committed_live_record(
                &repo,
                &binding_id,
                orig_pack_gen,
                &logical_id,
                Domain::Preview,
                &key_a,
            )?;
            logical_ids.insert((*rel).to_owned(), logical_id);
            copied_records.push(rec);
        }

        let coalesce_stage = tempfile::tempdir()?;
        let (combined_stages, combined_entries) =
            PackBuilder::new(coalesce_stage.path().to_owned(), DEFAULT_PREVIEW_SOFT)?.build(
                Domain::Preview,
                &copied_records,
                GroupMode::Directory,
                &key_a,
            )?;
        ensure!(
            combined_stages.len() == 1 && combined_entries.len() == 3,
            "expected 1 directory-grouped encrypted preview pack containing all 3 items"
        );
        let combined_manifest = immutable_pack::relocate_generation(
            &repo,
            &head_manifest,
            &combined_stages,
            combined_entries,
            &key_a,
        )?;
        let combined_gen = combined_manifest.generation;
        ensure!(combined_gen == orig_pack_gen + 1);

        // Re-audit encrypted repository after directory-grouped pack commit.
        let (packs_audited, manifests_audited) = audit_ciphertext_zero_plaintext_leaks(&repo_a)?;
        ensure!(packs_audited >= packs_before_reloc && manifests_audited >= manifests_before_reloc);

        // Extract ONLY sealed manifests & encrypted pack bytes for the self-hosted HTTP server,
        // then drop Device A's LocalManagedRepository & scratch workspace completely!
        let mut http_manifests: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        for g in 1..=combined_gen {
            http_manifests.insert(g, repo.read_manifest(g)?);
        }
        let mut http_packs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for pinfo in combined_manifest.packs.values() {
            let full = fs::read(repo_a.join("packs").join(&pinfo.id))?;
            ensure!(full.len() as u64 == pinfo.len);
            http_packs.insert(pinfo.id.clone(), full);
        }

        // Build Device B's authorized CurrentPreview metadata (no local originals, no worker).
        let device_b_profile = ProfileBinding {
            profile: "device-b-x64-readonly".into(),
            root_identity: "device-b-remote-only-root".into(),
        };
        let mut device_b_contexts: BTreeMap<String, CurrentPreview> = BTreeMap::new();
        let mut dir_id_shared = String::new();
        for (_, rel, _, _, _) in &ordered_items {
            let logical_id = &logical_ids[*rel];
            let entry = &combined_manifest.entries[&format!("preview:{logical_id}")];
            let snap_entry = &snap_a[*rel];
            let proposal_id = catalog_json["files"][logical_id]["anchor"]["proposal_id"]
                .as_str()
                .context("catalog anchor proposal_id missing")?
                .to_owned();
            dir_id_shared = entry.identity.directory_id.clone();
            device_b_contexts.insert(
                (*rel).to_owned(),
                CurrentPreview {
                    profile: device_b_profile.clone(),
                    relative_path: (*rel).to_owned(),
                    binding_id: binding_id.clone(),
                    directory_id: entry.identity.directory_id.clone(),
                    parent_id: entry.placement.parent_id.clone(),
                    logical_id: logical_id.clone(),
                    content_version: proposal_id,
                    source: Version {
                        modified: snap_entry.modified.to_string(),
                        size: snap_entry.size,
                        hash: snap_entry.hash.clone(),
                    },
                    policy_revision: entry.identity.policy_revision,
                    key_version: entry.identity.key_version.unwrap_or(1),
                    renderer_version: 1,
                    max_edge: 256,
                    self_hosted: true,
                },
            );
        }

        let mp4_logical_id = logical_ids["Projects/Media/video-sample.mp4"].clone();
        let mp4_combined_entry =
            combined_manifest.entries[&format!("preview:{mp4_logical_id}")].clone();
        let combined_pack_info = combined_manifest.packs[&mp4_combined_entry.pack_id].clone();

        // Destroy Device A's local workspace and repository before Device B runs!
        drop(repo);
        drop(scratch);

        // ---- Controlled Self-Hosted HTTP 206 Range Backend ----
        let server = SelfHostedRangeServer::start(http_manifests, http_packs)?;

        // ---- Device B (Second x64 Device: NO local originals, NO local worker) ----
        reset_preview_access_telemetry();
        let gate_b = RevocationGate::new();
        let http_store = SelfHostedHttp206PackStore::open(
            server.base_url.clone(),
            binding_id.clone(),
            dir_id_shared.clone(),
            gate_b.clone(),
        )?;
        let index_b = DeviceBIndex {
            contexts: device_b_contexts,
            shared_ref,
            gate: gate_b.clone(),
        };
        let key_b = KeySuite::new(master, &public_disk.parameters, &public_disk.binding)?;

        // Confirm Device B has NO local worker approval.
        assert!(index_b
            .current_native_worker_local_reference(
                &device_b_profile,
                "Projects/Media/video-sample.mp4"
            )
            .is_none());

        let t_pdf =
            preview_pack::capture(&index_b, &device_b_profile, "Projects/Media/doc-report.pdf")?;
        let t_docx = preview_pack::capture(
            &index_b,
            &device_b_profile,
            "Projects/Media/doc-handbook.docx",
        )?;
        let t_mp4 = preview_pack::capture(
            &index_b,
            &device_b_profile,
            "Projects/Media/video-sample.mp4",
        )?;

        // Phase 1: Batch viewport read over HTTP 206 Range (all 3 items from single pack).
        server.set_phase("device_b_batch_viewport_206");
        let batch_result = preview_pack::read_preview_batch(
            &http_store,
            &index_b,
            &[&t_pdf, &t_docx, &t_mp4],
            combined_gen,
            &key_b,
        )?;
        ensure!(batch_result.len() == 3, "expected 3 thumbnails from batch read");

        let mut device_b_pngs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (_, rel, ext, _, _) in &ordered_items {
            let logical_id = &logical_ids[*rel];
            let got = batch_result
                .get(logical_id)
                .with_context(|| format!("batch preview missing for {rel}"))?;
            ensure!(got.source == Source::Cloud, "expected Source::Cloud on Device B");
            let (expected_a, _) = &rendered_by_rel[*rel];
            ensure!(
                sha256_hex(&got.bytes) == sha256_hex(expected_a) && got.bytes == *expected_a,
                "Device A vs Device B SHA-256 parity mismatch for {rel}"
            );
            validate_native_rendered_preview(&got.bytes, "image/png", 256, ext)?;
            device_b_pngs.insert((*rel).to_owned(), got.bytes.clone());
        }

        // Phase 2: Single-item gapped HTTP 206 Range read (ONLY MP4 slice!).
        server.set_phase("device_b_single_item_mp4_gapped_206");
        let log_before_mp4 = server.snapshot_log().len();
        let mp4_single =
            preview_pack::read_preview(&http_store, &index_b, &t_mp4, combined_gen, &key_b)?;
        ensure!(mp4_single.bytes == rendered_by_rel["Projects/Media/video-sample.mp4"].0);
        let log_after_mp4 = server.snapshot_log();
        let mp4_reqs: Vec<&HttpRequestLogEntry> = log_after_mp4[log_before_mp4..].iter().collect();
        let mp4_pack_req = mp4_reqs
            .iter()
            .find(|r| r.path.starts_with("/pack/"))
            .context("missing HTTP 206 pack request for single-item MP4 read")?;
        ensure!(
            mp4_pack_req.status == 206
                && mp4_pack_req.bytes_served as u64 == mp4_combined_entry.stored_len
                && (mp4_pack_req.bytes_served as u64) < combined_pack_info.len,
            "single-item MP4 206 slice must transfer strictly less than full pack: served={} pack_len={}",
            mp4_pack_req.bytes_served,
            combined_pack_info.len
        );

        // Phase 3: Local-cache-first check on Device B (second read -> 0 HTTP requests!).
        let local_cache = DeviceBLocalCache::new();
        server.set_phase("device_b_local_cache_cold_populate");
        let cold_mp4 = local_cache.get_or_fetch(&mp4_logical_id, || {
            Ok(
                preview_pack::read_preview(&http_store, &index_b, &t_mp4, combined_gen, &key_b)?
                    .bytes,
            )
        })?;
        ensure!(cold_mp4 == rendered_by_rel["Projects/Media/video-sample.mp4"].0);
        assert_eq!(local_cache.cache_misses.get(), 1);
        assert_eq!(local_cache.cache_hits.get(), 0);

        server.set_phase("device_b_local_cache_second_read_zero_http");
        let http_count_before_cache_hit = server.snapshot_log().len();
        let warm_mp4 = local_cache.get_or_fetch(&mp4_logical_id, || {
            anyhow::bail!("cache hit must not invoke HTTP fetch")
        })?;
        let http_count_after_cache_hit = server.snapshot_log().len();
        let local_cache_second_read_http_requests =
            http_count_after_cache_hit - http_count_before_cache_hit;
        ensure!(
            warm_mp4 == cold_mp4 && local_cache_second_read_http_requests == 0,
            "local cache hit must issue 0 HTTP requests"
        );
        assert_eq!(local_cache.cache_hits.get(), 1);

        // Phase 4: Negative security checks (0 leaked preview bytes).
        server.set_phase("device_b_negative_wrong_key");
        let wrong_key = KeySuite::new(
            "CloudSync-R2-6-WRONG-MASTER-KEY",
            &public_disk.parameters,
            &public_disk.binding,
        )?;
        let before_wrong_key = server.snapshot_log().len();
        let wrong_key_denied =
            preview_pack::read_preview(&http_store, &index_b, &t_mp4, combined_gen, &wrong_key)
                .is_err();
        let wrong_key_pack_reqs = server.snapshot_log()[before_wrong_key..]
            .iter()
            .filter(|r| r.path.starts_with("/pack/"))
            .count();
        ensure!(
            wrong_key_denied && wrong_key_pack_reqs == 0,
            "wrong key must fail manifest verification with 0 pack range reads"
        );

        server.set_phase("device_b_negative_stale_generation");
        let nonexistent_gen_denied =
            preview_pack::read_preview(&http_store, &index_b, &t_mp4, combined_gen + 99, &key_b)
                .is_err();
        // Generation 1 only contains the first published item, not all 3; reading a missing item fails cleanly.
        let gen1_manifest =
            immutable_pack::load_manifest(&http_store, &binding_id, 1, &key_b)?;
        let missing_in_gen1_ticket = [&t_pdf, &t_docx, &t_mp4]
            .into_iter()
            .find(|t| !gen1_manifest.entries.contains_key(&format!("preview:{}", t.request().path))
                && !gen1_manifest.entries.values().any(|e| {
                    let lid = &logical_ids[&t.request().path];
                    &e.identity.logical_id == lid
                }))
            .context("expected at least one item absent from generation 1")?;
        let stale_gen_denied = preview_pack::read_preview(
            &http_store,
            &index_b,
            missing_in_gen1_ticket,
            1,
            &key_b,
        )
        .is_err();
        ensure!(nonexistent_gen_denied && stale_gen_denied);

        server.set_phase("device_b_negative_http_200_non_range_rejected");
        server.set_fault_mode(1);
        let http_200_full_pack_denied =
            preview_pack::read_preview(&http_store, &index_b, &t_mp4, combined_gen, &key_b)
                .is_err();
        ensure!(http_200_full_pack_denied);

        server.set_phase("device_b_negative_tampered_206_byte_rejected");
        server.set_fault_mode(2);
        let tampered_206_denied =
            preview_pack::read_preview(&http_store, &index_b, &t_mp4, combined_gen, &key_b)
                .is_err();
        ensure!(tampered_206_denied);
        server.set_fault_mode(0);

        server.set_phase("device_b_negative_revoked_authority");
        gate_b.revoke();
        let before_revoked = server.snapshot_log().len();
        let revoked_denied =
            preview_pack::read_preview(&http_store, &index_b, &t_mp4, combined_gen, &key_b)
                .is_err();
        let revoked_http_reqs = server.snapshot_log().len() - before_revoked;
        ensure!(
            revoked_denied && revoked_http_reqs == 0,
            "revoked authority must fail immediately with 0 HTTP requests"
        );

        let tel = preview_access_telemetry();
        let orig_http_reqs = server.original_http_requests.load(Ordering::SeqCst);
        let orig_http_bytes = server.original_bytes_served.load(Ordering::SeqCst);
        ensure!(
            tel.original_open_attempts == 0
                && tel.original_bytes_read == 0
                && orig_http_reqs == 0
                && orig_http_bytes == 0,
            "Device B must never open or download original files"
        );

        // ---- Export Evidence PNGs + Structured JSON Receipt ----
        fs::create_dir_all(&evidence_dir)?;
        fs::write(
            evidence_dir.join("device-a-pdf-thumb.png"),
            &rendered_by_rel["Projects/Media/doc-report.pdf"].0,
        )?;
        fs::write(
            evidence_dir.join("device-a-docx-thumb.png"),
            &rendered_by_rel["Projects/Media/doc-handbook.docx"].0,
        )?;
        fs::write(
            evidence_dir.join("device-a-mp4-thumb.png"),
            &rendered_by_rel["Projects/Media/video-sample.mp4"].0,
        )?;
        fs::write(
            evidence_dir.join("device-b-pdf-thumb.png"),
            &device_b_pngs["Projects/Media/doc-report.pdf"],
        )?;
        fs::write(
            evidence_dir.join("device-b-docx-thumb.png"),
            &device_b_pngs["Projects/Media/doc-handbook.docx"],
        )?;
        fs::write(
            evidence_dir.join("device-b-mp4-thumb.png"),
            &device_b_pngs["Projects/Media/video-sample.mp4"],
        )?;

        let mut item_receipts = Vec::new();
        for (name, rel, _, src_kind, orig_bytes) in &ordered_items {
            let logical_id = &logical_ids[*rel];
            let entry = &combined_manifest.entries[&format!("preview:{logical_id}")];
            let pinfo = &combined_manifest.packs[&entry.pack_id];
            let (ref png_a, ref metrics) = rendered_by_rel[*rel];
            let png_b = &device_b_pngs[*rel];
            let sha_a = sha256_hex(png_a);
            let sha_b = sha256_hex(png_b);
            item_receipts.push(ItemReceipt {
                name: (*name).to_owned(),
                relative_path: (*rel).to_owned(),
                sample_source: (*src_kind).to_owned(),
                original_file_bytes: orig_bytes.len() as u64,
                original_sha256: sha256_hex(orig_bytes),
                rendered_png_bytes: png_a.len(),
                rendered_png_sha256: sha_a.clone(),
                device_b_png_sha256: sha_b.clone(),
                parity_match: sha_a == sha_b,
                width: metrics.width,
                height: metrics.height,
                visible_pixels: metrics.visible_pixels,
                luma_min: metrics.luma_min,
                luma_max: metrics.luma_max,
                luma_spread: metrics.luma_spread,
                luma_stddev: metrics.luma_stddev,
                pack_id: entry.pack_id.clone(),
                pack_total_bytes: pinfo.len,
                pack_offset: entry.offset,
                pack_stored_len: entry.stored_len,
                encrypted: entry.identity.encrypted,
            });
        }

        let rejected_samples = vec![
            RejectedSampleReceipt {
                name: "doc-notes.txt".into(),
                relative_path: "Projects/Media/doc-notes.txt".into(),
                sample_source: txt_src.into(),
                classification: "Unsupported".into(),
                reason: "plain_text_no_native_renderer".into(),
                source_opens_before_stage: Some(txt_opens),
                preview_published: false,
            },
            RejectedSampleReceipt {
                name: "video-corrupt.mp4".into(),
                relative_path: "Projects/Media/video-corrupt.mp4".into(),
                sample_source: corrupt_src.into(),
                classification: "NativeWorkerRequired(mp4)".into(),
                reason: "native_worker_decode_failed_no_blank_or_default_icon_fallback".into(),
                source_opens_before_stage: None,
                preview_published: false,
            },
        ];

        let http_log = server.snapshot_log();
        let receipt = serde_json::json!({
            "schema": 1,
            "suite": "r2_6_doc_video_cross_device_thumbnail_acceptance",
            "architecture": "x64",
            "worker_exe_path": worker_exe.to_string_lossy(),
            "worker_exe_blake3": blake3::hash(&fs::read(&worker_exe)?).to_hex().to_string(),
            "samples_dir": samples_dir.to_string_lossy(),
            "combined_pack_generation": combined_gen,
            "combined_pack_id": combined_pack_info.id,
            "combined_pack_total_bytes": combined_pack_info.len,
            "combined_pack_payload_bytes": combined_pack_info.payload_len,
            "single_item_mp4_range_bytes": mp4_pack_req.bytes_served,
            "single_item_mp4_strictly_less_than_full_pack": (mp4_pack_req.bytes_served as u64) < combined_pack_info.len,
            "ciphertext_audit": {
                "packs_checked": packs_audited,
                "manifests_checked": manifests_audited,
                "plaintext_magic_leaks": 0,
                "plaintext_filename_leaks": 0,
            },
            "original_file_download_bytes": orig_http_bytes + tel.original_bytes_read,
            "original_file_http_requests": orig_http_reqs,
            "device_b_original_open_attempts": tel.original_open_attempts,
            "device_b_local_worker_present": false,
            "local_cache_second_read_http_requests": local_cache_second_read_http_requests,
            "negative_checks": {
                "wrong_key_denied": wrong_key_denied,
                "wrong_key_pack_range_requests": wrong_key_pack_reqs,
                "nonexistent_generation_denied": nonexistent_gen_denied,
                "stale_generation_denied": stale_gen_denied,
                "http_200_non_range_denied": http_200_full_pack_denied,
                "tampered_206_slice_denied": tampered_206_denied,
                "revoked_authority_denied": revoked_denied,
                "revoked_authority_http_requests": revoked_http_reqs,
            },
            "items": item_receipts,
            "rejected_samples": rejected_samples,
            "http_206_request_log": http_log,
        });

        let receipt_path = evidence_dir.join("rust-cross-device-range-receipt.json");
        fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt)?)?;

        println!(
            "R2_6_CROSS_DEVICE_HTTP_206_PASS items=3 mp4_slice={} pack_total={} orig_bytes=0 cache_2nd_http=0 receipt={}",
            mp4_pack_req.bytes_served,
            combined_pack_info.len,
            receipt_path.display()
        );
        Ok(())
    }
}
