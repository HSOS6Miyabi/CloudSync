//! Cross-device preview pack, zero-capability AppContainer OOXML/PDF/MP4 worker,
//! directory-grouped range read, lifecycle/revocation, and Zstd+RcloneCrypt
//! preprocessor acceptance suite for Work Package D.

use anyhow::{anyhow, ensure, Context, Result};
use cloudsync::{
    allow_roots::Binding,
    desktop_preview::Source,
    immutable_pack::{self, Domain, Format, GroupMode, PackBuilder, Placement},
    local_managed_repository::{preview_access_telemetry, reset_preview_access_telemetry},
    managed_local_profile::{
        resident_owner::{
            ReadOnlyResidentPreviewHost, RevocationGate, SharedNativePublicationGrant,
        },
        run, Action, Compression as ManagedCompression, ManagedSession, MASTER_ENV,
    },
    processor_policy::{self, Compression, Effective, Kind, NameMode, Patch, Policy, Rule},
    repository_key_codec::{pack_binding, KeySuite, PublicParameters},
    server::Server,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use wps365_sdk::transform::{
    compress_rclone_zstd_parts, decompress_rclone_parts, RcloneCrypt, CRYPT_MAGIC,
    RCLONE_COMPRESS_MODE_ZSTD,
};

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
fn preprocessor_policy_and_in_library_rclone_reference_roundtrip() -> Result<()> {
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
        policy.resolve(&binding, "docs/report.pdf", true, false),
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
    let pdf_eff = policy.resolve(&binding, "docs/q4/report.pdf", true, true)?;
    assert!(pdf_eff.content_crypt);
    assert_eq!(pdf_eff.name, NameMode::Plain);
    assert_eq!(pdf_eff.compress, Compression::Zstd);
    assert_eq!(
        processor_policy::preview(pdf_eff, true),
        processor_policy::Preview::EncryptedSelfHosted
    );

    // 3) Real compress-before-encrypt + rclone Zstd(mode=4) + RcloneCrypt wire roundtrip across 4 file types.
    let crypt = RcloneCrypt::new("taskD-master-passphrase-2026", Some("taskD-salt-v1"))?;
    let wrong_crypt = RcloneCrypt::new("wrong-passphrase", Some("taskD-salt-v1"))?;
    let samples: [(&str, Vec<u8>, bool); 4] = [
        ("photo.png", make_png(48, 36, 20, 120, 210), false),
        ("spec.pdf", make_synthetic_pdf(), true),
        ("report.docx", make_synthetic_docx(), true),
        ("clip.mp4", make_synthetic_mp4(), true),
    ];
    for (name, plain, expect_zstd_savings) in &samples {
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
    // 4) Transparent small-file packing (Domain::Data, GroupMode::Directory) + exact restore.
    let params = PublicParameters::generate(1)?;
    let suite = KeySuite::new("taskD-master-passphrase-2026", &params, &binding)?;
    let binding_id = pack_binding(&binding)?;
    let dir_docs = blake3::hash(b"dir:Projects/Docs").to_hex().to_string();
    let dir_parent = blake3::hash(b"dir:Projects").to_hex().to_string();
    let mut small_records = Vec::new();
    let mut expected_small = BTreeMap::new();
    for idx in 0..3usize {
        let logical_id = blake3::hash(format!("small-logical-{idx}").as_bytes())
            .to_hex()
            .to_string();
        let src_ver = blake3::hash(format!("small-ver-{idx}").as_bytes())
            .to_hex()
            .to_string();
        let payload = format!(
            "CloudSync Task D small file #{idx} packed transparently under Domain::Data\n"
        )
        .repeat(12 + idx * 4)
        .into_bytes();
        expected_small.insert(logical_id.clone(), payload.clone());
        small_records.push(immutable_pack::prepare_scoped(
            logical_id,
            src_ver,
            1,
            1,
            binding_id.clone(),
            dir_docs.clone(),
            Placement {
                parent_id: dir_parent.clone(),
                temperature: 1,
            },
            Domain::Data,
            Format::Zstd,
            true,
            Some(1),
            &payload,
            &suite,
        )?);
    }
    let stage = tempfile::tempdir()?;
    let (stages, entries) = PackBuilder::new(stage.path().to_owned(), 8 * 1024 * 1024)?.build(
        Domain::Data,
        &small_records,
        GroupMode::Directory,
        &suite,
    )?;
    assert_eq!(
        stages.len(),
        1,
        "3 small files in the same directory must coalesce into 1 directory-grouped encrypted pack"
    );
    assert_eq!(entries.len(), 3);
    struct MemDataPackStore {
        binding_id: String,
        dir_id: String,
        packs: Mutex<BTreeMap<String, Vec<u8>>>,
        manifests: Mutex<BTreeMap<u64, Vec<u8>>>,
    }
    impl immutable_pack::PackStore for MemDataPackStore {
        fn verified_range_and_conditional_commit(&self) -> bool {
            true
        }
        fn permits_binding(&self, b: &str) -> bool {
            b == self.binding_id
        }
        fn permits(&self, b: &str, d: &str) -> bool {
            b == self.binding_id && d == self.dir_id
        }
        fn may_rebuild_index(&self, c: &immutable_pack::PackClass) -> bool {
            c.binding_id == self.binding_id
                && c.directory_id.as_deref() == Some(self.dir_id.as_str())
        }
        fn create_immutable(&self, p: &immutable_pack::PackInfo, source: &Path) -> Result<()> {
            let bytes = fs::read(source)?;
            ensure!(bytes.len() as u64 == p.len, "pack size mismatch");
            self.packs.lock().unwrap().insert(p.id.clone(), bytes);
            Ok(())
        }
        fn read_range(&self, p: &immutable_pack::PackInfo, off: u64, len: u64) -> Result<Vec<u8>> {
            let g = self.packs.lock().unwrap();
            let data = g.get(&p.id).context("pack missing")?;
            Ok(data[off as usize..(off + len) as usize].to_vec())
        }
        fn publish_manifest(&self, expected: u64, sealed: &[u8]) -> Result<()> {
            let mut g = self.manifests.lock().unwrap();
            ensure!(g.len() as u64 == expected, "manifest CAS mismatch");
            g.insert(expected + 1, sealed.to_vec());
            Ok(())
        }
        fn read_manifest(&self, n: u64) -> Result<Vec<u8>> {
            self.manifests
                .lock()
                .unwrap()
                .get(&n)
                .cloned()
                .context("manifest missing")
        }
    }
    let data_store = MemDataPackStore {
        binding_id: binding_id.clone(),
        dir_id: dir_docs.clone(),
        packs: Mutex::new(BTreeMap::new()),
        manifests: Mutex::new(BTreeMap::new()),
    };
    let genesis_manifest = immutable_pack::Manifest {
        generation: 0,
        binding_id: binding_id.clone(),
        entries: BTreeMap::new(),
        packs: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    };
    let committed_data = immutable_pack::append_generation(
        &data_store,
        &genesis_manifest,
        &stages,
        entries,
        &suite,
    )?;
    assert_eq!(committed_data.generation, 1);
    assert_eq!(committed_data.packs.len(), 1);
    for (logical_id, expected_bytes) in &expected_small {
        let decoded = immutable_pack::read_committed_record(
            &data_store,
            &binding_id,
            1,
            logical_id,
            Domain::Data,
            &suite,
        )?;
        assert_eq!(&decoded, expected_bytes);
    }

    // 5) Optional live rclone CLI cross-tool verification when rclone is installed.
    let mut rclone_verified = false;
    let rclone_bin = ["rclone", r"C:\Program Files\WinGet\Links\rclone.exe"]
        .into_iter()
        .find(|cand| {
            Command::new(cand)
                .arg("version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
    if let Some(rclone_cmd) = rclone_bin {
        let tmp = tempfile::tempdir()?;
        let cipher_dir = tmp.path().join("cipher");
        let out_dir = tmp.path().join("restored");
        fs::create_dir_all(&cipher_dir)?;
        fs::create_dir_all(&out_dir)?;
        let pass = "taskD-rclone-interop-pass-2026";
        let obs1 = String::from_utf8(
            Command::new(rclone_cmd)
                .args(["obscure", pass])
                .output()?
                .stdout,
        )?
        .trim()
        .to_owned();
        let cfg_path = tmp.path().join("rclone.conf");
        let cfg = format!(
            "[cscrypt]\ntype = crypt\nremote = {}\nfilename_encryption = off\ndirectory_name_encryption = false\npassword = {}\n",
            cipher_dir.to_string_lossy().replace('\\', "/"),
            obs1
        );
        fs::write(&cfg_path, cfg)?;
        let sdk_crypt = RcloneCrypt::new(pass, None)?;
        for (name, plain, _) in &samples {
            let mut enc = Vec::new();
            sdk_crypt.encrypt(&plain[..], &mut enc)?;
            fs::write(cipher_dir.join(format!("{name}.bin")), &enc)?;
        }
        let copy_status = Command::new(rclone_cmd)
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "copy",
                "cscrypt:",
                out_dir.to_str().unwrap(),
            ])
            .status()?;
        ensure!(copy_status.success(), "rclone copy from SDK-encrypted store failed");
        for (name, plain, _) in &samples {
            let decoded_by_rclone = fs::read(out_dir.join(name))?;
            assert_eq!(
                &decoded_by_rclone, plain,
                "rclone CLI failed to decode SDK ciphertext for {name}"
            );
        }
        rclone_verified = true;
    }

    println!(
        "TASK_D_IN_LIBRARY_REFERENCE_PASS types=4 zstd_mode=4 rclone_crypt_magic=1 compress_before_encrypt=1 wrong_key_refused=4 data_pack_coalesced=3 rclone_cli_interop={rclone_verified}"
    );
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn mean_rgb_and_variance(png_bytes: &[u8]) -> Result<([u8; 3], u64, (u32, u32))> {
    let img = image::load_from_memory(png_bytes)?.to_rgb8();
    let (w, h) = img.dimensions();
    ensure!(w > 0 && h > 0, "empty thumbnail dimensions");
    let count = u64::from(w) * u64::from(h);
    let (mut sr, mut sg, mut sb) = (0u64, 0u64, 0u64);
    for p in img.pixels() {
        sr += u64::from(p.0[0]);
        sg += u64::from(p.0[1]);
        sb += u64::from(p.0[2]);
    }
    let mr = (sr / count) as u8;
    let mg = (sg / count) as u8;
    let mb = (sb / count) as u8;
    let mut var = 0u64;
    for p in img.pixels() {
        let dr = i64::from(p.0[0]) - i64::from(mr);
        let dg = i64::from(p.0[1]) - i64::from(mg);
        let db = i64::from(p.0[2]) - i64::from(mb);
        var += (dr * dr + dg * dg + db * db) as u64;
    }
    Ok(([mr, mg, mb], var / count, (w, h)))
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct Http206Observation {
    status_206_count: usize,
    manifest_bytes: usize,
    range_bytes: usize,
    range_header: String,
}

fn verify_http_206_pack_range_fetch(
    repo_root: &Path,
    pack_id: &str,
    offset: u64,
    stored_len: u64,
    pack_generation: u64,
) -> Result<(Vec<u8>, Http206Observation)> {
    let pack_data = fs::read(repo_root.join("packs").join(pack_id))?;
    let manifest_data = fs::read(
        repo_root
            .join("pack-generations")
            .join(format!("{pack_generation:020}.manifest")),
    )
    .or_else(|_| {
        for entry in fs::read_dir(repo_root.join("pack-generations"))? {
            let p = entry?.path();
            if p.is_file() {
                return fs::read(p);
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "manifest missing",
        ))
    })?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let obs = Arc::new(Mutex::new(Http206Observation::default()));
    let stop_bg = stop.clone();
    let obs_bg = obs.clone();
    let pack_key = format!("/packs/{pack_id}");
    let manifest_key = format!("/manifests/{pack_generation}");
    let pack_key_srv = pack_key.clone();
    let manifest_key_srv = manifest_key.clone();
    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = (|| -> Result<()> {
                        stream.set_nonblocking(false)?;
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
                        let text = std::str::from_utf8(&req)?;
                        let mut lines = text.split("\r\n");
                        let first = lines.next().context("missing request line")?;
                        let path = first.split_whitespace().nth(1).unwrap_or("");
                        let mut range_hdr = String::new();
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("range") {
                                    range_hdr = v.trim().to_owned();
                                }
                            }
                        }
                        if path == manifest_key_srv {
                            obs_bg.lock().unwrap().manifest_bytes += manifest_data.len();
                            write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                manifest_data.len()
                            )?;
                            stream.write_all(&manifest_data)?;
                        } else if path == pack_key_srv {
                            let (a, z) = range_hdr
                                .strip_prefix("bytes=")
                                .and_then(|s| s.split_once('-'))
                                .context("invalid Range header")?;
                            let a: usize = a.parse()?;
                            let z: usize = z.parse()?;
                            ensure!(a <= z && z < pack_data.len(), "range out of bounds");
                            let slice = &pack_data[a..=z];
                            {
                                let mut g = obs_bg.lock().unwrap();
                                g.status_206_count += 1;
                                g.range_bytes += slice.len();
                                g.range_header = range_hdr;
                            }
                            write!(
                                stream,
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                a,
                                z,
                                pack_data.len(),
                                slice.len()
                            )?;
                            stream.write_all(slice)?;
                        } else {
                            stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )?;
                        }
                        Ok(())
                    })();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let m_resp = client
        .get(format!("http://{addr}{manifest_key}"))
        .send()?
        .error_for_status()?;
    assert_eq!(m_resp.status().as_u16(), 200);
    let _ = m_resp.bytes()?;

    let end_inclusive = offset + stored_len - 1;
    let r_resp = client
        .get(format!("http://{addr}{pack_key}"))
        .header("Range", format!("bytes={offset}-{end_inclusive}"))
        .send()?;
    assert_eq!(r_resp.status().as_u16(), 206);
    let range_body = r_resp.bytes()?.to_vec();
    assert_eq!(range_body.len() as u64, stored_len);
    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = handle.join();
    let final_obs = obs.lock().unwrap().clone();
    Ok((range_body, final_obs))
}

fn with_master<T>(master: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
    std::env::set_var(MASTER_ENV, master);
    f()
}

#[cfg(windows)]
#[test]
fn readonly_receiver_png_cold_warm_http_206_lifecycle_and_revocation_without_worker() -> Result<()> {
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
    let master = "taskD-png-two-session-lifecycle-master-2026";
    let tmp = tempfile::Builder::new()
        .prefix("taskd-png-lifecycle-")
        .tempdir()?;
    let root = tmp.path().canonicalize()?;
    let ws_a = root.join("workspace-a");
    let ws_b = root.join("workspace-b");
    let repo = root.join("repo");
    let st_a = root.join("state-a");
    let st_b = root.join("state-b");
    let srv_state_b = root.join("server-state-b");
    fs::create_dir_all(&ws_a)?;
    fs::create_dir_all(&ws_b)?;
    fs::create_dir_all(&srv_state_b)?;

    let init = with_master(master, || {
        run(
            &st_a,
            Action::Init {
                workspace: ws_a.clone(),
                repository: repo.clone(),
                compression: ManagedCompression::Zstd,
                content_crypt: true,
            },
        )
    })?;
    let repo_id = init["repository_id"]
        .as_str()
        .context("missing repo_id")?
        .to_owned();
    with_master(master, || {
        run(
            &st_b,
            Action::Attach {
                workspace: ws_b.clone(),
                repository: repo.clone(),
            },
        )
    })?;

    let docs_a = ws_a.join("Projects").join("Docs");
    fs::create_dir_all(&docs_a)?;
    let png_v1 = make_png(320, 200, 24, 98, 196);
    let png_v2 = make_png(320, 200, 196, 42, 88);
    fs::write(docs_a.join("sample.png"), &png_v1)?;

    let session_a = with_master(master, || ManagedSession::open(&st_a))?;
    let pub_v1 = session_a.execute(Action::SyncOnceWithPreviews)?;
    assert_eq!(pub_v1["uploaded"], 1);
    assert_eq!(pub_v1["previews"]["published"], 1);

    let gate = RevocationGate::new();
    let ro_grant = SharedNativePublicationGrant {
        repository: repo_id.clone(),
        shared_scope: "1".repeat(64),
        generation: 1,
        shared_policy_digest: "2".repeat(64),
        package_digest: "3".repeat(64),
    };
    let session_b = with_master(master, || {
        ManagedSession::open_with_preview_host(
            &st_b,
            Box::new(ReadOnlyResidentPreviewHost::new(ro_grant.clone(), gate.clone())?),
        )
    })?;
    reset_preview_access_telemetry();
    let t0 = Instant::now();
    let cold_preview = session_b.read_packed_preview("Projects/Docs/sample.png")?;
    let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cold_tel = preview_access_telemetry();
    assert_eq!(cold_preview.source, Source::Cloud);
    assert_eq!(cold_tel.original_open_attempts, 0);
    assert_eq!(cold_tel.original_bytes_read, 0);
    assert!(cold_tel.pack_range_requests >= 1 && cold_tel.pack_range_bytes_read > 0);
    assert!(!ws_b.join("Projects").exists(), "Device B workspace must stay unhydrated");
    let (mean_v1, _, dims_v1) = mean_rgb_and_variance(&cold_preview.bytes)?;
    assert_eq!(dims_v1, (256, 160));

    let summary_v1 = session_b.inspect_preview_pack_summary()?;
    let entry_v1 = &summary_v1["entries"][0];
    let (_, http206) = verify_http_206_pack_range_fetch(
        &repo,
        entry_v1["pack_id"].as_str().unwrap(),
        entry_v1["offset"].as_u64().unwrap(),
        entry_v1["stored_len"].as_u64().unwrap(),
        summary_v1["pack_generation"].as_u64().unwrap(),
    )?;
    assert_eq!(http206.status_206_count, 1);
    assert_eq!(http206.range_bytes as u64, entry_v1["stored_len"].as_u64().unwrap());

    let warm = session_a.execute(Action::SyncOnceWithPreviews)?;
    assert_eq!(warm["previews"]["hits"], 1);
    assert_eq!(warm["previews"]["published"], 0);

    let token = "taskD-http-loopback-bearer-token-2026";
    let server = Server::open(&ws_b, &srv_state_b, token.into())?;
    let http_gate = RevocationGate::new();
    let http_session = with_master(master, || {
        ManagedSession::open_with_preview_host(
            &st_b,
            Box::new(ReadOnlyResidentPreviewHost::new(ro_grant.clone(), http_gate.clone())?),
        )
    })?;
    let http_host = http_session.into_resident_thumbnail_http_host(
        server,
        Some("task-d-device-b"),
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
        let srv_task = tokio::spawn(async move {
            axum::serve(listener, router)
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
        let item = &snap["entries"]["Projects/Docs/sample.png"];
        reset_preview_access_telemetry();
        let resp = client
            .get(format!("{base_url}/v1/thumbnail"))
            .bearer_auth(token)
            .query(&[
                ("path", "Projects/Docs/sample.png"),
                ("modified", &item["modified"].as_u64().unwrap().to_string()),
                ("size", &item["size"].as_u64().unwrap().to_string()),
                ("hash", item["hash"].as_str().unwrap()),
                ("max_edge", "256"),
            ])
            .send()
            .await?
            .error_for_status()?;
        assert_eq!(
            resp.headers()
                .get("x-cloudsync-thumbnail-source")
                .and_then(|v| v.to_str().ok()),
            Some("managed")
        );
        let body = resp.bytes().await?;
        assert_eq!(body.as_ref(), cold_preview.bytes.as_slice());
        let http_tel = preview_access_telemetry();
        assert_eq!(http_tel.original_open_attempts, 0);
        assert_eq!(http_tel.original_bytes_read, 0);

        http_gate.revoke();
        logout.revoke();
        reset_preview_access_telemetry();
        let denied = client
            .get(format!("{base_url}/v1/thumbnail"))
            .bearer_auth(token)
            .query(&[
                ("path", "Projects/Docs/sample.png"),
                ("modified", &item["modified"].as_u64().unwrap().to_string()),
                ("size", &item["size"].as_u64().unwrap().to_string()),
                ("hash", item["hash"].as_str().unwrap()),
                ("max_edge", "256"),
            ])
            .send()
            .await?;
        assert_eq!(denied.status().as_u16(), 404);
        let rev_tel = preview_access_telemetry();
        assert_eq!(rev_tel.original_open_attempts, 0);
        assert_eq!(rev_tel.pack_range_requests, 0);
        drop(client);
        let _ = tx.send(());
        srv_task.await??;
        Ok::<(), anyhow::Error>(())
    })?;

    let gen_before_rename = session_a.execute(Action::List)?["profile"]["generation"]
        .as_u64()
        .unwrap();
    fs::rename(docs_a.join("sample.png"), docs_a.join("sample-renamed.png"))?;
    session_a.execute(Action::Rename {
        from: "Projects/Docs/sample.png".into(),
        to: "Projects/Docs/sample-renamed.png".into(),
        expected: gen_before_rename,
    })?;
    assert!(session_b
        .read_packed_preview("Projects/Docs/sample.png")
        .is_err());
    reset_preview_access_telemetry();
    let renamed_preview = session_b.read_packed_preview("Projects/Docs/sample-renamed.png")?;
    assert_eq!(renamed_preview.bytes, cold_preview.bytes);
    assert_eq!(preview_access_telemetry().original_open_attempts, 0);

    let archive_a = ws_a.join("Projects").join("Archive");
    fs::create_dir_all(&archive_a)?;
    let g_mk = session_a.execute(Action::List)?["profile"]["generation"]
        .as_u64()
        .unwrap();
    session_a.execute(Action::MakeDirectory {
        path: "Projects/Archive".into(),
        expected: g_mk,
    })?;
    let g_mv = session_a.execute(Action::List)?["profile"]["generation"]
        .as_u64()
        .unwrap();
    fs::rename(
        docs_a.join("sample-renamed.png"),
        archive_a.join("sample-renamed.png"),
    )?;
    session_a.execute(Action::Rename {
        from: "Projects/Docs/sample-renamed.png".into(),
        to: "Projects/Archive/sample-renamed.png".into(),
        expected: g_mv,
    })?;
    assert!(session_b
        .read_packed_preview("Projects/Docs/sample-renamed.png")
        .is_err());
    assert!(session_b
        .read_packed_preview("Projects/Archive/sample-renamed.png")
        .is_err());
    let reloc_pub = session_a.execute(Action::SyncOnceWithPreviews)?;
    assert_eq!(reloc_pub["previews"]["published"], 1);
    let moved_preview = session_b.read_packed_preview("Projects/Archive/sample-renamed.png")?;
    assert_eq!(moved_preview.bytes, cold_preview.bytes);
    let summary_moved = session_b.inspect_preview_pack_summary()?;
    assert!(!summary_moved["prune_plan"]["whole_dead"]
        .as_array()
        .unwrap()
        .is_empty());

    fs::write(archive_a.join("sample-renamed.png"), &png_v2)?;
    let g_put_v2 = session_a.execute(Action::List)?["profile"]["generation"]
        .as_u64()
        .unwrap();
    let put_v2 = session_a.execute(Action::Put {
        path: "Projects/Archive/sample-renamed.png".into(),
        expected: g_put_v2,
    })?;
    assert_eq!(put_v2["status"], "committed");
    let up_v2 = session_a.execute(Action::SyncOnceWithPreviews)?;
    assert_eq!(up_v2["previews"]["published"], 1);
    let preview_v2 = session_b.read_packed_preview("Projects/Archive/sample-renamed.png")?;
    let (mean_v2, _, _) = mean_rgb_and_variance(&preview_v2.bytes)?;
    assert_ne!(mean_v1, mean_v2);

    let get_res = session_b.execute(Action::Get {
        path: "Projects/Archive/sample-renamed.png".into(),
    })?;
    assert_eq!(get_res["size"].as_u64().unwrap(), png_v2.len() as u64);
    assert_eq!(
        sha256_hex(&fs::read(ws_b.join("Projects/Archive/sample-renamed.png"))?),
        sha256_hex(&png_v2)
    );

    let g_del = session_a.execute(Action::List)?["profile"]["generation"]
        .as_u64()
        .unwrap();
    fs::remove_file(archive_a.join("sample-renamed.png"))?;
    session_a.execute(Action::Delete {
        path: "Projects/Archive/sample-renamed.png".into(),
        expected: g_del,
    })?;
    reset_preview_access_telemetry();
    assert!(session_b
        .read_packed_preview("Projects/Archive/sample-renamed.png")
        .is_err());
    assert_eq!(preview_access_telemetry().pack_range_requests, 0);

    println!(
        "TASK_D_PNG_LIFECYCLE_PASS cold_ms={cold_ms:.2} pack_range_bytes={} http206_bytes={} v1_mean={mean_v1:?} v2_mean={mean_v2:?}",
        cold_tel.pack_range_bytes_read, http206.range_bytes
    );
    Ok(())
}

#[allow(dead_code)]
const ORDERED_ACCEPTANCE_FILES: [(&str, &str); 6] = [
    ("PNG", "sample.png"),
    ("PDF", "architecture.pdf"),
    ("MP4", "demo.mp4"),
    ("DOCX", "handover.docx"),
    ("XLSX", "metrics.xlsx"),
    ("PPTX", "roadmap.pptx"),
];

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PublishedFileExpectation {
    format: String,
    relative_path: String,
    original_bytes: u64,
    original_sha256: String,
    device_a_preview_png_bytes: usize,
    device_a_preview_sha256: String,
    device_a_preview_width: u32,
    device_a_preview_height: u32,
    pack_id: String,
    pack_total_bytes: u64,
    pack_record_offset: u64,
    pack_record_stored_bytes: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct DeviceABundleManifest {
    schema: u32,
    device_a_hostname: String,
    device_a_os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_a_machine_proof: Option<String>,
    repository_id: String,
    catalog_generation: u64,
    pack_generation: u64,
    worker_exe_bytes: u64,
    worker_exe_sha256: String,
    shared_grant: SharedNativePublicationGrant,
    files: Vec<PublishedFileExpectation>,
}

// Repository-salted qualification witness for the explicit physical fixture only.
// No raw installation ID leaves this process or appears in a fixture receipt.
#[cfg(windows)]
fn physical_machine_proof(repo_id: &str) -> Result<String> {
    use std::ffi::c_void;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            key: *mut c_void, subkey: *const u16, value: *const u16,
            flags: u32, ty: *mut u32, data: *mut c_void, bytes: *mut u32,
        ) -> i32;
    }
    ensure!(!repo_id.is_empty(), "missing fixture repository identity");
    let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography\0".encode_utf16().collect();
    let name: Vec<u16> = "MachineGuid\0".encode_utf16().collect();
    let mut raw = [0u16; 64];
    let mut size = std::mem::size_of_val(&raw) as u32;
    let mut typ = 0;
    let rc = unsafe { RegGetValueW(
        (-2147483646i32 as isize) as *mut c_void, subkey.as_ptr(), name.as_ptr(),
        0x00010002, &mut typ, raw.as_mut_ptr().cast(), &mut size,
    ) }; // HKLM, 64-bit registry view, REG_SZ only.
    ensure!(rc == 0 && typ == 1 && size == 74 && raw[36] == 0,
        "physical fixture machine identity unavailable");
    let mut normalized = [0u8; 36];
    for (i, value) in raw[..36].iter().copied().enumerate() {
        let c = u8::try_from(value).context("invalid physical fixture identity")?;
        ensure!(if [8, 13, 18, 23].contains(&i) { c == b'-' } else { c.is_ascii_hexdigit() },
            "invalid physical fixture identity");
        normalized[i] = c.to_ascii_lowercase();
    }
    raw.fill(0);
    let mut hash = Sha256::new();
    hash.update(b"CloudSync/TaskD/physical-machine-v1\0");
    hash.update(repo_id.as_bytes());
    hash.update(b"\0");
    hash.update(normalized);
    normalized.fill(0);
    Ok(format!("{:x}", hash.finalize()))
}

fn lower_hex_sha(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn verify_physical_manifest_inventory(files: &[PublishedFileExpectation]) -> Result<()> {
    ensure!(files.len() == ORDERED_ACCEPTANCE_FILES.len(), "physical manifest requires six exact files");
    for ((format, name), row) in ORDERED_ACCEPTANCE_FILES.iter().zip(files) {
        ensure!(row.format == *format && row.relative_path == format!("Projects/Docs/{name}"),
            "physical manifest file inventory differs");
        ensure!(row.original_bytes > 0 && lower_hex_sha(&row.original_sha256)
            && row.device_a_preview_png_bytes > 0
            && row.device_a_preview_png_bytes <= cloudsync::desktop_preview::MAX_PREVIEW_BYTES
            && lower_hex_sha(&row.device_a_preview_sha256)
            && row.device_a_preview_width > 0 && row.device_a_preview_height > 0
            && !row.pack_id.is_empty() && row.pack_record_stored_bytes > 0
            && row.pack_record_offset.checked_add(row.pack_record_stored_bytes)
                .is_some_and(|end| end <= row.pack_total_bytes),
            "physical manifest file metadata invalid");
    }
    Ok(())
}

fn verify_distinct_machine_proof(publisher: Option<&str>, receiver: &str) -> Result<()> {
    ensure!(lower_hex_sha(receiver) && publisher.is_some_and(lower_hex_sha),
        "physical fixture identity proof unavailable");
    ensure!(publisher != Some(receiver), "physical fixture requires a distinct Windows installation");
    Ok(())
}

#[test]
fn physical_preview_manifest_requires_exact_unique_inventory_and_distinct_installations() -> Result<()> {
    let mut files: Vec<_> = ORDERED_ACCEPTANCE_FILES.iter().map(|(format, name)| PublishedFileExpectation {
        format: (*format).into(), relative_path: format!("Projects/Docs/{name}"), original_bytes: 32,
        original_sha256: "a".repeat(64), device_a_preview_png_bytes: 16,
        device_a_preview_sha256: "b".repeat(64), device_a_preview_width: 2,
        device_a_preview_height: 2, pack_id: "fixture".into(), pack_total_bytes: 64,
        pack_record_offset: 8, pack_record_stored_bytes: 16,
    }).collect();
    verify_physical_manifest_inventory(&files)?;
    assert!(verify_physical_manifest_inventory(&files[..5]).is_err());
    files[1] = files[0].clone();
    assert!(verify_physical_manifest_inventory(&files).is_err());
    files[1].format = "PDF".into(); files[1].relative_path = "Projects/Docs/architecture.pdf".into();
    verify_physical_manifest_inventory(&files)?;
    files[1].pack_record_offset = u64::MAX;
    assert!(verify_physical_manifest_inventory(&files).is_err());
    let a = "a".repeat(64); let b = "b".repeat(64);
    verify_distinct_machine_proof(Some(&a), &b)?;
    assert!(verify_distinct_machine_proof(Some(&a), &a).is_err());
    assert!(verify_distinct_machine_proof(None, &b).is_err());
    assert!(verify_distinct_machine_proof(Some("invalid"), &b).is_err());
    Ok(())
}

#[cfg(all(windows, feature = "resident-preview-worker"))]
#[test]
#[ignore = "requires CLOUDSYNC_TASK_D_WORKER_EXE and CLOUDSYNC_TASK_D_MEDIA_DIR on Windows"]
fn real_worker_six_format_end_to_end_lifecycle_and_placeholder_matrix() -> Result<()> {
    use cloudsync::managed_local_profile::resident_owner::{
        QualifiedWorkerDeployment, WorkerResourceBudgets,
    };
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
    let worker_exe = PathBuf::from(
        std::env::var_os("CLOUDSYNC_TASK_D_WORKER_EXE")
            .context("CLOUDSYNC_TASK_D_WORKER_EXE required")?,
    );
    let media_dir = PathBuf::from(
        std::env::var_os("CLOUDSYNC_TASK_D_MEDIA_DIR")
            .context("CLOUDSYNC_TASK_D_MEDIA_DIR required")?,
    );
    let out_report = std::env::var_os("CLOUDSYNC_TASK_D_MATRIX_REPORT").map(PathBuf::from);
    let master = "taskD-six-format-real-appcontainer-master-2026";

    let tmp = tempfile::Builder::new()
        .prefix("taskd-6fmt-matrix-")
        .tempdir()?;
    let root = tmp.path().canonicalize()?;
    let ws_a = root.join("workspace-a");
    let ws_b = root.join("workspace-b");
    let repo = root.join("repo");
    let st_a = root.join("state-a");
    let st_b = root.join("state-b");
    let srv_state_b = root.join("server-state-b");
    let deploy_parent = root.join("worker-deploy");
    fs::create_dir_all(&ws_a)?;
    fs::create_dir_all(&ws_b)?;
    fs::create_dir_all(&srv_state_b)?;
    fs::create_dir_all(&deploy_parent)?;

    let init = with_master(master, || {
        run(
            &st_a,
            Action::Init {
                workspace: ws_a.clone(),
                repository: repo.clone(),
                compression: ManagedCompression::Zstd,
                content_crypt: true,
            },
        )
    })?;
    let repo_id = init["repository_id"].as_str().unwrap().to_owned();
    with_master(master, || {
        run(
            &st_b,
            Action::Attach {
                workspace: ws_b.clone(),
                repository: repo.clone(),
            },
        )
    })?;

    let profile_tag = format!(
        "Dot.CloudSync.TaskD.{:08x}",
        std::process::id() ^ 0x5A17_C300
    );
    let shared_scope = blake3::hash(b"CloudSync/TaskD/shared-scope/v1")
        .to_hex()
        .to_string();
    let shared_policy = blake3::hash(b"CloudSync/TaskD/shared-policy/no-network/v1")
        .to_hex()
        .to_string();
    let deployment = QualifiedWorkerDeployment::provision_fresh(
        &worker_exe,
        &deploy_parent,
        &profile_tag,
        &repo_id,
        &shared_scope,
        1,
        &shared_policy,
        1,
        WorkerResourceBudgets::default(),
    )?;
    let shared_grant = deployment.shared_grant().clone();

    let result = (|| -> Result<serde_json::Value> {
        let docs_a = ws_a.join("Projects").join("Docs");
        fs::create_dir_all(&docs_a)?;

        let mut v1_hashes = BTreeMap::new();
        for (_, name) in ORDERED_ACCEPTANCE_FILES {
            let bytes = fs::read(media_dir.join("v1").join(name))?;
            v1_hashes.insert(name.to_owned(), (bytes.len() as u64, sha256_hex(&bytes)));
            fs::write(docs_a.join(name), &bytes)?;
        }

        let gate_a = RevocationGate::new();
        let session_a = with_master(master, || {
            ManagedSession::open_with_preview_host(
                &st_a,
                Box::new(deployment.host(gate_a.clone())?),
            )
        })?;
        let sync_v1 = session_a.execute(Action::SyncOnceWithPreviews)?;
        assert_eq!(sync_v1["uploaded"], 6, "expected 6 uploaded v1 files: {sync_v1}");
        if sync_v1["previews"]["published"] != 6 {
            let sum = session_a.inspect_preview_pack_summary()?;
            anyhow::bail!("expected 6 published previews, got {sync_v1}, pack_summary={sum}");
        }
        assert_eq!(sync_v1["previews"]["deferred"], 0);

        let warm_a = session_a.execute(Action::SyncOnceWithPreviews)?;
        assert_eq!(warm_a["previews"]["hits"], 6);
        assert_eq!(warm_a["previews"]["published"], 0);

        let mut per_type_rows = Vec::new();
        let mut v1_means = BTreeMap::new();
        let mut v1_thumb_bytes = BTreeMap::new();
        for (fmt_label, name) in ORDERED_ACCEPTANCE_FILES {
            let rel = format!("Projects/Docs/{name}");
            let gate_b = RevocationGate::new();
            let session_b = with_master(master, || {
                ManagedSession::open_with_preview_host_and_gate(
                    &st_b,
                    Box::new(ReadOnlyResidentPreviewHost::new(
                        shared_grant.clone(),
                        gate_b.clone(),
                    )?),
                    gate_b.clone(),
                )
            })?;
            reset_preview_access_telemetry();
            let t_cold = Instant::now();
            let cold = session_b.read_packed_preview(&rel)?;
            let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
            let cold_tel = preview_access_telemetry();
            assert_eq!(cold.source, Source::Cloud);
            assert_eq!(cold_tel.original_open_attempts, 0);
            assert_eq!(cold_tel.original_bytes_read, 0);
            assert!(cold_tel.pack_range_bytes_read > 0);
            let (mean, variance, (w, h)) = mean_rgb_and_variance(&cold.bytes)?;
            assert!(
                variance > 40,
                "{fmt_label} rendered preview must be non-blank real visual content (variance={variance})"
            );
            v1_means.insert(name.to_owned(), mean);
            v1_thumb_bytes.insert(name.to_owned(), cold.bytes.clone());

            reset_preview_access_telemetry();
            let t_warm = Instant::now();
            let warm = session_b.read_packed_preview(&rel)?;
            let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
            let warm_tel = preview_access_telemetry();
            assert_eq!(warm.bytes, cold.bytes);
            assert_eq!(warm_tel.original_bytes_read, 0);

            let pack_summary = session_b.inspect_preview_pack_summary()?;
            let entry = pack_summary["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["live_path"].as_str() == Some(rel.as_str()))
                .context("pack summary entry missing")?;
            let (_, http206) = verify_http_206_pack_range_fetch(
                &repo,
                entry["pack_id"].as_str().unwrap(),
                entry["offset"].as_u64().unwrap(),
                entry["stored_len"].as_u64().unwrap(),
                pack_summary["pack_generation"].as_u64().unwrap(),
            )?;
            assert_eq!(http206.status_206_count, 1);

            gate_b.revoke();
            reset_preview_access_telemetry();
            let revoked_res = session_b.read_packed_preview(&rel);
            let rev_tel = preview_access_telemetry();
            assert!(revoked_res.is_err(), "{fmt_label} preview must fail after session/grant revocation");
            assert_eq!(rev_tel.pack_range_requests, 0);
            assert_eq!(rev_tel.original_open_attempts, 0);

            let (orig_len, orig_sha) = v1_hashes.get(name).unwrap().clone();
            per_type_rows.push(serde_json::json!({
                "format": fmt_label,
                "path": rel,
                "original_bytes": orig_len,
                "original_sha256": orig_sha,
                "original_bytes_read_for_preview": cold_tel.original_bytes_read,
                "preview_png_bytes": cold.bytes.len(),
                "preview_dimensions": [w, h],
                "preview_variance": variance,
                "pack_id": entry["pack_id"],
                "pack_total_bytes": entry["pack_len"],
                "pack_range_bytes_read": cold_tel.pack_range_bytes_read,
                "http_206_range_bytes": http206.range_bytes,
                "http_206_range_header": http206.range_header,
                "cold_read_ms": cold_ms,
                "warm_read_ms": warm_ms,
                "revocation_range_reads": rev_tel.pack_range_requests,
            }));
        }

        let token = "taskD-six-format-http-token-2026";
        let server_b = Server::open(&ws_b, &srv_state_b, token.into())?;
        let http_gate = RevocationGate::new();
        let http_sess = with_master(master, || {
            ManagedSession::open_with_preview_host(
                &st_b,
                Box::new(ReadOnlyResidentPreviewHost::new(
                    shared_grant.clone(),
                    http_gate.clone(),
                )?),
            )
        })?;
        let http_host = http_sess.into_resident_thumbnail_http_host(
            server_b,
            Some("task-d-6fmt-b"),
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
            let srv_task = tokio::spawn(async move {
                axum::serve(listener, router)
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
            for (fmt_label, name) in ORDERED_ACCEPTANCE_FILES {
                let rel = format!("Projects/Docs/{name}");
                let item = &snap["entries"][&rel];
                reset_preview_access_telemetry();
                let resp = client
                    .get(format!("{base_url}/v1/thumbnail"))
                    .bearer_auth(token)
                    .query(&[
                        ("path", rel.as_str()),
                        ("modified", &item["modified"].as_u64().unwrap().to_string()),
                        ("size", &item["size"].as_u64().unwrap().to_string()),
                        ("hash", item["hash"].as_str().unwrap()),
                        ("max_edge", "256"),
                    ])
                    .send()
                    .await?
                    .error_for_status()?;
                assert_eq!(
                    resp.headers()
                        .get("x-cloudsync-thumbnail-source")
                        .and_then(|v| v.to_str().ok()),
                    Some("managed"),
                    "{fmt_label} HTTP /v1/thumbnail must serve from managed pack"
                );
                let body = resp.bytes().await?;
                assert_eq!(body.as_ref(), v1_thumb_bytes.get(name).unwrap().as_slice());
                assert_eq!(preview_access_telemetry().original_bytes_read, 0);
            }
            http_gate.revoke();
            logout.revoke();
            for (_, name) in ORDERED_ACCEPTANCE_FILES {
                let rel = format!("Projects/Docs/{name}");
                let item = &snap["entries"][&rel];
                reset_preview_access_telemetry();
                let resp = client
                    .get(format!("{base_url}/v1/thumbnail"))
                    .bearer_auth(token)
                    .query(&[
                        ("path", rel.as_str()),
                        ("modified", &item["modified"].as_u64().unwrap().to_string()),
                        ("size", &item["size"].as_u64().unwrap().to_string()),
                        ("hash", item["hash"].as_str().unwrap()),
                        ("max_edge", "256"),
                    ])
                    .send()
                    .await?;
                assert_eq!(resp.status().as_u16(), 404);
                assert_eq!(preview_access_telemetry().pack_range_requests, 0);
            }
            drop(client);
            let _ = tx.send(());
            srv_task.await??;
            Ok::<(), anyhow::Error>(())
        })?;

        let mut v2_hashes = BTreeMap::new();
        for (_, name) in ORDERED_ACCEPTANCE_FILES {
            let bytes = fs::read(media_dir.join("v2").join(name))?;
            v2_hashes.insert(name.to_owned(), (bytes.len() as u64, sha256_hex(&bytes)));
            fs::write(docs_a.join(name), &bytes)?;
        }
        let sync_v2 = session_a.execute(Action::SyncOnceWithPreviews)?;
        assert_eq!(sync_v2["uploaded"], 6);
        assert_eq!(sync_v2["previews"]["published"], 6);

        let session_b_v2 = with_master(master, || {
            ManagedSession::open_with_preview_host(
                &st_b,
                Box::new(ReadOnlyResidentPreviewHost::new(
                    shared_grant.clone(),
                    RevocationGate::new(),
                )?),
            )
        })?;
        for (fmt_label, name) in ORDERED_ACCEPTANCE_FILES {
            let rel = format!("Projects/Docs/{name}");
            reset_preview_access_telemetry();
            let got_v2 = session_b_v2.read_packed_preview(&rel)?;
            assert_eq!(preview_access_telemetry().original_bytes_read, 0);
            assert_ne!(
                &got_v2.bytes,
                v1_thumb_bytes.get(name).unwrap(),
                "{fmt_label} v2 rendered preview PNG must differ from v1 after document update"
            );
            let (mean_v2, var_v2, _) = mean_rgb_and_variance(&got_v2.bytes)?;
            assert!(var_v2 > 40);
            assert_ne!(
                &mean_v2,
                v1_means.get(name).unwrap(),
                "{fmt_label} v2 mean RGB must reflect v2 document colors"
            );
        }

        let g_ren = session_a.execute(Action::List)?["profile"]["generation"]
            .as_u64()
            .unwrap();
        fs::rename(docs_a.join("handover.docx"), docs_a.join("handover-final.docx"))?;
        session_a.execute(Action::Rename {
            from: "Projects/Docs/handover.docx".into(),
            to: "Projects/Docs/handover-final.docx".into(),
            expected: g_ren,
        })?;
        assert!(session_b_v2
            .read_packed_preview("Projects/Docs/handover.docx")
            .is_err());
        reset_preview_access_telemetry();
        let renamed_docx_preview =
            session_b_v2.read_packed_preview("Projects/Docs/handover-final.docx")?;
        assert_eq!(preview_access_telemetry().original_bytes_read, 0);
        assert!(!renamed_docx_preview.bytes.is_empty());

        let sync_b = session_b_v2.execute(Action::SyncOnce)?;
        assert_eq!(sync_b["downloaded"], 6);
        let mut decoded_digests = BTreeMap::new();
        for (fmt_label, name) in ORDERED_ACCEPTANCE_FILES {
            let actual_name = if name == "handover.docx" {
                "handover-final.docx"
            } else {
                name
            };
            let restored = fs::read(ws_b.join("Projects").join("Docs").join(actual_name))?;
            let (exp_len, exp_sha) = v2_hashes.get(name).unwrap();
            let got_sha = sha256_hex(&restored);
            assert_eq!(restored.len() as u64, *exp_len);
            assert_eq!(&got_sha, exp_sha, "{fmt_label} cross-device Zstd+Crypt decode mismatch");
            decoded_digests.insert(fmt_label.to_owned(), got_sha);
        }

        // Cross-directory relocation of PPTX + delete tombstone of XLSX + global_prune_plan audit.
        fs::remove_dir_all(ws_b.join("Projects"))?;
        let archive_a = ws_a.join("Projects").join("Archive");
        fs::create_dir_all(&archive_a)?;
        let g_mk_arch = session_a.execute(Action::List)?["profile"]["generation"]
            .as_u64()
            .unwrap();
        session_a.execute(Action::MakeDirectory {
            path: "Projects/Archive".into(),
            expected: g_mk_arch,
        })?;
        let g_mv_pptx = session_a.execute(Action::List)?["profile"]["generation"]
            .as_u64()
            .unwrap();
        fs::rename(docs_a.join("roadmap.pptx"), archive_a.join("roadmap.pptx"))?;
        session_a.execute(Action::Rename {
            from: "Projects/Docs/roadmap.pptx".into(),
            to: "Projects/Archive/roadmap.pptx".into(),
            expected: g_mv_pptx,
        })?;
        let reloc_pptx = session_a.execute(Action::SyncOnceWithPreviews)?;
        assert_eq!(reloc_pptx["previews"]["published"], 1);
        assert!(session_b_v2
            .read_packed_preview("Projects/Docs/roadmap.pptx")
            .is_err());
        reset_preview_access_telemetry();
        let moved_pptx_preview =
            session_b_v2.read_packed_preview("Projects/Archive/roadmap.pptx")?;
        assert_eq!(preview_access_telemetry().original_bytes_read, 0);
        assert!(!moved_pptx_preview.bytes.is_empty());

        let g_del_xlsx = session_a.execute(Action::List)?["profile"]["generation"]
            .as_u64()
            .unwrap();
        fs::remove_file(docs_a.join("metrics.xlsx"))?;
        session_a.execute(Action::Delete {
            path: "Projects/Docs/metrics.xlsx".into(),
            expected: g_del_xlsx,
        })?;
        reset_preview_access_telemetry();
        assert!(session_b_v2
            .read_packed_preview("Projects/Docs/metrics.xlsx")
            .is_err());
        assert_eq!(preview_access_telemetry().pack_range_requests, 0);

        let summary_after = session_b_v2.inspect_preview_pack_summary()?;
        assert!(
            !summary_after["prune_plan"]["whole_dead"]
                .as_array()
                .unwrap()
                .is_empty(),
            "superseded v1 pack must be marked whole_dead in global_prune_plan"
        );
        Ok(serde_json::json!({
            "status": "PASS",
            "worker_sha256": shared_grant.package_digest,
            "per_type_v1": per_type_rows,
            "v2_decoded_sha256": decoded_digests,
            "pack_summary": summary_after,
        }))
    })();

    deployment.teardown()?;
    let report = result?;
    if let Some(p) = out_report {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, serde_json::to_vec_pretty(&report)?)?;
    }
    println!("TASK_D_REAL_WORKER_SIX_FORMAT_MATRIX_PASS={}", serde_json::to_string(&report)?);
    Ok(())
}

#[cfg(windows)]
#[test]
#[ignore = "explicit two-device Device A / Device B acceptance driver"]
fn two_device_role_driver() -> Result<()> {
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
    let role = std::env::var("CLOUDSYNC_TASK_D_ROLE")
        .context("CLOUDSYNC_TASK_D_ROLE (device_a_publish | device_b_verify | device_b_preview_only | device_b_serve_http) required")?;
    let bundle_dir = PathBuf::from(
        std::env::var_os("CLOUDSYNC_TASK_D_BUNDLE_DIR")
            .context("CLOUDSYNC_TASK_D_BUNDLE_DIR required")?,
    );
    let master = std::env::var("CLOUDSYNC_TASK_D_SHARED_MASTER")
        .unwrap_or_else(|_| "CloudSync-TaskD-TwoDevice-SharedMaster-20261227".into());

    match role.as_str() {
        "device_a_publish" => {
            #[cfg(not(feature = "resident-preview-worker"))]
            anyhow::bail!("device_a_publish requires --features resident-preview-worker");
            #[cfg(feature = "resident-preview-worker")]
            {
                use cloudsync::managed_local_profile::resident_owner::{
                    QualifiedWorkerDeployment, WorkerResourceBudgets,
                };
                let worker_exe = PathBuf::from(
                    std::env::var_os("CLOUDSYNC_TASK_D_WORKER_EXE")
                        .context("CLOUDSYNC_TASK_D_WORKER_EXE required")?,
                );
                let media_v1_dir = PathBuf::from(
                    std::env::var_os("CLOUDSYNC_TASK_D_MEDIA_V1_DIR")
                        .context("CLOUDSYNC_TASK_D_MEDIA_V1_DIR required")?,
                );
                ensure!(
                    fs::symlink_metadata(&bundle_dir).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                    "Device A bundle must be a fresh path; existing content is retained"
                );
                fs::create_dir_all(&bundle_dir)?;
                let bundle_dir = bundle_dir.canonicalize()?;
                let repo = bundle_dir.join("repo");
                let thumbs_a = bundle_dir.join("device-a-thumbnails");
                fs::create_dir_all(&thumbs_a)?;

                let local_scratch = tempfile::Builder::new()
                    .prefix("taskd-deva-local-")
                    .tempdir()?;
                let scratch = local_scratch.path().canonicalize()?;
                let ws_a = scratch.join("workspace-a");
                let st_a = scratch.join("state-a");
                let deploy_dir = scratch.join("worker-deploy");
                fs::create_dir_all(&ws_a)?;
                fs::create_dir_all(&deploy_dir)?;

                let init = with_master(&master, || {
                    run(
                        &st_a,
                        Action::Init {
                            workspace: ws_a.clone(),
                            repository: repo.clone(),
                            compression: ManagedCompression::Zstd,
                            content_crypt: true,
                        },
                    )
                })?;
                let repo_id = init["repository_id"].as_str().unwrap().to_owned();
                let docs_a = ws_a.join("Projects").join("Docs");
                fs::create_dir_all(&docs_a)?;

                let mut orig_meta = Vec::new();
                for (fmt_label, name) in ORDERED_ACCEPTANCE_FILES {
                    let data = fs::read(media_v1_dir.join(name))?;
                    orig_meta.push((
                        fmt_label.to_owned(),
                        name.to_owned(),
                        data.len() as u64,
                        sha256_hex(&data),
                    ));
                    fs::write(docs_a.join(name), &data)?;
                }

                let worker_raw = fs::read(&worker_exe)?;
                let worker_sha = sha256_hex(&worker_raw);
                let worker_len = worker_raw.len() as u64;
                let profile_tag = format!(
                    "Dot.CloudSync.DevA.{:08x}",
                    std::process::id() ^ 0xA11C_E001
                );
                let shared_scope = blake3::hash(b"CloudSync/TaskD/TwoDevice/scope-v1")
                    .to_hex()
                    .to_string();
                let shared_policy = blake3::hash(b"CloudSync/TaskD/TwoDevice/policy-v1")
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

                let manifest_out = (|| -> Result<DeviceABundleManifest> {
                    let gate = RevocationGate::new();
                    let sync_res = with_master(&master, || {
                        let s = ManagedSession::open_with_preview_host(
                            &st_a,
                            Box::new(deployment.host(gate.clone())?),
                        )?;
                        s.execute(Action::SyncOnceWithPreviews)
                    })?;
                    ensure!(
                        sync_res["uploaded"] == 6 && sync_res["previews"]["published"] == 6,
                        "Device A publish incomplete: {sync_res}"
                    );
                    let session_a = with_master(&master, || {
                        ManagedSession::open_with_preview_host(
                            &st_a,
                            Box::new(deployment.host(gate.clone())?),
                        )
                    })?;
                    let pack_summary = session_a.inspect_preview_pack_summary()?;
                    let mut files = Vec::new();
                    for (fmt_label, name, orig_len, orig_sha) in orig_meta {
                        let rel = format!("Projects/Docs/{name}");
                        let prev = session_a.read_packed_preview(&rel)?;
                        fs::write(thumbs_a.join(format!("{name}.preview.png")), &prev.bytes)?;
                        let entry = pack_summary["entries"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|e| e["live_path"].as_str() == Some(rel.as_str()))
                            .context("missing pack entry on Device A")?;
                        files.push(PublishedFileExpectation {
                            format: fmt_label,
                            relative_path: rel,
                            original_bytes: orig_len,
                            original_sha256: orig_sha,
                            device_a_preview_png_bytes: prev.bytes.len(),
                            device_a_preview_sha256: sha256_hex(&prev.bytes),
                            device_a_preview_width: prev.width,
                            device_a_preview_height: prev.height,
                            pack_id: entry["pack_id"].as_str().unwrap().to_owned(),
                            pack_total_bytes: entry["pack_len"].as_u64().unwrap(),
                            pack_record_offset: entry["offset"].as_u64().unwrap(),
                            pack_record_stored_bytes: entry["stored_len"].as_u64().unwrap(),
                        });
                    }
                    Ok(DeviceABundleManifest {
                        schema: 1,
                        device_a_hostname: std::env::var("COMPUTERNAME")
                            .unwrap_or_else(|_| "DeviceA".into()),
                        device_a_os: std::env::var("OS").unwrap_or_else(|_| "Windows_NT".into()),
                        device_a_machine_proof: physical_machine_proof(&repo_id).ok(),
                        repository_id: repo_id,
                        catalog_generation: pack_summary["catalog_generation"].as_u64().unwrap(),
                        pack_generation: pack_summary["pack_generation"].as_u64().unwrap(),
                        worker_exe_bytes: worker_len,
                        worker_exe_sha256: worker_sha,
                        shared_grant,
                        files,
                    })
                })();
                deployment.teardown()?;
                let manifest_out = manifest_out?;
                fs::write(
                    bundle_dir.join("device-a-manifest.json"),
                    serde_json::to_vec_pretty(&manifest_out)?,
                )?;
                println!(
                    "TASK_D_DEVICE_A_PUBLISH_OK repo={} files=6 pack_gen={}",
                    repo.display(),
                    manifest_out.pack_generation
                );
            }
        }
        "device_b_verify" | "device_b_preview_only" => {
            let preview_only = role == "device_b_preview_only";
            let out_dir = PathBuf::from(
                std::env::var_os("CLOUDSYNC_TASK_D_DEVICE_B_OUT")
                    .context("CLOUDSYNC_TASK_D_DEVICE_B_OUT required")?,
            );
            if preview_only {
                ensure!(
                    fs::symlink_metadata(&out_dir).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                    "Device B preview-only output must be a fresh path"
                );
            }
            let bundle_dir = bundle_dir.canonicalize()?;
            let repo = bundle_dir.join("repo");
            let manifest_a: DeviceABundleManifest =
                serde_json::from_slice(&fs::read(bundle_dir.join("device-a-manifest.json"))?)?;
            let receiver_machine_proof = if preview_only {
                ensure!(manifest_a.schema == 1 && manifest_a.catalog_generation > 0
                    && manifest_a.pack_generation > 0, "physical manifest generation unavailable");
                verify_physical_manifest_inventory(&manifest_a.files)?;
                let proof = physical_machine_proof(&manifest_a.repository_id)?;
                verify_distinct_machine_proof(manifest_a.device_a_machine_proof.as_deref(), &proof)?;
                Some(proof)
            } else { None };
            fs::create_dir_all(&out_dir)?;
            let out_dir = out_dir.canonicalize()?;

            let local_b = tempfile::Builder::new()
                .prefix("taskd-devb-local-")
                .tempdir()?;
            let root_b = local_b.path().canonicalize()?;
            let ws_b = root_b.join("workspace-b");
            let st_b = root_b.join("state-b");
            let srv_st_b = root_b.join("server-state-b");
            fs::create_dir_all(&ws_b)?;
            fs::create_dir_all(&srv_st_b)?;

            let attached = with_master(&master, || {
                run(
                    &st_b,
                    Action::Attach {
                        workspace: ws_b.clone(),
                        repository: repo.clone(),
                    },
                )
            })?;
            if preview_only {
                ensure!(attached["repository_id"].as_str() == Some(manifest_a.repository_id.as_str())
                    && attached["generation"].as_u64() == Some(manifest_a.catalog_generation),
                    "physical snapshot authenticated catalog differs from publisher manifest");
            }

            let thumbs_b = out_dir.join("device-b-thumbnails");
            fs::create_dir_all(&thumbs_b)?;

            let mut file_reports = Vec::new();
            for f in &manifest_a.files {
                let gate = RevocationGate::new();
                let session_cold = with_master(&master, || {
                    ManagedSession::open_with_preview_host_and_gate(
                        &st_b,
                        Box::new(ReadOnlyResidentPreviewHost::new(
                            manifest_a.shared_grant.clone(),
                            gate.clone(),
                        )?),
                        gate.clone(),
                    )
                })?;

                if preview_only && file_reports.is_empty() {
                    reset_preview_access_telemetry();
                    let summary = session_cold.inspect_preview_pack_summary()?;
                    let graph_telemetry = preview_access_telemetry();
                    ensure!(graph_telemetry.original_open_attempts == 0 && graph_telemetry.original_bytes_read == 0,
                        "physical snapshot pack inspection touched original content");
                    ensure!(summary["repository_id"].as_str() == Some(manifest_a.repository_id.as_str())
                        && summary["catalog_generation"].as_u64() == Some(manifest_a.catalog_generation)
                        && summary["pack_generation"].as_u64() == Some(manifest_a.pack_generation),
                        "physical snapshot authenticated pack generation differs");
                    let entries = summary["entries"].as_array().context("physical snapshot pack entries unavailable")?;
                    for expected in &manifest_a.files {
                        let mut hits = entries.iter().filter(|e| e["live_path"].as_str() == Some(expected.relative_path.as_str()));
                        let row = hits.next().context("physical snapshot pack entry missing")?;
                        ensure!(hits.next().is_none() && row["pack_id"].as_str() == Some(expected.pack_id.as_str())
                            && row["pack_len"].as_u64() == Some(expected.pack_total_bytes)
                            && row["offset"].as_u64() == Some(expected.pack_record_offset)
                            && row["stored_len"].as_u64() == Some(expected.pack_record_stored_bytes),
                            "physical snapshot authenticated pack placement differs");
                    }
                }
                let caps = session_cold.packed_preview_capabilities()?;
                ensure!(caps["schema"] == 1 && caps["read_only"] == true, "unexpected preview capabilities: {caps}");
                let deploy_status = session_cold.native_preview_deployment_status()?;
                ensure!(deploy_status["schema"] == 1 && deploy_status["native_worker_ready"] == false, "unexpected deploy status: {deploy_status}");

                reset_preview_access_telemetry();
                let t0 = Instant::now();
                let cold = session_cold.read_packed_preview(&f.relative_path)?;
                let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let cold_tel = preview_access_telemetry();
                ensure!(
                    cold_tel.original_open_attempts == 0 && cold_tel.original_bytes_read == 0,
                    "Device B cold preview touched original object for {}",
                    f.relative_path
                );
                let got_thumb_sha = sha256_hex(&cold.bytes);
                ensure!(
                    got_thumb_sha == f.device_a_preview_sha256,
                    "Device B preview digest mismatch vs Device A for {}",
                    f.relative_path
                );
                let catalog = session_cold.execute(Action::List)?;
                let current = catalog["files"].as_array()
                    .context("Device B authenticated catalog files unavailable")?
                    .iter().find(|row| row["path"].as_str() == Some(f.relative_path.as_str()))
                    .context("Device B authenticated catalog entry unavailable")?;
                let decoded = image::load_from_memory_with_format(&cold.bytes, image::ImageFormat::Png)?;
                ensure!(
                    cold.version.size == f.original_bytes
                        && current["size"].as_u64() == Some(f.original_bytes)
                        && current["digest"].as_str() == Some(cold.version.hash.as_str())
                        && cold.width == f.device_a_preview_width
                        && cold.height == f.device_a_preview_height
                        && decoded.width() == cold.width
                        && decoded.height() == cold.height,
                    "Device B packed preview authenticated source version or PNG dimensions differ"
                );

                reset_preview_access_telemetry();
                let t1 = Instant::now();
                let warm = session_cold.read_packed_preview(&f.relative_path)?;
                let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;
                let warm_tel = preview_access_telemetry();
                ensure!(warm.bytes == cold.bytes && warm_tel.original_bytes_read == 0, "warm mismatch");

                reset_preview_access_telemetry();
                let wire = session_cold.read_packed_preview_json(&f.relative_path)?;
                let wire_tel = preview_access_telemetry();
                ensure!(
                    wire["schema"] == 1
                        && wire["source"] == "cloud"
                        && wire["width"] == cold.width
                        && wire["height"] == cold.height
                        && wire_tel.original_bytes_read == 0,
                    "wire preview JSON mismatch for {}",
                    f.relative_path
                );

                let (_, http206) = verify_http_206_pack_range_fetch(
                    &repo,
                    &f.pack_id,
                    f.pack_record_offset,
                    f.pack_record_stored_bytes,
                    manifest_a.pack_generation,
                )?;
                ensure!(http206.status_206_count == 1, "expected 1 HTTP 206 range fetch");

                let leaf = Path::new(&f.relative_path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy();
                fs::write(thumbs_b.join(format!("{leaf}.preview.png")), &cold.bytes)?;

                gate.revoke();
                reset_preview_access_telemetry();
                let after_revoke = session_cold.read_packed_preview(&f.relative_path);
                let wire_after_revoke = session_cold.read_packed_preview_json(&f.relative_path);
                let rev_tel = preview_access_telemetry();
                ensure!(
                    after_revoke.is_err() && wire_after_revoke.is_err(),
                    "format {} must fail after session/grant revoke",
                    f.format
                );
                ensure!(
                    rev_tel.pack_range_requests == 0 && rev_tel.original_open_attempts == 0,
                    "revoked read issued range or original request for {}",
                    f.format
                );
                let revoked_denied = true;
                file_reports.push(serde_json::json!({
                    "format": f.format,
                    "relative_path": f.relative_path,
                    "original_bytes": f.original_bytes,
                    "original_sha256_expected": f.original_sha256,
                    "original_bytes_read_during_preview": cold_tel.original_bytes_read,
                    "pack_id": f.pack_id,
                    "pack_total_bytes": f.pack_total_bytes,
                    "pack_record_offset": f.pack_record_offset,
                    "pack_range_bytes_read": cold_tel.pack_range_bytes_read,
                    "manifest_bytes_read": cold_tel.manifest_bytes_read,
                    "http_206_range_bytes": http206.range_bytes,
                    "http_206_range_header": http206.range_header,
                    "preview_png_bytes": cold.bytes.len(),
                    "preview_sha256": got_thumb_sha,
                    "preview_version_hash": cold.version.hash,
                    "preview_version_size": cold.version.size,
                    "preview_width": cold.width,
                    "preview_height": cold.height,
                    "cold_read_ms": cold_ms,
                    "cache_hit_ms": warm_ms,
                    "grant_revocation_denied": revoked_denied,
                    "revocation_range_reads": rev_tel.pack_range_requests,
                    "native_worker_status_on_device_b": deploy_status["native_worker_status"],
                }));
            }

            let token = "taskD-device-b-loopback-token-20261227";
            let server_b = Server::open(&ws_b, &srv_st_b, token.into())?;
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
                Some("task-d-devb-http"),
                http_gate.clone(),
            )?;
            let logout = http_host.logout_handle();
            let router = http_host.router();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            let http_cache_ms = rt.block_on(async {
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
                let base_url = format!("http://{}", listener.local_addr()?);
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                let srv_task = tokio::spawn(async move {
                    axum::serve(listener, router)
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
                let mut timings = BTreeMap::new();
                for f in &manifest_a.files {
                    let item = &snap["entries"][&f.relative_path];
                    reset_preview_access_telemetry();
                    let t_http = Instant::now();
                    let resp = client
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
                    let elapsed = t_http.elapsed().as_secs_f64() * 1000.0;
                    ensure!(
                        resp.headers()
                            .get("x-cloudsync-thumbnail-source")
                            .and_then(|v| v.to_str().ok())
                            == Some("managed"),
                        "missing managed source header"
                    );
                    let body = resp.bytes().await?;
                    ensure!(sha256_hex(&body) == f.device_a_preview_sha256, "HTTP thumbnail hash mismatch");
                    ensure!(preview_access_telemetry().original_bytes_read == 0, "HTTP touched original");
                    timings.insert(f.format.clone(), elapsed);
                }
                http_gate.revoke();
                logout.revoke();
                for f in &manifest_a.files {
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
                    ensure!(denied.status().as_u16() == 404, "expected 404 after logout");
                    ensure!(preview_access_telemetry().pack_range_requests == 0, "expected 0 range reads");
                }
                drop(client);
                let _ = tx.send(());
                srv_task.await??;
                Ok::<BTreeMap<String, f64>, anyhow::Error>(timings)
            })?;

            ensure!(
                !ws_b.join("Projects").exists(),
                "Device B workspace must still have zero downloaded files after all preview tests"
            );

            if !preview_only {
                let sync_b = with_master(&master, || run(&st_b, Action::SyncOnce))?;
                ensure!(sync_b["downloaded"] == 6, "Device B expected 6 decoded files");
            }
            for (idx, f) in manifest_a.files.iter().enumerate() {
                file_reports[idx]["http_thumbnail_ms"] = serde_json::json!(http_cache_ms.get(&f.format));
                file_reports[idx]["http_logout_revocation_status"] = serde_json::json!(404);
                if !preview_only {
                    let mut disk_path = ws_b.clone();
                    disk_path.extend(f.relative_path.split('/'));
                    let restored = fs::read(&disk_path)?;
                    let restored_sha = sha256_hex(&restored);
                    ensure!(
                        restored.len() as u64 == f.original_bytes && restored_sha == f.original_sha256,
                        "Device B restored SHA-256 mismatch for {}",
                        f.relative_path
                    );
                    file_reports[idx]["restored_bytes"] = serde_json::json!(restored.len());
                    file_reports[idx]["restored_sha256"] = serde_json::json!(restored_sha);
                    file_reports[idx]["restored_matches_device_a"] = serde_json::json!(true);
                }
            }
            if preview_only {
                ensure!(!ws_b.join("Projects").exists(), "preview-only Device B must never hydrate originals");
            }

            let mut receipt = serde_json::json!({
                "schema": 1,
                "status": "PASS",
                "device_a_hostname": manifest_a.device_a_hostname,
                "device_b_hostname": std::env::var("COMPUTERNAME").unwrap_or_else(|_| "DeviceB".into()),
                "repository_id": manifest_a.repository_id,
                "catalog_generation": manifest_a.catalog_generation,
                "pack_generation": manifest_a.pack_generation,
                "local_worker_present_on_device_b": false,
                "preview_only": preview_only,
                "original_hydration_performed": !preview_only,
                "files": file_reports,
            });
            if preview_only {
                receipt["physical_distinct_installations"] = serde_json::json!(true);
                receipt["device_a_machine_proof"] = serde_json::json!(manifest_a.device_a_machine_proof);
                receipt["device_b_machine_proof"] = serde_json::json!(receiver_machine_proof);
            }
            fs::write(
                out_dir.join("device-b-receipt.json"),
                serde_json::to_vec_pretty(&receipt)?,
            )?;
            println!(
                "TASK_D_DEVICE_B_VERIFY_OK host={} files=6 original_preview_reads=0",
                receipt["device_b_hostname"]
            );
        }
        "device_b_serve_http" => {
            let ready_file = PathBuf::from(
                std::env::var_os("CLOUDSYNC_TASK_D_HTTP_READY_FILE")
                    .context("CLOUDSYNC_TASK_D_HTTP_READY_FILE required")?,
            );
            let stop_file = PathBuf::from(
                std::env::var_os("CLOUDSYNC_TASK_D_HTTP_STOP_FILE")
                    .context("CLOUDSYNC_TASK_D_HTTP_STOP_FILE required")?,
            );
            let revoke_file = std::env::var_os("CLOUDSYNC_TASK_D_HTTP_REVOKE_FILE").map(PathBuf::from);
            let ws_b = PathBuf::from(
                std::env::var_os("CLOUDSYNC_TASK_D_WORKSPACE_B")
                    .context("CLOUDSYNC_TASK_D_WORKSPACE_B required")?,
            );
            let srv_st_b = PathBuf::from(
                std::env::var_os("CLOUDSYNC_TASK_D_SERVER_STATE_B")
                    .context("CLOUDSYNC_TASK_D_SERVER_STATE_B required")?,
            );
            let st_b = PathBuf::from(
                std::env::var_os("CLOUDSYNC_TASK_D_MANAGED_STATE_B")
                    .context("CLOUDSYNC_TASK_D_MANAGED_STATE_B required")?,
            );
            let token = std::env::var("CLOUDSYNC_TASK_D_HTTP_TOKEN")
                .context("CLOUDSYNC_TASK_D_HTTP_TOKEN required")?;
            let profile_name = std::env::var("CLOUDSYNC_TASK_D_HTTP_PROFILE")
                .unwrap_or_else(|_| "taskd-devb".into());
            let bundle_dir = bundle_dir.canonicalize()?;
            let repo = bundle_dir.join("repo");
            let manifest_a: DeviceABundleManifest =
                serde_json::from_slice(&fs::read(bundle_dir.join("device-a-manifest.json"))?)?;

            fs::create_dir_all(&ws_b)?;
            fs::create_dir_all(&srv_st_b)?;
            with_master(&master, || {
                run(
                    &st_b,
                    Action::Attach {
                        workspace: ws_b.clone(),
                        repository: repo.clone(),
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
            let router = http_host.router();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;
            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
                let port = listener.local_addr()?.port();
                let ready_json = serde_json::json!({
                    "version": 1,
                    "port": port,
                    "pid": std::process::id(),
                    "profile": profile_name,
                    "root": ws_b.canonicalize()?.to_string_lossy(),
                });
                fs::write(&ready_file, serde_json::to_vec_pretty(&ready_json)?)?;
                reset_preview_access_telemetry();
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                let srv_task = tokio::spawn(async move {
                    axum::serve(listener, router)
                        .with_graceful_shutdown(async {
                            let _ = rx.await;
                        })
                        .await
                });
                let mut revoked = false;
                while !stop_file.exists() {
                    if !revoked {
                        if let Some(rf) = &revoke_file {
                            if rf.exists() {
                                http_gate.revoke();
                                logout.revoke();
                                revoked = true;
                                let _ = fs::write(
                                    rf.with_extension("ack"),
                                    serde_json::to_vec(&preview_access_telemetry())?,
                                );
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                let final_tel = preview_access_telemetry();
                let _ = fs::write(
                    stop_file.with_extension("telemetry.json"),
                    serde_json::to_vec_pretty(&final_tel)?,
                );
                let _ = tx.send(());
                let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
                Ok::<(), anyhow::Error>(())
            })?;
        }
        other => anyhow::bail!("unknown CLOUDSYNC_TASK_D_ROLE: {other}"),
    }
    Ok(())
}
