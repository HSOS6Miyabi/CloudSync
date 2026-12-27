//! Pure in-library preprocessor policy and reference wire-format tests.
//! Synthetic bytes only; no preview worker grant, renderer, provider,
//! shell, network, external rclone/OpenList binary, or account is used.

use anyhow::{anyhow, Result};
use cloudsync::{
    allow_roots::Binding,
    processor_policy::{self, Compression, Effective, Kind, NameMode, Patch, Policy, Rule},
};
use std::io::Cursor;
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
    println!(
        "TASK_D_IN_LIBRARY_REFERENCE_PASS types=4 zstd_mode=4 rclone_crypt_magic=1 compress_before_encrypt=1 wrong_key_refused=4 external_binary=false renderer=false"
    );
    Ok(())
}
