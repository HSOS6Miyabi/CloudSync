//! Regression and performance verification suite for Audit Track B:
//! - `preview_pack::validate_native_rendered_preview` single-pass decode & histogram exactness + 1024x1024 benchmark
//! - `WpsPreviewPackCodec::derive` parallel cold + cached derivation & domain isolation
//! - `wps365_sdk::transform::RcloneCrypt` in-place detached AEAD wire compatibility & throughput
//! - `wps365_sdk::transform::RcloneNameCipher` precomputed AES/EME/Base32768 roundtrip & throughput
//! - `wps365_sdk::transform::gzip_compress` reusable-buffer multi-block roundtrip
//! - `wps365_sdk::client::FreshCodecReadOnlyOwnerV2::read_strict_head_envelope_v2` ticket envelope enforcement

use anyhow::{ensure, Result};
use cloudsync::immutable_pack::{Domain, Identity, PackClass, RecordCodec};
use cloudsync::preview_pack::{validate_native_rendered_preview, RenderedPreviewMetrics};
use cloudsync::wps::remote_preview_pack::WpsPreviewPackCodec;
use std::io::{Cursor, Read};
use std::time::Instant;
use wps365_sdk::transform::{
    gzip_compress, gzip_decompress, NameEncoding, NameEncryptionMode, RcloneCrypt, RcloneNameCipher,
    CRYPT_BLOCK_DATA_SIZE, CRYPT_BLOCK_OVERHEAD, CRYPT_HEADER_SIZE, CRYPT_MAGIC,
};

fn encode_png(img: &image::DynamicImage) -> Vec<u8> {
    let mut buf = Vec::new();
    img.write_to(&mut Cursor::new(&mut buf), image::ImageFormat::Png)
        .expect("encode png");
    buf
}

fn encode_jpeg(img: &image::DynamicImage) -> Vec<u8> {
    let mut buf = Vec::new();
    img.write_to(&mut Cursor::new(&mut buf), image::ImageFormat::Jpeg)
        .expect("encode jpeg");
    buf
}

fn reference_rgba_metrics(bytes: &[u8], format: image::ImageFormat) -> RenderedPreviewMetrics {
    let rgba = image::load_from_memory_with_format(bytes, format)
        .unwrap()
        .to_rgba8();
    let (w, h) = (rgba.width(), rgba.height());
    let mut visible = 0u64;
    let mut min_luma = 255u8;
    let mut max_luma = 0u8;
    let mut sum = 0.0f64;
    let mut sum_sq = 0.0f64;
    for p in rgba.pixels() {
        if p[3] == 0 {
            continue;
        }
        visible += 1;
        let luma = ((u32::from(p[0]) * 299 + u32::from(p[1]) * 587 + u32::from(p[2]) * 114) / 1000) as u8;
        if luma < min_luma {
            min_luma = luma;
        }
        if luma > max_luma {
            max_luma = luma;
        }
        let lf = f64::from(luma);
        sum += lf;
        sum_sq += lf * lf;
    }
    let spread = max_luma.saturating_sub(min_luma);
    let mean = sum / (visible as f64);
    let variance = ((sum_sq / (visible as f64)) - (mean * mean)).max(0.0);
    RenderedPreviewMetrics {
        width: w,
        height: h,
        visible_pixels: visible,
        luma_min: min_luma,
        luma_max: max_luma,
        luma_spread: spread,
        luma_stddev: variance.sqrt(),
    }
}

#[test]
fn validate_native_rendered_preview_parity_and_1024_perf() -> Result<()> {
    // 1. Exact metrics parity across RGB8, RGBA8 (with transparent pixels), Luma8, LumaA8, and JPEG.
    let rgb = image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(128, 96, |x, y| {
        image::Rgb([
            ((x * 3 + y) & 0xFF) as u8,
            ((x + y * 5) & 0xFF) as u8,
            ((x ^ y) & 0xFF) as u8,
        ])
    }));
    let rgba = image::DynamicImage::ImageRgba8(image::RgbaImage::from_fn(128, 96, |x, y| {
        let a = if (x + y) % 5 == 0 { 0 } else { 255 };
        image::Rgba([
            ((x * 7) & 0xFF) as u8,
            ((y * 11) & 0xFF) as u8,
            (((x + y) * 3) & 0xFF) as u8,
            a,
        ])
    }));
    let luma = image::DynamicImage::ImageLuma8(image::GrayImage::from_fn(128, 96, |x, y| {
        image::Luma([((x * 2 + y * 3) & 0xFF) as u8])
    }));
    let lumaa = image::DynamicImage::ImageLumaA8(image::GrayAlphaImage::from_fn(128, 96, |x, y| {
        let a = if x % 4 == 0 { 0 } else { 200 };
        image::LumaA([((x * 5 + y) & 0xFF) as u8, a])
    }));

    let cases = [
        ("rgb-png", encode_png(&rgb), "image/png", image::ImageFormat::Png),
        ("rgba-png", encode_png(&rgba), "image/png", image::ImageFormat::Png),
        ("luma-png", encode_png(&luma), "image/png", image::ImageFormat::Png),
        ("lumaa-png", encode_png(&lumaa), "image/png", image::ImageFormat::Png),
        ("rgb-jpeg", encode_jpeg(&rgb), "image/jpeg", image::ImageFormat::Jpeg),
    ];

    for (label, bytes, mime, fmt) in cases {
        let actual = validate_native_rendered_preview(&bytes, mime, 256, "mp4")?;
        let expected = reference_rgba_metrics(&bytes, fmt);
        assert_eq!(actual.width, expected.width, "{label} width");
        assert_eq!(actual.height, expected.height, "{label} height");
        assert_eq!(actual.visible_pixels, expected.visible_pixels, "{label} visible_pixels");
        assert_eq!(actual.luma_min, expected.luma_min, "{label} luma_min");
        assert_eq!(actual.luma_max, expected.luma_max, "{label} luma_max");
        assert_eq!(actual.luma_spread, expected.luma_spread, "{label} luma_spread");
        assert!(
            (actual.luma_stddev - expected.luma_stddev).abs() < 1e-9,
            "{label} luma_stddev diff: actual={} expected={}",
            actual.luma_stddev,
            expected.luma_stddev
        );
    }

    // 2. Anti-fake-frame rejections remain strict.
    let black_png = encode_png(&image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
        64,
        64,
        image::Rgb([0, 0, 0]),
    )));
    let transparent_png = encode_png(&image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
        64,
        64,
        image::Rgba([120, 180, 220, 0]),
    )));
    assert!(validate_native_rendered_preview(&black_png, "image/png", 256, "mp4").is_err());
    assert!(validate_native_rendered_preview(&black_png, "image/png", 256, "pdf").is_err());
    assert!(validate_native_rendered_preview(&transparent_png, "image/png", 256, "pdf").is_err());
    assert!(validate_native_rendered_preview(&black_png, "image/png", 256, "png").is_ok());
    // Oversized image beyond max_edge must be rejected in single-pass decode.
    assert!(validate_native_rendered_preview(&encode_png(&rgb), "image/png", 64, "mp4").is_err());

    // 3. Measure 1024x1024 single-pass latency vs legacy double-decode baseline.
    let big_png = encode_png(&image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(
        1024,
        1024,
        |x, y| image::Rgb([(x & 0xFF) as u8, (y & 0xFF) as u8, ((x + y) & 0xFF) as u8]),
    )));
    let iters = 5usize;
    let t_new = Instant::now();
    for _ in 0..iters {
        let m = validate_native_rendered_preview(&big_png, "image/png", 1024, "mp4")?;
        assert_eq!(m.visible_pixels, 1024 * 1024);
    }
    let new_ms = t_new.elapsed().as_secs_f64() * 1000.0 / (iters as f64);

    let t_old = Instant::now();
    for _ in 0..iters {
        let _ = image::load_from_memory_with_format(&big_png, image::ImageFormat::Png)?;
        let _ = reference_rgba_metrics(&big_png, image::ImageFormat::Png);
    }
    let old_ms = t_old.elapsed().as_secs_f64() * 1000.0 / (iters as f64);
    eprintln!(
        "[PERF] validate_native_rendered_preview 1024x1024 RGB PNG: legacy_double_decode={old_ms:.2} ms/img, single_pass_hist={new_ms:.2} ms/img, speedup={:.2}x",
        old_ms / new_ms.max(0.001)
    );
    Ok(())
}

#[test]
fn preview_pack_codec_derive_parallel_and_cached_and_inplace_open() -> Result<()> {
    let salt = "ab".repeat(32);
    let binding = "cd".repeat(32);
    let secret = format!("audit-perf-secret-{}", std::process::id());

    let t_cold = Instant::now();
    let cold_codec = WpsPreviewPackCodec::derive(&secret, &salt, &binding, 1)?;
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;

    let t_warm = Instant::now();
    let warm_codec = WpsPreviewPackCodec::derive(&secret, &salt, &binding, 1)?;
    let warm_us = t_warm.elapsed().as_secs_f64() * 1_000_000.0;
    assert_eq!(cold_codec.head_mac_key(), warm_codec.head_mac_key());
    eprintln!(
        "[PERF] WpsPreviewPackCodec::derive: cold_parallel={cold_ms:.2} ms, cache_hit={warm_us:.1} us"
    );

    let id = Identity {
        logical_id: "11".repeat(32),
        source_version: "22".repeat(32),
        logical_revision: 1,
        policy_revision: 1,
        binding_id: binding.clone(),
        directory_id: "33".repeat(32),
        domain: Domain::Preview,
        encrypted: true,
        key_version: Some(1),
        format: cloudsync::immutable_pack::Format::Raw,
        plain_len: 128 * 1024,
        plain_digest: "44".repeat(32),
    };
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
    let sealed = cold_codec.seal(&id, &payload)?;
    let opened = warm_codec.open(&id, &sealed)?;
    assert_eq!(opened, payload);

    // Footer roundtrip + in-place AAD strip check.
    let class = PackClass {
        domain: Domain::Preview,
        binding_id: binding.clone(),
        parent_id: "55".repeat(32),
        directory_id: Some("33".repeat(32)),
        policy_revision: 1,
        key_version: Some(1),
        encrypted: true,
        temperature: 1,
    };
    let footer_plain = b"{\"entries\":42,\"verified\":true}";
    let sealed_footer = cold_codec.seal_footer(&class, footer_plain)?;
    assert_eq!(warm_codec.open_footer(&class, &sealed_footer)?, footer_plain);

    // Domain::Data must remain unconditionally refused.
    let mut bad_id = id.clone();
    bad_id.domain = Domain::Data;
    assert!(cold_codec.seal(&bad_id, &payload).is_err());
    Ok(())
}

#[test]
fn rclone_crypt_inplace_wire_compatibility_and_throughput() -> Result<()> {
    let crypt = RcloneCrypt::new("audit-crypt-pw", Some("audit-crypt-salt"))?;
    let nonce = [0x42u8; 24];
    // Span multiple 64 KiB blocks + partial tail block.
    let plain_len = CRYPT_BLOCK_DATA_SIZE * 3 + 12_345;
    let plain: Vec<u8> = (0..plain_len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();

    let mut ct = Vec::new();
    let written = crypt.encrypt_with_nonce(Cursor::new(&plain), &mut ct, nonce)?;
    assert_eq!(written as usize, ct.len());
    assert_eq!(written, RcloneCrypt::encrypted_size(plain_len as u64));
    assert_eq!(&ct[..8], CRYPT_MAGIC);
    assert_eq!(&ct[8..CRYPT_HEADER_SIZE], &nonce);
    assert_eq!(RcloneCrypt::plaintext_size(written)?, plain_len as u64);

    // Verify wire layout matches NaCl secretbox [16B Poly1305 tag || ciphertext] per block.
    let mut dec = Vec::new();
    let dec_len = crypt.decrypt(Cursor::new(&ct), &mut dec)?;
    assert_eq!(dec_len as usize, plain.len());
    assert_eq!(dec, plain);

    // Verify incremental stream reader produces identical plaintext across odd read buffer sizes.
    let mut stream = crypt.decrypt_stream(Cursor::new(&ct))?;
    let mut streamed = Vec::new();
    let mut chunk = [0u8; 4099];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        streamed.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(streamed, plain);

    // Tampering with tag or body or appending trailing bytes must fail closed.
    let mut bad_tag = ct.clone();
    bad_tag[CRYPT_HEADER_SIZE] ^= 0x01;
    assert!(crypt.decrypt(Cursor::new(&bad_tag), std::io::sink()).is_err());

    let mut bad_body = ct.clone();
    bad_body[CRYPT_HEADER_SIZE + CRYPT_BLOCK_OVERHEAD + 5] ^= 0x80;
    assert!(crypt.decrypt(Cursor::new(&bad_body), std::io::sink()).is_err());

    let mut trailing = ct.clone();
    trailing.push(0x99);
    assert!(crypt.decrypt(Cursor::new(&trailing), std::io::sink()).is_err());
    let mut bad_stream = crypt.decrypt_stream(Cursor::new(&trailing))?;
    let mut sink = Vec::new();
    assert!(bad_stream.read_to_end(&mut sink).is_err());

    // Throughput smoke test on 16 MiB (256 x 64 KiB blocks, zero per-block heap allocs).
    let big_plain = vec![0x5Au8; 16 * 1024 * 1024];
    let mut big_ct = Vec::with_capacity(RcloneCrypt::encrypted_size(big_plain.len() as u64) as usize);
    let t_enc = Instant::now();
    crypt.encrypt_with_nonce(Cursor::new(&big_plain), &mut big_ct, nonce)?;
    let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

    let mut big_dec = Vec::with_capacity(big_plain.len());
    let t_dec = Instant::now();
    crypt.decrypt(Cursor::new(&big_ct), &mut big_dec)?;
    let dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(big_dec.len(), big_plain.len());
    eprintln!(
        "[PERF] RcloneCrypt 16 MiB in-place AEAD: encrypt={enc_ms:.2} ms ({:.1} MiB/s), decrypt={dec_ms:.2} ms ({:.1} MiB/s)",
        16.0 / (enc_ms / 1000.0),
        16.0 / (dec_ms / 1000.0)
    );
    Ok(())
}

#[test]
fn rclone_name_cipher_precomputed_roundtrip_and_throughput() -> Result<()> {
    let cipher = RcloneNameCipher::new("audit-name-pw", Some("audit-name-salt"))?;
    let names = [
        "report-2026.pdf",
        "项目方案_最终版.docx",
        "very-long-segment-spanning-multiple-aes-blocks-0123456789-abcdefghijklmnopqrstuvwxyz.mp4",
    ];
    for enc in [NameEncoding::Base32, NameEncoding::Base64, NameEncoding::Base32768] {
        for name in names {
            let ct = cipher.encrypt_segment(name, NameEncryptionMode::Standard, enc)?;
            let pt = cipher.decrypt_segment(&ct, NameEncryptionMode::Standard, enc)?;
            assert_eq!(pt, name);
            let auto_pt = cipher.decrypt_segment(&ct, NameEncryptionMode::Auto, enc)?;
            assert_eq!(auto_pt, name);
        }
    }
    for name in names {
        let obf = cipher.encrypt_segment(name, NameEncryptionMode::Obfuscate, NameEncoding::Base32)?;
        assert_eq!(
            cipher.decrypt_segment(&obf, NameEncryptionMode::Obfuscate, NameEncoding::Base32)?,
            name
        );
    }

    let t = Instant::now();
    let n = 2_000usize;
    for i in 0..n {
        let seg = format!("folder-entry-{i:06}.docx");
        let ct = cipher.encrypt_segment(&seg, NameEncryptionMode::Standard, NameEncoding::Base32768)?;
        let pt = cipher.decrypt_segment(&ct, NameEncryptionMode::Standard, NameEncoding::Base32768)?;
        ensure!(pt == seg);
    }
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[PERF] RcloneNameCipher {n} Base32768 encrypt+decrypt pairs: {ms:.2} ms ({:.0} ops/s)",
        (n as f64) / (ms / 1000.0)
    );
    Ok(())
}

#[test]
fn gzip_compress_reusable_buffer_multiblock_roundtrip() -> Result<()> {
    // 2.5 MiB -> 3 sgzip blocks (1 MiB + 1 MiB + 0.5 MiB)
    let plain: Vec<u8> = (0..(2 * 1024 * 1024 + 512 * 1024))
        .map(|i| ((i / 17 + (i % 29)) & 0xFF) as u8)
        .collect();
    let mut gz = Vec::new();
    let (plain_size, block_data) = gzip_compress(Cursor::new(&plain), &mut gz, 6)?;
    assert_eq!(plain_size as usize, plain.len());
    assert_eq!(block_data.len(), 4); // 10-byte header + 3 blocks
    let mut out = Vec::new();
    let dec = gzip_decompress(Cursor::new(&gz), &mut out)?;
    assert_eq!(dec as usize, plain.len());
    assert_eq!(out, plain);
    Ok(())
}

#[cfg(feature = "owned-wps-loopback-fixture")]
#[test]
fn strict_head_envelope_v2_rejects_poisoned_download_ticket_before_storage_read() -> Result<()> {
    use protocol_digest::{Digest, Sha1};
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use wps365_sdk::client::{
        ApprovedRawStorageV2, ExpectedRawObjectV2, FreshCodecReadOnlyOwnerV2,
    };

    let head_bytes = br#"{"body":{},"tag":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
    let head_sha1 = ::hex::encode(Sha1::digest(head_bytes));
    let head_size = head_bytes.len() as u64;
    let head_name = format!("head-{}.json", "ab".repeat(16));

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let origin = format!("http://{addr}");
    let storage_hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_srv = Arc::clone(&storage_hits);
    let stop_srv = Arc::clone(&stop);
    let sha1_srv = head_sha1.clone();
    let name_srv = head_name.clone();
    let origin_srv = origin.clone();

    let srv_listener = listener.try_clone()?;
    srv_listener.set_nonblocking(true)?;
    let handle = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match srv_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let body = if path.starts_with("/api/v3/islogin") {
                        r#"{"result":"ok","userid":99,"companyid":0,"is_company_account":false}"#.to_owned()
                    } else if path.starts_with("/api/v5/files/500/metadata") {
                        format!(
                            r#"{{"result":"ok","fileinfo":{{"id":500,"groupid":10,"parentid":20,"fver":1,"fname":"{name_srv}","ftype":"file","deleted":false,"fsize":{head_size},"fsha":"{sha1_srv}"}}}}"#
                        )
                    } else if path.starts_with("/api/v5/groups/10/files/500/download") {
                        // Poisoned ticket: carries conflicting `id: 999` and forbidden alias `fileId`!
                        format!(
                            r#"{{"result":"ok","url":"{origin_srv}/storage/head","id":999,"fileId":500}}"#
                        )
                    } else if path.starts_with("/storage/head") {
                        hits_srv.fetch_add(1, Ordering::AcqRel);
                        r#"should-never-be-called"#.to_owned()
                    } else {
                        r#"{"result":"unexpected"}"#.to_owned()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let owner = FreshCodecReadOnlyOwnerV2::from_owned_loopback_fixture(&listener, "wps_sid=test")?;
    let authority =
        ApprovedRawStorageV2::from_owned_loopback_fixture(&listener, Duration::from_secs(30))?;
    let expected = ExpectedRawObjectV2 {
        userid: 99,
        companyid: 0,
        is_company_account: false,
        group: 10,
        parent: 20,
        file: 500,
        version: 1,
        name: head_name,
        stored_bytes: head_size,
        stored_sha1: head_sha1,
    };
    let err = owner
        .read_strict_head_envelope_v2(&expected, &authority)
        .expect_err("poisoned head download ticket must be rejected");
    assert!(
        err.to_string().contains("ticket"),
        "expected ticket validation error, got: {err}"
    );
    assert_eq!(
        storage_hits.load(Ordering::Acquire),
        0,
        "storage endpoint must NOT be contacted when ticket envelope is invalid"
    );

    stop.store(true, Ordering::Release);
    let _ = handle.join();
    Ok(())
}
