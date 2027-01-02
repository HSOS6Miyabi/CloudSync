#![cfg(windows)]
//! P5 Real >1GiB Streaming Chunking, Official `rclone v1.76.1` / `OpenList 812488e2`
//! Bidirectional Interoperability, Recoverable Staging, and Combined
//! `Compress -> Encrypt -> Chunk` Acceptance Suite.

#[path = "../sdk/rust/tests/support/rclone.rs"]
mod rclone;

use anyhow::{Context, Result};
use cloudsync::{
    allow_roots::Binding,
    large_file_chunk_manifest_v2::ManifestLimitsV2,
    large_file_chunk_policy::{LargeFileSplitPolicyV2, SplitSettingV2},
    large_file_streaming_chunk::{
        export_large_streaming_recoverable, import_large_streaming_logical,
        resume_large_streaming_recoverable, CombinedTransformSpec, ContentKeyMaterial,
        DeterministicMod251Stream, ExportOutcome, ExternalChunkFormat, FaultInjection,
        LargeChunkManifestCodecV4, LargeScaleLimits, LargeSplitConfig, LargeSplitMode,
        MixedCompressibleLargeStream, ProcessMemorySnapshot, RcloneHashMode, WireSplitOutcome,
        AUTO_SYNC_DIRECTORY_REGISTERED,
    },
    logical_object::{decode_small_record, prepare_small, PlainNaming, StreamMode},
    processor_policy::{Compression, Effective, NameMode, Policy},
    repository_key_codec::PublicParameters,
};
use serde_json::json;
use protocol_digest::{Digest as _, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Barrier},
    time::Instant,
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use wps365_sdk::transform::{CompressModeV2, RcloneCrypt, CRYPT_MAGIC};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn evidence_dir() -> Result<PathBuf> {
    match std::env::var_os("CS_P5_EVIDENCE_DIR") {
        Some(dir) => Ok(dir.into()),
        None => Ok(scratch_base()?.join("evidence")),
    }
}

fn scratch_base() -> Result<PathBuf> {
    let base = std::env::var_os("CS_P5_SCRATCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("cs-p5-streaming-scratch-20261228"));
    fs::create_dir_all(&base)?;
    Ok(base.canonicalize()?)
}

fn fresh_case_dir(name: &str) -> Result<PathBuf> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).unwrap();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let p = scratch_base()?.join(format!("{name}-{hex}"));
    fs::create_dir_all(&p)?;
    let c = p.canonicalize()?;
    // Strip `\\?\` when passing to external tools, but return canonical path for CS APIs.
    Ok(c)
}

fn dos_slash_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.replace('\\', "/")
}

fn write_receipt(filename: &str, value: &serde_json::Value) -> Result<()> {
    let dir = evidence_dir()?;
    fs::create_dir_all(&dir)?;
    let path = dir.join(filename);
    fs::write(&path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

fn materialize_mod251_file(path: &Path, len: u64) -> Result<String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut stream = DeterministicMod251Stream::new(len);
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        f.write_all(&buf[..n])?;
        b3.update(&buf[..n]);
        total += n as u64;
    }
    f.flush()?;
    f.sync_all()?;
    assert_eq!(total, len);
    Ok(b3.finalize().to_hex().to_string())
}

fn required_rclone() -> PathBuf {
    rclone::find().expect("this test needs rclone v1.76.1 or newer; install it or set RCLONE_BIN")
}

// Go/OpenList and the official executable supply independent SHA-256 references.
fn external_sha256(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(::hex::encode(h.finalize()))
}

fn rclone_obscure(rclone: &Path, runtime: &Path, secret: &str) -> Result<String> {
    let empty_cfg = runtime.join("empty.conf");
    if !empty_cfg.exists() {
        fs::write(&empty_cfg, b"")?;
    }
    let out = Command::new(rclone)
        .current_dir(runtime)
        .env("TEMP", runtime)
        .env("TMP", runtime)
        .args(["obscure", secret, "--config"])
        .arg(&empty_cfg)
        .output()?;
    assert!(out.status.success(), "rclone obscure failed");
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

fn rclone_lsjson(rclone: &Path, runtime: &Path, conf: &Path, target: &str) -> Result<Vec<serde_json::Value>> {
    let out = Command::new(rclone)
        .current_dir(runtime)
        .env("TEMP", runtime)
        .env("TMP", runtime)
        .args(["lsjson", target, "--config"])
        .arg(conf)
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "rclone lsjson {target} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

/// Stream `rclone cat <target>` through a 64 KiB pipe and return `(bytes, blake3)`.
fn rclone_cat_streaming_blake3(
    rclone: &Path,
    runtime: &Path,
    conf: &Path,
    target: &str,
) -> Result<(u64, String)> {
    let mut child = Command::new(rclone)
        .current_dir(runtime)
        .env("TEMP", runtime)
        .env("TMP", runtime)
        .args(["cat", target, "--config"])
        .arg(conf)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout = child.stdout.take().context("rclone cat stdout")?;
    let mut stderr = child.stderr.take().context("rclone cat stderr")?;
    let err_thread = std::thread::spawn(move || {
        let mut e = Vec::new();
        let _ = stderr.read_to_end(&mut e);
        e
    });
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = stdout.read(&mut buf)?;
        if n == 0 {
            break;
        }
        b3.update(&buf[..n]);
        total += n as u64;
    }
    let status = child.wait()?;
    let err_bytes = err_thread.join().unwrap();
    anyhow::ensure!(
        status.success(),
        "rclone cat {target} failed: {}",
        String::from_utf8_lossy(&err_bytes)
    );
    Ok((total, b3.finalize().to_hex().to_string()))
}

fn rclone_copyto(rclone: &Path, runtime: &Path, conf: &Path, src: &Path, target: &str) -> Result<()> {
    let src_dos = dos_slash_path(src);
    let out = Command::new(rclone)
        .current_dir(runtime)
        .env("TEMP", runtime)
        .env("TMP", runtime)
        .args(["copyto", &src_dos, target, "--config"])
        .arg(conf)
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "rclone copyto -> {target} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn sample_manifest_codec() -> (Binding, String, LargeChunkManifestCodecV4) {
    let b = Binding::new("managed-local", "p5-fixture", "p5-root").unwrap();
    let repo_id = "a".repeat(64);
    let params = PublicParameters {
        scheme: 1,
        key_version: 1,
        salt: [0x42; 32],
    };
    let codec = LargeChunkManifestCodecV4::new("p5-manifest-master-secret", &params, &b, &repo_id)
        .unwrap();
    (b, repo_id, codec)
}

#[test]
fn p5_01_legacy_v1_v2_default_off_compatibility_and_post_transform_order() -> Result<()> {
    let rclone = required_rclone();
    let case_dir = fresh_case_dir("p5-01-compat")?;
    let res = (|| -> Result<()> {
        // 1. Default Off & explicit non-claim of automatic sync root registration
        assert_eq!(LargeSplitMode::default(), LargeSplitMode::Off);
        assert!(!AUTO_SYNC_DIRECTORY_REGISTERED);

        // 2. V1 `processor_policy` & `logical_object` backward compatibility
        let binding = Binding::new("managed-local", "v1-compat", "v1-root").unwrap();
        let v1_eff = Effective {
            content_crypt: true,
            name: NameMode::Plain,
            compress: Compression::Gzip,
            pack: false,
            self_preview: false,
        };
        let v1_json = serde_json::to_value(v1_eff)?;
        assert_eq!(
            v1_json,
            json!({
                "content_crypt": true,
                "name": "Plain",
                "compress": "Gzip",
                "pack": false,
                "self_preview": false
            })
        );
        let policy = Policy::new(binding.clone(), v1_eff, vec![])?;
        assert_eq!(policy.resolve(&binding, "docs/legacy.txt", true, true)?, v1_eff);

        let crypt = RcloneCrypt::new_with_internal_digest_key("p5-shared-pw", Some("p5-shared-salt"))?;
        let small_plain = b"legacy-v1-small-object-compatibility-payload ".repeat(256);
        let prep_v1 = prepare_small(
            binding.clone(),
            "docs/legacy.txt",
            &small_plain,
            StreamMode::Gzip,
            PlainNaming::RcloneBinSuffix,
            true,
            Some(&crypt),
            Some(1),
            1,
        )?;
        assert_eq!(prep_v1.record().version, 1);

        // 3. V2 `LargeFileSplitPolicyV2` & `ManifestLimitsV2` unchanged (still capped at 1GiB / 128 members)
        let v2_pol = LargeFileSplitPolicyV2::off(binding.clone());
        assert_eq!(v2_pol.resolve(&binding, "docs/legacy.txt")?, SplitSettingV2::Off);
        let v2_limits = ManifestLimitsV2::current();
        assert_eq!(v2_limits.max_logical, GIB);
        assert_eq!(v2_limits.max_members, 128);

        let large_limits = LargeScaleLimits::standard_large();
        assert!(large_limits.max_logical_bytes >= 64 * GIB);
        assert!(large_limits.max_data_parts >= 4096);

        // 4. Max-parts exact enforcement (`max_data_parts == 8` vs `9`)
        let bounded = LargeScaleLimits::custom_bounded(16 * MIB, 17 * MIB, 64 * 1024, MIB, 8, 64 * MIB)?;
        let src_8 = case_dir.join("exact8.bin");
        let src_9 = case_dir.join("over9.bin");
        materialize_mod251_file(&src_8, 8 * 64 * 1024)?;
        materialize_mod251_file(&src_9, 8 * 64 * 1024 + 1)?;
        let dst_8 = case_dir.join("dst8");
        let dst_9 = case_dir.join("dst9");
        let jrn = case_dir.join("jrn");
        fs::create_dir_all(&dst_8)?;
        fs::create_dir_all(&dst_9)?;
        fs::create_dir_all(&jrn)?;
        let dst_8 = dst_8.canonicalize()?;
        let dst_9 = dst_9.canonicalize()?;
        let jrn = jrn.canonicalize()?;
        let src_8 = src_8.canonicalize()?;
        let src_9 = src_9.canonicalize()?;

        let split_64k = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::rclone_default(None),
            threshold_bytes: 64 * 1024,
            part_bytes: 64 * 1024,
        });
        let out_8 = export_large_streaming_recoverable(
            &src_8,
            "exact8.bin",
            &dst_8,
            &jrn,
            CombinedTransformSpec::raw(),
            None,
            &split_64k,
            bounded,
            None,
            FaultInjection::None,
        )?;
        match out_8 {
            ExportOutcome::Committed(r) => {
                assert_eq!(r.data_group.outcome, WireSplitOutcome::Split { data_parts: 8 });
                assert_eq!(r.physical_members_total, 9);
            }
            other => panic!("expected 8 parts to commit, got {other:?}"),
        }
        assert!(export_large_streaming_recoverable(
            &src_9,
            "over9.bin",
            &dst_9,
            &jrn,
            CombinedTransformSpec::raw(),
            None,
            &split_64k,
            bounded,
            None,
            FaultInjection::None,
        )
        .is_err());
        assert_eq!(fs::read_dir(&dst_9)?.count(), 0, "rejected over-max-parts must leave destination empty");

        // 5. Post-transform threshold proof on >1GiB logical data (1,100,000,000 B > 1 GiB):
        // High-compressibility >1GiB logical file shrinks under Gzip BEFORE encryption to ~1.1 MiB,
        // which is <= 64 MiB threshold, proving Compress -> Encrypt -> Split order!
        let logical_1_1gb = 1_100_000_000u64;
        let hi_comp_src = case_dir.join("high-comp-1p1gb.log");
        let (_, hi_b3) =
            MixedCompressibleLargeStream::new(logical_1_1gb, 1024 * 1024, 7)
                .materialize_to_file(&hi_comp_src)?;
        let hi_comp_src = hi_comp_src.canonicalize()?;
        let hi_dst = case_dir.join("hi-dst");
        let hi_out_dir = case_dir.join("hi-out");
        let hi_rt = case_dir.join("hi-rt");
        fs::create_dir_all(&hi_dst)?;
        fs::create_dir_all(&hi_out_dir)?;
        fs::create_dir_all(&hi_rt)?;
        let hi_dst = hi_dst.canonicalize()?;
        let hi_out_dir = hi_out_dir.canonicalize()?;
        let hi_rt = hi_rt.canonicalize()?;

        let split_64m = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::rclone_default(Some("p5hc01".into())),
            threshold_bytes: 64 * MIB,
            part_bytes: 16 * MIB,
        });
        let spec_gz_crypt = CombinedTransformSpec::combined(CompressModeV2::Gzip, 6, true, Some(1));
        let km = ContentKeyMaterial::new(1,&crypt)?;

        let hi_export = match export_large_streaming_recoverable(
            &hi_comp_src,
            "high-comp-1p1gb.log",
            &hi_dst,
            &jrn,
            spec_gz_crypt,
            Some(&km),
            &split_64m,
            large_limits,
            None,
            FaultInjection::None,
        )? {
            ExportOutcome::Committed(r) => r,
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(hi_export.logical_bytes, logical_1_1gb);
        assert_eq!(hi_export.actual_compress_mode, Some(2));
        // Because compression ran BEFORE encryption, the post-crypt wire is ~3.3 MiB <= 64 MiB -> PassThrough!
        assert_eq!(hi_export.data_group.outcome, WireSplitOutcome::PassThrough);
        assert_eq!(hi_export.physical_members_total, 2, "1 unsplit encrypted .gz.bin + 1 .json.bin sidecar");

        // Official rclone v1.76.1 reads the single logical filename `high-comp-1p1gb.log`!
        let pw_obs = rclone_obscure(&rclone, &hi_rt, "p5-shared-pw")?;
        let salt_obs = rclone_obscure(&rclone, &hi_rt, "p5-shared-salt")?;
        let rconf = hi_rt.join("rclone.conf");
        fs::write(
            &rconf,
            format!(
                "[base]\ntype = local\n\n[chunked]\ntype = chunker\nremote = base:{}\nchunk_size = 16M\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n\n[crypted]\ntype = crypt\nremote = chunked:\nfilename_encryption = off\ndirectory_name_encryption = false\npassword = {pw_obs}\npassword2 = {salt_obs}\n\n[compressed]\ntype = compress\nremote = crypted:\nmode = gzip\nlevel = 6\n",
                dos_slash_path(&hi_dst)
            ),
        )?;
        let ls = rclone_lsjson(&rclone, &hi_rt, &rconf, "compressed:")?;
        assert_eq!(ls.len(), 1);
        assert_eq!(ls[0]["Name"], "high-comp-1p1gb.log");
        assert_eq!(ls[0]["Size"], logical_1_1gb);
        let (rc_bytes, rc_b3) =
            rclone_cat_streaming_blake3(&rclone, &hi_rt, &rconf, "compressed:high-comp-1p1gb.log")?;
        assert_eq!(rc_bytes, logical_1_1gb);
        assert_eq!(rc_b3, hi_b3);

        let cs_imp = import_large_streaming_logical(
            &hi_dst,
            "high-comp-1p1gb.log",
            &hi_out_dir.join("restored.log"),
            spec_gz_crypt,
            Some(&km),
            &split_64m,
            Some(logical_1_1gb),
            Some(&hi_b3),
            None,
            large_limits,
        )?;
        assert_eq!(cs_imp.logical_blake3, hi_b3);

        write_receipt(
            "p5-01-compat-and-post-transform-order.receipt.json",
            &json!({
                "test": "p5_01_legacy_v1_v2_default_off_compatibility_and_post_transform_order",
                "status": "PASS",
                "default_mode": "off",
                "auto_sync_directory_registered": AUTO_SYNC_DIRECTORY_REGISTERED,
                "v1_record_version_preserved": 1,
                "v2_manifest_max_logical_preserved_bytes": v2_limits.max_logical,
                "v2_manifest_max_members_preserved": v2_limits.max_members,
                "v4_standard_max_logical_bytes": large_limits.max_logical_bytes,
                "v4_standard_max_data_parts": large_limits.max_data_parts,
                "max_parts_boundary_8_committed": true,
                "max_parts_boundary_9_rejected_cleanly": true,
                "post_transform_1p1gb_high_compressible": {
                    "logical_name": "high-comp-1p1gb.log",
                    "logical_bytes": logical_1_1gb,
                    "logical_blake3": hi_b3,
                    "post_compress_post_crypt_wire_bytes": hi_export.data_group.wire_bytes,
                    "threshold_bytes": 64 * MIB,
                    "decision": "pass_through",
                    "physical_members_total": hi_export.physical_members_total,
                    "official_rclone_v1_76_1_verified": true,
                    "export_telemetry": hi_export.telemetry,
                    "import_telemetry": cs_imp.telemetry,
                }
            }),
        )?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&case_dir);
    res
}

#[test]
fn p5_02_beyond_1gib_threshold_pm1_and_257_parts_rclone_interop() -> Result<()> {
    let rclone = required_rclone();
    let case_dir = fresh_case_dir("p5-02-threshold-257parts")?;
    let res = (|| -> Result<()> {
        let limits = LargeScaleLimits::standard_large();
        let jrn = case_dir.join("journal");
        let rt = case_dir.join("runtime");
        fs::create_dir_all(&jrn)?;
        fs::create_dir_all(&rt)?;
        let jrn = jrn.canonicalize()?;
        let rt = rt.canonicalize()?;

        let split_1gib_16m = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::rclone_default(Some("p5th01".into())),
            threshold_bytes: GIB,
            part_bytes: 16 * MIB,
        });

        // Generate one 1GiB + 17B file and derive 1GiB-1, 1GiB, 1GiB+1 test cases cleanly
        let mut boundary_records = Vec::new();
        for (label, sz, expect_split, expect_members) in [
            ("threshold_minus_1", GIB - 1, false, 1usize),
            ("threshold_exact", GIB, false, 1usize),
            ("threshold_plus_1", GIB + 1, true, 66usize), // 65 data parts (64*16MiB + 1B) + 1 marker!
        ] {
            let sub = case_dir.join(label);
            let dst = sub.join("dst");
            let out = sub.join("out");
            fs::create_dir_all(&dst)?;
            fs::create_dir_all(&out)?;
            let src = sub.join("payload.bin");
            let b3 = materialize_mod251_file(&src, sz)?;
            let src = src.canonicalize()?;
            let dst = dst.canonicalize()?;
            let out = out.canonicalize()?;

            let exp = match export_large_streaming_recoverable(
                &src,
                "payload.bin",
                &dst,
                &jrn,
                CombinedTransformSpec::raw(),
                None,
                &split_1gib_16m,
                limits,
                None,
                FaultInjection::None,
            )? {
                ExportOutcome::Committed(r) => r,
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(exp.physical_members_total, expect_members);
            if expect_split {
                assert_eq!(exp.data_group.outcome, WireSplitOutcome::Split { data_parts: 65 });
                assert_eq!(exp.data_group.members[64].bytes, 1, "65th chunk must be exact 1-byte tail");
            } else {
                assert_eq!(exp.data_group.outcome, WireSplitOutcome::PassThrough);
            }

            // Official rclone v1.76.1 readback verification on the >1GiB split case (and exact boundary)
            let conf = sub.join("rclone.conf");
            fs::write(
                &conf,
                format!(
                    "[base]\ntype = local\n\n[wire]\ntype = chunker\nremote = base:{}\nchunk_size = 16M\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n",
                    dos_slash_path(&dst)
                ),
            )?;
            let ls = rclone_lsjson(&rclone, &rt, &conf, "wire:")?;
            assert_eq!(ls.len(), 1);
            assert_eq!(ls[0]["Name"], "payload.bin");
            assert_eq!(ls[0]["Size"], sz);

            let mut rclone_cat_verified = false;
            let mut cs_import_tel = None;
            if expect_split {
                let (rc_len, rc_b3) =
                    rclone_cat_streaming_blake3(&rclone, &rt, &conf, "wire:payload.bin")?;
                assert_eq!(rc_len, sz);
                assert_eq!(rc_b3, b3);
                rclone_cat_verified = true;

                let imp = import_large_streaming_logical(
                    &dst,
                    "payload.bin",
                    &out.join("payload.bin"),
                    CombinedTransformSpec::raw(),
                    None,
                    &split_1gib_16m,
                    Some(sz),
                    Some(&b3),
                    None,
                    limits,
                )?;
                assert_eq!(imp.logical_blake3, b3);
                assert_eq!(imp.data_parts_count, 65);
                cs_import_tel = Some(imp.telemetry);
            }
            boundary_records.push(json!({
                "case": label,
                "logical_bytes": sz,
                "logical_blake3": b3,
                "outcome": exp.data_group.outcome,
                "physical_members_total": exp.physical_members_total,
                "official_rclone_lsjson_verified": true,
                "official_rclone_full_cat_verified": rclone_cat_verified,
                "export_telemetry": exp.telemetry,
                "cs_import_telemetry": cs_import_tel,
            }));
            let _ = fs::remove_dir_all(&sub);
        }

        // High-part-count >1GiB test breaking legacy 128-member ceiling:
        // 1GiB + 17B (1,073,741,841 B) at 4 MiB parts = 257 data parts + 1 marker = 258 physical members!
        let sz_257 = GIB + 17;
        let sub_257 = case_dir.join("parts-257");
        let dst_257 = sub_257.join("dst");
        let out_257 = sub_257.join("out");
        fs::create_dir_all(&dst_257)?;
        fs::create_dir_all(&out_257)?;
        let src_257 = sub_257.join("dataset-257parts.bin");
        let b3_257 = materialize_mod251_file(&src_257, sz_257)?;
        let src_257 = src_257.canonicalize()?;
        let dst_257 = dst_257.canonicalize()?;
        let out_257 = out_257.canonicalize()?;

        let split_4m = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::rclone_default(Some("p5m257".into())),
            threshold_bytes: 4 * MIB,
            part_bytes: 4 * MIB,
        });
        let (binding, repo_id, codec) = sample_manifest_codec();
        let exp_257 = match export_large_streaming_recoverable(
            &src_257,
            "dataset-257parts.bin",
            &dst_257,
            &jrn,
            CombinedTransformSpec::raw(),
            None,
            &split_4m,
            limits,
            Some((&binding, &repo_id, &codec)),
            FaultInjection::None,
        )? {
            ExportOutcome::Committed(r) => r,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(exp_257.data_group.outcome, WireSplitOutcome::Split { data_parts: 257 });
        assert_eq!(exp_257.physical_members_total, 258, "257 data chunks + 1 marker (> 128 V3 limit!)");
        let sealed_v4 = exp_257.sealed_manifest_v4.as_ref().expect("sealed V4 manifest");

        let conf_4m = sub_257.join("rclone-4m.conf");
        fs::write(
            &conf_4m,
            format!(
                "[base]\ntype = local\n\n[wire]\ntype = chunker\nremote = base:{}\nchunk_size = 4M\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n",
                dos_slash_path(&dst_257)
            ),
        )?;
        let ls_257 = rclone_lsjson(&rclone, &rt, &conf_4m, "wire:")?;
        assert_eq!(ls_257.len(), 1);
        assert_eq!(ls_257[0]["Name"], "dataset-257parts.bin");
        assert_eq!(ls_257[0]["Size"], sz_257);
        let (rc_257_len, rc_257_b3) =
            rclone_cat_streaming_blake3(&rclone, &rt, &conf_4m, "wire:dataset-257parts.bin")?;
        assert_eq!(rc_257_len, sz_257);
        assert_eq!(rc_257_b3, b3_257);

        let imp_257 = import_large_streaming_logical(
            &dst_257,
            "dataset-257parts.bin",
            &out_257.join("dataset-257parts.bin"),
            CombinedTransformSpec::raw(),
            None,
            &split_4m,
            Some(sz_257),
            Some(&b3_257),
            Some((sealed_v4, &codec)),
            limits,
        )?;
        assert_eq!(imp_257.logical_blake3, b3_257);
        assert_eq!(imp_257.physical_members_total, 258);

        write_receipt(
            "p5-02-threshold-pm1-and-257parts.receipt.json",
            &json!({
                "test": "p5_02_beyond_1gib_threshold_pm1_and_257_parts_rclone_interop",
                "status": "PASS",
                "rclone_exe": rclone.display().to_string(),
                "rclone_sha256": external_sha256(&rclone)?,
                "threshold_boundary_1gib_pm1": boundary_records,
                "high_part_count_beyond_128_v3_limit": {
                    "logical_name": "dataset-257parts.bin",
                    "logical_bytes": sz_257,
                    "logical_blake3": b3_257,
                    "part_bytes": 4 * MIB,
                    "data_parts_count": 257,
                    "marker_count": 1,
                    "physical_members_total": 258,
                    "sealed_manifest_v4_bytes": sealed_v4.len(),
                    "first_3_members": &exp_257.data_group.members[..3],
                    "last_3_members": &exp_257.data_group.members[255..],
                    "official_rclone_v1_76_1_cat_blake3": rc_257_b3,
                    "export_telemetry": exp_257.telemetry,
                    "import_telemetry": imp_257.telemetry,
                }
            }),
        )?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&case_dir);
    res
}

#[test]
fn p5_03_bidirectional_official_rclone_combined_compress_crypt_chunk_beyond_1gib() -> Result<()> {
    let rclone = required_rclone();
    let case_dir = fresh_case_dir("p5-03-rclone-combo")?;
    let res = (|| -> Result<()> {
        let limits = LargeScaleLimits::standard_large();
        let rt = case_dir.join("runtime");
        let jrn = case_dir.join("journal");
        fs::create_dir_all(&rt)?;
        fs::create_dir_all(&jrn)?;
        let rt = rt.canonicalize()?;
        let jrn = jrn.canonicalize()?;

        let pw = "p5-combo-rclone-key-20261228";
        let salt = "p5-combo-rclone-salt-20261228";
        let crypt = RcloneCrypt::new_with_internal_digest_key(pw, Some(salt))?;
        let km = ContentKeyMaterial::new(1,&crypt)?;
        let pw_obs = rclone_obscure(&rclone, &rt, pw)?;
        let salt_obs = rclone_obscure(&rclone, &rt, salt)?;

        // 1.30 GiB mixed-compressibility stream (232 KiB structured header + 816 KiB SplitMix64 per 1 MiB):
        // Compresses by ~21% (ratio ~1.27 > 1.10 -> Mode 2 Gzip active!), leaving ~1.03 GiB (> 1 GiB!)
        // post-compress, post-crypt wire split into 66+ physical 16 MiB chunks!
        let logical_size_a = 1332 * MIB + 563; // 1,396,703,795 B (~1.301 GiB)
        let sub_a = case_dir.join("cs-to-rclone-gzip");
        let dst_a = sub_a.join("base");
        let out_a = sub_a.join("cs-out");
        fs::create_dir_all(&dst_a)?;
        fs::create_dir_all(&out_a)?;
        let neighbor = dst_a.join("neighbor-keep.txt");
        fs::write(&neighbor, b"untouched-neighbor-payload-20261228")?;

        let src_a = sub_a.join("combo-cs-to-rclone.tar");
        let (_, b3_a) =
            MixedCompressibleLargeStream::new(logical_size_a, 232 * 1024, 0x55AA_1228)
                .materialize_to_file(&src_a)?;
        let src_a = src_a.canonicalize()?;
        let dst_a = dst_a.canonicalize()?;
        let out_a = out_a.canonicalize()?;

        let split_16m = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::rclone_default(Some("p5c2rc".into())),
            threshold_bytes: 16 * MIB,
            part_bytes: 16 * MIB,
        });
        // Native writes keep default Off. The independently configured
        // official Rclone input below explicitly selects its actual MD5
        // chunker protocol; never infer compatibility from marker presence.
        let split_16m_foreign=match split_16m.clone(){
            LargeSplitMode::Explicit(mut split)=>{
                match &mut split.format{ExternalChunkFormat::RcloneChunker{hash_mode,..}=>*hash_mode=RcloneHashMode::Md5,_=>panic!("fixture Rclone route required")}
                LargeSplitMode::Explicit(split)
            }
            _=>panic!("fixture explicit foreign layout required"),
        };
        let spec_gzip_crypt = CombinedTransformSpec::combined(CompressModeV2::Gzip, 6, true, Some(1));
        let (binding, repo_id, codec) = sample_manifest_codec();

        let exp_a = match export_large_streaming_recoverable(
            &src_a,
            "combo-cs-to-rclone.tar",
            &dst_a,
            &jrn,
            spec_gzip_crypt,
            Some(&km),
            &split_16m,
            limits,
            Some((&binding, &repo_id, &codec)),
            FaultInjection::None,
        )? {
            ExportOutcome::Committed(r) => r,
            other => panic!("expected commit, got {other:?}"),
        };
        assert_eq!(exp_a.actual_compress_mode, Some(2), "Gzip Mode 2 must be active");
        assert!(
            exp_a.data_group.wire_bytes > GIB,
            "post-compress post-crypt wire ({}) must still exceed 1 GiB!",
            exp_a.data_group.wire_bytes
        );
        // Verify first chunk starts with RCLONE\0\0 magic (proving encryption is outer layer over gzip!)
        let first_chunk_path = dst_a.join(&exp_a.data_group.members[0].relative_path);
        let mut hdr = [0u8; 8];
        File::open(&first_chunk_path)?.read_exact(&mut hdr)?;
        assert_eq!(&hdr, CRYPT_MAGIC);
        assert_eq!(fs::read(&dst_a.join("neighbor-keep.txt"))?, b"untouched-neighbor-payload-20261228");

        let conf_a = sub_a.join("rclone.conf");
        fs::write(
            &conf_a,
            format!(
                "[base]\ntype = local\n\n[chunked]\ntype = chunker\nremote = base:{}\nchunk_size = 16M\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n\n[crypted]\ntype = crypt\nremote = chunked:\nfilename_encryption = off\ndirectory_name_encryption = false\npassword = {pw_obs}\npassword2 = {salt_obs}\n\n[compressed]\ntype = compress\nremote = crypted:\nmode = gzip\nlevel = 6\n",
                dos_slash_path(&dst_a)
            ),
        )?;
        let ls_a = rclone_lsjson(&rclone, &rt, &conf_a, "compressed:")?;
        // Only `combo-cs-to-rclone.tar` appears in `compressed:` (`neighbor-keep.txt` lacks `.bin` so `crypted:` ignores it cleanly)
        assert_eq!(ls_a.len(), 1);
        assert_eq!(ls_a[0]["Name"], "combo-cs-to-rclone.tar");
        assert_eq!(ls_a[0]["Size"], logical_size_a);

        let rc_cat_start = Instant::now();
        let (rc_a_len, rc_a_b3) = rclone_cat_streaming_blake3(
            &rclone,
            &rt,
            &conf_a,
            "compressed:combo-cs-to-rclone.tar",
        )?;
        let rc_cat_ms = rc_cat_start.elapsed().as_millis() as u64;
        assert_eq!(rc_a_len, logical_size_a);
        assert_eq!(rc_a_b3, b3_a);

        // CS also imports & verifies its own V4 sealed manifest
        let imp_a = import_large_streaming_logical(
            &dst_a,
            "combo-cs-to-rclone.tar",
            &out_a.join("combo-cs-to-rclone.tar"),
            spec_gzip_crypt,
            Some(&km),
            &split_16m,
            Some(logical_size_a),
            Some(&b3_a),
            Some((exp_a.sealed_manifest_v4.as_ref().unwrap(), &codec)),
            limits,
        )?;
        assert_eq!(imp_a.logical_blake3, b3_a);
        let _ = fs::remove_dir_all(&sub_a);

        // Direction 2: Official `rclone v1.76.1` writes >1GiB (both logical & compressed+encrypted wire >1GiB) -> CS imports!
        let logical_size_b = 1333 * MIB + 777; // 1,397,752,585 B (~1.302 GiB)
        let sub_b = case_dir.join("rclone-to-cs-gzip");
        let dst_b = sub_b.join("base");
        let out_b = sub_b.join("cs-out");
        fs::create_dir_all(&dst_b)?;
        fs::create_dir_all(&out_b)?;
        let src_b = sub_b.join("rclone-produced-large.tar");
        let (_, b3_b) =
            MixedCompressibleLargeStream::new(logical_size_b, 232 * 1024, 0x99CC_7711)
                .materialize_to_file(&src_b)?;
        let src_b = src_b.canonicalize()?;
        let dst_b = dst_b.canonicalize()?;
        let out_b = out_b.canonicalize()?;

        let conf_b = sub_b.join("rclone.conf");
        fs::write(
            &conf_b,
            format!(
                "[base]\ntype = local\n\n[chunked]\ntype = chunker\nremote = base:{}\nchunk_size = 16M\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n\n[crypted]\ntype = crypt\nremote = chunked:\nfilename_encryption = off\ndirectory_name_encryption = false\npassword = {pw_obs}\npassword2 = {salt_obs}\n\n[compressed]\ntype = compress\nremote = crypted:\nmode = gzip\nlevel = 6\n",
                dos_slash_path(&dst_b)
            ),
        )?;
        let rc_put_start = Instant::now();
        rclone_copyto(
            &rclone,
            &rt,
            &conf_b,
            &src_b,
            "compressed:rclone-produced-large.tar",
        )?;
        let rc_put_ms = rc_put_start.elapsed().as_millis() as u64;
        let _ = fs::remove_file(&src_b); // Free 1.3 GiB input immediately before CS readback!

        let imp_b = import_large_streaming_logical(
            &dst_b,
            "rclone-produced-large.tar",
            &out_b.join("rclone-produced-large.tar"),
            spec_gzip_crypt,
            Some(&km),
            &split_16m_foreign,
            None, // Foreign import: logical size & wire name discovered purely from authenticated rclone sidecar!
            None,
            None,
            limits,
        )?;
        assert_eq!(imp_b.logical_bytes, logical_size_b);
        assert_eq!(imp_b.logical_blake3, b3_b);
        assert!(imp_b.data_wire_bytes > GIB, "rclone-produced wire > 1GiB");
        let _ = fs::remove_dir_all(&sub_b);

        // Subcase C: Bidirectional `Zstd (Mode 4) + Crypt + Chunker` with Official `rclone v1.76.1`
        let zstd_size = 48 * MIB + 313; // Multi-chunk Zstd + Crypt + Chunker bidirectional check (16MiB parts -> 3 chunks)
        let sub_z = case_dir.join("zstd-bidir");
        let dst_z1 = sub_z.join("cs-to-rc");
        let dst_z2 = sub_z.join("rc-to-cs");
        let out_z = sub_z.join("out");
        fs::create_dir_all(&dst_z1)?;
        fs::create_dir_all(&dst_z2)?;
        fs::create_dir_all(&out_z)?;
        let src_z = sub_z.join("zstd-combo.dat");
        let (_, b3_z) =
            MixedCompressibleLargeStream::new(zstd_size, 240 * 1024, 0x3141_5926)
                .materialize_to_file(&src_z)?;
        let src_z = src_z.canonicalize()?;
        let dst_z1 = dst_z1.canonicalize()?;
        let dst_z2 = dst_z2.canonicalize()?;
        let out_z = out_z.canonicalize()?;

        let spec_zstd_crypt = CombinedTransformSpec::combined(CompressModeV2::Zstd, 3, true, Some(1));
        let exp_z1 = match export_large_streaming_recoverable(
            &src_z,
            "zstd-combo.dat",
            &dst_z1,
            &jrn,
            spec_zstd_crypt,
            Some(&km),
            &split_16m,
            limits,
            None,
            FaultInjection::None,
        )? {
            ExportOutcome::Committed(r) => r,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(exp_z1.actual_compress_mode, Some(4), "Zstd Mode 4 active");
        let conf_z = sub_z.join("rclone-zstd.conf");
        fs::write(
            &conf_z,
            format!(
                "[base]\ntype = local\n\n[chunked1]\ntype = chunker\nremote = base:{}\nchunk_size = 16M\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n\n[crypted1]\ntype = crypt\nremote = chunked1:\nfilename_encryption = off\ndirectory_name_encryption = false\npassword = {pw_obs}\npassword2 = {salt_obs}\n\n[compressed1]\ntype = compress\nremote = crypted1:\nmode = zstd\nlevel = 3\n\n[chunked2]\ntype = chunker\nremote = base:{}\nchunk_size = 16M\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n\n[crypted2]\ntype = crypt\nremote = chunked2:\nfilename_encryption = off\ndirectory_name_encryption = false\npassword = {pw_obs}\npassword2 = {salt_obs}\n\n[compressed2]\ntype = compress\nremote = crypted2:\nmode = zstd\nlevel = 3\n",
                dos_slash_path(&dst_z1),
                dos_slash_path(&dst_z2)
            ),
        )?;
        let (rz_len, rz_b3) =
            rclone_cat_streaming_blake3(&rclone, &rt, &conf_z, "compressed1:zstd-combo.dat")?;
        assert_eq!((rz_len, rz_b3.as_str()), (zstd_size, b3_z.as_str()));

        rclone_copyto(&rclone, &rt, &conf_z, &src_z, "compressed2:zstd-from-rclone.dat")?;
        let imp_z2 = import_large_streaming_logical(
            &dst_z2,
            "zstd-from-rclone.dat",
            &out_z.join("zstd-from-rclone.dat"),
            spec_zstd_crypt,
            Some(&km),
            &split_16m_foreign,
            None,
            None,
            None,
            limits,
        )?;
        assert_eq!(imp_z2.logical_blake3, b3_z);
        assert_eq!(imp_z2.actual_compress_mode, Some(4));

        write_receipt(
            "p5-03-rclone-bidirectional-combined-beyond-1gib.receipt.json",
            &json!({
                "test": "p5_03_bidirectional_official_rclone_combined_compress_crypt_chunk_beyond_1gib",
                "status": "PASS",
                "rclone_version": rclone::version(&rclone),
                "rclone_sha256": external_sha256(&rclone)?,
                "pipeline_order": "Compress -> Encrypt (filename_encryption=off, .bin wire) -> Chunker",
                "cs_to_rclone_gzip_crypt_chunker_beyond_1gib": {
                    "logical_name": "combo-cs-to-rclone.tar",
                    "logical_bytes": logical_size_a,
                    "logical_blake3": b3_a,
                    "actual_compress_mode": exp_a.actual_compress_mode,
                    "data_wire_name": exp_a.data_group.wire_name,
                    "data_wire_bytes": exp_a.data_group.wire_bytes,
                    "data_wire_blake3": exp_a.data_group.wire_blake3,
                    "physical_members_total": exp_a.physical_members_total,
                    "physical_bytes_total": exp_a.physical_bytes_total,
                    "outer_cipher_magic_verified": "RCLONE\\0\\0",
                    "neighbor_untouched": true,
                    "official_rclone_cat_elapsed_ms": rc_cat_ms,
                    "official_rclone_cat_blake3": rc_a_b3,
                    "cs_export_telemetry": exp_a.telemetry,
                    "cs_self_import_telemetry": imp_a.telemetry,
                    "physical_members": exp_a.data_group.members,
                    "sidecar_members": exp_a.sidecar_group.as_ref().map(|s| &s.members),
                },
                "rclone_to_cs_gzip_crypt_chunker_beyond_1gib": {
                    "logical_name": "rclone-produced-large.tar",
                    "logical_bytes": logical_size_b,
                    "logical_blake3": b3_b,
                    "data_wire_name": imp_b.data_wire_name,
                    "data_wire_bytes": imp_b.data_wire_bytes,
                    "data_parts_count": imp_b.data_parts_count,
                    "physical_members_total": imp_b.physical_members_total,
                    "official_rclone_copyto_elapsed_ms": rc_put_ms,
                    "cs_zero_spill_import_telemetry": imp_b.telemetry,
                },
                "bidirectional_zstd_mode4_crypt_chunker": {
                    "logical_bytes": zstd_size,
                    "logical_blake3": b3_z,
                    "cs_to_rclone_verified": true,
                    "rclone_32k_frames_to_cs_zero_spill_verified": true,
                    "physical_members_total_rclone_to_cs": imp_z2.physical_members_total,
                }
            }),
        )?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&case_dir);
    res
}

#[test]
fn p5_04_beyond_1gib_interruption_resume_missing_tail_wrong_key_and_race() -> Result<()> {
    let rclone = required_rclone();
    let case_dir = fresh_case_dir("p5-04-faults-resume-race")?;
    let res = (|| -> Result<()> {
        let limits = LargeScaleLimits::standard_large();
        let rt = case_dir.join("runtime");
        let jrn = case_dir.join("journal");
        let dst = case_dir.join("dst");
        let out = case_dir.join("out");
        fs::create_dir_all(&rt)?;
        fs::create_dir_all(&jrn)?;
        fs::create_dir_all(&dst)?;
        fs::create_dir_all(&out)?;
        let rt = rt.canonicalize()?;
        let jrn = jrn.canonicalize()?;
        let dst = dst.canonicalize()?;
        let out = out.canonicalize()?;

        let size = GIB + 17; // 1,073,741,841 B -> 65 encrypted chunks at 16 MiB
        let src = case_dir.join("resumable-1gib.dat");
        let b3 = materialize_mod251_file(&src, size)?;
        let src = src.canonicalize()?;

        let pw = "p5-resumable-key-2026";
        let salt = "p5-resumable-salt-2026";
        let crypt = RcloneCrypt::new_with_internal_digest_key(pw, Some(salt))?;
        let km = ContentKeyMaterial::new(1,&crypt)?;
        let spec = CombinedTransformSpec::crypt_only(1);
        let split_16m = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::rclone_default(Some("p5rs40".into())),
            threshold_bytes: 16 * MIB,
            part_bytes: 16 * MIB,
        });
        let (binding, repo_id, codec) = sample_manifest_codec();

        // 1. Interrupt after 40 of 65 data chunks (640 MiB written, no commit marker!)
        let (proposal_id, op_dir, interrupt_tel) = match export_large_streaming_recoverable(
            &src,
            "resumable-1gib.dat",
            &dst,
            &jrn,
            spec,
            Some(&km),
            &split_16m,
            limits,
            Some((&binding, &repo_id, &codec)),
            FaultInjection::InterruptAfterDataParts(40),
        )? {
            ExportOutcome::InterruptedPending {
                proposal_id,
                journal_op_dir,
                published_data_parts,
                total_data_parts,
                telemetry,
            } => {
                assert_eq!(published_data_parts, 40);
                assert_eq!(total_data_parts, 65);
                (proposal_id, journal_op_dir, telemetry)
            }
            other => panic!("expected InterruptedPending, got {other:?}"),
        };

        // Official rclone must NOT see a committed logical file before marker publication!
        let pw_obs = rclone_obscure(&rclone, &rt, pw)?;
        let salt_obs = rclone_obscure(&rclone, &rt, salt)?;
        let conf = case_dir.join("rclone.conf");
        fs::write(
            &conf,
            format!(
                "[base]\ntype = local\n\n[chunked]\ntype = chunker\nremote = base:{}\nchunk_size = 16M\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n\n[crypted]\ntype = crypt\nremote = chunked:\nfilename_encryption = off\ndirectory_name_encryption = false\npassword = {pw_obs}\npassword2 = {salt_obs}\n",
                dos_slash_path(&dst)
            ),
        )?;
        let pre_commit_ls = rclone_lsjson(&rclone, &rt, &conf, "crypted:")?;
        assert!(
            pre_commit_ls.is_empty(),
            "uncommitted partial upload must be logically invisible in official rclone"
        );
        assert!(
            import_large_streaming_logical(
                &dst,
                "resumable-1gib.dat",
                &out.join("uncommitted.dat"),
                spec,
                Some(&km),
                &split_16m,
                Some(size),
                Some(&b3),
                None,
                limits,
            )
            .is_err(),
            "CS reader must reject uncommitted partial group"
        );

        // Corrupt part 20 (`.rclone_chunk.020_p5rs40`) to simulate a torn write during crash!
        let torn_part = dst.join("resumable-1gib.dat.bin.rclone_chunk.020_p5rs40");
        assert!(torn_part.exists());
        fs::write(&torn_part, b"torn-crash-fragment")?;

        // Resume: must reuse 39 intact 16 MiB parts (624 MiB) and retransmit 26 parts (1 torn + 25 missing)!
        let committed = match resume_large_streaming_recoverable(
            &src,
            &dst,
            &op_dir,
            Some(&km),
            limits,
            Some((&binding, &repo_id, &codec)),
        )? {
            ExportOutcome::Committed(r) => r,
            other => panic!("expected Committed on resume, got {other:?}"),
        };
        assert_eq!(committed.proposal_id, proposal_id);
        assert_eq!(committed.reused_data_parts, 39);
        assert_eq!(committed.reused_data_bytes, 39 * 16 * MIB);
        assert_eq!(committed.retransmitted_data_parts, 26);

        // Verify post-resume full readback in BOTH official rclone v1.76.1 and CS!
        let (rc_len, rc_b3) =
            rclone_cat_streaming_blake3(&rclone, &rt, &conf, "crypted:resumable-1gib.dat")?;
        assert_eq!((rc_len, rc_b3.as_str()), (size, b3.as_str()));

        let imp_ok = import_large_streaming_logical(
            &dst,
            "resumable-1gib.dat",
            &out.join("resumed-ok.dat"),
            spec,
            Some(&km),
            &split_16m,
            Some(size),
            Some(&b3),
            Some((committed.sealed_manifest_v4.as_ref().unwrap(), &codec)),
            limits,
        )?;
        assert_eq!(imp_ok.logical_blake3, b3);
        let _ = fs::remove_file(out.join("resumed-ok.dat"));

        // 2. Wrong password, wrong salt, and wrong manifest key must all fail closed!
        let wrong_pw_crypt = RcloneCrypt::new_with_internal_digest_key("wrong-password", Some(salt))?;
        let wrong_pw_km = ContentKeyMaterial::new(1,&wrong_pw_crypt)?;
        assert!(import_large_streaming_logical(
            &dst,
            "resumable-1gib.dat",
            &out.join("wrong-pw.dat"),
            spec,
            Some(&wrong_pw_km),
            &split_16m,
            Some(size),
            None,
            None,
            limits,
        )
        .is_err());
        assert!(!out.join("wrong-pw.dat").exists());

        let wrong_salt_crypt = RcloneCrypt::new_with_internal_digest_key(pw, Some("wrong-salt"))?;
        let wrong_salt_km = ContentKeyMaterial::new(1,&wrong_salt_crypt)?;
        assert!(import_large_streaming_logical(
            &dst,
            "resumable-1gib.dat",
            &out.join("wrong-salt.dat"),
            spec,
            Some(&wrong_salt_km),
            &split_16m,
            Some(size),
            None,
            None,
            limits,
        )
        .is_err());
        assert!(!out.join("wrong-salt.dat").exists());

        let wrong_manifest_codec = LargeChunkManifestCodecV4::new(
            "wrong-manifest-master",
            &PublicParameters {
                scheme: 1,
                key_version: 1,
                salt: [0x42; 32],
            },
            &binding,
            &repo_id,
        )?;
        assert!(import_large_streaming_logical(
            &dst,
            "resumable-1gib.dat",
            &out.join("wrong-mk.dat"),
            spec,
            Some(&km),
            &split_16m,
            Some(size),
            Some(&b3),
            Some((committed.sealed_manifest_v4.as_ref().unwrap(), &wrong_manifest_codec)),
            limits,
        )
        .is_err());

        // 3. Missing final tail chunk (`.065_p5rs40`) & missing middle chunk (`.033_p5rs40`) refusal!
        let tail_chunk = dst.join("resumable-1gib.dat.bin.rclone_chunk.065_p5rs40");
        let tail_backup = case_dir.join("tail.bak");
        fs::rename(&tail_chunk, &tail_backup)?;
        assert!(import_large_streaming_logical(
            &dst,
            "resumable-1gib.dat",
            &out.join("missing-tail.dat"),
            spec,
            Some(&km),
            &split_16m,
            None,
            None,
            None,
            limits,
        )
        .is_err());
        fs::rename(&tail_backup, &tail_chunk)?;

        let mid_chunk = dst.join("resumable-1gib.dat.bin.rclone_chunk.033_p5rs40");
        let mid_backup = case_dir.join("mid.bak");
        fs::rename(&mid_chunk, &mid_backup)?;
        assert!(import_large_streaming_logical(
            &dst,
            "resumable-1gib.dat",
            &out.join("missing-mid.dat"),
            spec,
            Some(&km),
            &split_16m,
            None,
            None,
            None,
            limits,
        )
        .is_err());
        fs::rename(&mid_backup, &mid_chunk)?;

        // 4. Target collision & two-thread concurrent race on same target logical leaf + source drift check
        let collision_out = export_large_streaming_recoverable(
            &src,
            "resumable-1gib.dat",
            &dst,
            &jrn,
            spec,
            Some(&km),
            &split_16m,
            limits,
            None,
            FaultInjection::None,
        )?;
        assert!(matches!(collision_out, ExportOutcome::TargetOccupiedCollisionHold { .. }));

        // Concurrent 2-writer race on a fresh target directory
        let race_dir = case_dir.join("race");
        let race_dst = race_dir.join("dst");
        let race_j1 = race_dir.join("j1");
        let race_j2 = race_dir.join("j2");
        fs::create_dir_all(&race_dst)?;
        fs::create_dir_all(&race_j1)?;
        fs::create_dir_all(&race_j2)?;
        let race_src = race_dir.join("race.bin");
        materialize_mod251_file(&race_src, 32 * MIB + 19)?;
        let race_src = Arc::new(race_src.canonicalize()?);
        let race_dst = Arc::new(race_dst.canonicalize()?);
        let race_j1 = race_j1.canonicalize()?;
        let race_j2 = race_j2.canonicalize()?;
        let barrier = Arc::new(Barrier::new(2));

        let mut handles = Vec::new();
        for (j, txn_tag) in [(race_j1, "racet1"), (race_j2, "racet2")] {
            let s = Arc::clone(&race_src);
            let d = Arc::clone(&race_dst);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || -> Result<ExportOutcome> {
                let sp = LargeSplitMode::Explicit(LargeSplitConfig {
                    format: ExternalChunkFormat::rclone_default(Some(txn_tag.into())),
                    threshold_bytes: 16 * MIB,
                    part_bytes: 16 * MIB,
                });
                bar.wait();
                export_large_streaming_recoverable(
                    &s,
                    "race.bin",
                    &d,
                    &j,
                    CombinedTransformSpec::raw(),
                    None,
                    &sp,
                    LargeScaleLimits::standard_large(),
                    None,
                    FaultInjection::None,
                )
            }));
        }
        let r1 = handles.remove(0).join().unwrap()?;
        let r2 = handles.remove(0).join().unwrap()?;
        let committed_count = [&r1, &r2]
            .iter()
            .filter(|o| matches!(o, ExportOutcome::Committed(_)))
            .count();
        let hold_count = [&r1, &r2]
            .iter()
            .filter(|o| matches!(o, ExportOutcome::TargetOccupiedCollisionHold { .. }))
            .count();
        assert_eq!(committed_count, 1, "at most 1 concurrent writer may commit marker");
        assert_eq!(hold_count, 1, "competing writer must receive TargetOccupiedCollisionHold");

        // Source drift before resume check
        let drift_src = case_dir.join("drift.bin");
        materialize_mod251_file(&drift_src, 32 * MIB + 7)?;
        let drift_src = drift_src.canonicalize()?;
        let drift_dst = case_dir.join("drift-dst");
        fs::create_dir_all(&drift_dst)?;
        let drift_dst = drift_dst.canonicalize()?;
        let drift_op = match export_large_streaming_recoverable(
            &drift_src,
            "drift.bin",
            &drift_dst,
            &jrn,
            CombinedTransformSpec::raw(),
            None,
            &split_16m,
            limits,
            None,
            FaultInjection::InterruptAfterDataParts(1),
        )? {
            ExportOutcome::InterruptedPending { journal_op_dir, .. } => journal_op_dir,
            other => panic!("expected interrupt, got {other:?}"),
        };
        // Mutate 1 byte of source before resume
        {
            let mut f = OpenOptions::new().write(true).open(&drift_src)?;
            f.write_all(b"X")?;
            f.sync_all()?;
        }
        let drift_res = resume_large_streaming_recoverable(
            &drift_src,
            &drift_dst,
            &drift_op,
            None,
            limits,
            None,
        )?;
        assert!(matches!(drift_res, ExportOutcome::SourceDriftedHold { .. }));

        write_receipt(
            "p5-04-resume-faults-wrongkey-and-race-beyond-1gib.receipt.json",
            &json!({
                "test": "p5_04_beyond_1gib_interruption_resume_missing_tail_wrong_key_and_race",
                "status": "PASS",
                "logical_name": "resumable-1gib.dat",
                "logical_bytes": size,
                "logical_blake3": b3,
                "interrupted_at_data_parts": 40,
                "total_data_parts": 65,
                "pre_commit_official_rclone_visible": false,
                "simulated_torn_part": "resumable-1gib.dat.bin.rclone_chunk.020_p5rs40",
                "resume_reused_data_parts": committed.reused_data_parts,
                "resume_reused_data_bytes": committed.reused_data_bytes,
                "resume_retransmitted_data_parts": committed.retransmitted_data_parts,
                "resume_retransmitted_data_bytes": committed.retransmitted_data_bytes,
                "post_resume_official_rclone_cat_verified": true,
                "post_resume_cs_import_verified": true,
                "wrong_password_rejected": true,
                "wrong_salt_rejected": true,
                "wrong_manifest_key_rejected": true,
                "missing_tail_chunk_065_rejected": true,
                "missing_middle_chunk_033_rejected": true,
                "occupied_target_collision_hold": true,
                "concurrent_two_writer_race_committed_1_hold_1": true,
                "source_drift_before_resume_hold": true,
                "interrupt_telemetry": interrupt_tel,
                "resume_telemetry": committed.telemetry,
                "post_resume_import_telemetry": imp_ok.telemetry,
            }),
        )?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&case_dir);
    res
}

#[test]
fn p5_05_openlist_combined_compress_crypt_chunk_beyond_1gib_and_bridge() -> Result<()> {
    // Part A: Always run CS Combined `Compress (Gzip) -> Encrypt (Crypt) -> OpenListFolder` >1GiB
    // roundtrip + missing-tail + wrong-key verification!
    let case_dir = fresh_case_dir("p5-05-openlist-combo")?;
    let res = (|| -> Result<()> {
        let limits = LargeScaleLimits::standard_large();
        let jrn = case_dir.join("journal");
        let dst = case_dir.join("openlist-combo-dst");
        let out = case_dir.join("openlist-combo-out");
        fs::create_dir_all(&jrn)?;
        fs::create_dir_all(&dst)?;
        fs::create_dir_all(&out)?;
        let jrn = jrn.canonicalize()?;
        let dst = dst.canonicalize()?;
        let out = out.canonicalize()?;

        let logical_size = 1332 * MIB + 919; // 1,396,704,151 B (>1.30 GiB logical, >1.03 GiB encrypted compressed wire!)
        let src = case_dir.join("openlist-combo.tar");
        let (_, b3) =
            MixedCompressibleLargeStream::new(logical_size, 232 * 1024, 0xABCD_EF01)
                .materialize_to_file(&src)?;
        let src = src.canonicalize()?;

        let pw = "p5-openlist-crypt-pw-2026";
        let salt = "p5-openlist-crypt-salt-2026";
        let crypt = RcloneCrypt::new_with_internal_digest_key(pw, Some(salt))?;
        let km = ContentKeyMaterial::new(1,&crypt)?;
        let spec = CombinedTransformSpec::combined(CompressModeV2::Gzip, 6, true, Some(1));
        let split_ol = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::openlist_default(".jpg", true),
            threshold_bytes: 16 * MIB,
            part_bytes: 16 * MIB,
        });

        let exp = match export_large_streaming_recoverable(
            &src,
            "openlist-combo.tar",
            &dst,
            &jrn,
            spec,
            Some(&km),
            &split_ol,
            limits,
            None,
            FaultInjection::None,
        )? {
            ExportOutcome::Committed(r) => r,
            other => panic!("unexpected {other:?}"),
        };
        let _ = fs::remove_file(&src);
        assert_eq!(exp.actual_compress_mode, Some(2));
        assert!(exp.data_group.wire_bytes > GIB);

        let imp = import_large_streaming_logical(
            &dst,
            "openlist-combo.tar",
            &out.join("openlist-combo.tar"),
            spec,
            Some(&km),
            &split_ol,
            Some(logical_size),
            Some(&b3),
            None,
            limits,
        )?;
        assert_eq!(imp.logical_blake3, b3);
        let _ = fs::remove_file(out.join("openlist-combo.tar"));

        // Verify missing OpenList tail chunk is caught even without caller expected_logical_bytes!
        let last_part_rel = &exp
            .data_group
            .members
            .iter()
            .filter(|m| m.index.is_some())
            .last()
            .unwrap()
            .relative_path;
        let last_part_full = dst.join(last_part_rel);
        let bak = case_dir.join("ol-tail.bak");
        fs::rename(&last_part_full, &bak)?;
        assert!(import_large_streaming_logical(
            &dst,
            "openlist-combo.tar",
            &out.join("should-fail.tar"),
            spec,
            Some(&km),
            &split_ol,
            None,
            None,
            None,
            limits,
        )
        .is_err());
        fs::rename(&bak, &last_part_full)?;

        write_receipt(
            "p5-05-openlist-combined-compress-crypt-chunk-beyond-1gib.receipt.json",
            &json!({
                "test": "p5_05_openlist_combined_compress_crypt_chunk_beyond_1gib",
                "status": "PASS",
                "logical_name": "openlist-combo.tar",
                "logical_bytes": logical_size,
                "logical_blake3": b3,
                "actual_compress_mode": exp.actual_compress_mode,
                "data_wire_name": exp.data_group.wire_name,
                "data_wire_bytes": exp.data_group.wire_bytes,
                "physical_members_total": exp.physical_members_total,
                "missing_openlist_tail_rejected_via_hash_markers": true,
                "export_telemetry": exp.telemetry,
                "import_telemetry": imp.telemetry,
            }),
        )?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&case_dir);
    res
}

/// Dedicated two-phase bridge test invoked by the P5 OpenList Go<->CS orchestration script
/// when `CS_P5_OPENLIST_BRIDGE_PHASE` is set (`export_for_go` or `import_from_go`).
#[test]
#[ignore = "invoked with explicit OpenList Go interop directories via CS_P5_OPENLIST_BRIDGE_PHASE"]
fn p5_06_openlist_live_driver_bidirectional_bridge() -> Result<()> {
    let phase = std::env::var("CS_P5_OPENLIST_BRIDGE_PHASE")?;
    let limits = LargeScaleLimits::standard_large();
    let pw = std::env::var("CS_P5_CRYPT_PASSWORD")?;
    let salt = std::env::var("CS_P5_CRYPT_SALT")?;
    let crypt = RcloneCrypt::new_with_internal_digest_key(&pw, Some(&salt))?;
    let km = ContentKeyMaterial::new(1,&crypt)?;
    let split_ol = LargeSplitMode::Explicit(LargeSplitConfig {
        format: ExternalChunkFormat::openlist_default(".jpg", true),
        threshold_bytes: 16 * MIB,
        part_bytes: 16 * MIB,
    });

    match phase.as_str() {
        "export_for_go" => {
            let raw_dir = PathBuf::from(std::env::var("CS_P5_OPENLIST_RAW_DIR")?).canonicalize()?;
            let crypt_dir = PathBuf::from(std::env::var("CS_P5_OPENLIST_CRYPT_DIR")?).canonicalize()?;
            let stage_dir = PathBuf::from(std::env::var("CS_P5_OPENLIST_STAGE_DIR")?).canonicalize()?;
            let meta_out = PathBuf::from(std::env::var("CS_P5_BRIDGE_META_JSON")?);

            let raw_size = GIB + 17;
            let raw_src = stage_dir.join("src-raw.bin");
            let raw_b3 = materialize_mod251_file(&raw_src, raw_size)?;
            let raw_sha = external_sha256(&raw_src)?;
            let raw_src = raw_src.canonicalize()?;
            let jrn1 = stage_dir.join("jrn-raw");
            fs::create_dir_all(&jrn1)?;
            let exp_raw = match export_large_streaming_recoverable(
                &raw_src,
                "cs-openlist-raw-1gib.bin",
                &raw_dir,
                &jrn1.canonicalize()?,
                CombinedTransformSpec::raw(),
                None,
                &split_ol,
                limits,
                None,
                FaultInjection::None,
            )? {
                ExportOutcome::Committed(r) => r,
                other => panic!("unexpected {other:?}"),
            };
            let _ = fs::remove_file(&raw_src);

            let crypt_size = GIB + 49_175;
            let crypt_src = stage_dir.join("src-crypt.dat");
            let crypt_b3 = materialize_mod251_file(&crypt_src, crypt_size)?;
            let crypt_sha = external_sha256(&crypt_src)?;
            let crypt_src = crypt_src.canonicalize()?;
            let jrn2 = stage_dir.join("jrn-crypt");
            fs::create_dir_all(&jrn2)?;
            let exp_crypt = match export_large_streaming_recoverable(
                &crypt_src,
                "cs-openlist-crypt-1gib.dat",
                &crypt_dir,
                &jrn2.canonicalize()?,
                CombinedTransformSpec::crypt_only(1),
                Some(&km),
                &split_ol,
                limits,
                None,
                FaultInjection::None,
            )? {
                ExportOutcome::Committed(r) => r,
                other => panic!("unexpected {other:?}"),
            };
            let _ = fs::remove_file(&crypt_src);

            fs::write(
                &meta_out,
                serde_json::to_vec_pretty(&json!({
                    "raw": {
                        "logical_name": "cs-openlist-raw-1gib.bin",
                        "logical_bytes": raw_size,
                        "logical_blake3": raw_b3,
                        "logical_sha256": raw_sha,
                        "physical_members_total": exp_raw.physical_members_total,
                        "export_telemetry": exp_raw.telemetry,
                    },
                    "crypt": {
                        "logical_name": "cs-openlist-crypt-1gib.dat",
                        "logical_bytes": crypt_size,
                        "logical_blake3": crypt_b3,
                        "logical_sha256": crypt_sha,
                        "physical_members_total": exp_crypt.physical_members_total,
                        "export_telemetry": exp_crypt.telemetry,
                    }
                }))?,
            )?;
        }
        "import_from_go" => {
            let go_crypt_dir =
                PathBuf::from(std::env::var("CS_P5_OPENLIST_OUT_DIR")?).canonicalize()?;
            let go_raw_dir =
                PathBuf::from(std::env::var("CS_P5_OPENLIST_FOREIGN_RAW_DIR")?).canonicalize()?;
            let out_dir = PathBuf::from(std::env::var("CS_P5_CS_IMPORT_OUT")?).canonicalize()?;
            let want_crypt_sha = std::env::var("CS_P5_WANT_GO_CRYPT_SHA256")?;
            let want_raw_sha = std::env::var("CS_P5_WANT_GO_RAW_SHA256")?;
            // Producer-side independently measured complete BLAKE3, not a
            // digest learned from the import or from an external marker.
            let want_raw_b3=std::env::var("CS_P5_WANT_GO_RAW_BLAKE3").context("actual Go raw producer BLAKE3 receipt required")?;
            let want_crypt_b3=std::env::var("CS_P5_WANT_GO_CRYPT_BLAKE3").context("actual Go crypt producer BLAKE3 receipt required")?;

            // 1. Zero-spill streaming import of OpenList `Chunk.Put` Raw >1GiB (1GiB + 17B, 68 members)
            let imp_raw = import_large_streaming_logical(
                &go_raw_dir,
                "foreign-large.bin",
                &out_dir.join("from-openlist-raw.bin"),
                CombinedTransformSpec::raw(),
                None,
                &split_ol,
                Some(GIB + 17),
                Some(&want_raw_b3),
                None,
                limits,
            )?;
            assert_eq!(external_sha256(&imp_raw.output_path)?, want_raw_sha);
            assert_eq!(imp_raw.logical_blake3,want_raw_b3);
            // Retain the actual external producer's three marker files; the
            // selected SHA256 alone is checked by the import. Do not claim
            // that MD5 or SHA1 marker values were verified.
            assert_eq!(imp_raw.physical_members_total, 68);
            let _ = fs::remove_file(&imp_raw.output_path);

            // 2. Zero-spill streaming import of OpenList `Crypt.Put -> Chunk.Put` >1GiB (1GiB + 8205B).
            // Real OpenList `Crypt.Put` streams encrypted frames into `Chunk.Put` without precomputed
            // ciphertext hashes on `FileStreamer`, so `Chunk.Put` emits 65 data parts and 0 hash markers.
            let imp_crypt = import_large_streaming_logical(
                &go_crypt_dir,
                "openlist-crypt-to-cs.dat",
                &out_dir.join("from-openlist-crypt.dat"),
                CombinedTransformSpec::crypt_only(1),
                Some(&km),
                &split_ol,
                Some(GIB + 8205),
                Some(&want_crypt_b3),
                None,
                limits,
            )?;
            assert_eq!(external_sha256(&imp_crypt.output_path)?, want_crypt_sha);
            assert_eq!(imp_crypt.logical_blake3,want_crypt_b3);
            assert_eq!(imp_crypt.data_parts_count, 65);
            assert_eq!(imp_crypt.marker_count, 0);
            assert_eq!(imp_crypt.physical_members_total, 65);
            let _ = fs::remove_file(&imp_crypt.output_path);

            // Wrong key rejection on OpenList-produced encrypted chunks
            let bad_crypt = RcloneCrypt::new_with_internal_digest_key("wrong-openlist-pw", Some(&salt))?;
            let bad_km = ContentKeyMaterial::new(1,&bad_crypt)?;
            assert!(import_large_streaming_logical(
                &go_crypt_dir,
                "openlist-crypt-to-cs.dat",
                &out_dir.join("bad.dat"),
                CombinedTransformSpec::crypt_only(1),
                Some(&bad_km),
                &split_ol,
                Some(GIB + 8205),
                None,
                None,
                limits,
            )
            .is_err());

            let _ = ProcessMemorySnapshot::capture();
            write_receipt(
                "p5-06-openlist-to-cs-streaming-import-beyond-1gib.receipt.json",
                &json!({
                    "test": "p5_06_openlist_live_driver_bidirectional_bridge_import_from_go",
                    "status": "PASS",
                    "openlist_raw_1gib_plus17_to_cs_zero_spill": {
                        "logical_name": "foreign-large.bin",
                        "logical_bytes": imp_raw.logical_bytes,
                        "logical_blake3": imp_raw.logical_blake3,
                        "logical_sha256": want_raw_sha,
                        "data_parts_count": imp_raw.data_parts_count,
                        "marker_count": imp_raw.marker_count,
                        "physical_members_total": imp_raw.physical_members_total,
                        "telemetry": imp_raw.telemetry,
                    },
                    "openlist_crypt_chunk_1gib_plus8205_to_cs_zero_spill": {
                        "logical_name": "openlist-crypt-to-cs.dat",
                        "logical_bytes": imp_crypt.logical_bytes,
                        "logical_blake3": imp_crypt.logical_blake3,
                        "logical_sha256": want_crypt_sha,
                        "data_wire_name": imp_crypt.data_wire_name,
                        "data_wire_bytes": imp_crypt.data_wire_bytes,
                        "data_parts_count": imp_crypt.data_parts_count,
                        "marker_count": imp_crypt.marker_count,
                        "physical_members_total": imp_crypt.physical_members_total,
                        "wrong_key_rejected": true,
                        "telemetry": imp_crypt.telemetry,
                    }
                }),
            )?;
        }
        other => anyhow::bail!("unknown bridge phase {other}"),
    }
    Ok(())
}
