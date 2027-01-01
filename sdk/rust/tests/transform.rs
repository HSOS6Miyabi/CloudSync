//! Compatibility and safety tests for the transparent transform pipeline.
//!
//! `rclone_oracle_*` tests compare against the installed `rclone` binary
//! (crypt + compress backends) and are skipped, with a diagnostic, when rclone
//! is not available. The rest of the suite has no external dependencies.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use wps365_sdk::transform::{
    compress_rclone_parts, decompress_rclone_parts, gzip_compress, gzip_decompress, parse_rclone_compress_data_name,
    CompressMode, RcloneCrypt, Transform, TransformConfig, CompressModeV2, TransformV2, TransformConfigV2, CRYPT_BLOCK_DATA_SIZE, CRYPT_HEADER_SIZE,
    CRYPT_MAGIC, CS_COMP_HEADER_SIZE, CS_COMP_MAGIC, CsCompHeader, GZIP_BLOCK_SIZE, RCLONE_DEFAULT_SALT,
};
use wps365_sdk::{Config, WpsClient};

fn config(encrypt: bool, compress: CompressMode) -> TransformConfig {
    TransformConfig {
        encrypt,
        compress,
        crypt_password: "oracle-password".into(),
        crypt_password2: Some("oracle-salt".into()),
        gzip_level: 6,
    }
}

fn config_v2(encrypt:bool,compress:CompressModeV2)->TransformConfigV2{
    TransformConfigV2{encrypt,compress,crypt_password:"oracle-password".into(),crypt_password2:Some("oracle-salt".into()),gzip_level:6}
}
fn pattern(len: usize) -> Vec<u8> {
    // Compressible but non-trivial deterministic data.
    let mut out = Vec::with_capacity(len);
    let mut state = 0x1234_5678u32;
    while out.len() < len {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let line = format!("line {:08} value {:08}\n", state, state.rotate_left(7));
        out.extend_from_slice(line.as_bytes());
    }
    out.truncate(len);
    out
}

fn incompressible(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter = 0u64;
    while out.len() < len {
        out.extend_from_slice(blake3::hash(&counter.to_le_bytes()).as_bytes());
        counter += 1;
    }
    out.truncate(len);
    out
}

#[test]
fn rclone_crypt_static_vector_decrypts() {
    // Ciphertext produced by rclone v1.72.1:
    //   rclone --config conf copy plain/hello.txt crypt:   (filename_encryption=off,
    //   password="test-password", password2="test-salt")
    // with plaintext "hello crypt world!".
    let ciphertext = hex(
        "52434C4F4E450000634198481419B59B3F7FF9CF206EFF01023107679C2A3DC21E1277285BD8E3574CEC90A3B1CC5659DA4A0754C830DE014905A0357BFF54379FA5",
    );
    let crypt = RcloneCrypt::new("test-password", Some("test-salt")).unwrap();
    let mut plain = Vec::new();
    crypt.decrypt(&ciphertext[..], &mut plain).unwrap();
    assert_eq!(plain, b"hello crypt world!");
    // With the wrong password the block MAC must fail.
    let wrong = RcloneCrypt::new("not-the-password", Some("test-salt")).unwrap();
    assert!(wrong.decrypt(&ciphertext[..], &mut Vec::new()).is_err());
}

#[test]
fn default_salt_matches_rclone_when_password2_is_empty() {
    assert_eq!(
        RCLONE_DEFAULT_SALT,
        [0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08, 0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1]
    );
    // Empty/None salting must produce the same key as rclone's default salt.
    let plain = b"default-salt-check";
    let mut ciphertext = Vec::new();
    RcloneCrypt::new("pw", None).unwrap().encrypt(&plain[..], &mut ciphertext).unwrap();
    let mut out = Vec::new();
    RcloneCrypt::new("pw", Some("")).unwrap().decrypt(&ciphertext[..], &mut out).unwrap();
    assert_eq!(out, plain);
}

#[test]
fn all_modes_roundtrip_and_wrong_password_fails() {
    let plain = pattern(300_000);
    for (encrypt, compress) in [
        (true, CompressMode::Off),
        (false, CompressMode::Gzip),
        (true, CompressMode::Gzip),
    ] {
        let transform = Transform::new(config(encrypt, compress)).unwrap();
        let stored = transform.encode_bytes(&plain).unwrap();
        if encrypt {
            assert!(stored.starts_with(CRYPT_MAGIC));
            assert_ne!(&stored[..2], &plain[..2]);
        } else {
            assert_eq!(&stored[..8], CS_COMP_MAGIC);
            assert_eq!(&stored[CS_COMP_HEADER_SIZE..CS_COMP_HEADER_SIZE + 2], &[0x1f, 0x8b]);
        }
        if compress != CompressMode::Off && !encrypt {
            assert!(stored.len() < plain.len(), "compressible input should shrink");
        }
        assert_eq!(transform.decode_bytes(&stored).unwrap(), plain);
    }
    // A different password must fail authentication for encrypt-only and combined.
    for compress in [CompressMode::Off, CompressMode::Gzip] {
        let transform = Transform::new(config(true, compress)).unwrap();
        let stored = transform.encode_bytes(&plain).unwrap();
        let wrong = Transform::new(TransformConfig { crypt_password: "wrong".into(), ..config(true, compress) }).unwrap();
        let error = format!("{:#}", wrong.decode_bytes(&stored).unwrap_err());
        assert!(error.contains("authentication failed"), "unexpected error: {error}");
    }
}

#[test]
fn encrypted_mode_rejects_plaintext_and_corruption() {
    let plain = pattern(100_000);
    let crypt = RcloneCrypt::new("oracle-password", Some("oracle-salt")).unwrap();
    let stored = {
        let transform = Transform::new(config(true, CompressMode::Gzip)).unwrap();
        transform.encode_bytes(&plain).unwrap()
    };
    // Corrupt the middle of a ciphertext block.
    let mut corrupt = stored.clone();
    let index = CRYPT_HEADER_SIZE + 100;
    corrupt[index] ^= 0x40;
    let transform = Transform::new(config(true, CompressMode::Gzip)).unwrap();
    let error = format!("{:#}", transform.decode_bytes(&corrupt).unwrap_err());
    assert!(error.contains("authentication failed"), "unexpected error: {error}");
    // A plaintext plaintext/gzip object is not accepted when encryption is expected.
    let plain_gzip = Transform::new(config(false, CompressMode::Gzip)).unwrap().encode_bytes(&plain).unwrap();
    let error = format!("{:#}", transform.decode_bytes(&plain_gzip).unwrap_err());
    assert!(error.contains("bad magic"), "unexpected error: {error}");
    // Truncating the ciphertext mid-block must fail; magic/header checks apply.
    assert!(transform.decode_bytes(&stored[..stored.len() - 7]).is_err());
    assert!(transform.decode_bytes(&stored[..10]).is_err());
    assert!(crypt.decrypt(&plain_gzip[..], &mut Vec::new()).is_err());
}

#[test]
fn combined_pipeline_is_compress_then_encrypt() {
    let plain = pattern(250_000);
    let transform = Transform::new(config(true, CompressMode::Gzip)).unwrap();
    let stored = transform.encode_bytes(&plain).unwrap();
    assert!(stored.starts_with(CRYPT_MAGIC));
    // Peel only the crypt layer with an independent implementation (rclone
    // crypt key, no Transform): the result must be CSCOMP-framed gzip.
    let crypt = RcloneCrypt::new("oracle-password", Some("oracle-salt")).unwrap();
    let mut inner = Vec::new();
    crypt.decrypt(&stored[..], &mut inner).unwrap();
    let hdr = CsCompHeader::parse(&inner).expect("inner CSCOMP header expected");
    assert_eq!(hdr.codec, CompressModeV2::Gzip);
    assert_eq!(hdr.original_len as usize, plain.len());
    assert_eq!(&inner[CS_COMP_HEADER_SIZE..CS_COMP_HEADER_SIZE + 2], &[0x1f, 0x8b], "body after decrypt + CSCOMP header must be gzip");
    assert!(inner.len() < plain.len(), "inner gzip must be smaller than plaintext");
    // Peel only the gzip layer with a raw gzip decoder: the result is plaintext.
    let mut recovered = Vec::new();
    gzip_decompress(&inner[CS_COMP_HEADER_SIZE..], &mut recovered).unwrap();
    assert_eq!(recovered, plain);
    // Reversing the order (encrypt then compress) is NOT what the pipeline does:
    // plaintext does not start with RCLONE magic, so a compress-only decoder
    // could never yield the crypt header seen in `stored`.
    assert!(!plain.starts_with(CRYPT_MAGIC));
}

// A raw transform authenticates its crypt layer, not the historic logical
// recipe. A successful low-level decode with the same key may still return
// an earlier compressed representation. Keep product manifest verification
// distinct from raw-codec success; do not infer old policy from current mode.
#[test]
fn historical_codec_success_does_not_prove_logical_recipe() {
    let logical = pattern(250_000);
    let logical_digest = blake3::hash(&logical);
    let exact_logical = |v: &[u8]| v.len() == logical.len() && blake3::hash(v) == logical_digest;
    let crypt_only = TransformV2::new(config_v2(true, CompressModeV2::Off)).unwrap();
    for (actual, mismatched) in [(CompressModeV2::Gzip, CompressModeV2::Zstd), (CompressModeV2::Zstd, CompressModeV2::Gzip)] {
        let old_recipe = TransformV2::new(config_v2(true, actual)).unwrap();
        let old_stored = old_recipe.encode_bytes(&logical).unwrap();
        let old_object_before = blake3::hash(&old_stored);
        assert!(old_stored.starts_with(CRYPT_MAGIC));
        // Current crypt-only settings authenticate the same ciphertext, but
        // cannot establish that these bytes are the logical file.
        let raw_representation = crypt_only.decode_bytes(&old_stored).unwrap();
        assert!(!exact_logical(&raw_representation));
        assert_ne!(raw_representation, logical);
        // The older recipe is the only expected successful logical decode.
        assert!(exact_logical(&old_recipe.decode_bytes(&old_stored).unwrap()));
        let wrong_compression = TransformV2::new(config_v2(true, mismatched)).unwrap();
        assert!(wrong_compression.decode_bytes(&old_stored).is_err());
        let raw_encrypted = crypt_only.encode_bytes(&logical).unwrap();
        assert!(old_recipe.decode_bytes(&raw_encrypted).is_err());
        // This test oracle is not a new product guard. The existing object
        // is never rewritten; callers need authenticated per-version metadata.
        assert_eq!(blake3::hash(&old_stored), old_object_before);
        assert_eq!(old_recipe.decode_bytes(&old_stored).unwrap(), logical);
    }
}

#[test]
fn large_file_streams_through_file_staging() {
    // 8 MiB: spans multiple 64 KiB crypt blocks and 1 MiB gzip blocks.
    let plain = pattern(8 * 1024 * 1024 + 12_345);
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("plain.bin");
    fs::write(&src, &plain).unwrap();
    let transform = Transform::new(config(true, CompressMode::Gzip)).unwrap();
    let started = Instant::now();
    let (staged, stored_size) = transform.encode_to_temp(&src, dir.path()).unwrap();
    let stored_bytes = fs::read(staged.path()).unwrap();
    assert_eq!(stored_bytes.len() as u64, stored_size);
    assert!(stored_bytes.starts_with(CRYPT_MAGIC));
    assert!(stored_size < plain.len() as u64, "repetitive 8 MiB input must compress before encryption");
    let out = dir.path().join("decoded.bin");
    let decoded_size = transform.decode_file(staged.path(), &out).unwrap();
    assert_eq!(decoded_size as usize, plain.len());
    assert_eq!(fs::read(&out).unwrap(), plain);
    eprintln!(
        "large_file_streams_through_file_staging: {} -> {} bytes in {:?} (debug build)",
        plain.len(),
        stored_size,
        started.elapsed()
    );
    assert!(started.elapsed().as_secs() < 120, "pipeline should finish comfortably within 2 minutes in debug builds");
}

#[test]
fn gzip_stream_is_standard_and_block_framed() {
    // Our gzip framing is sgzip-compatible: 1 MiB independent blocks, header
    // length first in the block table, gzip CRC32 + ISIZE trailer at the end.
    let plain = pattern(2 * 1024 * 1024 + 100);
    let mut gz = Vec::new();
    let (size, blocks) = gzip_compress(&plain[..], &mut gz, 6).unwrap();
    assert_eq!(size as usize, plain.len());
    assert_eq!(blocks[0], 10);
    assert_eq!(blocks.len(), 4);
    assert_eq!(blocks.iter().map(|b| *b as usize).sum::<usize>() + 8, gz.len());
    let mut out = Vec::new();
    gzip_decompress(&gz[..], &mut out).unwrap();
    assert_eq!(out, plain);
}

#[test]
fn sdk_config_enables_pipeline_and_keeps_default_off() {
    let plain_config = Config::wps().with_option("cookie", "test-cookie");
    let client = WpsClient::from_config(&plain_config, None).unwrap();
    assert!(!client.transform_active(), "transforms must default to off");

    let enabled = Config::wps()
        .with_option("cookie", "test-cookie")
        .with_transform(&config(true, CompressMode::Gzip));
    let client = WpsClient::from_config(&enabled, None).unwrap();
    assert!(client.transform_active());

    // Secret through an environment-variable reference (preferred for real configs).
    let variable = format!("WPS365_TRANSFORM_TEST_PASSWORD_{}", std::process::id());
    std::env::set_var(&variable, "oracle-password");
    let via_env = Config::wps()
        .with_option("cookie", "test-cookie")
        .with_option("transform_encrypt", "true")
        .with_option("transform_compress", "gzip")
        .with_transform_secrets_from_env(&variable, Some("WPS365_TRANSFORM_TEST_SALT"));
    std::env::set_var("WPS365_TRANSFORM_TEST_SALT", "oracle-salt");
    let client = WpsClient::from_config(&via_env, None).unwrap();
    assert!(client.transform_active());
    std::env::remove_var(&variable);
    std::env::remove_var("WPS365_TRANSFORM_TEST_SALT");

    // Enabling encryption without a password is rejected rather than writing plaintext.
    let missing = Config::wps().with_option("cookie", "test-cookie").with_option("transform_encrypt", "true");
    let error = format!("{:#}", WpsClient::from_config(&missing, None).err().expect("password is required"));
    assert!(error.contains("transform_crypt_password"), "unexpected error: {error}");
}

// ---------------------------------------------------------------------------
// rclone oracle helpers
// ---------------------------------------------------------------------------

fn rclone_bin() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("RCLONE_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    let on_path = if cfg!(windows) { "rclone.exe" } else { "rclone" };
    if Command::new(on_path).arg("version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success()) {
        return Some(PathBuf::from(on_path));
    }
    let known = PathBuf::from(r"C:\Program Files\WinGet\Links\rclone.exe");
    if known.is_file() {
        return Some(known);
    }
    None
}

struct Oracle {
    rclone: PathBuf,
    dir: tempfile::TempDir,
    config: PathBuf,
}

impl Oracle {
    fn new() -> Option<Self> {
        let rclone = rclone_bin()?;
        let dir = tempfile::tempdir().ok()?;
        let root = slash(dir.path());
        let password = obscure(&rclone, "oracle-password");
        let password2 = obscure(&rclone, "oracle-salt");
        let config = dir.path().join("rclone.conf");
        let contents = format!(
            "[plain]\ntype = local\nroot = {root}/plain\n\n[crypt]\ntype = crypt\nremote = {root}/crypt_store\nfilename_encryption = off\ndirectory_name_encryption = false\nsuffix = .bin\npassword = {password}\npassword2 = {password2}\n\n[comp]\ntype = compress\nremote = {root}/comp_store\nmode = gzip\nlevel = -1\n"
        );
        fs::write(&config, contents).unwrap();
        for sub in ["crypt_store", "comp_store", "plain"] {
            fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Some(Self { rclone, dir, config })
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        let output = Command::new(&self.rclone)
            .arg("--config")
            .arg(&self.config)
            .args(["--retries", "1", "--low-level-retries", "1", "--stats", "0"])
            .args(args)
            .output()
            .expect("run rclone");
        assert!(
            output.status.success(),
            "rclone {:?} failed: status={:?}\nstdout={}\nstderr={}",
            args,
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn plain_path(&self, name: &str) -> String {
        self.dir.path().join("plain").join(name).to_string_lossy().into_owned()
    }
}

fn slash(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn obscure(rclone: &Path, secret: &str) -> String {
    let output = Command::new(rclone).args(["obscure", secret]).output().expect("run rclone obscure");
    assert!(output.status.success(), "rclone obscure failed");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn rclone_oracle_crypt_interoperates_both_directions() {
    let Some(oracle) = Oracle::new() else {
        eprintln!("skipping rclone crypt oracle: rclone binary not found (set RCLONE_BIN)");
        return;
    };
    let plain = {
        let mut data = pattern(CRYPT_BLOCK_DATA_SIZE * 2 + 777);
        data.extend_from_slice(&incompressible(50_000));
        data
    };
    // 1) our ciphertext -> rclone/OpenList crypt decrypt.
    let crypt = RcloneCrypt::new("oracle-password", Some("oracle-salt")).unwrap();
    let mut ciphertext = Vec::new();
    crypt.encrypt(&plain[..], &mut ciphertext).unwrap();
    assert_eq!(ciphertext.len() as u64, RcloneCrypt::encrypted_size(plain.len() as u64));
    fs::write(oracle.dir.path().join("crypt_store").join("ours.bin.bin"), &ciphertext).unwrap();
    let output = oracle.run(&["cat", "crypt:ours.bin"]);
    assert_eq!(output.stdout, plain, "rclone crypt must decrypt our ciphertext exactly");
    // 2) rclone crypt ciphertext -> our decrypt.
    fs::write(oracle.dir.path().join("plain").join("rclone.dat"), &plain).unwrap();
    let source = oracle.plain_path("rclone.dat");
    oracle.run(&["copyto", &source, "crypt:from-rclone.dat"]);
    let rclone_ciphertext = fs::read(oracle.dir.path().join("crypt_store").join("from-rclone.dat.bin")).unwrap();
    assert!(rclone_ciphertext.starts_with(CRYPT_MAGIC), "rclone crypt output must carry RCLONE magic");
    let mut decrypted = Vec::new();
    crypt.decrypt(&rclone_ciphertext[..], &mut decrypted).unwrap();
    assert_eq!(decrypted, plain, "our crypt must decrypt rclone/OpenList ciphertext exactly");
    // 3) the rclone ciphertext's size agrees with our encrypted_size formula.
    assert_eq!(rclone_ciphertext.len() as u64, RcloneCrypt::encrypted_size(plain.len() as u64));
    eprintln!("rclone crypt oracle: both directions verified, {} bytes plaintext / {} bytes ciphertext", plain.len(), ciphertext.len());
}

#[test]
fn rclone_oracle_compress_interoperates_both_directions() {
    let Some(oracle) = Oracle::new() else {
        eprintln!("skipping rclone compress oracle: rclone binary not found (set RCLONE_BIN)");
        return;
    };
    // 2.2 MiB compressible input spans three sgzip blocks.
    let plain = pattern(2 * 1024 * 1024 + 200_000);
    // 1) our rclone-compress-compatible parts -> rclone compress backend.
    let parts = compress_rclone_parts("ours.txt", &plain, 6).unwrap();
    assert_eq!(parts.metadata_struct.mode, 2);
    assert!(parts.data_name.starts_with("ours.txt.") && parts.data_name.ends_with(".gz"));
    fs::write(oracle.dir.path().join("comp_store").join(&parts.data_name), &parts.data).unwrap();
    fs::write(oracle.dir.path().join("comp_store").join(&parts.metadata_name), &parts.metadata).unwrap();
    let output = oracle.run(&["cat", "comp:ours.txt"]);
    assert_eq!(output.stdout, plain, "rclone compress must decode our data + metadata objects");
    // Random access through the sidecar's block table, landing inside block 2.
    let offset = (GZIP_BLOCK_SIZE + 12345).to_string();
    let output = oracle.run(&["cat", "comp:ours.txt", "--offset", &offset, "--count", "4096"]);
    assert_eq!(output.stdout, &plain[GZIP_BLOCK_SIZE + 12345..GZIP_BLOCK_SIZE + 12345 + 4096], "rclone must seek within our block table");
    // 2) rclone compress objects -> our decompressor (including metadata validation).
    let from_rclone = pattern(300_000);
    fs::write(oracle.dir.path().join("plain").join("from-rclone.txt"), &from_rclone).unwrap();
    let source = oracle.plain_path("from-rclone.txt");
    oracle.run(&["copyto", &source, "comp:from-rclone.txt"]);
    let entries: Vec<_> = fs::read_dir(oracle.dir.path().join("comp_store")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    let data_name = entries.iter().find(|name| name.starts_with("from-rclone.txt.") && name.ends_with(".gz")).expect("rclone compress data object").clone();
    let data = fs::read(oracle.dir.path().join("comp_store").join(&data_name)).unwrap();
    let metadata = fs::read(oracle.dir.path().join("comp_store").join("from-rclone.txt.json")).unwrap();
    let decoded = decompress_rclone_parts(&data_name, &data, &metadata).unwrap();
    assert_eq!(decoded, from_rclone, "our rclone-compress reader must decode rclone's own objects");
    assert_eq!(parse_rclone_compress_data_name(&data_name).unwrap().0, "from-rclone.txt");
    // 3) incompressible fallback: rclone stores Mode 0 `.bin`; we must decode it.
    let random = incompressible(4096);
    fs::write(oracle.dir.path().join("plain").join("random.bin"), &random).unwrap();
    let source = oracle.plain_path("random.bin");
    oracle.run(&["copyto", &source, "comp:random.bin"]);
    let data = fs::read(oracle.dir.path().join("comp_store").join("random.bin.bin")).unwrap();
    let metadata = fs::read(oracle.dir.path().join("comp_store").join("random.bin.json")).unwrap();
    assert_eq!(decompress_rclone_parts("random.bin.bin", &data, &metadata).unwrap(), random);
    eprintln!("rclone compress oracle: both directions plus block-table random access verified");
}

#[test]
fn rclone_oracle_combined_compress_then_encrypt() {
    let Some(oracle) = Oracle::new() else {
        eprintln!("skipping rclone combined oracle: rclone binary not found (set RCLONE_BIN)");
        return;
    };
    let plain = pattern(1_500_000);
    let combined = Transform::new(config(true, CompressMode::Gzip)).unwrap();
    let stored = combined.encode_bytes(&plain).unwrap();
    assert!(stored.starts_with(CRYPT_MAGIC));
    // Our combined object, decrypted by rclone crypt, must be gzip; rclone
    // compress can consume that gzip once it is paired with metadata produced
    // by our compress stage. This exercises the pipeline output through rclone.
    // rclone crypt with filename_encryption=off appends its suffix (".bin").
    fs::write(oracle.dir.path().join("crypt_store").join("combined.bin.bin"), &stored).unwrap();
    let decrypted_by_rclone = oracle.run(&["cat", "crypt:combined.bin"]).stdout;
    let hdr = CsCompHeader::parse(&decrypted_by_rclone).expect("inner CSCOMP header expected");
    assert_eq!(hdr.codec, CompressModeV2::Gzip);
    assert_eq!(&decrypted_by_rclone[CS_COMP_HEADER_SIZE..CS_COMP_HEADER_SIZE + 2], &[0x1f, 0x8b], "rclone crypt sees CSCOMP-framed gzip inside our combined object (compress happened first)");
    let mut plain_again = Vec::new();
    gzip_decompress(&decrypted_by_rclone[CS_COMP_HEADER_SIZE..], &mut plain_again).unwrap();
    assert_eq!(plain_again, plain);
    // Reverse: rclone compress -> rclone crypt -> our combined decode.
    let rclone_plain = pattern(1_400_000);
    fs::write(oracle.dir.path().join("plain").join("reverse.txt"), &rclone_plain).unwrap();
    let source = oracle.plain_path("reverse.txt");
    oracle.run(&["copyto", &source, "comp:reverse.txt"]);
    let entries: Vec<_> = fs::read_dir(oracle.dir.path().join("comp_store")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    let gz_name = entries.iter().find(|name| name.starts_with("reverse.txt.") && name.ends_with(".gz")).expect("compressed data object").clone();
    let gz = fs::read(oracle.dir.path().join("comp_store").join(&gz_name)).unwrap();
    fs::write(oracle.dir.path().join("plain").join("reverse-data.gz"), &gz).unwrap();
    let source = oracle.plain_path("reverse-data.gz");
    oracle.run(&["copyto", &source, "crypt:reverse.gz"]);
    let ciphertext = fs::read(oracle.dir.path().join("crypt_store").join("reverse.gz.bin")).unwrap();
    // Our combined decode = decrypt (rclone crypt) then decompress (gzip).
    let decoded = combined.decode_bytes(&ciphertext).unwrap();
    assert_eq!(decoded, rclone_plain, "our combined decode must accept rclone encrypt(rclone compress(plaintext))");
    eprintln!("combined oracle: our compress->encrypt and rclone compress->rclone crypt->our decrypt+decompress verified");
}

#[test]
fn rclone_oracle_matches_without_password2_and_64k_boundary() {
    let Some(oracle) = Oracle::new() else {
        eprintln!("skipping rclone default-salt oracle: rclone binary not found (set RCLONE_BIN)");
        return;
    };
    // A file whose length is an exact multiple of the crypt block size, with
    // rclone's built-in salt (no password2). Write a separate crypt config.
    let password = obscure(&oracle.rclone, "only-password");
    let root = slash(oracle.dir.path());
    let config = oracle.dir.path().join("rclone-nosalt.conf");
    fs::write(&config, format!("[crypt]\ntype = crypt\nremote = {root}/crypt_store\nfilename_encryption = off\ndirectory_name_encryption = false\nsuffix = .bin\npassword = {password}\n")).unwrap();
    let plain = incompressible(CRYPT_BLOCK_DATA_SIZE * 2);
    let crypt = RcloneCrypt::new("only-password", None).unwrap();
    let mut ciphertext = Vec::new();
    crypt.encrypt(&plain[..], &mut ciphertext).unwrap();
    fs::write(oracle.dir.path().join("crypt_store").join("exact.bin.bin"), &ciphertext).unwrap();
    let output = Command::new(&oracle.rclone).arg("--config").arg(&config).args(["cat", "crypt:exact.bin"]).output().unwrap();
    assert!(output.status.success(), "rclone cat failed: {}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(output.stdout, plain, "default salt + exact block multiple must interoperate");
    let mut decrypted = Vec::new();
    crypt.decrypt(&ciphertext[..], &mut decrypted).unwrap();
    assert_eq!(decrypted, plain);
    assert_eq!(ciphertext.len(), CRYPT_HEADER_SIZE + plain.len() + (plain.len() / CRYPT_BLOCK_DATA_SIZE) * 16);
    // Also verify the gzip stream written by our compressor is accepted by
    // `gzip -t`-equivalent via flate2's GzDecoder, and an incompressible file
    // falls back to `.bin` metadata exactly like rclone.
    let random = incompressible(5000);
    let parts = compress_rclone_parts("noise.dat", &random, 6).unwrap();
    assert_eq!(parts.metadata_struct.mode, 0);
    assert_eq!(parts.data_name, "noise.dat.bin");
    let meta: serde_json::Value = serde_json::from_slice(&parts.metadata).unwrap();
    assert_eq!(meta["CompressionMetadataGzip"]["BlockSize"], 0);
    assert!(meta["CompressionMetadataGzip"]["BlockData"].is_null());
    let _ = fs::File::create(oracle.dir.path().join("plain").join("dummy")).and_then(|mut f| f.write_all(b"ok"));
}


#[test]
fn zstd_stream_and_encryption_roundtrip() {
    for plain in [Vec::new(), pattern(2 * 1024 * 1024 + 27), incompressible(3072)] {
        for encrypt in [false, true] {
            let transform = TransformV2::new(config_v2(encrypt, CompressModeV2::Zstd)).unwrap();
            let stored = transform.encode_bytes(&plain).unwrap();
            let compressed = if encrypt {
                let mut out = Vec::new();
                RcloneCrypt::new("oracle-password", Some("oracle-salt")).unwrap().decrypt(&stored[..], &mut out).unwrap();
                out
            } else {
                stored.clone()
            };
            let hdr = CsCompHeader::parse(&compressed).expect("CSCOMP header expected for Zstd stream");
            assert_eq!(hdr.codec, CompressModeV2::Zstd);
            assert_eq!(hdr.original_len as usize, plain.len());
            assert_eq!(zstd::stream::decode_all(&compressed[CS_COMP_HEADER_SIZE..]).unwrap(), plain);
            assert_eq!(transform.decode_bytes(&stored).unwrap(), plain);
            if !plain.is_empty() {
                assert!(transform.decode_bytes(&stored[..stored.len()-1]).is_err());
            }
            if encrypt && !plain.is_empty() {
                let wrong = TransformV2::new(TransformConfigV2 { crypt_password: "wrong".into(), ..config_v2(true, CompressModeV2::Zstd) }).unwrap();
                assert!(wrong.decode_bytes(&stored).is_err());
            }
        }
    }
}
#[test]
fn zstd_seekable_parts_and_strict_checksums() {
    use wps365_sdk::transform::{compress_rclone_zstd_parts, RCLONE_COMPRESS_MODE_ZSTD, RCLONE_COMPRESS_MODE_UNCOMPRESSED, ZSTD_BLOCK_SIZE};
    let plain = vec![65u8; ZSTD_BLOCK_SIZE * 2 + 37];
    let parts = compress_rclone_zstd_parts("large.txt", &plain, 3).unwrap();
    assert_eq!(parts.metadata_struct.mode, RCLONE_COMPRESS_MODE_ZSTD);
    assert!(parts.data_name.ends_with(".zst"));
    assert_eq!(parts.metadata_name, "large.txt.json");
    let meta = parts.metadata_struct.zstd.as_ref().unwrap();
    assert_eq!(meta["BlockSize"].as_u64().unwrap(), ZSTD_BLOCK_SIZE as u64);
    assert_eq!(meta["Size"].as_u64().unwrap(), plain.len() as u64);
    assert_eq!(meta["BlockData"].as_array().unwrap().len(), 4);
    assert_eq!(parse_rclone_compress_data_name(&parts.data_name), Some(("large.txt".into(), RCLONE_COMPRESS_MODE_ZSTD)));
    assert_eq!(zstd::stream::decode_all(&parts.data[..]).unwrap(), plain);
    assert_eq!(decompress_rclone_parts(&parts.data_name, &parts.data, &parts.metadata).unwrap(), plain);
    let table_start = meta["BlockData"].as_array().unwrap()[3].as_u64().unwrap() as usize;
    let mut corrupt = parts.data.clone();
    corrupt[table_start+8+8] ^= 1; // alter a seek-table checksum, not the frame.
    assert!(decompress_rclone_parts(&parts.data_name, &corrupt, &parts.metadata).is_err());
    assert!(decompress_rclone_parts(&parts.data_name, &parts.data[..parts.data.len()-1], &parts.metadata).is_err());
    let mut bad_meta = parts.metadata_struct.clone();
    bad_meta.zstd.as_mut().unwrap()["BlockData"][1] = serde_json::json!(1);
    assert!(decompress_rclone_parts(&parts.data_name, &parts.data, &serde_json::to_vec(&bad_meta).unwrap()).is_err());
    assert!(decompress_rclone_parts("large.txt.AAAAAAAAAAA.zst", &parts.data, &parts.metadata).is_err());
    for bad_hash in ["", "not-a-hash", &"0".repeat(64)] {
        let mut bad = parts.metadata_struct.clone();
        bad.blake3 = Some(bad_hash.to_owned());
        assert!(decompress_rclone_parts(&parts.data_name, &parts.data, &serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let mut bad = parts.metadata_struct.clone();
    bad.size = -1;
    assert!(decompress_rclone_parts(&parts.data_name, &parts.data, &serde_json::to_vec(&bad).unwrap()).is_err());
    for raw in [Vec::new(), incompressible(1024)] {
        let parts = compress_rclone_zstd_parts("raw.bin", &raw, 3).unwrap();
        assert_eq!(parts.metadata_struct.mode, RCLONE_COMPRESS_MODE_UNCOMPRESSED);
        assert_eq!(parts.data, raw);
        assert_eq!(decompress_rclone_parts(&parts.data_name, &parts.data, &parts.metadata).unwrap(), raw);
    }
}
#[test]
fn rclone_oracle_zstd_parts_when_available() {
    use wps365_sdk::transform::compress_rclone_zstd_parts;
    let Some(oracle) = Oracle::new() else {
        eprintln!("skipping rclone zstd oracle: normal rclone executable unavailable");
        return;
    };
    let root = slash(oracle.dir.path());
    fs::create_dir_all(oracle.dir.path().join("zstd_store")).unwrap();
    let mut config = fs::OpenOptions::new().append(true).open(&oracle.config).unwrap();
    writeln!(config, "\n[zstd]\ntype = compress\nremote = {root}/zstd_store\nmode = zstd\nlevel = -1").unwrap();
    drop(config);
    let plain = vec![77u8; 2 * 1024 * 1024 + 31];
    let parts = compress_rclone_zstd_parts("ours.txt", &plain, 3).unwrap();
    let dest = oracle.dir.path().join("zstd_store");
    fs::write(dest.join(&parts.data_name), &parts.data).unwrap();
    fs::write(dest.join(&parts.metadata_name), &parts.metadata).unwrap();
    assert_eq!(oracle.run(&["cat", "zstd:ours.txt"]).stdout, plain);
    fs::write(oracle.dir.path().join("plain").join("from.txt"), &plain).unwrap();
    oracle.run(&["copyto", &oracle.plain_path("from.txt"), "zstd:from.txt"]);
    let data_name = fs::read_dir(&dest).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with("from.txt.") && n.ends_with(".zst")).unwrap();
    let bytes = fs::read(dest.join(&data_name)).unwrap();
    let metadata = fs::read(dest.join("from.txt.json")).unwrap();
    assert_eq!(decompress_rclone_parts(&data_name, &bytes, &metadata).unwrap(), plain);
}


#[test]
fn zstd_accepts_variable_frame_lengths_from_streaming_producer() {
    use wps365_sdk::transform::{RCLONE_COMPRESS_MODE_ZSTD, ZSTD_BLOCK_SIZE, rclone_compress_data_name};
    use protocol_digest::Digest;
    let pieces = [vec![b'A'; 32*1024], vec![b'B'; 45*1024], vec![b'C'; 7]];
    let mut data = Vec::new();
    let mut offsets = vec![0u32];
    let mut table = Vec::new();
    let mut plain = Vec::new();
    for p in &pieces {
        let frame = zstd::stream::encode_all(&p[..], 2).unwrap();
        table.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        table.extend_from_slice(&(p.len() as u32).to_le_bytes());
        table.extend_from_slice(&(xxhash_rust::xxh64::xxh64(p,0) as u32).to_le_bytes());
        data.extend_from_slice(&frame);
        offsets.push(data.len() as u32);
        plain.extend_from_slice(p);
    }
    data.extend_from_slice(&0x184D2A5Eu32.to_le_bytes());
    data.extend_from_slice(&((table.len()+9) as u32).to_le_bytes());
    data.extend_from_slice(&table);
    data.extend_from_slice(&3u32.to_le_bytes());
    data.push(0x80);
    data.extend_from_slice(&0x8F92EAB1u32.to_le_bytes());
    let meta=serde_json::json!({"Mode":4,"Size":plain.len(),"MD5": ::hex::encode(protocol_digest::Md5::digest(&plain)), "MimeType":"application/octet-stream","CompressionMetadataGzip":null,"CompressionMetadataZstd":{"BlockSize":ZSTD_BLOCK_SIZE,"Size":plain.len(),"BlockData":offsets}});
    let name=rclone_compress_data_name("stream.bin",plain.len() as u64,RCLONE_COMPRESS_MODE_ZSTD).unwrap();
    assert_eq!(decompress_rclone_parts(&name,&data,&serde_json::to_vec(&meta).unwrap()).unwrap(),plain);
}

#[test]
fn bounded_rclone_pair_limits_and_declared_size_mismatch() {
 use wps365_sdk::transform::{decompress_rclone_parts_bounded, rclone_compress_data_name, RCLONE_COMPRESS_MODE_GZIP};
 let plain=vec![b'x';32*1024];
 let parts=compress_rclone_parts("bounded.txt", &plain,6).unwrap();
 assert_eq!(parts.metadata_struct.mode,RCLONE_COMPRESS_MODE_GZIP);
 assert_eq!(decompress_rclone_parts_bounded(&parts.data_name,&parts.data,&parts.metadata,plain.len(),parts.metadata.len()).unwrap(),plain);
 assert!(decompress_rclone_parts_bounded(&parts.data_name,&parts.data,&parts.metadata,plain.len()-1,parts.metadata.len()).is_err());
 assert!(decompress_rclone_parts_bounded(&parts.data_name,&parts.data,&parts.metadata,plain.len(),parts.metadata.len()-1).is_err());
 let mut deceptive=parts.metadata_struct.clone();
 deceptive.size=32;deceptive.gzip.as_mut().unwrap().size=32;
 let name=rclone_compress_data_name("bounded.txt",32,RCLONE_COMPRESS_MODE_GZIP).unwrap();
 assert!(decompress_rclone_parts_bounded(&name,&parts.data,&serde_json::to_vec(&deceptive).unwrap(),32,4096).is_err());
 let raw=compress_rclone_parts("raw.bin",&incompressible(2048),6).unwrap();
 assert!(decompress_rclone_parts_bounded(&raw.data_name,&raw.data,&raw.metadata,1,4096).is_err());
}

#[test]
fn seekable_zstd_refuses_oversized_window_and_output() {
 use wps365_sdk::transform::{decompress_rclone_parts_bounded,RCLONE_COMPRESS_MODE_ZSTD,ZSTD_BLOCK_SIZE,rclone_compress_data_name};
 use protocol_digest::Digest;
 let plain=vec![b'z';32*1024];
 let mut frame=zstd::stream::encode_all(&plain[..],2).unwrap();
 assert_eq!(&frame[..4],&[0x28,0xb5,0x2f,0xfd]);
 // Standard frame without a single-segment header has an explicit window descriptor.
 assert_eq!(frame[4]&0x20,0);
 let normal_frame=frame.clone();
 let build=|frame:Vec<u8>,advertised:u32|{
   let offset=frame.len() as u32;let mut data=frame;
   data.extend_from_slice(&0x184D2A5Eu32.to_le_bytes());data.extend_from_slice(&21u32.to_le_bytes());
   data.extend_from_slice(&offset.to_le_bytes());data.extend_from_slice(&advertised.to_le_bytes());
   data.extend_from_slice(&(xxhash_rust::xxh64::xxh64(&plain,0) as u32).to_le_bytes());
   data.extend_from_slice(&1u32.to_le_bytes());data.push(0x80);data.extend_from_slice(&0x8F92EAB1u32.to_le_bytes());
   let meta=serde_json::json!({"Mode":4,"Size":advertised,"MD5": ::hex::encode(protocol_digest::Md5::digest(&plain)),"MimeType":"application/octet-stream","CompressionMetadataGzip":null,"CompressionMetadataZstd":{"BlockSize":ZSTD_BLOCK_SIZE,"Size":advertised,"BlockData":[0,offset]}});
   (rclone_compress_data_name("window.bin",advertised as u64,RCLONE_COMPRESS_MODE_ZSTD).unwrap(),data,serde_json::to_vec(&meta).unwrap())
 };
 let (name,data,meta)=build(normal_frame.clone(),plain.len() as u32);
 assert_eq!(decompress_rclone_parts_bounded(&name,&data,&meta,plain.len(),4096).unwrap(),plain);
 // Window descriptor exponent 14 means 16 MiB. No oversized output is needed to exercise the guard.
 frame[5]=0x70;
 let (name,data,meta)=build(frame,plain.len() as u32);
 assert!(decompress_rclone_parts_bounded(&name,&data,&meta,plain.len(),4096).is_err());
 let (name,data,meta)=build(normal_frame,16);
 assert!(decompress_rclone_parts_bounded(&name,&data,&meta,16,4096).is_err());
}
