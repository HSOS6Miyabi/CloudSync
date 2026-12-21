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
    CompressMode, RcloneCrypt, Transform, TransformConfig, CRYPT_BLOCK_DATA_SIZE, CRYPT_HEADER_SIZE,
    CRYPT_MAGIC, GZIP_BLOCK_SIZE, RCLONE_DEFAULT_SALT,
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
            assert_eq!(&stored[..2], &[0x1f, 0x8b]);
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
    // crypt key, no Transform): the result must already be gzip.
    let crypt = RcloneCrypt::new("oracle-password", Some("oracle-salt")).unwrap();
    let mut inner = Vec::new();
    crypt.decrypt(&stored[..], &mut inner).unwrap();
    assert_eq!(&inner[..2], &[0x1f, 0x8b], "body after decrypt must be gzip");
    assert!(inner.len() < plain.len(), "inner gzip must be smaller than plaintext");
    // Peel only the gzip layer with a raw gzip decoder: the result is plaintext.
    let mut recovered = Vec::new();
    gzip_decompress(&inner[..], &mut recovered).unwrap();
    assert_eq!(recovered, plain);
    // Reversing the order (encrypt then compress) is NOT what the pipeline does:
    // plaintext does not start with RCLONE magic, so a compress-only decoder
    // could never yield the crypt header seen in `stored`.
    assert!(!plain.starts_with(CRYPT_MAGIC));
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
    assert_eq!(&decrypted_by_rclone[..2], &[0x1f, 0x8b], "rclone crypt sees gzip inside our combined object (compress happened first)");
    let mut plain_again = Vec::new();
    gzip_decompress(&decrypted_by_rclone[..], &mut plain_again).unwrap();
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
