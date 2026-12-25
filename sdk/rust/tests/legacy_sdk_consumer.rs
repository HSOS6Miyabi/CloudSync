// Downstream crate against the old HEAD public surface. No network operations.
use std::collections::BTreeMap;
use wps365_sdk::{Config, CompressMode, ConflictPolicy, SyncOptions, SyncScope,
                TransformConfig, UploadOutcome, WpsClient, WpsFile, ThumbnailPolicy,
                ThumbnailSource, ThumbnailFormat};
#[allow(dead_code)]
fn legacy_compress_match(mode: CompressMode) -> &'static str {
    match mode { CompressMode::Off => "off", CompressMode::Gzip => "gzip" }
}
#[allow(dead_code)]
fn legacy_conflict_match(mode: ConflictPolicy) -> &'static str {
    match mode { ConflictPolicy::Copy => "copy", ConflictPolicy::Latest => "latest",
                 ConflictPolicy::Local => "local", ConflictPolicy::Remote => "remote" }
}
#[allow(dead_code)]
fn legacy_thumbnail_match(p: ThumbnailPolicy, s: ThumbnailSource, f: ThumbnailFormat) {
    match p { ThumbnailPolicy::Local | ThumbnailPolicy::CloudFirst | ThumbnailPolicy::LocalFirst => {} }
    match s { ThumbnailSource::Local | ThumbnailSource::Cloud => {} }
    match f { ThumbnailFormat::Jpeg | ThumbnailFormat::Png | ThumbnailFormat::Gif | ThumbnailFormat::Webp => {} }
}
#[allow(dead_code)]
fn legacy_literals() {
    let _config = Config { backend: "wps".to_owned(), options: BTreeMap::new(), credentials: BTreeMap::new() };
    let _sync = SyncOptions { delete_local:false, delete_remote:false, conflict_policy:ConflictPolicy::Copy, exclude:vec![] };
    let _scope = SyncScope { group_id:1, folder_id:2 };
    let _transform = TransformConfig { encrypt:false, compress:CompressMode::Gzip, crypt_password:String::new(), crypt_password2:None, gzip_level:3 };
    let file = WpsFile { id:1, groupid:2,parentid:3,fname:"synthetic".into(),fsize:0,ftype:"file".into(),ctime:0,mtime:0,fver:1,fsha:String::new(),deleted:false };
    let _legacy_outcome = UploadOutcome { file:Some(file),stored_size:0,stored_sha1:String::new() };
}
// Only synthetic seeded legacy state; no request/refresh/login is invoked.
const SEED: &str = "wps_sid=synthetic-legacy-compat-seed";
const ROTATED: &str = "wps_sid=synthetic-legacy-compat-rotated; kso_sid=synthetic-only";
const OTHER: &str = "wps_sid=synthetic-legacy-other-seed";
const MARKER: &[u8] = b"LEGACY_DOWNSTREAM_SYNTHETIC_ONLY_V1";
fn legacy_fixture() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "source_hash": blake3::hash(SEED.as_bytes()).to_hex().to_string(),
        "cookie": ROTATED
    })).unwrap()
}
fn assert_same_file(path: &std::path::Path, expected: &[u8]) {
    let meta = std::fs::symlink_metadata(path).unwrap();
    assert!(meta.file_type().is_file() && !meta.file_type().is_symlink());
    assert_eq!(std::fs::read(path).unwrap(),expected);
}
fn config(seed: &str) -> Config {
    Config::wps().with_option("cookie",seed)
}
#[test]
fn legacy_reuse_child() {
    // Parent alone sets this in a fresh test-harness child. Ordinary all-tests
    // invocation does not enter the fixture path. Never consume a user cache.
    let Some(dir) = std::env::var_os("WPS_FAKE_LEGACY_OWN_CHILD_DIR") else { return };
    let dir = std::path::PathBuf::from(dir);
    assert!(dir.file_name().and_then(|n| n.to_str()).unwrap_or("").starts_with("wps-legacy-fake-"));
    assert!(std::fs::symlink_metadata(&dir).unwrap().file_type().is_dir());
    assert_same_file(&dir.join("owned-fake-marker.txt"),MARKER);
    let p=dir.join("wps-session.json");let expected=legacy_fixture();
    assert_same_file(&p,&expected);
    let client=WpsClient::from_config(&config(SEED),Some(&dir)).unwrap();
    assert_eq!(client.cookie_header(),ROTATED);
    assert_same_file(&p,&expected);
    // No helper fallback and no actual request.
}
#[test]
fn old_explicit_state_dir_cross_process_reuse() {
    assert!(std::env::var_os("WPS_FAKE_LEGACY_OWN_CHILD_DIR").is_none());
    let tmp=tempfile::Builder::new().prefix("wps-legacy-fake-").tempdir().unwrap();
    let p=tmp.path().join("wps-session.json");
    std::fs::write(tmp.path().join("owned-fake-marker.txt"),MARKER).unwrap();
    let expected=legacy_fixture();std::fs::write(&p,&expected).unwrap();
    let client=WpsClient::from_config(&config(SEED),Some(tmp.path())).unwrap();
    assert_eq!(client.cookie_header(),ROTATED);
    assert_same_file(&p,&expected);
    let mut child=std::process::Command::new(std::env::current_exe().unwrap());
    child.env_clear().env("WPS_FAKE_LEGACY_OWN_CHILD_DIR",tmp.path());
    // Windows loader necessities only; do not inherit any credential settings.
    #[cfg(windows)]
    if let Some(root)=std::env::var_os("SystemRoot") { child.env("SystemRoot",root); }
    let result=child.args(["--exact","legacy_reuse_child","--test-threads=1"]).output().unwrap();
    assert!(result.status.success() && result.stderr.is_empty());
    let output=std::str::from_utf8(&result.stdout).unwrap();
    assert!(output.contains("running 1 test") && output.contains("test legacy_reuse_child ... ok"));
    assert!(output.contains("1 passed; 0 failed"));
    assert_same_file(&p,&expected);
    let wrong=WpsClient::from_config(&config(OTHER),Some(tmp.path())).unwrap();
    assert_eq!(wrong.cookie_header(),OTHER);
    assert_same_file(&p,&expected);
    let without_state=WpsClient::from_config(&config(SEED),None).unwrap();
    assert_eq!(without_state.cookie_header(),SEED);
    assert_same_file(&p,&expected);
}
#[test]
fn old_explicit_state_dir_malformed_or_absent_uses_seed() {
    let tmp=tempfile::Builder::new().prefix("wps-legacy-fake-").tempdir().unwrap();
    let p=tmp.path().join("wps-session.json");
    let invalid=b"synthetic-legacy-invalid-json";
    std::fs::write(&p,invalid).unwrap();
    let bad=WpsClient::from_config(&config(SEED),Some(tmp.path())).unwrap();
    assert_eq!(bad.cookie_header(),SEED);
    assert_same_file(&p,invalid);
    let fresh=tempfile::Builder::new().prefix("wps-legacy-fake-").tempdir().unwrap();
    let good=WpsClient::from_config(&config(SEED),Some(fresh.path())).unwrap();
    assert_eq!(good.cookie_header(),SEED);
    assert!(!fresh.path().join("wps-session.json").exists());
}


// Legacy method signature/type witness; deliberately never called.
#[allow(dead_code)]
fn legacy_upload_return(
    client:&WpsClient, group:i64,parent:i64,name:&str,source:&std::path::Path,
    existing:Option<&WpsFile>
) -> anyhow::Result<UploadOutcome> {
    client.upload_file_with_stats(group,parent,name,source,existing)
}
#[test]
fn legacy_and_new_transform_public_shapes_and_roundtrip() {
    use wps365_sdk::{Transform,CompressModeV2,TransformConfigV2,TransformV2,ObservedUploadOutcome};
    let old=TransformConfig { encrypt:false,compress:CompressMode::Gzip,
        crypt_password:String::new(),crypt_password2:None,gzip_level:3 };
    let old_transform=Transform::new(old.clone()).unwrap();
    let _: &TransformConfig=old_transform.config();
    let payload=b"synthetic public SDK compatibility bytes".repeat(32);
    let old_wire=old_transform.encode_bytes(&payload).unwrap();
    assert_eq!(old_transform.decode_bytes(&old_wire).unwrap(),payload);
    let modern=TransformConfigV2 { encrypt:false,compress:CompressModeV2::Zstd,
        crypt_password:String::new(),crypt_password2:None,gzip_level:3 };
    let config=Config::wps().with_transform_v2(&modern);
    assert_eq!(config.options.get("transform_compress").map(String::as_str),Some("zstd"));
    let new_transform=TransformV2::new(modern).unwrap();
    let _: &TransformConfigV2=new_transform.config();
    let wire=new_transform.encode_bytes(&payload).unwrap();
    assert_eq!(new_transform.decode_bytes(&wire).unwrap(),payload);
    let _added=ObservedUploadOutcome{file:None,commit_identity_hint:None,stored_size:0,stored_sha1:String::new()};
}
