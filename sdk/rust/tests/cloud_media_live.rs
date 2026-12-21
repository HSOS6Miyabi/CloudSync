//! Opt-in live verification against a real WPS account.
//!
//! Set `WPS365_LIVE_COOKIE_FILE` to a file containing one WPS `Cookie` header
//! value (never commit the file or print its contents). Optional:
//! `WPS365_LIVE_THUMBNAIL_FILE` (default 512339766031),
//! `WPS365_LIVE_THUMBNAIL_GROUP` (default 2522670793),
//! `WPS365_LIVE_THUMBNAIL_MAX_EDGE` (default 256).
//!
//! Without the cookie-file variable the test succeeds without touching the
//! network, so the normal offline test suite stays hermetic.

use wps365_sdk::{Config, ThumbnailFormat, WpsClient};

#[test]
fn live_cloud_thumbnail_and_properties_without_download() {
    let Some(cookie_file) = std::env::var_os("WPS365_LIVE_COOKIE_FILE") else {
        eprintln!("skipping live WPS cloud media test: WPS365_LIVE_COOKIE_FILE is not set");
        return;
    };
    let cookie = std::fs::read_to_string(&cookie_file).expect("read WPS live cookie file").trim().to_owned();
    assert!(!cookie.is_empty(), "WPS live cookie file is empty");
    let config = Config::wps().with_option("cookie", &cookie);
    let client = WpsClient::from_config(&config, None).expect("construct live WPS client");
    let file_id: i64 = std::env::var("WPS365_LIVE_THUMBNAIL_FILE").ok().and_then(|v| v.parse().ok()).unwrap_or(512_339_766_031);
    let group_id: i64 = std::env::var("WPS365_LIVE_THUMBNAIL_GROUP").ok().and_then(|v| v.parse().ok()).unwrap_or(2_522_670_793);
    let max_edge: u32 = std::env::var("WPS365_LIVE_THUMBNAIL_MAX_EDGE").ok().and_then(|v| v.parse().ok()).unwrap_or(256);

    let thumbnail = client.cloud_thumbnail(file_id, max_edge).expect("live WPS cloud thumbnail");
    assert_eq!(thumbnail.format, ThumbnailFormat::Jpeg, "the live probe file is a JPEG");
    assert!(thumbnail.bytes.starts_with(&[0xFF, 0xD8, 0xFF]));
    assert!(thumbnail.width > 0 && thumbnail.height > 0);
    assert!(thumbnail.width.max(thumbnail.height) <= max_edge, "WPS must honour max_edge: {}x{}", thumbnail.width, thumbnail.height);
    assert!(!thumbnail.bytes.is_empty());
    eprintln!(
        "live cloud thumbnail ok: file={file_id} {}x{} {} bytes {}",
        thumbnail.width,
        thumbnail.height,
        thumbnail.bytes.len(),
        thumbnail.content_type()
    );

    let properties = client.cloud_properties(group_id, file_id).expect("live WPS cloud properties");
    assert_eq!(properties.file_id, file_id);
    assert_eq!(properties.group_id, group_id);
    assert!(!properties.name.is_empty());
    assert_eq!(properties.kind, "file");
    assert!(properties.size > 0);
    assert_eq!(properties.version, 1);
    assert!(properties.owner.is_some(), "live metadata includes user_nickname");
    assert!(properties.storage.is_some(), "live metadata includes file_zone");
    assert!(!properties.file_acl.is_empty(), "live metadata includes file_acl");
    assert!(!properties.user_acl.is_empty(), "live metadata includes user_acl");
    assert!(!properties.attributes.is_empty());
    eprintln!(
        "live cloud properties ok: name={} size={} owner_present={} file_acl={} user_acl={} attributes={} zone_vendor={}",
        properties.name,
        properties.size,
        properties.owner.is_some(),
        properties.file_acl.len(),
        properties.user_acl.len(),
        properties.attributes.len(),
        properties.storage.as_ref().map(|z| z.vendor.as_str()).unwrap_or("")
    );
}
