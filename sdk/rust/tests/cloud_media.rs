//! Mock-HTTP tests for the cloud thumbnail / cloud properties SDK. No live
//! cookie or external network is needed; one opt-in live test lives in
//! `cloud_media_live.rs`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use wps365_sdk::cloud_media::{CloudMedia, CloudMediaOptions, ThumbnailPolicy, ThumbnailSource};
use wps365_sdk::{Config, WpsClient};

const GROUP: i64 = 2_522_670_793;

fn jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut b = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10];
    b.extend_from_slice(&[0u8; 14]);
    b.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
    b.extend_from_slice(&height.to_be_bytes());
    b.extend_from_slice(&width.to_be_bytes());
    b.extend_from_slice(&[0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01]);
    b.extend_from_slice(&[0xFF, 0xD9]);
    b
}

#[derive(Default)]
struct Seen {
    requests: Mutex<Vec<(String, String)>>,
}

impl Seen {
    fn record(&self, path: &str, headers: &str) {
        self.requests.lock().unwrap().push((path.to_owned(), headers.to_owned()));
    }
    fn headers_for(&self, path: &str) -> Vec<String> {
        self.requests.lock().unwrap().iter().filter(|(p, _)| p == path).map(|(_, h)| h.clone()).collect()
    }
}

fn respond(mut stream: TcpStream, status: &str, content_type: &str, body: &[u8], extra: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn parse_target(target: &str) -> (String, BTreeMap<String, String>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut params = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(k.to_owned(), v.to_owned());
    }
    (path.to_owned(), params)
}

fn start_mock() -> (String, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock WPS server");
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let state = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming().take(128) {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        request.extend_from_slice(&buf[..n]);
                        if request.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let text = String::from_utf8_lossy(&request).to_string();
            let first = text.lines().next().unwrap_or("").to_owned();
            let headers = text.split("\r\n\r\n").next().unwrap_or("").to_owned();
            let target = first.split_whitespace().nth(1).unwrap_or("/").to_owned();
            let (path, params) = parse_target(&target);
            state.record(&path, &headers);
            let base = format!("http://127.0.0.1:{}", addr.port());
            match path.as_str() {
                "/api/v5/files/pic/thumbnail" => {
                    let file_id = params.get("fileids").cloned().unwrap_or_default();
                    let max_edge = params.get("max_edge").cloned().unwrap_or_default();
                    let valid_ids = ["100", "101", "102", "103", "104", "105"];
                    if !valid_ids.contains(&file_id.as_str()) || max_edge.is_empty() {
                        respond(stream, "403 Forbidden", "application/json", br#"{"result":"InvalidArgument","msg":"bad params"}"#, "");
                        continue;
                    }
                    let body = match file_id.as_str() {
                        "101" => r#"{"failed":{"101":{"result":"thumbnailNotSupported","msg":"此文件不支持缩略图"}},"files_thumbnail_url":{},"result":"ok"}"#.to_owned(),
                        "102" => format!(r#"{{"failed":{{}},"files_thumbnail_url":{{"102":"{base}/signed/notimage.bin"}},"result":"ok"}}"#),
                        "103" => format!(r#"{{"failed":{{}},"files_thumbnail_url":{{"103":"{base}/signed/oversized.jpg"}},"result":"ok"}}"#),
                        "104" => r#"{"failed":{},"files_thumbnail_url":{"104":"http://evil.invalid/thumb.jpg"},"result":"ok"}"#.to_owned(),
                        "105" => format!(r#"{{"failed":{{}},"files_thumbnail_url":{{"105":"{base}/signed/redirect"}},"result":"ok"}}"#),
                        _ => format!(r#"{{"failed":{{}},"files_thumbnail_url":{{"100":"{base}/signed/thumb.jpg?max_edge={max_edge}&Signature=test%2Bvalue"}},"result":"ok"}}"#),
                    };
                    respond(stream, "200 OK", "application/json; charset=utf-8", body.as_bytes(), "");
                }
                "/api/v5/files/100/metadata" => {
                    let body = r#"{"file_acl":{"modify":"1","download":1,"print":0},"file_zone":{"bucket":"wps-file","region":"beijing","vendor":"obscn"},"fileinfo":{"fileid":100,"groupid":2522670793,"parentid":0,"fname":"IMG_6283.JPG","fsize":2315841,"physical_size":2315841,"fsha":"8e15ea6a9694527ccbe024a3338b09636a094f9f","ftype":"file","fver":1,"ctime":1776329719,"mtime":1776329719,"user_nickname":"王美丽","link_id":"cobTrFLxvCaJ","link_url":"https://www.kdocs.cn/l/cobTrFLxvCaJ"},"groupinfo":{"groupid":2522670793,"name":"我的企业文档","type":"corpspecial","ctime":1745816112,"mtime":1745816112,"corpid":619603640},"result":"ok","user_acl":{"comment":1,"copy":1,"download":1,"print":1,"read":1,"secret":0}}"#;
                    respond(stream, "200 OK", "application/json; charset=utf-8", body.as_bytes(), "");
                }
                "/signed/thumb.jpg" => respond(stream, "200 OK", "image/jpeg", &jpeg(256, 192), ""),
                "/signed/notimage.bin" => respond(stream, "200 OK", "image/jpeg", b"this is not an image", ""),
                "/signed/oversized.jpg" => respond(stream, "200 OK", "image/jpeg", &jpeg(1024, 1024), ""),
                "/signed/redirect" => respond(stream, "302 Found", "text/plain", b"", "Location: /signed/thumb.jpg\r\n"),
                _ => respond(stream, "404 Not Found", "text/plain", b"not found", ""),
            }
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), seen)
}

fn client_for(base: &str) -> WpsClient {
    let config = Config::wps()
        .with_option("cookie", "wps_sid=test-cookie-value")
        .with_option("drive_base", base)
        .with_option("account_base", base);
    WpsClient::from_config(&config, None).expect("construct mock WPS client")
}

#[test]
fn cloud_thumbnail_uses_v5_params_validates_bytes_and_never_sends_cookie_to_signed_url() {
    let (base, seen) = start_mock();
    let client = client_for(&base);
    let options = CloudMediaOptions::default()
        .with_extra_thumbnail_host("127.0.0.1")
        .allow_http_for_tests();
    let media = CloudMedia::with_options(&client, options).expect("cloud media");

    let thumb = media.thumbnail(100, 256).expect("mock cloud thumbnail");
    assert_eq!(thumb.format, wps365_sdk::ThumbnailFormat::Jpeg);
    assert_eq!((thumb.width, thumb.height), (256, 192));
    assert_eq!(thumb.max_edge, 256);
    assert_eq!(thumb.content_type(), "image/jpeg");
    assert_eq!(thumb.bytes, jpeg(256, 192));

    let api = seen.headers_for("/api/v5/files/pic/thumbnail");
    assert_eq!(api.len(), 1);
    assert!(api[0].to_ascii_lowercase().contains("cookie: wps_sid=test-cookie-value"), "authenticated RPC must carry the WPS cookie");
    assert!(api[0].contains("/api/v5/files/pic/thumbnail?fileids=100&max_edge=256"), "v5 endpoint must use fileids + max_edge: {}", api[0].lines().next().unwrap_or(""));
    let signed = seen.headers_for("/signed/thumb.jpg");
    assert_eq!(signed.len(), 1);
    assert!(!signed[0].to_ascii_lowercase().contains("cookie:"), "signed thumbnail URL must not receive WPS cookies");
    assert!(!signed[0].to_ascii_lowercase().contains("authorization:"));

    let url = media.thumbnail_url(100, 256).expect("signed url");
    assert!(url.starts_with("http://127.0.0.1:"));
    assert!(url.contains("max_edge=256"));
}

#[test]
fn cloud_thumbnail_failures_are_reported_for_fallback() {
    let (base, _seen) = start_mock();
    let client = client_for(&base);
    let options = CloudMediaOptions::default()
        .with_extra_thumbnail_host("127.0.0.1")
        .allow_http_for_tests();
    let media = CloudMedia::with_options(&client, options).expect("cloud media");

    let unsupported = media.thumbnail(101, 256).expect_err("unsupported file must fail");
    assert!(format!("{unsupported:#}").contains("thumbnailNotSupported"), "{unsupported:#}");

    let bad_magic = media.thumbnail(102, 256).expect_err("non-image must fail");
    assert!(format!("{bad_magic:#}").contains("not a supported"), "{bad_magic:#}");

    let oversized = media.thumbnail(103, 64).expect_err("oversized dimensions must fail");
    assert!(format!("{oversized:#}").contains("exceed"), "{oversized:#}");

    let evil = media.thumbnail(104, 256).expect_err("non-allowlisted host must fail");
    assert!(format!("{evil:#}").contains("not allowlisted"), "{evil:#}");

    let redirect = media.thumbnail(105, 256).expect_err("redirect must not be followed");
    assert!(format!("{redirect:#}").contains("302"), "{redirect:#}");

    let bad_edge = media.thumbnail(100, 8).expect_err("max_edge out of range");
    assert!(format!("{bad_edge:#}").contains("max_edge"), "{bad_edge:#}");
    let too_large_edge = media.thumbnail(100, 2048).expect_err("max_edge out of range");
    assert!(format!("{too_large_edge:#}").contains("max_edge"), "{too_large_edge:#}");
}

#[test]
fn cloud_properties_are_typed_and_attributes_are_flattened() {
    let (base, seen) = start_mock();
    let client = client_for(&base);
    let props = client.cloud_properties(GROUP, 100).expect("cloud properties");
    assert_eq!(props.file_id, 100);
    assert_eq!(props.group_id, GROUP);
    assert_eq!(props.name, "IMG_6283.JPG");
    assert_eq!(props.kind, "file");
    assert_eq!(props.size, 2_315_841);
    assert_eq!(props.physical_size, Some(2_315_841));
    assert_eq!(props.sha1, "8e15ea6a9694527ccbe024a3338b09636a094f9f");
    assert_eq!(props.version, 1);
    assert_eq!(props.created_at, Some(1_776_329_719));
    assert_eq!(props.modified_at, Some(1_776_329_719));
    assert_eq!(props.owner.as_deref(), Some("王美丽"));
    assert_eq!(props.link_id.as_deref(), Some("cobTrFLxvCaJ"));
    assert_eq!(props.link_url.as_deref(), Some("https://www.kdocs.cn/l/cobTrFLxvCaJ"));
    assert_eq!(props.group.as_ref().map(|g| g.name.as_str()), Some("我的企业文档"));
    assert_eq!(props.group.as_ref().map(|g| g.kind.as_str()), Some("corpspecial"));
    assert_eq!(props.storage.as_ref().map(|z| z.vendor.as_str()), Some("obscn"));
    assert_eq!(props.storage.as_ref().map(|z| z.bucket.as_str()), Some("wps-file"));
    assert_eq!(props.file_acl.get("download"), Some(&true));
    assert_eq!(props.file_acl.get("print"), Some(&false));
    assert_eq!(props.user_acl.get("read"), Some(&true));
    assert_eq!(props.user_acl.get("secret"), Some(&false));
    assert_eq!(props.attribute("fileinfo.link_id"), Some("cobTrFLxvCaJ"));
    assert_eq!(props.attribute("file_zone.region"), Some("beijing"));
    assert_eq!(props.attribute("groupinfo.name"), Some("我的企业文档"));
    assert_eq!(props.attribute("user_acl.comment"), Some("1"));

    // The metadata request is the native endpoint, never a content endpoint.
    let api = seen.headers_for("/api/v5/files/100/metadata");
    assert_eq!(api.len(), 1);
    assert!(api[0].contains("include=group"), "{}", api[0].lines().next().unwrap_or(""));
    assert!(api[0].contains("review=true"));
    assert!(api[0].contains("with_link=true"));
    assert!(api[0].to_ascii_lowercase().contains("cookie: wps_sid=test-cookie-value"));
    assert!(seen.headers_for("/api/v5/groups/2522670793/files/100/download").is_empty());
    assert!(seen.headers_for("/api/v5/files/100/download").is_empty());

    // A wrong group id is rejected instead of returning attributes for the wrong space.
    let mismatch = client.cloud_properties(1, 100).expect_err("group mismatch must fail");
    assert!(format!("{mismatch:#}").contains("group id"), "{mismatch:#}");

    // The convenience thumbnail method defaults to the HTTPS kdocs/wps allowlist,
    // so a plain-HTTP loopback mock URL is correctly refused unless configured explicitly.
    let refused = client.cloud_thumbnail(100, 256).expect_err("loopback not in default allowlist");
    assert!(format!("{refused:#}").contains("HTTPS"), "{refused:#}");
}

#[test]
fn policy_gate_prevents_cloud_calls_when_local_only() {
    let local = Config::wps()
        .with_option("cookie", "wps_sid=test")
        .with_option("thumbnail_policy", "local");
    let policy = ThumbnailPolicy::from_config(&local).unwrap();
    assert_eq!(policy, ThumbnailPolicy::Local);
    assert_eq!(policy.sources(true), &[ThumbnailSource::Local]);

    let cloud = Config::wps()
        .with_option("cookie", "wps_sid=test")
        .with_option("thumbnail_policy", "cloud");
    assert_eq!(ThumbnailPolicy::from_config(&cloud).unwrap(), ThumbnailPolicy::CloudFirst);
    assert_eq!(ThumbnailPolicy::from_config(&cloud).unwrap().sources(true), &[ThumbnailSource::Cloud, ThumbnailSource::Local]);
}
