use cloudsync::{
    index::{Mutation, Pending},
    model::{digest, manifest, new_id, Apply, Entry, Workspace},
    server::Server,
    storage::{self, Policy},
};
use std::{
    fs,
    net::SocketAddr,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "dav-stage-durability-token-2026";

struct LiveServer {
    addr: SocketAddr,
    url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LiveServer {
    async fn start(server: &Server) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let app = server.router();
        let (stop, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(cloudsync::listener::low_latency(listener), app)
                .with_graceful_shutdown(async {
                    let _ = done.await;
                })
                .await
                .unwrap();
        });
        Self {
            addr,
            url,
            stop: Some(stop),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

fn receipt_count(server: &Server, path: &str) -> i64 {
    let db = server.db.lock().unwrap();
    db.db
        .query_row(
            "SELECT COUNT(*) FROM receipts WHERE json_extract(mutation,'$.path')=?1",
            [path],
            |r| r.get(0),
        )
        .unwrap()
}

fn latest_receipt_entry(server: &Server, path: &str) -> Entry {
    let db = server.db.lock().unwrap();
    let raw: String = db
        .db
        .query_row(
            "SELECT entry FROM receipts WHERE json_extract(mutation,'$.path')=?1 ORDER BY rowid DESC LIMIT 1",
            [path],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn header_str<'a>(headers: &'a reqwest::header::HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .unwrap_or_else(|| panic!("missing response header {name}"))
        .to_str()
        .unwrap()
}

#[cfg(windows)]
mod win_acl {
    use std::ffi::c_void;
    use std::fs;
    use std::io::Write;
    use std::os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    };
    use std::path::Path;
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
                ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            GetTokenInformation, IsValidSid, TokenUser, ACL, DACL_SECURITY_INFORMATION,
            GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES,
            TOKEN_QUERY, TOKEN_USER,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, READ_CONTROL,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    struct Local(*mut c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    pub fn current_user_sid() -> String {
        unsafe {
            let mut tok: HANDLE = null_mut();
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok), 0);
            let tok = Handle(tok);
            let mut n = 0u32;
            GetTokenInformation(tok.0, TokenUser, null_mut(), 0, &mut n);
            let words = (n as usize + size_of::<usize>() - 1) / size_of::<usize>();
            let mut buf = vec![0usize; words];
            assert_ne!(
                GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr().cast(), n, &mut n),
                0
            );
            let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
            assert!(!sid.is_null() && IsValidSid(sid) != 0);
            let mut ptr = null_mut();
            assert_ne!(ConvertSidToStringSidW(sid, &mut ptr), 0);
            let _free = Local(ptr.cast());
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16(std::slice::from_raw_parts(ptr, len)).unwrap()
        }
    }

    pub fn file_sddl(p: &Path) -> String {
        let f = fs::OpenOptions::new()
            .read(true)
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)
            .unwrap();
        unsafe {
            let (mut owner, mut group, mut acl, mut sd): (PSID, PSID, *mut ACL, *mut c_void) =
                (null_mut(), null_mut(), null_mut(), null_mut());
            let flags =
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            let err = GetSecurityInfo(
                f.as_raw_handle() as _,
                SE_FILE_OBJECT,
                flags,
                &mut owner,
                &mut group,
                &mut acl,
                null_mut(),
                &mut sd,
            );
            let _desc = Local(sd);
            assert_eq!(err, 0);
            let mut text = null_mut();
            let mut len = 0u32;
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    SDDL_REVISION_1,
                    flags,
                    &mut text,
                    &mut len
                ),
                0
            );
            let _free = Local(text.cast());
            let slice = std::slice::from_raw_parts(text, len as usize);
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            String::from_utf16(&slice[..end]).unwrap()
        }
    }

    pub fn create_dir_with_custom_inheritable_acl(p: &Path) {
        let user = current_user_sid();
        let sddl = format!(
            "O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;S-1-5-21-123456789-987654321-123456789-98765)"
        );
        let w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let mut sd = null_mut();
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut()
                ),
                0
            );
            let _desc = Local(sd);
            let attrs = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            assert_ne!(CreateDirectoryW(wide(p).as_ptr(), &attrs), 0);
        }
    }

    pub fn create_file_with_protected_custom_acl(p: &Path, body: &[u8]) {
        let user = current_user_sid();
        let sddl = format!(
            "O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;S-1-5-21-123456789-987654321-123456789-98766)"
        );
        create_file_with_sddl(p, &sddl, body);
    }

    /// Owned by the current user, everything else inherited. An elevated
    /// process would otherwise make its plain new files belong to Administrators,
    /// while published files always belong to the user.
    pub fn create_user_owned_file(p: &Path, body: &[u8]) {
        create_file_with_sddl(p, &format!("O:{}", current_user_sid()), body);
    }

    fn create_file_with_sddl(p: &Path, sddl: &str, body: &[u8]) {
        let w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut f = unsafe {
            let mut sd = null_mut();
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut()
                ),
                0
            );
            let _desc = Local(sd);
            let attrs = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let h = CreateFileW(
                wide(p).as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                &attrs,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            );
            assert_ne!(h, INVALID_HANDLE_VALUE);
            fs::File::from_raw_handle(h as _)
        };
        f.write_all(body).unwrap();
        f.sync_all().unwrap();
    }
}

#[tokio::test]
async fn live_http_dav_put_create_replace_headers_history_and_receipt_reopen() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();
    let server = Server::open(&root, &state, TOKEN.into()).unwrap();
    let live = LiveServer::start(&server).await;
    let client = reqwest::Client::new();

    // 1. Whole-file PUT create (201 Created + real live ETag & Last-Modified)
    let first_body = b"hello durable webdav create";
    let put_create = client
        .put(format!("{}/dav/doc.bin", live.url))
        .bearer_auth(TOKEN)
        .body(first_body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(put_create.status(), reqwest::StatusCode::CREATED);
    let create_etag = header_str(put_create.headers(), "etag").to_owned();
    let create_lm = header_str(put_create.headers(), "last-modified").to_owned();

    // Independent HEAD and GET must match exact live ETag, Last-Modified, and bytes
    let head_create = client
        .head(format!("{}/dav/doc.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(head_create.status(), reqwest::StatusCode::OK);
    assert_eq!(header_str(head_create.headers(), "etag"), create_etag);
    assert_eq!(header_str(head_create.headers(), "last-modified"), create_lm);

    let get_create = client
        .get(format!("{}/dav/doc.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(get_create.status(), reqwest::StatusCode::OK);
    assert_eq!(header_str(get_create.headers(), "etag"), create_etag);
    assert_eq!(header_str(get_create.headers(), "last-modified"), create_lm);
    assert_eq!(get_create.bytes().await.unwrap().as_ref(), first_body);

    assert_eq!(receipt_count(&server, "doc.bin"), 1);
    assert_eq!(latest_receipt_entry(&server, "doc.bin").hash, digest(first_body));
    assert!(server.db.lock().unwrap().pending().unwrap().is_none());
    assert_eq!(storage::staging(&server.w).unwrap(), 0);

    // 2. Whole-file PUT replace (204 No Content + updated live validators + retained history)
    let second_body = b"updated durable webdav payload v2!";
    let put_replace = client
        .put(format!("{}/dav/doc.bin", live.url))
        .bearer_auth(TOKEN)
        .body(second_body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(put_replace.status(), reqwest::StatusCode::NO_CONTENT);
    let replace_etag = header_str(put_replace.headers(), "etag").to_owned();
    let replace_lm = header_str(put_replace.headers(), "last-modified").to_owned();
    assert_ne!(replace_etag, create_etag);

    let head_replace = client
        .head(format!("{}/dav/doc.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(header_str(head_replace.headers(), "etag"), replace_etag);
    assert_eq!(header_str(head_replace.headers(), "last-modified"), replace_lm);
    assert_eq!(fs::read(root.join("doc.bin")).unwrap(), second_body);
    assert_eq!(receipt_count(&server, "doc.bin"), 2);
    assert_eq!(
        latest_receipt_entry(&server, "doc.bin").hash,
        digest(second_body)
    );
    assert_eq!(storage::staging(&server.w).unwrap(), 0);

    // History preserves exact prior bytes and serves them via /v1/history/file
    let history: Vec<storage::Version> = client
        .get(format!("{}/v1/history?path=doc.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].entry.hash, digest(first_body));
    let hist_bytes = client
        .get(format!("{}/v1/history/file?id={}", live.url, history[0].id))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(hist_bytes.as_ref(), first_body);

    // 3. Same-bytes PUT and empty (0-byte) PUT
    let put_same = client
        .put(format!("{}/dav/doc.bin", live.url))
        .bearer_auth(TOKEN)
        .body(second_body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(put_same.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(header_str(put_same.headers(), "etag"), replace_etag);
    assert_eq!(receipt_count(&server, "doc.bin"), 3);

    let put_empty = client
        .put(format!("{}/dav/empty.bin", live.url))
        .bearer_auth(TOKEN)
        .body(Vec::<u8>::new())
        .send()
        .await
        .unwrap();
    assert_eq!(put_empty.status(), reqwest::StatusCode::CREATED);
    let empty_etag = header_str(put_empty.headers(), "etag").to_owned();
    let head_empty = client
        .head(format!("{}/dav/empty.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(header_str(head_empty.headers(), "etag"), empty_etag);
    assert_eq!(fs::read(root.join("empty.bin")).unwrap(), b"");
    assert_eq!(receipt_count(&server, "empty.bin"), 1);

    // Cold reopen confirms durable receipts, index entries, and history
    live.shutdown().await;
    drop(server);
    let reopened = Server::open(&root, &state, TOKEN.into()).unwrap();
    assert_eq!(receipt_count(&reopened, "doc.bin"), 3);
    assert_eq!(receipt_count(&reopened, "empty.bin"), 1);
    {
        let db = reopened.db.lock().unwrap();
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.entry("doc.bin").unwrap().hash, digest(second_body));
        assert_eq!(db.entry("empty.bin").unwrap().hash, digest(b""));
        let versions = storage::list(&db, Some("doc.bin"), None, 16).unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].entry.hash, digest(first_body));
    }
}

#[tokio::test]
async fn live_http_dav_put_content_range_middle_eof_and_invalid_ranges() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();
    let server = Server::open(&root, &state, TOKEN.into()).unwrap();
    let live = LiveServer::start(&server).await;
    let client = reqwest::Client::new();

    // Seed initial file via DAV PUT
    let r = client
        .put(format!("{}/dav/range.bin", live.url))
        .bearer_auth(TOKEN)
        .body("0123456789")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::CREATED);

    // Middle range patch
    let r = client
        .put(format!("{}/dav/range.bin", live.url))
        .bearer_auth(TOKEN)
        .header("content-range", "bytes 2-4/10")
        .body("ABC")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    let etag1 = header_str(r.headers(), "etag").to_owned();
    assert_eq!(fs::read(root.join("range.bin")).unwrap(), b"01ABC56789");
    let head1 = client
        .head(format!("{}/dav/range.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(header_str(head1.headers(), "etag"), etag1);

    // Within-EOF tail overwrite
    let r = client
        .put(format!("{}/dav/range.bin", live.url))
        .bearer_auth(TOKEN)
        .header("content-range", "bytes 7-9/10")
        .body("XYZ")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(fs::read(root.join("range.bin")).unwrap(), b"01ABC56XYZ");

    // Extending past EOF
    let r = client
        .put(format!("{}/dav/range.bin", live.url))
        .bearer_auth(TOKEN)
        .header("content-range", "bytes 8-13/*")
        .body("EXTEND")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    let etag3 = header_str(r.headers(), "etag").to_owned();
    assert_eq!(fs::read(root.join("range.bin")).unwrap(), b"01ABC56XEXTEND");
    assert_eq!(
        server.db.lock().unwrap().entry("range.bin").unwrap().hash,
        digest(b"01ABC56XEXTEND")
    );
    let head3 = client
        .head(format!("{}/dav/range.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(header_str(head3.headers(), "etag"), etag3);

    // Invalid Content-Range (reversed bounds / mismatched Content-Length) must reject without mutating
    let before = server.w.inspect("range.bin", None, true).unwrap();
    let receipts_before = receipt_count(&server, "range.bin");
    let bad_rev = client
        .put(format!("{}/dav/range.bin", live.url))
        .bearer_auth(TOKEN)
        .header("content-range", "bytes 5-2/14")
        .body("zz")
        .send()
        .await
        .unwrap();
    // headers::ContentRange rejects reversed bounds at parse time -> 400 Bad Request
    assert_eq!(bad_rev.status(), reqwest::StatusCode::BAD_REQUEST);

    let bad_len = client
        .put(format!("{}/dav/range.bin", live.url))
        .bearer_auth(TOKEN)
        .header("content-range", "bytes 0-3/14")
        .body("ab")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_len.status(), reqwest::StatusCode::RANGE_NOT_SATISFIABLE);

    let after = server.w.inspect("range.bin", None, true).unwrap();
    assert_eq!(after.file_key, before.file_key);
    assert_eq!(after.modified, before.modified);
    assert_eq!(fs::read(root.join("range.bin")).unwrap(), b"01ABC56XEXTEND");
    assert_eq!(receipt_count(&server, "range.bin"), receipts_before);
    assert_eq!(storage::staging(&server.w).unwrap(), 0);

    live.shutdown().await;
}

#[tokio::test]
async fn live_http_dav_put_if_match_if_none_match_and_lock_tokens() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();
    let server = Server::open(&root, &state, TOKEN.into()).unwrap();
    let live = LiveServer::start(&server).await;
    let client = reqwest::Client::new();

    // If-Match: * on missing file -> 412
    let r = client
        .put(format!("{}/dav/missing.bin", live.url))
        .bearer_auth(TOKEN)
        .header("if-match", "*")
        .body("nope")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::PRECONDITION_FAILED);
    assert!(!root.join("missing.bin").exists());

    // Create initial file
    let created = client
        .put(format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .header("if-none-match", "*")
        .body("v1-body")
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), reqwest::StatusCode::CREATED);
    let etag_v1 = header_str(created.headers(), "etag").to_owned();
    let before = server.w.inspect("cond.bin", None, true).unwrap();

    // If-None-Match: * on existing file -> 412, no mutation, no history
    let r = client
        .put(format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .header("if-none-match", "*")
        .body("v2-blocked")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::PRECONDITION_FAILED);

    // If-Match with wrong ETag -> 412
    let r = client
        .put(format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .header("if-match", "\"deadbeef-0\"")
        .body("v2-wrong-etag")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::PRECONDITION_FAILED);
    assert_eq!(fs::read(root.join("cond.bin")).unwrap(), b"v1-body");
    assert_eq!(
        server.w.inspect("cond.bin", None, true).unwrap().file_key,
        before.file_key
    );
    assert!(storage::list(&server.db.lock().unwrap(), Some("cond.bin"), None, 16)
        .unwrap()
        .is_empty());

    // If-Match with exact live ETag -> 204 succeeds
    let r = client
        .put(format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .header("if-match", &etag_v1)
        .body("v2-accepted")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(fs::read(root.join("cond.bin")).unwrap(), b"v2-accepted");

    // Acquire exclusive WebDAV LOCK
    let lock_method = reqwest::Method::from_bytes(b"LOCK").unwrap();
    let unlock_method = reqwest::Method::from_bytes(b"UNLOCK").unwrap();
    let lock_res = client
        .request(lock_method, format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .header("depth", "0")
        .header("timeout", "Second-600")
        .header("content-type", "application/xml")
        .body(r#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>tester</D:owner></D:lockinfo>"#)
        .send()
        .await
        .unwrap();
    assert!(lock_res.status().is_success(), "LOCK status: {}", lock_res.status());
    let lock_token = header_str(lock_res.headers(), "lock-token").to_owned();
    let locked_before = server.w.inspect("cond.bin", None, true).unwrap();

    // PUT without lock token -> 423 Locked, unchanged
    let r = client
        .put(format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .body("v3-without-lock")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::LOCKED);

    // PUT with wrong lock token -> rejected (412/423), unchanged
    let r = client
        .put(format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .header("if", "(<opaquelocktoken:00000000-0000-0000-0000-000000000000>)")
        .body("v3-wrong-lock")
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            r.status(),
            reqwest::StatusCode::PRECONDITION_FAILED | reqwest::StatusCode::LOCKED
        ),
        "unexpected wrong-lock status: {}",
        r.status()
    );
    assert_eq!(fs::read(root.join("cond.bin")).unwrap(), b"v2-accepted");
    assert_eq!(
        server.w.inspect("cond.bin", None, true).unwrap().file_key,
        locked_before.file_key
    );

    // PUT with valid If lock token -> 204 succeeds
    let r = client
        .put(format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .header("if", format!("({lock_token})"))
        .body("v3-with-lock")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(fs::read(root.join("cond.bin")).unwrap(), b"v3-with-lock");
    let head = client
        .head(format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(header_str(head.headers(), "etag"), header_str(r.headers(), "etag"));

    // Unlock
    let unlock = client
        .request(unlock_method, format!("{}/dav/cond.bin", live.url))
        .bearer_auth(TOKEN)
        .header("lock-token", &lock_token)
        .send()
        .await
        .unwrap();
    assert!(unlock.status().is_success());

    live.shutdown().await;
}

#[tokio::test]
async fn live_http_dav_put_truncated_disconnect_and_quota_never_publish() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();
    let policy = Policy {
        workspace_bytes: 64,
        staging_bytes: 48,
        ..Policy::default()
    };
    let server = Server::open_with_policy(&root, &state, TOKEN.into(), policy).unwrap();
    let live = LiveServer::start(&server).await;
    let client = reqwest::Client::new();

    // Seed original live file
    let original = b"preserved-original-16b";
    let seed = client
        .put(format!("{}/dav/stable.bin", live.url))
        .bearer_auth(TOKEN)
        .body(original.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(seed.status(), reqwest::StatusCode::CREATED);
    let before = server.w.inspect("stable.bin", None, true).unwrap();
    let receipts_before = receipt_count(&server, "stable.bin");

    // 1. Raw TCP truncated PUT: declare Content-Length: 32, send only 10 bytes, then EOF/close
    {
        let mut sock = tokio::net::TcpStream::connect(live.addr).await.unwrap();
        let req = format!(
            "PUT /dav/stable.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 32\r\nConnection: close\r\n\r\npartial-10"
        );
        sock.write_all(req.as_bytes()).await.unwrap();
        sock.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), sock.read_to_end(&mut reply)).await;
    }

    // Subsequent serialized request proves server released write lock and never published
    let head = client
        .head(format!("{}/dav/stable.bin", live.url))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), reqwest::StatusCode::OK);
    let after_trunc = server.w.inspect("stable.bin", None, true).unwrap();
    assert_eq!(fs::read(root.join("stable.bin")).unwrap(), original);
    assert_eq!(after_trunc.file_key, before.file_key);
    assert_eq!(after_trunc.modified, before.modified);
    assert_eq!(receipt_count(&server, "stable.bin"), receipts_before);
    assert!(server.db.lock().unwrap().pending().unwrap().is_none());
    assert!(storage::list(&server.db.lock().unwrap(), Some("stable.bin"), None, 16)
        .unwrap()
        .is_empty());

    // Failed stage artifact exists in .cloudsync-work/upload-* and was not published
    let upload_leaves: Vec<_> = fs::read_dir(&server.w.work)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("upload-"))
        .collect();
    assert!(
        !upload_leaves.is_empty(),
        "expected retained incomplete stage artifact in .cloudsync-work"
    );

    // 2. Workspace quota rejection (declared > workspace_bytes) -> 507
    let too_big_live = vec![b'X'; 80];
    let r = client
        .put(format!("{}/dav/stable.bin", live.url))
        .bearer_auth(TOKEN)
        .body(too_big_live)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(fs::read(root.join("stable.bin")).unwrap(), original);
    assert_eq!(receipt_count(&server, "stable.bin"), receipts_before);

    // 3. Staging quota rejection (fits workspace_bytes=64, exceeds staging_bytes=48) -> 507
    let too_big_stage = vec![b'Y'; 56];
    let r = client
        .put(format!("{}/dav/stable.bin", live.url))
        .bearer_auth(TOKEN)
        .body(too_big_stage)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(fs::read(root.join("stable.bin")).unwrap(), original);
    assert_eq!(
        server.w.inspect("stable.bin", None, true).unwrap().file_key,
        before.file_key
    );
    assert_eq!(receipt_count(&server, "stable.bin"), receipts_before);

    live.shutdown().await;
}

#[cfg(windows)]
#[tokio::test]
async fn live_http_dav_put_windows_acl_preservation_parent_inheritance_and_readonly_refusal() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().canonicalize().unwrap().join("root");
    let state = t.path().canonicalize().unwrap().join("state");
    fs::create_dir(&root).unwrap();

    // 1. Subdirectory with distinct custom inheritable ACL (extra read SID)
    let shared_dir = root.join("shared");
    win_acl::create_dir_with_custom_inheritable_acl(&shared_dir);
    let ref_in_shared = shared_dir.join("native-ref.bin");
    win_acl::create_user_owned_file(&ref_in_shared, b"native");
    let expected_shared_sddl = win_acl::file_sddl(&ref_in_shared);

    // 2. Existing file with protected custom explicit DACL (distinct from root & shared)
    let protected_file = root.join("protected.bin");
    win_acl::create_file_with_protected_custom_acl(&protected_file, b"protected-v1");
    let expected_protected_sddl = win_acl::file_sddl(&protected_file);
    assert_ne!(expected_protected_sddl, expected_shared_sddl);

    // 3. Read-only file must refuse DAV PUT with 403 Forbidden
    let ro_file = root.join("readonly.bin");
    fs::write(&ro_file, b"immutable-ro").unwrap();
    let ro_sddl = win_acl::file_sddl(&ro_file);
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();

    let server = Server::open(&root, &state, TOKEN.into()).unwrap();
    let work_ref = server.w.work.join("work-acl-ref.bin");
    win_acl::create_user_owned_file(&work_ref, b"work");
    let work_sddl = win_acl::file_sddl(&work_ref);
    fs::remove_file(&work_ref).unwrap();
    assert_ne!(
        expected_shared_sddl, work_sddl,
        "shared dir ACL must differ from .cloudsync-work ACL"
    );

    let live = LiveServer::start(&server).await;
    let client = reqwest::Client::new();

    // A. New file via DAV PUT inside `shared/` must inherit `shared/` ACL, NOT `.cloudsync-work`
    let r = client
        .put(format!("{}/dav/shared/created-via-dav.bin", live.url))
        .bearer_auth(TOKEN)
        .body("new-in-shared")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::CREATED);
    let created_path = shared_dir.join("created-via-dav.bin");
    assert_eq!(fs::read(&created_path).unwrap(), b"new-in-shared");
    assert_eq!(
        win_acl::file_sddl(&created_path),
        expected_shared_sddl,
        "new DAV PUT file must inherit target parent directory ACL"
    );
    assert_eq!(receipt_count(&server, "shared/created-via-dav.bin"), 1);

    // B. Whole-file overwrite of protected custom-ACL file must preserve exact SDDL
    let r = client
        .put(format!("{}/dav/protected.bin", live.url))
        .bearer_auth(TOKEN)
        .body("protected-v2-whole")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(fs::read(&protected_file).unwrap(), b"protected-v2-whole");
    assert_eq!(
        win_acl::file_sddl(&protected_file),
        expected_protected_sddl,
        "whole-file DAV PUT replacement must preserve exact original file ACL"
    );
    assert_eq!(receipt_count(&server, "protected.bin"), 1);

    // C. Content-Range partial overwrite of protected custom-ACL file must preserve exact SDDL
    let r = client
        .put(format!("{}/dav/protected.bin", live.url))
        .bearer_auth(TOKEN)
        .header("content-range", "bytes 10-11/18")
        .body("V3")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(fs::read(&protected_file).unwrap(), b"protected-V3-whole");
    assert_eq!(
        win_acl::file_sddl(&protected_file),
        expected_protected_sddl,
        "Content-Range DAV PUT replacement must preserve exact original file ACL"
    );
    assert_eq!(receipt_count(&server, "protected.bin"), 2);

    // D. Read-only file must reject DAV PUT with 403 and preserve bytes, ACL, and history
    let ro_before = server.w.inspect("readonly.bin", None, true).unwrap();
    let r = client
        .put(format!("{}/dav/readonly.bin", live.url))
        .bearer_auth(TOKEN)
        .body("attempt-overwrite-ro")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(fs::read(&ro_file).unwrap(), b"immutable-ro");
    assert_eq!(win_acl::file_sddl(&ro_file), ro_sddl);
    assert_eq!(
        server.w.inspect("readonly.bin", None, true).unwrap().file_key,
        ro_before.file_key
    );
    assert_eq!(receipt_count(&server, "readonly.bin"), 0);
    assert!(storage::list(&server.db.lock().unwrap(), Some("readonly.bin"), None, 16)
        .unwrap()
        .is_empty());

    // Restore writable attribute so TempDir cleans up cleanly
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(false);
    fs::set_permissions(&ro_file, perms).unwrap();

    live.shutdown().await;
}

#[tokio::test]
async fn dav_put_pending_crash_recovery_and_preapply_hold_preserve_integrity() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();

    let server = Server::open(&root, &state, TOKEN.into()).unwrap();
    let live = LiveServer::start(&server).await;
    let client = reqwest::Client::new();

    // Seed original live file via DAV PUT
    let r = client
        .put(format!("{}/dav/crash.bin", live.url))
        .bearer_auth(TOKEN)
        .body("original-before-crash")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::CREATED);
    live.shutdown().await;

    // Simulate crash window: durable Pending prepared + applied on disk, crashed BEFORE db.finish
    let desired = b"recovered-after-crash";
    let mf = manifest(&desired[..]).unwrap();
    let (old, epoch, seq) = {
        let db = server.db.lock().unwrap();
        (db.entry("crash.bin").unwrap(), db.epoch().unwrap(), db.seq().unwrap())
    };
    let op_id = digest(b"dav-crash-recovery-op");
    let stage_name = format!("publish-{op_id}");
    fs::write(server.w.work.join(&stage_name), desired).unwrap();
    let mutation = Mutation {
        id: op_id.clone(),
        path: "crash.bin".into(),
        epoch,
        basis: old.revision,
        entry: mf.entry(),
    };
    let pending = Pending {
        apply: Apply {
            path: "crash.bin".into(),
            old: old.clone(),
            new: mf.entry(),
            stage: stage_name,
            backup: format!("retired-{}", new_id()),
        },
        mutation: Some(mutation.clone()),
    };
    {
        let db = server.db.lock().unwrap();
        db.prepare(&pending).unwrap();
        server.w.apply(&pending.apply).unwrap();
        assert!(db.pending().unwrap().is_some());
        assert!(db.receipt(&mutation).unwrap().is_none());
        assert_eq!(db.seq().unwrap(), seq);
    }
    drop(server);

    // Cold reopen must complete recovery, persist the exact receipt, retain history, and clear pending
    let reopened = Server::open(&root, &state, TOKEN.into()).unwrap();
    assert_eq!(fs::read(root.join("crash.bin")).unwrap(), desired);
    {
        let db = reopened.db.lock().unwrap();
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.seq().unwrap(), seq + 1);
        let receipt = db
            .receipt(&mutation)
            .unwrap()
            .expect("recovered DAV PUT receipt must exist");
        assert_eq!(receipt.hash, digest(desired));
        let history = storage::list(&db, Some("crash.bin"), None, 16).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].entry.hash, digest(b"original-before-crash"));
    }
    drop(reopened);

    // Second cold reopen confirms idempotent settled state with no duplicate commit
    let reopened2 = Server::open(&root, &state, TOKEN.into()).unwrap();
    {
        let db = reopened2.db.lock().unwrap();
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.seq().unwrap(), seq + 1);
        assert!(db.receipt(&mutation).unwrap().is_some());
    }

    // Pre-apply HOLD window: pending DAV PUT whose stage is missing/corrupt before
    // apply must retain the unchanged live file, keep pending, and refuse receipt on reopen.
    let (old2, epoch2, seq2) = {
        let db = reopened2.db.lock().unwrap();
        (db.entry("crash.bin").unwrap(), db.epoch().unwrap(), db.seq().unwrap())
    };
    let hold_desired = b"preapply-corrupt-stage-bytes";
    let hold_mf = manifest(&hold_desired[..]).unwrap();
    let hold_id = digest(b"dav-preapply-hold-op");
    let hold_stage = format!("publish-{hold_id}");
    // Deliberately corrupt staged bytes so Workspace::apply fails pre-publication
    fs::write(reopened2.w.work.join(&hold_stage), b"corrupted-mismatch-bytes").unwrap();
    let hold_mutation = Mutation {
        id: hold_id,
        path: "crash.bin".into(),
        epoch: epoch2,
        basis: old2.revision,
        entry: hold_mf.entry(),
    };
    let hold_pending = Pending {
        apply: Apply {
            path: "crash.bin".into(),
            old: old2.clone(),
            new: hold_mf.entry(),
            stage: hold_stage,
            backup: format!("retired-{}", new_id()),
        },
        mutation: Some(hold_mutation.clone()),
    };
    reopened2.db.lock().unwrap().prepare(&hold_pending).unwrap();
    drop(reopened2);

    // Cold reopen must HOLD (return Err) without overwriting live file or issuing a receipt
    let hold_err = Server::open(&root, &state, TOKEN.into())
        .err()
        .expect("pre-apply corrupt stage must HOLD on reopen");
    assert!(
        format!("{hold_err:#}").contains("ordinary upload recovery retained unchanged prior file"),
        "unexpected pre-apply HOLD error: {hold_err:#}"
    );
    assert_eq!(fs::read(root.join("crash.bin")).unwrap(), desired);
    let w = Workspace::open(&root, &state).unwrap();
    let idx = cloudsync::index::Index::open(&w.state.join("index.db"), &w.root).unwrap();
    assert!(idx.pending().unwrap().is_some());
    assert!(idx.receipt(&hold_mutation).unwrap().is_none());
    assert_eq!(idx.seq().unwrap(), seq2);
}
