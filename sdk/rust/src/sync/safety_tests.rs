use super::*;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

const LIST: &str = "GET /api/v5/groups/1/files";

fn file(name: &str, version: i64) -> Value {
    json!({"id":7,"groupid":1,"parentid":0,"fname":name,"ftype":"file",
           "fsize":5,"fver":version,"deleted":false})
}

fn listing(files: Vec<Value>) -> String {
    json!({"result":"ok","files":files,"next_offset":-1}).to_string()
}

// Run the real scan/plan/apply path. Listing and transfer requests give the
// fixture deterministic points to edit the local tree after scan_local.
fn with_syncer(
    mut respond: impl FnMut(&str, &Path, &[u8]) -> Result<String> + Send,
    run: impl FnOnce(Syncer) -> Result<()>,
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("root");
    let state = temp.path().join("state");
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let client = Arc::new(WpsClient::from_owned_loopback_fixture_with_rapid(&listener, false)?);
    std::thread::scope(|scope| {
        let (done, stop) = std::sync::mpsc::channel::<()>();
        let local = root.clone();
        let worker = scope.spawn(move || -> Result<()> {
            while stop.try_recv() == Err(std::sync::mpsc::TryRecvError::Empty) {
                let (mut socket, peer) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                assert!(peer.ip().is_loopback());
                socket.set_nonblocking(false)?;
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                let mut reader = BufReader::new((&socket).take(8192));
                let mut header = String::new();
                while !header.ends_with("\r\n\r\n") {
                    ensure!(reader.read_line(&mut header)? > 0, "incomplete fixture request");
                }
                let length = header.lines().filter_map(|line| line.split_once(':'))
                    .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
                    .map(|(_, value)| value.trim().parse::<usize>()).transpose()?.unwrap_or(0);
                ensure!(length <= 4096, "fixture body too long");
                let mut data = vec![0; length];
                reader.read_exact(&mut data)?;
                let line = header.lines().next().unwrap().split(" HTTP/").next().unwrap();
                let request = line.split('?').next().unwrap();
                let body = match request {
                    "GET /api/v3/islogin" => json!({"result":"ok","userid":1}).to_string(),
                    "GET /api/v3/groups" => json!({"result":"ok","groups":[{"id":1}]}).to_string(),
                    "GET /api/v5/groups/1/files/7/download" => json!({"result":"ok","url":format!("http://{addr}/blob/7")}).to_string(),
                    "PUT /api/v5/files/upload/create_update" => json!({
                        "result":"ok","method":"PUT","url":format!("http://{addr}/upload/7"),"store":"ks3",
                        "request":{"headers":{}},"response":{"args_etag":"body.md5","args_key":"body.newfilename"}
                    }).to_string(),
                    _ => respond(request, &local, &data)?,
                };
                write!(socket, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len())?;
            }
            Ok(())
        });
        let result = Syncer::open(&root, &state, client, SyncScope::space(1), SyncOptions::default()).and_then(run);
        drop(done);
        worker.join().unwrap()?;
        result
    })
}

fn late_local_save(existing: bool, deleted: bool) -> Result<()> {
    let mut pass = 0;
    with_syncer(
        |request, root, _| match request {
            LIST => {
                pass += 1;
                if deleted && pass == 2 {
                    fs::write(root.join("doc"), b"local")?;
                    return Ok(listing(vec![]));
                }
                Ok(listing(vec![file("doc", pass)]))
            }
            "GET /blob/7" => {
                if !existing || pass == 2 {
                    fs::write(root.join("doc"), b"local")?;
                }
                Ok("cloud".into())
            }
            _ => bail!("unexpected request: {request}"),
        },
        |mut sync| {
            if existing {
                assert_eq!(sync.sync_once()?.downloaded, 1);
            }
            let before = sync.baseline.clone();
            let report = sync.sync_once()?;
            assert_eq!(fs::read_to_string(sync.abs("doc")).ok().as_deref(), Some("local"));
            assert_eq!(report, SyncReport { conflicts: 1, ..SyncReport::default() });
            assert_eq!(sync.baseline, before);
            assert_eq!(sync.baseline_len()?, before.len());
            assert_eq!(fs::read_dir(sync.root())?.count(), 1);
            assert_eq!(fs::read_dir(&sync.work)?.count(), 0);
            Ok(())
        },
    )
}

#[test]
fn download_keeps_same_size_edit_during_transfer() -> Result<()> {
    late_local_save(true, false)
}

#[test]
fn download_keeps_new_file_during_transfer() -> Result<()> {
    late_local_save(false, false)
}

#[test]
fn local_delete_keeps_same_size_edit_during_listing() -> Result<()> {
    late_local_save(true, true)
}

#[test]
fn unchanged_destination_allows_replacement_then_deletion() -> Result<()> {
    let mut pass = 0;
    with_syncer(
        |request, _, _| match request {
            LIST => {
                pass += 1;
                Ok(listing(if pass < 3 { vec![file("doc", pass)] } else { vec![] }))
            }
            "GET /blob/7" => Ok(if pass == 1 { "first" } else { "later" }.into()),
            _ => bail!("unexpected request: {request}"),
        },
        |mut sync| {
            assert_eq!(sync.sync_once()?.downloaded, 1);
            assert_eq!(sync.sync_once()?.downloaded, 1);
            assert_eq!(fs::read(sync.abs("doc"))?, b"later");
            assert_eq!(sync.sync_once()?.deleted_local, 1);
            assert!(!sync.abs("doc").try_exists()?);
            assert_eq!(sync.baseline_len()?, 0);
            Ok(())
        },
    )
}

#[test]
fn upload_does_not_pair_scanned_hash_with_later_bytes() -> Result<()> {
    let mut first = true;
    let mut uploads = Vec::new();
    with_syncer(
        |request, root, data| match request {
            LIST => {
                if first {
                    first = false;
                    fs::write(root.join("doc"), b"later")?;
                }
                Ok(listing(vec![]))
            }
            "PUT /upload/7" => {
                uploads.push(data.to_vec());
                Ok(json!({"md5":"etag","newfilename":"key"}).to_string())
            }
            "POST /api/v5/files/file" => Ok(json!({"result":"ok","fileinfo":file("doc", 1)}).to_string()),
            _ => bail!("unexpected request: {request}"),
        },
        |mut sync| {
            fs::write(sync.abs("doc"), b"first")?;
            let report = sync.sync_once()?;
            assert_eq!(sync.baseline_len()?, 0, "autosave incorrectly baselined");
            assert!(sync.baseline.is_empty());
            assert_eq!(report, SyncReport { conflicts: 1, ..SyncReport::default() });
            assert_eq!(fs::read(sync.abs("doc"))?, b"later");
            fs::write(sync.abs("doc"), b"first")?;
            assert_eq!(sync.sync_once()?.uploaded, 1);
            assert_eq!(sync.baseline["doc"].hash, digest(b"first"));
            Ok(())
        },
    )?;
    assert_eq!(uploads, [b"first"]);
    Ok(())
}

fn reopen(sync: Syncer, options: SyncOptions) -> Result<Syncer> {
    let (root, state, client) = (sync.root.clone(), sync.state.clone(), sync.client.clone());
    drop(sync);
    Syncer::open(&root, &state, client, SyncScope::space(1), options)
}

#[test]
fn both_absent_then_restored_bytes_upload_after_restart() -> Result<()> {
    let mut first = true;
    with_syncer(
        |request, _, data| match request {
            LIST if first => {
                first = false;
                Ok(listing(vec![file("doc", 1)]))
            }
            LIST => Ok(listing(vec![])),
            "GET /blob/7" => Ok("cloud".into()),
            "PUT /upload/7" => {
                assert_eq!(data, b"cloud");
                Ok(json!({"md5":"etag","newfilename":"key"}).to_string())
            }
            "POST /api/v5/files/file" => Ok(json!({"result":"ok","fileinfo":file("doc", 2)}).to_string()),
            _ => bail!("unexpected request: {request}"),
        },
        |mut sync| {
            assert_eq!(sync.sync_once()?.downloaded, 1);
            fs::remove_file(sync.abs("doc"))?;
            assert!(!sync.sync_once()?.changed());
            let retired = sync.baseline.is_empty() && sync.baseline_len()? == 0;
            let mut sync = reopen(sync, SyncOptions::default())?;
            fs::write(sync.abs("doc"), b"cloud")?;
            let report = sync.sync_once()?;
            assert_eq!((report.uploaded, report.deleted_local), (1, 0));
            assert!(retired);
            assert_eq!(fs::read(sync.abs("doc"))?, b"cloud");
            Ok(())
        },
    )
}

#[test]
fn both_absent_keeps_filtered_and_pending_paths() -> Result<()> {
    with_syncer(
        |request, _, _| {
            assert_eq!(request, LIST);
            Ok(listing(vec![]))
        },
        |mut sync| {
            let dir = Baseline::for_dir(&RemoteNode {
                group_id: 1, id: 4, parent_id: 0, kind: "dir".into(), name: "gone".into(),
                size: 0, mtime: 0, fver: 1, fsha: String::new(),
            });
            #[cfg(unix)]
            std::os::unix::fs::symlink("missing", sync.abs("link"))?;
            let protected = ["skip/sub", "gone/a.bak", ".hidden/sub", "restore", "restore/sub",
                #[cfg(unix)] "link/sub"];

            for path in protected.into_iter().chain(["gone", "retire"]) {
                sync.save_baseline(path, &dir)?;
            }
            fs::create_dir(sync.abs("gone"))?;
            sync.mark_pending("restore")?;
            let mut sync = reopen(sync, SyncOptions::default().with_excludes(["skip", "*.bak"]))?;
            sync.sync_once()?;
            for path in protected {
                assert!(sync.baseline.contains_key(path), "lost protected baseline: {path}");
            }
            assert!(sync.pending_restore.contains("restore"));
            assert_eq!(sync.baseline.len(), protected.len());
            assert_eq!(sync.baseline_len()?, protected.len());
            Ok(())
        },
    )
}

#[test]
fn both_absent_retirement_rolls_back_as_a_batch() -> Result<()> {
    let mut pass = 0;
    with_syncer(
        |request, _, _| match request {
            LIST => {
                pass += 1;
                Ok(listing(if pass == 1 { vec![file("doc", 1)] } else { vec![] }))
            }
            "GET /blob/7" => Ok("cloud".into()),
            _ => bail!("unexpected request: {request}"),
        },
        |mut sync| {
            sync.sync_once()?;
            fs::remove_file(sync.abs("doc"))?;
            let base = sync.baseline["doc"].clone();
            sync.save_baseline("second", &base)?;
            sync.db.execute_batch("CREATE TRIGGER fail_retire BEFORE DELETE ON sync_base
                WHEN OLD.path='second' BEGIN SELECT RAISE(ABORT,'retirement fault'); END;")?;
            assert!(sync.sync_once().unwrap_err().to_string().contains("retirement fault"));
            assert_eq!(sync.baseline.len(), 2);
            assert_eq!(sync.baseline_len()?, 2);
            sync.db.execute_batch("DROP TRIGGER fail_retire")?;
            sync.sync_once()?;
            assert!(sync.baseline.is_empty());
            assert_eq!(sync.baseline_len()?, 0);
            Ok(())
        },
    )
}

#[test]
fn case_alias_rename_holds_both_sides_across_passes() -> Result<()> {
    let mut listings = 0;
    let mut downloads = 0;
    with_syncer(
        |request, _, _| match request {
            LIST => {
                listings += 1;
                let name = if listings == 1 { "BÜdget.txt" } else { "büdget.txt" };
                Ok(listing(vec![file(name, 1)]))
            }
            "GET /blob/7" => {
                downloads += 1;
                Ok("cloud".into())
            }
            _ => bail!("unexpected mutation: {request}"),
        },
        |mut sync| {
            assert_eq!(sync.sync_once()?.downloaded, 1);
            let before = sync.baseline.clone();
            for _ in 0..2 {
                let report = sync.sync_once()?;
                assert_eq!((report.downloaded, report.uploaded, report.deleted_local, report.deleted_remote), (0, 0, 0, 0));
                assert!(report.conflicts > 0);
                assert_eq!(fs::read(sync.abs("BÜdget.txt"))?, b"cloud");
                assert_eq!(fs::read_dir(sync.root())?.count(), 1);
                assert_eq!(sync.baseline, before);
            }
            assert_eq!(reopen(sync, SyncOptions::default())?.baseline, before);
            Ok(())
        },
    )?;
    assert_eq!((listings, downloads), (3, 1));
    Ok(())
}

#[test]
fn case_alias_remote_pair_is_held_but_exact_duplicates_still_fail() -> Result<()> {
    let mut first = true;
    with_syncer(
        |request, _, _| {
            assert_eq!(request, LIST);
            let mut second = file(if first { "Doc" } else { "doc" }, 1);
            second["id"] = json!(8);
            first = false;
            Ok(listing(vec![file("doc", 1), second]))
        },
        |mut sync| {
            let report = sync.sync_once()?;
            assert!(report.conflicts > 0);
            assert_eq!(report.downloaded, 0);
            assert_eq!(sync.baseline_len()?, 0);
            assert!(sync.sync_once().unwrap_err().to_string().contains("ambiguous WPS sync path"));
            Ok(())
        },
    )
}

#[test]
fn case_alias_cannot_settle_a_pending_remote_delete() -> Result<()> {
    let mut submitted = false;
    with_syncer(
        |request, _, _| match request {
            LIST if submitted => {
                let mut replacement = file("Doc", 1);
                replacement["id"] = json!(8);
                Ok(listing(vec![replacement]))
            }
            LIST => Ok(listing(vec![file("doc", 1)])),
            "GET /blob/7" => Ok("cloud".into()),
            "POST /api/v3/groups/1/files/batch/delete" if !submitted => {
                submitted = true;
                Ok(json!({"result":"unknown"}).to_string())
            }
            _ => bail!("unexpected request: {request}"),
        },
        |mut sync| {
            assert_eq!(sync.sync_once()?.downloaded, 1);
            let before = sync.baseline.clone();
            fs::remove_file(sync.abs("doc"))?;
            assert!(sync.sync_once().is_err());
            let mut sync = reopen(sync, SyncOptions::default())?;
            assert!(sync.sync_once().unwrap_err().to_string().contains("deletion unresolved"));
            assert_eq!(sync.baseline, before);
            assert_eq!(sync.baseline_len()?, 1);
            sync.db.query_row("SELECT 1 FROM sync_meta WHERE key='remote_delete_v1'", [], |_| Ok(()))?;
            Ok(())
        },
    )
}
