//! HTTP Transfer-Encoding: chunked, not WPS multipart upload.
use super::*;

#[test]
fn owned_large_chunked_interruption_restarts_progress_and_publishes_exact_bytes() {
    let h = Harness::empty();
    let mut sync = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut sync);
    let data: Vec<u8> = (0..(21 * 1024 * 1024 + 37usize))
        .map(|i| (i ^ (i >> 11) ^ (i >> 19)) as u8)
        .collect();
    let size = data.len() as u64;
    let hash = blake3::hash(&data).to_hex().to_string();
    let id = h.server.fixture_add_file(ROOT_ID, "large.bin", &data);
    {
        let mut st = state_lock(&h.server.state);
        st.current_kso = Some("fixture-fixed".into());
        st.chunked_blob_fixture = Some((id, false));
        st.interrupt_chunked_once = Some(id);
    }
    let client = WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap();
    let work = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let progress: wps365_sdk::client::TransferProgress = {
        let log = events.clone();
        Arc::new(move |done, total| {
            log.lock().unwrap().push((done, total));
            // The SDK coalesces callbacks over 250ms. Make a partial read
            // observable even on a fast loopback network.
            if done == 0 {
                thread::sleep(Duration::from_millis(300));
            }
        })
    };
    let attempt = || {
        client.download_ordinary_with_listing_progress(
            GROUP_ID,
            id,
            work.path(),
            size,
            Some(&progress),
        )
    };
    let check = |finished: bool| {
        let samples = std::mem::take(&mut *events.lock().unwrap());
        assert_eq!(samples.first(), Some(&(0, size)));
        assert!(samples.iter().all(|&(n, total)| total == size && n <= size));
        assert!(samples.windows(2).all(|w| w[0].0 <= w[1].0));
        assert!(samples.iter().any(|&(n, _)| n > 0 && n < size));
        assert_eq!(samples.last() == Some(&(size, size)), finished);
        if !finished {
            assert!(samples.last().unwrap().0 <= 1024 * 1024);
        }
    };
    let error = attempt().err().expect("missing terminal chunk must fail");
    assert!(format!("{error:#}").contains("download WPS file"));
    check(false);
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
    assert_eq!(h.server.blob_downloads(), vec![id]);
    // Owned sessions allow one attempt per call. This is a new full GET.
    let downloaded = attempt().unwrap();
    check(true);
    assert_eq!(downloaded.stored_size, size);
    assert_eq!(downloaded.hash, hash);
    assert_eq!(downloaded.sha1, sha1_hex(&data));
    assert_eq!(fs::read(downloaded.file.path()).unwrap(), data);
    drop(downloaded);
    assert_eq!(h.server.blob_downloads(), vec![id, id]);

    state_lock(&h.server.state).interrupt_chunked_once = Some(id);
    let before = baseline_rows(&h.state);
    let error = sync
        .sync(false)
        .expect_err("interrupted GET must not publish a file");
    assert!(
        format!("{error:#}").contains("download WPS file"),
        "{error:#}"
    );
    let path = "Root/large.bin";
    assert!(!h.root.join(path).exists());
    assert!(!before.contains_key(path));
    assert_eq!(baseline_rows(&h.state), before);
    assert_eq!(h.server.blob_downloads(), vec![id; 3]);
    drop(sync);
    let mut resumed = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut resumed);
    assert_eq!(h.read_local(path), data);
    let rows = baseline_rows(&h.state);
    assert_eq!(rows[path]["size"], size);
    assert_eq!(rows[path]["hash"], hash);
    sync_ok(&h, &mut resumed);
    assert_eq!(baseline_rows(&h.state), rows);
    assert_eq!(h.server.blob_downloads(), vec![id; 4]);
    assert_eq!(state_lock(&h.server.state).download_urls, vec![id; 4]);
    assert!(h.server.mutations().is_empty());
    assert!(h.server.protocol_errors().is_empty());
}
