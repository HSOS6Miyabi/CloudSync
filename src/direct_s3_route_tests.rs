//! In-memory loopback counterpart of the Windows-only audit S3 oracle.
use super::*;
use crate::immutable_pack::RecordCodec as _;
use crate::remote_store::direct_s3_pack_split::RemoteDataPackHeadWire;
use axum::{body::{to_bytes, Body}, extract::Request, http::{Method, Response}, Router};

#[derive(Default)]
pub(crate) struct Oracle {
    objects: BTreeMap<String, (Vec<u8>, String)>,
    puts: usize,
    pack_puts: usize,
    pack_ranges: usize,
    manifest_gets: usize,
    fail_manifest_after_ranges: bool,
    long_tags: bool,
    on_manifest_put: Option<Box<dyn FnOnce() + Send>>,
    /// Version IDs of a key, the current one last. Keys without any are not versioned.
    versions: BTreeMap<String, Vec<String>>,
    /// Another writer replaces a pack right after it was looked at.
    replace_pack_after_head: bool,
    ignores_if_match: bool,
    last_modified: Option<String>,
    keeps_destination_lock: bool,
    /// Answers one PUT whose key contains the text with this status.
    fail_put: Option<FailedPut>,
    /// Key, version ID and If-Match of every delete request.
    deletes: Vec<(String, Option<String>, Option<String>)>,
}

fn longest_tag() -> String {
    format!("\"{}\"", "\\".repeat(254))
}

struct FailedPut {
    key: &'static str,
    status: u16,
    /// The object is stored although the answer is an error.
    stored: bool,
}

impl Oracle {
    /// Reports the current time, and optionally refuses to delete the destination lock.
    pub(crate) fn set_lock_behavior(&mut self, keeps_destination_lock: bool) {
        self.last_modified = Some(opendal::raw::Timestamp::now().format_http_date());
        self.keeps_destination_lock = keeps_destination_lock;
    }
}

async fn serve(state: Arc<Mutex<Oracle>>, req: Request) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 32 * 1024 * 1024).await.unwrap();
    let key = parts.uri.path();
    let header = |name: &str| parts.headers.get(name).map(|h| h.to_str().unwrap());
    let mut s = state.lock().unwrap();
    let res = Response::builder();
    if let Some(prefix) = parts.uri.query().unwrap_or("").split('&').find_map(|p| p.strip_prefix("prefix=")) {
        let prefix = format!("/fixture/{}", prefix.replace("%2F", "/"));
        let found: String = s.objects.iter().filter(|(k, _)| k.starts_with(&prefix)).map(|(k, (data, tag))| format!(
            "<Contents><Key>{}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>{tag}</ETag><Size>{}</Size></Contents>",
            &k["/fixture/".len()..], data.len())).collect();
        return res.header("content-type", "application/xml").body(Body::from(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>{found}</ListBucketResult>"))).unwrap();
    }
    if parts.method == Method::PUT {
        s.puts += 1;
        if key.contains("/data-pack/") {
            s.pack_puts += 1;
        }
    }
    if header("if-none-match") == Some("*") && s.objects.contains_key(key)
        || !s.ignores_if_match && header("if-match").is_some_and(|t| s.objects.get(key).is_none_or(|(_, e)| e != t))
    {
        return res.status(412).body(Body::empty()).unwrap();
    }
    let failed = (parts.method == Method::PUT && s.fail_put.as_ref().is_some_and(|f| key.contains(f.key)))
        .then(|| s.fail_put.take().unwrap());
    if let Some(f) = failed.as_ref().filter(|f| !f.stored) {
        return res.status(f.status).body(Body::empty()).unwrap();
    }
    if parts.method == Method::PUT && key.contains("/generations/") {
        if let Some(hook) = s.on_manifest_put.take() {
            hook();
        }
    }
    if parts.method == Method::PUT {
        let tag = if s.long_tags && !key.ends_with("/head") {
            // The longest legal tag that still differs for other content.
            format!("\"{}{}\"", "\\".repeat(190), hash_b3(&bytes))
        } else {
            format!("\"{}\"", hash_b3(&bytes))
        };
        s.objects.insert(key.into(), (bytes.to_vec(), tag.clone()));
        if let Some(f) = failed {
            return res.status(f.status).body(Body::empty()).unwrap();
        }
        return res.header("etag", tag).body(Body::empty()).unwrap();
    }
    if parts.method == Method::DELETE && s.keeps_destination_lock && key.ends_with("/write.lock") {
        return res.status(403).body(Body::empty()).unwrap();
    }
    if parts.method == Method::DELETE {
        let version = parts.uri.query().unwrap_or("").split('&').find_map(|p| p.strip_prefix("versionId=")).map(str::to_owned);
        let if_match = header("if-match").map(str::to_owned);
        let current = s.versions.get(key).and_then(|v| v.last()).cloned();
        if let (Some(id), Some(ids)) = (&version, s.versions.get_mut(key)) {
            ids.retain(|v| v != id);
        }
        if version.is_none() || version == current {
            s.objects.remove(key);
        }
        s.deletes.push((key.to_owned(), version, if_match));
        return res.status(204).body(Body::empty()).unwrap();
    }
    if parts.method == Method::GET && key.contains("/generations/") {
        s.manifest_gets += 1;
        if s.fail_manifest_after_ranges && s.pack_ranges >= 2 {
            return res.status(503).body(Body::empty()).unwrap();
        }
    }
    if parts.method == Method::GET && key.contains("/data-pack/") && header("range").is_some() {
        s.pack_ranges += 1;
    }
    let Some((data, tag)) = s.objects.get(key) else {
        return res.status(404).body(Body::empty()).unwrap();
    };
    let mut res = res.header("etag", tag).header("accept-ranges", "bytes");
    if parts.method == Method::HEAD {
        if let Some(id) = s.versions.get(key).and_then(|v| v.last()) {
            res = res.header("x-amz-version-id", id);
        }
        if let Some(time) = &s.last_modified {
            res = res.header("last-modified", time);
        }
        let reply = res.header("content-length", data.len()).body(Body::empty()).unwrap();
        if s.replace_pack_after_head && key.contains("/packs/") {
            s.versions.entry(key.to_owned()).or_default().push("replaced".into());
        }
        return reply;
    }
    assert_eq!(parts.method, Method::GET);
    if let Some(range) = header("range") {
        let (start, end) = range.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
        let (a, b) = (start.parse::<usize>().unwrap(), end.parse::<usize>().unwrap());
        return res.status(206).header("content-range", format!("bytes {a}-{b}/{}", data.len()))
            .body(Body::from(data[a..=b].to_vec())).unwrap();
    }
    res.body(Body::from(data.clone())).unwrap()
}

pub(crate) fn fixture(dir: &Path) -> Result<(P6SessionCatalogAdapter, Arc<Mutex<Oracle>>)> {
    crate::remote_store::initialize_tls();
    let oracle = Arc::new(Mutex::new(Oracle::default()));
    let runtime = Arc::new(tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?);
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let state = oracle.clone();
    runtime.spawn(async move {
        let app = Router::new().fallback(move |req| serve(state.clone(), req));
        axum::serve(listener, app).await.unwrap();
    });
    let store = storage(&endpoint, runtime)?;
    let binding = Binding::new("s3", "fixture", "route").unwrap();
    let cfg = DirectS3RouteEnableRequest {
        expected_selection_revision: 0,
        policy: ProcessorPolicy::new(binding.clone(), Effective { pack: true, ..Default::default() }, vec![]).unwrap(),
        split: LargeFileSplitPolicyV2::off(binding.clone()),
        pack_target_bytes: 8 * 1024 * 1024,
        limits: RouteLimitsConfig::standard_large(),
        key_params: Some(PublicParameters::generate(1)?),
        master_key_env: None, master_key_override: None,
        repo_id: None, owner_incarnation: None, remote_epoch: None,
    }.build_config(&binding, "fixture")?;
    let adapter = P6SessionCatalogAdapter::new_with_qualified(store, cfg, dir, Some("test".into()), true)?;
    Ok((adapter, oracle))
}

fn storage(endpoint: &str, runtime: Arc<tokio::runtime::Runtime>) -> Result<Store> {
    let op = opendal::Operator::from_iter::<opendal::services::S3>([
        ("endpoint", endpoint), ("bucket", "fixture"), ("root", "/route/"),
        ("region", "us-east-1"), ("access_key_id", "local"), ("secret_access_key", "fixture"),
        ("disable_config_load", "true"), ("disable_ec2_metadata", "true"),
        ("enable_virtual_host_style", "false"),
    ].into_iter().map(|(k, v)| (k.into(), v.into())))?;
    let client = reqwest013::Client::builder().no_proxy().build()?;
    let transport = opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(client));
    Ok(Store::Remote {
        op: op.with_context(opendal::OperationContext::new().with_http_transport(transport)),
        runtime, multipart: None, webdav_empty: None, webdav_trust: None,
        s3_condition_qualification: Default::default(),
    })
}

fn pair(rev: u64) -> Vec<LogicalPackInput> {
    ["a", "b"].into_iter().map(|p| LogicalPackInput {
        relative_path: p.into(), directory_id: hash_b3(b"dir"), parent_id: hash_b3(b"parent"),
        logical_id: hash_b3(p.as_bytes()), logical_revision: rev, policy_revision: 0,
        bytes: format!("{p}-{rev}").into_bytes(),
    }).collect()
}

#[test]
fn pack_head_size_boundary_before_intent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (adapter, oracle) = fixture(dir.path())?;
    let session = adapter.open_pack_session()?;
    let codec = adapter.pack_codec()?;
    let publish = |rev| session.publish_directory_batch(&pair(rev), Format::Raw, false, None,
        8 * 1024 * 1024, codec, PackFaultBoundary::None);
    assert!(matches!(publish(1)?, PackPublishOutcome::Committed(_)));
    let (head, mut wire) = session.observe_remote_head_readonly()?.unwrap();
    let journal = adapter.pack_state_dir().join("s3-data-pack-journal");
    let baseline = fs::read(journal.join("latest-baseline.json"))?;
    let puts = oracle.lock().unwrap().puts;
    // Model many packs in use, without hundreds of network passes.
    let pad = |wire: &mut RemoteDataPackHeadWire, target: usize| -> Result<()> {
        let mut left = target - serde_json::to_vec(wire)?.len();
        while left > 280 {
            wire.pack_etags.insert(random_hex64()?, format!("\"{}\"", "x".repeat(126)));
            left -= 200;
        }
        wire.pack_etags.insert(random_hex64()?, format!("\"{}\"", "x".repeat(left - 74)));
        assert_eq!(serde_json::to_vec(wire)?.len(), target);
        Ok(())
    };
    let set_head = |wire: &RemoteDataPackHeadWire| -> Result<()> {
        let mut s = oracle.lock().unwrap();
        let (_, (data, tag)) = s.objects.iter_mut().find(|(k, _)| k.ends_with("/head")).unwrap();
        *data = serde_json::to_vec(wire)?;
        *tag = format!("\"{}\"", hash_b3(data));
        Ok(())
    };
    let mut full = wire.clone();
    pad(&mut full, 65_536)?;
    assert_eq!(full.bounded_bytes()?.len(), 65_536);
    set_head(&full)?;
    assert_eq!(session.observe_remote_head_readonly()?.unwrap().0.pointer_bytes, 65_536);
    // Same digit widths for generations 1 and 2 and both sealed manifest lengths.
    // The replaced pair leaves its old pack, so only the padding and the new pack count.
    let mut next = wire.clone();
    next.pack_etags.clear();
    next.manifest.bytes = 111_111;
    next.predecessor_head_etag = Some(head.etag);
    next.predecessor_manifest_digest = Some(head.manifest.digest);
    next.manifest.etag = longest_tag();
    let new_id = random_hex64()?;
    next.pack_etags.insert(new_id.clone(), longest_tag());
    pad(&mut next, 65_537)?;
    next.pack_etags.remove(&new_id);
    let mut manifest = session.observe_manifest_readonly(&wire.manifest, codec)?;
    let (pack, entry) = (manifest.packs.values().next().unwrap().clone(), manifest.entries.values().next().unwrap().clone());
    for id in next.pack_etags.keys() {
        let mut e = entry.clone();
        e.identity.logical_id = random_hex64()?;
        e.pack_id = id.clone();
        manifest.entries.insert(format!("data:{}", e.identity.logical_id), e);
        manifest.packs.insert(id.clone(), crate::immutable_pack::PackInfo { id: id.clone(), ..pack.clone() });
    }
    let sealed = codec.seal_manifest(&manifest)?;
    assert_eq!(sealed.len().to_string().len(), 6);
    let old_digest = std::mem::replace(&mut wire.manifest.digest, hash_b3(&sealed));
    wire.manifest.bytes = sealed.len() as u64;
    wire.manifest.etag = format!("\"{}\"", wire.manifest.digest);
    {
        let mut s = oracle.lock().unwrap();
        let key = s.objects.keys().find(|k| k.ends_with(&old_digest)).unwrap().replace(&old_digest, &wire.manifest.digest);
        s.objects.insert(key, (sealed, wire.manifest.etag.clone()));
    }
    wire.pack_etags.append(&mut next.pack_etags);
    set_head(&wire)?;
    oracle.lock().unwrap().long_tags = true;
    for _ in 0..2 {
        let result = publish(2);
        assert_eq!(oracle.lock().unwrap().puts, puts, "oversize proposal dispatched PUTs: {result:?}");
        let error = result.unwrap_err();
        assert!(error.is::<PackCapacityHold>());
        let err = error.to_string();
        assert!(err.contains("65536") && err.contains("65537"), "{err}");
        assert_eq!(fs::read_dir(&journal)?.count(), 1);
        assert_eq!(fs::read(journal.join("latest-baseline.json"))?, baseline);
        assert_eq!(session.observe_remote_head_readonly()?.unwrap().1, wire);
        for item in pair(1) {
            assert_eq!(session.cold_read_current_record(&item.logical_id, codec)?.plaintext, item.bytes);
        }
    }
    Ok(())
}

#[test]
fn pack_output_failure_preserves_previous_destination() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dest = dir.path().join("destination");
    fs::write(&dest, b"sentinel")?;
    let failure = publish_pack_output(&dest, |f| {
        f.write_all(b"partial")?;
        Err(std::io::Error::other("injected write failure"))
    });
    assert_eq!(failure.unwrap_err().to_string(), "injected write failure");
    assert_eq!(fs::read(&dest)?, b"sentinel");
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    publish_pack_output(&dest, |f| {
        f.write_all(b"new")?;
        assert_eq!(fs::read(&dest)?, b"sentinel");
        f.write_all(b" bytes")
    })?;
    assert_eq!(fs::read(&dest)?, b"new bytes");
    let blocked = dir.path().join("directory");
    fs::create_dir(&blocked)?;
    let failure = publish_pack_output(&blocked, |f| f.write_all(b"cannot replace directory"));
    assert!(failure.is_err());
    assert!(blocked.is_dir());
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

fn pass(adapter: &Arc<P6SessionCatalogAdapter>, root: &Path, files: &[String]) -> Result<DirectS3RoutePassReport> {
    Ok(pass_and_find_missing(adapter, root, files, &Rules::default())?.1)
}
pub(crate) fn store_of(adapter: &P6SessionCatalogAdapter) -> Store {
    adapter.store.clone()
}

pub(crate) fn pass_and_find_missing(
    adapter: &Arc<P6SessionCatalogAdapter>,
    root: &Path,
    files: &[String],
    rules: &Rules,
) -> Result<(DirectS3RouteAttachment, DirectS3RoutePassReport, Vec<CommittedRouteRecord>)> {
    let mut route = DirectS3RouteAttachment::with_custom_adapter(
        adapter.config.clone(), adapter.master_key.clone(), adapter.clone(),
    )?;
    let inputs = DirectPassInputs {
        workspace_root: root,
        state_dir: adapter.state_root.parent().unwrap(),
        store: &adapter.store,
        selection_binding: &adapter.config.binding,
        index_epoch: "epoch",
        destination_fingerprint: "fixture",
        owner_bytes: b"test-owner",
        rules,
        observed_files: files,
    };
    let report = execute_opted_in_direct_s3_pass(&mut route, &inputs)?;
    let missing = missing_records(&route, &inputs, &report)?;
    Ok((route, report, missing))
}

#[cfg(unix)]
thread_local! {
    pub(super) static AFTER_FIRST_READ: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

#[cfg(unix)]
#[test]
fn pack_source_rewrite_is_held_then_retried() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (adapter, _) = fixture(&dir.path().join("state"))?;
    let adapter = Arc::new(adapter);
    let root = dir.path().join("root");
    fs::create_dir(&root)?;
    let files = ["a".to_owned(), "b".to_owned()];
    let source = root.join("a");
    fs::write(&source, [vec![b'A'; STREAM_IO_BUF], vec![b'B'; STREAM_IO_BUF]].concat())?;
    // Force distinct stamps even on a coarse clock, without timing the writer.
    File::open(&source)?.set_modified(std::time::SystemTime::UNIX_EPOCH)?;
    fs::write(root.join("b"), b"peer")?;
    AFTER_FIRST_READ.set(Some(Box::new(move || {
        // A|B -> C|B -> C|D; the reader has A and will now read D.
        let mut writer = OpenOptions::new().write(true).open(source).unwrap();
        writer.write_all(&vec![b'C'; STREAM_IO_BUF]).unwrap();
        writer.write_all(&vec![b'D'; STREAM_IO_BUF]).unwrap();
    })));
    let first = pass(&adapter, &root, &files)?;
    assert_eq!(first.packed_files, 0, "{:?}", first.file_outcomes);
    assert!(first.file_outcomes.iter().any(|o| matches!(o, FileRouteOutcome::Held {
        relative_path, reason, ..
    } if relative_path == "a" && reason.contains("drifted during observation"))));
    assert!(adapter.list_committed()?.is_empty());
    assert!(adapter.open_pack_session()?.observe_remote_head_readonly()?.is_none());
    assert_eq!(pass(&adapter, &root, &files)?.packed_files, 2);
    let record = adapter.lookup_committed("a")?.unwrap();
    let dest = dir.path().join("cold");
    adapter.cold_read_committed(&record, &dest)?;
    assert_eq!(fs::read(dest)?, [vec![b'C'; STREAM_IO_BUF], vec![b'D'; STREAM_IO_BUF]].concat());
    Ok(())
}

#[cfg(unix)]
#[test]
fn pack_source_path_replacement_is_held() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let source = root.join("a");
    fs::write(&source, b"initial")?;
    let link = root.join("link");
    std::os::unix::fs::symlink(&source, &link)?;
    assert!(RouteHeldSource::open(root,"link",100).is_err());
    let replacement = root.join("other");
    fs::write(&replacement, b"changed")?;
    AFTER_FIRST_READ.set(Some(Box::new(move || fs::rename(replacement, source).unwrap())));
    let result = hold_local_source(root, &hash_b3(b"binding"), "a", 100);
    assert!(result.err().is_some_and(|e| e.to_string().contains("drifted during observation")));
    Ok(())
}

fn reopen(adapter: &P6SessionCatalogAdapter) -> Result<P6SessionCatalogAdapter> {
    P6SessionCatalogAdapter::new_with_qualified(adapter.store.clone(), adapter.config.clone(),
        adapter.state_root.parent().unwrap(), adapter.master_key.clone(), true)
}

fn write_pair(root: &Path, folder: &str) -> Result<Vec<String>> {
    fs::create_dir_all(root.join(folder))?;
    let files = vec![format!("{folder}/a"), format!("{folder}/b")];
    for name in &files {
        fs::write(root.join(name), name.as_bytes())?;
    }
    Ok(files)
}

#[test]
fn pack_catalog_reopens_with_single_and_legacy_validators() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("root");
    let (adapter, _) = fixture(&dir.path().join("state"))?;
    let adapter = Arc::new(adapter);
    let mut files = Vec::new();
    for i in 0..12 {
        files.extend(write_pair(&root, &format!("group{i:02}"))?);
    }
    assert_eq!(pass(&adapter, &root, &files)?.packed_files, 24);
    let fresh = reopen(&adapter)?;
    let records = fresh.list_committed()?;
    assert_eq!(records.len(), files.len());
    let (_, head) = fresh.open_pack_session()?.observe_remote_head_readonly()?.unwrap();
    assert_eq!(head.pack_etags.len(), 12);
    for r in &records {
        let CommittedLayoutPointer::DataPack { pack_id, pack_etags, .. } = &r.layout else { panic!() };
        assert_eq!(pack_etags.len(), 1, "{} copied unrelated validators", r.relative_path);
        assert_eq!(pack_etags[pack_id], head.pack_etags[pack_id]);
    }
    let out = dir.path().join("out");
    for r in [&records[0], records.last().unwrap()] {
        fresh.cold_read_committed(r, &out)?;
        assert_eq!(fs::read(&out)?, r.relative_path.as_bytes());
    }
    // Re-create the old last generation's full map on disk and bypass the cache.
    let mut cat: PersistedAdapterCatalog = read_json_bounded(&fresh.catalog_path())?;
    let last = files.last().unwrap();
    let CommittedLayoutPointer::DataPack { pack_etags, .. } = &mut cat.records.get_mut(last).unwrap().layout else { panic!() };
    *pack_etags = head.pack_etags;
    write_json_atomic_replace(&fresh.catalog_path(), &cat)?;
    let legacy = reopen(&fresh)?;
    legacy.cold_read_committed(&legacy.lookup_committed(last)?.unwrap(), &out)?;
    assert_eq!(fs::read(&out)?, last.as_bytes());
    Ok(())
}

#[test]
fn pack_catalog_capacity_holds_before_publish() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("root");
    let (adapter, oracle) = fixture(&dir.path().join("state"))?;
    let adapter = Arc::new(adapter);
    let files = write_pair(&root, "old")?;
    assert_eq!(pass(&adapter, &root, &files)?.packed_files, 2);
    let session = adapter.open_pack_session()?;
    let head = session.observe_remote_head_readonly()?;
    let puts = oracle.lock().unwrap().pack_puts;
    let path = adapter.catalog_path();
    let mut cat: PersistedAdapterCatalog = read_json_bounded(&path)?;
    // Fill the reader's budget exactly with synthetic revision-map padding.
    cat.pack_revisions.insert(String::new(), 1);
    let slack = MAX_JSON_FILE_BYTES as usize - serde_json::to_vec_pretty(&cat)?.len();
    cat.pack_revisions.remove("");
    cat.pack_revisions.insert("x".repeat(slack), 1);
    write_json_atomic_replace(&path, &cat)?;
    let before = fs::read(&path)?;
    assert_eq!(before.len() as u64, MAX_JSON_FILE_BYTES);
    let new_files = write_pair(&root, "new")?;
    let report = pass(&adapter, &root, &new_files)?;
    assert_eq!(oracle.lock().unwrap().pack_puts, puts, "catalog overflow after remote publish");
    assert_eq!(report.held_other, 2);
    assert!(report.file_outcomes.iter().all(|o| matches!(o, FileRouteOutcome::Held {
        hold: Hold::BatchLimit, reason, ..
    } if reason.contains("catalog") && reason.contains("16777216"))));
    assert_eq!(session.observe_remote_head_readonly()?, head);
    assert!(adapter.inspect_unresolved_hold()?.is_none());
    assert!(fs::read(&path)? == before);
    cat.pack_revisions.insert(hash_b3(b"overflow"), 1);
    assert!(write_json_atomic_replace(&path, &cat).is_err());
    assert!(fs::read(&path)? == before);
    assert_eq!(reopen(&adapter)?.list_committed()?.len(), 2);
    Ok(())
}

#[test]
fn pack_commit_needs_no_manifest_get_after_range_verification() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("root");
    let (adapter, oracle) = fixture(&dir.path().join("state"))?;
    let adapter = Arc::new(adapter);
    let files = write_pair(&root, "docs")?;
    oracle.lock().unwrap().fail_manifest_after_ranges = true;
    let first = pass(&adapter, &root, &files);
    oracle.lock().unwrap().fail_manifest_after_ranges = false;
    let fresh = Arc::new(reopen(&adapter)?);
    if let Err(e) = first {
        let retry = pass(&fresh, &root, &files);
        bail!("post-commit failure: {e}; after reopen: {retry:?}");
    }
    assert_eq!(first?.packed_files, 2);
    assert_eq!(oracle.lock().unwrap().pack_ranges, 2);
    assert_eq!(oracle.lock().unwrap().manifest_gets, 1); // immutable manifest readback only
    assert_eq!(pass(&fresh, &root, &files)?.already_committed_files, 2);
    let record = fresh.lookup_committed(&files[0])?.unwrap();
    let dest = dir.path().join("cold");
    fresh.cold_read_committed(&record, &dest)?;
    assert_eq!(fs::read(dest)?, files[0].as_bytes());
    Ok(())
}


#[cfg(windows)]
#[test]
fn direct_s3_prepared_remote_split_no_spool_and_source_fence() -> Result<()> {
    use crate::large_file_streaming_chunk::{
        self, CombinedTransformSpec, ExternalChunkFormat, LargeChunkManifestCodecV4,
        LargeScaleLimits, LargeSplitConfig, LargeSplitMode,
    };
    use crate::remote_store::direct_s3_pack_split::{SplitFaultBoundary, SplitPublishOutcome, SplitReopenStatus};
    use crate::upload_source::{ContentDigest, StableUploadSource};

    // Both cases use the real loopback S3 request/response gate, not an
    // in-process head callback. Each fixture has a separately owned repo.
    for change_before_head in [false, true] {
        let dir=tempfile::tempdir()?;
        let (adapter,oracle)=fixture(&dir.path().join("state"))?;
        let root=dir.path().join("root");fs::create_dir_all(&root)?;
        let source=root.join("source.bin");
        let plain=(0..4*1024*1024+13).map(|i|(i%251) as u8).collect::<Vec<_>>();
        fs::write(&source,&plain)?;
        let expected=blake3::hash(&plain);
        let held=Arc::new(StableUploadSource::open(&source)?);
        let open=held.clone();let guard=held.clone();
        let (master,params)=adapter.require_key_material()?;
        let codec=LargeChunkManifestCodecV4::new(master,params,&adapter.config.binding,&adapter.config.repo_id)?;
        let limits=LargeScaleLimits::custom_bounded(16*1024*1024,16*1024*1024,1024,4*1024*1024,128,0)?;
        let mode=LargeSplitMode::Explicit(LargeSplitConfig{
            format:ExternalChunkFormat::rclone_default(None),
            threshold_bytes:1024*1024,part_bytes:1024*1024,
        });
        let prepared=large_file_streaming_chunk::prepare_remote_split_v4(
            "source.bin",transform::ExpectedLogical{len:plain.len() as u64,blake3:*expected.as_bytes()},
            CombinedTransformSpec::raw(),None,&mode,limits,&adapter.config.binding,&adapter.config.repo_id,&codec,
            move||Ok(open.open_reader()?),move||Ok(guard.verify_unchanged()?))?;
        let session=adapter.open_split_session()?;
        let head=session.head_key();
        let fence=||->Result<()> {
            if change_before_head {
                let mut file=OpenOptions::new().write(true).open(&source)?;
                file.write_all(b"changed source before head")?;file.sync_all()?;
            }
            held.verify_no_body_content(ContentDigest{bytes:plain.len() as u64,blake3:*expected.as_bytes()})?;
            Ok(())
        };
        let result=session.publish_remote_split_v4(&prepared,limits,&codec,SplitFaultBoundary::None,&fence);
        // The remote member payloads are verified and reside on our loopback
        // provider; no private local body/part collection is generated.
        for node in walkdir::WalkDir::new(&adapter.state_root) {
            let node=node?;
            let name=node.file_name().to_string_lossy();
            assert!(!name.starts_with("cs-p6-split-stage-")&&!name.ends_with(".part"),
                "unexpected local Split body: {}",node.path().display());
        }
        assert_eq!(fs::read_dir(&root)?.count(),1);
        {
            let state=oracle.lock().unwrap();
            let has_head=state.objects.keys().any(|key|key.ends_with(&head));
            assert_eq!(has_head,!change_before_head);
            assert!(state.objects.keys().any(|key|key.contains("/data-split/")));
        }
        if change_before_head {
            assert!(result.is_err(),"changed source must withhold remote head CAS");
            assert!(matches!(session.reopen_split_inspect()?,
                SplitReopenStatus::HeldAtManifest{..}),
                "the intent must be retained");
            assert!(session.resolve_interrupted()?.is_none());
            assert!(matches!(session.reopen_split_inspect()?,SplitReopenStatus::CleanIdle{..}));
            println!("DIRECT-S3-REMOTE-SPLIT source changed, actual loopback head withheld; no local body files");
        } else {
            let SplitPublishOutcome::Committed(receipt)=result? else{bail!("remote Split not committed")};
            assert_eq!(receipt.logical_blake3,expected.to_hex().to_string());
            assert_eq!(receipt.data_parts_count,5);
            let output=dir.path().join("cold.bin");
            let (restored,_)=session.cold_read_split_v4_to_path(Some(&receipt.envelope_seal),None,&codec,&output,limits)?;
            assert_eq!(restored.logical_bytes,plain.len() as u64);
            assert_eq!(fs::read(output)?,plain);
            println!("DIRECT-S3-REMOTE-SPLIT real conditional head+five parts+cold readback; no local body files");
        }
    }
    Ok(())
}
#[path = "direct_s3_maintenance_tests.rs"]
mod maintenance;
