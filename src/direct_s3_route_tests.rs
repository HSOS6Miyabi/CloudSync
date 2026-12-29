//! In-memory loopback counterpart of the Windows-only audit S3 oracle.
use super::*;
use crate::remote_store::direct_s3_pack_split::RemoteDataPackHeadWire;
use axum::{body::{to_bytes, Body}, extract::Request, http::{Method, Response}, Router};

#[derive(Default)]
struct Oracle {
    objects: BTreeMap<String, (Vec<u8>, String)>,
    puts: usize,
    long_tags: bool,
}

fn longest_tag() -> String {
    format!("\"{}\"", "\\".repeat(254))
}

async fn serve(state: Arc<Mutex<Oracle>>, req: Request) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 32 * 1024 * 1024).await.unwrap();
    let key = parts.uri.path();
    let header = |name: &str| parts.headers.get(name).map(|h| h.to_str().unwrap());
    let mut s = state.lock().unwrap();
    let res = Response::builder();
    if parts.method == Method::PUT {
        s.puts += 1;
    }
    if header("if-none-match") == Some("*") && s.objects.contains_key(key)
        || header("if-match").is_some_and(|t| s.objects.get(key).is_none_or(|(_, e)| e != t))
    {
        return res.status(412).body(Body::empty()).unwrap();
    }
    if parts.method == Method::PUT {
        let tag = if s.long_tags && !key.ends_with("/head") {
            longest_tag()
        } else {
            format!("\"{}\"", hash_b3(&bytes))
        };
        s.objects.insert(key.into(), (bytes.to_vec(), tag.clone()));
        return res.header("etag", tag).body(Body::empty()).unwrap();
    }
    if parts.method == Method::DELETE {
        s.objects.remove(key);
        return res.status(204).body(Body::empty()).unwrap();
    }
    let Some((data, tag)) = s.objects.get(key) else {
        return res.status(404).body(Body::empty()).unwrap();
    };
    let res = res.header("etag", tag).header("accept-ranges", "bytes");
    if parts.method == Method::HEAD {
        return res.header("content-length", data.len()).body(Body::empty()).unwrap();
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

fn fixture(dir: &Path) -> Result<(P6SessionCatalogAdapter, Arc<Mutex<Oracle>>)> {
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
    let op = opendal::Operator::from_iter::<opendal::services::S3>([
        ("endpoint", endpoint.as_str()), ("bucket", "fixture"), ("root", "/route/"),
        ("region", "us-east-1"), ("access_key_id", "local"), ("secret_access_key", "fixture"),
        ("disable_config_load", "true"), ("disable_ec2_metadata", "true"),
        ("enable_virtual_host_style", "false"),
    ].into_iter().map(|(k, v)| (k.into(), v.into())))?;
    let client = reqwest013::Client::builder().no_proxy().build()?;
    let transport = opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(client));
    let store = Store::Remote {
        op: op.with_context(opendal::OperationContext::new().with_http_transport(transport)),
        runtime, multipart: None, webdav_empty: None, webdav_trust: None,
        s3_condition_qualification: Default::default(),
    };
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
    let codec = adapter.build_pack_codec()?;
    let publish = |rev| session.publish_directory_batch(&pair(rev), Format::Raw, false, None,
        8 * 1024 * 1024, &codec, PackFaultBoundary::None);
    assert!(matches!(publish(1)?, PackPublishOutcome::Committed(_)));
    let (head, mut wire) = session.observe_remote_head_readonly()?.unwrap();
    let journal = adapter.pack_state_dir().join("s3-data-pack-journal");
    let baseline = fs::read(journal.join("latest-baseline.json"))?;
    let puts = oracle.lock().unwrap().puts;
    // Model accumulated obsolete pack validators, without hundreds of network passes.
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
    let mut next = wire.clone();
    next.predecessor_head_etag = Some(head.etag);
    next.predecessor_manifest_digest = Some(head.manifest.digest);
    next.manifest.etag = longest_tag();
    let new_id = random_hex64()?;
    next.pack_etags.insert(new_id.clone(), longest_tag());
    pad(&mut next, 65_537)?;
    next.pack_etags.remove(&new_id);
    wire.pack_etags = next.pack_etags;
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
            assert_eq!(session.cold_read_current_record(&item.logical_id, &codec)?.plaintext, item.bytes);
        }
    }
    Ok(())
}

#[test]
fn pack_replacements_stop_before_unreadable_baseline() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (adapter, oracle) = fixture(dir.path())?;
    oracle.lock().unwrap().long_tags = true;
    let session = adapter.open_pack_session()?;
    let codec = adapter.build_pack_codec()?;
    for rev in 1..=120 {
        let puts = oracle.lock().unwrap().puts;
        let result = session.publish_directory_batch(&pair(rev), Format::Raw, false, None,
            8 * 1024 * 1024, &codec, PackFaultBoundary::None);
        if let Err(e) = result {
            assert!(rev > 100 && e.to_string().contains("baseline") && e.to_string().contains("65536"), "{rev}: {e}");
            assert_eq!(oracle.lock().unwrap().puts, puts);
            assert!(matches!(session.reopen_inspect_and_confirm(&codec)?,
                PackReopenStatus::CleanIdle { local_baseline_generation, .. } if local_baseline_generation == rev - 1));
            return Ok(());
        }
        assert!(matches!(result?, PackPublishOutcome::Committed(_)));
        session.reopen_inspect_and_confirm(&codec)?;
    }
    panic!("expected a capacity hold");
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
    let mut route = DirectS3RouteAttachment::with_custom_adapter(
        adapter.config.clone(), adapter.master_key.clone(), adapter.clone(),
    )?;
    execute_opted_in_direct_s3_pass(&mut route, &DirectPassInputs {
        workspace_root: root,
        state_dir: adapter.state_root.parent().unwrap(),
        store: &adapter.store,
        selection_binding: &adapter.config.binding,
        index_epoch: "epoch",
        destination_fingerprint: "fixture",
        owner_bytes: b"test-owner",
        rules: &Rules::default(),
        observed_files: files,
    })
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
    } if relative_path == "a" && reason.contains("drifted during staging"))));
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
    assert!(open_held_source_file(&link).is_err());
    let replacement = root.join("other");
    fs::write(&replacement, b"changed")?;
    AFTER_FIRST_READ.set(Some(Box::new(move || fs::rename(replacement, source).unwrap())));
    let result = hold_and_stage_local_source(root, root, &hash_b3(b"binding"), "a", 100, 1);
    assert!(result.err().is_some_and(|e| e.to_string().contains("drifted during staging")));
    Ok(())
}
