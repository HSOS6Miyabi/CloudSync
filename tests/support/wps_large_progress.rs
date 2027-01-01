// Dedicated process because the production CSAE sink is process-global.
// Run only with --ignored --exact windows_cloud::wps_fod_large_exe_progress.
#[test]
#[ignore = "registers a private NTFS root and writes 988 MiB; requires CLOUDSYNC_CFAPI_TEST=1"]
fn wps_fod_large_exe_progress() -> anyhow::Result<()> {
    anyhow::ensure!(live(), "CLOUDSYNC_CFAPI_TEST=1 required");
    const CHILD: &str = "CLOUDSYNC_OWNED_LARGE_PROGRESS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "windows_cloud::wps_fod_large_exe_progress",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env_remove("CLOUDSYNC_EVENT_PIPE")
            .status()?;
        anyhow::ensure!(status.success(), "large progress child: {status}");
        return Ok(());
    }
    large_progress::run()
}

mod large_progress {
    use super::*;
    use anyhow::{ensure, Context, Result};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use cloudsync::{cloud, sync_protocol::EventKind};
    use protocol_digest::Digest;
    use std::time::{SystemTime, UNIX_EPOCH};

    const MIB: u64 = 1024 * 1024;
    const SIZE: u64 = 988 * MIB;
    const PART: u64 = 10 * MIB;
    const COUNT: u64 = SIZE.div_ceil(PART);
    const NAME: &str = "CloudSync-Large-988MiB.exe";
    const REL: &str = "Team/CloudSync-Large-988MiB.exe";
    const STAGES: &[u64] = &[0, 1, 5, 8, 10, 20, 50, 70, 100];
    const SESSION: &str = "block-session-988";
    const KEY: &str = "block-object-988";

    #[derive(Default)]
    struct Panel {
        done: u64,
        sampled: Vec<u64>,
        complete: bool,
        errors: Vec<String>,
    }

    struct Observer {
        dir: Option<PathBuf>,
        id: String,
        file: PathBuf,
        start: Instant,
        panel: Mutex<Panel>,
    }

    impl Observer {
        fn publish(&self, name: &str, data: &Value) -> Result<()> {
            eprintln!("WPS_LARGE {name} {data}");
            if let Some(dir) = &self.dir {
                let tmp = dir.join(format!("{}-{name}.tmp", self.id));
                let mut f = fs::File::create_new(&tmp)?;
                f.write_all(&serde_json::to_vec(data)?)?;
                drop(f);
                let path = dir.join(format!("{name}.json"));
                ensure!(!path.try_exists()?, "stale observer file: {name}");
                fs::rename(tmp, path)?;
            }
            Ok(())
        }

        fn wait(&self, name: &str, stage: Option<&str>, secs: u64) -> Result<()> {
            let Some(dir) = &self.dir else { return Ok(()) };
            let path = dir.join(format!("{name}.json"));
            let deadline = Instant::now() + Duration::from_secs(secs);
            while !path.try_exists()? {
                ensure!(Instant::now() < deadline, "observer timeout: {name}");
                thread::sleep(Duration::from_millis(50));
            }
            let reply: Value = serde_json::from_slice(&fs::read(path)?)?;
            ensure!(
                reply["run_id"] == self.id && stage.is_none_or(|s| reply["stage"] == s),
                "wrong observer receipt: {name}"
            );
            Ok(())
        }

        fn sample(&self, target: u64, done: u64) -> Result<()> {
            let stage = format!("{target:02}");
            let native = cloud::shell_read_transfer_progress(&self.file)?;
            let flags = cloud::shell_read_sync_flags(&self.file)?;
            let shell = cloud::shell_read_item_properties(&self.file)?;
            let sample = json!({
                "run_id": self.id, "test_pid": std::process::id(), "stage":stage, "path": self.file,
                "completed_bytes":done, "total_bytes":SIZE, "percent":done as f64 * 100.0 / SIZE as f64,
                "monotonic_ms":self.start.elapsed().as_millis(), "unix_ms":SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
                "native":native, "flags":flags, "shell":shell,
            });
            self.publish(&format!("sample-{stage}"), &sample)?;
            self.wait(&format!("ack-{stage}"), Some(&stage), 20)?;
            // Keep collecting later stages even when Explorer is missing early bytes.
            let ok = if target == 100 {
                done == SIZE
                    && native.is_none()
                    && shell.transfer_progress.is_none()
                    && flags.unwrap_or_default() & (0x27 | 0x10 | 0x80) == 0
                    && shell.custom_states.iter().all(|s| s.id != 9002)
            } else if target == 0 {
                native.is_none() && shell.transfer_progress.is_none()
            } else {
                // Shell is sampled at 150 ms. Allow up to one previous part and
                // the current part, but never accept missing progress or bad totals.
                done < SIZE
                    && done * 100 < (target + 3) * SIZE
                    && matches!(native, Some((n, SIZE)) if n > 0 && n <= done && done - n <= 2 * PART)
            };
            self.panel.lock().unwrap().sampled.push(target);
            if !ok {
                self.panel
                    .lock()
                    .unwrap()
                    .errors
                    .push(format!("stage {stage}: {sample}"));
            }
            Ok(())
        }
    }

    // Generate a non-executable test payload a part at a time. Bind the mock
    // receipts to the source independently of the client's declared hashes.
    struct Source {
        sha1: String,
        parts: BTreeMap<u64, [u8; 16]>,
    }
    fn generate(path: &Path) -> Result<Source> {
        let mut file = fs::File::create_new(path)?;
        let mut hash = protocol_digest::Sha1::new();
        let mut parts = BTreeMap::new();
        let mut body = vec![0u8; PART as usize];
        for n in 1..=COUNT {
            body.truncate(PART.min(SIZE - (n - 1) * PART) as usize);
            body.fill(n as u8);
            file.write_all(&body)?;
            hash.update(&body);
            parts.insert(n, protocol_digest::Md5::digest(&body).into());
        }
        file.sync_all()?;
        Ok(Source {
            sha1: ::hex::encode(hash.finalize()),
            parts,
        })
    }

    struct Upload {
        observer: Arc<Observer>,
        source: Source,
        tickets: BTreeSet<u64>,
        received: BTreeSet<u64>,
        next: usize,
        xml: Option<String>,
        merged: bool,
        committed: bool,
    }

    impl Upload {
        fn serve(&mut self, state: &Arc<Mutex<State>>, req: &HttpRequest) -> Result<HttpResponse> {
            let url = format!("http://{}/block-storage/{SESSION}", lock(state).addr);
            let json = || serde_json::from_slice::<Value>(&req.body);
            let response = match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/api/v5/files/upload/block") => {
                    let b = json()?;
                    let src = &self.source;
                    ensure!(
                        b["name"] == NAME
                            && b["file_id"] == "0"
                            && b["group_id"] == GROUP.to_string()
                            && b["parent_id"] == "0"
                            && b["size"] == SIZE.to_string()
                            && b["hash"] == src.sha1
                            && self.tickets.is_empty(),
                        "unexpected create"
                    );
                    json!({"result":"ok","key":KEY,"store":"ks3","upload_id":SESSION,
                        "min_part_size":5*MIB,"max_part_size":16*MIB,"max_parts":1000})
                }
                ("PUT", "/api/v5/files/upload/block") => {
                    let b = json()?;
                    let n = b["part_number"].as_u64().context("part number")?;
                    let md5 = self.source.parts.get(&n).context("part range")?;
                    let size = PART.min(SIZE - (n - 1) * PART);
                    ensure!(
                        b["upload_id"] == SESSION
                            && b["key"] == KEY
                            && b["store"] == "ks3"
                            && b["part_size"] == size
                            && b["md5"] == hex_md5(md5)
                            && self.tickets.insert(n),
                        "ticket {n}"
                    );
                    json!({"result":"ok","url":format!("{url}/part/{n}"),"method":"PUT","store":"ks3",
                        "request":{"body_type":"file","headers":{"Content-Type":"application/octet-stream",
                            "Content-Length":size.to_string(),"Content-MD5":STANDARD.encode(md5)}},
                        "response":{"expect_code":[200],"arg_etag":"header.ETag"}})
                }
                ("PUT", path) if path.starts_with("/block-storage/") => {
                    let n = path
                        .strip_prefix(&format!("/block-storage/{SESSION}/part/"))
                        .context("part path")?
                        .parse::<u64>()?;
                    let expected = self.source.parts.get(&n).context("part")?;
                    ensure!(
                        self.tickets.contains(&n)
                            && self.received.insert(n)
                            && req.body.len() as u64 == PART.min(SIZE - (n - 1) * PART)
                            && req.header("content-md5")
                                == Some(STANDARD.encode(expected).as_str())
                            && protocol_digest::Md5::digest(&req.body)[..] == expected[..],
                        "storage part {n}"
                    );
                    // Backpressure only on this serial loopback server. The real
                    // SDK still schedules parallel parts and reports transport bytes.
                    thread::sleep(Duration::from_millis(210));
                    let done = self.observer.panel.lock().unwrap().done;
                    let target = STAGES[self.next];
                    if target != 100 && done * 100 >= target * SIZE {
                        match self.observer.sample(target, done) {
                            Ok(()) => self.next += 1,
                            Err(e) => {
                                // Drain the actual upload and its journal before detach.
                                self.observer
                                    .panel
                                    .lock()
                                    .unwrap()
                                    .errors
                                    .push(format!("{e:#}"));
                                self.next = STAGES.len() - 1;
                            }
                        }
                    }
                    return Ok(HttpResponse::ok().with_header("ETag", format!("\"part-{n}\"")));
                }
                ("POST", "/api/v5/files/upload/block/merge") => {
                    let b = json()?;
                    let parts = b["part_infos"].as_array().context("parts")?;
                    ensure!(
                        b["upload_id"] == SESSION
                            && b["key"] == KEY
                            && b["part_number"] == COUNT
                            && self.received.len() as u64 == COUNT
                            && parts.len() as u64 == COUNT
                            && self.xml.is_none(),
                        "merge scope"
                    );
                    let mut xml = String::from("<CompleteMultipartUpload>");
                    for (index, p) in parts.iter().enumerate() {
                        let n = index as u64 + 1;
                        let md5 = &self.source.parts[&n];
                        ensure!(
                            p["part_number"] == n
                                && p["etag"] == format!("part-{n}")
                                && p["md5"] == hex_md5(md5),
                            "part {n} receipt"
                        );
                        xml.push_str(&format!(
                            "<Part><PartNumber>{n}</PartNumber><ETag>part-{n}</ETag></Part>"
                        ));
                    }
                    xml.push_str("</CompleteMultipartUpload>");
                    let digest = STANDARD.encode(protocol_digest::Md5::digest(xml.as_bytes()));
                    self.xml = Some(xml.clone());
                    json!({"result":"ok","url":format!("{url}/merge"),"method":"POST","store":"ks3",
                        "request":{"body_type":"data","body_data":xml,"headers":{"Content-Type":"application/xml",
                            "Content-Length":xml.len().to_string(),"Content-MD5":digest}},
                        "response":{"expect_code":[200],"arg_etag":"body.CompleteMultipartUploadResult.ETag"}})
                }
                ("POST", "/block-storage/block-session-988/merge") => {
                    ensure!(
                        !self.merged
                            && self.xml.as_deref().map(str::as_bytes) == Some(req.body.as_slice()),
                        "merge XML"
                    );
                    self.merged = true;
                    return Ok(HttpResponse {status:200, headers:vec![("Content-Type".into(),"application/xml".into())],
                        body:br#"<CompleteMultipartUploadResult><ETag>"merged-988"</ETag></CompleteMultipartUploadResult>"#.to_vec(),
                        declared_length:None});
                }
                ("POST", "/api/v5/files/file") => {
                    let b = json()?;
                    ensure!(
                        self.merged
                            && !self.committed
                            && b["etag"] == "merged-988"
                            && b["key"] == SESSION
                            && b["storekey"] == KEY
                            && b["store"] == "ks3"
                            && b["groupid"] == GROUP
                            && b["parentid"] == 0
                            && b["name"] == NAME
                            && b["size"] == SIZE
                            && b["sha1"] == self.source.sha1,
                        "commit identity"
                    );
                    self.committed = true;
                    let mut st = lock(state);
                    let id = st.add(0, NAME, &[], false);
                    json!({"result":"ok", "fileinfo":st.nodes[&id].metadata_json()})
                }
                _ => {
                    ensure!(!req.path.starts_with("/blob/"), "unexpected download");
                    let response = handle(state, req);
                    if !self.committed
                        || response.status != 200
                        || req.method != "GET"
                        || !(req.path.ends_with("/metadata") || req.path.ends_with("/files"))
                    {
                        return Ok(response);
                    }
                    serde_json::from_slice(&response.body)?
                }
            };
            // The generic FOD fake owns only a metadata stub. This upload-only
            // fixture never serves the empty body as a successful download.
            let mut value = response;
            let patch = |node: &mut Value| {
                if node["fname"] == NAME {
                    node["fsize"] = json!(SIZE);
                    node["fsha"] = json!(self.source.sha1);
                }
            };
            if let Some(info) = value.get_mut("fileinfo") {
                patch(info);
            }
            if let Some(files) = value.get_mut("files").and_then(Value::as_array_mut) {
                files.iter_mut().for_each(patch);
            }
            Ok(HttpResponse::json(200, value))
        }

        fn start(mut self) -> Result<MockWps> {
            let listener = TcpListener::bind(("127.0.0.1", 0))?;
            listener.set_nonblocking(true)?;
            let addr = listener.local_addr()?;
            let fixture_listener = listener.try_clone()?;
            let state = Arc::new(Mutex::new(State::new(addr)));
            let stop = Arc::new(AtomicBool::new(false));
            let shared = state.clone();
            let stopped = stop.clone();
            let join = thread::Builder::new()
                .name("wps-large-loopback".into())
                .spawn(move || {
                    while !stopped.load(Ordering::SeqCst) {
                        let mut stream = match listener.accept() {
                            Ok((stream, _)) => stream,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(2));
                                continue;
                            }
                            Err(e) => {
                                lock(&shared).protocol_errors.push(e.to_string());
                                break;
                            }
                        };
                        let outcome = (|| -> Result<()> {
                            stream.set_nonblocking(false)?;
                            if let Some(req) = read_request(&mut stream, 0, None)? {
                                let response = self.serve(&shared, &req)?;
                                write_response(&mut stream, response)?;
                            }
                            Ok(())
                        })();
                        if let Err(e) = outcome {
                            eprintln!("large mock: {e:#}");
                            lock(&shared).protocol_errors.push(format!("{e:#}"));
                            let _ = write_response(
                                &mut stream,
                                HttpResponse::json(400, json!({"result":"invalid"})),
                            );
                        }
                    }
                })?;
            Ok(MockWps {
                fixture_listener,
                addr,
                state,
                stop,
                join: Some(join),
            })
        }
    }

    fn hex_md5(bytes: &[u8; 16]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub(super) fn run() -> Result<()> {
        let dir = std::env::var_os("CLOUDSYNC_WPS_LARGE_OBSERVE_DIR").map(PathBuf::from);
        if let Some(dir) = &dir {
            ensure!(
                dir.is_absolute() && fs::read_dir(dir)?.next().is_none(),
                "expected fresh observation directory"
            );
            cloud::ensure_plain_tree(dir)?;
        }
        let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp)?;
        eprintln!("Private large fixture: {}", temp.path().display());
        let (root, state) = upload_root(&temp);
        let ids = || -> Result<_> {
            Ok((
                cloud::file_id(temp.path())?,
                cloud::file_id(&root)?,
                cloud::file_id(&state)?,
            ))
        };
        let original = ids()?;
        ensure!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        let display_root = temp.path().join("workspace");
        let observer = Arc::new(Observer {
            dir,
            id: uuid::Uuid::new_v4().to_string(),
            file: display_root.join("Team").join(NAME),
            start: Instant::now(),
            panel: Mutex::default(),
        });
        let staged = temp.path().join("payload.bin");
        let source = generate(&staged)?;
        let mock = Upload {
            observer: observer.clone(),
            source,
            tickets: BTreeSet::new(),
            received: BTreeSet::new(),
            next: 1,
            xml: None,
            merged: false,
            committed: false,
        }
        .start()?;
        let mut watcher =
            WpsSync::open_owned_visual_transfer_fixture(&temp,&fixture_family, &mock.fixture_listener)?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            watcher.set_transfer_limits(cloudsync::transfer::Limits::default())?;
            watcher.sync(true)?;
            ensure!(
                ids()? == original
                    && cloud::owned_root(&root)?
                    && cloud::explorer_registered(&root)?
            );
            fs::rename(&staged, &observer.file)?;
            observer.publish(
                "ready",
                &json!({"run_id":observer.id,"test_pid":std::process::id(),
                "root":display_root,"relative_file":REL,"path":observer.file,"total_bytes":SIZE,
                "stages":STAGES.iter().map(|t|format!("{t:02}")).collect::<Vec<_>>()}),
            )?;
            observer.wait("opened", None, 90)?;
            observer.sample(0, 0)?;
            let events = observer.clone();
            wps_repair_pipe::watch_with_timeout(
                &mut watcher,
                &state,
                Duration::from_secs(600),
                move |kind, v| {
                    let mut panel = events.panel.lock().unwrap();
                    match kind {
                        EventKind::Transfer if v["path"] == REL && v["direction"] == "upload" => {
                            if v["phase"] == "progress" || v["phase"] == "complete" {
                                let done = v["completed_bytes"].as_u64().unwrap_or_default();
                                if v["total_bytes"] != SIZE || done < panel.done || done > SIZE {
                                    panel.errors.push(format!("invalid progress {v}"));
                                } else {
                                    panel.done = done;
                                    panel.complete = v["phase"] == "complete";
                                }
                            }
                        }
                        EventKind::SyncError => {
                            panel.errors.push(format!("{v}"));
                            return true;
                        }
                        EventKind::SyncLifecycle if v["event"] == "sync_ok" => return true,
                        _ => {}
                    }
                    false
                },
            );
            let done = observer.panel.lock().unwrap().done;
            observer.sample(100, done)?;
            ensure!(
                placeholder_clean(&observer.file, REL)
                    && fs::metadata(&observer.file)?.len() == SIZE
            );
            Ok(())
        }));
        if !matches!(&result, Ok(Ok(()))) {
            let _ = observer.publish("abort", &json!({"run_id":observer.id}));
        }
        watcher.detach()?;
        drop(watcher);
        ensure!(
            ids()? == original && !cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?
        );
        cloud::ensure_plain_tree(temp.path())?;
        let errors = mock.errors();
        drop(mock);
        temp.disable_cleanup(false);
        temp.close()?;
        result.unwrap_or_else(|e| std::panic::resume_unwind(e))?;
        ensure!(errors.is_empty(), "{errors:?}");
        let panel = observer.panel.lock().unwrap();
        ensure!(
            panel.sampled == STAGES,
            "received stages {:?}",
            panel.sampled
        );
        ensure!(
            panel.errors.is_empty() && panel.complete && panel.done == SIZE,
            "verified CSAE complete={}, done={}, errors={:?}",
            panel.complete,
            panel.done,
            panel.errors
        );
        Ok(())
    }
}
