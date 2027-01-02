// Run alone under a private NTFS TEMP with --ignored --exact --nocapture.
#[test]
#[ignore = "registers a temporary Cloud Files root; requires CLOUDSYNC_CFAPI_TEST=1"]
fn wps_fod_online_zip_tail_then_copy_progress() -> anyhow::Result<()> {
    require_cloud_files();
    hydration_progress::run(false, true, false)
}

#[test]
#[ignore = "opens a real Windows Shell progress dialog on an isolated synthetic Cloud Files root"]
fn wps_fod_online_zip_shell_copy_progress() -> anyhow::Result<()> {
    require_cloud_files();
    anyhow::ensure!(std::env::var("CLOUDSYNC_CFAPI_SHELL_COPY_TEST").as_deref() == Ok("1"),
        "CLOUDSYNC_CFAPI_TEST=1 and CLOUDSYNC_CFAPI_SHELL_COPY_TEST=1 required");
    hydration_progress::run(true, true, false)
}

#[test]
#[ignore = "opens a real Windows Shell progress dialog on a fully dehydrated synthetic Cloud Files file"]
fn wps_fod_fully_dehydrated_shell_copy_progress() -> anyhow::Result<()> {
    require_cloud_files();
    anyhow::ensure!(std::env::var("CLOUDSYNC_CFAPI_SHELL_COPY_TEST").as_deref() == Ok("1"),
        "CLOUDSYNC_CFAPI_TEST=1 and CLOUDSYNC_CFAPI_SHELL_COPY_TEST=1 required");
    hydration_progress::run(true, false, false)
}


#[test]
#[ignore = "opens an external generated ZIP tail reader to exercise native automatic-download notification"]
fn wps_fod_external_tail_hydration_notification() -> anyhow::Result<()> {
    require_cloud_files();
    anyhow::ensure!(std::env::var("CLOUDSYNC_CFAPI_NATIVE_DOWNLOAD_TEST").as_deref() == Ok("1"),
        "CLOUDSYNC_CFAPI_TEST=1 and CLOUDSYNC_CFAPI_NATIVE_DOWNLOAD_TEST=1 required");
    hydration_progress::run(false, false, true)
}

#[test]
#[ignore = "private consumer launched only by the isolated online ZIP fixture"]
fn wps_fod_online_zip_consumer() -> anyhow::Result<()> {
    hydration_progress::consumer()
}

mod hydration_progress {
    use super::*;
    use anyhow::{ensure, Context, Result};
    use cloudsync::cloud;
    use std::io::{Seek, SeekFrom};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{Foundation::HANDLE, Storage::FileSystem::CopyFileExW};

    #[link(name = "kernel32")]
    extern "system" { fn GetTickCount64() -> u64; }
    const NAME: &str = "CloudSync-range-probe.zip";
    const TAIL: usize = 160 * 1024;

    // Read-only inspection of the exact owned fixture directory; these
    // functions never install, remove or modify a search scope from the test.
    extern "C" {
        fn cs_shell_hydration_index_scope(root: *const u16, included: *mut i32,
            exact: *mut u32, exact_default: *mut i32, owned: *mut i32) -> i32;
        fn cs_shell_hydration_indexed(root: *const u16) -> i32;
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct IndexScope { included: i32, exact: u32, default: i32, owned: i32 }
    fn index_scope(path: &Path) -> Result<IndexScope> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let mut value = IndexScope { included: 0, exact: 0, default: 0, owned: 0 };
        let hr = unsafe { cs_shell_hydration_index_scope(wide.as_ptr(), &mut value.included,
            &mut value.exact, &mut value.default, &mut value.owned) };
        ensure!(hr == 0, "exact read-only Search scope unavailable ({hr:#x})");
        Ok(value)
    }
    fn indexed(path: &Path) -> Result<bool> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let hr = unsafe { cs_shell_hydration_indexed(wide.as_ptr()) };
        ensure!(hr == 0 || hr == 1, "exact indexed owner query failed ({hr:#x})");
        Ok(hr == 0)
    }
    fn log_index_scope(stage: &str, value: IndexScope, outside: IndexScope, indexed: bool) {
        eprintln!("WPS_INDEX_SCOPE stage={stage} included={} exact={} default={} owned={} indexed={} outside_included={} outside_exact={} outside_default={} outside_owned={}",
            value.included, value.exact, value.default, value.owned, u8::from(indexed),
            outside.included, outside.exact, outside.default, outside.owned);
    }

    // Single stored member, CRC-32, local header, central directory and EOCD.
    // Incompressible bytes make a wrong source offset visible even across MiB.
    fn archive(visual: bool) -> Vec<u8> {
        const MEMBER: &[u8] = b"sample.bin";
        // A 32 MiB copy can finish its local SSD phase before the Shell repaints.
        // Visual acceptance uses a genuinely large 512 MiB stored ZIP member.
        let len = if visual { 512 } else { 32 } * 1024 * 1024;
        let mut zip = vec![0u8; 30 + MEMBER.len() + len];
        let payload = &mut zip[30 + MEMBER.len()..];
        blake3::Hasher::new().update(b"CloudSync ZIP fixture v1").finalize_xof().fill(payload);
        let table: [u32; 256] = std::array::from_fn(|i| {
            (0..8).fold(i as u32, |n, _| (n >> 1) ^ if n & 1 == 1 { 0xedb88320 } else { 0 })
        });
        let crc = !payload.iter().fold(u32::MAX, |n, b| (n >> 8) ^ table[(n as u8 ^ b) as usize]);
        zip[..4].copy_from_slice(b"PK\x03\x04");
        zip[4] = 20;
        zip[12] = 33; // DOS 1980-01-01
        zip[14..18].copy_from_slice(&crc.to_le_bytes());
        zip[18..22].copy_from_slice(&(len as u32).to_le_bytes());
        zip[22..26].copy_from_slice(&(len as u32).to_le_bytes());
        zip[26] = MEMBER.len() as u8;
        zip[30..30 + MEMBER.len()].copy_from_slice(MEMBER);
        let directory = zip.len() as u32;
        zip.extend_from_slice(b"PK\x01\x02\x14\x00");
        zip.extend_from_within(4..30);
        zip.extend_from_slice(&[0; 14]);
        zip.extend_from_slice(MEMBER);
        let size = zip.len() as u32 - directory;
        zip.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
        zip.extend_from_slice(&size.to_le_bytes());
        zip.extend_from_slice(&directory.to_le_bytes());
        zip.extend_from_slice(&[0; 2]);
        zip
    }

    fn equal_file(path: &Path, expected: &[u8]) -> Result<bool> {
        let mut file = fs::File::open(path)?;
        if file.metadata()?.len() != expected.len() as u64 { return Ok(false); }
        let mut buffer = vec![0u8; 1024 * 1024];
        for chunk in expected.chunks(buffer.len()) {
            file.read_exact(&mut buffer[..chunk.len()])?;
            if buffer[..chunk.len()] != *chunk { return Ok(false); }
        }
        Ok(file.read(&mut buffer[..1])? == 0)
    }

    struct CopyLog {
        start: Instant,
        samples: Mutex<Vec<(u128, i64, i64)>>,
    }

    unsafe extern "system" fn progress(
        total: i64, done: i64, _: i64, _: i64, _: u32, _: u32,
        _: HANDLE, _: HANDLE, context: *const std::ffi::c_void,
    ) -> u32 {
        // CopyFileExW is synchronous and the caller retains this log throughout.
        let log = unsafe { &*context.cast::<CopyLog>() };
        let Ok(mut samples) = log.samples.lock() else { return 1 };
        if samples.len() >= 65536 { return 1; } // PROGRESS_CANCEL
        samples.push((log.start.elapsed().as_micros(), done, total));
        0 // PROGRESS_CONTINUE
    }

    fn copy(source: &Path, destination: &Path, bytes: &[u8]) -> Result<()> {
        let wide = |p: &Path| p.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
        let (from, to) = (wide(source), wide(destination));
        let log = CopyLog { start: Instant::now(), samples: Mutex::new(Vec::new()) };
        const COPY_FILE_FAIL_IF_EXISTS: u32 = 1;
        const COPY_FILE_NO_OFFLOAD: u32 = 0x40000;
        let ok = unsafe {
            CopyFileExW(from.as_ptr(), to.as_ptr(), Some(progress), std::ptr::from_ref(&log).cast(),
                        std::ptr::null_mut(), COPY_FILE_FAIL_IF_EXISTS | COPY_FILE_NO_OFFLOAD)
        };
        let error = (ok == 0).then(std::io::Error::last_os_error);
        let samples = log.samples.into_inner().map_err(|_| anyhow::anyhow!("copy log poisoned"))?;
        eprintln!("WPS_COPY_CALLBACKS elapsed_us,completed_bytes,total_bytes {samples:?}");
        if let Some(error) = error { return Err(error).context("CopyFileExW from online ZIP"); }
        ensure!(equal_file(destination, bytes)?, "copied ZIP differs from synthetic archive");
        let size = bytes.len() as i64;
        let mut previous = 0;
        let mut intermediate = 0;
        let mut first = None;
        for (_, done, total) in samples {
            ensure!(total == size && (previous..=size).contains(&done), "invalid copy progress {done}/{total}");
            if done > previous && done < size {
                first.get_or_insert(done);
                intermediate += 1;
            }
            previous = done;
        }
        ensure!(first.is_some_and(|n| n <= size / 2) && intermediate >= 2 && previous == size,
                "copy progress first={first:?} intermediate={intermediate} last={previous} size={size}");
        Ok(())
    }

    mod shell_copy {
        include!("wps_shell_copy_probe.rs");
    }

    const CHILD: &str = "CLOUDSYNC_CFAPI_ZIP_CONSUMER";
    const PREFIX: &str = "cloudsync-owned-fod-status-";

    // file_id only requests FILE_READ_ATTRIBUTES + GetFileInformationByHandle.
    // No Cloud Files initialization or change of compatibility mode in the child.
    fn identities(base: &Path) -> Result<Vec<String>> {
        let root = base.join("workspace");
        let team = root.join("Team");
        let paths = [base.to_owned(), base.join("state"), base.join("copy-destination"),
                     root, team.clone(), team.join(NAME)];
        paths.iter().map(|p| {
            ensure!(p.canonicalize()? == *p, "unexpected ZIP fixture redirection");
            cloud::file_id(p)
        }).collect()
    }

    pub(super) fn consumer() -> Result<()> {
        require_cloud_files();
        ensure!(std::env::var(CHILD).as_deref() == Ok("1"), "fixture child only");
        // Parent passes a single private TEMP leaf and object identities over
        // stdin. No caller-provided source or destination path is accepted.
        let (leaf, expected, shell, tail_only): (String, Vec<String>, bool, bool) =
            serde_json::from_reader(std::io::stdin().lock().take(2048))?;
        let suffix = leaf.strip_prefix(PREFIX).context("unexpected fixture")?;
        ensure!(!suffix.is_empty() && suffix.bytes().all(|c| c.is_ascii_alphanumeric()));
        ensure!(!shell || std::env::var("CLOUDSYNC_CFAPI_SHELL_COPY_TEST").as_deref() == Ok("1"));
        ensure!(!tail_only || (!shell && std::env::var("CLOUDSYNC_CFAPI_NATIVE_DOWNLOAD_TEST").as_deref() == Ok("1")));
        let base = std::env::temp_dir().canonicalize()?.join(leaf);
        let source = base.join("workspace").join("Team").join(NAME);
        let outside = base.join("copy-destination");
        let destination = outside.join(NAME);
        let bytes = archive(shell);
        ensure!(identities(&base)? == expected && fs::read_dir(&outside)?.next().is_none());
        ensure!(fs::metadata(&source)?.len() == bytes.len() as u64);
        eprintln!("WPS_COPY_CONSUMER external=true shell={shell} pid={}", std::process::id());
        if tail_only {
            let mut tail = vec![0; TAIL];
            eprintln!("WPS_EXTERNAL_TAIL_BEGIN tick={} pid={} length={TAIL}", unsafe { GetTickCount64() }, std::process::id());
            let mut stream = fs::File::open(&source)?;
            let at = stream.seek(SeekFrom::End(-(TAIL as i64)))?;
            ensure!(at == (bytes.len() - TAIL) as u64);
            stream.read_exact(&mut tail)?;
            drop(stream);
            ensure!(tail == bytes[bytes.len() - TAIL..], "external ZIP tail bytes differ");
            ensure!(identities(&base)? == expected && fs::read_dir(&outside)?.next().is_none());
            eprintln!("WPS_EXTERNAL_TAIL_END tick={} start={at} length={TAIL}", unsafe { GetTickCount64() });
        } else {
            if shell { shell_copy::copy(&source, &destination, &bytes)?; }
            else { copy(&source, &destination, &bytes)?; }
            ensure!(identities(&base)? == expected && destination.canonicalize()? == destination);
        }
        Ok(())
    }

    fn external_copy(temp: &Path, shell: bool, tail_only: bool, started: Instant) -> Result<()> {
        use std::process::{Command, Stdio};
        let base = temp.canonicalize()?;
        ensure!(base.parent() == Some(std::env::temp_dir().canonicalize()?.as_path()));
        let leaf = base.file_name().and_then(|s|s.to_str()).context("invalid fixture name")?;
        let expected = identities(&base)?;
        let request = serde_json::to_vec(&(leaf, &expected, shell, tail_only))?;
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--exact", "windows_cloud::wps_fod_online_zip_consumer",
                   "--ignored", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env_remove("CLOUDSYNC_EVENT_PIPE")
            .stdin(Stdio::piped()).spawn()?;
        let result = (|| -> Result<()> {
            child.stdin.take().context("missing consumer stdin")?.write_all(&request)?;
            loop {
                if let Some(status) = child.try_wait()? {
                    ensure!(status.success(), "external ZIP consumer {status}");
                    return Ok(());
                }
                let budget = if shell { 240 } else { 48 };
                ensure!(started.elapsed() < Duration::from_secs(budget), "consumer exceeded fixture safety budget");
                thread::sleep(Duration::from_millis(25));
            }
        })();
        if result.is_err() {
            // Reap only this spawned process before the outer checked detach.
            let _ = child.kill();
            let _ = child.wait();
        }
        result?;
        ensure!(identities(&base)? == expected);
        Ok(())
    }

    pub(super) fn run(shell: bool, tail_first: bool, tail_only: bool) -> Result<()> {
        ensure!(!tail_only || (!shell && !tail_first));
        let bytes = archive(shell);
        let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp)?;
        let (root, state) = upload_root(&temp);
        let outside = temp.path().join("copy-destination");
        fs::create_dir(&outside)?;
        let outside = outside.canonicalize()?;
        ensure!(outside.parent() == root.parent() && !outside.starts_with(&root));
        let ids = || -> Result<_> {
            Ok((cloud::file_id(temp.path())?, cloud::file_id(&root)?,
                cloud::file_id(&state)?, cloud::file_id(&outside)?))
        };
        let original = ids()?;
        cloud::ensure_plain_tree(temp.path())?;
        ensure!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        ensure!(!cloud::owned_root(&outside)? && !cloud::explorer_registered(&outside)?);
        let index_before = if shell {
            let value = index_scope(&root)?;
            let outside_value = index_scope(&outside)?;
            let registered = indexed(&root)?;
            log_index_scope("before", value, outside_value, registered);
            ensure!(value == (IndexScope { included: 0, exact: 0, default: 0, owned: 0 }) && !registered,
                "strict visual fixture requires an initially excluded, unowned exact Search scope; never override a pre-existing rule");
            Some((value, outside_value))
        } else { None };
        let mock = MockWps::start();
        let id = mock.add_file(0, NAME, &bytes);
        // Real listings return a stored hash. Re-hashing a 32 MiB object
        // before and after every range in a debug mock can outlive the
        // entire fixture lease, including the checked detach.
        let hash = sha1_hex(&bytes);
        let mut data = lock(&mock.state);
        let node = data.nodes.get_mut(&id).unwrap();
        node.fixed_metadata_sha1 = Some((node.fver,hash));
        drop(data);
        eprintln!("WPS_COPY_FIXTURE root={} size={} tail_first={tail_first}",root.display(),bytes.len());
        let started = Instant::now();
        let mut sync = if shell {
            // Existing debug-only loopback visual session has a longer, fixed
            // lease; never extend or refresh a real provider session.
            WpsSync::open_owned_visual_transfer_fixture(&temp,&fixture_family,&mock.fixture_listener)?
        } else {
            WpsSync::open_owned_drive_fixture(&temp,&fixture_family,&mock.fixture_listener,true,"copy")?
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            sync.sync(true)?;
            let source = root.join("Team").join(NAME);
            ensure!(cloud::owned_root(&root)? && cloud::is_placeholder(&source));
            ensure!(cloud::placeholder_on_disk_bytes(&source)? == Some(0) && content_requests(&mock).is_empty(),
                    "fixture was hydrated before the seek");
            if let Some((_before, outside_before)) = index_before {
                let value = index_scope(&root)?;
                let outside_value = index_scope(&outside)?;
                let registered = indexed(&root)?;
                log_index_scope("registered", value, outside_value, registered);
                ensure!(value == (IndexScope { included: 1, exact: 1, default: 1, owned: 1 })
                    && registered && outside_value == outside_before,
                    "actual registration did not create and verify exactly one owned include rule");
                // Bounded no-consumer observation; don't infer indefinite
                // background-crawl behavior from this local sanity check.
                let idle = Instant::now();
                let budget = if tail_first { 3 } else { 10 };
                while idle.elapsed() < Duration::from_secs(budget) {
                    thread::sleep(Duration::from_millis(250));
                    ensure!(cloud::placeholder_on_disk_bytes(&source)? == Some(0)
                        && content_requests(&mock).is_empty(), "unexpected background hydration before copy");
                }
                eprintln!("WPS_INDEX_IDLE_COLD resident=0 requests=0 elapsed_ms={}", idle.elapsed().as_millis());
            }
            let fetched = if tail_first {
                mock.set_blob_response_delay(8);
                let mut tail = vec![0; TAIL];
                let mut stream = fs::File::open(&source)?;
                let at = stream.seek(SeekFrom::End(-(TAIL as i64)))?;
                ensure!(at == (bytes.len() - TAIL) as u64);
                stream.read_exact(&mut tail)?;
                drop(stream);
                ensure!(tail == bytes[bytes.len() - TAIL..], "ZIP central directory read differs");
                let fetched = content_requests(&mock).len();
                let resident = cloud::placeholder_on_disk_bytes(&source)?;
                eprintln!("WPS_COPY_TAIL start={at} length={TAIL} requests={fetched} resident={resident:?}");
                ensure!(fetched > 0 && resident.is_some_and(|n|n < bytes.len() as u64),
                        "tail seek did not leave an online range for the copy");
                fetched
            } else {
                ensure!(cloud::placeholder_on_disk_bytes(&source)? == Some(0) && content_requests(&mock).is_empty(),
                        "fully dehydrated copy must start without a cached range");
                eprintln!("WPS_COPY_FULLY_DEHYDRATED resident=0 requests=0");
                0
            };
            // Artificially pace loopback ranges to make intermediate Shell
            // percentages observable before the file's hydration completes.
            if shell { mock.set_blob_response_delay(180); }
            if tail_only {
                // Leave the source cold for the *external* ZIP reader. A brief
                // initial wait lets Windows show the native notification, then
                // pace the bounded tail body so an intermediate bar is observable.
                mock.set_blob_response_delay(1600);
                mock.set_blob_body_pace(300);
            }
            ensure!(ids()? == original && cloud::owned_root(&root)? && cloud::is_placeholder(&source));
            if tail_only {
                external_copy(temp.path(), false, true, started)?;
                let resident = cloud::placeholder_on_disk_bytes(&source)?;
                ensure!(resident.is_some_and(|n| n > 0 && n < bytes.len() as u64)
                        && fs::read_dir(&outside)?.next().is_none(),
                        "external ZIP tail did not preserve the remaining cold range");
                eprintln!("WPS_EXTERNAL_TAIL_RESIDENT bytes={resident:?}");
            } else if !shell && std::env::var("CLOUDSYNC_CFAPI_COPY_IN_PROCESS").as_deref() == Ok("1") {
                eprintln!("WPS_COPY_CONSUMER external=false shell=false pid={}", std::process::id());
                copy(&source, &outside.join(NAME), &bytes)?;
            } else {
                external_copy(temp.path(), shell, false, started)?;
                ensure!(equal_file(&outside.join(NAME), &bytes)?, "consumer output differs from parent ZIP");
            }
            let requests = content_requests(&mock);
            ensure!(requests.len() > fetched && requests.iter().all(|r|
                r.file_id == id && r.status == 206 && r.cookie.is_none() && r.range.is_some()),
                "copy must fetch authenticated-object ranges without forwarding credentials");
            ensure!(mock.commits().is_empty(), "hydration issued an upload");
            Ok(())
        }));
        mock.set_blob_response_delay(0);
        mock.set_blob_body_pace(0);
        // Retain the private fixture on any detach or ownership failure.
        sync.detach()?;
        drop(sync);
        ensure!(ids()? == original && !cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        if let Some((before, outside_before)) = index_before {
            let value = index_scope(&root)?;
            let outside_value = index_scope(&outside)?;
            let registered = indexed(&root)?;
            log_index_scope("restored", value, outside_value, registered);
            ensure!(value == before && outside_value == outside_before && !registered,
                "detach did not restore original exact Search scope; retain fixture for investigation");
        }
        cloud::ensure_plain_tree(temp.path())?;
        let errors = mock.errors();
        drop(mock);
        temp.disable_cleanup(false);
        temp.close()?;
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        ensure!(errors.is_empty(), "{errors:?}");
        Ok(())
    }
}
