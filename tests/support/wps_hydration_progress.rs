// Run alone under a private NTFS TEMP with --ignored --exact --nocapture.
#[test]
#[ignore = "registers a temporary Cloud Files root; requires CLOUDSYNC_CFAPI_TEST=1"]
fn wps_fod_online_zip_tail_then_copy_progress() -> anyhow::Result<()> {
    anyhow::ensure!(live(), "CLOUDSYNC_CFAPI_TEST=1 required");
    hydration_progress::run(false)
}

#[test]
#[ignore = "opens a real Windows Shell progress dialog on an isolated synthetic Cloud Files root"]
fn wps_fod_online_zip_shell_copy_progress() -> anyhow::Result<()> {
    anyhow::ensure!(live() && std::env::var("CLOUDSYNC_CFAPI_SHELL_COPY_TEST").as_deref() == Ok("1"),
        "CLOUDSYNC_CFAPI_TEST=1 and CLOUDSYNC_CFAPI_SHELL_COPY_TEST=1 required");
    hydration_progress::run(true)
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

    const NAME: &str = "CloudSync-range-probe.zip";
    const TAIL: usize = 160 * 1024;

    // Single stored member, CRC-32, local header, central directory and EOCD.
    // Incompressible bytes make a wrong source offset visible even across MiB.
    fn archive() -> Vec<u8> {
        const MEMBER: &[u8] = b"sample.bin";
        const LEN: usize = 32 * 1024 * 1024;
        let mut zip = vec![0u8; 30 + MEMBER.len() + LEN];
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
        zip[18..22].copy_from_slice(&(LEN as u32).to_le_bytes());
        zip[22..26].copy_from_slice(&(LEN as u32).to_le_bytes());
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
        ensure!(fs::read(destination)? == bytes, "copied ZIP differs from synthetic archive");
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
        ensure!(live() && std::env::var(CHILD).as_deref() == Ok("1"), "fixture child only");
        // Parent passes a single private TEMP leaf and object identities over
        // stdin. No caller-provided source or destination path is accepted.
        let (leaf, expected, shell): (String, Vec<String>, bool) =
            serde_json::from_reader(std::io::stdin().lock().take(2048))?;
        let suffix = leaf.strip_prefix(PREFIX).context("unexpected fixture")?;
        ensure!(!suffix.is_empty() && suffix.bytes().all(|c| c.is_ascii_alphanumeric()));
        ensure!(!shell || std::env::var("CLOUDSYNC_CFAPI_SHELL_COPY_TEST").as_deref() == Ok("1"));
        let base = std::env::temp_dir().canonicalize()?.join(leaf);
        let source = base.join("workspace").join("Team").join(NAME);
        let outside = base.join("copy-destination");
        let destination = outside.join(NAME);
        let bytes = archive();
        ensure!(identities(&base)? == expected && fs::read_dir(&outside)?.next().is_none());
        ensure!(fs::metadata(&source)?.len() == bytes.len() as u64);
        eprintln!("WPS_COPY_CONSUMER external=true shell={shell} pid={}", std::process::id());
        if shell { shell_copy::copy(&source, &destination, &bytes)?; }
        else { copy(&source, &destination, &bytes)?; }
        ensure!(identities(&base)? == expected && destination.canonicalize()? == destination);
        Ok(())
    }

    fn external_copy(temp: &Path, shell: bool, started: Instant) -> Result<()> {
        use std::process::{Command, Stdio};
        let base = temp.canonicalize()?;
        ensure!(base.parent() == Some(std::env::temp_dir().canonicalize()?.as_path()));
        let leaf = base.file_name().and_then(|s|s.to_str()).context("invalid fixture name")?;
        let expected = identities(&base)?;
        let request = serde_json::to_vec(&(leaf, &expected, shell))?;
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
                ensure!(started.elapsed() < Duration::from_secs(48), "consumer exceeded fixture safety budget");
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

    pub(super) fn run(shell: bool) -> Result<()> {
        let bytes = archive();
        let mut temp = retained_cloud_status_temp();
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
        let mock = MockWps::start();
        let id = mock.add_file(0, NAME, &bytes);
        // Real listings return a stored hash. Re-hashing a 32 MiB object
        // before and after every range in a debug mock can outlive the
        // entire 60 s fixture lease, including the checked detach.
        let hash = sha1_hex(&bytes);
        let mut data = lock(&mock.state);
        let node = data.nodes.get_mut(&id).unwrap();
        node.fixed_metadata_sha1 = Some((node.fver,hash));
        drop(data);
        eprintln!("WPS_COPY_FIXTURE root={} size={}",root.display(),bytes.len());
        let started = Instant::now();
        let mut sync = WpsSync::open_owned_drive_fixture(&temp,&mock.fixture_listener,true,"copy")?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            sync.sync(true)?;
            let source = root.join("Team").join(NAME);
            ensure!(cloud::owned_root(&root)? && cloud::is_placeholder(&source));
            ensure!(cloud::placeholder_on_disk_bytes(&source)? == Some(0) && mock.blob_requests().is_empty(),
                    "fixture was hydrated before the seek");
            mock.set_blob_response_delay(8);
            let mut tail = vec![0; TAIL];
            let mut stream = fs::File::open(&source)?;
            let at = stream.seek(SeekFrom::End(-(TAIL as i64)))?;
            ensure!(at == (bytes.len() - TAIL) as u64);
            stream.read_exact(&mut tail)?;
            drop(stream);
            ensure!(tail == bytes[bytes.len() - TAIL..], "ZIP central directory read differs");
            let fetched = mock.blob_requests().len();
            let resident = cloud::placeholder_on_disk_bytes(&source)?;
            eprintln!("WPS_COPY_TAIL start={at} length={TAIL} requests={fetched} resident={resident:?}");
            ensure!(fetched > 0 && resident.is_some_and(|n|n < bytes.len() as u64),
                    "tail seek did not leave an online range for the copy");
            if shell { mock.set_blob_response_delay(120); }
            ensure!(ids()? == original && cloud::owned_root(&root)? && cloud::is_placeholder(&source));
            if !shell && std::env::var("CLOUDSYNC_CFAPI_COPY_IN_PROCESS").as_deref() == Ok("1") {
                eprintln!("WPS_COPY_CONSUMER external=false shell=false pid={}", std::process::id());
                copy(&source, &outside.join(NAME), &bytes)?;
            } else {
                external_copy(temp.path(), shell, started)?;
                ensure!(fs::read(outside.join(NAME))? == bytes, "consumer output differs from parent ZIP");
            }
            let requests = mock.blob_requests();
            ensure!(requests.len() > fetched && requests.iter().all(|r|
                r.file_id == id && r.status == 206 && r.cookie.is_none() && r.range.is_some()),
                "copy must fetch authenticated-object ranges without forwarding credentials");
            ensure!(mock.commits().is_empty(), "hydration issued an upload");
            Ok(())
        }));
        mock.set_blob_response_delay(0);
        // Retain the private fixture on any detach or ownership failure.
        sync.detach()?;
        drop(sync);
        ensure!(ids()? == original && !cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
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
