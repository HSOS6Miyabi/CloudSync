//! Exact prior pinned official reader helper, used only against the new writer group.
use super::*;
use protocol_digest::{Digest as _, Sha256};
use std::process::{Command, Output};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

const PINNED_RCLONE_SHA: &str = "a85e45ea173c71fba29698c784a2af6173a3baafc522e67b409c3de6c4ad80c7";
const PINNED_RCLONE_BYTES: u64 = 84426752;
const LEAF: &str = "item.bin";

fn sha(bytes: &[u8]) -> String {
    ::hex::encode(Sha256::digest(bytes))
}
fn limits() -> chunk::Limits {
    chunk::Limits {
        max_object_bytes: 1024 * 1024,
        max_part_bytes: 65536,
        max_parts: 16,
        max_name_bytes: 255,
    }
}
fn view_pin(group: &Group, root: &Path) -> Result<BTreeMap<String, (String, u64, String)>> {
    group.verify(root, limits())?;
    let mut pins = BTreeMap::new();
    for (name, member) in &group.files {
        let mut bytes = Vec::new();
        member
            .reader()?
            .take(member.size + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 == member.size, "member extent changed");
        pins.insert(name.clone(), (member.id.clone(), member.size, sha(&bytes)));
    }
    Ok(pins)
}
pub(crate) struct Tool {
    path: PathBuf,
    file: File,
    id: String,
}
impl Tool {
    pub(crate) fn open() -> Result<Self> {
        ensure!(
            std::env::var("CS_OWN_RCLONE_WRITER_ORACLE").ok().as_deref()
                == Some("EXACT_NEW_WRITER_LOCAL_ONLY"),
            "explicit fixture gate"
        );
        let path = PathBuf::from(
            std::env::var_os("CS_OWN_RCLONE_WRITER_EXE").context("pinned tool path missing")?,
        )
        .canonicalize()?;
        security::ordinary(&path, false)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        let id = security::locked_id(&file)?;
        let t = Self { path, file, id };
        t.verify()?;
        Ok(t)
    }
    fn verify(&self) -> Result<()> {
        ensure!(
            security::locked_id(&self.file)? == self.id
                && self.file.metadata()?.len() == PINNED_RCLONE_BYTES,
            "tool identity/extent changed"
        );
        security::locked_path_matches(&self.file, &self.path)?;
        let mut f = self.file.try_clone()?;
        f.seek(SeekFrom::Start(0))?;
        let mut h = Sha256::new();
        let n = std::io::copy(&mut f, &mut DigestWriter(&mut h))?;
        ensure!(
            n == PINNED_RCLONE_BYTES && ::hex::encode(h.finalize()) == PINNED_RCLONE_SHA,
            "tool bytes differ"
        );
        Ok(())
    }
    fn run(
        &self,
        runtime: &Path,
        config: &ConfigLease,
        command: &str,
        target: &str,
    ) -> Result<Output> {
        self.verify()?;
        config.verify()?;
        ensure!(runtime == config.runtime.root, "fixture runtime changed");
        // No caller config/environment, only this exact generated Local root.
        ensure!(
            matches!(
                (command, target),
                ("lsjson", "wire:") | ("cat", "wire:item.bin")
            ),
            "unexpected oracle command"
        );
        let mut c = Command::new(&self.path);
        c.current_dir(runtime).env_clear();
        for name in ["SystemRoot", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "OS"] {
            if let Some(v) = std::env::var_os(name) {
                c.env(name, v);
            }
        }
        for name in [
            "TEMP",
            "TMP",
            "HOME",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
        ] {
            c.env(name, runtime);
        }
        let mut child = c
            .args([command, target, "--config"])
            .arg(&config.path)
            .arg("--cache-dir")
            .arg(runtime.join("cache"))
            .args([
                "--retries",
                "1",
                "--low-level-retries",
                "1",
                "--contimeout",
                "2s",
                "--timeout",
                "15s",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().context("fixture stdout unavailable")?;
        let stderr = child.stderr.take().context("fixture stderr unavailable")?;
        let out = std::thread::spawn(move || bounded_drain(stdout, 1024 * 1024));
        let err = std::thread::spawn(move || bounded_drain(stderr, 64 * 1024));
        let status = child.wait()?;
        let (stdout, over_out) = out
            .join()
            .map_err(|_| anyhow::anyhow!("fixture stdout worker"))??;
        let (stderr, over_err) = err
            .join()
            .map_err(|_| anyhow::anyhow!("fixture stderr worker"))??;
        self.verify()?;
        config.verify()?;
        ensure!(!over_out && !over_err, "fixture stream bound");
        let result = Output {
            status,
            stdout,
            stderr,
        };
        Ok(result)
    }
}
fn bounded_drain(mut reader: impl Read, limit: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut bytes = Vec::new();
    let mut overflow = false;
    let mut buf = [0u8; 16384];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let keep = n.min(limit - bytes.len());
        bytes.extend_from_slice(&buf[..keep]);
        overflow |= keep < n;
    }
    Ok((bytes, overflow))
}
struct DigestWriter<'a>(&'a mut Sha256);
impl Write for DigestWriter<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn ordinary_config_path(path: &Path) -> Result<String> {
    let raw = path.to_str().context("fixture path unicode")?;
    let path = raw
        .strip_prefix(r"\\?\")
        .context("fixture canonical DOS path")?;
    ensure!(
        path.as_bytes().get(1) == Some(&b':') && !path.contains(['\r', '\n']),
        "fixture config path"
    );
    Ok(path.replace('\\', "/"))
}
struct ConfigLease {
    runtime: RootLease,
    path: PathBuf,
    held: File,
    id: String,
    expected: Vec<u8>,
}
impl ConfigLease {
    fn verify(&self) -> Result<()> {
        self.runtime.verify()?;
        security::private_file_locked(&self.held)?;
        ensure!(
            security::locked_id(&self.held)? == self.id,
            "fixture config identity changed"
        );
        security::locked_path_matches(&self.held, &self.path)?;
        let mut read = self.held.try_clone()?;
        read.seek(SeekFrom::Start(0))?;
        let mut actual = Vec::new();
        read.take(self.expected.len() as u64 + 1)
            .read_to_end(&mut actual)?;
        ensure!(
            actual == self.expected,
            "fixture exact Local-only config changed"
        );
        Ok(())
    }
}
fn prepare_config(runtime: &Path, backend: &Path) -> Result<ConfigLease> {
    prepare_config_profile(runtime, backend, false)
}
fn prepare_config_profile(runtime: &Path, backend: &Path, large: bool) -> Result<ConfigLease> {
    let runtime = RootLease::open(runtime)?;
    let path = runtime.root.join("rclone.conf");
    let mut f = security::open_move_locked(&path, true)?;
    security::private_file_locked(&f)?;
    let expected=format!("[base]\ntype = local\n\n[wire]\ntype = chunker\nremote = base:{}\nchunk_size = {}\nname_format = *.rclone_chunk.###\nstart_from = 1\nmeta_format = simplejson\nhash_type = md5\ntransactions = norename\n",ordinary_config_path(backend)?,if large{"4M"}else{"64k"}).into_bytes();
    f.write_all(&expected)?;
    f.sync_all()?;
    let id = security::locked_id(&f)?;
    security::locked_path_matches(&f, &path)?;
    // The child needs read access. Close only the owned writer then reopen
    // a deny-write/delete read-sharing handle with the exact prior identity.
    drop(f);
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    let config = ConfigLease {
        runtime,
        path,
        held,
        id,
        expected,
    };
    config.verify()?;
    Ok(config)
}
fn listing(tool: &Tool, runtime: &Path, config: &ConfigLease) -> Result<Vec<serde_json::Value>> {
    let o = tool.run(runtime, config, "lsjson", "wire:")?;
    ensure!(
        o.status.success() && o.stderr.is_empty(),
        "standard rclone logical list failed"
    );
    Ok(serde_json::from_slice(&o.stdout)?)
}
fn assert_standard_exact(
    tool: &Tool,
    runtime: &Path,
    config: &ConfigLease,
    bytes: &[u8],
) -> Result<()> {
    let list = listing(tool, runtime, config)?;
    ensure!(
        list.len() == 1
            && list[0]["Name"] == LEAF
            && list[0]["Size"] == bytes.len() as u64
            && list[0]["IsDir"] == false,
        "standard logical listing differs"
    );
    let o = tool.run(runtime, config, "cat", "wire:item.bin")?;
    ensure!(
        o.status.success() && o.stderr.is_empty() && o.stdout == bytes,
        "standard rclone whole read differs"
    );
    Ok(())
}

/// Read the newly emitted standard group only, never run the prior writer
/// oracle. Keep every ordinary member under deny-write/delete read sharing
/// through actual official Local-only lsjson/cat and exact post census.
pub(crate) fn verify_new_writer_group(
    tool: &Tool,
    root: &Path,
    journal: &Path,
    runtime: &Path,
    manifest: &crate::large_file_chunk_manifest_v2::ChunkManifestV2,
    marker_id: &str,
    bytes: &[u8],
) -> Result<()> {
    ensure!(
        root != journal
            && root != runtime
            && journal != runtime
            && root.parent() == journal.parent()
            && root.parent() == runtime.parent(),
        "own fixture roots differ"
    );
    let lease = RootLease::open(root)?;
    let journal_lease = RootLease::open(journal)?;
    let root_id = security::identity(root, true)?;
    let g = &manifest.groups[0];
    ensure!(
        g.original.wire_name == LEAF
            && g.parts.len() == 3
            && g.markers.len() == 1
            && bytes.len() == 131089,
        "exact fresh writer fixture identity"
    );
    let mut attempt = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(journal.join("attempt-v2.json"))?;
    security::private_file_locked(&attempt)?;
    security::locked_path_matches(&attempt, &journal.join("attempt-v2.json"))?;
    let attempt_id = security::locked_id(&attempt)?;
    let mut record = Vec::new();
    (&mut attempt).take(65537).read_to_end(&mut record)?;
    ensure!(record.len() <= 65536, "bounded writer attempt");
    let r: serde_json::Value = serde_json::from_slice(&record)?;
    ensure!(
        r["marker_id"] == marker_id && r["attempt"] == 1,
        "writer attempt identity"
    );
    let mut group = Group::default();
    let mut want = BTreeMap::new();
    let ids = r["part_ids"]
        .as_array()
        .context("writer part IDs missing")?;
    ensure!(ids.len() == g.parts.len(), "writer part IDs extent");
    for (i, p) in g.parts.iter().enumerate() {
        let id = ids[i][0].as_str().context("writer part identity missing")?;
        ensure!(ids[i][1] == p.id, "writer part digest binding");
        want.insert(p.path.clone(), (id.to_owned(), p.bytes, p.id.clone()));
    }
    let marker = &g.markers[0];
    want.insert(
        marker.path.clone(),
        (marker_id.to_owned(), marker.bytes, marker.id.clone()),
    );
    for (name, (id, n, digest)) in &want {
        let path = root.join(name);
        let f = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        group.add(name, &path, f, *n, true)?;
        let h = &group.files[name];
        ensure!(
            &h.id == id,
            "external reader physical member differs from writer"
        );
        let mut raw = Vec::new();
        h.reader()?.take(*n + 1).read_to_end(&mut raw)?;
        ensure!(
            raw.len() as u64 == *n && blake3::hash(&raw).to_hex().as_str() == digest,
            "external reader member digest differs"
        );
    }
    lease.verify()?;
    journal_lease.verify()?;
    let before = view_pin(&group, root)?;
    let config = prepare_config(runtime, root)?;
    assert_standard_exact(tool, runtime, &config, bytes)?;
    ensure!(
        view_pin(&group, root)? == before,
        "official reader changed physical writer members"
    );
    ensure!(
        security::identity(root, true)? == root_id && security::locked_id(&attempt)? == attempt_id,
        "official reader root/attempt identity changed"
    );
    security::locked_path_matches(&attempt, &journal.join("attempt-v2.json"))?;
    attempt.seek(SeekFrom::Start(0))?;
    let mut after = Vec::new();
    (&mut attempt).take(65537).read_to_end(&mut after)?;
    ensure!(after == record, "official reader changed writer attempt");
    lease.verify()?;
    journal_lease.verify()?;
    tool.verify()?;
    println!(
        "RCLONE_NEW_WRITER_ORACLE {}",
        serde_json::json!({"backend":root,"root_id":root_id,"journal":journal,"attempt_id":attempt_id,"tool_sha256":PINNED_RCLONE_SHA,"tool_bytes":PINNED_RCLONE_BYTES,"wire_bytes":bytes.len(),"wire_sha256":sha(bytes),"marker_id":marker_id,"members":before,"standard_list_and_cat_exact":true,"production_route":false,"catalog_attached":false,"raw_namespace_atomic":false})
    );
    Ok(())
}

/// Large synthetic stdout is hashed as it arrives; never collect wire bytes.
fn large_cat(
    tool: &Tool,
    runtime: &Path,
    config: &ConfigLease,
    expected_bytes: u64,
    expected_digest: &str,
) -> Result<(u64, u64)> {
    tool.verify()?;
    config.verify()?;
    ensure!(
        runtime == config.runtime.root,
        "large fixture runtime changed"
    );
    let mut c = Command::new(&tool.path);
    c.current_dir(runtime).env_clear();
    for name in ["SystemRoot", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "OS"] {
        if let Some(v) = std::env::var_os(name) {
            c.env(name, v);
        }
    }
    for name in [
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
    ] {
        c.env(name, runtime);
    }
    let mut child = c
        .args(["cat", "wire:item.bin", "--config"])
        .arg(&config.path)
        .arg("--cache-dir")
        .arg(runtime.join("cache"))
        .args([
            "--retries",
            "1",
            "--low-level-retries",
            "1",
            "--contimeout",
            "2s",
            "--timeout",
            "15s",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().context("large stdout missing")?;
    let stderr = child.stderr.take().context("large stderr missing")?;
    let out = std::thread::spawn(move || -> std::io::Result<_> {
        let mut r = stdout;
        let mut h = blake3::Hasher::new();
        let mut b = [0u8; 65536];
        let mut n = 0u64;
        let mut calls = 0u64;
        loop {
            let k = r.read(&mut b)?;
            calls += 1;
            if k == 0 {
                break;
            }
            n = n
                .checked_add(k as u64)
                .ok_or_else(|| std::io::Error::other("large extent overflow"))?;
            if n <= expected_bytes {
                h.update(&b[..k]);
            }
        }
        Ok((n, calls, h.finalize().to_hex().to_string()))
    });
    let err = std::thread::spawn(move || bounded_drain(stderr, 65536));
    let status = child.wait()?;
    let (n, calls, digest) = out
        .join()
        .map_err(|_| anyhow::anyhow!("large stdout worker"))??;
    let (err, overflow) = err
        .join()
        .map_err(|_| anyhow::anyhow!("large stderr worker"))??;
    tool.verify()?;
    config.verify()?;
    ensure!(
        status.success()
            && !overflow
            && err.is_empty()
            && n == expected_bytes
            && digest == expected_digest,
        "large official content differs"
    );
    Ok((n, calls))
}
fn stream_member(h: &HeldFile, expected: &str) -> Result<(u64, u64)> {
    let mut r = h.reader()?;
    let mut b = [0u8; 65536];
    let mut digest = blake3::Hasher::new();
    let mut total = 0u64;
    let mut calls = 0u64;
    loop {
        let n = r.read(&mut b)?;
        calls += 1;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .context("large member count overflow")?;
        ensure!(total <= h.size, "large member excess");
        digest.update(&b[..n]);
    }
    ensure!(
        total == h.size && digest.finalize().to_hex().as_str() == expected,
        "large member digest"
    );
    Ok((total, calls))
}
pub(crate) fn verify_large_new_writer_group(
    tool: &Tool,
    root: &Path,
    journal: &Path,
    runtime: &Path,
    manifest: &crate::large_file_chunk_manifest_v2::ChunkManifestV2,
    marker_id: &str,
) -> Result<serde_json::Value> {
    ensure!(
        root != journal
            && root != runtime
            && journal != runtime
            && root.parent() == journal.parent()
            && root.parent() == runtime.parent(),
        "large own roots"
    );
    let lease = RootLease::open(root)?;
    let journal_lease = RootLease::open(journal)?;
    let root_id = security::identity(root, true)?;
    let g = &manifest.groups[0];
    ensure!(
        g.original.wire_name == LEAF
            && g.original.size == 128 * 1024 * 1024 + 17
            && g.parts.len() == 33
            && g.markers.len() == 1,
        "large exact fixture"
    );
    let path = journal.join("attempt-v2.json");
    let mut f = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    security::private_file_locked(&f)?;
    security::locked_path_matches(&f, &path)?;
    let attempt_id = security::locked_id(&f)?;
    let mut raw = Vec::new();
    (&mut f).take(65537).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 65536, "large attempt bound");
    let r: serde_json::Value = serde_json::from_slice(&raw)?;
    ensure!(
        r["marker_id"] == marker_id && r["attempt"] == 1,
        "large attempt ID"
    );
    let ids = r["part_ids"].as_array().context("large attempt parts")?;
    ensure!(ids.len() == 33, "large part IDs");
    let mut want = BTreeMap::new();
    for (i, p) in g.parts.iter().enumerate() {
        ensure!(ids[i][1] == p.id, "large part digest ref");
        want.insert(
            p.path.clone(),
            (
                ids[i][0].as_str().context("large part id")?.to_owned(),
                p.bytes,
                p.id.clone(),
            ),
        );
    }
    let marker = &g.markers[0];
    want.insert(
        marker.path.clone(),
        (marker_id.to_owned(), marker.bytes, marker.id.clone()),
    );
    let l = chunk::Limits {
        max_object_bytes: g.original.size,
        max_part_bytes: 4 * 1024 * 1024,
        max_parts: 64,
        max_name_bytes: 255,
    };
    let mut group = Group::default();
    let mut member_read_bytes = 0u64;
    let mut member_read_calls = 0u64;
    for (name, (id, n, digest)) in &want {
        let path = root.join(name);
        let f = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        group.add(name, &path, f, *n, true)?;
        let h = &group.files[name];
        ensure!(&h.id == id, "large reader ID differs");
        let (b, c) = stream_member(h, digest)?;
        member_read_bytes += b;
        member_read_calls += c;
    }
    group.verify(root, l)?;
    let config = prepare_config_profile(runtime, root, true)?;
    let list = listing(tool, runtime, &config)?;
    ensure!(
        list.len() == 1
            && list[0]["Name"] == LEAF
            && list[0]["Size"] == g.original.size
            && list[0]["IsDir"] == false,
        "large standard listing differs"
    );
    let start = std::time::Instant::now();
    let (cat_bytes, cat_read_calls) = large_cat(
        tool,
        runtime,
        &config,
        g.original.size,
        &manifest.base.logical_digest,
    )?;
    let cat_ms = start.elapsed().as_millis() as u64;
    group.verify(root, l)?;
    for (name, (_, _, digest)) in &want {
        let (b, c) = stream_member(&group.files[name], digest)?;
        member_read_bytes += b;
        member_read_calls += c;
    }
    ensure!(
        security::identity(root, true)? == root_id && security::locked_id(&f)? == attempt_id,
        "large root/attempt changed"
    );
    security::locked_path_matches(&f, &path)?;
    f.seek(SeekFrom::Start(0))?;
    let mut after = Vec::new();
    (&mut f).take(65537).read_to_end(&mut after)?;
    ensure!(raw == after, "large attempt bytes changed");
    lease.verify()?;
    journal_lease.verify()?;
    tool.verify()?;
    Ok(
        serde_json::json!({"root":root,"root_id":root_id,"journal":journal,"attempt_id":attempt_id,"marker_id":marker_id,"member_proofs":want,"official_cat_bytes":cat_bytes,"official_cat_read_calls":cat_read_calls,"official_cat_ms":cat_ms,"pre_post_member_read_bytes":member_read_bytes,"pre_post_member_read_calls":member_read_calls,"tool_sha256":PINNED_RCLONE_SHA,"production_route":false,"catalog_attached":false}),
    )
}
