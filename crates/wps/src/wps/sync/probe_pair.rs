//! A synchronous debug probe. Scope the hooks to this caller and unwind safely.
use super::*;
use protocol_digest::Digest;
use std::cell::RefCell;
use wps365_sdk::client::CommitReadbackBudget;

#[derive(Clone, Copy, PartialEq)]
enum Pass {
    Empty,
    Upload,
    Download,
    Placeholder,
    Reopen,
    Update,
    Pull,
    Delete,
}
struct Expected {
    pass: Pass,
    large: bool,
    group: i64,
    parent: i64,
    path: String,
    hash: String,
    prior: Option<((i64, i64), String)>,
    receipt: Option<(i64, i64)>,
}
thread_local! { static EXPECTED: RefCell<Option<Expected>> = const { RefCell::new(None) }; }
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        EXPECTED.replace(None);
    }
}
pub(super) fn active() -> bool {
    EXPECTED.with_borrow(Option::is_some)
}

pub(super) fn large_pass() -> bool {
    EXPECTED.with_borrow(|e| e.as_ref().is_some_and(|v| v.large))
}

pub(super) fn placeholder_pass() -> bool {
    EXPECTED.with_borrow(|e| e.as_ref().is_some_and(|v| v.pass == Pass::Placeholder))
}

pub(super) fn check_snapshot(
    local: &Entries,
    remote: &BTreeMap<String, RemoteNode>,
    base: &BTreeMap<String, Baseline>,
) -> Result<()> {
    EXPECTED.with_borrow(|expected| {
        let Some(e) = expected else { return Ok(()) };
        let present = matches!(
            e.pass,
            Pass::Upload | Pass::Reopen | Pass::Update | Pass::Pull
        );
        ensure!(
            local.len() == usize::from(present)
                && (!present
                    || local
                        .get(&e.path)
                        .is_some_and(|f| f.kind == "file" && f.hash == e.hash)),
            "local"
        );
        ensure!(base.len() == usize::from(e.prior.is_some()), "baseline");
        ensure!(
            remote.len() == 1 + usize::from(e.receipt.is_some()),
            "children"
        );
        if let Some(receipt) = e.receipt {
            let file = remote.get(&e.path).context("missing")?;
            ensure!(
                file.kind == "file" && (file.id, file.fver) == receipt
                    && file.group_id == e.group && file.parent_id == e.parent
                    && file.remote_name == e.path.rsplit('/').next().unwrap_or_default(),
                "remote"
            );
            if let Some((previous, hash)) = &e.prior {
                let prior = base.get(&e.path).context("baseline")?;
                ensure!(
                    (prior.remote_id, prior.fver) == *previous && prior.hash == *hash,
                    "baseline"
                );
            }
        }
        Ok(())
    })
}
pub(super) fn check_plan(actions: &[Action]) -> Result<()> {
    EXPECTED.with_borrow(|expected| {
        let Some(e) = expected else { return Ok(()) };
        ensure!(
            match (e.pass, actions) {
                (Pass::Empty | Pass::Reopen, []) => true,
                (Pass::Delete, [Action::DeleteRemoteFile { path }])
                | (Pass::Placeholder, [Action::CreatePlaceholder { path }])
                | (Pass::Upload, [Action::UploadNew { path }])
                | (Pass::Update, [Action::UpdateFile { path }])
                | (Pass::Download | Pass::Pull, [Action::DownloadFile { path }]) => path == &e.path,
                _ => false,
            },
            "unexpected plan"
        );
        Ok(())
    })
}

pub fn probe_sync_pair(config: &Config, group: i64, parent: i64, folder: &str) -> Result<()> {
    run_pair(config, group, parent, folder, Mode::Pair)
}

pub fn probe_sync_revision(config: &Config, group: i64, parent: i64, folder: &str) -> Result<()> {
    run_pair(config, group, parent, folder, Mode::Revision)
}

pub fn probe_sync_large(config: &Config, folder: &str) -> Result<()> {
    ensure!(cfg!(windows) && !active() && std::env::var_os("CS_OWNED_WPS_PAIR_FOD").is_none(), "stage=pair-scope");
    probe_block::validate_scope(config, folder)?;
    let mut config = config.clone();
    config.options.insert("enable_rapid_upload".into(), "false".into());
    let (group, parent) = wps365_sdk::ops::resolve_empty_probe(&config, folder, false)?;
    run_pair(&config, group, parent, folder, Mode::Large)
}

#[cfg(windows)]
fn create_private_dir(path: &Path) -> Result<()> {
    cloudsync_base::managed_local_security::create_private(path)
}

#[cfg(not(windows))]
fn create_private_dir(_path: &Path) -> Result<()> {
    bail!("stage=pair-scope")
}

#[derive(Clone, Copy, PartialEq)]
enum Mode { Pair, Revision, Large }

fn run_pair(config: &Config, group: i64, parent: i64, folder: &str, mode: Mode) -> Result<()> {
    let revise = mode == Mode::Revision;
    let large = mode == Mode::Large;
    let mut stage = "stage=pair-preflight";
    let result = (|| -> Result<()> {
        ensure!(
            !active()
                && group > 0
                && parent > 0
                && folder
                    .strip_prefix("CloudSync-Acceptance-")
                    .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "scope"
        );
        let empty = || -> Result<()> {
            ensure!(
                wps365_sdk::ops::resolve_empty_probe(config, folder, false)? == (group, parent),
                "folder"
            );
            Ok(())
        };
        empty()?;
        stage = "stage=pair-workspace";
        let fod = match std::env::var_os("CS_OWNED_WPS_PAIR_FOD") {
            None => false,
            Some(v) if cfg!(windows) && mode == Mode::Pair && v == "verify-placeholder-detach-v1" => true,
            _ => bail!("unexpected placeholder request"),
        };
        let mut temp = tempfile::tempdir()?;
        // Never recursively clean up an uncertain or still-registered Cloud Filter root.
        // Retain an unresolved multipart journal on failure. Successful large
        // probes close the entire private tree explicitly after remote cleanup.
        temp.disable_cleanup(fod || large);
        let area = if large {
            let area = temp.path().join("private-pair");
            create_private_dir(&area)?;
            ensure!(fs2::available_space(&area)? > probe_block::SIZE * 8, "disk reserve");
            area
        } else {
            temp.path().to_owned()
        };
        for dir in ["A", "A-state", "B", "B-state"] {
            if large {
                create_private_dir(&area.join(dir))?;
            } else {
                fs::create_dir(area.join(dir))?;
            }
        }
        if fod {
            fs::create_dir(area.join("C"))?;
            fs::create_dir(area.join("C-state"))?;
        }
        let mut scoped = config.clone();
        for key in ["delete_local", "delete_remote"] {
            scoped.options.remove(key);
        }
        for key in ["delete_local_mode", "delete_remote_mode"] {
            scoped.options.insert(key.into(), "off".into());
        }
        scoped
            .options
            .insert("folders".into(), format!("{group}:{parent}"));
        scoped.options.insert("cloud_files".into(), "false".into());
        let ext = if large { "bin" } else { "txt" };
        let name = format!("probe-{}.{ext}", uuid::Uuid::new_v4().simple());
        let path = format!("{folder}/{name}");
        let mut bytes = format!("CloudSync pair {}\n", uuid::Uuid::new_v4()).into_bytes();
        if large {
            bytes.resize(probe_block::SIZE as usize, 0);
            getrandom::fill(&mut bytes).ok().context("random payload")?;
        }
        if fod {
            // Known non-periodic data spans both 4 KiB and 64 KiB boundaries.
            // Only the synthetic file uploaded below may be read by this probe.
            let mut data = blake3::Hasher::new();
            data.update(&bytes);
            bytes.resize(128 * 1024 + 313, 0);
            data.finalize_xof().fill(&mut bytes);
        }
        let hash = blake3::hash(&bytes).to_hex().to_string();
        let set = |pass, receipt, prior, local_hash: &str| {
            EXPECTED.replace(Some(Expected {
                pass,
                large,
                group,
                parent,
                path: path.clone(),
                hash: local_hash.to_owned(),
                prior,
                receipt,
            }));
        };
        let _reset = Reset;
        let binding = std::cell::OnceCell::<String>::new();
        let open = |side: &str| -> Result<WpsSync> {
            let root = area.join(side);
            let state = area.join(format!("{side}-state"));
            let use_cloud = fod && matches!(side, "B" | "C");
            let mut scoped = scoped.clone();
            let deleting = EXPECTED.with_borrow(|e| e.as_ref().is_some_and(|v| v.pass == Pass::Delete));
            if deleting {
                ensure!(side == "A" && !use_cloud, "deletion scope");
                scoped.options.remove("delete_remote_mode");
                scoped.options.insert("delete_remote".into(), "true".into());
            }
            if use_cloud {
                scoped.options.insert("cloud_files".into(), "true".into());
            }
            // Native block upload requires persistent state. Only the initial
            // A client may create a session journal, never B or the delete pass.
            let upload = large && side == "A" && binding.get().is_none();
            let client = WpsClient::from_config(config, upload.then_some(state.as_path()))?;
            let sync = WpsSync::open_staged_inner(
                &root,
                &state,
                &scoped,
                false,
                cloudsync_engine::pause_hydration::Policy::Allow,
                None,
                Some(client),
                false,
            )?;
            ensure!(
                sync.roots.len() == 1
                    && sync.roots[0].display == folder
                    && sync.roots[0].group_id == group
                    && sync.roots[0].folder_id == parent
                    && !sync.options.delete_local
                    && sync.options.delete_remote == deleting
                    && sync.provider.is_some() == use_cloud,
                "root"
            );
            if large {
                let current: String = sync.db.query_row("SELECT value FROM main.wps_meta WHERE key='binding'", [], |row| row.get(0))?;
                ensure!(cloudsync_base::ordinary_file::valid_digest(&current)
                    && binding.get_or_init(|| current.clone()) == &current, "account or selection changed");
            }
            Ok(sync)
        };
        let verify = |sync: &WpsSync, bytes: &[u8], expected_hash: &str| -> Result<(i64, i64)> {
            let b = sync.baseline.get(&path).context("baseline")?;
            ensure!(
                sync.baseline.len() == 1
                    && b.kind == "file"
                    && b.group_id == group
                    && b.parent_id == parent
                    && b.remote_name == name
                    && b.remote_id > 0
                    && b.remote_id != parent
                    && b.fver > 0
                    && (!large || (b.size == probe_block::SIZE && b.remote_size == probe_block::SIZE))
                    && b.hash == expected_hash
                    && fs::read(sync.w.path(&path)?)? == bytes,
                "bytes"
            );
            Ok((b.remote_id, b.fver))
        };
        stage = "stage=pair-empty";
        set(Pass::Empty, None, None, &hash);
        let mut a = open("A")?;
        a.sync(true)?;
        ensure!(a.baseline.is_empty(), "baseline");
        stage = "stage=pair-upload";
        empty()?;
        {
            use std::io::Write;
            fs::File::create_new(a.w.path(&path)?)?.write_all(&bytes)?;
        }
        set(Pass::Upload, None, None, &hash);
        a.sync(true)?;
        let receipt = verify(&a, &bytes, &hash)?;
        if large {
            stage = "stage=pair-block-journal";
            probe_block::verify_upload(&a.client,&a.w.state, group, parent, &name, &bytes, &hash, receipt)?;
        }
        drop(a);
        stage = "stage=pair-download";
        set(if fod { Pass::Placeholder } else { Pass::Download }, Some(receipt), None, &hash);
        let mut b = open("B")?;
        b.sync(true)?;
        if fod {
            #[cfg(windows)]
            {
                stage = "stage=pair-placeholder";
                let verify_placeholder = |b: &WpsSync| -> Result<_> {
                    let file = b.w.path(&path)?;
                    let base = b.baseline.get(&path).context("file baseline")?;
                    let id = cloud::wps_placeholder_at(&file, &path)?.context("placeholder")?;
                    ensure!(
                        cloud::owned_root(&b.w.root)? && cloud::is_placeholder(&file)
                            && cloud::placeholder_on_disk_bytes(&file)? == Some(0)
                            && id.provider == WpsIdentity::PROVIDER && id.path == path
                            && id.group_id == group && (id.file_id, id.fver) == receipt
                            && id.size == bytes.len() as u64 && id.remote_mtime == base.remote_mtime
                            && id.fsha == base.fsha && base.hash == id.hash()
                            && b.baseline.len() == 1 && base.kind == "file"
                            && base.size == id.size && base.remote_size == id.size
                            && base.remote_name == name && base.parent_id == parent
                            && base.group_id == group && (base.remote_id, base.fver) == receipt,
                        "unverified placeholder"
                    );
                    Ok(file)
                };
                let file = verify_placeholder(&b)?;
                stage = "stage=pair-ranges";
                let first = b.client.read_range(group, receipt.0, 0, 256)?;
                let second = b.client.read_range(group, receipt.0, 64, 64)?;
                ensure!(
                    first == bytes[..256] && second == first[64..128],
                    "overlapping prefix"
                );
                for (offset, len) in [(4081usize, 97), (65531, 513), (bytes.len() - 317, 317)] {
                    let part = b.client.read_range_with_size(
                        group, receipt.0, offset as u64, len, Some(bytes.len() as u64),
                    )?;
                    ensure!(part == bytes[offset..offset + len], "remote range");
                }
                ensure!(cloud::placeholder_on_disk_bytes(&file)? == Some(0), "unexpected hydration");
                stage = "stage=pair-detach";
                b.detach()?;
                cloud::ensure_retirement_unregistered_root(&b.w.root)?;
                cloud::ensure_plain_tree(&b.w.root)?;
                ensure!(!cloud::is_placeholder(&file) && fs::read(&file)? == bytes, "local bytes");

                stage = "stage=pair-offline-placeholder";
                let mut c = open("C")?;
                c.sync(true)?;
                let file = verify_placeholder(&c)?;
                let root = c.w.root.clone();
                let state = area.join("C-state");
                drop(c);
                ensure!(cloud::owned_root(&root)? && cloud::is_placeholder(&file)
                    && cloud::placeholder_on_disk_bytes(&file)? == Some(0), "provider stopped");
                let mut detach_config = scoped.clone();
                detach_config.options.insert("cloud_files".into(), "true".into());
                for step in ["stage=pair-standalone-detach", "stage=pair-repeat-detach"] {
                    stage = step;
                    super::detach(&root, &state, &detach_config)?;
                    cloud::ensure_retirement_unregistered_root(&root)?;
                    cloud::ensure_plain_tree(&root)?;
                    ensure!(!cloud::is_placeholder(&file) && fs::read(&file)? == bytes, "restored bytes");
                }
            }
        } else {
            ensure!(verify(&b, &bytes, &hash)? == receipt, "receipt");
        }
        drop(b);
        stage = "stage=pair-reopen";
        set(
            Pass::Reopen,
            Some(receipt),
            Some((receipt, hash.clone())),
            &hash,
        );
        let mut a = open("A")?;
        a.sync(false)?;
        ensure!(verify(&a, &bytes, &hash)? == receipt, "receipt");

        // Verify both revisions independently. Only the last verified one is removed.
        let mut current = (receipt, bytes, hash.clone());
        for revision in 0..=usize::from(revise) {
            let ((id, version), ref bytes, ref digest) = current;
            stage = if revision == 0 {
                "stage=pair-metadata"
            } else {
                "stage=pair-revision-metadata"
            };
            let client = &a.client;

            let observe = || {
                let listing = client.list_children(group, parent)?;
                let [item] = listing.as_slice() else {
                    bail!("listing")
                };
                ensure!(
                    item.id == id
                        && (!large || (item.groupid == group && item.parentid == parent))
                        && item.fver == version
                        && item.fname == name
                        && !item.deleted
                        && !item.is_folder()
                        && item.fsize == bytes.len() as i64,
                    "listing"
                );
                let meta = client.observe_commit_metadata_exact(group, id)?;
                ensure!(
                    meta.group_id == group
                        && meta.parent_id == Some(parent)
                        && meta.file_id == id
                        && meta.version == version
                        && meta.name.as_deref() == Some(name.as_str())
                        && meta.size == Some(bytes.len() as u64),
                    "metadata"
                );
                Ok(meta)
            };
            let meta = observe()?;
            stage = if revision == 0 {
                "stage=pair-readback"
            } else {
                "stage=pair-revision-readback"
            };
            let readback = client.readback_commit_exact(
                &meta,
                &area,
                &::hex::encode(protocol_digest::Sha1::digest(&bytes)),
                digest,
                CommitReadbackBudget {
                    owner_max_bytes: bytes.len() as u64,
                    owner_available_bytes: fs2::available_space(&area)?,
                    owner_reserve_bytes: 1024 * 1024,
                    timeout: Duration::from_secs(90),
                },
            )?;
            ensure!(
                fs::read(readback.download.file.path())? == bytes.as_slice(),
                "bytes"
            );
            stage = if revision == 0 {
                "stage=pair-recheck"
            } else {
                "stage=pair-revision-recheck"
            };
            ensure!(
                client.resolve_folder(group, parent)?.name == folder && observe()? == meta,
                "identity"
            );

            if revise && revision == 0 {
                drop(readback);
                drop(a);
                stage = "stage=pair-update";
                let revised = format!(
                    "CloudSync updated by workspace B {}\n",
                    uuid::Uuid::new_v4()
                )
                .into_bytes();
                ensure!(revised.len() != bytes.len(), "length");
                let revised_hash = blake3::hash(&revised).to_hex().to_string();
                set(
                    Pass::Update,
                    Some(receipt),
                    Some((receipt, hash.clone())),
                    &revised_hash,
                );
                let mut b = open("B")?;
                ensure!(
                    verify(&b, bytes, digest)? == receipt
                        && b.client.observe_commit_metadata_exact(group, id)? == meta,
                    "prior"
                );
                fs::write(b.w.path(&path)?, &revised)?;
                b.sync(true)?;
                let next = verify(&b, &revised, &revised_hash)?;
                ensure!(next.0 == id && next.1 > version, "revision");
                drop(b);
                stage = "stage=pair-pull";
                set(Pass::Pull, Some(next), Some((receipt, hash.clone())), &hash);
                a = open("A")?;
                ensure!(verify(&a, bytes, digest)? == receipt, "prior");
                a.sync(true)?;
                ensure!(verify(&a, &revised, &revised_hash)? == next, "revision");
                current = (next, revised, revised_hash);
                continue;
            }
            stage = "stage=pair-delete";
            // Preserve A outside the sync root. Only allow the ordinary engine
            // to remove this exact, fully read-back synthetic revision.
            let local = a.w.path(&path)?;
            let saved = area.join(&name);
            ensure!(verify(&a, bytes, digest)? == (id, version) && !saved.try_exists()?, "local");
            fs::rename(&local, &saved)?;
            ensure!(fs::read(&saved)? == *bytes && !local.try_exists()?, "saved");
            set(Pass::Delete, Some((id, version)), Some(((id, version), digest.clone())), digest);
            drop(a);
            let mut a = open("A")?;
            a.sync(true)?;
            ensure!(a.baseline.is_empty() && remote_delete::Intent::load(&a.db)?.is_none(), "settlement");
            drop(a);
            stage = "stage=pair-delete-reopen";
            set(Pass::Empty, None, None, digest);
            let mut reopened = open("A")?;
            ensure!(reopened.baseline.is_empty() && remote_delete::Intent::load(&reopened.db)?.is_none(), "restart");
            reopened.sync(true)?;
            ensure!(reopened.baseline.is_empty() && !local.try_exists()? && fs::read(&saved)? == *bytes, "restart bytes");
            let client = &reopened.client;
            stage = "stage=pair-absent";
            ensure!(
                client.single_delete_parent_observed_absent(group, parent, id)?,
                "absence"
            );
            empty()?;
            if large {
                stage = "stage=pair-local-cleanup";
                ensure!(fs::read(area.join("B").join(&path))? == *bytes, "B bytes");
                drop(readback);
                drop(reopened);
                let cleanup = temp.path().to_owned();
                temp.close()?;
                ensure!(!cleanup.try_exists()?, "temporary probe directory remains");
            }
            if fod { println!("WPS OVERLAPPING RANGES VERIFIED\nWPS PLACEHOLDER DETACH VERIFIED\nWPS STANDALONE AND REPEAT DETACH VERIFIED"); }
            return Ok(());
        }
        bail!("missing revision")
    })();
    result.map_err(|_| anyhow!(stage))
}
