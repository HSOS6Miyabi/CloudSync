//! Debug-only, opt-in desktop probe. Uses the normal managed login and does
//! not accept a source path, service origin or secret on the command line.
use super::*;
use protocol_digest::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    space: String,
    #[serde(default)]
    serial: bool,
    check: Vec<Item>,
    samples: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    name: String,
    sha256: Option<String>,
    bytes: Option<u64>,
}
impl Item {
    fn valid(&self) -> bool {
        self.name.len() > 4
            && self.name.len() <= 120
            && self.name.to_ascii_lowercase().ends_with(".exe")
            && self
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
            && self
                .sha256
                .as_ref()
                .is_none_or(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            && self
                .bytes
                .is_none_or(|n| (1..=512 * 1024 * 1024).contains(&n))
    }
    fn verify(&self, file: &mut fs::File) -> Result<bool> {
        use std::io::{Read, Seek};
        file.rewind()?;
        let mut magic = [0; 2];
        file.read_exact(&mut magic)?;
        ensure!(&magic == b"MZ", "file header");
        file.rewind()?;
        let mut sha = Sha256::new();
        let bytes = std::io::copy(file, &mut sha)?;
        let hash = ::hex::encode(sha.finalize());
        Ok(self.bytes.is_some_and(|n| n == bytes)
            && self
                .sha256
                .as_ref()
                .is_some_and(|s| s.eq_ignore_ascii_case(&hash)))
    }
}

fn report_failure(stage: &str, e: &anyhow::Error) {
    let category = sync_error_category(e);
    let http = e
        .downcast_ref::<wps365_sdk::client::ApiError>()
        .map_or(0, |a| a.status);
    let os = e
        .downcast_ref::<std::io::Error>()
        .and_then(|i| i.raw_os_error())
        .unwrap_or(0);
    println!("EXE-PROBE failure={stage} category={category} http={http} os={os}");
    if let Some(d) = sync_error_safe_detail(e) {
        if let Some(t) = d.strip_prefix("WPS sync detail: ") {
            println!("EXE-PROBE {t}");
        }
    }
    // No raw provider text, headers, filenames, login details or signed URLs.
    for cause in e.chain() {
        let text = cause.to_string();
        for marker in [
            "block control",
            "block upload",
            "block part",
            "block merge",
            "response not confirmed",
            "checksum",
            "ticket",
            "metadata",
            "observation",
            "missing",
            "readback",
            "access denied",
            "transport",
            "redirect",
            "length",
            "content type",
            "file type",
            "status",
            "listing",
            "precondition",
            "conflict",
            "etag",
            "publish",
            "snapshot",
            "receipt",
            "commit",
            "journal",
            "storage",
            "multipart",
            "scope",
            "upload payload",
            "body",
            "invalid",
            "unavailable",
        ] {
            if text.to_ascii_lowercase().contains(marker) {
                println!("EXE-PROBE context={}", marker.replace(' ', "-"));
            }
        }
    }
}

pub fn probe_executable_sync(config: &Config, folder: &str, write: bool) -> Result<()> {
    let mut stage = "preflight";
    let result = (|| -> Result<()> {
        probe_block::validate_scope(config, folder)?;
        let selected =
            wps365_sdk::client::parse_folders(config.options.get("folders").context("selection")?)?;
        let &[(group, 0)] = selected.as_slice() else {
            bail!("selection")
        };
        ensure!(group > 0, "group");
        let dir = std::env::current_exe()?
            .parent()
            .context("path")?
            .join(folder);
        let manifest = dir.join("plan.json");
        ensure!(
            cloudsync_base::managed_local_security::ordinary(&manifest, false)?.len() < 8192,
            "plan"
        );
        let plan: Plan = serde_json::from_slice(&fs::read(&manifest)?)?;
        ensure!(
            plan.check.len() <= 5
                && plan.samples.len() <= 3
                && plan.check.iter().chain(&plan.samples).all(Item::valid),
            "plan"
        );
        stage = "account";
        let client = WpsClient::from_config(config, None)?;
        ensure!(
            !client.transform_active() && client.transform_policy().is_none(),
            "transforms"
        );
        client.authenticate_for_bound_sync()?;
        let spaces = client.list_spaces()?;
        client.check_bound_sync_session()?;
        ensure!(
            spaces
                .iter()
                .filter(|s| s.group_id == group && s.root_folder_id == 0 && s.name == plan.space)
                .count()
                == 1,
            "scope"
        );
        stage = "listing";
        let root = client.list_children(group, 0)?;
        client.check_bound_sync_session()?;
        println!("EXE-PROBE scope=matched");
        let mut work = tempfile::tempdir()?;
        let staging = work.path().join("private");
        cloudsync_base::managed_local_security::create_private(&staging)?;
        if !write {
            for (index, item) in plan.check.iter().enumerate() {
                let mut found = root.iter().filter(|f| {
                    f.fname.eq_ignore_ascii_case(&item.name)
                        || (item.sha256.is_none()
                            && item.name.len() > 16
                            && f.fname.to_ascii_lowercase().ends_with(".exe")
                            && f.fname
                                .to_ascii_lowercase()
                                .starts_with(&item.name[..item.name.len() - 4]))
                });
                let Some(f) = found.next() else {
                    println!("EXE-PROBE check={index} listing=absent");
                    continue;
                };
                ensure!(
                    found.next().is_none()
                        && f.groupid == group
                        && f.parentid == 0
                        && f.id > 0
                        && !f.is_folder()
                        && !f.deleted
                        && f.fver > 0,
                    "listing"
                );
                println!(
                    "EXE-PROBE check={index} listing=present bytes={} version={}",
                    f.fsize, f.fver
                );
                if item.sha256.is_none() || item.bytes != u64::try_from(f.fsize).ok() {
                    continue;
                }
                stage = "download";
                let mut readback = client.download_to(group, f.id, &staging)?;
                let verified = item.verify(readback.file.as_file_mut())?;
                let post = client
                    .observe_delete_target(group, 0, f.id, &f.fname)?
                    .context("changed")?;
                ensure!(
                    post.id == f.id
                        && post.fver == f.fver
                        && post.fsize == f.fsize
                        && post.fname == f.fname
                        && !post.deleted,
                    "changed"
                );
                println!(
                    "EXE-PROBE check={index} sha256={}",
                    if verified { "match" } else { "different" }
                );
            }
            return Ok(());
        }
        stage = "samples";
        ensure!(
            !plan.samples.is_empty() && !root.iter().any(|f| f.fname.eq_ignore_ascii_case(folder)),
            "scope"
        );
        let mut names = BTreeSet::new();
        for item in &plan.samples {
            ensure!(
                names.insert(&item.name)
                    && (matches!(item.name.as_str(), "CloudSyncDesktop.exe" | "cloudsync.exe")
                        || (item.name.starts_with("CloudSync-Setup-")
                            && item.name.ends_with("-x64.exe"))),
                "sample"
            );
            let src = dir.join(&item.name);
            let n = cloudsync_base::managed_local_security::ordinary(&src, false)?.len();
            ensure!(
                Some(n) == item.bytes && item.verify(&mut fs::File::open(&src)?)?,
                "sample"
            );
        }
        let local = staging.join("root");
        let state = staging.join("index");
        for d in [&local, &state] {
            cloudsync_base::managed_local_security::create_private(d)?;
        }
        ensure!(
            fs2::available_space(&staging)? > 6 * 1024 * 1024 * 1024,
            "reserve"
        );
        stage = "folder-create";
        client.check_bound_sync_session()?;
        let created = client.create_folder(group, 0, folder)?;
        let id = created.id;
        ensure!(
            id > 0 && wps365_sdk::ops::resolve_empty_probe(config, folder, false)? == (group, id),
            "new child"
        );
        println!("EXE-PROBE directory=created");
        let mut scoped = config.clone();
        for key in ["delete_local", "delete_remote"] {
            scoped.options.remove(key);
        }
        for key in ["delete_local_mode", "delete_remote_mode"] {
            scoped.options.insert(key.into(), "off".into());
        }
        scoped.options.insert("cloud_files".into(), "false".into());
        scoped
            .options
            .insert("enable_rapid_upload".into(), "false".into());
        scoped
            .options
            .insert("folders".into(), format!("{group}:{id}"));
        let open = || -> Result<WpsSync> {
            let s = WpsSync::open(&local, &state, &scoped)?;
            ensure!(
                s.roots.len() == 1
                    && s.roots[0].display == folder
                    && s.roots[0].group_id == group
                    && s.roots[0].folder_id == id
                    && !s.options.delete_remote
                    && !s.options.delete_local
                    && s.provider.is_none()
                    && !s.client.transform_active(),
                "probe scope"
            );
            Ok(s)
        };
        stage = "empty";
        let mut sync = open()?;
        if plan.serial {
            sync.client.set_transfer_schedule(|_| 1);
        }
        println!("EXE-PROBE single-thread={}", plan.serial);
        sync.sync(true)?;
        ensure!(
            sync.baseline.is_empty() && client.observe_folder_empty(group, id)?,
            "empty"
        );
        for item in &plan.samples {
            let dst = local.join(folder).join(&item.name);
            let mut out = fs::File::create_new(&dst)?;
            std::io::copy(&mut fs::File::open(dir.join(&item.name))?, &mut out)?;
            out.sync_all()?;
            drop(out);
            ensure!(item.verify(&mut fs::File::open(dst)?)?, "copy");
        }
        stage = "upload";
        work.disable_cleanup(true);
        let uploaded = sync.sync(true);
        if let Err(ref e) = uploaded {
            report_failure(stage, e);
        }
        let mut verified = Vec::new();
        let children = client.observe_reviewed_children(group, id)?;
        for (index, item) in plan.samples.iter().enumerate() {
            let path = format!("{folder}/{}", item.name);
            let Some(f) = children.iter().find(|f| f.fname == item.name) else {
                println!("EXE-PROBE sample={index} listing=absent");
                continue;
            };
            ensure!(
                f.groupid == group
                    && f.parentid == id
                    && f.id > 0
                    && f.fver > 0
                    && !f.deleted
                    && !f.is_folder()
                    && item.bytes == u64::try_from(f.fsize).ok(),
                "identity"
            );
            let indexed = sync
                .baseline
                .get(&path)
                .is_some_and(|b| b.remote_id == f.id && b.fver == f.fver);
            println!(
                "EXE-PROBE sample={index} listing=present bytes={} version={} indexed={indexed}",
                f.fsize, f.fver
            );
            stage = "readback";
            let mut readback = client.download_to(group, f.id, &staging)?;
            ensure!(item.verify(readback.file.as_file_mut())?, "readback");
            println!("EXE-PROBE sample={index} sha256=match");
            ensure!(indexed, "no baseline");
            verified.push((path, f));
        }
        drop(sync);
        ensure!(verified.len() == children.len(), "unexpected children");
        if uploaded.is_ok() {
            stage = "reopen";
            ensure!(verified.len() == plan.samples.len(), "missing upload");
            let mut reopened = open()?;
            reopened.sync(false)?;
            ensure!(
                reopened.baseline.len() == verified.len()
                    && verified.iter().all(|(path, f)| reopened
                        .baseline
                        .get(path)
                        .is_some_and(|b| b.remote_id == f.id && b.fver == f.fver)),
                "reopen"
            );
            println!("EXE-PROBE reopen=unchanged");
        }
        // Only exact, newly created and verified sample identities qualify.
        // No recursive deletion, wildcard deletion or automatic mutation retry.
        stage = "cleanup";
        for (_, f) in verified {
            let post = client
                .observe_delete_target(group, id, f.id, &f.fname)?
                .context("missing child")?;
            ensure!(
                post.id == f.id
                    && post.fname == f.fname
                    && post.fver == f.fver
                    && post.groupid == group
                    && post.parentid == id
                    && post.fsize == f.fsize
                    && post.fsha == f.fsha
                    && !post.deleted
                    && !post.is_folder(),
                "changed"
            );
            client.check_bound_sync_session()?;
            client.delete_node_once_acknowledged(group, f.id)?;
            ensure!(
                client
                    .observe_delete_target(group, id, f.id, &f.fname)?
                    .is_none(),
                "still present"
            );
        }
        let dir = client
            .observe_delete_target(group, 0, id, folder)?
            .context("directory")?;
        ensure!(
            dir.id == id
                && dir.groupid == group
                && dir.parentid == 0
                && dir.fname == folder
                && dir.is_folder()
                && !dir.deleted
                && client.observe_folder_empty(group, id)?,
            "changed"
        );
        client.check_bound_sync_session()?;
        client.delete_node_once_acknowledged(group, id)?;
        ensure!(
            client
                .observe_delete_target(group, 0, id, folder)?
                .is_none(),
            "still present"
        );
        println!("EXE-PROBE cleanup=verified");
        stage = "upload";
        // Once all test-owned identities were cleaned and the test folder
        // disappeared, the disposable workspace no longer needs recovery.
        work.close()?;
        uploaded?;
        Ok(())
    })();
    result.map_err(|e| {
        report_failure(stage, &e);
        anyhow!("stage=exe-{stage}")
    })
}
