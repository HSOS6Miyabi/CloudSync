//! A synchronous debug probe. Scope the hooks to this caller and unwind safely.
use super::*;
use sha2::Digest;
use std::cell::RefCell;
use wps365_sdk::client::CommitReadbackBudget;

#[derive(Clone, Copy, PartialEq)]
enum Pass {
    Empty,
    Upload,
    Download,
    Reopen,
}
struct Expected {
    pass: Pass,
    path: String,
    hash: String,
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

pub(super) fn check_snapshot(
    local: &Entries,
    remote: &BTreeMap<String, RemoteNode>,
    base: &BTreeMap<String, Baseline>,
) -> Result<()> {
    EXPECTED.with_borrow(|expected| {
        let Some(e) = expected else { return Ok(()) };
        let present = matches!(e.pass, Pass::Upload | Pass::Reopen);
        ensure!(
            local.len() == usize::from(present)
                && (!present
                    || local
                        .get(&e.path)
                        .is_some_and(|f| f.kind == "file" && f.hash == e.hash)),
            "local"
        );
        ensure!(
            base.len() == usize::from(e.pass == Pass::Reopen),
            "baseline"
        );
        ensure!(
            remote.len() == 1 + usize::from(e.receipt.is_some()),
            "children"
        );
        if let Some(receipt) = e.receipt {
            let file = remote.get(&e.path).context("missing")?;
            ensure!(
                file.kind == "file" && (file.id, file.fver) == receipt,
                "remote"
            );
            if e.pass == Pass::Reopen {
                let prior = base.get(&e.path).context("baseline")?;
                ensure!(
                    (prior.remote_id, prior.fver) == receipt && prior.hash == e.hash,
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
                (Pass::Upload, [Action::UploadNew { path }])
                | (Pass::Download, [Action::DownloadFile { path }]) => path == &e.path,
                _ => false,
            },
            "unexpected plan"
        );
        Ok(())
    })
}

pub fn probe_sync_pair(config: &Config, group: i64, parent: i64, folder: &str) -> Result<()> {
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
        let temp = tempfile::tempdir()?;
        for dir in ["A", "A-state", "B", "B-state"] {
            fs::create_dir(temp.path().join(dir))?;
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
        let name = format!("probe-{}.txt", uuid::Uuid::new_v4().simple());
        let path = format!("{folder}/{name}");
        let bytes = format!("CloudSync pair {}\n", uuid::Uuid::new_v4()).into_bytes();
        let hash = blake3::hash(&bytes).to_hex().to_string();
        let set = |pass, receipt| {
            EXPECTED.replace(Some(Expected {
                pass,
                path: path.clone(),
                hash: hash.clone(),
                receipt,
            }));
        };
        let _reset = Reset;
        let open = |side: &str| -> Result<WpsSync> {
            let root = temp.path().join(side);
            let state = temp.path().join(format!("{side}-state"));
            let client = WpsClient::from_config(config, None)?;
            let sync = WpsSync::open_staged_inner(
                &root,
                &state,
                &scoped,
                false,
                crate::pause_hydration::Policy::Allow,
                None,
                Some(client),
            )?;
            ensure!(
                sync.roots.len() == 1
                    && sync.roots[0].display == folder
                    && sync.roots[0].group_id == group
                    && sync.roots[0].folder_id == parent
                    && !sync.options.delete_local
                    && !sync.options.delete_remote
                    && sync.provider.is_none(),
                "root"
            );
            Ok(sync)
        };
        let verify = |sync: &WpsSync| -> Result<(i64, i64)> {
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
                    && b.hash == hash
                    && fs::read(sync.w.path(&path)?)? == bytes,
                "bytes"
            );
            Ok((b.remote_id, b.fver))
        };
        stage = "stage=pair-empty";
        set(Pass::Empty, None);
        let mut a = open("A")?;
        a.sync(true)?;
        ensure!(a.baseline.is_empty(), "baseline");
        stage = "stage=pair-upload";
        empty()?;
        {
            use std::io::Write;
            fs::File::create_new(a.w.path(&path)?)?.write_all(&bytes)?;
        }
        set(Pass::Upload, None);
        a.sync(true)?;
        let receipt = verify(&a)?;
        drop(a);
        stage = "stage=pair-download";
        set(Pass::Download, Some(receipt));
        let mut b = open("B")?;
        b.sync(true)?;
        ensure!(verify(&b)? == receipt, "receipt");
        drop(b);
        stage = "stage=pair-reopen";
        set(Pass::Reopen, Some(receipt));
        let mut a = open("A")?;
        a.sync(false)?;
        ensure!(verify(&a)? == receipt, "receipt");
        stage = "stage=pair-metadata";
        let client = &a.client;
        let (id, version) = receipt;
        let observe = || {
            let listing = client.list_children(group, parent)?;
            let [item] = listing.as_slice() else {
                bail!("listing")
            };
            ensure!(
                item.id == id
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
        stage = "stage=pair-readback";
        let readback = client.readback_commit_exact(
            &meta,
            temp.path(),
            &format!("{:x}", sha1::Sha1::digest(&bytes)),
            &format!("{:x}", sha2::Sha256::digest(&bytes)),
            CommitReadbackBudget {
                owner_max_bytes: bytes.len() as u64,
                owner_available_bytes: fs2::available_space(temp.path())?,
                owner_reserve_bytes: 1024 * 1024,
                timeout: Duration::from_secs(90),
            },
        )?;
        ensure!(fs::read(readback.download.file.path())? == bytes, "bytes");
        stage = "stage=pair-recheck";
        ensure!(
            client.resolve_folder(group, parent)?.name == folder && observe()? == meta,
            "identity"
        );
        stage = "stage=pair-delete";
        client.delete_node_once_acknowledged(group, id)?;
        stage = "stage=pair-absent";
        ensure!(
            client.single_delete_parent_observed_absent(group, parent, id)?,
            "absence"
        );
        empty()?;
        Ok(())
    })();
    result.map_err(|_| anyhow!(stage))
}
