#![cfg(windows)]

use anyhow::{ensure, Context, Result};
use cloudsync::{
    managed_local_profile::processor_policy_control::workspace_explorer_policy_binding,
    cloud,
    processor_policy::{Compression, Effective, Kind, NameMode, Patch, Rule},
};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const CHILD: &str = "CLOUDSYNC_A1_RECONNECT_PIPE";
const CASE: &str = "registered_joint_queue_survives_provider_process_restart";

fn run_phase(base: &Path, second: bool) -> Result<bool> {
    let root = base.join("root");
    let state = base.join("state");
    let _provider = cloud::Provider::start_with_options(
        &root,
        "http://127.0.0.1:9".into(),
        "isolated-joint-restart".into(),
        false,
        true,
    )?;
    let report = cloud::shell_query_sync_root(&root)?;
    ensure!(report.by_id_found && report.by_folder_found && cloud::owned_root(&root)?);
    ensure!(report.by_id_id == report.by_folder_id);
    ensure!(report.by_id_property_ids == [1, 2, 3, 4, 5, 6]);
    ensure!(report.by_folder_property_ids == report.by_id_property_ids);
    let qualified = cloud::shell_joint_schema_qualified(&root)?;
    eprintln!(
        "reconnect={second} root={} properties={:?} qualified={qualified}",
        cloud::file_id(&root)?,
        report.by_id_property_ids
    );
    let Some(mut queue) = cloud::JointWorkspacePublisher::open_fresh_if_configured(&root, &state)?
    else {
        ensure!(!qualified, "qualified root lost its publisher");
        ensure!(!state.join("explorer-joint-queue.db").exists());
        for name in ["vault", "vault/sample.txt"] {
            ensure!(cloud::shell_read_item_properties(&root.join(name))?
                .custom_states
                .is_empty());
        }
        ensure!(!state.join("explorer-joint-queue.owner-v1").exists());
        eprintln!(
            "reconnect={second} no queue or marker, file and directory have no custom states"
        );
        return Ok(false);
    };
    for name in ["vault", "vault/sample.txt"] {
        let item = root.join(name);
        let original = cloud::file_id(&item)?;
        if !second {
            let id = |path: &Path| -> Result<(u64, u64)> {
                let key = cloud::file_id(path)?;
                let (v, f) = key.split_once(':').context("physical identity")?;
                Ok((u64::from_str_radix(v, 16)?, u64::from_str_radix(f, 16)?))
            };
            let (rv, rf) = id(&root)?;
            let (iv, f) = id(&item)?;
            for (wrong_root, wrong_item) in [(rf ^ 1, f), (rf, f ^ 1)] {
                ensure!(cloud::shell_publish_joint_vector(
                    &root,
                    &item,
                    rv,
                    wrong_root,
                    iv,
                    wrong_item,
                    item.is_dir(),
                    &[(1, 231)]
                )
                .is_err());
                ensure!(cloud::shell_read_item_properties(&item)?
                    .custom_states
                    .is_empty());
            }
        }
        let wrote = queue.publish_item(
            &root,
            &state,
            "stable-epoch",
            name,
            "v1",
            false,
            &cloud::JointBadgeEvidence::KnownAbsent,
        )?;
        ensure!(wrote != second, "unexpected publication result on {name}");
        let states = cloud::shell_read_item_properties(&item)?.custom_states;
        let ids: Vec<_> = states.iter().map(|s| s.id).collect();
        eprintln!("reconnect={second} item={name} id={original} wrote={wrote} states={ids:?}");
        ensure!(ids == [3, 4, 5, 6]);
        if second {
            // Match service_policy before publishing the custom scope badge.
            use std::os::windows::ffi::OsStrExt;
            unsafe extern "C" {
                fn cs_cache_policy(path: *const u16, id: *const u8, len: u32, action: i32) -> i32;
            }
            let path: Vec<_> = item.as_os_str().encode_wide().chain([0]).collect();
            let hr = unsafe { cs_cache_policy(path.as_ptr(), std::ptr::null(), 0, 1) };
            ensure!(hr >= 0, "exclude {name}: {hr:#x}");
            ensure!(cloud::placeholder_is_excluded(&item)? == Some(true));
            cloud::shell_sync_status(&item, cloud::ShellSyncState::Excluded);
            let flags = cloud::shell_read_sync_flags(&item)?.unwrap_or_default();
            ensure!(flags & 0x104 == 0x100, "excluded {name} flags={flags:#x}");
            ensure!(queue.publish_item(
                &root,
                &state,
                "stable-epoch",
                name,
                "v2",
                true,
                &cloud::JointBadgeEvidence::KnownAbsent
            )?);
            let after = cloud::shell_read_item_properties(&item)?.custom_states;
            ensure!(
                after.len() == 5 && after[0].id == 1 && after[0].icon_reference.ends_with(",-231")
            );
            ensure!(after[1..] == states[..]);
        }
        ensure!(original == cloud::file_id(&item)?);
    }
    if let Ok(seconds) = std::env::var("CLOUDSYNC_JOINT_OBSERVE_SECONDS") {
        fs::write(
            state.join(if second { "reconnected" } else { "registered" }),
            b"ready",
        )?;
        std::thread::sleep(std::time::Duration::from_secs(
            seconds.parse::<u64>()?.min(60),
        ));
    }
    Ok(true)
}

#[test]
#[ignore = "requires a private NTFS test folder and the real desktop icon module"]
fn registered_joint_queue_survives_provider_process_restart() -> Result<()> {
    for key in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST"] {
        ensure!(std::env::var(key).as_deref() == Ok("1"));
    }
    ensure!(
        PathBuf::from(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").context("desktop")?).is_file()
    );
    if std::env::var_os(CHILD).is_some() {
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        let base = PathBuf::from(input.trim_end());
        ensure!(base
            .file_name()
            .is_some_and(|s| s.to_string_lossy().starts_with("cs-a1-live-")));
        let published = base.join("state/explorer-joint-queue.db").is_file();
        ensure!(cloud::owned_root(&base.join("root"))?);
        ensure!(
            run_phase(&base, true)? == published,
            "qualification changed after reconnect"
        );
        return Ok(());
    }

    let mut fixture = cloud::sync_root_tempdir("cs-a1-live-")?;
    fixture.disable_cleanup(true);
    let base = fixture.path().canonicalize()?;
    let root = base.join("root");
    let state = base.join("state");
    fs::create_dir_all(root.join("vault"))?;
    fs::create_dir(&state)?;
    fs::write(root.join("vault/sample.txt"), b"retained contents")?;
    cloud::write_verified_explorer_processor_policy(
        &state,
        workspace_explorer_policy_binding(&root,&state)?,
        1,
        Effective::default(),
        vec![Rule {
            kind: Kind::Directory,
            path: "vault".into(),
            patch: Patch {
                content_crypt: Some(true),
                name: Some(NameMode::Plain),
                compress: Some(Compression::Zstd),
                pack: Some(true),
                self_preview: Some(true),
            },
        }],
        1,
        true,
    )?;
    let result = (|| -> Result<()> {
        let identities = || -> Result<_> {
            Ok((
                cloud::file_id(&root)?,
                cloud::file_id(&root.join("vault"))?,
                cloud::file_id(&root.join("vault/sample.txt"))?,
            ))
        };
        let original = identities()?;
        let first = run_phase(&base, false)?;
        ensure!(cloud::owned_root(&root)? && cloud::explorer_registered(&root)?);
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--exact", CASE, "--ignored", "--nocapture"])
            .stdin(Stdio::piped())
            .env(CHILD, "1")
            .spawn()?;
        writeln!(
            child.stdin.take().context("reconnect pipe")?,
            "{}",
            base.display()
        )?;
        ensure!(child.wait()?.success(), "reconnect process failed");
        ensure!(identities()? == original, "physical identities changed");
        ensure!(
            first,
            "registration resolved by ID and folder but joint publication denied"
        );
        let db = rusqlite::Connection::open_with_flags(
            state.join("explorer-joint-queue.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let n: i64 = db.query_row(
            "SELECT count(*) FROM explorer_joint_policy_item_v1
            WHERE generation=2 AND attempt=0 AND ack=desired AND length(receipt)=32",
            [],
            |r| r.get(0),
        )?;
        ensure!(n == 2, "missing second-generation receipts");
        drop(db);

        // Re-register the very same NTFS directory. A stale publisher and a
        // queue issued for its predecessor must both lose publication rights.
        let mut stale = cloud::JointWorkspacePublisher::open_fresh_if_configured(&root, &state)?
            .context("expected live persisted registration")?;
        cloud::revert_tree(&root, false)?;
        cloud::unregister(&root)?;
        let _new_provider = cloud::Provider::start_with_options(
            &root,
            "http://127.0.0.1:9".into(),
            "isolated-joint-restart".into(),
            false,
            true,
        )?;
        ensure!(cloud::shell_joint_schema_qualified(&root)?);
        ensure!(identities()? == original);
        let prior = cloud::shell_read_item_properties(&root.join("vault"))?.custom_states;
        ensure!(!stale.publish_item(
            &root,
            &state,
            "stable-epoch",
            "vault",
            "v3",
            true,
            &cloud::JointBadgeEvidence::KnownAbsent
        )?);
        drop(stale);
        ensure!(cloud::JointWorkspacePublisher::open_fresh_if_configured(&root, &state).is_err());
        ensure!(cloud::shell_read_item_properties(&root.join("vault"))?.custom_states == prior);
        eprintln!("same-directory re-registration rejected previous publisher and previous queue");
        Ok(())
    })();
    let bytes = fs::read(root.join("vault/sample.txt"));
    cloud::revert_tree(&root, false)?;
    cloud::unregister(&root)?;
    ensure!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
    let after = cloud::shell_query_sync_root(&root)?;
    ensure!(
        !after.registry_present
            && after.cf_definitely_absent
            && !after.by_id_found
            && !after.by_folder_found
    );
    let bytes = bytes?;
    ensure!(bytes == b"retained contents" && fs::read(root.join("vault/sample.txt"))? == bytes);
    eprintln!("cleanup: registry/CFAPI/WinRT absent, file contents unchanged");
    fixture.disable_cleanup(false);
    result
}
