use super::*;

struct Fixture {
    _temp: tempfile::TempDir,
    registry: Registry,
    root: PathBuf,
    state: PathBuf,
}

fn fixture(mode: &str, internal_index: bool, cloud: bool) -> Result<Fixture> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("root");
    fs::create_dir(&root)?;
    fs::write(root.join("resident.txt"), b"user data")?;
    let state = if internal_index {
        root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX)
    } else {
        temp.path().join("index")
    };
    let registry = Registry {
        directory: temp.path().join("registry"),
        user_scope: None,
    };
    registry.register("fixture", &root, &state, mode, cloud)?;
    Ok(Fixture {
        _temp: temp,
        registry,
        root,
        state,
    })
}

fn retire(fixture: &Fixture) -> Result<()> {
    fixture.registry.retire_with(
        "fixture",
        &fixture.root,
        &fixture.state,
        Registry::qualify_preserved_tree,
    )
}

fn assert_no_workspace_locks(fixture: &Fixture) {
    assert!(!fixture
        .root
        .join(crate::model::WORK)
        .join("instance.lock")
        .exists());
    assert!(!fixture.state.join("instance.lock").exists());
}

fn assert_internal_marker_only(fixture: &Fixture) -> Result<()> {
    assert_eq!(
        fs::read(fixture.state.join(".cloudsync-index-v1"))?,
        b"CloudSync internal index v1\n"
    );
    let mut names = fs::read_dir(&fixture.state)?
        .map(|entry| entry.map(|item| item.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    assert_eq!(names, [std::ffi::OsString::from(".cloudsync-index-v1")]);
    Ok(())
}

fn assert_retirement_rejected_unchanged(fixture: &Fixture) -> Result<()> {
    let registration_path = fixture.registry.directory.join("fixture.json");
    let registration_before = fs::read(&registration_path)?;
    assert!(retire(fixture).is_err());
    assert_eq!(fs::read(&registration_path)?, registration_before);
    assert_eq!(fixture.registry.retirement_status("fixture")?, "active");
    assert_eq!(fs::read(fixture.root.join("resident.txt"))?, b"user data");
    Ok(())
}

#[test]
fn unstarted_native_and_wps_pairs_retire_with_empty_or_marker_only_index() -> Result<()> {
    for mode in ["native", "wps"] {
        for internal_index in [false, true] {
            for detached in [false, true] {
                let fixture = fixture(mode, internal_index, detached)?;
                if detached {
                    fixture.registry.detached("fixture")?;
                }

                assert_no_workspace_locks(&fixture);
                if internal_index {
                    assert_internal_marker_only(&fixture)?;
                } else {
                    assert!(fs::read_dir(&fixture.state)?.next().is_none());
                    assert!(!fixture.root.join(crate::model::WORK).exists());
                }

                retire(&fixture)?;

                assert_eq!(fixture.registry.retirement_status("fixture")?, "retired");
                assert_eq!(fs::read(fixture.root.join("resident.txt"))?, b"user data");
                assert_no_workspace_locks(&fixture);
                if internal_index {
                    assert_internal_marker_only(&fixture)?;
                } else {
                    assert!(fs::read_dir(&fixture.state)?.next().is_none());
                    assert!(!fixture.root.join(crate::model::WORK).exists());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn a_single_existing_lock_keeps_unstarted_registration_active() -> Result<()> {
    for (mode, lock_side) in [("wps", "work"), ("native", "state")] {
        let fixture = fixture(mode, false, false)?;
        if lock_side == "work" {
            let work = fixture.root.join(crate::model::WORK);
            fs::create_dir(&work)?;
            File::create(work.join("instance.lock"))?;
        } else {
            File::create(fixture.state.join("instance.lock"))?;
        }
        assert_retirement_rejected_unchanged(&fixture)?;
        assert!(!fixture.state.join("instance.lock").exists() || lock_side == "state");
        assert!(!fixture
            .root
            .join(crate::model::WORK)
            .join("instance.lock")
            .exists()
            || lock_side == "work");
    }
    Ok(())
}

#[test]
fn missing_locks_do_not_qualify_an_index_with_existing_wps_history() -> Result<()> {
    let fixture = fixture("wps", false, false)?;
    let database = fixture.state.join("wps-sync.db");
    let db = rusqlite::Connection::open(&database)?;
    db.execute_batch(
        "CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
         CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
         INSERT INTO wps_base(path,data) VALUES('docs/file.txt','{}');",
    )?;
    drop(db);
    assert_no_workspace_locks(&fixture);
    assert_retirement_rejected_unchanged(&fixture)?;
    assert!(!fixture.root.join(crate::model::WORK).exists());
    assert!(database.is_file());
    Ok(())
}

#[test]
fn missing_locks_do_not_qualify_unknown_work_metadata() -> Result<()> {
    let fixture = fixture("native", false, false)?;
    let work = fixture.root.join(crate::model::WORK);
    fs::create_dir(&work)?;
    fs::write(work.join("unrecognized-state"), b"keep")?;
    assert_no_workspace_locks(&fixture);
    assert_retirement_rejected_unchanged(&fixture)?;
    assert_eq!(fs::read(work.join("unrecognized-state"))?, b"keep");
    Ok(())
}

#[test]
fn malformed_internal_marker_keeps_unstarted_registration_active() -> Result<()> {
    let fixture = fixture("wps", true, false)?;
    fs::write(fixture.state.join(".cloudsync-index-v1"), b"not the owner marker\n")?;
    assert_no_workspace_locks(&fixture);
    assert_retirement_rejected_unchanged(&fixture)?;
    assert_eq!(
        fs::read(fixture.state.join(".cloudsync-index-v1"))?,
        b"not the owner marker\n"
    );
    Ok(())
}
#[test]
fn marker_alias_and_orphan_journal_block_removal_without_creating_locks() -> Result<()> {
    let internal = fixture("native", true, false)?;
    let alias = internal.root.join("marker-alias");
    fs::hard_link(internal.state.join(".cloudsync-index-v1"), &alias)?;
    assert_retirement_rejected_unchanged(&internal)?;
    assert_internal_marker_only(&internal)?;
    assert_no_workspace_locks(&internal);

    let external = fixture("wps", false, true)?;
    fs::write(external.state.join("wps-sync.db-wal"), b"journal")?;
    let before = fs::read(external.registry.directory.join("fixture.json"))?;
    assert!(external.registry.prepare_uninstall().is_err());
    assert_eq!(fs::read(external.registry.directory.join("fixture.json"))?, before);
    external.registry.detached("fixture")?;
    assert_retirement_rejected_unchanged(&external)?;
    assert_eq!(fs::read(external.state.join("wps-sync.db-wal"))?, b"journal");
    assert_no_workspace_locks(&external);
    Ok(())
}

#[test]
fn unstarted_handles_keep_directory_and_marker_names_until_release() -> Result<()> {
    let f = fixture("wps", true, false)?;
    let record = f.registry.list()?.pop().unwrap();
    let marker = f.state.join(".cloudsync-index-v1");
    let held = Registry::qualify_preserved_tree(&record)?;
    let moved = f.root.with_file_name("moved");
    assert!(fs::rename(&marker, &moved).is_err());
    assert!(fs::rename(&f.state, &moved).is_err());
    assert!(fs::write(&marker, b"modified").is_err());
    assert_internal_marker_only(&f)?;
    drop(held);
    fs::rename(&marker, &moved)?;
    fs::rename(&moved, &marker)?;
    retire(&f)?;
    assert_internal_marker_only(&f)?;
    Ok(())
}

// Run this selector only on an isolated ordinary fixture volume where the
// actual CF absence query is unavailable. A host with explicit CF absence
// must run the existing positive selector separately, never count a skip.
#[test]
#[ignore = "requires isolated ordinary volume with actual CF unavailable"]
fn unstarted_actual_cf_unavailable_preserves_active_binding_and_plain_bytes() -> Result<()> {
    for mode in ["native", "wps"] {
        for internal_index in [false, true] {
            let fixture = fixture(mode, internal_index, false)?;
            let registration_path = fixture.registry.directory.join("fixture.json");
            let registration_before = fs::read(&registration_path)?;
            assert_no_workspace_locks(&fixture);
            if internal_index {
                assert_internal_marker_only(&fixture)?;
            } else {
                assert!(fs::read_dir(&fixture.state)?.next().is_none());
                assert!(!fixture.root.join(crate::model::WORK).exists());
            }
            // A genuine read-only CF result, not an injected HRESULT and not
            // an inferred absence. Other errors or actual absence fail this
            // exact unavailable-host acceptance before retirement is attempted.
            let record = fixture.registry.list()?.pop().unwrap();
            let unavailable = crate::cloud::ensure_retirement_unregistered_root(&record.root)
                .expect_err("actual CF absence is not the unavailable-host fixture");
            assert!(crate::cloud::retirement_cf_unavailable(&unavailable));
            let err = retire(&fixture).expect_err("unavailable CF query must refuse retirement");
            assert!(crate::cloud::retirement_cf_unavailable(&err));
            assert_eq!(fs::read(&registration_path)?, registration_before);
            assert_eq!(fixture.registry.retirement_status("fixture")?, "active");
            fixture.registry.check_reconnect("fixture", &fixture.root, &fixture.state)?;
            assert_eq!(fs::read(fixture.root.join("resident.txt"))?, b"user data");
            assert_no_workspace_locks(&fixture);
            if internal_index {
                assert_internal_marker_only(&fixture)?;
            } else {
                assert!(fs::read_dir(&fixture.state)?.next().is_none());
                assert!(!fixture.root.join(crate::model::WORK).exists());
            }
        }
    }
    Ok(())
}

#[test]
fn missing_root_removal_preserves_data_and_rejects_replacements() -> Result<()> {
    for cloud in [false,true] {
        let f=fixture("wps",cloud,cloud)?;
        let retire=|| f.registry.retire_missing_checked("fixture",&f.root,&f.state,||Ok(()));
        assert!(retire().is_err());
        let moved=f.root.with_file_name("saved");
        fs::rename(&f.root,&moved)?;
        assert!(f.registry.retire_missing_checked("fixture",&f.root.with_file_name("wrong"),&f.state,||Ok(())).is_err());
        assert!(f.registry.retire_missing_checked("fixture",&f.root,&f.state,||anyhow::bail!("busy")).is_err());
        fs::create_dir(&f.root)?;
        assert!(retire().is_err());
        fs::remove_dir(&f.root)?;
        assert_eq!(f.registry.retirement_status("fixture")?,"active");
        assert_eq!(retire()?,cloud);
        assert_eq!(f.registry.retirement_status("fixture")?,if cloud{"retired_pending"}else{"retired"});
        assert!(!f.root.exists());
        assert_eq!(fs::read(moved.join("resident.txt"))?,b"user data");
    }
    Ok(())
}
