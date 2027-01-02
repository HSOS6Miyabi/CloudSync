use super::*;

#[test]
fn retired_renamed_bindings_reject_reuse_but_leave_siblings_available() {
    let t = tempfile::tempdir().unwrap();
    let registry = Registry {
        directory: t.path().join("registry"),
        user_scope: None,
    };
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&state).unwrap();
    let nested = root.join("nested");
    fs::create_dir(&nested).unwrap();
    fs::write(root.join("local"), b"workspace data").unwrap();
    fs::write(nested.join("child"), b"nested data").unwrap();
    fs::write(state.join("index.db"), b"index data").unwrap();

    registry
        .register("retired", &root, &state, "wps", false)
        .unwrap();
    registry
        .retire_with("retired", &root, &state, |_| Ok(()))
        .unwrap();
    let record = registry.directory.join("retired.json");
    let record_before = fs::read(&record).unwrap();

    let retained_root = t.path().join("retained-root");
    let retained_state = t.path().join("retained-state");
    fs::rename(&root, &retained_root).unwrap();
    fs::rename(&state, &retained_state).unwrap();

    assert!(registry
        .register("other", &retained_root, &retained_state, "wps", false)
        .is_err());
    let direct_registry = Registry {
        directory: registry.directory.clone(),
        user_scope: None,
    };
    assert!(direct_registry
        .begin_direct_registration("other", &retained_root, &retained_state)
        .is_err());
    assert!(registry
        .check_desktop_detach("other", &retained_root, Some(&retained_state), "wps")
        .is_err());

    let nested_state = t.path().join("nested-state");

    assert!(registry
        .register(
            "nested",
            &retained_root.join("nested"),
            &nested_state,
            "wps",
            false
        )
        .is_err());

    assert!(!nested_state.try_exists().unwrap());
    let unused = retained_state.join("new/index");
    let peer = t.path().join("unrelated-root");
    fs::create_dir(&peer).unwrap();
    assert!(registry
        .check_direct_fresh("other", &peer, &unused)
        .is_err());
    assert!(registry
        .check_direct_fresh("other", &retained_root, &nested_state)
        .is_err());
    assert!(registry
        .check_direct_fresh("retired", &peer, &nested_state)
        .is_err());
    registry
        .check_direct_fresh("other", &peer, &nested_state)
        .unwrap();
    assert!(!nested_state.try_exists().unwrap());
    assert!(registry
        .register("other", &peer, &retained_state, "wps", false)
        .is_err());
    assert!(registry
        .check_desktop_detach("other", &peer, Some(&retained_state), "wps")
        .is_err());
    assert!(registry
        .register("other", &peer, &unused, "wps", false)
        .is_err());
    assert!(!retained_state.join("new").try_exists().unwrap());

    assert_eq!(
        fs::read(retained_root.join("local")).unwrap(),
        b"workspace data"
    );
    assert_eq!(
        fs::read(retained_root.join("nested/child")).unwrap(),
        b"nested data"
    );
    assert_eq!(
        fs::read(retained_state.join("index.db")).unwrap(),
        b"index data"
    );
    assert_eq!(fs::read(&record).unwrap(), record_before);
    assert_eq!(registry.list().unwrap().len(), 1);

    let sibling = t.path().join("sibling");
    let sibling_state = t.path().join("sibling-state");
    fs::create_dir(&sibling).unwrap();
    fs::create_dir(&sibling_state).unwrap();
    fs::write(sibling.join("file"), b"independent").unwrap();
    registry
        .register("sibling", &sibling, &sibling_state, "wps", false)
        .unwrap();
    assert_eq!(
        registry
            .select(&sibling.join("file"))
            .unwrap()
            .workspace
            .profile,
        "sibling"
    );
}

#[test]
fn reconnect_checks_both_identities_before_creating_or_saving() -> Result<()> {
    let t = tempfile::tempdir()?;
    let reg = Registry { directory: t.path().join("registry"), user_scope: None };
    let root = t.path().join("files");
    let state = t.path().join("index");
    fs::create_dir(&root)?;
    reg.check_reconnect("one", &root, &state)?;
    assert!(!reg.directory.exists() && !state.exists());
    reg.register("one", &root, &state, "wps", false)?;
    let record = reg.directory.join("one.json");
    let before = fs::read(&record)?;
    let moved_root = t.path().join("original");
    let moved_index = t.path().join("original-index");
    fs::write(state.join("stop.request"), b"stop")?;
    fs::rename(&root, &moved_root)?;
    fs::rename(&state, &moved_index)?;
    fs::create_dir(&root)?;
    let other = t.path().join("different");
    let unused = t.path().join("unused");
    fs::create_dir(&other)?;
    let refused = |r: &Path, s: &Path| -> Result<()> {
        assert!(reg.check_reconnect("one", r, s).is_err());
        assert!(reg.register("one", r, s, "wps", false).is_err());
        assert_eq!(fs::read(&record)?, before);
        assert_eq!(fs::read(moved_index.join("stop.request"))?, b"stop");
        Ok(())
    };
    refused(&root, &moved_index)?;
    refused(&other, &moved_index)?;
    refused(&moved_root, &state)?;
    refused(&root, &state)?;
    assert!(!state.exists());
    fs::create_dir(&state)?;
    refused(&root, &state)?;
    refused(&moved_root, &state)?;
    refused(&moved_index, &moved_root)?;
    refused(&root, &unused)?;
    assert!(!unused.exists());
    reg.check_reconnect("one", &moved_root, &moved_index)?;
    reg.register("one", &moved_root, &moved_index, "wps", false)?;
    reg.check_reconnect("one", &other, &unused)?;
    assert!(!unused.exists());
    reg.register("one", &other, &unused, "wps", false)?;
    assert_eq!(reg.list()?[0].state, unused.canonicalize()?);
    Ok(())
}

#[test]
fn reconnect_never_recreates_a_missing_internal_index() -> Result<()> {
    let t = tempfile::tempdir()?;
    let reg = Registry { directory: t.path().join("registry"), user_scope: None };
    let root = t.path().join("files");
    let state = root.join(cloudsync_base::model::WORK).join("index");
    fs::create_dir(&root)?;
    reg.register("one", &root, &state, "native", false)?;
    let before = fs::read(reg.directory.join("one.json"))?;
    let saved = t.path().join("saved");
    fs::rename(&state, &saved)?;
    assert!(reg.check_reconnect("one", &root, &state).is_err());
    assert!(reg.register("one", &root, &state, "native", false).is_err());
    assert!(!state.exists());
    assert_eq!(fs::read(reg.directory.join("one.json"))?, before);
    fs::rename(&saved, &state)?;
    reg.check_reconnect("one", &root, &state)?;
    reg.register("one", &root, &state, "native", false)?;
    Ok(())
}
