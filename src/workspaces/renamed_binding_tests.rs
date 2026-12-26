use super::*;

#[test]
fn retired_renamed_bindings_reject_reuse_but_leave_siblings_available() {
    let t = tempfile::tempdir().unwrap();
    let registry = Registry {
        directory: t.path().join("registry"),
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
