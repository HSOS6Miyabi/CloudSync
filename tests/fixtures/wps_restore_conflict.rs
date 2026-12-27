//! Ordinary file restores in an owned directory. No Shell recycle operation
//! or inference of remote recycle identity from the path or contents.
use super::*;

const PATH: &str = "Root/hello.txt";

#[test]
fn restored_leaf_with_same_name_replacement_rejects_short_and_corrupt_conflict() {
    let h = Harness::new();
    let mut sync = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut sync);
    let original = h.read_local(PATH);
    let saved = h.temp.path().join("saved-leaf.bin");
    fs::rename(h.root.join(PATH), &saved).unwrap();
    sync_ok(&h, &mut sync);
    assert!(h.server.node(201).is_none());
    assert_eq!(h.server.delete_requests().len(), 1);
    assert!(!baseline_rows(&h.state).contains_key(PATH));
    drop(sync);

    // Offline local restoration plus a different remote object. A one-byte
    // truncation would look exactly like the restored bytes to the equality
    // fast path. Same-size corruption would otherwise become canonical.
    fs::rename(&saved, h.root.join(PATH)).unwrap();
    let mut replacement = original.clone();
    replacement.push(42);
    let id = h
        .server
        .fixture_add_file(ROOT_ID, "hello.txt", &replacement);
    assert_ne!(id, 201);
    let tree = local_files(&h.root);
    let rows = baseline_rows(&h.state);
    let mutations = h.server.mutations();
    for (short, reason) in [
        (true, "downloaded file size mismatch"),
        (false, "downloaded file sha1 mismatch"),
    ] {
        {
            let mut st = state_lock(&h.server.state);
            st.chunked_blob_fixture = short.then_some((id, true));
            st.corrupt_blob_once = (!short).then_some(id);
        }
        let mut retry = open_fixed_owned_deletion_fixture(&h);
        let err = retry
            .sync(false)
            .expect_err("invalid conflict bytes must be rejected");
        assert!(format!("{err:#}").contains(reason), "{err:#}");
        assert_eq!(local_files(&h.root), tree);
        assert_eq!(baseline_rows(&h.state), rows);
        assert_eq!(h.server.mutations(), mutations);
        assert_eq!(h.server.delete_requests().len(), 1);
        assert_eq!(h.server.node(id).unwrap().content, replacement);
    }

    let mut resumed = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut resumed);
    assert_eq!(h.read_local(PATH), replacement);
    let resolved = local_files(&h.root);
    let copies: Vec<_> = resolved
        .iter()
        .filter(|(name, _)| name.starts_with("Root/hello (conflict copy "))
        .collect();
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].1, &original);
    assert_eq!(resolved.len(), tree.len() + 1);
    let confirmed = baseline_rows(&h.state);
    assert_eq!(confirmed[PATH]["remote_id"], id);
    assert_eq!(
        confirmed[PATH]["hash"],
        cloudsync::model::digest(&replacement)
    );
    assert_eq!(h.server.mutations(), mutations);
    sync_ok(&h, &mut resumed);
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), resolved);
    let writes = h.server.mutations();
    let downloads = h.server.blob_downloads();
    sync_ok(&h, &mut resumed);
    assert_eq!(local_files(&h.root), resolved);
    assert_eq!(h.server.mutations(), writes);
    assert_eq!(h.server.blob_downloads(), downloads);
    assert_eq!(h.server.delete_requests().len(), 1);
    assert!(h.server.protocol_errors().is_empty());
}

#[test]
fn offline_replacement_matching_local_edit_holds_prior_until_valid_readback() {
    let h = Harness::new();
    let mut sync = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut sync);
    let prior = owned_fixture_baseline_raw(&h, PATH);
    drop(sync);
    let edit = b"same local and replacement remote bytes";
    h.write_local(PATH, edit);
    h.server.fixture_delete(201);
    let id = h.server.fixture_add_file(ROOT_ID, "hello.txt", edit);
    assert_ne!(id, 201);
    let tree = local_files(&h.root);
    state_lock(&h.server.state).corrupt_blob_once = Some(id);
    let mut retry = open_fixed_owned_deletion_fixture(&h);
    let err = retry
        .sync(false)
        .expect_err("corrupt readback must not create a conflict copy");
    assert!(
        format!("{err:#}").contains("downloaded file sha1 mismatch"),
        "{err:#}"
    );
    assert_eq!(owned_fixture_baseline_raw(&h, PATH), prior);
    assert_eq!(local_files(&h.root), tree);
    sync_ok(&h, &mut retry);
    let rows = baseline_rows(&h.state);
    assert_eq!(rows[PATH]["remote_id"], id);
    assert_eq!(rows[PATH]["hash"], cloudsync::model::digest(edit));
    assert_eq!(local_files(&h.root), tree);
    assert!(h.server.mutations().is_empty());
    assert!(h.server.delete_requests().is_empty());
    assert!(h.server.protocol_errors().is_empty());
}
