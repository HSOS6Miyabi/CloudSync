use cloudsync::{clientdb::move_candidates, index::Index};
use rusqlite::params;

#[test]
fn move_pages_preserve_source_order_and_skip_ambiguous_identities() {
    let temp = tempfile::tempdir().unwrap();
    let db = Index::open(&temp.path().join("index.db"), temp.path()).unwrap();
    let tx = db.db.unchecked_transaction().unwrap();
    {
        let mut insert = tx.prepare(
            "INSERT INTO client_entries(scope,path,entry) VALUES(?1,?2,
             json_object('kind','file','size',0,'object_id',?3,'file_key',?4))",
        ).unwrap();
        for i in 0..516 {
            let id = format!("{i:05}");
            for (scope, name) in [(0, "old"), (1, "remote"), (2, "local")] {
                insert.execute(params![scope, format!("{name}/{i:04}"), id, id]).unwrap();
            }
        }
        // Two new paths have the final identity. Neither is a safe destination.
        for (scope, extra) in [(1,"remote/extra"), (2,"local/extra")] {
            insert.execute(params![scope, extra, "00515", "00515"]).unwrap();
        }
        // These distinct strings must not compare as equal numeric keys.
        insert.execute(params![1,"remote/numeric", "515", "515"]).unwrap();
        insert.execute(params![2,"local/numeric", "515", "515"]).unwrap();
        insert.execute(params![1,"remote/other", "514", "514"]).unwrap();
        insert.execute(params![2,"local/other", "514", "514"]).unwrap();
    }
    tx.execute_batch("
        DELETE FROM client_pending; DELETE FROM client_move_origins;
        INSERT INTO client_pending SELECT path FROM client_entries WHERE scope=0;
        INSERT INTO client_move_origins SELECT path,json_extract(entry,'$.file_key') FROM client_entries WHERE scope=0;
    ").unwrap();
    tx.commit().unwrap();
    for (local, destination) in [(true,"local"), (false,"remote")] {
        let first = move_candidates(&db, local, "").unwrap();
        assert_eq!(first.len(), 512);
        let tail = move_candidates(&db, local, &first.last().unwrap().0).unwrap();
        assert_eq!(tail.len(), 3);
        let expected: Vec<_> = (0..515).map(|i| (format!("old/{i:04}"), format!("{destination}/{i:04}"))).collect();
        assert_eq!(first.into_iter().chain(tail).collect::<Vec<_>>(), expected);
        assert!(move_candidates(&db,local,"old/0514").unwrap().is_empty());
    }
}

#[test]
fn removing_a_directory_leaves_nearby_names_and_identities_unchanged() {
    use cloudsync::{clientdb::{entry, observe, tree_digest}, model::Workspace, observer::Scan};
    use std::{collections::BTreeMap, fs};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir_all(root.join("dir/sub")).unwrap();
    let siblings = ["dir!", "dir.txt", "dir0", "directory"];
    let removed = ["dir", "dir/file", "dir/sub", "dir/sub/leaf"];
    for path in siblings.into_iter().chain(["dir/file", "dir/sub/leaf"]) {
        fs::write(root.join(path), path.as_bytes()).unwrap();
    }
    let workspace = Workspace::open(&root, &temp.path().join("state")).unwrap();
    let db = Index::open(&workspace.state.join("index.db"), &workspace.root).unwrap();
    observe(&workspace, &db, Scan::Full(true)).unwrap();
    for path in siblings.into_iter().chain(removed) {
        let original = entry(&db.db, 2, path).unwrap();
        db.save_reconciled(path, &original, None).unwrap();
    }
    let before: Vec<_> = siblings.iter().map(|p| entry(&db.db, 2, p).unwrap()).collect();
    assert_eq!(tree_digest(&db, 2, "dir", false).unwrap().0, 4);
    assert_eq!(tree_digest(&db, 2, "di", false).unwrap().0, 0);
    fs::remove_dir_all(root.join("dir")).unwrap();
    observe(&workspace, &db, Scan::Paths(BTreeMap::from([("dir".into(), true)]))).unwrap();
    assert_eq!(tree_digest(&db, 2, "dir", false).unwrap().0, 0);
    for path in removed { assert!(!entry(&db.db, 2, path).unwrap().exists(), "{path}"); }
    for (path, original) in siblings.into_iter().zip(before) {
        assert_eq!(entry(&db.db, 2, path).unwrap(), original);
        assert_eq!(fs::read(root.join(path)).unwrap(), path.as_bytes());
    }
    let origins: Vec<String> = db.db.prepare("SELECT path FROM client_move_origins ORDER BY path")
        .unwrap().query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert!(origins.iter().all(|p| removed.contains(&p.as_str())));
    assert!(origins.iter().any(|p| p == "dir/file"));
    assert!(origins.iter().any(|p| p == "dir/sub/leaf"));
}
