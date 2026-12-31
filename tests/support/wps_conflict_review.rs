//! The process-global desktop event sink is isolated in each child.
use super::*;
use cloudsync::sync_protocol::EventKind;

fn fixture(name: &str, action: &'static str, field: &'static str) {
    if !wps_repair_pipe::child(&format!("wps_conflict_review::{name}")) {
        return;
    }
    let h = Harness::new();
    let third = h.server.fixture_add_file(ROOT_ID, "tie.txt", b"original");
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    let paths = [
        ("Root/docs/nested.txt", 203_i64),
        ("Root/hello.txt", 201_i64),
        ("Root/tie.txt", third),
    ];
    for (i, (path, id)) in paths.into_iter().enumerate() {
        h.write_local(path, b"local edit");
        h.server.fixture_update(id, b"cloud edit");
        let seconds = h.server.node(id).unwrap().mtime as u64;
        let seconds = match i {
            0 => seconds + 5,
            1 => seconds - 5,
            _ => seconds,
        };
        fs::File::options()
            .write(true)
            .open(h.root.join(path))
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(seconds))
            .unwrap();
    }
    let other = h
        .server
        .fixture_add_file(ROOT_ID, "independent.txt", b"independent");
    let root = h.root.clone();
    let state = h.server.state.clone();
    let manual = h.state.join("sync.request");
    let mut offered = Value::Null;
    let mut prior = Value::Null;
    let mut step = 0;
    let mut counts = (0, 0);
    wps_repair_pipe::watch(&mut sync, &h.state, move |kind, v| {
        match kind {
            EventKind::SyncError => panic!("conflict was reported as a global failure: {v}"),
            EventKind::ProviderNotice if v["code"] == "conflict-held-v1" => {
                offered = v["payload"].clone()
            }
            EventKind::SyncSummary => {
                counts = (
                    v["file_conflicts"].as_u64().unwrap(),
                    v["resolved_file_conflicts"].as_u64().unwrap(),
                )
            }
            EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                if step == 2 {
                    assert_eq!(counts, (0, 3));
                    return true;
                }
                assert_eq!(counts, (3, 0));
                assert_eq!(offered["count"], 3);
                assert_eq!(offered["offset"], 0);
                assert_eq!(offered["items"].as_array().unwrap().len(), 3);
                assert_eq!(
                    fs::read(root.join("Root/independent.txt")).unwrap(),
                    b"independent"
                );
                for (i, (path, id)) in paths.into_iter().enumerate() {
                    assert_eq!(offered["items"][i]["path"], path);
                    assert_eq!(fs::read(root.join(path)).unwrap(), b"local edit");
                    assert_eq!(
                        state_lock(&state).nodes.get(&id).unwrap().content,
                        b"cloud edit"
                    );
                }
                if step == 0 {
                    prior = offered.take();
                    fs::write(&manual, b"recheck").unwrap();
                } else {
                    assert_eq!(
                        prior, offered,
                        "unchanged inventory invalidated an open dialog"
                    );
                    wps_repair_pipe::signal(action, offered[field].as_str().unwrap());
                }
                step += 1;
            }
            _ => {}
        }
        false
    });
    let tree = local_files(&h.root);
    let mut expected_copies = 0;
    for (i, (path, id)) in paths.into_iter().enumerate() {
        let local = action == "KeepLocal" || (action == "KeepLatest" && i == 0);
        let both = action == "KeepBoth" || (action == "KeepLatest" && i == 2);
        let correct = if local { b"local edit" } else { b"cloud edit" };
        assert_eq!(h.read_local(path), correct);
        assert_eq!(h.server.node(id).unwrap().content, correct);
        if both {
            expected_copies += 1;
            let prefix = path.strip_suffix(".txt").unwrap().to_owned() + " (conflict copy ";
            assert!(tree
                .iter()
                .any(|(p, d)| p.starts_with(&prefix) && d.as_slice() == b"local edit"));
        }
    }
    assert_eq!(
        tree.keys()
            .filter(|p| p.contains(" (conflict copy "))
            .count(),
        expected_copies
    );
    assert_eq!(
        h.read_local("Root/independent.txt"),
        h.server.node(other).unwrap().content
    );
    assert!(h.server.delete_requests().is_empty() && h.server.protocol_errors().is_empty());
}

#[test]
fn keep_both() {
    fixture("keep_both", "KeepBoth", "signal");
}
#[test]
fn keep_latest_per_item_with_tie() {
    fixture("keep_latest_per_item_with_tie", "KeepLatest", "latest");
}
#[test]
fn keep_remote() {
    fixture("keep_remote", "KeepRemote", "remote");
}
#[test]
fn keep_local() {
    fixture("keep_local", "KeepLocal", "local");
}

#[test]
fn conflict_review_checks_the_last_page_before_applying_any_choice() {
    if !wps_repair_pipe::child(
        "wps_conflict_review::conflict_review_checks_the_last_page_before_applying_any_choice",
    ) {
        return;
    }
    let h = Harness::new();
    let items = (0..65)
        .map(|n| {
            let name = format!("page-{n:02}.txt");
            let id = h.server.fixture_add_file(ROOT_ID, &name, b"original");
            (format!("Root/{name}"), id)
        })
        .collect::<Vec<_>>();
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    for (path, id) in &items {
        h.write_local(path, b"local change");
        h.server.fixture_update(*id, b"remote");
    }
    let last_id = items.last().unwrap().1;
    let state = h.server.state.clone();
    let mut prior = Value::Null;
    let mut signal = Value::Null;
    let mut local = Value::Null;
    let mut rows = Vec::new();
    wps_repair_pipe::watch(&mut sync, &h.state, move |kind, v| {
        match kind {
            EventKind::SyncError => panic!("unexpected failure {v}"),
            EventKind::SyncSummary => {
                assert_eq!(v["file_conflicts"], 65);
                assert_eq!(v["resolved_file_conflicts"], 0);
                signal = Value::Null;
                local = Value::Null;
                rows.clear();
            }
            EventKind::ProviderNotice
                if v["code"] == "conflict-items-v1" || v["code"] == "conflict-held-v1" =>
            {
                let p = &v["payload"];
                let page = p["items"].as_array().unwrap();
                assert_eq!(v["provider"], "cloudsync");
                assert_eq!(p["offset"], rows.len());
                if rows.is_empty() {
                    assert_eq!(v["code"], "conflict-items-v1");
                    assert_eq!(page.len(), 64);
                    signal = p["signal"].clone();
                } else {
                    assert_eq!(v["code"], "conflict-held-v1");
                    assert_eq!(p["signal"], signal);
                    assert_eq!(p["count"], 65);
                    assert_eq!(page.len(), 1);
                    local = p["local"].clone();
                }
                rows.extend(page.iter().map(|row| row["path"].clone()));
            }
            EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                assert_eq!(rows.len(), 65);
                assert_eq!(rows[0], "Root/page-00.txt");
                assert_eq!(rows[64], "Root/page-64.txt");
                if !prior.is_null() {
                    assert_ne!(signal, prior, "last page change must retire the old offer");
                    return true;
                }
                prior = signal.clone();
                {
                    let mut s = state_lock(&state);
                    let changed = s.nodes.get_mut(&last_id).unwrap();
                    changed.content = b"newest".to_vec();
                    changed.fver += 1;
                }
                wps_repair_pipe::signal("KeepLocal", local.as_str().unwrap());
            }
            _ => {}
        }
        false
    });
    for (path, id) in items {
        assert_eq!(h.read_local(&path), b"local change");
        let expected = if id == last_id { b"newest" } else { b"remote" };
        assert_eq!(h.server.node(id).unwrap().content, expected);
    }
    assert!(h.server.mutations().is_empty());
}

#[test]
fn changed_after_question_keeps_every_choice_pending() {
    if !wps_repair_pipe::child(
        "wps_conflict_review::changed_after_question_keeps_every_choice_pending",
    ) {
        return;
    }
    let h = Harness::new();
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    h.write_local("Root/hello.txt", b"old local");
    h.write_local("Root/docs/nested.txt", b"another local");
    h.server.fixture_update(201, b"old remote");
    h.server.fixture_update(203, b"another remote");
    let state = h.server.state.clone();
    let mut offer = Value::Null;
    let mut prior = Value::Null;
    wps_repair_pipe::watch(&mut sync, &h.state, move |kind, v| {
        match kind {
            EventKind::SyncError => panic!("unexpected failure {v}"),
            EventKind::ProviderNotice if v["code"] == "conflict-held-v1" => {
                offer = v["payload"].clone()
            }
            EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                assert_eq!(offer["count"], 2);
                if prior.is_object() {
                    assert_ne!(prior["signal"], offer["signal"]);
                    return true;
                }
                {
                    let mut s = state_lock(&state);
                    let changed = s.nodes.get_mut(&201).unwrap();
                    changed.content = b"new remote".to_vec();
                    changed.fver += 1;
                }
                wps_repair_pipe::signal("KeepLocal", offer["local"].as_str().unwrap());
                prior = offer.take();
            }
            _ => {}
        }
        false
    });
    assert_eq!(h.read_local("Root/hello.txt"), b"old local");
    assert_eq!(h.server.node(201).unwrap().content, b"new remote");
    assert_eq!(h.server.node(203).unwrap().content, b"another remote");
    assert!(h.server.mutations().is_empty());
}

#[test]
fn equal_edits_and_real_rename_skip_review_but_duplicate_bytes_do_not() {
    if !wps_repair_pipe::child(
        "wps_conflict_review::equal_edits_and_real_rename_skip_review_but_duplicate_bytes_do_not",
    ) {
        return;
    }
    let h = Harness::new();
    let id = h.server.fixture_add_file(ROOT_ID, "equal.txt", b"first");
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    h.write_local("Root/equal.txt", b"matched changes");
    h.server.fixture_update(id, b"matched changes");
    let parked = h.temp.path().join("outside.txt");
    fs::rename(h.root.join("Root/hello.txt"), &parked).unwrap();
    fs::copy(&parked, h.root.join("Root/different.txt")).unwrap();
    fs::rename(
        h.root.join("Root/docs/nested.txt"),
        h.root.join("Root/docs/renamed.txt"),
    )
    .unwrap();
    let mut missing = false;
    wps_repair_pipe::watch(&mut sync, &h.state, move |kind, v| {
        match kind {
            EventKind::SyncError => panic!("unexpected failure {v}"),
            EventKind::ProviderNotice if v["code"] == "repair-held-v1" => {
                assert_eq!(v["payload"]["count"], 1);
                assert_eq!(v["payload"]["items"][0]["path"], "Root/hello.txt");
                missing = true;
            }
            EventKind::SyncSummary => assert_eq!(v["file_conflicts"], 0),
            EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                assert!(missing);
                return true;
            }
            _ => {}
        }
        false
    });
    assert_eq!(h.server.rename_requests().len(), 1);
    assert_eq!(h.server.rename_requests()[0].1, 203);
    assert_eq!(h.server.child(ROOT_ID, "hello.txt").unwrap().id, 201);
    assert_eq!(h.read_local("Root/equal.txt"), b"matched changes");
    assert!(h.server.delete_requests().is_empty());
}
