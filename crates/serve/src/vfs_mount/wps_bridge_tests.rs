use super::*;
use axum::body::to_bytes;
use axum::http::{HeaderValue, Method, Request};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use tower::ServiceExt;

#[derive(Clone, Debug)]
struct FNode {
    id: i64,
    group: i64,
    parent: i64,
    name: String,
    is_dir: bool,
    content: Vec<u8>,
    fver: i64,
    mtime: i64,
}

struct FState {
    nodes: HashMap<i64, FNode>,
    decoded: HashMap<i64, Vec<u8>>,
    next_id: i64,
    spaces: Vec<WpsSpace>,
    read_calls: Vec<(i64, u64, usize)>,
    delete_calls: Vec<i64>,
    fail_logical_size_once: bool,
    fail_reads_once: bool,
    fail_uploads_once: bool,
    fail_renames_once: bool,
}

/// In-memory WPS fake with the SDK's observable semantics: update uploads must
/// carry the current fver/fsize/fsha, names collide case-insensitively per
/// folder, and a folder delete is only accepted once explicitly empty.
struct FakeWps {
    state: Mutex<FState>,
    next: AtomicI64,
}

fn wps_err(status: u16, result: &str, message: &str) -> anyhow::Error {
    anyhow::Error::new(wps365_sdk::ApiError { status, result: result.to_owned(), message: message.to_owned() })
}

fn as_wps_file(n: &FNode) -> WpsFile {
    WpsFile {
        id: n.id,
        groupid: n.group,
        parentid: n.parent,
        fname: n.name.clone(),
        fsize: if n.is_dir { 0 } else { n.content.len() as i64 },
        ftype: if n.is_dir { "folder".into() } else { "file".into() },
        ctime: n.mtime,
        mtime: n.mtime,
        fver: n.fver,
        fsha: if n.is_dir { String::new() } else { format!("fsha-{}", n.fver) },
        deleted: false,
    }
}

impl FNode {
    fn fsha(&self) -> String {
        format!("fsha-{}", self.fver)
    }
    fn fsize(&self) -> i64 {
        if self.is_dir { 0 } else { self.content.len() as i64 }
    }
}

impl FakeWps {
    fn new(spaces: &[(i64, &str)]) -> Self {
        Self {
            state: Mutex::new(FState {
                nodes: HashMap::new(),
                decoded: HashMap::new(),
                next_id: 1000,
                spaces: spaces
                    .iter()
                    .map(|(group_id, name)| WpsSpace { kind: "team".into(), group_id: *group_id, company_id: 1, name: (*name).into(), root_folder_id: 0 })
                    .collect(),
                read_calls: Vec::new(),
                delete_calls: Vec::new(),
                fail_logical_size_once: false,
                fail_reads_once: false,
                fail_uploads_once: false,
                fail_renames_once: false,
            }),
            next: AtomicI64::new(1000),
        }
    }

    fn insert_node(&self, group: i64, parent: i64, name: &str, is_dir: bool, content: Vec<u8>) -> i64 {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let mut st = self.state.lock().unwrap();
        st.next_id = id + 1;
        st.nodes.insert(id, FNode { id, group, parent, name: name.to_owned(), is_dir, content, fver: 1, mtime: 1_700_000_000 + id });
        id
    }

    fn add_folder(&self, group: i64, parent: i64, name: &str) -> i64 {
        self.insert_node(group, parent, name, true, Vec::new())
    }

    fn add_file(&self, group: i64, parent: i64, name: &str, content: &[u8]) -> i64 {
        self.insert_node(group, parent, name, false, content.to_vec())
    }

    fn node(&self, id: i64) -> Option<FNode> {
        self.state.lock().unwrap().nodes.get(&id).cloned()
    }

    fn child(&self, parent: i64, name: &str) -> Option<FNode> {
        self.state.lock().unwrap().nodes.values().find(|n| n.parent == parent && n.name.eq_ignore_ascii_case(name)).cloned()
    }

    fn names(&self, group: i64, parent: i64) -> Vec<String> {
        let mut out: Vec<String> = self.state.lock().unwrap().nodes.values().filter(|n| n.group == group && n.parent == parent).map(|n| n.name.clone()).collect();
        out.sort();
        out
    }

    fn count(&self) -> usize {
        self.state.lock().unwrap().nodes.len()
    }

    fn read_calls(&self) -> Vec<(i64, u64, usize)> {
        self.state.lock().unwrap().read_calls.clone()
    }

    fn delete_calls(&self) -> Vec<i64> {
        self.state.lock().unwrap().delete_calls.clone()
    }

    fn replace_external(&self, id: i64, content: &[u8]) {
        let mut st = self.state.lock().unwrap();
        let n = st.nodes.get_mut(&id).expect("node exists");
        n.content = content.to_vec();
        n.fver += 1;
        n.mtime += 1;
    }

    fn delete_external(&self, id: i64) {
        self.state.lock().unwrap().nodes.remove(&id);
    }
}

fn same_name_other(st: &FState, group: i64, parent: i64, name: &str, except_id: i64) -> Option<i64> {
    st.nodes.iter().find(|(id, n)| **id != except_id && n.group == group && n.parent == parent && n.name.eq_ignore_ascii_case(name)).map(|(id, _)| *id)
}

impl WpsMountOps for FakeWps {
    fn list_spaces(&self) -> Result<Vec<WpsSpace>> {
        Ok(self.state.lock().unwrap().spaces.clone())
    }

    fn list_children(&self, group_id: i64, parent_id: i64) -> Result<Vec<WpsFile>> {
        let st = self.state.lock().unwrap();
        Ok(st
            .nodes
            .iter()
            .filter(|(_, n)| n.group == group_id && n.parent == parent_id)
            .map(|(id, n)| {
                let mut f = as_wps_file(n);
                f.id = *id;
                f
            })
            .collect())
    }

    fn metadata(&self, file_id: i64) -> Result<WpsFile> {
        let st = self.state.lock().unwrap();
        let n = st.nodes.get(&file_id).ok_or_else(|| wps_err(404, "fileNotExist", "metadata: file not found"))?;
        let mut f = as_wps_file(n);
        f.id = file_id;
        Ok(f)
    }

    fn transform_active(&self) -> bool {
        !self.state.lock().unwrap().decoded.is_empty()
    }

    fn logical_size(&self, _group_id: i64, file: &WpsFile) -> Result<u64> {
        let mut st = self.state.lock().unwrap();
        if st.fail_logical_size_once {
            st.fail_logical_size_once = false;
            return Err(wps_err(500, "decodeFailed", "simulated logical size failure"));
        }
        Ok(st.decoded.get(&file.id).map_or(file.fsize.max(0) as u64, |bytes| bytes.len() as u64))
    }

    fn read_range(&self, group_id: i64, file_id: i64, offset: u64, len: usize, expected_size: Option<u64>) -> Result<Vec<u8>> {
        let mut st = self.state.lock().unwrap();
        st.read_calls.push((file_id, offset, len));
        if st.fail_reads_once {
            st.fail_reads_once = false;
            return Err(wps_err(404, "fileNotExist", "simulated stale read"));
        }
        let n = st.nodes.get(&file_id).ok_or_else(|| wps_err(404, "fileNotExist", "read: file not found"))?;
        if n.is_dir {
            return Err(wps_err(400, "InvalidArgument", "read: is a folder"));
        }
        if n.group != group_id {
            return Err(wps_err(400, "InvalidArgument", "read: wrong group"));
        }
        let actual = n.content.len() as u64;
        if let Some(expected) = expected_size {
            if expected != actual {
                return Err(anyhow!("WPS range expected size {expected} differs from expected file size {actual}"));
            }
        }
        let content = st.decoded.get(&file_id).unwrap_or(&n.content);
        let start = offset as usize;
        if start >= content.len() {
            return Ok(Vec::new());
        }
        let end = (start + len).min(content.len());
        Ok(content[start..end].to_vec())
    }

    fn create_folder(&self, group_id: i64, parent_id: i64, name: &str) -> Result<WpsFile> {
        if name.is_empty() || name.contains('/') || name.contains('\\') {
            return Err(wps_err(400, "InvalidArgument", "invalid folder name"));
        }
        let mut st = self.state.lock().unwrap();
        if parent_id != 0 {
            let parent = st.nodes.get(&parent_id).ok_or_else(|| wps_err(404, "fileNotExist", "folder parent not found"))?;
            if !parent.is_dir || parent.group != group_id {
                return Err(wps_err(400, "InvalidArgument", "folder parent is not a folder in the group"));
            }
        }
        if let Some((id, _)) = st.nodes.iter().find(|(_, n)| n.group == group_id && n.parent == parent_id && n.name.eq_ignore_ascii_case(name)) {
            let existing = st.nodes.get(id).unwrap().clone();
            if !existing.is_dir {
                return Err(wps_err(409, "fileAlreadyExists", "a file exists with that name"));
            }
            let mut f = as_wps_file(&existing);
            f.id = *id;
            return Ok(f);
        }
        let id = st.next_id;
        st.next_id += 1;
        let mtime = 1_700_000_000 + id;
        st.nodes.insert(id, FNode { id, group: group_id, parent: parent_id, name: name.to_owned(), is_dir: true, content: Vec::new(), fver: 1, mtime });
        let mut f = as_wps_file(st.nodes.get(&id).unwrap());
        f.id = id;
        Ok(f)
    }

    fn upload_file(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<Option<WpsFile>> {
        let bytes = std::fs::read(source).context("read upload staging file")?;
        let mut st = self.state.lock().unwrap();
        if st.fail_uploads_once {
            st.fail_uploads_once = false;
            return Err(wps_err(409, "fileTaskDuplicated", "simulated transient upload conflict"));
        }
        if parent_id != 0 {
            let parent = st.nodes.get(&parent_id).ok_or_else(|| wps_err(404, "fileNotExist", "upload parent not found"))?;
            if !parent.is_dir || parent.group != group_id {
                return Err(wps_err(400, "InvalidArgument", "upload parent is not a folder in the group"));
            }
        }
        match existing {
            Some(e) => {
                let current = st.nodes.get(&e.id).ok_or_else(|| wps_err(404, "fileNotExist", "update target no longer exists"))?.clone();
                if current.fver != e.fver || current.fsize() != e.fsize || (!e.fsha.is_empty() && current.fsha() != e.fsha) {
                    return Err(anyhow!(
                        "WPS file version conflict before upload for {name}: target changed from fver {} to {}",
                        e.fver,
                        current.fver
                    ));
                }
                if current.is_dir || current.group != group_id || current.parent != parent_id || !current.name.eq_ignore_ascii_case(name) {
                    return Err(wps_err(409, "fileAlreadyExists", "update target identity changed"));
                }
                let n = st.nodes.get_mut(&e.id).unwrap();
                n.content = bytes;
                n.fver += 1;
                n.mtime += 1;
                let mut f = as_wps_file(n);
                f.id = e.id;
                Ok(Some(f))
            }
            None => {
                if let Some((other_id, _)) = st.nodes.iter().find(|(_, n)| n.group == group_id && n.parent == parent_id && n.name.eq_ignore_ascii_case(name)) {
                    return Err(wps_err(409, "fileAlreadyExists", &format!("new upload {name:?} collides with existing file id {other_id}")));
                }
                let id = st.next_id;
                st.next_id += 1;
                let mtime = 1_700_000_000 + id;
                st.nodes.insert(id, FNode { id, group: group_id, parent: parent_id, name: name.to_owned(), is_dir: false, content: bytes, fver: 1, mtime });
                let mut f = as_wps_file(st.nodes.get(&id).unwrap());
                f.id = id;
                Ok(Some(f))
            }
        }
    }

    fn rename(&self, group_id: i64, file_id: i64, new_name: &str) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        if st.fail_renames_once {
            st.fail_renames_once = false;
            return Err(wps_err(404, "fileNotExist", "simulated stale rename"));
        }
        let node = st.nodes.get(&file_id).cloned().ok_or_else(|| wps_err(404, "fileNotExist", "rename target not found"))?;
        if node.group != group_id {
            return Err(wps_err(400, "InvalidArgument", "rename: wrong group"));
        }
        if node.name == new_name {
            return Ok(());
        }
        if let Some(other) = same_name_other(&st, group_id, node.parent, new_name, file_id) {
            return Err(wps_err(409, "fileAlreadyExists", &format!("rename target already exists (id {other})")));
        }
        let n = st.nodes.get_mut(&file_id).unwrap();
        n.name = new_name.to_owned();
        n.fver += 1;
        n.mtime += 1;
        Ok(())
    }

    fn move_node(&self, source_group: i64, file_id: i64, target_group: i64, target_parent: i64) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let node = st.nodes.get(&file_id).cloned().ok_or_else(|| wps_err(404, "fileNotExist", "move target not found"))?;
        if node.group != source_group {
            return Err(wps_err(400, "InvalidArgument", "move: wrong source group"));
        }
        if target_parent != 0 {
            let parent = st.nodes.get(&target_parent).ok_or_else(|| wps_err(404, "fileNotExist", "move target parent not found"))?;
            if !parent.is_dir || parent.group != target_group {
                return Err(wps_err(400, "InvalidArgument", "move target parent is not a folder in the target group"));
            }
        }
        if let Some(other) = same_name_other(&st, target_group, target_parent, &node.name, file_id) {
            return Err(wps_err(409, "fileAlreadyExists", &format!("move target already exists (id {other})")));
        }
        let n = st.nodes.get_mut(&file_id).unwrap();
        n.group = target_group;
        n.parent = target_parent;
        n.fver += 1;
        n.mtime += 1;
        Ok(())
    }

    fn delete_node(&self, group_id: i64, file_id: i64) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let node = st.nodes.get(&file_id).cloned().ok_or_else(|| wps_err(404, "fileNotExist", "delete target not found"))?;
        if node.group != group_id {
            return Err(wps_err(400, "InvalidArgument", "delete: wrong group"));
        }
        if node.is_dir && st.nodes.values().any(|n| n.parent == node.id) {
            return Err(wps_err(409, "folderNotEmpty", "fake server requires an emptied folder before deleting it"));
        }
        st.delete_calls.push(file_id);
        st.nodes.remove(&file_id);
        Ok(())
    }
}

fn test_config(scope: &str, folders: &str) -> Config {
    let mut options = BTreeMap::new();
    if !scope.is_empty() {
        options.insert("scope".into(), scope.into());
    }
    if !folders.is_empty() {
        options.insert("folders".into(), folders.into());
    }
    Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options, credentials: BTreeMap::new() }
}

fn make_core(fake: &Arc<FakeWps>, scope: &str, folders: &str, remote_path: &str, read_only: bool) -> Result<WpsBridgeCore> {
    let ops: Arc<dyn WpsMountOps> = fake.clone();
    WpsBridgeCore::new(ops, &test_config(scope, folders), remote_path, read_only)
}

fn names(listing: &Value) -> Vec<String> {
    listing["entries"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap().to_owned()).collect()
}

fn temp_bytes(bytes: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("payload.bin");
    std::fs::write(&path, bytes).unwrap();
    (dir, path)
}

#[test]
fn drive_root_lists_spaces_and_ranges_are_bounded() {
    let fake = Arc::new(FakeWps::new(&[(7, "Team"), (3, "Personal")]));
    let docs = fake.add_folder(7, 0, "Docs");
    let content: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let id = fake.add_file(7, docs, "hello.bin", &content);
    let core = make_core(&fake, "drive", "", "", false).unwrap();

    // Root is a virtual directory of accessible spaces (sorted by label).
    assert_eq!(names(&core.list(".").unwrap()), vec!["Personal", "Team"]);
    assert_eq!(names(&core.list("").unwrap()), vec!["Personal", "Team"]);
    assert_eq!(names(&core.list("Team").unwrap()), vec!["Docs"]);
    let stat = core.stat("team/docs/HELLO.BIN").unwrap();
    assert_eq!(stat["name"], "hello.bin");
    assert_eq!(stat["size"], 10_000);
    assert_eq!(stat["is_dir"], false);
    assert_eq!(core.stat("Team/Docs").unwrap()["is_dir"], true);

    let got = core.read("Team/Docs/hello.bin", 4090, Some(100)).unwrap();
    assert_eq!(got, &content[4090..4190]);
    assert_eq!(fake.read_calls(), vec![(id, 4090, 100)]);
    assert!(core.read("Team/Docs/hello.bin", 100_000, None).unwrap().is_empty());

    for err in [
        core.stat("Team/missing").unwrap_err(),
        core.list("Team/missing").unwrap_err(),
        core.read("Team/missing", 0, None).unwrap_err(),
    ] {
        assert_eq!(err.status, StatusCode::NOT_FOUND, "{}", err.message);
    }
    assert_eq!(core.read("Team", 0, None).unwrap_err().status, StatusCode::BAD_REQUEST);
    assert_eq!(core.stat("").unwrap()["is_dir"], true);
}

fn transformed_file_with_size_failure() -> (Arc<FakeWps>, WpsBridgeCore) {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let id = fake.add_file(1, 0, "data.bin", b"zip");
    fake.state.lock().unwrap().decoded.insert(id, b"plaintext".to_vec());
    fake.state.lock().unwrap().fail_logical_size_once = true;
    let core = make_core(&fake, "drive", "", "Team", false).unwrap();
    (fake, core)
}

#[test]
fn logical_size_failure_on_stat() {
    let (_, core) = transformed_file_with_size_failure();
    assert_eq!(core.stat("data.bin").unwrap_err().status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(core.stat("data.bin").unwrap()["size"], 9);
}

#[test]
fn logical_size_failure_on_list() {
    let (_, core) = transformed_file_with_size_failure();
    assert_eq!(core.list(".").unwrap_err().status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(core.list(".").unwrap()["entries"][0]["size"], 9);
}

#[test]
fn logical_size_failure_on_read() {
    let (fake, core) = transformed_file_with_size_failure();
    assert_eq!(core.read("data.bin", 0, None).unwrap_err().status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(fake.read_calls().is_empty());
    assert_eq!(core.read("data.bin", 0, None).unwrap(), b"plaintext");
}

#[test]
fn logical_size_without_transforms_is_stored_size() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    fake.add_file(1, 0, "data.bin", b"raw");
    fake.state.lock().unwrap().fail_logical_size_once = true;
    let core = make_core(&fake, "drive", "", "Team", false).unwrap();
    assert_eq!(core.stat("data.bin").unwrap()["size"], 3);
    assert_eq!(core.list(".").unwrap()["entries"][0]["size"], 3);
    assert_eq!(core.read("data.bin", 0, None).unwrap(), b"raw");
}

#[test]
fn large_reads_loop_in_4mib_pieces_and_never_fetch_the_whole_file_at_once() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let content: Vec<u8> = (0..5_000_000u32).map(|i| (i % 239) as u8).collect();
    let id = fake.add_file(1, 0, "big.bin", &content);
    let core = make_core(&fake, "drive", "", "Team", false).unwrap();
    let got = core.read("big.bin", 0, None).unwrap();
    assert_eq!(got.len(), content.len());
    assert!(got == content);
    let calls = fake.read_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], (id, 0, MAX_RANGE_READ as usize));
    assert_eq!(calls[1], (id, MAX_RANGE_READ, content.len() - MAX_RANGE_READ as usize));
    assert!(calls.iter().all(|(_, _, len)| (*len as u64) <= MAX_RANGE_READ));

    // A mid-file request spanning the 4 MiB boundary is split as well.
    let a = MAX_RANGE_READ - 10;
    let slice = core.read("big.bin", a, Some(20)).unwrap();
    assert_eq!(slice, &content[a as usize..a as usize + 20]);
}

#[test]
fn stale_cache_refreshes_on_read_after_external_update_and_recreate() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let id = fake.add_file(1, docs, "data.bin", &[1u8; 100]);
    let core = make_core(&fake, "drive", "", "", false).unwrap();
    assert_eq!(core.read("Team/Docs/data.bin", 0, Some(10)).unwrap(), vec![1u8; 10]);

    // External update to a shorter version: cached fsize 100 makes the first
    // range read fail its expected-size check; the bridge refreshes and serves
    // the new 8-byte version.
    fake.replace_external(id, &[2u8; 8]);
    assert_eq!(core.read("Team/Docs/data.bin", 0, Some(10)).unwrap(), vec![2u8; 8]);

    // External delete + recreate under the same name with a new id.
    fake.delete_external(id);
    let new_id = fake.add_file(1, docs, "data.bin", &[3u8; 6]);
    assert_ne!(new_id, id);
    assert_eq!(core.read("Team/Docs/data.bin", 0, Some(10)).unwrap(), vec![3u8; 6]);
    assert_eq!(core.stat("Team/Docs/data.bin").unwrap()["size"], 6);
}

#[test]
fn stat_cache_miss_refreshes_once_for_external_creates() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let core = make_core(&fake, "drive", "", "", false).unwrap();
    assert_eq!(names(&core.list("Team/Docs").unwrap()), Vec::<String>::new());
    fake.add_file(1, docs, "new.txt", b"fresh");
    let stat = core.stat("Team/Docs/new.txt").unwrap();
    assert_eq!(stat["size"], 5);
    assert_eq!(names(&core.list("Team/Docs").unwrap()), vec!["new.txt"]);
}

#[test]
fn write_new_update_overwrite_and_conflict_semantics() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let core = make_core(&fake, "drive", "", "", false).unwrap();

    let (_d1, p1) = temp_bytes(b"first version");
    core.write_file("Team/Docs/new.txt", &p1, false, Some(13)).unwrap();
    let stored = fake.child(docs, "new.txt").unwrap();
    assert_eq!(stored.content, b"first version");
    assert_eq!(core.read("Team/Docs/new.txt", 0, None).unwrap(), b"first version");

    // Create-new over an existing file conflicts; overwrite updates in place.
    let (_d2, p2) = temp_bytes(b"second");
    assert_eq!(core.write_file("Team/Docs/new.txt", &p2, false, Some(6)).unwrap_err().status, StatusCode::CONFLICT);
    core.write_file("Team/Docs/new.txt", &p2, true, Some(6)).unwrap();
    let stored = fake.child(docs, "new.txt").unwrap();
    assert_eq!(stored.content, b"second");
    assert_eq!(stored.fver, 2);
    assert_eq!(stored.name, "new.txt");

    // Writing over a folder conflicts; missing parent is not found.
    assert_eq!(core.write_file("Team/Docs", &p2, true, Some(6)).unwrap_err().status, StatusCode::CONFLICT);
    assert_eq!(core.write_file("Team/Missing/x.txt", &p2, false, Some(6)).unwrap_err().status, StatusCode::NOT_FOUND);
    // The drive root is virtual: a direct child cannot be created there.
    assert_eq!(core.write_file("root.txt", &p2, false, Some(6)).unwrap_err().status, StatusCode::FORBIDDEN);
    assert_eq!(core.mkdir("rootdir").unwrap_err().status, StatusCode::FORBIDDEN);
    // Zero-byte files are supported.
    let (_d3, p3) = temp_bytes(b"");
    core.write_file("Team/Docs/empty.txt", &p3, false, Some(0)).unwrap();
    assert_eq!(core.stat("Team/Docs/empty.txt").unwrap()["size"], 0);
    assert!(core.read("Team/Docs/empty.txt", 0, None).unwrap().is_empty());
}

#[test]
fn upload_conflicts_and_transient_errors_refresh_and_retry_once() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let id = fake.add_file(1, docs, "data.bin", b"old");
    let core = make_core(&fake, "drive", "", "", false).unwrap();

    // A transient conflict on update: retry re-lists and updates.
    fake.state.lock().unwrap().fail_uploads_once = true;
    let (_d1, p1) = temp_bytes(b"updated");
    core.write_file("Team/Docs/data.bin", &p1, true, Some(7)).unwrap();
    let n = fake.node(id).unwrap();
    assert_eq!(n.content, b"updated");
    assert_eq!(n.fver, 2);

    // A concurrent external update between the cached snapshot and the
    // commit is detected as a version conflict; refresh retries as update.
    fake.replace_external(id, b"external");
    let (_d2, p2) = temp_bytes(b"ours");
    core.write_file("Team/Docs/data.bin", &p2, true, Some(4)).unwrap();
    assert_eq!(fake.node(id).unwrap().content, b"ours");

    // A conflicting write without overwrite stays a conflict.
    let (_d3, p3) = temp_bytes(b"x");
    assert_eq!(core.write_file("Team/Docs/data.bin", &p3, false, Some(1)).unwrap_err().status, StatusCode::CONFLICT);

    // Transient conflict on a brand-new upload also retries.
    fake.state.lock().unwrap().fail_uploads_once = true;
    core.write_file("Team/Docs/fresh.txt", &p3, false, Some(1)).unwrap();
    assert_eq!(fake.child(docs, "fresh.txt").unwrap().content, b"x");
}

#[test]
fn mkdir_is_idempotent_and_recursive_delete_empties_children_first() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let sub = fake.add_folder(1, docs, "Sub");
    let leaf = fake.add_file(1, sub, "leaf.txt", b"leaf");
    let root_file = fake.add_file(1, docs, "root.txt", b"root");
    let core = make_core(&fake, "drive", "", "", false).unwrap();

    core.mkdir("Team/Docs").unwrap(); // existing dir: idempotent
    core.mkdir("Team/Docs/Other").unwrap();
    let other = fake.child(docs, "Other").unwrap();
    assert!(other.is_dir);
    core.mkdir("Team/Docs/Other").unwrap(); // still fine

    core.remove("Team/Docs").unwrap();
    assert!(fake.node(docs).is_none());
    assert!(fake.node(sub).is_none());
    assert!(fake.node(leaf).is_none());
    assert!(fake.node(root_file).is_none());
    // The fake refuses deleting a non-empty folder, proving that children
    // were removed explicitly before the folder itself.
    let deletes = fake.delete_calls();
    let pos_leaf = deletes.iter().position(|id| *id == leaf).expect("leaf delete");
    let pos_root = deletes.iter().position(|id| *id == root_file).expect("root file delete");
    let pos_folder = deletes.iter().position(|id| *id == docs).expect("folder delete");
    assert!(pos_leaf < pos_folder && pos_root < pos_folder);
    assert_eq!(fake.count(), 0);

    assert_eq!(core.remove("Team/Docs").unwrap_err().status, StatusCode::NOT_FOUND);
    // Virtual top-level space and the root itself cannot be removed.
    assert_eq!(core.remove("Team").unwrap_err().status, StatusCode::FORBIDDEN);
    assert_eq!(core.remove("").unwrap_err().status, StatusCode::FORBIDDEN);
}

#[test]
fn stale_remove_of_a_cached_file_is_idempotent_and_invalidates_cache() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let id = fake.add_file(1, docs, "gone.txt", b"bye");
    let core = make_core(&fake, "drive", "", "", false).unwrap();
    assert_eq!(names(&core.list("Team/Docs").unwrap()), vec!["gone.txt"]);
    fake.delete_external(id);
    core.remove("Team/Docs/gone.txt").unwrap();
    assert!(names(&core.list("Team/Docs").unwrap()).is_empty());
}

#[test]
fn rename_move_and_collision_semantics() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let a = fake.add_folder(1, docs, "A");
    let b = fake.add_folder(1, docs, "B");
    let x = fake.add_file(1, docs, "x.txt", b"X");
    let _y = fake.add_file(1, docs, "y.txt", b"Y");
    let a_child = fake.add_file(1, a, "inner.txt", b"inner");
    let _b_child = fake.add_file(1, b, "b.txt", b"b");
    let core = make_core(&fake, "drive", "", "Team/Docs", false).unwrap();

    // Same-folder rename.
    core.rename("x.txt", "renamed.txt").unwrap();
    assert_eq!(fake.node(x).unwrap().name, "renamed.txt");
    assert!(names(&core.list(".").unwrap()).contains(&"renamed.txt".to_owned()));

    // Case-only rename (target lookup resolves to the source object).
    core.rename("renamed.txt", "RENAMED.TXT").unwrap();
    assert_eq!(fake.node(x).unwrap().name, "RENAMED.TXT");
    assert!(names(&core.list(".").unwrap()).contains(&"RENAMED.TXT".to_owned()));

    // Cross-directory move: rename to the new leaf name, then move.
    core.rename("RENAMED.TXT", "B/moved.txt").unwrap();
    let moved = fake.child(b, "moved.txt").unwrap();
    assert_eq!(moved.content, b"X");
    assert!(fake.child(docs, "RENAMED.TXT").is_none());

    // Moving a directory into another directory keeps the subtree.
    core.rename("A", "B/A").unwrap();
    let moved_a = fake.child(b, "A").unwrap();
    assert!(moved_a.is_dir);
    assert_eq!(fake.node(a_child).unwrap().parent, moved_a.id);
    assert!(core.read("B/A/inner.txt", 0, None).unwrap() == b"inner");

    // File replacing a file: destination content is replaced, source gone.
    core.rename("y.txt", "B/moved.txt").unwrap();
    assert_eq!(fake.child(b, "moved.txt").unwrap().content, b"Y");
    assert!(fake.child(docs, "y.txt").is_none());

    // File vs directory, and non-empty directory replacement conflicts.
    core.mkdir("empty-target").unwrap();
    let empty_target = fake.child(docs, "empty-target").unwrap();
    core.mkdir("d1").unwrap();
    core.mkdir("d2").unwrap();
    core.write_file("d1/inside.txt", &temp_bytes(b"inside").1, false, Some(6)).unwrap();
    core.write_file("d2/other.txt", &temp_bytes(b"other").1, false, Some(5)).unwrap();
    assert_eq!(core.rename("d1", "d2").unwrap_err().status, StatusCode::CONFLICT);
    assert!(fake.node(empty_target.id).is_some());
    // A file cannot replace a directory.
    core.write_file("plain.txt", &temp_bytes(b"p").1, false, Some(1)).unwrap();
    assert_eq!(core.rename("plain.txt", "empty-target").unwrap_err().status, StatusCode::CONFLICT);
    // An empty directory target can be replaced by a directory.
    let d1 = fake.child(docs, "d1").unwrap();
    core.rename("d1", "empty-target").unwrap();
    let replaced = fake.child(docs, "empty-target").unwrap();
    assert!(replaced.is_dir);
    assert_eq!(replaced.id, d1.id);
    assert!(fake.child(docs, "d1").is_none());
    assert!(fake.node(empty_target.id).is_none());

    // Moving a folder into its own subtree is refused before any mutation.
    core.mkdir("B/A/child").unwrap();
    assert_eq!(core.rename("B/A", "B/A/child/A").unwrap_err().status, StatusCode::CONFLICT);
    assert_eq!(fake.node(a_child).unwrap().parent, moved_a.id);
}

#[test]
fn stale_rename_retries_after_refresh() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let id = fake.add_file(1, docs, "a.txt", b"a");
    let core = make_core(&fake, "drive", "", "Team/Docs", false).unwrap();
    fake.state.lock().unwrap().fail_renames_once = true;
    core.rename("a.txt", "b.txt").unwrap();
    assert_eq!(fake.node(id).unwrap().name, "b.txt");
    assert_eq!(names(&core.list(".").unwrap()), vec!["b.txt"]);
}

#[test]
fn cross_directory_replace_is_safe_when_source_old_name_collides() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let b = fake.add_folder(1, 0, "B");
    let source = fake.add_file(1, docs, "a.txt", b"source-new");
    let collide = fake.add_file(1, b, "a.txt", b"destination-other");
    let target = fake.add_file(1, b, "b.txt", b"destination-old");
    let core = make_core(&fake, "drive", "", "Team", false).unwrap();
    core.rename("Docs/a.txt", "B/b.txt").unwrap();
    assert_eq!(fake.node(source).unwrap().content, b"source-new");
    assert_eq!(fake.node(source).unwrap().name, "b.txt");
    assert!(fake.node(target).is_none(), "old destination should be replaced");
    assert_eq!(fake.node(collide).unwrap().content, b"destination-other");
    assert!(names(&core.list("B").unwrap()).iter().all(|n| !n.starts_with("cloudsync-move-")));
}

#[test]
fn remove_resolves_fresh_and_does_not_delete_externally_moved_node() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let b = fake.add_folder(1, 0, "B");
    let id = fake.add_file(1, docs, "stale.txt", b"x");
    let core = make_core(&fake, "drive", "", "Team", false).unwrap();
    // Populate the 2-second path cache, then move the node externally.
    assert_eq!(core.stat("Docs/stale.txt").unwrap()["name"], "stale.txt");
    {
        let mut st = fake.state.lock().unwrap();
        let node = st.nodes.get_mut(&id).unwrap();
        node.parent = b;
        node.name = "moved.txt".into();
    }
    // The stale cached path is gone; remove is an idempotent no-op and must
    // not delete the object after it moved to B/moved.txt.
    core.remove("Docs/stale.txt").unwrap();
    assert_eq!(fake.node(id).unwrap().content, b"x");
    assert!(fake.child(b, "moved.txt").is_some());
}

#[test]
fn read_only_mode_serves_reads_and_rejects_every_mutation() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    fake.add_file(1, docs, "keep.txt", b"keep");
    let core = make_core(&fake, "folders", "1:0", "", true).unwrap();
    assert_eq!(names(&core.list(".").unwrap()), vec!["Docs"]);
    assert_eq!(core.read("Docs/keep.txt", 0, None).unwrap(), b"keep");

    let (_d, p) = temp_bytes(b"new");
    assert_eq!(core.write_file("Docs/new.txt", &p, false, Some(3)).unwrap_err().status, StatusCode::FORBIDDEN);
    assert_eq!(core.mkdir("newdir").unwrap_err().status, StatusCode::FORBIDDEN);
    assert_eq!(core.remove("Docs/keep.txt").unwrap_err().status, StatusCode::FORBIDDEN);
    assert_eq!(core.rename("Docs/keep.txt", "Docs/renamed.txt").unwrap_err().status, StatusCode::FORBIDDEN);
    assert_eq!(fake.count(), 2);

    // A read-only mount requires its subpath to already exist.
    assert!(make_core(&fake, "drive", "", "Team/Missing", true).is_err());
    let existing = make_core(&fake, "drive", "", "Team/Docs", true).unwrap();
    assert_eq!(existing.read("keep.txt", 0, None).unwrap(), b"keep");
}

#[test]
fn scope_and_subpaths_map_to_the_right_roots() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team"), (2, "Personal")]));
    let docs = fake.add_folder(1, 0, "Docs");
    fake.add_file(1, docs, "note.txt", b"note");
    fake.add_file(2, 0, "mine.txt", b"mine");

    // A single selected folder is mounted directly: writes at the root work.
    let core = make_core(&fake, "folders", &format!("1:{docs}"), "", false).unwrap();
    assert_eq!(names(&core.list(".").unwrap()), vec!["note.txt"]);
    let (_d, p) = temp_bytes(b"new");
    core.write_file("top.txt", &p, false, Some(3)).unwrap();
    assert!(fake.child(docs, "top.txt").is_some());
    assert!(core.read("note.txt", 0, None).unwrap() == b"note");

    // Multiple selections appear as a virtual root of real folder roots.
    let core = make_core(&fake, "folders", &format!("1:{docs},2:0"), "", false).unwrap();
    assert_eq!(names(&core.list(".").unwrap()), vec!["Docs", "Personal"]);
    assert_eq!(names(&core.list("Docs").unwrap()), vec!["note.txt", "top.txt"]);
    assert_eq!(names(&core.list("Personal").unwrap()), vec!["mine.txt"]);
    assert_eq!(core.write_file("top2.txt", &p, false, Some(3)).unwrap_err().status, StatusCode::FORBIDDEN);
    core.write_file("Personal/top2.txt", &p, false, Some(3)).unwrap();
    assert!(fake.names(2, 0).contains(&"top2.txt".to_owned()));
    assert_eq!(core.read("Personal/mine.txt", 0, None).unwrap(), b"mine");

    // Subpath under a virtual root: existing folder resolves directly.
    let core = make_core(&fake, "drive", "", "Team/Docs", false).unwrap();
    assert_eq!(names(&core.list(".").unwrap()), vec!["note.txt", "top.txt"]);
    // Missing trailing components are created on a writable mount.
    let core = make_core(&fake, "drive", "", "Team/Docs/New/Nested", false).unwrap();
    let created = fake.child(docs, "New").unwrap();
    assert!(created.is_dir);
    assert!(core.list(".").unwrap()["entries"].as_array().unwrap().is_empty());
    // ... but unknown top-level names cannot be created implicitly.
    assert!(make_core(&fake, "drive", "", "NoSuchSpace/Docs", false).is_err());
    // A file cannot be used as a mount root.
    assert!(make_core(&fake, "drive", "", "Team/Docs/note.txt", false).is_err());

    // Duplicate space labels are made unique and the alias resolves.
    let dup = Arc::new(FakeWps::new(&[(9, "Team"), (8, "Team")]));
    dup.add_file(9, 0, "nine.txt", b"9");
    dup.add_file(8, 0, "eight.txt", b"8");
    let core = make_core(&dup, "drive", "", "", false).unwrap();
    assert_eq!(names(&core.list("").unwrap()), vec!["Team", "Team (2)"]);
    assert_eq!(names(&core.list("Team (2)").unwrap()), vec!["eight.txt"]);
    assert_eq!(names(&core.list("Team").unwrap()), vec!["nine.txt"]);
}

#[test]
fn cross_space_move_updates_group_and_parent() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team"), (2, "Personal")]));
    let docs = fake.add_folder(1, 0, "Docs");
    let id = fake.add_file(1, docs, "move-me.txt", b"data");
    let core = make_core(&fake, "drive", "", "", false).unwrap();
    core.rename("Team/Docs/move-me.txt", "Personal/renamed.txt").unwrap();
    let n = fake.node(id).unwrap();
    assert_eq!((n.group, n.parent, n.name.as_str()), (2, 0, "renamed.txt"));
    assert_eq!(core.read("Personal/renamed.txt", 0, None).unwrap(), b"data");
    assert!(core.stat("Team/Docs/move-me.txt").is_err());
}

#[test]
fn bridge_token_is_checked() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let core = make_core(&fake, "drive", "", "", false).unwrap();
    let mut headers = HeaderMap::new();
    assert_eq!(check_auth(&headers, &core).unwrap_err().status, StatusCode::UNAUTHORIZED);
    headers.insert("X-CloudSync-VFS-Token", HeaderValue::from_static("wrong"));
    assert_eq!(check_auth(&headers, &core).unwrap_err().status, StatusCode::UNAUTHORIZED);
    let mut bad = core.token.clone();
    bad.pop();
    bad.push(if core.token.ends_with('a') { 'b' } else { 'a' });
    headers.insert("X-CloudSync-VFS-Token", HeaderValue::from_str(&bad).unwrap());
    assert_eq!(check_auth(&headers, &core).unwrap_err().status, StatusCode::UNAUTHORIZED);
    headers.insert("X-CloudSync-VFS-Token", HeaderValue::from_str(&core.token).unwrap());
    check_auth(&headers, &core).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_protocol_matches_the_go_helper_bridge_contract() {
    let fake = Arc::new(FakeWps::new(&[(1, "Team")]));
    let docs = fake.add_folder(1, 0, "Docs");
    fake.add_file(1, docs, "hello.txt", b"hello bridged WPS");
    let core = Arc::new(make_core(&fake, "drive", "", "", false).unwrap());
    let token = core.token.clone();
    let app = build_router(core);

    // Missing token is rejected.
    let resp = app
        .clone()
        .oneshot(Request::builder().method(Method::POST).uri("/vfs/list").header("content-type", "application/json").body(Body::from(r#"{"path":"."}"#)).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let request = |method: Method, uri: &str, body: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("X-CloudSync-VFS-Token", token.clone())
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    // The helper addresses the mount root as ".".
    let resp = app.clone().oneshot(request(Method::POST, "/vfs/list", r#"{"path":"."}"#)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(names(&body), vec!["Team"]);

    let resp = app.clone().oneshot(request(Method::POST, "/vfs/stat", r#"{"path":"Team/Docs/hello.txt"}"#)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(body["size"], 17);

    let resp = app.clone().oneshot(request(Method::GET, "/vfs/read?path=Team/Docs/hello.txt&offset=6&length=7", "")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(to_bytes(resp.into_body(), 1 << 20).await.unwrap().as_ref(), b"bridged");

    let resp = app.clone().oneshot(request(Method::POST, "/vfs/mkdir", r#"{"path":"Team/Docs/web"}"#)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(fake.child(docs, "web").is_some());
    let resp = app.clone().oneshot(request(Method::POST, "/vfs/rename", r#"{"old":"Team/Docs/hello.txt","new":"Team/Docs/web/hi.txt"}"#)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(fake.child(docs, "web").is_some());
    let resp = app.clone().oneshot(request(Method::POST, "/vfs/close", r#"{}"#)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
