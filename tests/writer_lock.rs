use cloudsync::remote_store::{Config, WriterLock, writer_status, unlock_writer};
use std::{collections::BTreeMap, fs, path::Path, process::{Command, Stdio}, time::{Duration, Instant}};

fn child(config: &Path, action: &str, result: &Path) {
    let mut process = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "writer_lock_child", "--nocapture"])
        .env("CLOUDSYNC_LOCK_CHILD_CONFIG", config)
        .env("CLOUDSYNC_LOCK_CHILD_ACTION", action)
        .env("CLOUDSYNC_LOCK_CHILD_RESULT", result)
        .stdin(Stdio::null()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = process.try_wait().unwrap() { assert!(status.success(), "writer subprocess failed: {status}"); break; }
        if Instant::now() >= deadline { let _ = process.kill(); let _ = process.wait(); panic!("writer subprocess timed out"); }
        std::thread::sleep(Duration::from_millis(25));
    }
}
#[test]
fn writer_lock_child() {
    let Ok(path) = std::env::var("CLOUDSYNC_LOCK_CHILD_CONFIG") else { return };
    let config = Config::read(Path::new(&path)).unwrap();
    let store = config.open().unwrap();
    match std::env::var("CLOUDSYNC_LOCK_CHILD_ACTION").unwrap().as_str() {
        "contend" => { assert!(WriterLock::acquire(&config, &store, "subprocess contender").is_err()); }
        "abandon" => {
            let lock = WriterLock::acquire(&config, &store, "interrupted subprocess").unwrap();
            fs::write(std::env::var("CLOUDSYNC_LOCK_CHILD_RESULT").unwrap(), &lock.info().owner).unwrap();
            std::process::exit(0);
        }
        _ => panic!("invalid writer subprocess action"),
    }
}
fn exercise(config_path: &Path) {
    let directory = tempfile::tempdir().unwrap();
    let result = directory.path().join("owner");
    let config = Config::read(config_path).unwrap();
    let store = config.open().unwrap();
    let first = WriterLock::acquire(&config, &store, "first writer").unwrap();
    assert_eq!(writer_status(&store).unwrap().owner.unwrap().owner, first.info().owner);
    child(config_path, "contend", &result);
    assert!(unlock_writer(&store, Some(&first.info().owner), false, false).is_err());
    let previous = first.info().owner.clone();
    drop(first);
    assert!(!writer_status(&store).unwrap().locked);
    let next = WriterLock::acquire(&config, &store, "second writer").unwrap();
    assert_ne!(next.info().owner, previous);
    drop(next);
    child(config_path, "abandon", &result);
    let abandoned = fs::read_to_string(&result).unwrap();
    assert_eq!(writer_status(&store).unwrap().owner.unwrap().owner, abandoned);
    if config.backend == "local" {
        let recovered = WriterLock::acquire(&config, &store, "local recovery").unwrap();
        drop(recovered);
    } else {
        assert!(WriterLock::acquire(&config, &store, "remote recovery").is_err());
        assert!(unlock_writer(&store, Some(&uuid::Uuid::new_v4().to_string()), false, true).is_err());
        assert!(unlock_writer(&store, None, true, true).is_err());
        unlock_writer(&store, Some(&abandoned), false, true).unwrap();
    }
    assert!(!writer_status(&store).unwrap().locked);
    drop(WriterLock::acquire(&config, &store, "final writer").unwrap());
    assert!(!writer_status(&store).unwrap().locked);
}
#[test]
fn local_writer_process_lifecycle() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config { backend: "local".into(), options: BTreeMap::from([("root".into(), directory.path().join("repository").to_string_lossy().into_owned())]), credentials: BTreeMap::new() };
    let path = directory.path().join("storage.json");
    fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    exercise(&path);
}
#[test]
fn remote_writer_process_lifecycle() {
    let Ok(path) = std::env::var("CLOUDSYNC_LOCK_TEST_CONFIG") else { return };
    exercise(Path::new(&path));
}
