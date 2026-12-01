#![cfg(windows)]
use cloudsync::cloud;
use std::{fs, path::PathBuf, thread};

fn cycle(root: PathBuf) {
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    for _ in 0..3 {
        let provider = cloud::Provider::start(
            &root,
            "http://127.0.0.1:9".into(),
            "shell-lifetime-test-token".into(),
        ).unwrap();
        assert!(cloud::owned_root(&root).unwrap());
        if std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() == Ok("1") {
            assert!(cloud::explorer_registered(&root).unwrap());
        }
        drop(provider);
        let unregister_root = root.clone();
        thread::spawn(move || cloud::unregister(&unregister_root).unwrap()).join().unwrap();
        assert!(!cloud::owned_root(&root).unwrap());
        assert!(!cloud::explorer_registered(&root).unwrap());
    }
}

#[test]
fn repeated_registration_across_threads() {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1") { return; }
    let directory = tempfile::tempdir().unwrap();
    cycle(directory.path().join("sequential"));
    let workers: Vec<_> = (0..3).map(|index| {
        let root = directory.path().join(format!("concurrent-{index}"));
        thread::spawn(move || cycle(root))
    }).collect();
    for worker in workers { worker.join().unwrap(); }
}
