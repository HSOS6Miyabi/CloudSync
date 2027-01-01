use cloudsync::remote_store::OpenStore;
use cloudsync::remote_store::Config;
use std::sync::{Arc,Barrier,atomic::{AtomicUsize,Ordering}};

#[ignore = "needs a storage server: CLOUDSYNC_MUTEX_TEST_CONFIG"]
#[test]
fn independent_remote_connections_exclude_competing_writers(){
    let path=std::env::var_os("CLOUDSYNC_MUTEX_TEST_CONFIG").expect("CLOUDSYNC_MUTEX_TEST_CONFIG");
    let config=Config::read(std::path::Path::new(&path)).unwrap();
    let first=config.open().unwrap();let second=config.open().unwrap();
    let guard=first.lock("cloudsync/test.lock").unwrap();
    assert!(second.lock("cloudsync/test.lock").is_err());
    guard.verify().unwrap();guard.release().unwrap();
    second.lock("cloudsync/test.lock").unwrap().release().unwrap();
    let start=Arc::new(Barrier::new(4));let acquired=Arc::new(Barrier::new(4));
    let count=Arc::new(AtomicUsize::new(0));
    std::thread::scope(|scope|{
        for _ in 0..4{
            let config=&config;let start=start.clone();let acquired=acquired.clone();let count=count.clone();
            scope.spawn(move||{
                let store=config.open().unwrap();start.wait();
                let guard=store.lock("cloudsync/test.lock");
                match &guard {Ok(_)=>{count.fetch_add(1,Ordering::SeqCst);},Err(error)=>eprintln!("Competing writer: {error:#}")}
                acquired.wait();
                if let Ok(guard)=guard{guard.verify().unwrap();guard.release().unwrap();}
            });
        }
    });
    assert_eq!(count.load(Ordering::SeqCst),1);
    first.lock("cloudsync/test.lock").unwrap().release().unwrap();
}

#[test]
fn writer_ownership_survives_process_boundaries() {
    use std::{env, fs, path::PathBuf, process::Command};
    const MODE: &str = "CLOUDSYNC_LOCK_PROCESS_MODE";
    const CONFIG: &str = "CLOUDSYNC_MUTEX_TEST_CONFIG";
    const LOCK: &str = "cloudsync/process-test.lock";
    let temp;
    let config_file = match env::var_os(CONFIG) {
        Some(path) => PathBuf::from(path),
        None => {
            temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("storage.json");
            let root = temp.path().join("repository");
            fs::write(&path, serde_json::to_vec(&serde_json::json!({
                "backend":"local", "processor_family":"cloudsync", "options":{"root": root}
            })).unwrap()).unwrap();
            path
        }
    };
    let config = Config::read(&config_file).unwrap();
    let store = config.open().unwrap();
    if let Ok(mode) = env::var(MODE) {
        match mode.as_str() {
            "busy" => assert!(store.lock(LOCK).is_err()),
            "abandon" => {
                let guard = store.lock(LOCK).unwrap();
                guard.verify().unwrap();
                // Model abrupt process termination without running the guard's destructor.
                std::process::exit(0);
            }
            _ => panic!("unexpected test mode: {mode}"),
        }
        return;
    }
    let child = |mode: &str| {
        let status = Command::new(env::current_exe().unwrap())
            .args(["--exact", "writer_ownership_survives_process_boundaries", "--nocapture"])
            .env(MODE, mode).env(CONFIG, &config_file).status().unwrap();
        assert!(status.success(), "writer subprocess {mode}: {status}");
    };
    let guard = store.lock(LOCK).unwrap();
    child("busy");
    guard.verify().unwrap();
    guard.release().unwrap();
    child("abandon");
    if config.backend != "local" {
        assert!(store.lock(LOCK).is_err());
        assert!(store.unlock(LOCK, false).is_err());
        store.unlock(LOCK, true).unwrap();
    }
    store.lock(LOCK).unwrap().release().unwrap();
}

#[ignore = "needs a storage server: CLOUDSYNC_MUTEX_TEST_CONFIG"]
#[test]
fn concurrent_webdav_directory_creation(){
    let path=std::env::var_os("CLOUDSYNC_MUTEX_TEST_CONFIG").expect("CLOUDSYNC_MUTEX_TEST_CONFIG");
    let config=Config::read(std::path::Path::new(&path)).unwrap();
    assert_eq!(config.backend,"webdav");
    let start=Arc::new(Barrier::new(12));
    std::thread::scope(|scope|{
        let mut workers=Vec::new();
        for _ in 0..12{
            let start=start.clone();
            let config=&config;
            workers.push(scope.spawn(move||{
                let store=config.open().unwrap();
                start.wait();
                store.mkdir("cloudsync/shared-directory").unwrap();
            }));
        }
        for worker in workers{worker.join().unwrap();}
    });
    let store=config.open().unwrap();
    store.put_bytes("cloudsync/shared-directory/probe",b"verified").unwrap();
    assert_eq!(store.read_all("cloudsync/shared-directory/probe").unwrap(),b"verified");
    store.delete_file("cloudsync/shared-directory/probe").unwrap();
}

#[ignore = "needs a storage server: CLOUDSYNC_MUTEX_TEST_CONFIG"]
#[test]
fn concurrent_sftp_directory_creation(){
    let path=std::env::var_os("CLOUDSYNC_MUTEX_TEST_CONFIG").expect("CLOUDSYNC_MUTEX_TEST_CONFIG");
    let config=Config::read(std::path::Path::new(&path)).unwrap();
    assert_eq!(config.backend,"sftp");
    let start=Arc::new(Barrier::new(4));
    std::thread::scope(|scope|{
        let mut workers=Vec::new();
        for _ in 0..4{
            let config=&config;
            let start=start.clone();
            workers.push(scope.spawn(move||{
                let store=config.open().unwrap();
                start.wait();
                store.mkdir("cloudsync/shared-sftp-directory").unwrap();
            }));
        }
        for worker in workers{worker.join().unwrap();}
    });
    let store=config.open().unwrap();
    store.put_bytes("cloudsync/shared-sftp-directory/probe",b"verified").unwrap();
    assert_eq!(store.read_all("cloudsync/shared-sftp-directory/probe").unwrap(),b"verified");
    store.delete_file("cloudsync/shared-sftp-directory/probe").unwrap();
}
