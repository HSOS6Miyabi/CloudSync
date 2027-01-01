//! CloudSync's own client against CloudSync's own service.
use cloudsync::remote_store::{Config, OpenStore};
use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

const PASSWORD: &str = "synthetic-serve-password";
struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn cloudsync() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cloudsync"))
}

/// Serves the folder `share` and returns one client configuration per protocol.
fn serve(folder: &Path) -> (Service, Vec<(&'static str, PathBuf)>) {
    let share = folder.join("share");
    std::fs::create_dir(&share).unwrap();
    let storage = folder.join("serve.json");
    std::fs::write(&storage, serde_json::json!({
        "backend": "local", "processor_family": "cloudsync", "options": {"root": share},
    }).to_string()).unwrap();
    serve_storage(folder, &storage)
}

fn serve_storage(folder: &Path, storage: &Path) -> (Service, Vec<(&'static str, PathBuf)>) {
    let write = |name: &str, value: serde_json::Value| {
        let path = folder.join(name);
        std::fs::write(&path, value.to_string()).unwrap();
        path
    };
    let mut service = Service(cloudsync()
        .args(["serve", "--listen", "127.0.0.1:0", "--storage"]).arg(storage)
        .arg("--state").arg(folder.join("serve-state"))
        .env("CLOUDSYNC_SERVE_PASSWORD", PASSWORD)
        .stderr(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap());
    let mut log = BufReader::new(service.0.stderr.take().unwrap()).lines();
    let url = log.by_ref().map(|line| line.unwrap())
        .find_map(|line| line.split_whitespace().find(|word| word.starts_with("http://127.0.0.1:")).map(|url| url.trim_end_matches('/').to_owned()))
        .expect("the service names its address");
    std::thread::spawn(move || log.for_each(drop));
    let clients = vec![
        ("s3", write("s3.json", serde_json::json!({
            "backend": "s3", "processor_family": "cloudsync",
            "options": {"endpoint": url, "bucket": "cloudsync", "region": "us-east-1", "access_key_id": "admin", "secret_access_key": PASSWORD, "multipart_part_mib": "5"},
        }))),
        ("webdav", write("webdav.json", serde_json::json!({
            "backend": "webdav", "processor_family": "cloudsync",
            "options": {"endpoint": format!("{url}/dav"), "username": "admin", "password": PASSWORD},
        }))),
    ];
    (service, clients)
}

/// The file system or another device can require another name than the client
/// uses: `_csdot_.env` is `.env`, `setup.exe.clsy` is `setup.exe`.
#[test]
fn every_name_makes_the_round_trip() {
    let folder = tempfile::tempdir().unwrap();
    let (_service, clients) = serve(folder.path());
    let content: Vec<u8> = (0..1_500_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut wrong = Vec::new();
    for (protocol, config) in &clients {
        let store = Config::read(config).unwrap().open().unwrap();
        let connection_test = format!(".cloudsync-connection-test-{}", "9a".repeat(16));
        for name in [&connection_test, ".gitignore", "plain.bin", "folder.d/.env", "archive.clsy"] {
            if let Some((parent, _)) = name.split_once('/') { let _ = store.mkdir(parent); }
            let steps = || -> anyhow::Result<()> {
                store.put_bytes(name, &content)?;
                anyhow::ensure!(store.stat(name)?.is_some_and(|stat| stat.size == content.len() as u64), "size");
                anyhow::ensure!(store.read_all(name)? == content, "content");
                anyhow::ensure!(store.read(name, 1_000_000, 300_000)? == content[1_000_000..1_300_000], "range");
                store.delete_file(name)?;
                anyhow::ensure!(store.stat(name)?.is_none(), "still there");
                Ok(())
            };
            if let Err(error) = steps() { wrong.push(format!("{protocol} {name}: {error:#}")); }
        }
        let share = folder.path().join("share");
        for (stored, name) in [("_csdot_.env", ".env"), ("setup.exe.clsy", "setup.exe"), ("plain.exe", "plain.exe")] {
            std::fs::write(share.join(stored), &content).unwrap();
            match store.read_all(name) {
                Ok(read) if read == content => {}
                other => wrong.push(format!("{protocol} {name} stored as {stored}: {:?}", other.map(|read| read.len()))),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_connection_test_accepts_the_own_service() {
    let folder = tempfile::tempdir().unwrap();
    let (_service, clients) = serve(folder.path());
    for (protocol, config) in clients {
        let output = cloudsync().args(["storage-test", "--write", "--storage"]).arg(config).output().unwrap();
        assert!(output.status.success(), "{protocol}: {}", String::from_utf8_lossy(&output.stderr));
    }
    assert!(std::fs::read_dir(folder.path().join("share")).unwrap().next().is_none(), "the connection test left something behind");
}

/// A service in front of an S3 storage sends downloads there and lets it
/// assemble large uploads. Both must use the name the file is stored under.
#[test]
fn a_service_in_front_of_s3_finds_what_it_stored() {
    let (storage, folder) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (_storage, upstream) = serve(storage.path());
    let (_service, clients) = serve_storage(folder.path(), &upstream[0].1);
    let large: Vec<u8> = (0..11_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let source = folder.path().join("large");
    std::fs::write(&source, &large).unwrap();
    let stores: Vec<_> = clients.iter().map(|(protocol, config)| (protocol, Config::read(config).unwrap().open().unwrap())).collect();
    // The service does not move files on S3, which a WebDAV upload needs.
    let writer = &stores[0].1;
    let mut wrong = Vec::new();
    for name in ["large.bin", ".large", "large.clsy"] {
        let read = |expected: &[u8], wrong: &mut Vec<String>| for (protocol, store) in &stores {
            match store.read_all(name) {
                Ok(content) if content == expected => {}
                other => wrong.push(format!("{protocol} {name}: {:?}", other.map(|content| content.len()))),
            }
        };
        writer.put_bytes(name, b"first version").unwrap();
        read(b"first version", &mut wrong);
        if let Err(error) = writer.publish(name, &source) { wrong.push(format!("{name}: {error:#}")); }
        read(&large, &mut wrong);
        writer.delete_file(name).unwrap();
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(std::fs::read_dir(storage.path().join("share")).unwrap().next().is_none(), "a second copy was left behind");
}

/// Two stored files can have the same name for a client, for example after an
/// upload by an older version or by another program. The listing, the size and
/// the content then always belong to the same one of them, and nothing is
/// removed: after it is deleted the other one appears.
#[test]
fn of_two_stored_files_with_one_name_always_the_same_is_shown() {
    let folder = tempfile::tempdir().unwrap();
    let (_service, clients) = serve(folder.path());
    let share = folder.path().join("share");
    let pairs = [(".env", "_csdot_.env", ".env"), ("a.clsy", "a.clsy.clsy", "a.clsy"), ("setup.exe", "setup.exe", "setup.exe.clsy")];
    for (_, shown, hidden) in pairs {
        std::fs::write(share.join(shown), b"shown").unwrap();
        std::fs::write(share.join(hidden), b"another one").unwrap();
    }
    for (protocol, config) in &clients {
        let store = Config::read(config).unwrap().open().unwrap();
        let listed = store.list_with_stat("").unwrap();
        for (name, _, _) in pairs {
            let sizes: Vec<_> = listed.iter().filter(|(listed, _)| listed == name).map(|(_, stat)| stat.size).collect();
            assert_eq!(sizes, [5], "{protocol} lists {name}");
            assert_eq!(store.stat(name).unwrap().unwrap().size, 5, "{protocol} {name}");
            assert_eq!(store.read_all(name).unwrap(), b"shown", "{protocol} {name}");
        }
    }
    let store = Config::read(&clients[0].1).unwrap().open().unwrap();
    for (name, shown, hidden) in pairs {
        store.put_bytes(name, b"new version").unwrap();
        assert_eq!(std::fs::read(share.join(shown)).unwrap(), b"new version");
        store.delete_file(name).unwrap();
        assert!(!share.join(shown).exists());
        assert_eq!(std::fs::read(share.join(hidden)).unwrap(), b"another one");
        assert_eq!(store.read_all(name).unwrap(), b"another one", "{name}");
    }
}
