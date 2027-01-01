//! An isolated desktop half of the CSAE handshake. Do not attach the
//! process-global sink to a test runner which may run unrelated cases.
use cloudsync::{
    sync_protocol::{self, EventKind},
    wps::WpsSync,
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::windows::named_pipe::ServerOptions};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE},
};

pub fn child(test: &str) -> bool {
    const CHILD: &str = "CLOUDSYNC_OWNED_WPS_RESTORE_PIPE_TEST";
    if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new(test)) {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--include-ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD, test)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success()
            && stdout.contains("1 passed")
            && stdout.contains("restore event verified"),
        "child output: {stdout}\n{stderr}"
    );
    println!("isolated desktop decision verified for {test}\n{stderr}");
    false
}

pub fn signal(action: &str, id: &str) {
    assert!(matches!(
        action,
        "Restore" | "Verify" | "Apply" | "KeepBoth" | "KeepLatest" | "KeepRemote" | "KeepLocal"
    ));
    assert!(
        id.len() == 32
            && id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    let event: Vec<_> = format!(r"Local\CloudSync-{action}-{id}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, event.as_ptr());
        assert!(!h.is_null());
        let ok = SetEvent(h);
        CloseHandle(h);
        assert_ne!(ok, 0);
    }
}

/// Write the selected row states and signal the live offer only after the
/// complete view has been closed. No path crosses the control channel.
pub fn apply(offer: &Value, mask: &[u8]) {
    use windows_sys::Win32::System::Memory::{
        MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_WRITE,
    };
    let id = offer["apply"].as_str().unwrap();
    assert!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(offer["count"].as_u64().unwrap(), mask.len() as u64);
    assert!(!mask.is_empty());
    let name: Vec<_> = format!(r"Local\CloudSync-Selection-{id}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let map = OpenFileMappingW(FILE_MAP_WRITE, 0, name.as_ptr());
        assert!(!map.is_null());
        let view = MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, mask.len());
        assert!(!view.Value.is_null());
        std::ptr::copy_nonoverlapping(mask.as_ptr(), view.Value.cast::<u8>(), mask.len());
        assert_ne!(UnmapViewOfFile(view), 0);
        CloseHandle(map);
    }
    signal("Apply", id);
}

/// Return true from the callback to stop the real watcher normally.
pub fn watch(
    watcher: &mut WpsSync,
    state: &Path,
    handle: impl FnMut(EventKind, &Value) -> bool + Send + 'static,
) {
    watch_with_timeout(watcher, state, Duration::from_secs(45), handle)
}

pub fn watch_with_timeout(
    watcher: &mut WpsSync,
    state: &Path,
    deadline: Duration,
    handle: impl FnMut(EventKind, &Value) -> bool + Send + 'static,
) {
    let _ = watch_inner(watcher, state, deadline, handle, false);
}

/// Watch until the selected event stops the WPS loop, then keep draining the
/// same binary pipe until the returned lease is dropped. This is for tests
/// which intentionally run a later retry in the same process: the production
/// event sink is fail-closed and must not see its desktop pipe close mid-test.
pub fn watch_with_timeout_keep_pipe(
    watcher: &mut WpsSync,
    state: &Path,
    deadline: Duration,
    handle: impl FnMut(EventKind, &Value) -> bool + Send + 'static,
) -> EventPipeLease {
    watch_inner(watcher, state, deadline, handle, true)
        .expect("keep-open watcher must return a pipe lease")
}

pub struct EventPipeLease {
    release: Option<tokio::sync::oneshot::Sender<()>>,
    desktop: Option<thread::JoinHandle<()>>,
}

impl Drop for EventPipeLease {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if let Some(desktop) = self.desktop.take() {
            let _ = desktop.join();
        }
    }
}

/// Unlike the recovery watcher, attach before provider construction so that
/// cs_connect receives the desktop cache-progress callback. Child tests only.
pub fn before_open() -> anyhow::Result<(EventPipeLease, std::sync::mpsc::Receiver<(EventKind, Value)>)> {
    let pipe = format!(r"\\.\pipe\cloudsync-events-test-{}", uuid::Uuid::new_v4());
    let name = pipe.clone();
    let (ready, wait) = std::sync::mpsc::sync_channel(1);
    let (events, frames) = std::sync::mpsc::channel();
    let (release, stop) = tokio::sync::oneshot::channel::<()>();
    let desktop = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let mut reader = ServerOptions::new().first_pipe_instance(true)
                .reject_remote_clients(true).create(&name).unwrap();
            ready.send(()).unwrap();
            tokio::select! {
                _ = stop => {}
                _ = async {
                    reader.connect().await.unwrap();
                    loop {
                        let mut header = [0; sync_protocol::EVENT_HEADER_LEN];
                        reader.read_exact(&mut header).await.unwrap();
                        let header = sync_protocol::decode_header(&header).unwrap();
                        let mut bytes = vec![0; header.length];
                        reader.read_exact(&mut bytes).await.unwrap();
                        let value = serde_json::from_slice(&bytes).unwrap();
                        if events.send((header.kind, value)).is_err() { break; }
                    }
                } => {}
            }
        });
    });
    let lease = EventPipeLease { release: Some(release), desktop: Some(desktop) };
    wait.recv_timeout(Duration::from_secs(10))?;
    sync_protocol::init_event_pipe(&pipe)?;
    anyhow::ensure!(sync_protocol::is_event_pipe_connected());
    Ok((lease, frames))
}

fn watch_inner(
    watcher: &mut WpsSync,
    state: &Path,
    deadline: Duration,
    mut handle: impl FnMut(EventKind, &Value) -> bool + Send + 'static,
    keep_pipe_open: bool,
) -> Option<EventPipeLease> {
    let stop = state.join("stop.request");
    let pipe = format!(r"\\.\pipe\cloudsync-events-test-{}", uuid::Uuid::new_v4());
    let name = pipe.clone();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let (done, watcher_stopped) = tokio::sync::oneshot::channel::<()>();
    let (release, release_rx) = tokio::sync::oneshot::channel::<()>();
    let desktop = thread::spawn(move || {
        struct Stop(PathBuf);
        impl Drop for Stop {
            fn drop(&mut self) {
                let _ = fs::write(&self.0, b"stop");
            }
        }
        let _stop = Stop(stop);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut reader = ServerOptions::new()
                    .first_pipe_instance(true)
                    .create(&name)
                    .unwrap();
                tx.send(()).unwrap();
                tokio::time::timeout(deadline, async {
                    reader.connect().await.unwrap();
                    loop {
                        let mut header = [0; sync_protocol::EVENT_HEADER_LEN];
                        reader.read_exact(&mut header).await.unwrap();
                        let header = sync_protocol::decode_header(&header).unwrap();
                        let mut bytes = vec![0; header.length];
                        reader.read_exact(&mut bytes).await.unwrap();
                        let value: Value = serde_json::from_slice(&bytes).unwrap();
                        if handle(header.kind, &value) {
                            // Request a normal stop. Keep-open callers continue
                            // draining raw frames until their RAII lease drops.
                            drop(_stop);
                            let mut sink = tokio::io::sink();
                            if keep_pipe_open {
                                tokio::select! {
                                    _ = release_rx => {},
                                    _ = tokio::io::copy(&mut reader, &mut sink) => {},
                                }
                            } else {
                                tokio::select! {
                                    _ = watcher_stopped => {},
                                    _ = tokio::io::copy(&mut reader, &mut sink) => {},
                                }
                            }
                            break;
                        }
                    }
                })
                .await
                .expect("watch did not act on the recovery event");
            });
    });
    rx.recv_timeout(Duration::from_secs(20)).unwrap();
    sync_protocol::init_event_pipe(&pipe).unwrap();
    // The ordinary poll interval exceeds the test deadline.
    let result = watcher.run(Duration::from_secs(120));
    let _ = done.send(());
    result.unwrap();
    println!("restore event verified");
    if keep_pipe_open {
        Some(EventPipeLease {
            release: Some(release),
            desktop: Some(desktop),
        })
    } else {
        drop(release);
        desktop.join().unwrap();
        None
    }
}
