#![cfg(target_os="linux")]
use cloudsync::{client::Client,clientdb,model::*};
use std::{collections::BTreeMap,fs,net::TcpListener,path::Path,process::{Child,Command,Stdio},time::{Duration,Instant}};
const TOKEN:&str="client-scale-test-token-12345";

struct ServerProcess(Child);
impl Drop for ServerProcess{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
fn peak_rss()->u64{
    fs::read_to_string("/proc/self/status").unwrap().lines().find(|l|l.starts_with("VmHWM:"))
        .and_then(|l|l.split_whitespace().nth(1)).and_then(|s|s.parse().ok()).unwrap()
}
fn create_tree(root:&Path,n:usize){
    fs::create_dir(root).unwrap();
    for i in 0..n{
        let dir=root.join(format!("d{:06}",i/1000));
        if i%1000==0{fs::create_dir(&dir).unwrap();}
        fs::write(dir.join(format!("f{i:07}")),if i%1000==0{&b"data"[..]}else{&b""[..]}).unwrap();
    }
}
#[test]
#[ignore="real million-file client/server benchmark; run explicitly in release mode"]
fn million_file_client_initial_and_active_sync(){
    let n=std::env::var("CLOUDSYNC_CLIENT_BENCH_FILES").ok().and_then(|v|v.parse().ok()).unwrap_or(1_000_000usize);
    assert!(n>=1000);
    let index_directory=tempfile::Builder::new().prefix("cloudsync-capacity-index-").tempdir_in(std::env::var_os("CLOUDSYNC_BENCH_INDEX_ROOT").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir)).unwrap();
    let t=tempfile::tempdir().unwrap();let server=t.path().join("server");let local=t.path().join("client");
    let start=Instant::now();create_tree(&server,n);create_tree(&local,n);
    println!("METRIC peers_each_files={} create_ms={}",n,start.elapsed().as_millis());
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();drop(listener);
    let url=format!("http://{address}");
    let log=std::env::var_os("CLOUDSYNC_BENCH_SERVER_LOG").map(std::path::PathBuf::from).unwrap_or_else(||index_directory.path().join("server.log"));
    let out=fs::File::create(&log).unwrap();let err=out.try_clone().unwrap();
    let mut process=ServerProcess(Command::new(env!("CARGO_BIN_EXE_cloudsync")).arg("server")
        .arg("--root").arg(&server).arg("--state").arg(index_directory.path().join("server-index"))
        .arg("--listen").arg(address.to_string()).arg("--interval").arg("3600")
        .env("CLOUDSYNC_TOKEN",TOKEN).stdout(Stdio::from(out)).stderr(Stdio::from(err)).spawn().unwrap());
    let http=reqwest::blocking::Client::builder().timeout(Duration::from_secs(180)).build().unwrap();
    let ready=Instant::now();
    loop{
        assert!(process.0.try_wait().unwrap().is_none(),"{}",fs::read_to_string(&log).unwrap_or_default());
        if http.get(format!("{url}/v1/changes")).bearer_auth(TOKEN).query(&[("epoch",""),("after","0")])
            .send().is_ok_and(|r|r.status().is_success()){break;}
        let ready_limit=std::env::var("CLOUDSYNC_BENCH_READY_SECONDS").ok().and_then(|v|v.parse().ok()).unwrap_or(600);
        assert!(ready.elapsed()<Duration::from_secs(ready_limit),"server did not become ready: {}",fs::read_to_string(&log).unwrap_or_default());
        std::thread::sleep(Duration::from_millis(250));
    }
    let mut client=Client::open(&local,&index_directory.path().join("client-index"),url,TOKEN.into(),false).unwrap();
    let start=Instant::now();client.sync_once(true).unwrap();
    assert_eq!(clientdb::summary(&client.db).unwrap().0,n as u64);
    assert!(!clientdb::has_pending(&client.db).unwrap());
    println!("METRIC client_initial_files={} sync_ms={} client_peak_rss_kib={}",n,start.elapsed().as_millis(),peak_rss());
    let p="d000000/f0000001";fs::write(local.join(p),b"active change").unwrap();
    let start=Instant::now();client.sync_paths(BTreeMap::from([(p.into(),false)])).unwrap();
    assert_eq!(fs::read(server.join(p)).unwrap(),b"active change");
    client.sync_paths(BTreeMap::new()).unwrap();
    assert!(!clientdb::has_pending(&client.db).unwrap());
    assert_eq!(clientdb::summary(&client.db).unwrap().0,n as u64);
    let rss=peak_rss();
    println!("METRIC client_active_files={} delta_sync_ms={} client_peak_rss_kib={}",n,start.elapsed().as_millis(),rss);
    assert!(rss<256*1024,"indexed client exceeded its 256 MiB resident-memory budget: {rss} KiB");
}
