//! Direct trust gate: synthetic local workspace, loopback no-connection sentinel.
//! No actual signup, shell registration, cloud data or system trust change.
use cloudsync::{direct::Direct,index::Index,model::Workspace,remote_store::Config};
use std::{collections::BTreeMap,fs,net::TcpListener,sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}},time::Duration};
const A:&[u8]=include_bytes!("fixtures/trust-binding-a.der");
const B:&[u8]=include_bytes!("fixtures/trust-binding-b.der");
fn marker(der:&[u8])->String{
    let mut h=blake3::Hasher::new();
    h.update(b"CloudSync trust set v1\0system-default+explicit\0");
    h.update(&1u64.to_be_bytes());h.update(&(der.len()as u64).to_be_bytes());h.update(der);
    format!("cs-trust-v1:{}",h.finalize().to_hex())
}
fn verify(mode:&str){
    let owned=tempfile::tempdir().unwrap();let t=owned.path();
    let root=t.join("local");let state=t.join("state");let ca=t.join("ca.der");
    fs::create_dir(&root).unwrap();fs::write(root.join("keep.txt"),b"synthetic source retained").unwrap();
    fs::write(&ca,A).unwrap();
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let endpoint=format!("https://{}/dav",listener.local_addr().unwrap());listener.set_nonblocking(true).unwrap();
    let accept=Arc::new(AtomicUsize::new(0));let count=accept.clone();
    let stop=Arc::new(AtomicBool::new(false));let done=stop.clone();
    let worker=std::thread::spawn(move||{while !done.load(Ordering::Relaxed){
        match listener.accept(){Ok((_stream,_))=>{count.fetch_add(1,Ordering::Relaxed);},Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(2)),Err(e)=>panic!("sentinel failed: {e}") }
    }});
    let config=Config{backend:"webdav".into(), options:BTreeMap::from([
        ("endpoint".into(),endpoint),("username".into(),"fixture".into()),("password".into(),"fixture-owned-token".into()),
        ("tls_ca_file".into(),ca.to_str().unwrap().into()),
    ]),credentials:Default::default()};
    let fingerprint=config.fingerprint().unwrap();
    let destination=config.destination_fingerprint().unwrap();
    let old_marker=marker(A);
    {
       let w=Workspace::open(&root,&state).unwrap();
       let db=Index::open(&w.state.join("direct.db"),&w.root).unwrap();
       db.db.execute("INSERT INTO meta VALUES('direct_storage',?1)",[&fingerprint]).unwrap();
       db.db.execute("INSERT INTO meta VALUES('direct_destination',?1)",[&destination]).unwrap();
       if mode=="changed"{db.db.execute("INSERT INTO meta VALUES('direct_ca_trust',?1)",[&old_marker]).unwrap();}
    }
    if mode=="changed"{fs::write(&ca,B).unwrap();assert_eq!(config.fingerprint().unwrap(),fingerprint);}
    let failure=Direct::open(&root,&state,&config,false,false,false).err();
    std::thread::sleep(Duration::from_millis(10));
    stop.store(true,Ordering::Relaxed);worker.join().unwrap();let failure=failure.expect("unverified trust must not open Direct");
    assert_eq!(accept.load(Ordering::Relaxed),0,"trust gate must fail before any network connection/remote lock");
    let expected=if mode=="changed"{"storage certificate trust has changed"}else{"legacy storage certificate trust requires explicit revalidation"};
    assert!(failure.to_string().contains(expected),"unexpected safe error: {failure}");
    let db=rusqlite::Connection::open(state.join("direct.db")).unwrap();
    assert_eq!(db.query_row("SELECT value FROM meta WHERE key='direct_storage'",[],|r|r.get::<_,String>(0)).unwrap(),fingerprint);
    let actual=db.query_row("SELECT value FROM meta WHERE key='direct_ca_trust'",[],|r|r.get::<_,String>(0)).ok();
    assert_eq!(actual,if mode=="changed"{Some(old_marker)}else{None});
    assert_eq!(fs::read(root.join("keep.txt")).unwrap(),b"synthetic source retained");
}
#[test]fn direct_same_path_changed_ca_never_contacts_remote(){verify("changed")}
#[test]fn direct_legacy_explicit_ca_never_silently_adopts_new_trust(){verify("legacy")}