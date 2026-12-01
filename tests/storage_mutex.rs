use cloudsync::remote_store::Config;
use std::sync::{Arc,Barrier,atomic::{AtomicUsize,Ordering}};

#[test]
fn independent_remote_connections_exclude_competing_writers(){
    let Some(path)=std::env::var_os("CLOUDSYNC_MUTEX_TEST_CONFIG")else{return};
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
