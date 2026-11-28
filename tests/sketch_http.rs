use cloudsync::{client::Client,index::ClientState,model::*,server::Server};
use axum::{body::Body,http::Request,middleware::{self,Next},response::Response};
use std::{fs,sync::{mpsc,Arc,atomic::{AtomicUsize,Ordering}}};
#[test]
fn expired_journal_uses_sketch_and_verifies_exact_snapshot(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("server");let local=t.path().join("client");
    fs::create_dir(&root).unwrap();fs::create_dir(&local).unwrap();
    let token="sketch-http-integration-token";
    let s=Server::open(&root,&t.path().join("server-index"),token.into()).unwrap();
    let old:Entries=(0..2048usize).map(|i|(format!("f-{i:05}"),Entry{kind:"file".into(),hash:digest(&i.to_le_bytes()),size:8,..Entry::default()})).collect();
    {s.db.lock().unwrap().observe_scan(old).unwrap();}
    let snapshot=s.db.lock().unwrap().snapshot().unwrap();
    let mut next=snapshot.entries.clone();
    next.remove("f-00001");next.insert("new".into(),manifest(&b"new"[..]).unwrap().entry());
    {
        let mut db=s.db.lock().unwrap();db.observe_scan(next).unwrap();let seq=db.seq().unwrap();
        db.db.execute("INSERT INTO meta VALUES ('floor',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[seq.to_string()]).unwrap();
    }
    let calls=Arc::new(AtomicUsize::new(0));let fallback=Arc::new(AtomicUsize::new(0));
    let c=calls.clone();let f=fallback.clone();
    let app=s.router().layer(middleware::from_fn(move|req:Request<Body>,next:Next|{
        let c=c.clone();let f=f.clone();
        async move{
            match req.uri().path(){"/v1/sketch/lookup"=>{c.fetch_add(1,Ordering::Relaxed);},"/v1/bucket"|"/v1/snapshot"=>{f.fetch_add(1,Ordering::Relaxed);},_=>{}}
            next.run(req).await
        }
    }));
    let(tx,rx)=mpsc::channel();let(stop,done)=tokio::sync::oneshot::channel();
    std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
        let l=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        tx.send(format!("http://{}",l.local_addr().unwrap())).unwrap();
        axum::serve(l,app).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
    }));
    let url=rx.recv().unwrap();
    let client=Client::open(&local,&t.path().join("client-index"),url,token.into(),false).unwrap();
    let mut state=ClientState{epoch:snapshot.epoch,seq:snapshot.seq,remote:snapshot.entries,..ClientState::default()};
    client.db.save_remote(&Entries::new(),&state.remote,&state.epoch,state.seq).unwrap();
    client.fetch(&mut state).unwrap();
    assert_eq!(client.db.client_state().unwrap().remote,state.remote);
    assert_eq!(state.remote,s.db.lock().unwrap().snapshot().unwrap().entries);
    assert_eq!(calls.load(Ordering::Relaxed),1);assert_eq!(fallback.load(Ordering::Relaxed),0);
    // The production agent uses the disk-backed decoder rather than
    // constructing three full maps.
    let mut next=state.remote.clone();next.remove("f-00002");next.insert("another".into(),manifest(&b"another"[..]).unwrap().entry());
    {
        let mut db=s.db.lock().unwrap();db.observe_scan(next).unwrap();let seq=db.seq().unwrap();
        db.db.execute("UPDATE meta SET value=?1 WHERE key='floor'",[seq.to_string()]).unwrap();
    }
    client.fetch_persisted().unwrap();
    assert_eq!(client.db.client_state().unwrap().remote,s.db.lock().unwrap().snapshot().unwrap().entries);
    assert_eq!(calls.load(Ordering::Relaxed),2);assert_eq!(fallback.load(Ordering::Relaxed),0);
    let _=stop.send(());
}
