use cloudsync::{client::Client,index::ClientState,model::*,server::Server};
use axum::{body::Body,http::Request,middleware::{self,Next},response::{Response,IntoResponse}};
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
            if req.uri().path()=="/v1/tree"{return axum::http::StatusCode::NOT_FOUND.into_response();}
            match req.uri().path(){"/v1/sketch/lookup"=>{c.fetch_add(1,Ordering::Relaxed);},"/v1/bucket"|"/v1/snapshot"=>{f.fetch_add(1,Ordering::Relaxed);},_=>{}}
            next.run(req).await
        }
    }));
    let(tx,rx)=mpsc::channel();let(stop,done)=tokio::sync::oneshot::channel();
    std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
        let l=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        tx.send(format!("http://{}",l.local_addr().unwrap())).unwrap();
        axum::serve(cloudsync::listener::low_latency(l),app).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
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

#[test]
fn expired_journal_reconciles_only_changed_merkle_leaves(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("server");let local=t.path().join("client");
    fs::create_dir(&root).unwrap();fs::create_dir(&local).unwrap();
    let token="tree-http-integration-token";
    let s=Server::open(&root,&t.path().join("server-index"),token.into()).unwrap();
    let old:Entries=(0..4096).map(|i|(format!("f-{i:05}"),Entry::directory())).collect();
    {s.db.lock().unwrap().observe_scan(old).unwrap();}
    let snapshot=s.db.lock().unwrap().snapshot().unwrap();
    let original=cloudsync::range_tree::server_summary(&s.db.lock().unwrap()).unwrap();
    let mut next=snapshot.entries.clone();
    next.remove("f-00001");next.insert("new".into(),Entry::directory());
    {
        let mut db=s.db.lock().unwrap();db.observe_scan(next).unwrap();let seq=db.seq().unwrap();
        db.db.execute("INSERT INTO meta VALUES ('floor',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[seq.to_string()]).unwrap();
    }
    let calls=Arc::new(AtomicUsize::new(0));let fallback=Arc::new(AtomicUsize::new(0));
    let c=calls.clone();let f=fallback.clone();
    let app=s.router().layer(middleware::from_fn(move|req:Request<Body>,next:Next|{
        let c=c.clone();let f=f.clone();
        async move{
            match req.uri().path(){"/v1/tree/leaves"=>{c.fetch_add(1,Ordering::Relaxed);},"/v1/sketch"|"/v1/bucket"|"/v1/snapshot"|"/v1/snapshot/page"=>{f.fetch_add(1,Ordering::Relaxed);},_=>{}}
            next.run(req).await
        }
    }));
    let(tx,rx)=mpsc::channel();let(stop,done)=tokio::sync::oneshot::channel();
    std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
        let l=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        tx.send(format!("http://{}",l.local_addr().unwrap())).unwrap();
        axum::serve(cloudsync::listener::low_latency(l),app).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
    }));
    let client=Client::open(&local,&t.path().join("client-index"),rx.recv().unwrap(),token.into(),false).unwrap();
    client.db.save_remote(&Entries::new(),&snapshot.entries,&snapshot.epoch,snapshot.seq).unwrap();
    assert_eq!(cloudsync::range_tree::summarize(&client.db.db,cloudsync::range_tree::REMOTE).unwrap(),original.branches);
    client.fetch_persisted().unwrap();
    assert_eq!(client.db.client_state().unwrap().remote,s.db.lock().unwrap().snapshot().unwrap().entries);
    assert_eq!(calls.load(Ordering::Relaxed),1);assert_eq!(fallback.load(Ordering::Relaxed),0);

    // Incorrect data must not move the cursor or modify the local remote index.
    let saved=client.db.client_state().unwrap();
    let summary=cloudsync::range_tree::server_summary(&s.db.lock().unwrap()).unwrap();
    let chosen=[cloudsync::range_tree::leaf("new")].into_iter().collect();
    assert!(cloudsync::clientdb::replace_range_leaves(&client.db,&summary,&chosen,Entries::new()).is_err());
    let after=client.db.client_state().unwrap();
    assert_eq!(after.seq,saved.seq);assert_eq!(after.remote,saved.remote);
    let _=stop.send(());
}
