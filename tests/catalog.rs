use cloudsync::{catalog,index::{Index,Mutation},model::*,server::{Server,Upload,Missing}};
use std::{fs,io::Write};
#[test]
fn index_uses_live_verified_chunk_locations(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("data");fs::create_dir(&root).unwrap();
    let w=Workspace::open(&root,&t.path().join("state")).unwrap();let mut db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
    let data=vec![0x42;2*MAX_CHUNK];fs::write(root.join("a"),&data).unwrap();
    let now=catalog::observe_local(&w,&db,&Entries::new(),cloudsync::observer::Scan::Full(true)).unwrap();db.observe_scan(now).unwrap();
    let m=manifest(&data[..]).unwrap();let c=&m.chunks[0];
    let matches=catalog::candidates(&db.db,c).unwrap();
    assert!(matches.iter().any(|(p,_)|p=="a"));assert_eq!(catalog::reuse(&w,c,matches).unwrap(),data[..c.len as usize]);
    drop(db);let mut db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
    assert!(catalog::manifest_for(&db.db,&m.hash).unwrap().is_some());
    fs::write(root.join("a"),vec![7;data.len()]).unwrap();
    assert!(catalog::reuse(&w,c,catalog::candidates(&db.db,c).unwrap()).is_none());
    fs::remove_file(root.join("a")).unwrap();db.observe_scan(Entries::new()).unwrap();
    assert!(catalog::candidates(&db.db,c).unwrap().is_empty());
}
#[tokio::test]
async fn server_reconstructs_copy_without_network_payload(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("data");fs::create_dir(&root).unwrap();
    let data=vec![0x41;3*MAX_CHUNK];fs::write(root.join("original"),&data).unwrap();
    let token="catalog-test-token-12345";
    let server=Server::open(&root,&t.path().join("index"),token.into()).unwrap();
    let epoch=server.db.lock().unwrap().epoch().unwrap();
    let m=manifest(&data[..]).unwrap();
    let mutation=Mutation{id:digest(b"copy test"),path:"copy".into(),epoch,basis:0,entry:m.entry()};
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let url=format!("http://{}",listener.local_addr().unwrap());
    let app=server.router();let task=tokio::spawn(async move{axum::serve(cloudsync::listener::low_latency(listener),app).await.unwrap();});
    let h=reqwest::Client::new();
    let missing:Missing=h.post(format!("{url}/v1/upload")).bearer_auth(token).json(&Upload{mutation:mutation.clone(),manifest:m.clone()}).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    assert!(missing.missing.is_empty(),"identical data must be reconstructed from ordinary files");
    let e:Entry=h.post(format!("{url}/v1/commit")).bearer_auth(token).json(&mutation).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    assert!(e.same(&m.entry()));assert_eq!(fs::read(root.join("copy")).unwrap(),data);
    let c=&m.chunks[0];
    let resp=h.get(format!("{url}/v1/chunk")).bearer_auth(token).header("x-cloudsync-accept-encoding","zstd")
        .query(&[("path","copy".into()),("hash",m.hash.clone()),("offset",c.offset.to_string()),("len",c.len.to_string()),("chunk_hash",c.hash.clone())])
        .send().await.unwrap().error_for_status().unwrap();
    assert_eq!(resp.headers()["x-cloudsync-encoding"],"zstd");
    let b=resp.bytes().await.unwrap();assert!(b.len()<c.len as usize/10);
    let plain=zstd::bulk::decompress(&b,c.len as usize).unwrap();assert_eq!(digest(&plain),c.hash);
    task.abort();
}
