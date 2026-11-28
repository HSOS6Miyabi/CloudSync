#![cfg(unix)]
use cloudsync::{listener::bind_socket,server::Server};
use std::{fs,os::unix::fs::PermissionsExt};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::UnixStream};
use futures_util::StreamExt;
const TOKEN:&str="unix-socket-test-token";
#[tokio::test]
async fn http_and_websocket_over_unix_socket(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("data");fs::create_dir(&root).unwrap();
    let path=t.path().join("cloudsync.sock");
    let s=Server::open(&root,&t.path().join("state"),TOKEN.into()).unwrap();
    let (listener,guard)=bind_socket(&path,0o660,&root).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode()&0o777,0o660);
    assert!(bind_socket(&path,0o660,&root).is_err());
    let app=s.router();
    let task=tokio::spawn(async move{axum::serve(listener,app).await.unwrap();});
    let mut stream=UnixStream::connect(&path).await.unwrap();
    stream.write_all(format!("GET /v1/snapshot HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut response=Vec::new();stream.read_to_end(&mut response).await.unwrap();
    let response=String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));assert!(response.contains("\"entries\""));
    let mut stream=UnixStream::connect(&path).await.unwrap();
    stream.write_all(format!("GET /v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\n\r\n").as_bytes()).await.unwrap();
    let mut b=[0;4096];let mut text=String::new();
    tokio::time::timeout(std::time::Duration::from_secs(3),async{
        while !text.contains("event: change"){let n=stream.read(&mut b).await.unwrap();assert!(n>0);text.push_str(&String::from_utf8_lossy(&b[..n]));}
    }).await.unwrap();
    assert!(text.contains("text/event-stream"));
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req="ws://localhost/v1/ws".into_client_request().unwrap();
    req.headers_mut().insert("authorization",format!("Bearer {TOKEN}").parse().unwrap());
    let (mut ws,_)=tokio_tungstenite::client_async(req,UnixStream::connect(&path).await.unwrap()).await.unwrap();
    let msg=tokio::time::timeout(std::time::Duration::from_secs(3),ws.next()).await.unwrap().unwrap().unwrap();
    assert!(msg.is_text());
    drop(ws);drop(stream);task.abort();let _=task.await;drop(guard);assert!(!path.exists());
}
#[tokio::test]
async fn protects_existing_files_and_recovers_stale_socket(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("data");fs::create_dir(&root).unwrap();
    let p=t.path().join("test.sock");fs::write(&p,b"keep").unwrap();
    assert!(bind_socket(&p,0o600,&root).is_err());assert_eq!(fs::read(&p).unwrap(),b"keep");
    fs::remove_file(&p).unwrap();
    let stale=std::os::unix::net::UnixListener::bind(&p).unwrap();drop(stale);
    let (l,g)=bind_socket(&p,0o600,&root).unwrap();drop(l);drop(g);assert!(!p.exists());
    assert!(bind_socket(&root.join("socket"),0o600,&root).is_err());
}
