//! Independent authenticated localhost authority acceptance fixture.
//! No production route registration or caller-supplied provider credentials.
//! The 4MiB body budget here is a deliberately small test boundary.
#![cfg(test)]
use anyhow::{Context,Result,ensure};
use axum::{Router,extract::{State,Query,DefaultBodyLimit},routing::{get,post,put},http::{HeaderMap,StatusCode},body::Bytes,Json,response::{IntoResponse,Response}};
use serde::Deserialize;
use serde_json::{json,Value};
use std::{sync::Arc,path::PathBuf,io::Write};
use subtle::ConstantTimeEq;
use crate::managed_store::StoreProvider;
use cloudsync_base::{model,ordinary_file::{StagingArea,coordinated},sync_coordinator::{Coordinator,ScopeAuthority,Lease,Outcome}};
use cloudsync_store::remote_store::Store;
const LIMIT: u64=4*1024*1024;
#[derive(Clone)]struct Device{session:&'static str,token:Arc<String>}
#[derive(Clone)]struct Authority{db:PathBuf,work:PathBuf,stage:PathBuf,store:Store,authority_id:String,devices:Arc<Vec<Device>>}
impl ScopeAuthority for Authority{
 fn permits(&self,scope:&str,session:&str,logical:Option<&str>,path:Option<&str>,_intent:&str)->bool{
    scope=="fixture-scope"&&self.devices.iter().any(|d|d.session==session)&&logical.is_none_or(|v|v=="doc")&&path.is_none_or(|p|matches!(p,"docs/file"|"docs/moved"))
 }
}
impl Authority{
 fn authenticate(&self,headers:&HeaderMap)->Option<&'static str>{
    let token=headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")?;
    self.devices.iter().find(|d|bool::from(token.as_bytes().ct_eq(d.token.as_bytes()))).map(|d|d.session)
 }
 fn provider(&self,session:&str,logical:&str,path:&str)->Result<StoreProvider>{
    ensure!(self.permits("fixture-scope",session,Some(logical),Some(path),"object"),"unauthorized scope");
    StoreProvider::open(self.store.clone(),"fixture-scope",logical,path,&self.authority_id,&self.work,LIMIT,false)
 }
 fn router(self)->Router{
    Router::new().route("/lease",post(acquire)).route("/release",post(release)).route("/object",put(write_object).get(read_object)).route("/rename",post(rename)).route("/remove",post(remove)).layer(DefaultBodyLimit::max(LIMIT as usize)).with_state(self)
 }
}
type Api=std::result::Result<Response,StatusCode>;
async fn run<T:Send+'static>(f:impl FnOnce()->Result<T>+Send+'static)->std::result::Result<T,StatusCode>{
    cloudsync_base::transfer::dispatch::indexed(f).await.map_err(|_|StatusCode::INTERNAL_SERVER_ERROR)?.map_err(|_|StatusCode::CONFLICT)
}
fn session(s:&Authority,h:&HeaderMap)->std::result::Result<&'static str,StatusCode>{s.authenticate(h).ok_or(StatusCode::UNAUTHORIZED)}
fn result(o:Outcome)->Response{
    let code=if o.status=="committed"{StatusCode::OK}else{StatusCode::CONFLICT};
    (code,Json(json!({"status":o.status,"revision":o.revision,"size":o.size,"reason":o.reason}))).into_response()
}
async fn acquire(State(s):State<Authority>,h:HeaderMap)->Api{
 let owner=session(&s,&h)?;
 let lease=run(move||Coordinator::open(&s.db)?.acquire("fixture-scope",owner,120,&s)).await?;
 Ok(Json(json!({"fence":lease.token,"expires":lease.expires})).into_response())
}
#[derive(Deserialize)]struct Fence{fence:i64}
fn lease(owner:&str,fence:i64)->Lease{Lease{scope:"fixture-scope".into(),owner:owner.into(),token:fence,expires:0}}
async fn release(State(s):State<Authority>,h:HeaderMap,Query(q):Query<Fence>)->Api{
 let owner=session(&s,&h)?;
 let ok=run(move||Coordinator::open(&s.db)?.release(&lease(owner,q.fence),&s)).await?;
 if !ok{return Err(StatusCode::CONFLICT)}Ok(StatusCode::NO_CONTENT.into_response())
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct WriteQuery{fence:i64,request:String,logical:String,path:String,expected:i64,digest:String,size:u64}
async fn write_object(State(s):State<Authority>,h:HeaderMap,Query(q):Query<WriteQuery>,body:Bytes)->Api{
 let owner=session(&s,&h)?;
 if !s.permits("fixture-scope",owner,Some(&q.logical),Some(&q.path),"put"){return Err(StatusCode::FORBIDDEN)}
 if q.size>LIMIT||q.size!=body.len() as u64||model::digest(&body)!=q.digest{return Err(StatusCode::BAD_REQUEST)}
 let o=run(move||{
    let mut temp=tempfile::NamedTempFile::new_in(&s.work)?;temp.write_all(&body)?;temp.flush()?;temp.as_file().sync_all()?;
    let area=StagingArea::create(&s.stage.join(uuid::Uuid::new_v4().simple().to_string()))?;
    let staged=area.snapshot(temp.path(),LIMIT)?;
    ensure!(staged.identity().size==q.size&&staged.identity().digest==q.digest,"fixture bytes changed");
    let provider=s.provider(owner,&q.logical,&q.path)?;
    let mut db=Coordinator::open(&s.db)?;
    coordinated::put(&mut db,&lease(owner,q.fence),&q.request,&q.logical,q.expected,&q.path,&staged,&provider,&s)
 }).await?;
 Ok(result(o))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct ReadQuery{logical:String,path:String}
async fn read_object(State(s):State<Authority>,h:HeaderMap,Query(q):Query<ReadQuery>)->Api{
 let owner=session(&s,&h)?;
 if !s.permits("fixture-scope",owner,Some(&q.logical),Some(&q.path),"read"){return Err(StatusCode::FORBIDDEN)}
 let (v,data)=run(move||{
    let area=StagingArea::create(&s.stage.join(uuid::Uuid::new_v4().simple().to_string()))?;
    let provider=s.provider(owner,&q.logical,&q.path)?;let db=Coordinator::open(&s.db)?;
    let (v,stage)=coordinated::read_current(&db,"fixture-scope",owner,&q.logical,&area,LIMIT,&provider,&s)?;
    let mut data=Vec::new();stage.read_verified(&mut data)?;Ok((v,data))
 }).await?;
 Ok(([(axum::http::header::CACHE_CONTROL,"private, no-store"),(axum::http::header::ETAG,&format!("{}-{}",v.revision,v.digest))],data).into_response())
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct MutationQuery{fence:i64,request:String,logical:String,path:String,expected:i64}
async fn change(s:Authority,h:HeaderMap,q:MutationQuery,action:&'static str)->Api{
 let owner=session(&s,&h)?;
 if !s.permits("fixture-scope",owner,Some(&q.logical),Some(&q.path),action){return Err(StatusCode::FORBIDDEN)}
 let o=run(move||{
    let provider=s.provider(owner,&q.logical,&q.path)?;let mut db=Coordinator::open(&s.db)?;
    let r=db.prepare(&lease(owner,q.fence),&q.request,&q.logical,q.expected,action,"",None,&q.path,&s)?;
    db.complete(&r,&provider,&s)
 }).await?;
 Ok(result(o))
}
async fn rename(State(s):State<Authority>,h:HeaderMap,Query(q):Query<MutationQuery>)->Api{change(s,h,q,"move").await}
async fn remove(State(s):State<Authority>,h:HeaderMap,Query(q):Query<MutationQuery>)->Api{change(s,h,q,"delete").await}
struct Running{url:String,stop:Option<tokio::sync::oneshot::Sender<()>>,thread:Option<std::thread::JoinHandle<()>>}
impl Running{
 fn start(a:Authority)->Self{
    let socket=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();socket.set_nonblocking(true).unwrap();let url=format!("http://{}",socket.local_addr().unwrap());
    let (tx,rx)=tokio::sync::oneshot::channel();let thread=std::thread::spawn(move||{
      tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async{
          let listener=tokio::net::TcpListener::from_std(socket).unwrap();
          axum::serve(listener,a.router()).with_graceful_shutdown(async{let _=rx.await;}).await.unwrap();
      });
    });Self{url,stop:Some(tx),thread:Some(thread)}
 }
}
impl Drop for Running{fn drop(&mut self){if let Some(tx)=self.stop.take(){let _=tx.send(());}if let Some(t)=self.thread.take(){t.join().unwrap();}}}
#[test]fn real_http_two_authenticated_devices_restart_fence_and_history(){
    let root=tempfile::tempdir().unwrap();let peer=root.path().join("peer");let work=root.path().join("work");let stage=root.path().join("stages");
    for p in [&peer,&work,&stage]{std::fs::create_dir(p).unwrap();}
    let token=||format!("{}{}",uuid::Uuid::new_v4().simple(),uuid::Uuid::new_v4().simple());
    let devices=Arc::new(vec![Device{session:"device-a",token:Arc::new(token())},Device{session:"device-b",token:Arc::new(token())}]);
    let a=Authority{db:root.path().join("coord.sqlite"),work,stage,store:Store::Local(peer.clone()),authority_id:model::digest(b"explicit fixture authority"),devices};
    Coordinator::initialize(&a.db).unwrap();StoreProvider::open(a.store.clone(),"fixture-scope","doc","docs/file",&a.authority_id,&a.work,LIMIT,true).unwrap();
    let client=reqwest::blocking::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(20)).build().unwrap();
    let first=Running::start(a.clone());let auth_a=a.devices[0].token.as_str();let auth_b=a.devices[1].token.as_str();
    let post=|u:&str,token:&str|client.post(u).bearer_auth(token).send().unwrap();
    let get=|u:&str,token:&str|client.get(u).bearer_auth(token).send().unwrap();
    assert_eq!(post(&format!("{}/lease",first.url),"not-a-token").status(),StatusCode::UNAUTHORIZED.as_u16());
    let fence=post(&format!("{}/lease",first.url),auth_a).json::<Value>().unwrap()["fence"].as_i64().unwrap();
    assert_eq!(post(&format!("{}/lease",first.url),auth_b).status(),StatusCode::CONFLICT.as_u16());
    let bytes_a=vec![1;2*1024*1024+13];let bytes_b=vec![2;2*1024*1024+17];
    let upload=|server:&Running,token:&str,fence:i64,req:&str,expected:i64,path:&str,body:&Vec<u8>|{
      client.put(format!("{}/object",server.url)).bearer_auth(token).query(&[("fence",fence.to_string()),("request",req.into()),("logical","doc".into()),("path",path.into()),("expected",expected.to_string()),("size",body.len().to_string()),("digest",model::digest(body))]).body(body.clone()).send().unwrap()
    };
    assert_eq!(upload(&first,auth_a,fence,"unauthorized",0,"other/path",&bytes_a).status(),StatusCode::FORBIDDEN.as_u16());
    let r=upload(&first,auth_a,fence,"create",0,"docs/file",&bytes_a);assert!(r.status().is_success());let v=r.json::<Value>().unwrap()["revision"].as_i64().unwrap();
    let r=upload(&first,auth_a,fence,"create",0,"docs/file",&bytes_a);assert_eq!(r.json::<Value>().unwrap()["revision"].as_i64().unwrap(),v);
    assert_eq!(get(&format!("{}/object?logical=doc&path=docs%2Ffile",first.url),auth_b).bytes().unwrap().as_ref(),bytes_a.as_slice());
    assert_eq!(post(&format!("{}/release?fence={fence}",first.url),auth_b).status(),StatusCode::CONFLICT.as_u16());
    assert_eq!(post(&format!("{}/release?fence={fence}",first.url),auth_a).status(),StatusCode::NO_CONTENT.as_u16());
    let fence_b=post(&format!("{}/lease",first.url),auth_b).json::<Value>().unwrap()["fence"].as_i64().unwrap();
    let stale=upload(&first,auth_b,fence_b,"stale",0,"docs/file",&bytes_b);assert_eq!(stale.status(),StatusCode::CONFLICT.as_u16());
    let old=upload(&first,auth_a,fence,"stale-fence",v,"docs/file",&bytes_b);assert_eq!(old.status(),StatusCode::CONFLICT.as_u16());
    let r=upload(&first,auth_b,fence_b,"update",v,"docs/file",&bytes_b);assert!(r.status().is_success());let v2=r.json::<Value>().unwrap()["revision"].as_i64().unwrap();
    let r=post(&format!("{}/rename?fence={fence_b}&request=move&logical=doc&path=docs%2Fmoved&expected={v2}",first.url),auth_b);assert!(r.status().is_success());let v3=r.json::<Value>().unwrap()["revision"].as_i64().unwrap();
    assert_eq!(get(&format!("{}/object?logical=doc&path=docs%2Ffile",first.url),auth_a).status(),StatusCode::CONFLICT.as_u16());
    assert_eq!(get(&format!("{}/object?logical=doc&path=docs%2Fmoved",first.url),auth_a).bytes().unwrap().as_ref(),bytes_b.as_slice());
    drop(first);let second=Running::start(a.clone());
    assert_eq!(get(&format!("{}/object?logical=doc&path=docs%2Fmoved",second.url),auth_a).bytes().unwrap().as_ref(),bytes_b.as_slice());
    let r=post(&format!("{}/remove?fence={fence_b}&request=remove&logical=doc&path=docs%2Fmoved&expected={v3}",second.url),auth_b);assert!(r.status().is_success());
    assert_eq!(get(&format!("{}/object?logical=doc&path=docs%2Fmoved",second.url),auth_a).status(),StatusCode::CONFLICT.as_u16());
    let actual=std::fs::read_dir(peer.join(".cloudsync-managed-v1/objects")).unwrap().map(|p|std::fs::read(p.unwrap().path()).unwrap()).collect::<Vec<_>>();
    assert!(actual.contains(&bytes_a)&&actual.iter().filter(|b|*b==&bytes_b).count()>=2);
}
