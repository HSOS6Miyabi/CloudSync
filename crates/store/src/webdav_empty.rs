//! CS-specific WebDAV atomic empty-only control, never a recursive DELETE.
//! Capability and action stay on the configured origin/path and normal auth.
use anyhow::{Context,Result,ensure};
use std::{collections::HashMap,sync::OnceLock,time::Duration};
use super::{checked_relative,webdav_transport};
const CAP:&str="x-cloudsync-empty-collection";
enum Auth{None,Basic(String,String),Bearer(String)}
pub struct EmptyCollection{
    base:reqwest013::Url,plan:webdav_transport::ProtocolPlan,auth:Auth,cap:OnceLock<bool>
}
pub(super) struct PreparedDirectMove{
    client:reqwest013::Client,request:reqwest013::Request,source:reqwest013::Url,
}
impl EmptyCollection{
    #[cfg(test)]
    pub(super) fn new(options:&HashMap<String,String>,prefs:webdav_transport::Prefs)->Result<Option<Self>>{
        let plan=webdav_transport::ProtocolPlan::new(prefs,options.get("endpoint").context("missing WebDAV endpoint")?)?;
        Self::new_with_plan(options,plan)
    }
    pub(super) fn new_with_plan(options:&HashMap<String,String>,plan:webdav_transport::ProtocolPlan)->Result<Option<Self>>{
        let mut base=reqwest013::Url::parse(options.get("endpoint").context("missing WebDAV endpoint")?)?;
        ensure!(matches!(base.scheme(),"http"|"https")&&base.username().is_empty()&&base.password().is_none()&&base.query().is_none()&&base.fragment().is_none(),"invalid WebDAV endpoint");
        let root=options.get("root").map(|x|x.trim_matches('/')).unwrap_or("");
        if !root.is_empty()&&checked_relative(root).is_err(){return Ok(None)}
        {
            let mut path=base.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid WebDAV base path"))?;
            path.pop_if_empty();
            if !root.is_empty(){for component in root.split('/'){path.push(component);}}
        }
        // Match OpenDAL's explicit token-over-basic precedence exactly.
        let auth=if let Some(t)=options.get("token").filter(|s|!s.is_empty()){Auth::Bearer(t.clone())}
        else if let Some(u)=options.get("username").filter(|s|!s.is_empty()){Auth::Basic(u.clone(),options.get("password").cloned().unwrap_or_default())}
        else{Auth::None};
        Ok(Some(Self{base,plan,auth,cap:OnceLock::new()}))
    }
    async fn request(&self,method:reqwest013::Method,url:reqwest013::Url)->Result<reqwest013::RequestBuilder>{
        let request=self.plan.isolated_request(method,url).await?.timeout(Duration::from_secs(15));
        Ok(match &self.auth{Auth::None=>request,Auth::Basic(u,p)=>request.basic_auth(u,Some(p)),Auth::Bearer(t)=>request.bearer_auth(t)})
    }
    async fn file_request(&self,method:reqwest013::Method,path:&str)->Result<reqwest013::RequestBuilder>{
        checked_relative(path)?;
        let mut url=self.base.clone();
        url.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid WebDAV base"))?
            .pop_if_empty().extend(path.split('/'));
        let req=self.plan.isolated_request(method,url).await?;
        Ok(match &self.auth{Auth::None=>req,Auth::Basic(u,p)=>req.basic_auth(u,Some(p)),Auth::Bearer(t)=>req.bearer_auth(t)})
    }
    #[doc(hidden)] pub async fn stream_put(&self,path:&str,body:reqwest013::Body,len:Option<u64>)->Result<()>{
        let mut req=self.file_request(reqwest013::Method::PUT,path).await?;
        if let Some(n)=len{req=req.header("Content-Length",n);}
        let reply=req.body(body).send().await.context("stream WebDAV upload")?;
        self.plan.observe(reply.version());
        ensure!(reply.status().is_success(),"WebDAV PUT refused ({})",reply.status());
        Ok(())
    }
    #[doc(hidden)] pub async fn download_location(&self,path:&str)->Result<Option<String>>{
        if !self.plan.permits_redirect_handoff(){return Ok(None)}
        let reply=self.file_request(reqwest013::Method::HEAD,path).await?
            .timeout(Duration::from_secs(8)).send().await?;
        if !matches!(reply.status().as_u16(),302|303|307){return Ok(None)}
        let Some(url)=self.plan.anonymous_redirect_target(&reply)else{return Ok(None)};
        // Independent provider-issued signed HTTPS URL, not another request
        // with the original DAV Authorization or Cookie attached.
        ensure!(url.username().is_empty()&&url.password().is_none()&&url.scheme()=="https"&&url.query().is_some(),"no temporary HTTPS download");
        Ok(Some(url.into()))
    }
    // Prepare every local/fallible request component before the caller
    // commits its durable intent. No MOVE is sent by this method.
    pub(super) async fn prepare_direct_move(&self,stage:&str,target:&str,overwrite:bool)->Result<PreparedDirectMove>{
        checked_relative(stage)?;checked_relative(target)?;
        let (sp,leaf)=stage.rsplit_once('/').context("missing Direct stage parent")?;
        let (tp,_)=target.rsplit_once('/').context("missing Direct target parent")?;
        self.prepare_owned_move_inner(stage,target,sp,tp,leaf,overwrite).await
    }
    // Same-parent owned-stage MOVE for Serve remote copy, allowing both
    // root-level and nested paths while preserving the exact owned-stage check.
    pub(super) async fn prepare_serve_move(&self,stage:&str,target:&str,overwrite:bool)->Result<PreparedDirectMove>{
        checked_relative(stage)?;checked_relative(target)?;
        let (sp,leaf)=stage.rsplit_once('/').unwrap_or(("",stage));
        let (tp,_)=target.rsplit_once('/').unwrap_or(("",target));
        self.prepare_owned_move_inner(stage,target,sp,tp,leaf,overwrite).await
    }
    async fn prepare_owned_move_inner(&self,stage:&str,target:&str,sp:&str,tp:&str,leaf:&str,overwrite:bool)->Result<PreparedDirectMove>{
        let suffix=leaf.strip_prefix(".cloudsync-upload-").context("invalid Direct stage name")?;
        ensure!(stage!=target&&sp==tp&&suffix.len()==32&&suffix.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"invalid Direct WebDAV MOVE scope");
        let url=|path:&str|->Result<reqwest013::Url>{let mut u=self.base.clone();{let mut parts=u.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid Direct WebDAV base"))?;parts.pop_if_empty();for part in path.split('/'){parts.push(part);}}Ok(u)};
        let source=url(stage)?;let destination=url(target)?;
        let method=reqwest013::Method::from_bytes(b"MOVE")?;
        let request=self.plan.staged_mutation_request(method,source.clone()).await?
            .header("Destination",destination.as_str()).header("Overwrite",if overwrite{"T"}else{"F"}).header(reqwest013::header::CONTENT_LENGTH,"0");
        let request=match &self.auth{Auth::None=>request,Auth::Basic(u,p)=>request.basic_auth(u,Some(p)),Auth::Bearer(t)=>request.bearer_auth(t)};
        let (client,request)=request.build_split();
        Ok(PreparedDirectMove{client,request:request.context("prepare Direct WebDAV MOVE")?,source})
    }
    // Called only after durable intent. The dedicated client cannot retry or
    // redirect. Any outcome other than complete same-origin success is HOLD,
    // even if the returned status looks like a precondition failure.
    pub(super) async fn dispatch_direct_move(&self,prepared:PreparedDirectMove)->Result<()>{
        let mut reply=prepared.client.execute(prepared.request).await.map_err(|_|anyhow::anyhow!("Direct WebDAV MOVE outcome unresolved; preserve source and stage"))?;
        self.plan.observe(reply.version());
        ensure!(reply.url()==&prepared.source&&self.plan.staged_put_response_version_ok(reply.version())&&matches!(reply.status().as_u16(),200|201|204),"Direct WebDAV MOVE outcome unresolved; preserve source and stage");
        let mut total=0usize;
        while let Some(chunk)=reply.chunk().await.map_err(|_|anyhow::anyhow!("Direct WebDAV MOVE response incomplete; preserve source and stage"))?{
            total=total.checked_add(chunk.len()).context("Direct MOVE response overflow")?;
            ensure!(total<=64*1024,"Direct MOVE response too large; preserve source and stage");
        }
        Ok(())
    }
    // Standard conditional DELETE for one verified data file. OpenDAL's
    // WebDAV deleter ignores OpDelete conditions, so use the same scoped
    // authenticated, no-retry/no-redirect HTTP mutation transport as MOVE.
    pub(super) async fn conditional_direct_delete(&self,path:&str,etag:&str)->Result<()>{
        checked_relative(path)?;
        ensure!(path.starts_with("files/")&&!path.ends_with('/')&&
            super::remote_full_read::strong_etag(etag),"Direct WebDAV strong file version required");
        let mut target=self.base.clone();{
            let mut parts=target.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid Direct WebDAV base"))?;
            parts.pop_if_empty();for component in path.split('/'){parts.push(component);}
        }
        let request=self.plan.staged_mutation_request(reqwest013::Method::DELETE,target.clone()).await?
            .header(reqwest013::header::IF_MATCH,etag).header(reqwest013::header::CONTENT_LENGTH,"0");
        let request=match &self.auth{Auth::None=>request,Auth::Basic(u,p)=>request.basic_auth(u,Some(p)),Auth::Bearer(t)=>request.bearer_auth(t)};
        let mut reply=request.send().await.map_err(|_|anyhow::anyhow!("Direct conditional WebDAV deletion outcome unknown; retain pending operation"))?;
        self.plan.observe(reply.version());
        ensure!(reply.url()==&target&&self.plan.staged_put_response_version_ok(reply.version())&&
            matches!(reply.status().as_u16(),200|204),"Direct conditional WebDAV deletion refused or outcome unknown; retain pending operation");
        let mut total=0usize;
        while let Some(chunk)=reply.chunk().await.map_err(|_|anyhow::anyhow!("Direct conditional WebDAV deletion reply incomplete; retain pending operation"))?{
            total=total.checked_add(chunk.len()).context("Direct conditional DELETE response overflow")?;
            ensure!(total<=64*1024,"Direct conditional DELETE response too large; retain pending operation");
        }
        Ok(())
    }
    fn capability(&self,expected:&reqwest013::Url,response:&reqwest013::Response,action:bool)->bool{
        qualified_empty_reply(expected,response.url(),self.plan.staged_put_response_version_ok(response.version()),
            response.status(),response.headers().get(CAP).is_some_and(|v|v=="1"),action)
    }
    pub(super) fn supported(&self,runtime:&tokio::runtime::Runtime)->bool{
        *self.cap.get_or_init(||runtime.block_on(async{
                        let Ok(request)=self.request(reqwest013::Method::OPTIONS,self.base.clone()).await else{return false};
            request.send().await.ok().is_some_and(|r|{self.plan.observe(r.version());self.capability(&self.base,&r,false)})
        }))
    }
    pub(super) fn remove_empty(&self,runtime:&tokio::runtime::Runtime,p:&str)->Result<()>{
        checked_relative(p)?;
        ensure!(self.supported(runtime),"WebDAV atomic empty-only deletion unsupported");
        let mut target=self.base.clone();{
            let mut parts=target.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid WebDAV base path"))?;
            parts.pop_if_empty();for component in p.split('/'){parts.push(component);}
        }
        let method=reqwest013::Method::from_bytes(b"CLOUDSYNC-REMOVE-EMPTY-COLLECTION")?;
                let reply=runtime.block_on(async{
            let request=self.request(method,target.clone()).await?;
            let reply=request.send().await.map_err(|_|anyhow::anyhow!("WebDAV empty-only request failed"))?;
            self.plan.observe(reply.version());
            Ok::<_,anyhow::Error>(reply)
        })?;
        ensure!(self.capability(&target,&reply,true),"WebDAV empty-only request refused or could not remove directory");
        Ok(())
    }
}

// The capability and mutation acknowledgement must describe the exact request
// URL and already selected protocol, not merely an HTTP success/header pair.
fn qualified_empty_reply(expected:&reqwest013::Url,actual:&reqwest013::Url,version_ok:bool,
    status:reqwest013::StatusCode,capability:bool,action:bool)->bool{
    expected==actual&&version_ok&&capability&&
        (if action{status==reqwest013::StatusCode::NO_CONTENT}else{status.is_success()})
}
#[cfg(test)]mod tests{
 use super::*;
 use std::sync::{Arc,Mutex,mpsc};
 #[test]fn empty_collection_reply_requires_exact_url_selected_protocol_and_action_status(){
  let target=reqwest013::Url::parse("https://fixture.invalid/dav/owned").unwrap();
  let wrong=reqwest013::Url::parse("https://fixture.invalid/dav/neighbor").unwrap();
  use reqwest013::StatusCode;
  for action in [false,true]{
   let status=if action{StatusCode::NO_CONTENT}else{StatusCode::OK};
   assert!(qualified_empty_reply(&target,&target,true,status,true,action));
   assert!(!qualified_empty_reply(&target,&wrong,true,status,true,action));
   assert!(!qualified_empty_reply(&target,&target,false,status,true,action));
   assert!(!qualified_empty_reply(&target,&target,true,status,false,action));
   assert!(!qualified_empty_reply(&target,&target,true,StatusCode::TEMPORARY_REDIRECT,true,action));
  }
  assert!(!qualified_empty_reply(&target,&target,true,StatusCode::OK,true,true));
 }
 #[test]fn conditional_direct_webdav_delete_uses_one_strong_authenticated_request(){
  use axum::response::IntoResponse;
  let (tx,rx)=mpsc::channel();let (stop,done)=tokio::sync::oneshot::channel();
  let seen=Arc::new(Mutex::new(Vec::<(String,String,String)>::new()));
  let live=Arc::new(Mutex::new(true));let captured=seen.clone();let object=live.clone();
  let h=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
    let router=axum::Router::new().fallback(move|req:axum::extract::Request|{let c=captured.clone();let object=object.clone();async move{
      let tag=req.headers().get("if-match").and_then(|v|v.to_str().ok()).unwrap_or("").to_owned();
      assert_eq!(req.headers().get("authorization").and_then(|v|v.to_str().ok()),Some("Basic dGVzdDpzeW50aGV0aWMtb25seQ=="));
      c.lock().unwrap().push((req.method().as_str().to_owned(),req.uri().path().to_owned(),tag.clone()));
      if tag=="\"redirect\""{return (axum::http::StatusCode::TEMPORARY_REDIRECT,[("location","/elsewhere")],"").into_response();}
      if tag=="\"unsupported\""{return axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response();}
      if tag!="\"current\""{return axum::http::StatusCode::PRECONDITION_FAILED.into_response();}
      *object.lock().unwrap()=false;
      axum::http::StatusCode::NO_CONTENT.into_response()
    }});
    let l=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();tx.send(l.local_addr().unwrap()).unwrap();
    axum::serve(l,router).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
  }));
  let addr=rx.recv().unwrap();let options=HashMap::from([("endpoint".into(),format!("http://{addr}/dav")),("root".into(),"/own".into()),("username".into(),"test".into()),("password".into(),"synthetic-only".into())]);
  let c=EmptyCollection::new(&options,webdav_transport::Prefs::default()).unwrap().unwrap();
  let rt=tokio::runtime::Runtime::new().unwrap();
  assert!(rt.block_on(c.conditional_direct_delete("files/item","W/\"weak\"")).is_err());
  assert!(rt.block_on(c.conditional_direct_delete("other/item","\"current\"")).is_err());
  assert!(seen.lock().unwrap().is_empty());
  for tag in ["\"stale\"","\"unsupported\"","\"redirect\""]{
    assert!(rt.block_on(c.conditional_direct_delete("files/item",tag)).is_err());
    assert!(*live.lock().unwrap());
  }
  rt.block_on(c.conditional_direct_delete("files/item","\"current\"")).unwrap();
  assert!(!*live.lock().unwrap());
  assert_eq!(*seen.lock().unwrap(),["\"stale\"","\"unsupported\"","\"redirect\"","\"current\""].into_iter()
    .map(|s|("DELETE".to_owned(),"/dav/own/files/item".to_owned(),s.to_owned())).collect::<Vec<_>>());
  stop.send(()).unwrap();h.join().unwrap();
 }
 #[test]fn generic_or_redirected_webdav_never_gets_custom_mutation(){
  for redirect in [false,true]{
   let (tx,rx)=mpsc::channel();let (stop,done)=tokio::sync::oneshot::channel();
   let seen=Arc::new(Mutex::new(Vec::<(String,String)>::new()));let captured=seen.clone();
   let h=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
     let router=axum::Router::new().fallback(move|req:axum::extract::Request|{let c=captured.clone();async move{
       c.lock().unwrap().push((req.method().as_str().to_owned(),req.uri().path().to_owned()));
       if redirect{(axum::http::StatusCode::TEMPORARY_REDIRECT,[("location","/redirect-target")],"").into_response()}
       else{axum::http::StatusCode::OK.into_response()}
     }});
     let l=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();tx.send(l.local_addr().unwrap()).unwrap();
     axum::serve(l,router).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
   }));
   use axum::response::IntoResponse;
   let addr=rx.recv().unwrap();let options=HashMap::from([("endpoint".into(),format!("http://{addr}/dav")),("root".into(),"/own".into()),("username".into(),"test".into()),("password".into(),"synthetic-only".into())]);
   let c=EmptyCollection::new(&options,webdav_transport::Prefs::default()).unwrap().unwrap();
   let rt=tokio::runtime::Runtime::new().unwrap();assert!(!c.supported(&rt));
   assert!(c.remove_empty(&rt,"files/dir").is_err());
   assert_eq!(*seen.lock().unwrap(),vec![("OPTIONS".to_owned(),"/dav/own".to_owned())]);
   stop.send(()).unwrap();h.join().unwrap();
  }
 }
}

#[path="webdav_stage_put.rs"] mod webdav_stage_put;
#[path="webdav_preview_read.rs"] pub(crate) mod webdav_preview_read;
#[path="webdav_quota.rs"] mod webdav_quota;
