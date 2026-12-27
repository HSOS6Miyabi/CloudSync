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
    // Prepare every local/fallible request component before the caller
    // commits its durable intent. No MOVE is sent by this method.
    pub(super) async fn prepare_direct_move(&self,stage:&str,target:&str,overwrite:bool)->Result<PreparedDirectMove>{
        checked_relative(stage)?;checked_relative(target)?;
        let (sp,leaf)=stage.rsplit_once('/').context("missing Direct stage parent")?;
        let (tp,_)=target.rsplit_once('/').context("missing Direct target parent")?;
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
    fn capability(response:&reqwest013::Response)->bool{
        response.status().is_success()&&response.headers().get(CAP).is_some_and(|v|v=="1")
    }
    pub(super) fn supported(&self,runtime:&tokio::runtime::Runtime)->bool{
        *self.cap.get_or_init(||runtime.block_on(async{
                        let Ok(request)=self.request(reqwest013::Method::OPTIONS,self.base.clone()).await else{return false};
            request.send().await.ok().is_some_and(|r|{self.plan.observe(r.version());Self::capability(&r)})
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
            let request=self.request(method,target).await?;
            let reply=request.send().await.map_err(|_|anyhow::anyhow!("WebDAV empty-only request failed"))?;
            self.plan.observe(reply.version());
            Ok::<_,anyhow::Error>(reply)
        })?;
        ensure!(reply.status()==reqwest013::StatusCode::NO_CONTENT&&Self::capability(&reply),"WebDAV empty-only request refused or could not remove directory");
        Ok(())
    }
}

#[cfg(test)]mod tests{
 use super::*;
 use std::sync::{Arc,Mutex,mpsc};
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
