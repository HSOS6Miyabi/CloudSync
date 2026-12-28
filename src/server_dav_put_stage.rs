//! Detached request-scoped DAV PUT stage. No routing, publication, receipt,
//! remote access, or automatic cleanup/replay is performed by this module.
//! dav-server 0.8 flushes before its final body-length validation: flush only
//! seals the private stage; a later successful handler response is required.
use super::*;
use bytes::{Buf,Bytes};
use dav_server::fs::{DavFile,DavMetaData,FsError,FsFuture,FsResult,OpenOptions as DavOpenOptions};
use std::io::{Read,Seek,SeekFrom,Write};
use std::path::PathBuf;

struct StageInner{stage:Option<ScopedUploadStage>,flushed:bool,failed:bool,body_bytes:u64}
fn verify_private_stage(w:&Workspace,stage:&ScopedUploadStage)->Result<()>{
    stage.verify(w)?;
    #[cfg(windows)] crate::managed_local_security::private_file_locked(&stage.file)?;
    #[cfg(unix)] {use std::os::unix::fs::MetadataExt;
        ensure!(stage.file.metadata()?.mode()&0o077==0,"DAV stage private mode unavailable");}
    Ok(())
}
struct DavPutScope{
    w:Workspace,policy:Arc<crate::storage::Policy>,gate:Arc<Mutex<()>>,
    name:String,old:Entry,id:String,path:PathBuf,inner:Mutex<StageInner>,
}
/// Created only under the existing server write guard. The real DAV handler
/// must perform all If/lock checks and call open after accepting its options.
/// A generated upload leaf without a descriptor is intentionally not adoptable
/// by existing prepare/commit/expiry paths; a failed stage remains retained.
pub(super) struct DavPutStage{scope:Arc<DavPutScope>}
/// Held, verified bytes only. This is NOT a publication/receipt capability.
/// A future server integration must verify current indexed epoch/revision,
/// exact stage identity and publication semantics before any durable commit.
pub(super) struct CompletedDavPutStage{
    pub(super) id:String,pub(super) name:String,pub(super) old:Entry,
    pub(super) manifest:Manifest,pub(super) stage:ScopedUploadStage,
}
impl DavPutScope{
    fn verify_old(&self)->Result<()>{
        self.w.verify()?;let now=self.w.inspect(&self.name,None,true)?;
        ensure!(now.same(&self.old)&&(self.old.kind!="file"||(!self.old.file_key.is_empty()&&now.file_key==self.old.file_key&&now.modified==self.old.modified)),
            "DAV PUT predecessor drift; retain stage");Ok(())
    }
    fn check_growth(&self,previous:u64,requested:u64)->Result<()>{
        crate::storage::check_stage(&self.w,&self.policy,previous,requested)?;
        ensure!(fs2::available_space(&self.w.work)? >= requested.saturating_sub(previous),"DAV stage free space exhausted");
        Ok(())
    }
    fn mutation<T>(&self,f:impl FnOnce(&mut ScopedUploadStage,&mut u64)->FsResult<T>)->FsResult<T>{
        let mut i=self.inner.lock().map_err(|_|FsError::GeneralFailure)?;
        if i.failed||i.flushed{return Err(FsError::GeneralFailure);}
        let StageInner{stage,body_bytes,..}=&mut *i;
        let result=f(stage.as_mut().ok_or(FsError::GeneralFailure)?,body_bytes);
        if result.is_err(){i.failed=true;}
        result
    }
}
impl DavPutStage{
    pub(super) fn new(w:Workspace,policy:Arc<crate::storage::Policy>,gate:Arc<Mutex<()>>,name:&str,old:Entry)->Result<Self>{
        ensure!(valid_path(name)&&(!old.exists()||old.kind=="file"),"DAV PUT ordinary file scope required");
        let id=digest(new_id().as_bytes());let path=w.work.join(format!("upload-{id}"));
        let scope=Arc::new(DavPutScope{w,policy,gate,name:name.to_owned(),old,id,path,
            inner:Mutex::new(StageInner{stage:None,flushed:false,failed:false,body_bytes:0})});
        scope.verify_old()?;Ok(Self{scope})
    }
    /// The existing handler's create/create_new/truncate flags are retained.
    /// Content-Range PUT uses truncate=false: copy the exact predecessor first
    /// and honor seek/write on that independent copy, preserving untouched bytes.
    /// PATCH/append is not part of this staged PUT seam.
    pub(super) fn open(&self,o:DavOpenOptions)->FsFuture<'_,Box<dyn DavFile>>{
        let s=self.scope.clone();Box::pin(async move{
            let file_scope=s.clone();tokio::task::spawn_blocking(move||->FsResult<()>{
                if !o.write||o.read||o.append{return Err(FsError::NotImplemented);}
                let mut i=s.inner.lock().map_err(|_|FsError::GeneralFailure)?;
                if i.stage.is_some()||i.failed||i.flushed{return Err(FsError::GeneralFailure);}
                if o.create_new&&s.old.exists(){return Err(FsError::Exists);}
                if !o.create&&!s.old.exists(){return Err(FsError::NotFound);}
                s.verify_old().map_err(|_|FsError::Forbidden)?;
                let p=s.w.path(&s.name).map_err(|_|FsError::Forbidden)?;
                let parent=p.parent().ok_or(FsError::NotFound)?;
                if !parent.is_dir(){return Err(FsError::NotFound);}
                let _reserve=s.gate.lock().map_err(|_|FsError::GeneralFailure)?;
                let predecessor=if s.old.exists(){s.old.size}else{0};
                s.check_growth(0,predecessor.max(o.size.unwrap_or(0))).map_err(|_|FsError::InsufficientStorage)?;
                // Partial update reuses the existing exact held source copy.
                // Private independent copy is never the named live file.
                let result=(||->Result<ScopedUploadStage>{
                    let stage=if s.old.exists(){
                        s.w.independent_history_copy(&p,&s.path,&s.old,true,false)?;
                        ScopedUploadStage::open(&s.w,&s.path,true,false)?
                    }else{ScopedUploadStage::open(&s.w,&s.path,true,true)?};
                    #[cfg(unix)] if !s.old.exists(){use std::os::unix::fs::PermissionsExt;stage.file.set_permissions(fs::Permissions::from_mode(0o600))?;}
                    verify_private_stage(&s.w,&stage)?;ensure!(stage.file.metadata()?.len()==predecessor,"DAV stage predecessor extent");
                    if o.truncate{stage.file.set_len(0)?;}verify_private_stage(&s.w,&stage)?;
                    s.verify_old()?;Ok(stage)
                })();
                match result{Ok(stage)=>{i.stage=Some(stage);Ok(())},Err(_)=>{i.failed=true;Err(FsError::GeneralFailure)}}
            }).await.map_err(|_|FsError::GeneralFailure)??;
            Ok(Box::new(DavStagedFile{scope:file_scope}) as Box<dyn DavFile>)
        })
    }
    /// Called after the original handler returns. In particular, flush alone
    /// never proves complete input. A non-success never yields publishable
    /// stage bytes; the incomplete generated leaf is retained, not replayed.
    pub(super) fn finish_after_handler(self,status:StatusCode)->Result<CompletedDavPutStage>{
        ensure!(matches!(status,StatusCode::CREATED|StatusCode::NO_CONTENT),"DAV handler did not accept the request; retain stage");
        let s=Arc::try_unwrap(self.scope).map_err(|_|anyhow::anyhow!("DAV handler still holds stage"))?;
        s.verify_old()?;
        let mut i=s.inner.lock().map_err(|_|anyhow::anyhow!("DAV stage lock poisoned"))?;
        ensure!(i.flushed&&!i.failed,"DAV stage not completely flushed");
        let mut stage=i.stage.take().context("DAV stage absent")?;drop(i);
        verify_private_stage(&s.w,&stage)?;stage.file.sync_all()?;
        stage.file.seek(SeekFrom::Start(0))?;let manifest=manifest(&mut stage.file)?;
        ensure!(manifest.valid()&&manifest.size==stage.file.metadata()?.len(),"DAV stage manifest extent differs");
        verify_private_stage(&s.w,&stage)?;sync_dir(&s.w.work)?;s.verify_old()?;
        // No protocol response/ETag may be derived from this private file.
        // Caller must perform exact existing durable publication+receipt first.
        Ok(CompletedDavPutStage{id:s.id,name:s.name,old:s.old,manifest,stage})
    }
}
struct DavStagedFile{scope:Arc<DavPutScope>}
impl std::fmt::Debug for DavStagedFile{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("DavStagedFile")}
}
impl DavStagedFile{
    fn write_owned(&self,mut data:Box<dyn Buf+Send>)->FsFuture<'_,()>{
        let s=self.scope.clone();Box::pin(async move{
            tokio::task::spawn_blocking(move||s.mutation(|stage,body_bytes|{
                let _reserve=s.gate.lock().map_err(|_|FsError::GeneralFailure)?;
                verify_private_stage(&s.w,stage).map_err(|_|FsError::Forbidden)?;
                let previous=stage.file.metadata().map_err(FsError::from)?.len();
                let count:u64=data.remaining().try_into().map_err(|_|FsError::TooLarge)?;
                let end=stage.file.stream_position().map_err(FsError::from)?.checked_add(count).ok_or(FsError::TooLarge)?;
                let requested=previous.max(end);
                s.check_growth(previous,requested).map_err(|_|FsError::InsufficientStorage)?;
                while data.has_remaining(){let chunk=data.chunk();if chunk.is_empty(){return Err(FsError::GeneralFailure);}
                    let n=chunk.len();stage.file.write_all(chunk).map_err(FsError::from)?;data.advance(n);}
                *body_bytes=body_bytes.checked_add(count).ok_or(FsError::TooLarge)?;
                verify_private_stage(&s.w,stage).map_err(|_|FsError::Forbidden)?;Ok(())
            })).await.map_err(|_|FsError::GeneralFailure)?
        })
    }
}
impl DavFile for DavStagedFile{
    // The handler's private-stage metadata must not be returned as live ETag.
    // After successful commit the outer request must qualify actual live headers.
    fn metadata(&mut self)->FsFuture<Box<dyn DavMetaData>>{Box::pin(async{Err(FsError::NotImplemented)})}
    fn write_buf(&mut self,data:Box<dyn Buf+Send>)->FsFuture<()>{self.write_owned(data)}
    fn write_bytes(&mut self,data:Bytes)->FsFuture<()>{self.write_owned(Box::new(data))}
    fn read_bytes(&mut self,_:usize)->FsFuture<Bytes>{Box::pin(async{Err(FsError::NotImplemented)})}
    fn seek(&mut self,pos:SeekFrom)->FsFuture<u64>{
        let s=self.scope.clone();Box::pin(async move{tokio::task::spawn_blocking(move||s.mutation(|stage,_|{
            stage.file.seek(pos).map_err(FsError::from)
        })).await.map_err(|_|FsError::GeneralFailure)?})
    }
    fn flush(&mut self)->FsFuture<()>{
        let s=self.scope.clone();Box::pin(async move{tokio::task::spawn_blocking(move||{
            let mut i=s.inner.lock().map_err(|_|FsError::GeneralFailure)?;
            if i.failed||i.flushed{return Err(FsError::GeneralFailure);}
            let result=(||->Result<()>{let stage=i.stage.as_mut().context("DAV stage absent")?;
                verify_private_stage(&s.w,&stage)?;stage.file.sync_all()?;verify_private_stage(&s.w,stage)?;Ok(())})();
            if result.is_err(){i.failed=true;return Err(FsError::GeneralFailure);}i.flushed=true;Ok(())
        }).await.map_err(|_|FsError::GeneralFailure)?})
    }
}
// The locked dav-server supports per-request config overlay. Keep the original
// locksystem, prefix, authentication context and conditional evaluation; only
// redirect this request's exact selected writable regular-file open.
#[derive(Clone)]
struct DavPutFs{ordinary:crate::davfs::WorkspaceFs,stage:Arc<DavPutScope>}
impl dav_server::fs::DavFileSystem for DavPutFs{
    fn open<'a>(&'a self,p:&'a DavPath,o:DavOpenOptions)->FsFuture<'a,Box<dyn DavFile>>{
        if !o.write{return dav_server::fs::DavFileSystem::open(&self.ordinary,p,o);}
        Box::pin(async move{
            let relative=std::str::from_utf8(p.as_bytes()).map_err(|_|FsError::Forbidden)?.trim_matches('/');
            if relative!=self.stage.name||!valid_path(relative){return Err(FsError::Forbidden);}
            DavPutStage{scope:self.stage.clone()}.open(o).await
        })
    }
    fn metadata<'a>(&'a self,p:&'a DavPath)->FsFuture<'a,Box<dyn DavMetaData>>{
        dav_server::fs::DavFileSystem::metadata(&self.ordinary,p)
    }
    fn symlink_metadata<'a>(&'a self,p:&'a DavPath)->FsFuture<'a,Box<dyn DavMetaData>>{
        dav_server::fs::DavFileSystem::symlink_metadata(&self.ordinary,p)
    }
    fn read_dir<'a>(&'a self,p:&'a DavPath,m:dav_server::fs::ReadDirMeta)->FsFuture<'a,dav_server::fs::FsStream<Box<dyn dav_server::fs::DavDirEntry>>>{
        dav_server::fs::DavFileSystem::read_dir(&self.ordinary,p,m)
    }
    // All default filesystem mutation methods remain unimplemented: this
    // request-scoped adapter is never a generic mutable DAV filesystem.
}
impl DavPutStage{
    /// Complete only after the original handler's actual result. On a rejected
    /// request return its exact original response. On success return sealed
    /// bytes and the ORIGINAL status/headers, EXCEPT entity validators are
    /// deliberately absent until actual durable publication + live metadata.
    /// No caller may deliver the successful response from this seam alone.
    pub(super) async fn run_original_handler(self,dav:&DavHandler,req:Request<Body>)->Result<DavPutHandled>{
        ensure!(req.method()==axum::http::Method::PUT,"detached stage only accepts PUT");
        let fs=DavPutFs{ordinary:crate::davfs::WorkspaceFs::new(self.scope.w.clone()),stage:self.scope.clone()};
        let response=dav.handle_with(DavHandler::builder().filesystem(Box::new(fs)),req).await.map(Body::new);
        if !matches!(response.status(),StatusCode::CREATED|StatusCode::NO_CONTENT){
            return Ok(DavPutHandled::Rejected(response));
        }
        let stage=self.finish_after_handler(response.status())?;
        let mut response=response;
        response.headers_mut().remove(axum::http::header::ETAG);
        response.headers_mut().remove(axum::http::header::LAST_MODIFIED);
        Ok(DavPutHandled::Staged{stage,response:UnpublishedDavPutResponse(response)})
    }
}
// A successful library handler response is not an HTTP success yet. Its
// underlying response is private and this detached module never exposes it.
// Future commit/receipt code must take this token and build live validators
// from the exact post-commit file before returning the HTTP response.
pub(super) enum DavPutHandled{Rejected(Response),Staged{stage:CompletedDavPutStage,response:UnpublishedDavPutResponse}}
pub(super) struct UnpublishedDavPutResponse(Response);

#[cfg(test)]
mod tests{
    use super::*;
    fn put_options(truncate:bool,create_new:bool,size:u64)->DavOpenOptions{
        DavOpenOptions{read:false,write:true,append:false,truncate,create:true,create_new,size:Some(size),checksum:None}
    }
    #[tokio::test]
    async fn dav_put_detached_partial_and_rejected_complete_preserve_live_bytes()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;let w=Workspace::open(&root,&state)?;
        let live=root.join("partial.bin");let original=b"abcdefghi";fs::write(&live,original)?;
        let old=w.inspect("partial.bin",None,true)?;let policy=Arc::new(crate::storage::Policy::default());
        let gate=Arc::new(Mutex::new(()));
        let stage=DavPutStage::new(w.clone(),policy.clone(),gate.clone(),"partial.bin",old.clone())?;
        let mut file=stage.open(put_options(false,false,2)).await.map_err(|e|anyhow::anyhow!("stage open {e:?}"))?;
        file.seek(SeekFrom::Start(3)).await.map_err(|e|anyhow::anyhow!("stage seek {e:?}"))?;
        file.write_bytes(Bytes::from_static(b"XY")).await.map_err(|e|anyhow::anyhow!("stage write {e:?}"))?;
        file.flush().await.map_err(|e|anyhow::anyhow!("stage flush {e:?}"))?;drop(file);
        ensure!(fs::read(&live)?==original,"flush changed named live predecessor");
        let mut ready=stage.finish_after_handler(StatusCode::NO_CONTENT)?;
        ensure!(ready.manifest.size==9&&ready.manifest.hash==digest(b"abcXYfghi"),"range copy lost untouched bytes");
        ready.stage.file.seek(SeekFrom::Start(0))?;let mut staged=Vec::new();ready.stage.file.read_to_end(&mut staged)?;
        ensure!(staged==b"abcXYfghi"&&w.inspect("partial.bin",None,true)?.file_key==old.file_key
            &&fs::read(&live)?==original,"stage publication occurred unexpectedly");
        let stage=DavPutStage::new(w.clone(),policy.clone(),gate.clone(),"partial.bin",old.clone())?;
        let mut file=stage.open(put_options(true,false,4)).await.map_err(|e|anyhow::anyhow!("stage open {e:?}"))?;
        file.write_bytes(Bytes::from_static(b"xx")).await.map_err(|e|anyhow::anyhow!("stage write {e:?}"))?;
        file.flush().await.map_err(|e|anyhow::anyhow!("stage flush {e:?}"))?;drop(file);
        // Represents dav-server's final body-length rejection AFTER flush.
        ensure!(stage.finish_after_handler(StatusCode::BAD_REQUEST).is_err(),"rejected handler became ready");
        ensure!(fs::read(&live)?==original&&w.inspect("partial.bin",None,true)?.file_key==old.file_key,
            "failed handler changed existing bytes or identity");
        Ok(())
    }
    #[tokio::test]
    async fn dav_put_original_handler_conditions_and_body_completion_stay_unpublished()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
        let w=Workspace::open(&root,&state)?;let live=root.join("partial.bin");fs::write(&live,b"abcdefghi")?;
        let old=w.inspect("partial.bin",None,true)?;let policy=Arc::new(crate::storage::Policy::default());let gate=Arc::new(Mutex::new(()));
        let dav=DavHandler::builder().filesystem(Box::new(crate::davfs::WorkspaceFs::new(w.clone())))
            .locksystem(MemLs::new()).strip_prefix("/dav").hide_symlinks(true).build_handler();
        let attempt=||DavPutStage::new(w.clone(),policy.clone(),gate.clone(),"partial.bin",old.clone());
        let req=Request::builder().method("PUT").uri("/dav/partial.bin").header("if-none-match","*")
            .header("content-length","2").body(Body::from("zz"))?;
        match attempt()?.run_original_handler(&dav,req).await?{
            DavPutHandled::Rejected(r)=>ensure!(r.status()==StatusCode::PRECONDITION_FAILED,"original conditional status changed"),
            _=>anyhow::bail!("precondition unexpectedly staged"),
        }
        let req=Request::builder().method("PUT").uri("/dav/partial.bin").header("content-range","bytes 3-4/9")
            .header("content-length","2").body(Body::from("XY"))?;
        match attempt()?.run_original_handler(&dav,req).await?{
            DavPutHandled::Staged{stage,response}=>{
                ensure!(stage.manifest.size==9&&stage.manifest.hash==digest(b"abcXYfghi"),"actual handler partial bytes differ");
                ensure!(response.0.status()==StatusCode::NO_CONTENT&&!response.0.headers().contains_key(axum::http::header::ETAG)
                    &&!response.0.headers().contains_key(axum::http::header::LAST_MODIFIED),"unpublished response exposes private validator");
            },_=>anyhow::bail!("original partial request refused"),
        }
        let req=Request::builder().method("PUT").uri("/dav/partial.bin").header("content-length","4").body(Body::from("xx"))?;
        match attempt()?.run_original_handler(&dav,req).await?{
            DavPutHandled::Rejected(r)=>ensure!(r.status()==StatusCode::BAD_REQUEST,"original incomplete body result changed"),
            _=>anyhow::bail!("incomplete request staged despite final body check"),
        }
        ensure!(fs::read(&live)?==b"abcdefghi"&&w.inspect("partial.bin",None,true)?.file_key==old.file_key,"named live predecessor changed");
        Ok(())
    }
}
