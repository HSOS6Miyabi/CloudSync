use cloudsync_base::model::{valid_path,Workspace};
use dav_server::{davpath::DavPath,fs::{DavDirEntry,DavFile,DavFileSystem,DavMetaData,DavProp,FsError,FsFuture,FsResult,FsStream,OpenOptions,ReadDirMeta},localfs::LocalFs};
use futures_util::StreamExt;
use std::time::SystemTime;

#[derive(Clone)]
pub struct WorkspaceFs{workspace:Workspace,inner:Box<LocalFs>}
impl WorkspaceFs{
    pub fn new(workspace:Workspace)->Self{
        let inner=LocalFs::new(&workspace.root,false,false,false);
        Self{workspace,inner}
    }
    fn check_sync(workspace:&Workspace,raw_bytes:&[u8],allow_root:bool)->FsResult<()>{
        let name=std::str::from_utf8(raw_bytes).map_err(|_|FsError::Forbidden)?.trim_matches('/');
        if name.is_empty(){
            if !allow_root{return Err(FsError::Forbidden);}
            return workspace.verify().map_err(|_|FsError::Forbidden);
        }
        if !valid_path(name){return Err(FsError::Forbidden);}
        workspace.path(name).map(|_|()).map_err(|_|FsError::Forbidden)
    }
    async fn check(&self,p:&DavPath,allow_root:bool)->FsResult<()>{
        let workspace=self.workspace.clone();
        let raw=p.as_bytes().to_vec();
        cloudsync_base::transfer::dispatch::indexed(move||Self::check_sync(&workspace,&raw,allow_root))
            .await
            .map_err(|_|FsError::GeneralFailure)?
    }
}
impl DavFileSystem for WorkspaceFs{
    fn open<'a>(&'a self,p:&'a DavPath,o:OpenOptions)->FsFuture<'a,Box<dyn DavFile>>{
        Box::pin(async move{self.check(p,false).await?;DavFileSystem::open(&*self.inner,p,o).await})
    }
    fn read_dir<'a>(&'a self,p:&'a DavPath,m:ReadDirMeta)->FsFuture<'a,FsStream<Box<dyn DavDirEntry>>>{
        Box::pin(async move{
            self.check(p,true).await?;
            // Filter every directory enumeration, including recursive PROPFIND
            // and COPY. An HTTP path check alone cannot hide internal entries.
            let entries=DavFileSystem::read_dir(&*self.inner,p,m).await?;
            let stream=entries.filter_map(|entry|async move{
                match entry{
                    Err(e)=>Some(Err(e)),
                    Ok(e)=>{
                        let name=e.name();
                        if !std::str::from_utf8(&name).is_ok_and(|s|valid_path(s)&&!s.contains('/')){return None;}
                        match e.is_symlink().await{Ok(false)=>Some(Ok(e)),Ok(true)=>None,Err(err)=>Some(Err(err))}
                    }
                }
            });
            Ok(Box::pin(stream) as FsStream<Box<dyn DavDirEntry>>)
        })
    }
    fn metadata<'a>(&'a self,p:&'a DavPath)->FsFuture<'a,Box<dyn DavMetaData>>{
        Box::pin(async move{self.check(p,true).await?;DavFileSystem::metadata(&*self.inner,p).await})
    }
    fn symlink_metadata<'a>(&'a self,p:&'a DavPath)->FsFuture<'a,Box<dyn DavMetaData>>{
        Box::pin(async move{self.check(p,true).await?;DavFileSystem::symlink_metadata(&*self.inner,p).await})
    }
    fn create_dir<'a>(&'a self,p:&'a DavPath)->FsFuture<'a,()>{
        Box::pin(async move{self.check(p,false).await?;DavFileSystem::create_dir(&*self.inner,p).await})
    }
    fn remove_dir<'a>(&'a self,p:&'a DavPath)->FsFuture<'a,()>{
        Box::pin(async move{self.check(p,false).await?;DavFileSystem::remove_dir(&*self.inner,p).await})
    }
    fn remove_file<'a>(&'a self,p:&'a DavPath)->FsFuture<'a,()>{
        Box::pin(async move{self.check(p,false).await?;DavFileSystem::remove_file(&*self.inner,p).await})
    }
    fn rename<'a>(&'a self,from:&'a DavPath,to:&'a DavPath)->FsFuture<'a,()>{
        Box::pin(async move{self.check(from,false).await?;self.check(to,false).await?;DavFileSystem::rename(&*self.inner,from,to).await})
    }
    fn copy<'a>(&'a self,from:&'a DavPath,to:&'a DavPath)->FsFuture<'a,()>{
        Box::pin(async move{self.check(from,false).await?;self.check(to,false).await?;DavFileSystem::copy(&*self.inner,from,to).await})
    }
    fn set_accessed<'a>(&'a self,p:&'a DavPath,t:SystemTime)->FsFuture<'a,()>{
        Box::pin(async move{self.check(p,false).await?;DavFileSystem::set_accessed(&*self.inner,p,t).await})
    }
    fn set_modified<'a>(&'a self,p:&'a DavPath,t:SystemTime)->FsFuture<'a,()>{
        Box::pin(async move{self.check(p,false).await?;DavFileSystem::set_modified(&*self.inner,p,t).await})
    }
    fn have_props<'a>(&'a self,p:&'a DavPath)->std::pin::Pin<Box<dyn std::future::Future<Output=bool>+Send+'a>>{
        Box::pin(async move{
            if self.check(p,true).await.is_err(){return false;}
            DavFileSystem::have_props(&*self.inner,p).await
        })
    }
    fn patch_props<'a>(&'a self,p:&'a DavPath,patch:Vec<(bool,DavProp)>)->FsFuture<'a,Vec<(axum::http::StatusCode,DavProp)>>{
        Box::pin(async move{self.check(p,false).await?;DavFileSystem::patch_props(&*self.inner,p,patch).await})
    }
    fn get_props<'a>(&'a self,p:&'a DavPath,content:bool)->FsFuture<'a,Vec<DavProp>>{
        Box::pin(async move{self.check(p,true).await?;DavFileSystem::get_props(&*self.inner,p,content).await})
    }
    fn get_prop<'a>(&'a self,p:&'a DavPath,prop:DavProp)->FsFuture<'a,Vec<u8>>{
        Box::pin(async move{self.check(p,true).await?;DavFileSystem::get_prop(&*self.inner,p,prop).await})
    }
    fn get_quota(&self)->FsFuture<'_,(u64,Option<u64>)>{DavFileSystem::get_quota(&*self.inner)}
}
