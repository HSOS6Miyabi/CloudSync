use crate::model::{digest,Entry,Manifest,valid_path};
use crate::wps::{WpsClient,WpsIdentity};
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize};
use std::{ffi::c_void,os::windows::ffi::OsStrExt,path::Path,sync::Arc, time::{Duration,UNIX_EPOCH}};
use reqwest::blocking::Client;
type ReadRange=extern "C" fn(*mut c_void,*const u8,u32,i64,*mut u8,u32)->i32;
extern "C"{
    fn cs_expose_placeholders()->i32;
    fn cs_cloud_volume(root:*const u16)->i32;
    fn cs_desktop_root(out:*mut u16,cap:u32)->i32;
    fn cs_check_agent_idle()->i32;
    fn cs_file_id(p:*const u16,volume:*mut u64,id:*mut u64)->i32;
    fn cs_is_cloud(p:*const u16)->i32;
    fn cs_query(p:*const u16,b:*mut u8,cap:u32,len:*mut u32,state:*mut i32,size:*mut u64,on_disk:*mut u64,pinned:*mut i32)->i32;
    fn cs_keep_local(p:*const u16)->i32;
    fn cs_cache_policy(p:*const u16,id:*const u8,len:u32,exclude:i32)->i32;
    fn cs_provider_status(p:*mut c_void,status:i32)->i32;
    fn cs_shell_registered(p:*const u16)->i32;
    fn cs_reidentify(p:*const u16,old:*const u8,oldlen:u32,id:*const u8,len:u32,size:u64)->i32;
    fn cs_connect(p:*const u16,read:ReadRange,user:*mut c_void,out:*mut *mut c_void)->i32;
    fn cs_disconnect(p:*mut c_void)->i32;
    fn cs_unregister(p:*const u16)->i32;
    fn cs_root_owned(p:*const u16)->i32;
    fn cs_revert(p:*const u16,allow_hydration:i32)->i32;
    fn cs_create(dir:*const u16,name:*const u16,size:i64,id:*const u8,len:u32)->i32;
    fn cs_create_version(dir:*const u16,name:*const u16,size:i64,modified:u64,id:*const u8,len:u32)->i32;
    fn cs_replace(p:*const u16,old:*const u8,oldlen:u32,id:*const u8,len:u32,size:i64,remove:i32)->i32;
    fn cs_mark(p:*const u16,id:*const u8,len:u32,size:u64,modified:u64,volume:u64,file_id:u64)->i32;
}
#[derive(Serialize,Deserialize)]
struct Identity{provider:String,path:String,entry:Entry}
fn wide(p:&Path)->Vec<u16>{p.as_os_str().encode_wide().chain(Some(0)).collect()}
fn hr(v:i32)->Result<i32>{ensure!(v>=0,"Cloud Filter HRESULT 0x{:08X}",v as u32);Ok(v)}
pub fn expose_placeholders()->Result<()>{hr(unsafe{cs_expose_placeholders()})?;Ok(())}
fn validate_cloud_volume(root:&Path)->Result<()>{
    ensure!(hr(unsafe{cs_cloud_volume(wide(root).as_ptr())})?==0,"Files On-Demand requires an NTFS volume; choose an NTFS folder or disable Files On-Demand");
    Ok(())
}
// REPARSE_POINT, OFFLINE, RECALL_ON_OPEN, and RECALL_ON_DATA_ACCESS.
const SPECIAL_ATTRS:u32=0x400|0x1000|0x40000|0x400000;
fn identity(p:&str,e:&Entry)->Result<Vec<u8>>{
    let b=serde_json::to_vec(&Identity{provider:"CloudSync.Native".into(),path:p.into(),entry:e.wire()})?;
    ensure!(b.len()<=4096,"Cloud Filter identity exceeds 4096 bytes");Ok(b)
}
const EXCLUDED_ID:&[u8]=b"CloudSync.Excluded";
struct Details{identity:Vec<u8>,state:i32,size:u64,on_disk:u64,pin:i32}
fn details(p:&Path)->Result<Option<Details>>{
    let mut b=vec![0;4096];let mut n=0;let mut state=0;let mut size=0;let mut on_disk=0;let mut pinned=0;
    let status=hr(unsafe{cs_query(wide(p).as_ptr(),b.as_mut_ptr(),b.len() as u32,&mut n,&mut state,&mut size,&mut on_disk,&mut pinned)})?;
    if status==1{return Ok(None);}
    ensure!(n<=4096,"invalid placeholder identity");b.truncate(n as usize);
    Ok(Some(Details{identity:b,state,size,on_disk,pin:pinned}))
}
fn query(p:&Path)->Result<Option<(Vec<u8>,bool)>>{
    Ok(details(p)?.map(|d|(d.identity,d.state==1&&d.pin!=3)))
}
pub fn placeholder_on_disk_bytes(p:&Path)->Result<Option<u64>>{Ok(details(p)?.map(|d|d.on_disk))}
pub fn placeholder_is_pinned(p:&Path)->Result<Option<bool>>{Ok(details(p)?.map(|d|d.pin==1))}
pub fn explorer_registered(p:&Path)->Result<bool>{Ok(hr(unsafe{cs_shell_registered(wide(p).as_ptr())})?==0)}
pub fn placeholder_is_excluded(p:&Path)->Result<Option<bool>>{Ok(details(p)?.map(|d|d.pin==3))}
/// Pin a CloudSync file and make its complete data available locally.
pub fn keep_local(p:&Path)->Result<()>{
    let d=details(p)?.ok_or_else(||anyhow::anyhow!("not a Cloud Filter file"))?;
    validate_identity(&d.identity)?;
    ensure!(hr(unsafe{cs_keep_local(wide(p).as_ptr())})?==0,"placeholder changed");
    Ok(())
}
#[derive(Serialize,Deserialize)]
struct ResticIdentity{provider:String,reference:crate::restic::Reference}
fn restic_identity(r:&crate::restic::Reference)->Result<Vec<u8>>{
    r.validate()?;
    let b=serde_json::to_vec(&ResticIdentity{provider:"CloudSync.Restic".into(),reference:r.clone()})?;
    ensure!(b.len()<=4096,"repository placeholder identity exceeds 4096 bytes");Ok(b)
}
fn parse_restic(b:&[u8])->Result<crate::restic::Reference>{
    let i:ResticIdentity=serde_json::from_slice(b)?;
    ensure!(i.provider=="CloudSync.Restic","foreign repository placeholder");i.reference.validate()?;Ok(i.reference)
}
fn wps_identity(i:&WpsIdentity)->Result<Vec<u8>>{
    i.validate()?;
    let b=serde_json::to_vec(i)?;
    ensure!(b.len()<=4096,"WPS placeholder identity exceeds 4096 bytes");Ok(b)
}
fn parse_wps(b:&[u8])->Result<WpsIdentity>{WpsIdentity::parsed(b)}
fn validate_identity(b:&[u8])->Result<()>{
    if b==EXCLUDED_ID{return Ok(())}
    if parse(b).is_ok(){return Ok(())}
    if parse_restic(b).is_ok(){return Ok(())}
    parse_wps(b).map(|_|())
}
pub fn restic_placeholder(p:&Path)->Result<Option<super::ResticInfo>>{
    if !is_placeholder(p){return Ok(None)}
    let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
    if d.identity==EXCLUDED_ID{return Ok(None)}
    let reference=parse_restic(&d.identity)?;
    let clean=d.pin!=3&&d.state==1&&d.size==reference.size;
    Ok(Some(super::ResticInfo{reference,clean,pinned:d.pin,on_disk:d.on_disk}))
}
pub fn excluded_placeholder(p:&Path)->Result<bool>{
    Ok(details(p)?.is_some_and(|d|d.identity==EXCLUDED_ID&&d.pin==3))
}
fn parse(b:&[u8])->Result<Identity>{let id:Identity=serde_json::from_slice(b)?;ensure!(id.provider=="CloudSync.Native"&&valid_path(&id.path)&&id.entry.kind=="file"&&id.entry.valid(),"invalid placeholder identity");Ok(id)}
pub fn file_id(p:&Path)->Result<String>{let mut v=0;let mut i=0;hr(unsafe{cs_file_id(wide(p).as_ptr(),&mut v,&mut i)})?;Ok(format!("{v:x}:{i:x}"))}
pub fn is_placeholder(p:&Path)->bool{unsafe{cs_is_cloud(wide(p).as_ptr())==1}}
pub fn placeholder(p:&Path)->Result<Option<Entry>>{placeholder_at(p,"")}
/// Parse a WPS placeholder identity regardless of its sync state. Used only to
/// decide whether a local upload source was a Cloud Filter placeholder; clean
/// placeholders are recognized through `wps_placeholder_at`.
pub fn wps_identity_at(p:&Path)->Result<Option<WpsIdentity>>{
    if !is_placeholder(p){return Ok(None);}
    let Some(d)=details(p)? else{return Ok(None);};
    if d.pin==3||d.identity==EXCLUDED_ID{return Ok(None);}
    Ok(match parse_wps(&d.identity){Ok(id)=>Some(id),Err(_)=>None})
}
/// Return the WPS identity of a clean placeholder. Dirty placeholders (including
/// partial local edits) return `None` so normal hashing sees the actual bytes.
/// The same namespace-only exception as native placeholders applies: a rename
/// can clear the in-sync bit without touching data, so a same-length state 2
/// placeholder at a different name still represents its unchanged remote version.
pub fn wps_placeholder_at(p:&Path,name:&str)->Result<Option<WpsIdentity>>{
    if !is_placeholder(p){return Ok(None);}
    let Some(d)=details(p)? else{return Ok(None);};
    if d.pin==3||d.identity==EXCLUDED_ID{return Ok(None);}
    let Ok(id)=parse_wps(&d.identity) else{return Ok(None);};
    let clean=d.size==id.size&&(d.state==1||d.state==2&&!name.is_empty()&&name!=id.path);
    Ok(clean.then_some(id))
}
pub fn placeholder_at(p:&Path,name:&str)->Result<Option<Entry>>{
    if !is_placeholder(p){return Ok(None);}
    if let Some(d)=details(p)?{
        if d.pin==3||d.identity==EXCLUDED_ID{return Ok(None);}
        if let Ok(id)=parse(&d.identity){
            // Renaming may clear the in-sync bit without changing any data.
            // Only reuse that identity for a namespace change of the same length.
            if d.size==id.entry.size&&(d.state==1||d.state==2&&!name.is_empty()&&name!=id.path){
                return Ok(Some(id.entry));
            }
            return Ok(None);
        }
        if let Ok(id)=parse_wps(&d.identity){
            if d.size==id.size&&(d.state==1||d.state==2&&!name.is_empty()&&name!=id.path){
                return Ok(Some(id.entry()));
            }
            return Ok(None);
        }
        // Repository placeholders are owned by the Restic workspace, which
        // validates their reference separately. Treat them as ordinary files
        // here so a generic content scan hashes real (hydrated) data.
        if parse_restic(&d.identity).is_ok(){return Ok(None);}
        return Err(anyhow::anyhow!("invalid placeholder identity"));
    }
    Ok(None)
}
struct Network{endpoint:String,token:String,http:Client}
pub struct Provider{ptr:*mut c_void,_net:Option<Box<Network>>}
impl Provider{
    pub fn start(root:&Path,endpoint:String,token:String)->Result<Self>{
        validate_cloud_volume(root)?;
        expose_placeholders()?;
        let mut net=Box::new(Network{endpoint,token,http:Client::builder().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(45)).redirect(reqwest::redirect::Policy::none()).build()?});
        let mut ptr=std::ptr::null_mut();
        hr(unsafe{cs_connect(wide(root).as_ptr(),read_range,(&mut *net as *mut Network).cast(),&mut ptr)})?;
        Ok(Self{ptr,_net:Some(net)})
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};}
    pub fn service_policy(&self,w:&crate::model::Workspace,scan:&crate::observer::Scan,rules:&crate::exclusions::Rules,db:&crate::index::Index)->Result<()>{
        use crate::observer::Scan;
        use std::os::windows::fs::MetadataExt;
        use anyhow::Context;
        w.verify()?;
        let apply=|path:&Path|->Result<()>{
            let name=path.strip_prefix(&w.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
            if !valid_path(&name){return Ok(());}
            let m=match std::fs::symlink_metadata(path){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into())};
            if m.file_type().is_symlink(){return Ok(());}
            let exclude=rules.excludes(&name);
            let attrs=m.file_attributes();
            if !exclude&&attrs&(SPECIAL_ATTRS|0x80000|0x100000)==0{return Ok(());}
            let identity=if is_placeholder(path){
                let d=details(path)?.context("placeholder changed")?;
                if d.identity!=EXCLUDED_ID{parse(&d.identity)?;}
                if !exclude&&(d.pin==3||d.identity==EXCLUDED_ID)&&!m.is_dir(){crate::clientdb::queue_remark(db,&name)?;}
                if !exclude&&d.pin==2&&!m.is_dir()&&d.identity!=EXCLUDED_ID&&d.on_disk>0{crate::clientdb::queue_cache(db,&name)?;}
                if !exclude&&d.pin!=3&&d.identity!=EXCLUDED_ID&&d.pin!=1&&d.pin!=2{return Ok(());}
                d.identity
            }else{
                if !exclude||attrs&SPECIAL_ATTRS!=0{return Ok(());}
                Vec::new()
            };
            let result=hr(unsafe{cs_cache_policy(wide(path).as_ptr(),identity.as_ptr(),identity.len() as u32,i32::from(exclude))})
                .with_context(||format!("apply file availability policy to {name}"));
            // A browser or editor may still hold an ordinary temporary file.
            // Its exclusion is enforced independently of the optional icon.
            if exclude&&identity.is_empty(){if let Err(e)=result{eprintln!("Excluded local item: {e:#}");}return Ok(());}
            result.map(|_|())
        };
        let walk=|root:&Path,min_depth:usize|->Result<()>{
            let mut it=walkdir::WalkDir::new(root).min_depth(min_depth).into_iter();
            while let Some(item)=it.next(){
                let d=item?;
                if d.file_name().to_string_lossy().eq_ignore_ascii_case(crate::model::WORK){if d.file_type().is_dir(){it.skip_current_dir();}continue;}
                let name=d.path().strip_prefix(&w.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
                let excluded_directory=d.file_type().is_dir()&&rules.excludes(&name);
                apply(d.path())?;
                if excluded_directory{
                    let lo=format!("{}/",name.to_lowercase());let hi=format!("{}0",name.to_lowercase());
                    let known:bool=db.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM client_entries WHERE scope IN(0,2) AND cloudsync_fold(path)>=?1 AND cloudsync_fold(path)<?2)")?
                        .query_row(rusqlite::params![lo,hi],|r|r.get(0))?;
                    // An excluded directory that has never participated in
                    // synchronization does not require per-child conversion.
                    if !known{it.skip_current_dir();}
                }
            }Ok(())
        };
        match scan{
            Scan::Full(_)=>walk(&w.root,1)?,
            Scan::Paths(paths)=>for (name,_) in paths{
                let p=w.path(name)?;
                if p.is_dir(){walk(&p,0)?;}else{apply(&p)?;}
            },
            Scan::Unchanged=>{}
        }
        Ok(())
    }
    // Process persistent user requests only after the server index has been reconciled.
    pub fn release_requests(&self,w:&crate::model::Workspace,db:&crate::index::Index,rules:&crate::exclusions::Rules)->Result<()>{
        use crate::clientdb as d;
        let mut after=String::new();
        loop{
            let paths=d::cache_page(db,&after)?;
            if paths.is_empty(){break;}
            for name in paths{
                after=name.clone();
                if rules.excludes(&name){d::finish_cache(db,&name)?;continue;}
                let p=w.path(&name)?;
                if !is_placeholder(&p){d::finish_cache(db,&name)?;continue;}
                let Some(local)=details(&p)? else{d::finish_cache(db,&name)?;continue;};
                if local.pin!=2||local.identity==EXCLUDED_ID||local.on_disk==0{d::finish_cache(db,&name)?;continue;}
                let id=parse(&local.identity)?;
                let remote=d::entry(&db.db,1,&name)?;
                if local.state!=1||!remote.same(&id.entry)||remote.object_id!=id.entry.object_id{
                    // The last local copy may be newer than the server's restored history.
                    continue;
                }
                hr(unsafe{cs_cache_policy(wide(&p).as_ptr(),local.identity.as_ptr(),local.identity.len() as u32,2)})?;
                d::finish_cache(db,&name)?;
            }
        }
        Ok(())
    }
    pub fn install(&self,root:&Path,p:&str,old:&Entry,e:&Entry)->Result<bool>{
        let target=root.join(p);
        if !old.exists()&&e.kind=="file"{
            let b=identity(p,e)?;
            hr(unsafe{cs_create(wide(target.parent().unwrap()).as_ptr(),wide(Path::new(target.file_name().unwrap())).as_ptr(),i64::try_from(e.size)?,b.as_ptr(),b.len() as u32)})?;
            return Ok(true);
        }
        if old.kind=="file"&&e.kind!="dir"&&is_placeholder(&target){
            if let Some((old_id,true))=query(&target)?{
                ensure!(parse(&old_id)?.entry.same(old),"placeholder changed");
                let b=if e.exists(){identity(p,e)?}else{Vec::new()};
                let r=hr(unsafe{cs_replace(wide(&target).as_ptr(),old_id.as_ptr(),old_id.len() as u32,b.as_ptr(),b.len() as u32,i64::try_from(e.size)?,i32::from(!e.exists()))})?;
                return Ok(r==0);
            }
        }
        Ok(false)
    }
    pub fn mark(&self,root:&Path,p:&str,e:&Entry)->Result<()>{
        let target=root.join(p);let b=identity(p,e)?;
        if is_placeholder(&target){
            if let Some(d)=details(&target)?{
                let existing=parse(&d.identity)?;
                if d.size==e.size&&existing.entry.same(e)&&d.state!=0{
                    if d.state==1&&d.identity==b{return Ok(());}
                    if d.state==1||existing.path!=p{
                        ensure!(hr(unsafe{cs_reidentify(wide(&target).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,b.as_ptr(),b.len() as u32,e.size)})?==0,"placeholder changed before identity update");
                        return Ok(());
                    }
                }
            }
        }
        // A file may have changed after its upload. Verify the bytes before
        // marking it in sync and validate the file identity under an exclusive handle.
        let stamp=||->Result<(String,u64,u64)>{
            let m=std::fs::metadata(&target)?;
            Ok((file_id(&target)?,m.len(),m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64))
        };
        let before=stamp()?;crate::model::verify_file(&target,e)?;
        ensure!(before==stamp()?&&before.1==e.size,"local file changed before marking it in sync");
        let (volume,id)=before.0.split_once(':').ok_or_else(||anyhow::anyhow!("invalid file identity"))?;
        hr(unsafe{cs_mark(wide(&target).as_ptr(),b.as_ptr(),b.len() as u32,e.size,before.2,u64::from_str_radix(volume,16)?,u64::from_str_radix(id,16)?)})?;Ok(())
    }
}
impl Provider{
    pub fn disconnect(&mut self)->Result<()>{
        hr(unsafe{cs_disconnect(self.ptr)})?;
        self.ptr=std::ptr::null_mut();Ok(())
    }
}
impl Drop for Provider{
    fn drop(&mut self){
        if let Err(e)=self.disconnect(){
            eprintln!("Cloud Filter disconnect failed: {e:#}");
            // The operating system may still invoke callbacks after a failed
            // disconnect. Keep their context valid until process termination.
            if let Some(net)=self._net.take(){let _=Box::leak(net);}
        }
    }
}
pub fn unregister(root:&Path)->Result<()>{
    hr(unsafe{cs_unregister(wide(root).as_ptr())})?;
    ensure!(!owned_root(root)?,"CloudSync sync root remains registered");
    ensure_plain_tree(root)?;
    Ok(())
}
pub fn owned_root(root:&Path)->Result<bool>{
    Ok(hr(unsafe{cs_root_owned(wide(root).as_ptr())})?==0)
}
// A detach first pins and hydrates all files while callbacks are available.
// It then disconnects the provider and reverts the fully local placeholders.
pub fn hydrate_tree(root:&Path)->Result<()>{walk_cloud_tree(root,true,false)}
pub fn revert_tree(root:&Path,allow_hydration:bool)->Result<()>{walk_cloud_tree(root,allow_hydration,true)}
fn walk_cloud_tree(root:&Path,hydrate:bool,revert:bool)->Result<()>{
    use anyhow::Context;
    use std::os::windows::fs::MetadataExt;
    expose_placeholders()?;
    ensure!(owned_root(root)?,"not a CloudSync sync root");
    fn walk(dir:&Path,hydrate:bool,revert:bool)->Result<()>{
        for entry in std::fs::read_dir(dir)?{
            let entry=entry?;let p=entry.path();
            let m=std::fs::symlink_metadata(&p)?;
            let special=m.file_attributes()&SPECIAL_ATTRS!=0;
            let cloud=special&&is_placeholder(&p);
            if special&&!cloud {
                anyhow::bail!("unsupported reparse point: {}",p.display());
            }
            if m.is_dir(){
                ensure!(!cloud||!owned_root(&p)?,"nested sync root: {}",p.display());
                walk(&p,hydrate,revert)?;
            }
            if cloud{
                if !m.is_dir(){
                    let (identity,_)=query(&p)?.context("placeholder disappeared")?;
                    validate_identity(&identity).context("foreign placeholder identity")?;
                    // Complete hydration before attempting to acquire the
                    // exclusive handle used for reverting the placeholder.
                    if hydrate{keep_local(&p).with_context(||format!("hydrate {}",p.display()))?;}
                }
                if revert{
                    hr(unsafe{cs_revert(wide(&p).as_ptr(),0)})
                        .with_context(||format!("could not keep {} locally; keep CloudSync installed and reconnect to the server",p.display()))?;
                }
            }
        }
        Ok(())
    }
    walk(root,hydrate,revert)?;
    Ok(())
}
pub fn ensure_plain_tree(root:&Path)->Result<()>{
    use std::os::windows::fs::MetadataExt;
    for entry in std::fs::read_dir(root)?{
        let p=entry?.path();
        let m=std::fs::symlink_metadata(&p)?;
        ensure!(m.file_attributes()&SPECIAL_ATTRS==0,"unresolved placeholder or reparse point: {}",p.display());
        if m.is_dir(){ensure_plain_tree(&p)?;}
    }
    Ok(())
}
pub fn check_agent_idle()->Result<()>{
    use anyhow::Context;
    hr(unsafe{cs_check_agent_idle()}).context("another installed CloudSync agent is running")?;
    Ok(())
}
pub fn prepare_uninstall()->Result<()>{
    use std::os::windows::ffi::OsStringExt;
    check_agent_idle()?;
    let mut root=vec![0u16;32768];
    let status=hr(unsafe{cs_desktop_root(root.as_mut_ptr(),root.len() as u32)})?;
    if status==0{
        let n=root.iter().position(|&c|c==0).ok_or_else(||anyhow::anyhow!("invalid desktop root"))?;
        ensure!(n>0,"empty desktop root");
        let root=std::path::PathBuf::from(std::ffi::OsString::from_wide(&root[..n]));
        detach(&root,None,None)?;
    }
    Ok(())
}
pub fn detach(root:&Path,endpoint:Option<String>,token:Option<String>)->Result<()>{
    expose_placeholders()?;
    let root=root.canonicalize()?;
    if !owned_root(&root)?{
        use std::os::windows::fs::MetadataExt;
        ensure!(std::fs::symlink_metadata(&root)?.file_attributes()&SPECIAL_ATTRS==0,"unresolved sync root");
        return ensure_plain_tree(&root);
    }
    let mut provider=if let Some(endpoint)=endpoint{
        let token=token.ok_or_else(||anyhow::anyhow!("access token required to download online-only files"))?;
        ensure!(token.len()>=16,"token must contain at least 16 characters");
        let u=reqwest::Url::parse(&endpoint)?;
        ensure!(matches!(u.scheme(),"http"|"https")&&u.host().is_some()&&u.username().is_empty()&&u.password().is_none()&&u.query().is_none()&&u.fragment().is_none(),"invalid endpoint");
        Some(Provider::start(&root,endpoint.trim_end_matches('/').into(),token)?)
    }else{None};
    if let Some(provider)=provider.as_mut(){
        hydrate_tree(&root)?;
        provider.disconnect()?;
    }
    drop(provider);
    // Recheck without network access before invoking an API that deletes
    // dehydrated placeholders. No placeholder is left to remove.
    revert_tree(&root,false)?;
    ensure_plain_tree(&root)?;
    unregister(&root)
}
extern "C" fn read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32)->i32{
    let r=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid Cloud Filter request");
        let net=unsafe{&*(ctx as *const Network)};
        let id=parse(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let out=unsafe{std::slice::from_raw_parts_mut(data,len as usize)};
        let start=offset as u64;let end=start.checked_add(len as u64).ok_or_else(||anyhow::anyhow!("range overflow"))?;
        ensure!(end<=id.entry.size,"range out of bounds");
        let m:Manifest=net.http.get(format!("{}/v1/manifest",net.endpoint)).bearer_auth(&net.token).query(&[("path",&id.path),("hash",&id.entry.hash),("object_id",&id.entry.object_id)]).send()?.error_for_status()?.json()?;
        ensure!(m.valid()&&m.entry().same(&id.entry),"version unavailable");
        for c in m.chunks.iter().skip_while(|c|c.offset+c.len as u64<=start).take_while(|c|c.offset<end){
            let response=net.http.get(format!("{}/v1/chunk",net.endpoint)).bearer_auth(&net.token).header("x-cloudsync-accept-encoding","zstd").query(&[("path",id.path.clone()),("hash",id.entry.hash.clone()),("object_id",id.entry.object_id.clone()),("offset",c.offset.to_string()),("len",c.len.to_string()),("chunk_hash",c.hash.clone())]).send()?.error_for_status()?;
            let bytes=crate::client::bounded_chunk(response,c)?;
            let a=start.max(c.offset);let z=end.min(c.offset+c.len as u64);
            out[(a-start) as usize..(z-start) as usize].copy_from_slice(&bytes[(a-c.offset) as usize..(z-c.offset) as usize]);
        }Ok(())
    });
    match r{Ok(Ok(()))=>0,_=>1}
}


/// Repository-backed Cloud Filter connection. The callback owns only a shared
/// read session and never requires the synchronization database lock.
pub struct ResticCloud{ptr:*mut c_void,_session:Option<Box<crate::restic::SharedSession>>}
impl ResticCloud{
    pub fn start(root:&Path,session:crate::restic::SharedSession)->Result<Self>{
        validate_cloud_volume(root)?;
        expose_placeholders()?;
        let mut context=Box::new(session);let mut ptr=std::ptr::null_mut();
        hr(unsafe{cs_connect(wide(root).as_ptr(),restic_read_range,(&mut *context as *mut crate::restic::SharedSession).cast(),&mut ptr)})?;
        Ok(Self{ptr,_session:Some(context)})
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};}
    pub fn create(&self,p:&Path,r:&crate::restic::Reference,modified:u64)->Result<()>{
        let b=restic_identity(r)?;
        let parent=p.parent().ok_or_else(||anyhow::anyhow!("missing placeholder parent"))?;
        let name=p.file_name().ok_or_else(||anyhow::anyhow!("missing placeholder name"))?;
        hr(unsafe{cs_create_version(wide(parent).as_ptr(),wide(Path::new(name)).as_ptr(),i64::try_from(r.size)?,modified,b.as_ptr(),b.len() as u32)})?;Ok(())
    }
    pub fn update(&self,p:&Path,old:&crate::restic::Reference,new:&crate::restic::Reference)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.state!=0&&d.pin!=3&&parse_restic(&d.identity)?==*old&&d.size==old.size,"local file changed");
        let next=restic_identity(new)?;
        if next==d.identity{return Ok(())}
        let status=if old.content_id==new.content_id&&old.size==new.size{
            unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)}
        }else{
            ensure!(d.state==1,"locally modified file");
            unsafe{cs_replace(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,i64::try_from(new.size)?,0)}
        };
        ensure!(hr(status)?==0,"placeholder changed");Ok(())
    }
    pub fn remove(&self,p:&Path,old:&crate::restic::Reference)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.state==1&&d.pin!=3&&parse_restic(&d.identity)?==*old,"local file changed");
        ensure!(hr(unsafe{cs_replace(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,std::ptr::null(),0,0,1)})?==0,"placeholder changed");Ok(())
    }
    pub fn mark(&self,p:&Path,r:&crate::restic::Reference)->Result<bool>{
        let stamp=||->Result<(String,u64,u64)>{
            let m=std::fs::metadata(p)?;
            Ok((file_id(p)?,m.len(),m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64))
        };
        let before=stamp()?;
        // Release the session lock before reading: a partial file can invoke
        // the hydration callback on a different thread.
        let plan=self._session.as_ref().context("repository session unavailable")?.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.verification_plan(r)?;
        let verified=plan.verify(p)?;
        if !verified||before!=stamp()?||before.1!=r.size{return Ok(false)}
        let b=restic_identity(r)?;
        let (v,i)=before.0.split_once(':').ok_or_else(||anyhow::anyhow!("invalid local file identity"))?;
        hr(unsafe{cs_mark(wide(p).as_ptr(),b.as_ptr(),b.len() as u32,r.size,before.2,u64::from_str_radix(v,16)?,u64::from_str_radix(i,16)?)})?;
        Ok(true)
    }
    pub fn policy(&self,p:&Path,exclude:bool,allow_release:bool)->Result<()>{
        use std::os::windows::fs::MetadataExt;
        let m=std::fs::symlink_metadata(p)?;
        if m.file_type().is_symlink(){return Ok(())}
        let d=if is_placeholder(p){details(p)?}else{None};
        let action=if exclude{1}else if let Some(d)=&d{
            if d.pin==3||d.identity==EXCLUDED_ID||d.pin==1{0}
            else if d.pin==2&&allow_release&&d.state==1&&d.on_disk>0{
                let r=parse_restic(&d.identity)?;
                let session=self._session.as_ref().context("repository session unavailable")?.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
                session.snapshot_available(&r)?;session.reference_node(&r)?;
                2
            }else{return Ok(())}
        }else{return Ok(())};
        if let Some(d)=&d{validate_identity(&d.identity)?;}
        if d.is_none()&&m.file_attributes()&SPECIAL_ATTRS!=0{return Ok(())}
        let id=d.as_ref().map_or(&[][..],|d|d.identity.as_slice());
        let result=hr(unsafe{cs_cache_policy(wide(p).as_ptr(),id.as_ptr(),id.len() as u32,action)});
        if exclude&&d.is_none(){if let Err(e)=result{eprintln!("Excluded local item: {e:#}");}return Ok(())}
        result.map(|_|())
    }
}
impl ResticCloud{
    pub fn disconnect(&mut self)->Result<()>{
        hr(unsafe{cs_disconnect(self.ptr)})?;
        self.ptr=std::ptr::null_mut();Ok(())
    }
}
impl Drop for ResticCloud{
    fn drop(&mut self){
        if let Err(e)=self.disconnect(){
            eprintln!("Cloud Filter disconnect failed: {e:#}");
            if let Some(session)=self._session.take(){let _=Box::leak(session);}
        }
    }
}
extern "C" fn restic_read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32)->i32{
    let result=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid repository read request");
        let r=parse_restic(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let session=unsafe{&*(ctx as *const crate::restic::SharedSession)};
        let session=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
        let bytes=session.read_reference(&r,offset as u64,len as usize)?;
        unsafe{std::slice::from_raw_parts_mut(data,len as usize)}.copy_from_slice(&bytes);
        Ok(())
    });
    match result{Ok(Ok(()))=>0,_=>1}
}

/// State shared with Cloud Filter callbacks for a WPS-backed sync root.
/// The callback only needs the shared HTTP/session client; it never takes the
/// synchronization database lock, so reading a placeholder can proceed while
/// the agent is scanning or planning.
pub struct WpsReadContext{client:Arc<WpsClient>}
/// Online-only Cloud Filter projection of WPS cloud files.
pub struct WpsCloud{ptr:*mut c_void,_context:Option<Box<WpsReadContext>>}
impl WpsCloud{
    pub fn start(root:&Path,client:Arc<WpsClient>)->Result<Self>{
        validate_cloud_volume(root)?;
        expose_placeholders()?;
        let mut context=Box::new(WpsReadContext{client});let mut ptr=std::ptr::null_mut();
        hr(unsafe{cs_connect(wide(root).as_ptr(),wps_read_range,(&mut *context as *mut WpsReadContext).cast(),&mut ptr)})?;
        Ok(Self{ptr,_context:Some(context)})
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};}
    /// Create a new offline placeholder with the remote size and timestamp.
    pub fn create(&self,p:&Path,id:&WpsIdentity)->Result<()>{
        let b=wps_identity(id)?;
        let parent=p.parent().ok_or_else(||anyhow::anyhow!("missing placeholder parent"))?;
        let name=p.file_name().ok_or_else(||anyhow::anyhow!("missing placeholder name"))?;
        hr(unsafe{cs_create_version(wide(parent).as_ptr(),wide(Path::new(name)).as_ptr(),i64::try_from(id.size)?,id.modified_nanos(),b.as_ptr(),b.len() as u32)})?;
        Ok(())
    }
    /// Update only the namespace/version identity of a renamed placeholder while
    /// preserving hydrated ranges, data and pin state.
    pub fn reidentify(&self,p:&Path,old:&WpsIdentity,new:&WpsIdentity)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.pin!=3&&d.identity!=EXCLUDED_ID,"placeholder is excluded");
        let current=parse_wps(&d.identity)?;
        ensure!(current==*old&&d.size==old.size,"placeholder changed before identity update");
        ensure!(new.group_id==old.group_id&&new.file_id==old.file_id&&new.size==old.size,"placeholder content changed during rename");
        let next=wps_identity(new)?;
        if next==d.identity&&d.state==1{return Ok(())}
        ensure!(d.state!=0,"locally modified placeholder");
        let r=unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)};
        ensure!(hr(r)?==0,"placeholder changed before identity update");Ok(())
    }
    /// Replace a clean placeholder with a newer remote version without
    /// hydrating it. An unchanged version only needs a namespace/mtime update.
    pub fn update(&self,p:&Path,old:&WpsIdentity,new:&WpsIdentity)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.pin!=3&&d.identity!=EXCLUDED_ID,"placeholder is excluded");
        let current=parse_wps(&d.identity)?;
        ensure!(current.same_object(old)&&d.size==old.size,"placeholder changed before update");
        let next=wps_identity(new)?;
        ensure!(d.state!=0,"locally modified placeholder");
        if d.identity==next{
            if d.state==1{return Ok(())}
            ensure!(hr(unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)})?==0,"placeholder changed before update");
            return Ok(());
        }
        if current.same_version(new){
            ensure!(hr(unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)})?==0,"placeholder changed before update");
            return Ok(());
        }
        // A renamed placeholder may have lost its in-sync bit without any data
        // changes. Mark the previous version in sync first so it can be replaced.
        let mut previous=d.identity.clone();
        if d.state==2{
            let settled=WpsIdentity::new(&new.path,current.group_id,current.file_id,current.fver,current.size,current.remote_mtime,&current.fsha);
            let settled_bytes=wps_identity(&settled)?;
            ensure!(hr(unsafe{cs_reidentify(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,settled_bytes.as_ptr(),settled_bytes.len() as u32,settled.size)})?==0,"placeholder changed before update");
            previous=settled_bytes;
        }
        ensure!(hr(unsafe{cs_replace(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,next.as_ptr(),next.len() as u32,i64::try_from(new.size)?,0)})?==0,"placeholder changed before update");
        Ok(())
    }
    /// Remove a clean placeholder without hydrating or touching unrelated data.
    pub fn remove(&self,p:&Path,current:&WpsIdentity)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.pin!=3&&d.identity!=EXCLUDED_ID,"placeholder is excluded");
        let observed=parse_wps(&d.identity)?;
        ensure!(observed==*current&&d.size==current.size,"placeholder changed before removal");
        ensure!(d.state!=0,"locally modified placeholder");
        let mut previous=d.identity.clone();
        if d.state==2{
            let settled=WpsIdentity::new(&current.path,current.group_id,current.file_id,current.fver,current.size,current.remote_mtime,&current.fsha);
            let settled_bytes=wps_identity(&settled)?;
            ensure!(hr(unsafe{cs_reidentify(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,settled_bytes.as_ptr(),settled_bytes.len() as u32,settled.size)})?==0,"placeholder changed before removal");
            previous=settled_bytes;
        }
        ensure!(hr(unsafe{cs_replace(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,std::ptr::null(),0,0,1)})?==0,"placeholder changed before removal");
        Ok(())
    }
    /// Turn a locally edited (now uploaded) placeholder back into a clean
    /// placeholder for the new remote version. The caller has already verified
    /// that the file content matches `expected`.
    pub fn mark(&self,p:&Path,id:&WpsIdentity,expected:&Entry)->Result<()>{
        let b=wps_identity(id)?;
        let stamp=||->Result<(String,u64,u64)>{
            let m=std::fs::metadata(p)?;
            Ok((file_id(p)?,m.len(),m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64))
        };
        let before=stamp()?;
        crate::model::verify_file(p,expected)?;
        ensure!(before==stamp()?&&before.1==id.size,"local file changed before marking it in sync");
        let (volume,file)=before.0.split_once(':').ok_or_else(||anyhow::anyhow!("invalid local file identity"))?;
        hr(unsafe{cs_mark(wide(p).as_ptr(),b.as_ptr(),b.len() as u32,id.size,before.2,u64::from_str_radix(volume,16)?,u64::from_str_radix(file,16)?)})?;
        Ok(())
    }
    /// Convert one placeholder to an ordinary local file, keeping its data.
    pub fn revert_local(&self,p:&Path)->Result<()>{
        if !is_placeholder(p){return Ok(())}
        keep_local(p)?;
        ensure!(hr(unsafe{cs_revert(wide(p).as_ptr(),0)})?==0,"placeholder changed before restoring the local file");
        Ok(())
    }
}
impl WpsCloud{
    pub fn disconnect(&mut self)->Result<()>{
        hr(unsafe{cs_disconnect(self.ptr)})?;
        self.ptr=std::ptr::null_mut();Ok(())
    }
}
impl Drop for WpsCloud{
    fn drop(&mut self){
        if let Err(e)=self.disconnect(){
            eprintln!("Cloud Filter disconnect failed: {e:#}");
            // The driver may still invoke the read callback after a failed
            // disconnect. Keep the shared client context valid until exit.
            if let Some(context)=self._context.take(){let _=Box::leak(context);}
        }
    }
}
extern "C" fn wps_read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32)->i32{
    let result=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid WPS Cloud Filter read request");
        let identity=parse_wps(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let start=offset as u64;
        let end=start.checked_add(len as u64).ok_or_else(||anyhow::anyhow!("range overflow"))?;
        ensure!(end<=identity.size,"WPS range out of bounds");
        if len==0{return Ok(());}
        let context=unsafe{&*(ctx as *const WpsReadContext)};
        let bytes=context.client.read_range_with_size(identity.group_id,identity.file_id,start,len as usize,Some(identity.size))?;
        ensure!(bytes.len()==len as usize,"WPS range length mismatch");
        unsafe{std::slice::from_raw_parts_mut(data,len as usize)}.copy_from_slice(&bytes);
        Ok(())
    });
    match result{Ok(Ok(()))=>0,_=>1}
}
