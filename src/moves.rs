//! Native namespace changes with durable intent and no-replacement semantics.
use crate::{index::Index,model::*,reconcile::{subtree,under}};
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{collections::HashMap,fs,path::Path};

#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct MoveRequest{
    pub id:String,pub epoch:String,pub source:String,pub destination:String,pub basis:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct MovePending{pub request:MoveRequest,pub file_key:String}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct MoveReceipt{pub seq:u64}

pub fn tree_hasher(versioned:bool)->blake3::Hasher{blake3::Hasher::new_derive_key(if versioned{"CloudSync move revision v1"}else{"CloudSync move contents v1"})}
pub fn hash_entry(h:&mut blake3::Hasher,relative:&str,e:&Entry,versioned:bool){
    let mut v=e.wire();v.modified=0;
    if !versioned{v.revision=0;v.object_id.clear();}
    h.update(&(relative.len() as u64).to_le_bytes());h.update(relative.as_bytes());
    h.update(&serde_json::to_vec(&v).expect("entry serialization"));
}
pub fn digest_tree(entries:&Entries,root:&str,versioned:bool)->String{
    let mut h=tree_hasher(versioned);
    for(p,e)in subtree(entries,root){
        hash_entry(&mut h,&p[root.len()..],e,versioned);
    }
    h.finalize().to_hex().to_string()
}
pub fn scan(w:&Workspace,root:&str)->Result<Entries>{
    let first=w.inspect(root,None,true)?;let mut out=Entries::new();
    if !first.exists(){return Ok(out);}
    let dir=first.kind=="dir";out.insert(root.into(),first);
    if dir{
        let p=w.path(root)?;
        for d in walkdir::WalkDir::new(&p).min_depth(1){
            let d=d?;let name=d.path().strip_prefix(&w.root)?.to_str().context("unsupported path")?.replace('\\',"/");
            ensure!(valid_path(&name),"unsupported move descendant");
            let e=w.inspect(&name,None,true)?;ensure!(e.exists(),"move source changed");
            out.insert(name,e);
        }
    }
    Ok(out)
}
pub fn validate_paths(source:&str,destination:&str)->Result<()>{
    ensure!(valid_path(source)&&valid_path(destination),"invalid move path");
    let a=source.to_lowercase();let b=destination.to_lowercase();
    ensure!(!under(&a,&b)&&!under(&b,&a),"overlapping move paths");
    Ok(())
}
pub fn rename_no_replace(from:&Path,to:&Path)->Result<()>{
    #[cfg(target_os="linux")]{
        use std::os::unix::ffi::OsStrExt;
        let a=std::ffi::CString::new(from.as_os_str().as_bytes())?;let b=std::ffi::CString::new(to.as_os_str().as_bytes())?;
        let r=unsafe{libc::syscall(libc::SYS_renameat2,libc::AT_FDCWD,a.as_ptr(),libc::AT_FDCWD,b.as_ptr(),libc::RENAME_NOREPLACE)};
        if r!=0{return Err(std::io::Error::last_os_error().into());}
    }
    #[cfg(target_os="macos")]{
        use std::os::unix::ffi::OsStrExt;
        extern "C"{fn renamex_np(a:*const libc::c_char,b:*const libc::c_char,flags:libc::c_uint)->libc::c_int;}
        let a=std::ffi::CString::new(from.as_os_str().as_bytes())?;let b=std::ffi::CString::new(to.as_os_str().as_bytes())?;
        if unsafe{renamex_np(a.as_ptr(),b.as_ptr(),0x00000004)}!=0{return Err(std::io::Error::last_os_error().into());}
    }
    #[cfg(windows)]{
        use std::os::windows::ffi::OsStrExt;
        let a:Vec<_>=from.as_os_str().encode_wide().chain(Some(0)).collect();let b:Vec<_>=to.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe{windows_sys::Win32::Storage::FileSystem::MoveFileExW(a.as_ptr(),b.as_ptr(),0)}==0{return Err(std::io::Error::last_os_error().into());}
    }
    #[cfg(not(any(target_os="linux",target_os="macos",windows)))]
    anyhow::bail!("atomic no-replacement rename is unavailable");
    sync_dir(from.parent().context("missing move source parent")?)?;
    sync_dir(to.parent().context("missing move destination parent")?)?;
    Ok(())
}
fn verify_source(w:&Workspace,db:&Index,m:&MoveRequest)->Result<(Entries,Entries)>{
    let indexed=db.subtree_entries(&m.source)?;
    ensure!(!indexed.is_empty()&&digest_tree(&indexed,&m.source,true)==m.basis,"stale move revision");
    ensure!(db.subtree_entries(&m.destination)?.is_empty(),"indexed move destination exists");
    let actual=scan(w,&m.source)?;
    ensure!(digest_tree(&actual,&m.source,false)==digest_tree(&indexed,&m.source,false),"move source changed");
    ensure!(!w.inspect(&m.destination,None,true)?.exists(),"move destination exists");
    Ok((indexed,actual))
}
pub fn execute(w:&Workspace,db:&mut Index,m:MoveRequest)->Result<MoveReceipt>{
    validate_paths(&m.source,&m.destination)?;
    ensure!(valid_hash(&m.id)&&valid_hash(&m.basis)&&m.epoch==db.epoch()?,"invalid move request");
    if let Some(r)=db.move_receipt(&m)?{return Ok(r);}
    let (_,actual)=verify_source(w,db,&m)?;
    let key=actual.get(&m.source).context("move source unavailable")?.file_key.clone();
    ensure!(!key.is_empty(),"move source identity unavailable");
    let p=MovePending{request:m,file_key:key};
    db.prepare_move(&p)?;
    recover(w,db)?;
    db.move_receipt(&p.request)?.context("move did not commit")
}
pub fn recover(w:&Workspace,db:&mut Index)->Result<()>{
    let Some(p)=db.pending_move()? else{return Ok(());};
    let m=&p.request;validate_paths(&m.source,&m.destination)?;
    let from=w.inspect(&m.source,None,true)?;let to=w.inspect(&m.destination,None,true)?;
    if to.exists()&&to.file_key==p.file_key&&(!from.exists()||from.file_key!=p.file_key){
        // Rename was already installed. A newly created file at the old
        // location is a separate object and must remain visible.
        let old=db.subtree_entries(&m.source)?;
        let dest=scan(w,&m.destination)?;let source=scan(w,&m.source)?;
        db.finish_move(&p,&old,dest,source)?;
        return Ok(());
    }
    if !to.exists()&&from.file_key==p.file_key{
        if let Err(e)=verify_source(w,db,m){db.clear_move()?;return Err(e);}
        if let Err(e)=rename_no_replace(&w.path(&m.source)?,&w.path(&m.destination)?){
            if w.inspect(&m.source,None,true)?.file_key==p.file_key{db.clear_move()?;}
            return Err(e);
        }
        let old=db.subtree_entries(&m.source)?;
        let dest=scan(w,&m.destination)?;let source=scan(w,&m.source)?;
        ensure!(dest.get(&m.destination).is_some_and(|e|e.file_key==p.file_key),"renamed object changed");
        db.finish_move(&p,&old,dest,source)?;
        return Ok(());
    }
    // Neither namespace entry can be attributed to our pending rename.
    // Preserve both and let ordinary observation reconcile them.
    db.clear_move()?;
    anyhow::bail!("move namespace changed")
}
pub fn pairs(old:&Entries,new:&Entries,identity:impl Fn(&Entry)->&str)->Vec<(String,String)>{
    let mut previous:HashMap<&str,(&str,usize)>=HashMap::new();
    for(p,e)in old{
        if new.contains_key(p){continue;}
        let k=identity(e);if !k.is_empty(){previous.entry(k).or_insert((p.as_str(),0));}
    }
    if previous.is_empty(){return Vec::new();}
    for e in old.values(){if let Some(v)=previous.get_mut(identity(e)){v.1+=1;}}
    let mut current:HashMap<&str,(&str,usize)>=HashMap::new();
    for(p,e)in new{
        let k=identity(e);
        if previous.contains_key(k){let v=current.entry(k).or_insert((p.as_str(),0));v.1+=1;}
    }
    let mut out:Vec<(String,String)>=Vec::new();
    for(k,(p,n))in previous{
        if n!=1{continue;}
        if let Some(&(q,1))=current.get(k){
            if !old.contains_key(q)&&validate_paths(p,q).is_ok(){out.push((p.into(),q.into()));}
        }
    }
    out.sort_by(|a,b|a.0.matches('/').count().cmp(&b.0.matches('/').count()).then_with(||a.cmp(b)));
    let mut top:Vec<(String,String)>=Vec::new();let mut sources=std::collections::BTreeSet::new();let mut targets=std::collections::BTreeSet::new();
    for(p,q)in out{
        let covered=|name:&str,set:&std::collections::BTreeSet<String>|set.contains(name)||name.match_indices('/').any(|(i,_)|set.contains(&name[..i]));
        if !covered(&p,&sources)&&!covered(&q,&targets){sources.insert(p.clone());targets.insert(q.clone());top.push((p,q));}
    }
    top
}
pub fn clean_move(base:&Entries,unchanged:&Entries,moved:&Entries,source:&str,destination:&str)->bool{
    base.contains_key(source)&&unchanged.contains_key(source)&&moved.contains_key(destination)
        &&subtree(base,destination).next().is_none()&&subtree(unchanged,destination).next().is_none()
        &&subtree(moved,source).next().is_none()
        &&digest_tree(base,source,false)==digest_tree(unchanged,source,false)
        &&digest_tree(base,source,false)==digest_tree(moved,destination,false)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn no_replace_rename_preserves_destination(){
        let t=tempfile::tempdir().unwrap();let a=t.path().join("a");let b=t.path().join("b");
        fs::write(&a,b"source").unwrap();fs::write(&b,b"destination").unwrap();
        assert!(rename_no_replace(&a,&b).is_err());
        assert_eq!(fs::read(&a).unwrap(),b"source");assert_eq!(fs::read(&b).unwrap(),b"destination");
        fs::remove_file(&b).unwrap();rename_no_replace(&a,&b).unwrap();assert!(!a.exists());
    }
}
