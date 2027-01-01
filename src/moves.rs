//! Native namespace changes with durable intent and no-replacement semantics.
use crate::{index::Index,model::*,reconcile::{subtree,under}};
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{collections::HashMap,path::Path};
#[cfg(test)] use std::fs;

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
// Only a completed business observation can retire a pre-rename intent.
// I/O/DB/partial observation failures retain their actual cause and pending.
#[derive(Debug)]
struct ObservedMoveRefusal(&'static str);
impl std::fmt::Display for ObservedMoveRefusal{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(self.0)}
}
impl std::error::Error for ObservedMoveRefusal{}
fn verify_source(w:&Workspace,db:&Index,m:&MoveRequest)->Result<(Entries,Entries)>{
    let indexed=db.subtree_entries(&m.source)?;
    if indexed.is_empty()||digest_tree(&indexed,&m.source,true)!=m.basis{return Err(ObservedMoveRefusal("stale move revision").into());}
    if !db.subtree_entries(&m.destination)?.is_empty(){return Err(ObservedMoveRefusal("indexed move destination exists").into());}
    if db.has_case_collision(&m.destination)?{return Err(ObservedMoveRefusal("case collision in move destination").into());}
    // An absent leaf does not establish that its parent can accept a rename.
    if let Some((parent,_))=m.destination.rsplit_once('/'){
        if w.inspect(parent,None,true)?.kind!="dir"||db.entry(parent)?.kind!="dir"{
            return Err(ObservedMoveRefusal("move destination parent is not an indexed directory").into());
        }
    }
    let actual=scan(w,&m.source)?;
    if digest_tree(&actual,&m.source,false)!=digest_tree(&indexed,&m.source,false){return Err(ObservedMoveRefusal("move source changed").into());}
    if w.inspect(&m.destination,None,true)?.exists(){return Err(ObservedMoveRefusal("move destination exists").into());}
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
    recover_with_verifier(w,db,verify_source)
}
fn recover_with_verifier(w:&Workspace,db:&mut Index,verify:impl FnOnce(&Workspace,&Index,&MoveRequest)->Result<(Entries,Entries)>)->Result<()>{
    recover_with_verifier_and_renamer(w,db,verify,rename_no_replace)
}
fn recover_with_verifier_and_renamer(w:&Workspace,db:&mut Index,verify:impl FnOnce(&Workspace,&Index,&MoveRequest)->Result<(Entries,Entries)>,rename:impl FnOnce(&Path,&Path)->Result<()>)->Result<()>{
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
        if let Err(e)=verify(w,db,m){
            if e.downcast_ref::<ObservedMoveRefusal>().is_some(){db.clear_move()?;}
            return Err(e);
        }
        // An ordinary rename error is not completed business evidence. In
        // particular the rename helper can fail during post-rename directory
        // sync. Keep the intent; normal recovery will reobserve both names
        // and identity, then verify the original basis before any retry.
        rename(&w.path(&m.source)?,&w.path(&m.destination)?)?;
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
    fn filed_move()->Result<(tempfile::TempDir,Workspace,Index,MoveRequest)>{
        let t=tempfile::tempdir()?;let root=t.path().join("files");fs::create_dir(&root)?;
        fs::write(root.join("note.txt"),b"note")?;
        let w=Workspace::open(&root,&t.path().join("state"))?;
        let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        db.observe_scan(w.scan(&Entries::new(),true)?)?;
        let m=MoveRequest{id:digest(b"file note"),epoch:db.epoch()?,source:"note.txt".into(),destination:"Filed/note.txt".into(),
            basis:digest_tree(&db.subtree_entries("note.txt")?,"note.txt",true)};
        Ok((t,w,db,m))
    }
    #[test]
    fn move_destination_parent_required_before_prepare()->Result<()>{
        let (_t,w,mut db,m)=filed_move()?;
        let refuse=|db:&mut Index|->Result<()>{
            let before=db.db.total_changes();
            let err=execute(&w,db,m.clone()).unwrap_err();
            assert!(err.is::<ObservedMoveRefusal>(),"{err:#}");
            assert_eq!(db.db.total_changes(),before);
            assert!(db.pending_move()?.is_none()&&db.move_receipt(&m)?.is_none());
            assert_eq!(fs::read(w.root.join(&m.source))?,b"note");
            Ok(())
        };
        refuse(&mut db)?;
        let parent=w.root.join("Filed");fs::create_dir(&parent)?;
        refuse(&mut db)?; // Not yet indexed.
        db.observe_scan(w.scan(&Entries::new(),true)?)?;
        fs::remove_dir(&parent)?;refuse(&mut db)?;
        fs::write(&parent,b"not a directory")?;refuse(&mut db)?;
        fs::remove_file(&parent)?;fs::create_dir(&parent)?;
        db.observe_scan(w.scan(&Entries::new(),true)?)?;
        execute(&w,&mut db,m.clone())?;
        assert_eq!(fs::read(w.root.join(&m.destination))?,b"note");
        Ok(())
    }
    #[test]
    fn move_destination_parent_missing_retires_prior_intent_once()->Result<()>{
        let (_t,w,db,m)=filed_move()?;
        let seq=db.seq()?;
        db.prepare_move(&MovePending{request:m.clone(),file_key:db.entry(&m.source)?.file_key})?;
        drop(db);
        let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        let err=db.recover(&w).unwrap_err();
        assert!(err.is::<ObservedMoveRefusal>(),"{err:#}");
        assert!(db.pending_move()?.is_none()&&db.move_receipt(&m)?.is_none());
        db.recover(&w)?;
        assert_eq!(db.seq()?,seq);assert_eq!(fs::read(w.root.join(&m.source))?,b"note");
        assert!(!w.root.join("Filed").exists());
        Ok(())
    }
    #[test]
    fn move_destination_case_collision_refused_before_prepare()->Result<()>{
        let (_t,w,mut db,m)=filed_move()?;
        fs::create_dir(w.root.join("Filed"))?;
        fs::write(w.root.join("Filed/NOTE.txt"),b"existing")?;
        db.observe_scan(w.scan(&Entries::new(),true)?)?;
        let before=db.db.total_changes();
        let err=execute(&w,&mut db,m.clone()).unwrap_err();
        assert!(err.is::<ObservedMoveRefusal>(),"{err:#}");
        assert_eq!(db.db.total_changes(),before);
        assert!(db.pending_move()?.is_none()&&db.move_receipt(&m)?.is_none());
        assert_eq!(fs::read(w.root.join(&m.source))?,b"note");
        assert_eq!(fs::read(w.root.join("Filed/NOTE.txt"))?,b"existing");
        Ok(())
    }
    #[cfg(any(windows,target_os="linux",target_os="macos"))]
    #[test]
    fn pending_move_retains_unknown_verification_and_resumes_once(){
        use std::io::{Error,ErrorKind};
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("files");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("old")).unwrap();
        fs::write(root.join("old/one.bin"),b"synthetic one").unwrap();
        fs::write(root.join("old/two.bin"),b"synthetic two").unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        let index=w.state.join("index.db");
        let mut db=Index::open(&index,&w.root).unwrap();
        db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
        let indexed=db.subtree_entries("old").unwrap();
        let actual=scan(&w,"old").unwrap();
        let request=MoveRequest{id:digest(b"ordinary move with temporary observation error"),
            epoch:db.epoch().unwrap(),source:"old".into(),destination:"new".into(),basis:digest_tree(&indexed,"old",true)};
        let pending=MovePending{request:request.clone(),file_key:actual["old"].file_key.clone()};
        assert!(!pending.file_key.is_empty());
        db.prepare_move(&pending).unwrap();
        let seq=db.seq().unwrap();
        let before_receipts:i64=db.db.query_row("SELECT COUNT(*) FROM move_receipts",[],|r|r.get(0)).unwrap();
        let mut called=false;
        let failure=recover_with_verifier(&w,&mut db,|_,_,_|{
            called=true;
            Err(Error::new(ErrorKind::Interrupted,"synthetic incomplete observation").into())
        }).unwrap_err();
        assert!(called);assert_eq!(failure.downcast_ref::<Error>().unwrap().kind(),ErrorKind::Interrupted);
        let retained=db.pending_move().unwrap().unwrap();
        assert_eq!(retained.request,pending.request);assert_eq!(retained.file_key,pending.file_key);
        assert_eq!(db.seq().unwrap(),seq);assert_eq!(db.subtree_entries("old").unwrap(),indexed);
        assert!(db.subtree_entries("new").unwrap().is_empty());
        assert!(db.move_receipt(&request).unwrap().is_none());
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM move_receipts",[],|r|r.get(0)).unwrap();assert_eq!(count,before_receipts);
        assert_eq!(scan(&w,"old").unwrap(),actual);
        assert!(!root.join("new").exists());
        drop(db);drop(w);
        let w=Workspace::open(&root,&state).unwrap();
        let mut db=Index::open(&index,&w.root).unwrap();
        recover(&w,&mut db).unwrap();
        assert!(db.pending_move().unwrap().is_none());assert!(db.subtree_entries("old").unwrap().is_empty());
        assert!(!root.join("old").exists());
        let after=db.subtree_entries("new").unwrap();
        assert_eq!(after.len(),indexed.len());
        for (old,e) in &indexed{
            let dest=format!("new{}",&old["old".len()..]);
            assert!(after[&dest].same(e));assert_eq!(after[&dest].object_id,e.object_id);
            assert_eq!(after[&dest].file_key,e.file_key);
        }
        assert_eq!(fs::read(root.join("new/one.bin")).unwrap(),b"synthetic one");
        assert_eq!(fs::read(root.join("new/two.bin")).unwrap(),b"synthetic two");
        let ack=db.move_receipt(&request).unwrap().unwrap();
        assert_eq!(ack.seq,db.seq().unwrap());assert!(ack.seq>seq);
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM move_receipts",[],|r|r.get(0)).unwrap();assert_eq!(count,before_receipts+1);
        assert_eq!(execute(&w,&mut db,request).unwrap().seq,ack.seq);
        assert_eq!(db.seq().unwrap(),ack.seq);
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM move_receipts",[],|r|r.get(0)).unwrap();assert_eq!(count,before_receipts+1);
    }
    #[cfg(any(windows,target_os="linux",target_os="macos"))]
    #[test]
    fn pending_move_confirmed_changed_source_still_refuses_without_receipt(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("files");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();fs::create_dir(root.join("old")).unwrap();
        fs::write(root.join("old/item.bin"),b"synthetic original").unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        let mut db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
        db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
        let indexed=db.subtree_entries("old").unwrap();
        let request=MoveRequest{id:digest(b"ordinary move known changed source"),
            epoch:db.epoch().unwrap(),source:"old".into(),destination:"new".into(),basis:digest_tree(&indexed,"old",true)};
        let pending=MovePending{request:request.clone(),file_key:scan(&w,"old").unwrap()["old"].file_key.clone()};
        assert!(!pending.file_key.is_empty());db.prepare_move(&pending).unwrap();
        let seq=db.seq().unwrap();
        fs::write(root.join("old/item.bin"),b"synthetic ordinary later edit").unwrap();
        let refused=recover(&w,&mut db).unwrap_err();
        assert!(refused.downcast_ref::<ObservedMoveRefusal>().is_some());
        assert_eq!(refused.to_string(),"move source changed");
        assert!(db.pending_move().unwrap().is_none());
        assert!(db.move_receipt(&request).unwrap().is_none());assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(fs::read(root.join("old/item.bin")).unwrap(),b"synthetic ordinary later edit");
        assert!(!root.join("new").exists());
    }
    #[cfg(any(windows,target_os="linux",target_os="macos"))]
    #[test]
    fn pending_move_unknown_rename_result_retries_only_after_reobservation(){
        use std::io::{Error,ErrorKind};
        #[cfg(windows)]
        assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("files");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();fs::create_dir(root.join("old")).unwrap();
        fs::write(root.join("old/item.bin"),b"ordinary rename source").unwrap();
        fs::write(root.join("neighbor.bin"),b"ordinary untouched neighbor").unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        let index=w.state.join("index.db");
        let mut db=Index::open(&index,&w.root).unwrap();
        db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
        let indexed=db.subtree_entries("old").unwrap();
        let request=MoveRequest{id:digest(b"ordinary uncertain rename result"),epoch:db.epoch().unwrap(),
            source:"old".into(),destination:"new".into(),basis:digest_tree(&indexed,"old",true)};
        let pending=MovePending{request:request.clone(),file_key:scan(&w,"old").unwrap()["old"].file_key.clone()};
        assert!(!pending.file_key.is_empty());db.prepare_move(&pending).unwrap();
        let seq=db.seq().unwrap();
        let mut called=false;
        // Synthetic owned-fixture result only: no system fault or rename is
        // induced. The normal verifier must run before reaching this seam.
        let e=recover_with_verifier_and_renamer(&w,&mut db,verify_source,|_,_|{
            called=true;Err(Error::new(ErrorKind::Interrupted,"synthetic uncertain rename result").into())
        }).unwrap_err();
        assert!(called);assert_eq!(e.downcast_ref::<Error>().unwrap().kind(),ErrorKind::Interrupted);
        let retained=db.pending_move().unwrap().unwrap();
        assert_eq!(retained.request,pending.request);assert_eq!(retained.file_key,pending.file_key);
        assert_eq!(db.seq().unwrap(),seq);assert_eq!(db.subtree_entries("old").unwrap(),indexed);
        assert!(db.subtree_entries("new").unwrap().is_empty());assert!(db.move_receipt(&request).unwrap().is_none());
        assert_eq!(fs::read(root.join("old/item.bin")).unwrap(),b"ordinary rename source");
        assert!(!root.join("new").exists());
        drop(db);drop(w);
        let w=Workspace::open(&root,&state).unwrap();
        let mut db=Index::open(&index,&w.root).unwrap();
        recover(&w,&mut db).unwrap();
        assert!(db.pending_move().unwrap().is_none());assert!(!root.join("old").exists());
        let after=db.subtree_entries("new").unwrap();assert_eq!(after.len(),indexed.len());
        for (p,e) in &indexed{
            let dest=format!("new{}",&p["old".len()..]);assert!(after[&dest].same(e));
            assert_eq!(after[&dest].object_id,e.object_id);assert_eq!(after[&dest].file_key,e.file_key);
        }
        assert_eq!(fs::read(root.join("new/item.bin")).unwrap(),b"ordinary rename source");
        assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),b"ordinary untouched neighbor");
        let ack=db.move_receipt(&request).unwrap().unwrap();assert_eq!(ack.seq,db.seq().unwrap());
        assert_eq!(execute(&w,&mut db,request).unwrap().seq,ack.seq);
        assert_eq!(db.db.query_row("SELECT COUNT(*) FROM move_receipts",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }
    #[test]
    fn no_replace_rename_preserves_destination(){
        let t=tempfile::tempdir().unwrap();let a=t.path().join("a");let b=t.path().join("b");
        fs::write(&a,b"source").unwrap();fs::write(&b,b"destination").unwrap();
        assert!(rename_no_replace(&a,&b).is_err());
        assert_eq!(fs::read(&a).unwrap(),b"source");assert_eq!(fs::read(&b).unwrap(),b"destination");
        fs::remove_file(&b).unwrap();rename_no_replace(&a,&b).unwrap();assert!(!a.exists());
    }
}
