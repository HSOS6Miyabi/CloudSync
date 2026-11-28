use crate::model::{valid_path,Entries,Workspace,WORK};
use anyhow::{ensure,Context,Result};
use notify::{event::ModifyKind,Event,EventKind,RecommendedWatcher,RecursiveMode,Watcher};
use std::{collections::{BTreeMap,BTreeSet,HashSet},fs,path::{Path,PathBuf},sync::{Arc,Mutex}};

const MAX_PENDING:usize=8192;
#[derive(Debug)]
pub enum Scan{
    Unchanged,
    Full(bool),
    Paths(BTreeMap<String,bool>),
}
#[derive(Default)]
struct Pending{full:bool,paths:BTreeMap<String,bool>}
pub struct Observer{pending:Arc<Mutex<Pending>>,_watcher:RecommendedWatcher}
impl Observer{
    pub fn start(root:&Path,wake:impl Fn()+Send+'static)->Result<Self>{
        let root=root.to_path_buf();
        let pending=Arc::new(Mutex::new(Pending{full:true,paths:BTreeMap::new()}));
        let events=pending.clone();let watched=root.clone();
        let mut watcher=notify::recommended_watcher(move|event:notify::Result<Event>|{
            let mut p=events.lock().unwrap_or_else(|e|e.into_inner());
            let changed=match event{
                Ok(event) if !event.need_rescan()=>record(&watched,&mut p,event),
                _=>{p.full=true;p.paths.clear();true}
            };
            drop(p);
            if changed{wake();}
        })?;
        watcher.watch(&root,RecursiveMode::Recursive)?;
        Ok(Self{pending,_watcher:watcher})
    }
    pub fn invalidate(&self){let mut p=self.pending.lock().unwrap_or_else(|e|e.into_inner());p.full=true;p.paths.clear();}
    pub fn take(&self,force:bool)->Scan{
        let mut p=self.pending.lock().unwrap_or_else(|e|e.into_inner());
        if force||p.full{p.full=false;p.paths.clear();return Scan::Full(true);}
        if p.paths.is_empty(){Scan::Unchanged}else{Scan::Paths(std::mem::take(&mut p.paths))}
    }
}
fn relative(root:&Path,p:&Path)->Result<Option<String>>{
    let p=p.strip_prefix(root).context("notification outside workspace")?;
    if p.as_os_str().is_empty(){return Ok(None);}
    let name=p.to_str().context("non-UTF8 path")?.replace('\\',"/");
    if name.split('/').any(|s|s.eq_ignore_ascii_case(WORK)){return Ok(None);}
    ensure!(valid_path(&name),"invalid notification path");
    Ok(Some(name))
}
fn record(root:&Path,p:&mut Pending,event:Event)->bool{
    if matches!(event.kind,EventKind::Access(_)){return false;}
    let structural=matches!(event.kind,EventKind::Create(_)|EventKind::Remove(_)|EventKind::Modify(ModifyKind::Name(_))|EventKind::Any|EventKind::Other);
    let mut changed=false;
    for path in event.paths{
        match relative(root,&path){
            Ok(Some(name))=>{
                changed=true;
                if !p.full{
                    let entry=p.paths.entry(name).or_default();*entry|=structural;
                    if p.paths.len()>MAX_PENDING{p.full=true;p.paths.clear();}
                }
            }
            Ok(None)=>{
                if path==root&&structural{p.full=true;p.paths.clear();changed=true;}
            }
            Err(_)=>{p.full=true;p.paths.clear();changed=true;}
        }
    }
    if matches!(event.kind,EventKind::Any|EventKind::Other)&&!changed{p.full=true;p.paths.clear();changed=true;}
    changed
}
fn remove_tree(out:&mut Entries,name:&str){
    out.remove(name);
    let prefix=format!("{name}/");
    let keys:Vec<_>=out.range(prefix.clone()..).take_while(|(p,_)|p.starts_with(&prefix)).map(|(p,_)|p.clone()).collect();
    for p in keys{out.remove(&p);}
}
fn scan_paths(w:&Workspace,old:&Entries,paths:BTreeMap<String,bool>,catalog:bool,record:&mut impl FnMut(crate::model::Manifest)->Result<()>)->Result<Entries>{
    w.verify()?;
    let mut out=old.clone();
    let mut order:Vec<_>=paths.into_iter().collect();
    order.sort_by_key(|(p,_)|(p.matches('/').count(),p.clone()));
    let mut covered=BTreeSet::new();
    for (name,structural) in order{
        if name.match_indices('/').any(|(i,_)|covered.contains(&name[..i])){continue;}
        let (e,m)=w.inspect_content(&name,old.get(&name),true,catalog,false)?;
        if let Some(m)=m{record(m)?;}
        if !e.exists(){
            remove_tree(&mut out,&name);covered.insert(name);continue;
        }
        if e.kind=="dir"&&(structural||old.get(&name).is_none_or(|x|x.kind!="dir")){
            remove_tree(&mut out,&name);
            let p=w.path(&name)?;
            for d in walkdir::WalkDir::new(&p).into_iter().filter_entry(|d|!d.file_name().to_string_lossy().eq_ignore_ascii_case(WORK)){
                let d=d?;
                let Some(n)=relative(&w.root,d.path())? else{continue;};
                let (e,m)=w.inspect_content(&n,old.get(&n),true,catalog,false)?;
                if let Some(m)=m{record(m)?;}
                ensure!(e.exists(),"directory changed during observation");
                out.insert(n,e);
            }
            covered.insert(name);
        }else{
            if e.kind!="dir"&&old.get(&name).is_some_and(|x|x.kind=="dir"){remove_tree(&mut out,&name);covered.insert(name.clone());}
            out.insert(name,e);
        }
    }
    let mut folded=HashSet::with_capacity(out.len());
    for p in out.keys(){ensure!(folded.insert(p.to_lowercase()),"case collision: {p}");}
    w.verify()?;Ok(out)
}
pub fn scan(w:&Workspace,old:&Entries,mode:Scan)->Result<Entries>{scan_content(w,old,mode,false,&mut |_|Ok(()))}
pub fn scan_content(w:&Workspace,old:&Entries,mode:Scan,catalog:bool,record:&mut impl FnMut(crate::model::Manifest)->Result<()>)->Result<Entries>{
    match mode{
        Scan::Unchanged=>{w.verify()?;Ok(old.clone())}
        Scan::Full(force)=>w.scan_content(old,force,catalog,record),
        Scan::Paths(paths)=>scan_paths(w,old,paths,catalog,record).or_else(|_|w.scan_content(old,true,catalog,record)),
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn bounded_events_and_subtree_changes(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("data");
        fs::create_dir(&root).unwrap();let w=Workspace::open(&root,&t.path().join("state")).unwrap();
        fs::create_dir(root.join("before")).unwrap();fs::write(root.join("before/a"),b"old").unwrap();
        fs::write(root.join("quiet"),b"quiet").unwrap();let initial=w.scan(&Entries::new(),true).unwrap();
        fs::rename(root.join("before"),root.join("after")).unwrap();fs::write(root.join("after/a"),b"new").unwrap();
        fs::write(root.join("quiet"),b"unobserved").unwrap();
        let next=scan(&w,&initial,Scan::Paths(BTreeMap::from([("before".into(),true),("after".into(),true)]))).unwrap();
        assert!(!next.contains_key("before/a"));assert_eq!(next["after/a"].hash,crate::model::digest(b"new"));
        assert_eq!(next["quiet"],initial["quiet"]);
        let full=scan(&w,&next,Scan::Full(true)).unwrap();assert_eq!(full["quiet"].hash,crate::model::digest(b"unobserved"));
        let mut pending=Pending::default();
        let event=Event::new(EventKind::Create(notify::event::CreateKind::File)).add_path(root.join(WORK).join("upload"));
        assert!(!record(&root,&mut pending,event));
        for i in 0..=MAX_PENDING{let event=Event::new(EventKind::Create(notify::event::CreateKind::File)).add_path(root.join(format!("f{i}")));record(&root,&mut pending,event);}
        assert!(pending.full&&pending.paths.is_empty());
    }
}
