use crate::model::{valid_path,Entries,Workspace,WORK};
use anyhow::{ensure,Context,Result};
use notify::{event::ModifyKind,Event,EventKind,RecommendedWatcher,RecursiveMode,Watcher};
use std::{collections::{BTreeMap,BTreeSet,HashSet},fs,path::Path,sync::{mpsc::Receiver,Arc,Mutex},time::{Duration,Instant}};

const MAX_PENDING:usize=8192;
pub const LOCAL_DEBOUNCE:Duration=Duration::from_millis(350);
pub const LOCAL_DEBOUNCE_MAX:Duration=Duration::from_millis(1500);

/// Coalesce a burst of local filesystem watcher notifications before starting
/// a synchronization pass. Returns early if `interrupt` becomes true (for
/// example on stop, detach, pause transition, or explicit manual sync request).
pub fn debounce_wakeup(rx:&Receiver<()>,debounce:Duration,max_wait:Duration,mut interrupt:impl FnMut()->bool){
    let start=Instant::now();
    let max_deadline=start+max_wait;
    let mut quiet_deadline=(start+debounce).min(max_deadline);
    loop{
        if interrupt(){return;}
        let now=Instant::now();
        if now>=quiet_deadline||now>=max_deadline{return;}
        let remaining=quiet_deadline.saturating_duration_since(now).min(Duration::from_millis(50));
        match rx.recv_timeout(remaining){
            Ok(())=>{
                quiet_deadline=(Instant::now()+debounce).min(max_deadline);
                while rx.try_recv().is_ok(){}
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)=>{}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)=>return,
        }
    }
}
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
fn strip_root_prefix<'a>(root:&Path,p:&'a Path)->Option<String>{
    if let Ok(rel)=p.strip_prefix(root){
        return rel.to_str().map(|s|s.replace('\\',"/"));
    }
    #[cfg(windows)]
    {
        fn normalize_win(path:&Path)->Option<String>{
            let raw=path.to_str()?;
            let stripped=if let Some(rest)=raw.strip_prefix(r"\\?\UNC\"){
                format!(r"\\{rest}")
            }else if let Some(rest)=raw.strip_prefix(r"\\?\"){
                rest.to_owned()
            }else{
                raw.to_owned()
            };
            let mut normalized=stripped.replace('/',"\\");
            let bytes=normalized.as_bytes();
            if bytes.len()>=2&&bytes[1]==b':'&&bytes[0].is_ascii_lowercase(){
                normalized.replace_range(0..1,&(bytes[0].to_ascii_uppercase() as char).to_string());
            }
            Some(normalized.trim_end_matches('\\').to_owned())
        }
        let root_n=normalize_win(root)?;
        let path_n=normalize_win(p)?;
        if path_n.eq_ignore_ascii_case(&root_n){
            return Some(String::new());
        }
        if path_n.len()>root_n.len()
            && path_n.as_bytes().get(root_n.len())==Some(&b'\\')
            && path_n[..root_n.len()].eq_ignore_ascii_case(&root_n)
        {
            return Some(path_n[root_n.len()+1..].replace('\\',"/"));
        }
    }
    None
}
fn relative(root:&Path,p:&Path)->Result<Option<String>>{
    let name=strip_root_prefix(root,p).context("notification outside workspace")?;
    if name.is_empty(){return Ok(None);}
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

    #[test]
    fn live_watcher_detects_file_and_empty_dir_under_one_second_and_ignores_work_dir(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("data");
        let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        let (tx,rx)=std::sync::mpsc::sync_channel(1);
        let observer=Observer::start(&w.root,move||{let _=tx.try_send(());}).unwrap();
        let _=observer.take(false);
        while rx.try_recv().is_ok(){}

        // Writes inside .cloudsync-work must not wake the watcher even under
        // Windows canonical \\?\ paths.
        fs::write(w.work.join("internal-temp.tmp"),b"scratch").unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(),".cloudsync-work write must not trigger wakeup");

        // Creating a new empty directory must wake the watcher promptly (<1s).
        let started=Instant::now();
        fs::create_dir(w.root.join("新建文件夹")).unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(1)).is_ok(),"empty dir creation did not wake watcher within 1s");
        assert!(started.elapsed()<Duration::from_secs(1));
        match observer.take(false){
            Scan::Paths(paths)=>assert!(paths.contains_key("新建文件夹"),"missing dir path: {paths:?}"),
            Scan::Full(_)=>{}
            Scan::Unchanged=>panic!("expected non-empty scan after dir creation"),
        }
        while rx.try_recv().is_ok(){}

        // Creating and editing a file must wake and debounce within <1s.
        let started=Instant::now();
        fs::write(w.root.join("新建文件夹").join("note.txt"),b"hello").unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(1)).is_ok(),"file creation did not wake watcher within 1s");
        debounce_wakeup(&rx,Duration::from_millis(120),Duration::from_millis(500),||false);
        assert!(started.elapsed()<Duration::from_secs(1));
        match observer.take(false){
            Scan::Paths(paths)=>assert!(paths.contains_key("新建文件夹/note.txt")||paths.contains_key("新建文件夹"),"unexpected paths: {paths:?}"),
            Scan::Full(_)=>{}
            Scan::Unchanged=>panic!("expected non-empty scan after file creation"),
        }
    }
}
