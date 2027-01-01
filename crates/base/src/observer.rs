use crate::model::{valid_path,Entries,Workspace,WORK};
use anyhow::{ensure,Context,Result};
use notify::{event::ModifyKind,Event,EventKind,RecommendedWatcher,RecursiveMode,Watcher};
use std::sync::{atomic::{AtomicBool,Ordering},mpsc::RecvTimeoutError};
use std::{collections::{BTreeMap,BTreeSet,HashSet},fs,path::Path,sync::{mpsc::Receiver,Arc,Mutex},time::{Duration,Instant}};

const MAX_PENDING:usize=262_144;
pub const LOCAL_DEBOUNCE:Duration=Duration::from_millis(350);
pub const LOCAL_DEBOUNCE_MAX:Duration=Duration::from_millis(1500);

/// Only the wake bit is coalesced. Pending owns the observed paths and
/// removal evidence independently of the capacity-one notification queue.
#[doc(hidden)] pub struct Wake(tokio::sync::mpsc::Receiver<()>);

#[doc(hidden)] pub fn wake_channel() -> (tokio::sync::mpsc::Sender<()>, Wake) {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    (tx, Wake(rx))
}

impl Wake {
    #[doc(hidden)] pub fn clear(&mut self) {
        // Never chase a producer that refills the slot while we drain it.
        let _ = self.0.try_recv();
    }

    #[doc(hidden)] pub fn wait(&mut self, budget: Duration) -> bool {
        wait_event(&mut self.0, budget)
    }

    #[doc(hidden)] pub fn debounce(&mut self, quiet: Duration, max: Duration, interrupt: impl FnMut() -> bool) {
        debounce_loop(quiet, max, interrupt, |slice| {
            if self.wait(slice) { Ok(()) } else { Err(RecvTimeoutError::Timeout) }
        });
    }
}

#[doc(hidden)] pub fn wait_event(rx: &mut tokio::sync::mpsc::Receiver<()>, budget: Duration) -> bool {
    cloudsync_transfer_io::wait(async {
        let until = tokio::time::Instant::now() + budget;
        match tokio::time::timeout_at(until, rx.recv()).await {
            Ok(Some(())) => true,
            Err(_) => false,
            Ok(None) => {
                // A failed watcher drops its sender. Keep interval polling
                // paced even when the disconnect happens partway through.
                tokio::time::sleep_until(until).await;
                false
            }
        }
    })
}

// Preserve the public std-channel API for synchronous callers. A legacy
// receiver has no async waker; yield in short slices inside a visitor.
pub(crate) fn legacy_wait(rx: &Receiver<()>, budget: Duration) -> Result<(), RecvTimeoutError> {
    if !cloudsync_transfer_io::in_task() {
        // Only synchronous compatibility callers may park their own thread.
        return rx.recv_timeout(budget);
    }
    let until = Instant::now() + budget;
    loop {
        match rx.try_recv() {
            Ok(()) => return Ok(()),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return Err(RecvTimeoutError::Disconnected),
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() { return Err(RecvTimeoutError::Timeout); }
        cloudsync_transfer_io::sleep(left.min(Duration::from_millis(10)));
    }
}

/// Coalesce a burst of local filesystem watcher notifications before starting
/// a synchronization pass. Returns early if `interrupt` becomes true (for
/// example on stop, detach, pause transition, or explicit manual sync request).
pub fn debounce_wakeup(rx:&Receiver<()>,debounce:Duration,max_wait:Duration,interrupt:impl FnMut()->bool){
    // A plain Tokio task cannot suspend a synchronous compatibility call.
    // Skip this optional delay there; dispatched visitors can yield normally.
    if !cloudsync_transfer_io::in_task() && tokio::runtime::Handle::try_current().is_ok() { return; }
    debounce_loop(debounce, max_wait, interrupt, |slice| legacy_wait(rx, slice));
}

fn debounce_loop(debounce:Duration,max_wait:Duration,mut interrupt:impl FnMut()->bool,
                 mut receive:impl FnMut(Duration)->Result<(),RecvTimeoutError>){
    let start=Instant::now();
    let max_deadline=start+max_wait;
    let mut quiet_deadline=(start+debounce).min(max_deadline);
    loop{
        if interrupt(){return;}
        let now=Instant::now();
        if now>=quiet_deadline||now>=max_deadline{return;}
        let remaining=quiet_deadline.saturating_duration_since(now).min(Duration::from_millis(50));
        match receive(remaining){
            Ok(())=>{
                quiet_deadline=(Instant::now()+debounce).min(max_deadline);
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
struct Pending {
    full: bool,
    paths: BTreeMap<String, bool>,
    // The wake-up queue can be consumed during debounce. Preserve exact
    // events separately, only between live passes and never across a gap.
    removals: Option<BTreeMap<String, bool>>,
}
impl Pending {
    fn gap(&mut self) {
        self.full = true;
        self.paths.clear();
        self.removals = None;
    }

    fn observe_name(&mut self, name: &str, kind: EventKind) {
        let Some(events) = self.removals.as_mut() else { return };
        let removed = match kind {
            EventKind::Remove(_) => true,
            // A name may have been reused or moved within the root.
            EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(_)) => false,
            _ => return,
        };
        events.entry(name.to_owned()).and_modify(|prior| *prior &= removed).or_insert(removed);
        if events.len() > MAX_PENDING { self.removals = None; }
    }

    fn take_removals(&mut self) -> BTreeSet<String> {
        self.removals.replace(BTreeMap::new()).unwrap_or_default()
            .into_iter().filter_map(|(name,removed)| removed.then_some(name)).collect()
    }
}
pub struct Observer{pending:Arc<Mutex<Pending>>,missed:Arc<AtomicBool>,_watcher:RecommendedWatcher}
impl Observer{
    pub fn start(root:&Path,wake:impl Fn()+Send+'static)->Result<Self>{
        let root=root.to_path_buf();
        let pending=Arc::new(Mutex::new(Pending{full:true,..Pending::default()}));
        let missed=Arc::new(AtomicBool::new(false));
        let gap=missed.clone();
        let events=pending.clone();let watched=root.clone();
        let mut watcher=notify::recommended_watcher(move|event:notify::Result<Event>|{
            if matches!(&event,Ok(e) if !e.need_rescan() && matches!(e.kind,EventKind::Access(_))){return;}
            let Ok(mut p)=events.try_lock() else {
                // Never park notify behind a scan. Treat contention as an
                // observation gap; no removal across it can authorize deletion.
                gap.store(true,Ordering::Release);
                wake();
                return;
            };
            let changed=match event{
                Ok(event) if !event.need_rescan()=>record(&watched,&mut p,event),
                _=>{p.gap();true}
            };
            drop(p);
            if changed{wake();}
        })?;
        watcher.watch(&root,RecursiveMode::Recursive)?;
        Ok(Self{pending,missed,_watcher:watcher})
    }
    pub fn invalidate(&self){self.pending.lock().unwrap_or_else(|e|e.into_inner()).gap();}
    /// Arm on first use. Each exact removal is consumed at most once.
    /// The driver still checks identity, scope and deletion policy.
    #[doc(hidden)] pub fn take_removals(&self) -> BTreeSet<String> {
        let mut p=self.pending.lock().unwrap_or_else(|e|e.into_inner());
        if self.missed.swap(false,Ordering::AcqRel){p.gap();}
        let removals=p.take_removals();
        if self.missed.swap(false,Ordering::AcqRel){p.gap();return BTreeSet::new();}
        removals
    }
    /// A just-published placeholder is now a known local item. Its own
    /// creation must not mask a later user removal in the same interval.
    #[doc(hidden)] pub fn confirm_present(&self, name: &str) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(events) = pending.removals.as_mut() {
            if events.get(name) == Some(&false) { events.remove(name); }
        }
    }
    pub fn take(&self,force:bool)->Scan{
        let mut p=self.pending.lock().unwrap_or_else(|e|e.into_inner());
        if self.missed.swap(false,Ordering::AcqRel){p.gap();}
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
            // Normalize spelling only; a filesystem event still requires the
            // driver's identity/deletion checks. Use the common UNC verbatim
            // parser so alternate casing does not turn a normal event into a
            // full-scan gap. Non-Unicode event names still fail closed.
            let stripped=crate::workspace_paths::strip_verbatim_prefix(path);
            let mut normalized=stripped.to_str()?.replace('/',"\\");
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
    if event.need_rescan() || matches!(event.kind,EventKind::Any|EventKind::Other) {
        p.gap();
        return true;
    }
    let structural=matches!(event.kind,EventKind::Create(_)|EventKind::Remove(_)|EventKind::Modify(ModifyKind::Name(_))|EventKind::Any|EventKind::Other);
    let mut changed=false;
    for path in event.paths{
        match relative(root,&path){
            Ok(Some(name))=>{
                changed=true;
                p.observe_name(&name, event.kind);
                if !p.full{
                    let entry=p.paths.entry(name).or_default();*entry|=structural;
                    if p.paths.len()>MAX_PENDING{p.gap();}
                }
            }
            Ok(None)=>{
                if path==root&&structural{p.gap();changed=true;}
            }
            Err(_)=>{p.gap();changed=true;}
        }
    }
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
        // The event names the physical link, not either projected suffix.
        // Clean stale entries before handling a retarget: .strm -> .strma
        // and the reverse must not leave a false remote entry. A real
        // similarly named file is never removed just because the link changed.
        let link=w.link_entry(&name)?;
        for ext in [crate::links::STRM_EXT,crate::links::STRMA_EXT]{
            let listed=format!("{name}{ext}");
            if let Some(prior)=out.get(&listed){
                if link.as_ref().is_some_and(|(current,_)|current==&listed){continue;}
                let actual=w.inspect(&listed,None,true)?;
                if !actual.exists(){out.remove(&listed);}
                else if !actual.same(prior)||actual.file_key!=prior.file_key{
                    // A separate real object appeared at the projected name.
                    // The normal caller retries a complete census, preserving
                    // its children/catalog instead of guessing from this event.
                    anyhow::bail!("projected link name now denotes a different object");
                }
            }
        }
        if let Some((listed,entry))=link{
            remove_tree(&mut out,&name);covered.insert(name);out.insert(listed,entry);continue;
        }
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
                if let Some((listed,entry))=w.link_entry(&n)?{out.insert(listed,entry);continue;}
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
    fn watcher_burst_coalesces_and_obeys_stop_and_hard_limit() {
        let (tx,mut rx)=wake_channel();
        tx.try_send(()).unwrap();
        assert!(matches!(tx.try_send(()),Err(tokio::sync::mpsc::error::TrySendError::Full(()))));
        rx.clear();
        assert!(rx.0.try_recv().is_err());
        let mut checks=0;
        rx.debounce(Duration::from_secs(1),Duration::from_secs(2),||{
            checks+=1;
            let _=tx.try_send(());
            checks==4
        });
        assert_eq!(checks,4);
        let start=Instant::now();
        rx.debounce(Duration::from_secs(1),Duration::from_millis(40),||{
            assert!(start.elapsed()<Duration::from_secs(2), "debounce deadline ignored");
            let _=tx.try_send(());
            false
        });
        assert!(start.elapsed()>=Duration::from_millis(40));
        assert!(start.elapsed()<Duration::from_secs(2));
    }

    #[tokio::test(flavor="current_thread")]
    async fn disconnected_watcher_waits_and_yields_to_peer() {
        let (tx,mut rx)=wake_channel();
        drop(tx);
        let (ready,progress)=tokio::sync::oneshot::channel();
        let job=cloudsync_transfer_io::task(move || {
            let start=Instant::now();
            assert!(!rx.wait(Duration::from_millis(80)));
            assert!(start.elapsed()>=Duration::from_millis(75));
            let mut progress=progress;
            assert!(progress.try_recv().is_ok());
        });
        tokio::join!(biased; job, async move { ready.send(()).unwrap(); });
    }

    #[cfg(windows)]
    #[test]
    fn watcher_uses_shared_unc_verbatim_spelling_without_prefix_alias() {
        let root=Path::new(r"\\?\UNC\server\share\工作区");
        for spelling in ["UNC", "unc", "UnC"] {
            let child=format!(r"\\?\{spelling}\server\share\工作区\目录\文件");
            assert_eq!(
                strip_root_prefix(root,Path::new(&child)),
                Some("目录/文件".into())
            );
        }
        assert_eq!(
            strip_root_prefix(root,Path::new(r"\\server\share\工作区")),
            Some(String::new())
        );
        assert_eq!(
            strip_root_prefix(root,Path::new(r"\\?\unc\server\share\工作区2\文件")),
            None
        );
        assert_eq!(
            strip_root_prefix(root,Path::new(r"\\?\unc\server\other\工作区\文件")),
            None
        );
    }

    #[test]
    fn only_unambiguous_live_removals_survive_scan_drains() {
        use notify::event::{CreateKind, RemoveKind, RenameMode};
        let root = Path::new("work");
        let mut p = Pending::default();
        let emit = |p: &mut Pending, name: &str, kind| {
            record(root, p, Event::new(kind).add_path(root.join(name)));
        };
        let remove = EventKind::Remove(RemoveKind::Any);
        let create = EventKind::Create(CreateKind::Any);
        emit(&mut p, "before", remove);
        assert!(p.take_removals().is_empty());
        emit(&mut p, "file", remove);
        emit(&mut p, "dir", EventKind::Remove(RemoveKind::Folder));
        emit(&mut p, "moved", EventKind::Modify(ModifyKind::Name(RenameMode::From)));
        emit(&mut p, "replaced", remove);
        emit(&mut p, "replaced", create);
        emit(&mut p, "scratch", create);
        emit(&mut p, "scratch", remove);
        emit(&mut p, ".cloudsync-work/internal", remove);
        p.paths.clear();
        assert_eq!(p.take_removals(), BTreeSet::from(["file".into(), "dir".into()]));
        assert!(p.take_removals().is_empty());
        emit(&mut p, "gap", remove);
        emit(&mut p, "unknown", EventKind::Any);
        emit(&mut p, "later", remove);
        assert!(p.take_removals().is_empty());
    }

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
        fs::create_dir_all(root.join("existing")).unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        let (tx,rx)=std::sync::mpsc::sync_channel(1);
        let observer=Observer::start(&w.root,move||{let _=tx.try_send(());}).unwrap();
        let _=observer.take(false);
        // macOS may still report the setup above after the watch has started.
        while rx.recv_timeout(Duration::from_millis(500)).is_ok(){}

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

        // Creating and editing a file must wake and debounce within <1s. Use a
        // directory that was watched from the start: a new one is registered only
        // after its own event is delivered, and files created before that are
        // found by scanning it (see the next test), not by an event.
        let started=Instant::now();
        fs::write(w.root.join("existing").join("note.txt"),b"hello").unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(1)).is_ok(),"file creation did not wake watcher within 1s");
        debounce_wakeup(&rx,Duration::from_millis(120),Duration::from_millis(500),||false);
        assert!(started.elapsed()<Duration::from_secs(1));
        match observer.take(false){
            Scan::Paths(paths)=>assert!(paths.contains_key("existing/note.txt"),"unexpected paths: {paths:?}"),
            Scan::Full(_)=>{}
            Scan::Unchanged=>panic!("expected non-empty scan after file creation"),
        }
    }

    /// Asking for the time of the file system must not look like a change, or an
    /// idle workspace would be scanned without end.
    #[test]
    fn a_scan_does_not_start_the_next_one(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("data");fs::create_dir(&root).unwrap();
        let w=Workspace::open(&root,&t.path().join("state")).unwrap();
        let (tx,rx)=std::sync::mpsc::sync_channel(1);
        let observer=Observer::start(&w.root,move||{let _=tx.try_send(());}).unwrap();
        while rx.recv_timeout(Duration::from_millis(500)).is_ok(){}
        let _=observer.take(false);
        let names=||fs::read_dir(&w.work).unwrap().map(|e|e.unwrap().file_name()).collect::<BTreeSet<_>>();
        let before=names();
        let scan=||{w.begin_scan(Some(0));w.scan(&Entries::new(),false).unwrap();};
        fs::write(w.root.join("note.txt"),b"edit").unwrap();
        let mut passes=0;let begin=Instant::now();let mut last=begin;
        while begin.elapsed()<Duration::from_secs(4){
            if rx.recv_timeout(Duration::from_millis(100)).is_ok()&&!matches!(observer.take(false),Scan::Unchanged){
                passes+=1;last=Instant::now();scan();
            }
        }
        assert!(passes>=1,"the edit was not noticed");
        assert!(last.duration_since(begin)<Duration::from_secs(2),"still busy after {passes} passes");
        assert_eq!(names(),before);
    }

    #[test]
    fn directory_event_alone_finds_files_created_before_it_was_watched(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("data");fs::create_dir(&root).unwrap();
        let w=Workspace::open(&root,&t.path().join("state")).unwrap();
        let before=w.scan(&Entries::new(),true).unwrap();
        fs::create_dir_all(root.join("new/sub")).unwrap();fs::write(root.join("new/sub/note.txt"),b"hello").unwrap();
        let next=scan(&w,&before,Scan::Paths(BTreeMap::from([("new".into(),true)]))).unwrap();
        assert_eq!(next["new/sub/note.txt"].hash,crate::model::digest(b"hello"));
    }

    #[cfg(any(unix,windows))]
    #[cfg_attr(windows,ignore="requires real Windows symbolic-link privilege")]
    #[test]
    fn link_event_never_reads_the_target(){
        fn make_link(target:&Path,link:&Path){
            #[cfg(unix)] std::os::unix::fs::symlink(target,link).unwrap();
            #[cfg(windows)] std::os::windows::fs::symlink_file(target,link).unwrap();
        }
        let t=tempfile::tempdir().unwrap();let root=t.path().join("data");fs::create_dir_all(root.join("dir")).unwrap();
        let outside=t.path().join("outside.txt");fs::write(&outside,b"outside content").unwrap();
        let w=Workspace::open(&root,&t.path().join("state")).unwrap();
        let before=w.scan(&Entries::new(),true).unwrap();
        for (link,event,listed) in [("link","link","link.strma"),("named.strm","named.strm","named.strm.strma"),("dir/link","dir","dir/link.strma")]{
            let observe=|old:&Entries|scan_paths(&w,old,BTreeMap::from([(event.into(),true)]),false,&mut |_|Ok(())).unwrap();
            make_link(&outside,&root.join(link));
            let next=observe(&before);
            assert_eq!(next,w.scan(&before,true).unwrap(),"{link}");
            let mut full=Entries::new();w.scan_each(true,|_|Ok(None),|n,e,_|{full.insert(n,e);Ok(())}).unwrap();
            assert_eq!(next,full,"{link}");
            assert_eq!(next.keys().filter(|n|*n!="dir").collect::<Vec<_>>(),[listed]);
            assert_ne!(next[listed].hash,crate::model::digest(b"outside content"));
            fs::remove_file(root.join(link)).unwrap();
            assert_eq!(observe(&next),w.scan(&before,true).unwrap(),"{link} removed");
            // Links are judged by their text, so spell the root as the workspace does.
            let inside=w.root.join("inside");
            // The target may be missing: projection never dereferences it.
            make_link(&inside,&root.join(link));
            let retargeted=observe(&next);
            assert_eq!(retargeted,w.scan(&before,true).unwrap(),"{link} retargeted in-root");
            assert!(!retargeted.contains_key(listed));
            assert!(retargeted.contains_key(&format!("{link}.strm")));
            fs::remove_file(root.join(link)).unwrap();
            make_link(&outside,&root.join(link));
            let external=observe(&retargeted);
            assert_eq!(external,w.scan(&before,true).unwrap(),"{link} retargeted outside");
            assert!(external.contains_key(listed));
            assert!(!external.contains_key(&format!("{link}.strm")));
            fs::remove_file(root.join(link)).unwrap();
        }
    }
}
