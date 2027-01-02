//! Disconnected Direct selective-sync editor for a previously registered profile.
//! No provider configuration, credentials, network calls, or arbitrary path input.
use cloudsync_base::{allow_roots::{Binding,LocalPolicyStore,Selection},model};
use crate::{selection_tree::{Query,TreeSession},workspaces::Registration};
use anyhow::{ensure,Context,Result};
use serde::Deserialize;
use serde_json::{json,Value};
use rusqlite::{Connection,OpenFlags};
use std::{fs::{self,File,OpenOptions},io::{self,BufRead,Read,Write},path::{Path,PathBuf},time::Duration};
use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE};
const MAX_MESSAGE:u64=1024*1024+1024;
fn valid_profile(profile:&str)->bool{!profile.is_empty()&&profile.len()<=64&&profile.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn clean(p:&Path,dir:bool)->Result<fs::Metadata>{
    let m=fs::symlink_metadata(p)?;
    ensure!(!m.file_type().is_symlink()&&m.file_attributes()&0x400==0&&if dir{m.is_dir()}else{m.is_file()},"invalid local selector state");
    Ok(m)
}
fn identity(p:&Path)->Result<String>{let id=model::file_key(p,&clean(p,true)?);ensure!(!id.is_empty(),"local identity unavailable");Ok(id)}
fn directory_guard(p:&Path)->Result<File>{
    clean(p,true)?;
    let f=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    let m=f.metadata()?;ensure!(m.is_dir()&&m.file_attributes()&0x400==0,"invalid local selector directory");Ok(f)
}
fn existing_lock(p:&Path,exclusive:bool)->Result<File>{
    clean(p,false)?;
    let f=OpenOptions::new().read(true).write(exclusive).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    let m=f.metadata()?;ensure!(m.is_file()&&m.file_attributes()&0x400==0,"invalid local selector lock");
    if exclusive{fs2::FileExt::try_lock_exclusive(&f)}else{fs2::FileExt::try_lock_shared(&f)}.context("workspace is busy; disconnect synchronization before editing")?;Ok(f)
}
fn registration(directory:&Path,profile:&str)->Result<(Registration,File)>{
    ensure!(valid_profile(profile),"invalid profile");clean(directory,true)?;
    let guard=existing_lock(&directory.join("registry.lock"),false)?;
    let p=directory.join(format!("{profile}.json"));let m=clean(&p,false)?;
    ensure!(m.len()<=65536,"invalid profile registration");
    let f=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    let m=f.metadata()?;ensure!(m.is_file()&&m.file_attributes()&0x400==0&&m.len()<=65536,"invalid profile registration");
    let mut raw=Vec::new();f.take(65537).read_to_end(&mut raw)?;ensure!(raw.len()<=65536,"invalid profile registration");
    let r:Registration=serde_json::from_slice(&raw)?;
    ensure!(r.profile==profile&&r.mode=="direct"&&!r.cloud&&!r.is_retired(),"only disconnected ordinary Direct profiles are supported");
    ensure!(r.root.is_absolute()&&r.state.is_absolute()&&r.root.canonicalize()?==r.root&&r.state.canonicalize()?==r.state,"profile paths are not canonical");
    ensure!(identity(&r.root)?==r.root_id()&&identity(&r.state)?==r.state_id(),"profile workspace or index replaced");
    let expected=r.root.join(model::WORK).join("index");
    let internal=r.state==expected;
    ensure!(internal||(!r.state.starts_with(&r.root)&&!r.root.starts_with(&r.state)),"profile workspace/index overlap");
    if internal{let marker=r.state.join(".cloudsync-index-v1");clean(&marker,false)?;let f=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(marker)?;let m=f.metadata()?;ensure!(m.is_file()&&m.file_attributes()&0x400==0&&m.len()==b"CloudSync internal index v1\n".len() as u64,"invalid internal index marker");let mut bytes=Vec::new();f.take(64).read_to_end(&mut bytes)?;ensure!(bytes==b"CloudSync internal index v1\n","invalid internal index marker");}
    Ok((r,guard))
}
fn same(a:&Registration,b:&Registration)->bool{a.profile==b.profile&&a.root==b.root&&a.state==b.state&&a.mode==b.mode&&a.cloud==b.cloud&&a.root_id()==b.root_id()&&a.state_id()==b.state_id()}
// An immutable read-only SQLite URI avoids creating WAL/SHM files while a
// disconnected editor reads the prior index. Only ordinary local drive paths
// are supported by this first Windows adapter, never an arbitrary URI.
pub(crate) fn immutable_uri(path:&Path)->Result<String>{
    use std::path::{Component,Prefix};use std::fmt::Write as _;
    let mut parts=path.components();
    let Some(Component::Prefix(prefix))=parts.next() else{anyhow::bail!("invalid local index path")};
    let drive=match prefix.kind(){Prefix::Disk(d)|Prefix::VerbatimDisk(d)=>d,_=>anyhow::bail!("selector requires a local disk index")};
    ensure!(matches!(parts.next(),Some(Component::RootDir)),"index path is not absolute");
    // Optional long-verbatim path repair; short legacy URI remains unchanged.
    // SQLite's URI parser percent-decodes path bytes before opening, so encode
    // the exact local verbatim disk path (including the prefix's question mark)
    // as path data and append only the original fixed immutable/read-only query.
    use std::os::windows::ffi::OsStrExt;
    if matches!(prefix.kind(),Prefix::VerbatimDisk(_))&&path.as_os_str().encode_wide().count()>259{
        ensure!(parts.all(|part|matches!(part,Component::Normal(_))),"invalid canonical index path");
        let raw=path.to_str().context("unsupported index name")?;
        ensure!(!raw.as_bytes().contains(&0),"invalid index name");
        let mut uri=String::from("file:");
        for b in raw.bytes(){write!(&mut uri,"%{b:02X}")?;}
        uri.push_str("?mode=ro&immutable=1");
        return Ok(uri);
    }
    let mut uri=format!("file:///{}:",char::from(drive));
    for part in parts{let Component::Normal(part)=part else{anyhow::bail!("invalid canonical index path")};uri.push('/');
        for b in part.to_str().context("unsupported index name")?.bytes(){if b.is_ascii_alphanumeric()||matches!(b,b'-'|b'.'|b'_'|b'~'){uri.push(char::from(b));}else{write!(&mut uri,"%{b:02X}")?;}}
    }
    uri.push_str("?mode=ro&immutable=1");Ok(uri)
}
fn metadata_binding(r:&Registration)->Result<Binding>{
    let p=r.state.join("direct.db");clean(&p,false)?;let handle=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&p)?;let m=handle.metadata()?;ensure!(m.is_file()&&m.file_attributes()&0x400==0,"invalid Direct index");
    for suffix in ["direct.db-wal","direct.db-shm","direct.db-journal"]{
        match fs::symlink_metadata(r.state.join(suffix)){Ok(_)=>{clean(&r.state.join(suffix),false)?;},Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())}
    }
    // Exclusive instance locks are held, so no active SQLite writer should exist.
    // Refuse a retained journal/WAL instead of creating or recovering metadata.
    ensure!(!r.state.join("direct.db-journal").exists()&&!r.state.join("direct.db-wal").exists()&&!r.state.join("direct.db-shm").exists(),"index requires normal recovery before editing");
    let db=Connection::open_with_flags(immutable_uri(&p)?,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_URI)?;
    db.busy_timeout(Duration::from_secs(1))?;
    let meta=|key:&str|->Result<String>{Ok(db.query_row("SELECT value FROM meta WHERE key=?1",[key],|row|row.get(0))?)};
    ensure!(meta("root")?==r.root.to_string_lossy()&&meta("root_identity")?==r.root_id(),"index belongs to another workspace");
    let epoch=meta("epoch")?;let destination=meta("direct_destination")?;let storage=meta("direct_storage")?;
    ensure!(model::valid_hash(&destination)&&model::valid_hash(&storage),"index has no confirmed Direct destination binding");
    let root_id=model::digest(format!("{}\0{destination}",r.root.display()).as_bytes());
    Binding::new("direct",&epoch,&root_id).map_err(|_|anyhow::anyhow!("invalid Direct selector binding"))
}
struct Session{registry:PathBuf,reg:Registration,binding:Binding,store:LocalPolicyStore,tree:TreeSession,_locks:(File,File),_directories:(File,File,File)}
impl Session{
    fn open(registry:PathBuf,profile:&str)->Result<Self>{
        let (reg,_registration_guard)=registration(&registry,profile)?;
        let work=reg.root.join(model::WORK);
        let directories=(directory_guard(&reg.root)?,directory_guard(&work)?,directory_guard(&reg.state)?);
        let locks=(existing_lock(&work.join("instance.lock"),true)?,existing_lock(&reg.state.join("instance.lock"),true)?);
        ensure!(identity(&reg.root)?==reg.root_id()&&identity(&reg.state)?==reg.state_id(),"registered identity changed while locking");
        let binding=metadata_binding(&reg)?;
        let store=LocalPolicyStore::open(reg.state.clone(),binding.clone()).map_err(|_|anyhow::anyhow!("selection policy unavailable"))?;
        let label=reg.root.file_name().and_then(|n|n.to_str()).unwrap_or("Workspace");
        let tree=TreeSession::open(&reg.root,binding.clone(),label).map_err(|_|anyhow::anyhow!("workspace directory browser unavailable"))?;
        Ok(Self{registry,reg,binding,store,tree,_locks:locks,_directories:directories})
    }
    fn recheck(&self)->Result<File>{let (r,guard)=registration(&self.registry,&self.reg.profile)?;ensure!(same(&r,&self.reg)&&metadata_binding(&r)?==self.binding,"profile binding changed");Ok(guard)}
    fn dispatch(&mut self,request:Request)->Result<(Value,bool)>{
        if let Request::Cancel{}=request{self.tree.cancel();return Ok((json!({"result":"cancelled"}),true))}
        // Wrap key material before any fallible registration recheck.
        let request=match request{
            Request::SetNameCipher{binding,password,password2,mode}=>{
                let password=zeroize::Zeroizing::new(password);
                let password2=zeroize::Zeroizing::new(password2);
                let _registration_guard=self.recheck()?;
                let active=self.tree.set_name_decryption(&binding,&password,Some(password2.as_str()),&mode)
                    .map_err(|_|anyhow::anyhow!("selection transaction refused; reopen and review the current selection"))?;
                return Ok((json!({"active":active}),false))
            },
            other=>other,
        };
        let _registration_guard=self.recheck()?;
        let error=|_:crate::selection_tree::Error|anyhow::anyhow!("selection transaction refused; reopen and review the current selection");
        match request{
            Request::Hello{}=>{let p=self.tree.policy(&self.store).map_err(error)?;Ok((json!({"binding":self.binding,"root":self.tree.root(),"revision":p.revision().to_string(),"selection":p.selection(),"configured_root":self.reg.root,"configured_state":self.reg.state}),false))},
            Request::Load{binding,query}=>Ok((serde_json::to_value(self.tree.load(&binding,query).map_err(error)?)?,false)),
            Request::Preview{binding,expected_revision,selection}=>{let p=self.tree.preview(&self.store,&binding,expected_revision.parse()?,selection).map_err(error)?;Ok((json!({"expected_revision":p.expected_revision.to_string(),"default_include":p.default_include,"added_or_changed":p.added_or_changed,"removed":p.removed}),false))},
            Request::Commit{binding,expected_revision,selection}=>{let outcome=self.tree.commit(&self.store,&binding,expected_revision.parse()?,selection).map_err(error)?;let (result,revision)=match outcome{cloudsync_base::allow_roots::Outcome::Committed(r)=>("committed",r),cloudsync_base::allow_roots::Outcome::Unchanged(r)=>("unchanged",r),cloudsync_base::allow_roots::Outcome::Cancelled=>anyhow::bail!("unexpected cancellation")};Ok((json!({"result":result,"revision":revision.to_string()}),true))},
            Request::Cancel{}|Request::SetNameCipher{..}=>unreachable!(),
        }
    }
}
#[derive(Deserialize)]#[serde(tag="op",rename_all="snake_case",deny_unknown_fields)]
enum Request{Hello{},Load{binding:Binding,query:Query},Preview{binding:Binding,expected_revision:String,selection:Selection},Commit{binding:Binding,expected_revision:String,selection:Selection},SetNameCipher{binding:Binding,password:String,#[serde(default)]password2:String,#[serde(default)]mode:String},Cancel{}}
fn serve_session(mut session:Session,mut input:impl BufRead,mut output:impl Write)->Result<()> {
    loop{let mut line=zeroize::Zeroizing::new(Vec::new());let n=(&mut input).take(MAX_MESSAGE+1).read_until(b'\n',&mut line)?;if n==0{break}ensure!(n as u64<=MAX_MESSAGE&&line.last()==Some(&b'\n'),"invalid selector frame");
        let answer=serde_json::from_slice::<Request>(&line).map_err(anyhow::Error::from).and_then(|r|session.dispatch(r));
        let (message,finish)=match answer{Ok((v,done))=>(json!({"ok":true,"value":v}),done),Err(_)=>(json!({"ok":false,"error":"Selection request refused. Reopen the editor and review the current selection."}),false)};
        serde_json::to_writer(&mut output,&message)?;output.write_all(b"\n")?;output.flush()?;if finish{break}
    }
    // EOF is always a cancellation; only an explicit reviewed commit persists.
    session.tree.cancel();Ok(())
}
pub fn serve(profile:&str)->Result<()> {
    let directory=crate::workspaces::Registry::existing_user_directory()?;
    let session=Session::open(directory,profile).map_err(|_|anyhow::anyhow!("Direct selective-sync editor unavailable; disconnect and confirm the registered workspace"))?;
    serve_session(session,io::stdin().lock(),io::stdout().lock())
}

#[cfg(test)]mod tests{
    use super::*;
    use rusqlite::params;
    struct Fixture{_temp:tempfile::TempDir,root:PathBuf,state:PathBuf,registry:PathBuf}
    impl Fixture{
        fn new()->Self{
            let temp=tempfile::Builder::new().prefix("cs-direct-selector-bound-").tempdir().unwrap();
            let root=temp.path().join("root");let state=temp.path().join("state");let registry=temp.path().join("registry");
            for p in [&root,&state,&registry]{fs::create_dir(p).unwrap();}let root=root.canonicalize().unwrap();let state=state.canonicalize().unwrap();let registry=registry.canonicalize().unwrap();
            fs::create_dir(root.join(model::WORK)).unwrap();for p in [root.join(model::WORK).join("instance.lock"),state.join("instance.lock"),registry.join("registry.lock")]{File::create(p).unwrap();}
            for i in 0..520{fs::create_dir(root.join(format!("folder-{i:03}"))).unwrap();}fs::write(root.join("folder-000").join("untouched.txt"),b"preserved").unwrap();
            let db=Connection::open(state.join("direct.db")).unwrap();db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);").unwrap();
            let id=identity(&root).unwrap();for (k,v) in [("root",root.to_string_lossy().to_string()),("root_identity",id.clone()),("epoch","direct-test-epoch".to_string()),("direct_storage",model::digest(b"storage")),("direct_destination",model::digest(b"destination"))]{db.execute("INSERT INTO meta VALUES(?1,?2)",params![k,v]).unwrap();}drop(db);
            fs::write(registry.join("test-profile.json"),serde_json::to_vec(&json!({"profile":"test-profile","root":root,"state":state,"mode":"direct","processor_family":"cloudsync","cloud":false,"root_id":id,"state_id":identity(&state).unwrap()})).unwrap()).unwrap();
            fs::write(state.join("exclusions.manual.txt"),b"path:manual\n").unwrap();
            Self{_temp:temp,root,state,registry}
        }
        fn inventory(&self)->Vec<(String,Vec<u8>)>{let mut entries=fs::read_dir(&self.state).unwrap().map(|e|{let e=e.unwrap();let name=e.file_name().into_string().unwrap();let bytes=if name=="instance.lock"{assert_eq!(e.metadata().unwrap().len(),0);Vec::new()}else{fs::read(e.path()).unwrap()};(name,bytes)}).collect::<Vec<_>>();entries.sort();entries}
    }
    #[test]fn local_bound_name_cipher_request_searches_exact_raw_leaves_without_policy_change(){
        let f=Fixture::new();
        let parent="b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg";let child="74.kMJEzxON";
        fs::create_dir(f.root.join(parent)).unwrap();fs::create_dir(f.root.join(parent).join(child)).unwrap();
        let before=f.inventory();let mut s=Session::open(f.registry.clone(),"test-profile").unwrap();
        let binding=s.binding.clone();let root=s.tree.root().cursor.clone();
        let query_all=|s:&mut Session,needle:&str|{
            let mut next=String::new();let mut rows=Vec::new();
            for _ in 0..40{
                let (v,done)=s.dispatch(Request::Load{binding:binding.clone(),query:Query{parent_cursor:root.clone(),continuation:next,search:needle.into()}}).unwrap();
                assert!(!done);rows.extend(v["entries"].as_array().unwrap().iter().cloned());
                next=v["continuation"].as_str().unwrap().to_owned();if next.is_empty(){return rows}
            }
            panic!("bounded search did not finish")
        };
        assert!(query_all(&mut s,"projects").is_empty());
        let req:Request=serde_json::from_value(json!({"op":"set_name_cipher","binding":binding,"password":"my-secret-key-2026","password2":"","mode":"auto"})).unwrap();
        assert_eq!(s.dispatch(req).unwrap().0["active"],true);
        let rows=query_all(&mut s,"projects");assert_eq!(rows.len(),1);
        let canonical=format!("{parent}/{}",child.to_lowercase());
        assert_eq!(rows[0]["relative"],canonical);assert_eq!(rows[0]["label"],child);
        let sel=Selection::Only(vec![canonical]);
        s.dispatch(Request::Preview{binding:binding.clone(),expected_revision:"0".into(),selection:sel.clone()}).unwrap();
        assert_eq!(s.dispatch(Request::SetNameCipher{binding:binding.clone(),password:String::new(),password2:String::new(),mode:"auto".into()}).unwrap().0["active"],false);
        assert!(query_all(&mut s,"projects").is_empty());
        assert!(s.dispatch(Request::Commit{binding:binding.clone(),expected_revision:"0".into(),selection:sel}).is_err());
        s.dispatch(Request::Cancel{}).unwrap();drop(s);assert_eq!(f.inventory(),before);
    }
    #[test]fn bound_cancel_review_revision_and_lock(){
        let f=Fixture::new();let before=f.inventory();let mut s=Session::open(f.registry.clone(),"test-profile").unwrap();
        let (hello,done)=s.dispatch(Request::Hello{}).unwrap();assert!(!done);assert_eq!(hello["revision"],"0");assert_eq!(hello["selection"]["mode"],"all");assert_eq!(hello["configured_root"],json!(f.root));
        assert!(Session::open(f.registry.clone(),"test-profile").is_err());assert!(Session::open(f.registry.clone(),"missing").is_err());
        let first=s.tree.load(&s.binding,Query{parent_cursor:s.tree.root().cursor.clone(),continuation:String::new(),search:String::new()}).unwrap();assert_eq!(first.entries.len(),256);assert!(!first.continuation.is_empty());
        let mut all=first.entries;let mut next=first.continuation;while !next.is_empty(){let page=s.tree.load(&s.binding,Query{parent_cursor:s.tree.root().cursor.clone(),continuation:next,search:String::new()}).unwrap();all.extend(page.entries);next=page.continuation;}assert_eq!(all.len(),520);
        let sel=Selection::Overrides{default_include:true,prefix:vec![("folder-000".into(),false)]};
        assert!(s.dispatch(Request::Commit{binding:s.binding.clone(),expected_revision:"0".into(),selection:sel.clone()}).is_err());
        let (preview,_) =s.dispatch(Request::Preview{binding:s.binding.clone(),expected_revision:"0".into(),selection:sel.clone()}).unwrap();assert_eq!(preview["added_or_changed"],1);
        assert_eq!(f.inventory(),before);s.dispatch(Request::Cancel{}).unwrap();drop(s);assert_eq!(f.inventory(),before);
        let mut s=Session::open(f.registry.clone(),"test-profile").unwrap();let root=s.tree.root().cursor.clone();s.tree.load(&s.binding,Query{parent_cursor:root,continuation:String::new(),search:String::new()}).unwrap();
        assert!(s.dispatch(Request::Preview{binding:s.binding.clone(),expected_revision:"99".into(),selection:sel.clone()}).is_err());
        s.dispatch(Request::Preview{binding:s.binding.clone(),expected_revision:"0".into(),selection:sel.clone()}).unwrap();
        let (receipt,done)=s.dispatch(Request::Commit{binding:s.binding.clone(),expected_revision:"0".into(),selection:sel}).unwrap();assert!(done);assert_eq!(receipt["result"],"committed");assert_eq!(receipt["revision"],"1");
        let p=s.store.load().unwrap();assert_eq!(p.classify(&s.binding,"folder-000/untouched.txt",false).unwrap(),cloudsync_base::allow_roots::Scope::Exclude);assert_eq!(p.classify(&s.binding,"folder-519/x",false).unwrap(),cloudsync_base::allow_roots::Scope::Include);
        assert_eq!(fs::read(f.root.join("folder-000/untouched.txt")).unwrap(),b"preserved");assert_eq!(fs::read(f.state.join("exclusions.manual.txt")).unwrap(),b"path:manual\n");drop(s);
        let after=f.inventory();assert_eq!(after.len(),before.len()+1);for old in before{assert!(after.contains(&old));}
    }
    #[test]fn pipe_cancel_and_internal_index_preserve_existing_state(){
        let mut f=Fixture::new();let new_state=f.root.join(model::WORK).join("index");fs::rename(&f.state,&new_state).unwrap();f.state=new_state.canonicalize().unwrap();
        fs::write(f.state.join(".cloudsync-index-v1"),b"CloudSync internal index v1\n").unwrap();
        let record=f.registry.join("test-profile.json");let mut value:Value=serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();value["state"]=json!(f.state);value["state_id"]=json!(identity(&f.state).unwrap());fs::write(&record,serde_json::to_vec(&value).unwrap()).unwrap();
        let before=f.inventory();let session=Session::open(f.registry.clone(),"test-profile").unwrap();let mut out=Vec::new();
        serve_session(session,io::Cursor::new(b"{\"op\":\"hello\"}\n{\"op\":\"hello\",\"path\":\"untrusted\"}\n{\"op\":\"cancel\"}\n"),&mut out).unwrap();
        let lines=String::from_utf8(out).unwrap().lines().map(|s|serde_json::from_str::<Value>(s).unwrap()).collect::<Vec<_>>();assert_eq!(lines.len(),3);assert_eq!(lines[0]["ok"],true);assert_eq!(lines[1]["ok"],false);assert_eq!(lines[2]["value"]["result"],"cancelled");assert_eq!(f.inventory(),before);
        let session=Session::open(f.registry.clone(),"test-profile").unwrap();assert!(serve_session(session,io::Cursor::new(vec![b'x';MAX_MESSAGE as usize+1]),Vec::new()).is_err());assert_eq!(f.inventory(),before);
    }
    #[test]fn wrong_identity_or_unconfirmed_index_fails_closed(){
        let f=Fixture::new();let before=f.inventory();let p=f.registry.join("test-profile.json");let raw=fs::read(&p).unwrap();let mut val:Value=serde_json::from_slice(&raw).unwrap();val["root_id"]=json!("wrong");fs::write(&p,serde_json::to_vec(&val).unwrap()).unwrap();assert!(Session::open(f.registry.clone(),"test-profile").is_err());assert_eq!(f.inventory(),before);fs::write(&p,&raw).unwrap();
        let c=Connection::open(f.state.join("direct.db")).unwrap();c.execute("DELETE FROM meta WHERE key='direct_destination'",[]).unwrap();drop(c);let before=f.inventory();assert!(Session::open(f.registry.clone(),"test-profile").is_err());assert_eq!(f.inventory(),before);
    }
}

#[cfg(test)]
mod immutable_longpath_fixtures{
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    #[test]
    fn direct_selector_uri_preserves_short_and_exact_long_verbatim_bytes()->Result<()>{
        // No filesystem access. Check the current parser's two branches and
        // preserve fixed read-only/immutable options as the only URI query.
        let short=Path::new(r"\\?\D:\owned #%\direct.db");
        assert_eq!(immutable_uri(short)?,"file:///D:/owned%20%23%25/direct.db?mode=ro&immutable=1");
        let disk=Path::new(r"D:\owned #%\direct.db");
        assert_eq!(immutable_uri(disk)?,immutable_uri(short)?);
        assert!(immutable_uri(Path::new(r"\\host\share\direct.db")).is_err());
        assert!(immutable_uri(Path::new(r"relative\direct.db")).is_err());
        let raw=format!(r"\\?\D:\{}\{}\é #%\direct.db","a".repeat(140),"b".repeat(140));
        let path=Path::new(&raw);
        assert!(path.as_os_str().encode_wide().count()>259);
        let uri=immutable_uri(path)?;
        let encoded=uri.strip_prefix("file:").and_then(|v|v.strip_suffix("?mode=ro&immutable=1"))
            .context("fixed URI query")?;
        let mut decoded=Vec::new();
        for chunk in encoded.as_bytes().chunks_exact(3){
            assert_eq!(chunk[0],b'%');
            decoded.push(u8::from_str_radix(std::str::from_utf8(&chunk[1..])?,16)?);
        }
        assert_eq!(encoded.len(),raw.len()*3);
        assert_eq!(decoded,raw.as_bytes());
        assert!(uri.starts_with("file:%5C%5C%3F%5C%44%3A%5C"));
        Ok(())
    }
    #[test]
    #[ignore="requires independently owned private synthetic Windows TEMP and exact selector"]
    fn direct_selector_immutable_longpath_read_only_and_sidecar_refusal()->Result<()>{
        // Fresh private synthetic scope only; preserve on red for external
        // owner evidence and scoped cleanup. No environment/global VFS change.
        let owned=tempfile::tempdir()?.keep().canonicalize()?;
        let root=owned.join("root");let registry=owned.join("registry");
        let mut state=owned.join("state");
        for p in [&root,&registry,&state]{fs::create_dir(p)?;}
        let mut depth=0usize;
        while state.as_os_str().encode_wide().count()<290{
            ensure!(depth<16,"fixture depth limit");
            state=state.join(format!("selector-owned-longpath-{depth:02}"));
            fs::create_dir(&state)?;
            depth+=1;
        }
        let root=root.canonicalize()?;let registry=registry.canonicalize()?;let state=state.canonicalize()?;
        ensure!(state.starts_with(&owned)&&state.as_os_str().encode_wide().count()<=512,"fixture path limit");
        let work=root.join(model::WORK);fs::create_dir(&work)?;
        for p in [work.join("instance.lock"),state.join("instance.lock"),registry.join("registry.lock")]{File::create(p)?;}
        fs::write(root.join("untouched.txt"),b"owned neighbor")?;
        let path=state.join("direct.db");
        ensure!(path.as_os_str().encode_wide().count()>260,"fixture not long");
        let db=Connection::open(&path)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
        let root_id=identity(&root)?;
        for (k,v) in [("root",root.to_string_lossy().to_string()),("root_identity",root_id.clone()),
            ("epoch","direct-test-epoch".into()),("direct_storage",model::digest(b"storage")),
            ("direct_destination",model::digest(b"destination"))]{
            db.execute("INSERT INTO meta VALUES(?1,?2)",rusqlite::params![k,v])?;
        }
        drop(db);
        fs::write(registry.join("test-profile.json"),serde_json::to_vec(&json!({"profile":"test-profile","root":root,
            "state":state,"mode":"direct","processor_family":"cloudsync","cloud":false,"root_id":root_id,"state_id":identity(&state)?}))?)?;
        let before=fs::read(&path)?;
        // Sidecar refusal must remain before the URI opener, even on a deep path.
        for suffix in ["direct.db-wal","direct.db-shm","direct.db-journal"]{
            let side=state.join(suffix);ensure!(!side.exists(),"unexpected pre-existing fixture sidecar");
            fs::write(&side,b"owned sidecar sentinel")?;
            let err=Session::open(registry.clone(),"test-profile").err().context("selector accepted retained sidecar")?;
            ensure!(err.to_string().contains("index requires normal recovery before editing"),"unexpected sidecar refusal stage");
            assert_eq!(fs::read(&path)?,before);assert_eq!(fs::read(&side)?,b"owned sidecar sentinel");
            fs::remove_file(&side)?; // fixture-owned sentinel only
        }
        // Isolate the URI opener from later selection-policy/tree steps. Use
        // the same ordinary registered directory and instance lock guards.
        let (reg,registration_guard)=registration(&registry,"test-profile")?;
        let directories=(directory_guard(&reg.root)?,directory_guard(&work)?,directory_guard(&reg.state)?);
        let locks=(existing_lock(&work.join("instance.lock"),true)?,existing_lock(&reg.state.join("instance.lock"),true)?);
        ensure!(identity(&reg.root)?==reg.root_id()&&identity(&reg.state)?==reg.state_id(),"fixture registered identity changed");
        for suffix in ["direct.db-wal","direct.db-shm","direct.db-journal"]{ensure!(!state.join(suffix).exists(),"fixture sidecar appeared");}
        let uri=immutable_uri(&path)?;
        let view=Connection::open_with_flags(uri,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_URI)
            .context("isolated immutable URI SQLite open")?;
        assert!(view.is_readonly(rusqlite::DatabaseName::Main)?);
        let epoch:String=view.query_row("SELECT value FROM meta WHERE key='epoch'",[],|r|r.get(0))?;
        assert_eq!(epoch,"direct-test-epoch");
        assert!(view.execute("UPDATE meta SET value='wrong' WHERE key='epoch'",[]).is_err());
        drop(view);drop(locks);drop(directories);drop(registration_guard);
        let session=Session::open(registry.clone(),"test-profile").context("normal selector session after isolated immutable URI success")?;
        drop(session);
        assert_eq!(fs::read(&path)?,before);assert_eq!(fs::read(root.join("untouched.txt"))?,b"owned neighbor");
        for suffix in ["direct.db-wal","direct.db-shm","direct.db-journal"]{assert!(!state.join(suffix).exists());}
        Ok(())
    }
}