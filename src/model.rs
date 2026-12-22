use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::{self, File}, io::{Read, Seek, SeekFrom, Write}, path::{Path, PathBuf}, time::UNIX_EPOCH};
use walkdir::WalkDir;

pub use wps365_sdk::model::{digest, valid_hash, valid_path, Entry, WORK};

pub const MAX_CHUNK: usize = 1024 * 1024;
pub type Entries = BTreeMap<String, Entry>;
#[derive(Clone)]
pub struct Workspace { pub root: PathBuf, pub state: PathBuf, pub work: PathBuf, identity: String, work_identity: String, internal_state_identity: Option<String>, _locks: Option<std::sync::Arc<(File,File)>> }

pub const INTERNAL_INDEX: &str="index";
const INTERNAL_MARKER: &str=".cloudsync-index-v1";
const INTERNAL_MARKER_CONTENT:&[u8]=b"CloudSync internal index v1\n";

fn ordinary_directory(p:&Path)->Result<fs::Metadata>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid local metadata directory");
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        ensure!(m.file_attributes()&0x400==0,"local metadata directory must not be a reparse point");
    }
    Ok(m)
}
fn make_directory(p:&Path)->Result<()>{
    match fs::create_dir(p){
        Ok(())=>Ok(()),
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>Ok(()),
        Err(e)=>Err(e.into()),
    }
}
fn proposed_path(p:&Path)->Result<PathBuf>{
    let absolute=std::path::absolute(p)?;
    let mut ancestor=absolute.as_path();
    let mut suffix=Vec::new();
    loop{
        match fs::symlink_metadata(ancestor){
            Ok(_)=>break,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                suffix.push(ancestor.file_name().context("invalid local metadata path")?.to_owned());
                ancestor=ancestor.parent().context("invalid local metadata parent")?;
            },
            Err(e)=>return Err(e.into()),
        }
    }
    let mut result=ancestor.canonicalize()?;
    for component in suffix.into_iter().rev(){result.push(component);}
    Ok(result)
}
fn internal_marker(state:&Path,allow_create:bool)->Result<()>{
    let marker=state.join(INTERNAL_MARKER);
    match fs::symlink_metadata(&marker){
        Ok(m)=>{
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()==INTERNAL_MARKER_CONTENT.len() as u64,"invalid internal index owner marker");
            #[cfg(windows)]{
                use std::os::windows::fs::MetadataExt;
                ensure!(m.file_attributes()&0x400==0,"invalid internal index owner marker reparse point");
            }
            ensure!(fs::read(&marker)?==INTERNAL_MARKER_CONTENT,"invalid internal index owner marker");
        },
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
            ensure!(allow_create&&fs::read_dir(state)?.next().is_none(),"refusing to claim an existing unowned internal index directory");
            let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&marker)?;
            f.write_all(INTERNAL_MARKER_CONTENT)?;
            f.sync_all()?;
            sync_dir(state)?;
        },
        Err(e)=>return Err(e.into()),
    }
    Ok(())
}

/// The only supported overlapping index path is the already-reserved
/// root/.cloudsync-work/index. Verify intent, canonical location and ownership
/// before opening state, and keep all existing external indexes untouched.
pub(crate) fn prepare_state_directory(root:&Path,state:&Path,allow_create:bool)->Result<(PathBuf,bool)>{
    let state=std::path::absolute(state)?;
    let work=root.join(WORK);
    let expected=work.join(INTERNAL_INDEX);
    let intended_internal=state.file_name().is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case(INTERNAL_INDEX))
        &&state.parent().and_then(Path::file_name).is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case(WORK))
        &&state.parent().and_then(Path::parent).and_then(|p|p.canonicalize().ok()).is_some_and(|p|p==root);
    if intended_internal{
        if allow_create{make_directory(&work)?;}
        ordinary_directory(&work)?;
        ensure!(work.canonicalize()?==work,"internal work path is not canonical");
        if allow_create{make_directory(&expected)?;}
        ordinary_directory(&expected)?;
        ensure!(expected.canonicalize()?==expected,"internal index path is not canonical");
        internal_marker(&expected,allow_create)?;
        #[cfg(windows)]{
            crate::cloud::hide_local_directory(&work)?;
            crate::cloud::hide_local_directory(&expected)?;
        }
        return Ok((expected,true));
    }
    // Reject other overlapping paths before creating anything in the workspace.
    let proposed=proposed_path(&state)?;
    ensure!(!proposed.starts_with(root),"state must be outside workspace or its reserved .cloudsync-work/index");
    fs::create_dir_all(&state)?;
    let state=state.canonicalize()?;
    ensure!(!state.starts_with(root),"state must be outside workspace or its reserved .cloudsync-work/index");
    Ok((state,false))
}
impl Workspace {
    pub fn open(root: &Path, state: &Path) -> Result<Self> {
        Self::open_mode(root, state, false)
    }
    /// Open a second, read-mostly view over a workspace whose exclusive locks
    /// are owned by another process.
    ///
    /// The Windows desktop WPS mode runs a loopback-only cloud-media HTTP
    /// server next to the `wps` sync agent. The agent owns `instance.lock`;
    /// the server only reads the index, the WPS baseline and serves
    /// authenticated GET endpoints. It must not perform workspace-owned
    /// destructive transitions (detach, recovery, local edits) in this mode.
    pub fn open_shared(root: &Path, state: &Path) -> Result<Self> {
        Self::open_mode(root, state, true)
    }
    fn open_mode(root: &Path, state: &Path, shared: bool) -> Result<Self> {
        let root=root.canonicalize().context("open workspace")?;
        ensure!(root.is_dir(),"workspace must be a directory");
        let (state,internal)=prepare_state_directory(&root,state,!shared)?;
        let work=root.join(WORK);
        make_directory(&work)?;
        let m=ordinary_directory(&work)?;
        let internal_state_identity=if internal{
            let m=ordinary_directory(&state)?;
            let id=file_key(&state,&m);
            ensure!(!id.is_empty(),"cannot determine internal index identity");
            Some(id)
        }else{None};
        let identity=file_key(&root,&fs::metadata(&root)?);
        let work_identity=file_key(&work,&m);
        #[cfg(any(unix,windows))]
        ensure!(!identity.is_empty()&&!work_identity.is_empty(),"cannot determine workspace identity");
        fn lock(p:&Path)->Result<File>{
            if let Ok(m)=fs::symlink_metadata(p){ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid workspace lock");}
            let f=fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(p)?;
            fs2::FileExt::try_lock_exclusive(&f).with_context(||format!("workspace or index already in use: {}",p.display()))?;
            Ok(f)
        }
        let locks=if shared{None}else{Some(std::sync::Arc::new((lock(&work.join("instance.lock"))?,lock(&state.join("instance.lock"))?)))};
        Ok(Self{root,state,work,identity,work_identity,internal_state_identity,_locks:locks})
    }
    pub fn verify(&self)->Result<()> {
        let m=fs::metadata(&self.root)?;
        ensure!(m.is_dir() && file_key(&self.root,&m)==self.identity,"workspace unavailable or replaced");
        let work=ordinary_directory(&self.work)?;
        ensure!(file_key(&self.work,&work)==self.work_identity,"workspace staging directory replaced");
        if let Some(identity)=&self.internal_state_identity{
            let state=ordinary_directory(&self.state)?;
            ensure!(file_key(&self.state,&state)==*identity,"internal index directory replaced");
        }
        Ok(())
    }
    pub fn path(&self, name: &str) -> Result<PathBuf> {
        self.checked_path(name,true,false)?.context("parent is not a directory")
    }
    fn checked_path(&self,name:&str,verify:bool,inspect:bool)->Result<Option<PathBuf>>{
        ensure!(valid_path(name),"invalid path");
        if verify{self.verify()?;}
        let mut p=self.root.clone();
        let mut it=name.split('/').peekable();
        while let Some(part)=it.next(){
            p.push(part);
            match fs::symlink_metadata(&p){
                Ok(m)=>{
                    ensure!(!m.file_type().is_symlink(),"symbolic link in workspace path");
                    if it.peek().is_some()&&!m.is_dir(){if inspect{return Ok(None);}ensure!(false,"parent is not a directory");}
                    else if it.peek().is_none(){ensure!(m.is_dir()||m.is_file()||crate::cloud::is_placeholder(&p),"unsupported file type");}
                }
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        Ok(Some(p))
    }
    pub fn inspect(&self,name:&str,old:Option<&Entry>,force:bool)->Result<Entry>{
        Ok(self.inspect_content(name,old,force,false,true)?.0)
    }
    pub fn inspect_content(&self,name:&str,old:Option<&Entry>,force:bool,catalog:bool,verify_root:bool)->Result<(Entry,Option<Manifest>)>{
        let Some(p)=self.checked_path(name,verify_root,true)? else{return Ok((Entry::default(),None));};
        let m=match fs::symlink_metadata(&p){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok((Entry::default(),None)),Err(e)=>return Err(e.into())};
        let key=file_key(&p,&m);
        if m.is_dir(){return Ok((Entry{file_key:key,..Entry::directory()},None));}
        let cloud=crate::cloud::is_placeholder(&p);
        if cloud{if let Some(mut e)=crate::cloud::placeholder_at(&p,name)?{e.file_key=key;return Ok((e,None));}}
        let modified=mtime(&m);
        // A clean placeholder was returned above. Reaching here for a Cloud
        // Filter file means it is dirty (or not recognized), so its cached
        // synthetic baseline entry must not bypass hashing the real bytes even
        // when mtime, size and file id happen to match.
        if !force&&!cloud {if let Some(e)=old {if e.kind=="file"&&e.modified==modified&&e.size==m.len()&&e.file_key==key{return Ok((e.clone(),None));}}}
        let mut file=File::open(&p)?;
        let before=file.metadata()?;
        let (n,hash,content)=if catalog{
            let mf=manifest(&mut file)?;
            (mf.size,mf.hash.clone(),Some(mf))
        }else{
            let mut h=blake3::Hasher::new();
            let n=std::io::copy(&mut file,&mut h)?;
            (n,h.finalize().to_hex().to_string(),None)
        };
        let after=file.metadata()?;
        let current=fs::metadata(&p)?;
        ensure!(n==before.len()&&after.len()==n&&mtime(&before)==mtime(&after)&&mtime(&after)==mtime(&current)&&file_key(&p,&current)==key,"file changed while reading");
        Ok((Entry{kind:"file".into(),hash,size:n,modified,file_key:key,..Entry::default()},content))
    }
    pub fn scan(&self,old:&Entries,force:bool)->Result<Entries>{self.scan_content(old,force,false,&mut |_|Ok(()))}
    pub fn scan_each(&self,force:bool,lookup:impl FnMut(&str)->Result<Option<Entry>>,visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>)->Result<()>{
        self.scan_each_filtered(force,lookup,visit,|_|true)
    }
    pub fn scan_each_filtered(&self,force:bool,mut lookup:impl FnMut(&str)->Result<Option<Entry>>,mut visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>,include:impl Fn(&str)->bool)->Result<()>{
        self.verify()?;
        for d in WalkDir::new(&self.root).min_depth(1).into_iter().filter_entry(|d|{
            if d.file_name().to_string_lossy().eq_ignore_ascii_case(WORK){return false;}
            d.path().strip_prefix(&self.root).ok().and_then(|p|p.to_str()).is_none_or(|p|include(&p.replace('\\',"/")))
        }){
            let d=d?;
            let name=d.path().strip_prefix(&self.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
            ensure!(valid_path(&name),"unsupported path: {name}");
            let old=if force{None}else{lookup(&name)?};
            let (e,m)=self.inspect_content(&name,old.as_ref(),force,true,false)?;
            ensure!(e.exists(),"entry changed during scan");
            visit(name,e,m)?;
        }
        self.verify()
    }
    pub fn scan_content(&self,old:&Entries,force:bool,catalog:bool,record:&mut impl FnMut(Manifest)->Result<()>)->Result<Entries>{
        self.verify()?;
        let mut out=Entries::new();
        let mut folded=std::collections::HashSet::new();
        for d in WalkDir::new(&self.root).min_depth(1).into_iter().filter_entry(|d| !d.file_name().to_string_lossy().eq_ignore_ascii_case(WORK)){
            let d=d?;
            let name=d.path().strip_prefix(&self.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
            ensure!(valid_path(&name),"unsupported path: {name}");
            ensure!(folded.insert(name.to_lowercase()),"case collision: {name}");
            let (e,m)=self.inspect_content(&name,old.get(&name),force,catalog,false)?;
            if let Some(m)=m{record(m)?;}
            ensure!(e.exists(),"entry changed during scan");
            out.insert(name,e);
        }
        self.verify()?;
        Ok(out)
    }
}
fn mtime(m:&fs::Metadata)->u64 {m.modified().ok().and_then(|x|x.duration_since(UNIX_EPOCH).ok()).map(|x|x.as_nanos().min(u64::MAX as u128) as u64).unwrap_or_default()}
#[cfg(unix)]
pub(crate) fn file_key(_: &Path,m:&fs::Metadata)->String{use std::os::unix::fs::MetadataExt;format!("{}:{}",m.dev(),m.ino())}
#[cfg(windows)]
pub(crate) fn file_key(p:&Path,_:&fs::Metadata)->String{crate::cloud::file_id(p).unwrap_or_default()}
#[cfg(not(any(unix,windows)))]
pub(crate) fn file_key(_: &Path,_:&fs::Metadata)->String{String::new()}

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct Chunk {pub offset:u64,pub len:u32,pub hash:String}
#[derive(Debug,Clone,Default,Serialize,Deserialize,PartialEq,Eq)]
pub struct Manifest {pub size:u64,pub hash:String,pub chunks:Vec<Chunk>}
impl Manifest {
    pub fn valid(&self)->bool{
        let mut at=0u64;
        for c in &self.chunks{
            if c.offset!=at||c.len==0||c.len as usize>MAX_CHUNK||!valid_hash(&c.hash){return false}
            match at.checked_add(c.len as u64){Some(n)=>at=n,None=>return false}
        }
        at==self.size&&valid_hash(&self.hash)
    }
    pub fn entry(&self)->Entry{Entry{kind:"file".into(),size:self.size,hash:self.hash.clone(),..Entry::default()}}
}
const fn gear(b:u8)->u64{let mut x=(b as u64).wrapping_add(0x9e3779b97f4a7c15);x=(x^(x>>30)).wrapping_mul(0xbf58476d1ce4e5b9);x=(x^(x>>27)).wrapping_mul(0x94d049bb133111eb);x^(x>>31)}
const GEAR:[u64;256]={let mut t=[0;256];let mut i=0;while i<256{t[i]=gear(i as u8);i+=1;}t};
// The gear recurrence forgets all preceding bytes after 64 shifts.
// Candidate boundaries in separate regions can therefore be evaluated in
// parallel without changing the existing on-wire chunking algorithm.
const MIN_CHUNK:usize=65536;
const NORMAL_CHUNK:usize=262144;
const WINDOW:usize=8*1024*1024;
const REGION:usize=512*1024;
fn hash_pool()->&'static rayon::ThreadPool{
    static POOL:std::sync::OnceLock<rayon::ThreadPool>=std::sync::OnceLock::new();
    POOL.get_or_init(||rayon::ThreadPoolBuilder::new()
        .num_threads(std::thread::available_parallelism().map(|n|n.get()).unwrap_or(1).min(8))
        .thread_name(|i|format!("cloudsync-hash-{i}")).build().expect("hash worker pool"))
}
fn candidates(bytes:&[u8],start:usize,end:usize)->Vec<(usize,bool)>{
    let mut rolling=0u64;let mut out=Vec::new();
    let begin=start.saturating_sub(64);
    for (i,&byte) in bytes[begin..end].iter().enumerate(){
        rolling=rolling.wrapping_shl(1).wrapping_add(GEAR[byte as usize]);
        let at=begin+i;
        if at>=start&&rolling&((1<<17)-1)==0{out.push((at+1,rolling&((1<<19)-1)==0));}
    }
    out
}
fn boundaries(bytes:&[u8],eof:bool,parallel:bool)->Vec<(usize,usize)>{
    use rayon::prelude::*;
    let mut positions=if parallel&&bytes.len()>=2*REGION{
        hash_pool().install(||(0..bytes.len().div_ceil(REGION)).into_par_iter().map(|i|{
            let start=i*REGION;candidates(bytes,start,(start+REGION).min(bytes.len()))
        }).collect::<Vec<_>>()).into_iter().flatten().peekable()
    }else{vec![candidates(bytes,0,bytes.len())].into_iter().flatten().peekable()};
    let mut out=Vec::new();let mut start=0usize;
    while start<bytes.len(){
        let max=start+MAX_CHUNK;let mut cut=None;
        while let Some(&(at,strict))=positions.peek(){
            if at>max{break;}
            positions.next();
            let n=at-start;
            if n>=MIN_CHUNK&&(n>=NORMAL_CHUNK||strict){cut=Some(at);break;}
        }
        let end=if let Some(end)=cut{end}else if max<=bytes.len(){max}else if eof{bytes.len()}else{break};
        out.push((start,end));start=end;
    }
    out
}
pub fn manifest(r:impl Read)->Result<Manifest>{manifest_with(r,true)}
pub fn manifest_with(mut r:impl Read,parallel:bool)->Result<Manifest>{
    use rayon::prelude::*;
    let mut h=blake3::Hasher::new();let mut out=Manifest::default();
    let mut bytes=Vec::with_capacity(MIN_CHUNK);
    loop{
        let capacity=WINDOW-bytes.len();
        let n=(&mut r).take(capacity as u64).read_to_end(&mut bytes)?;
        let eof=n<capacity;
        if bytes.is_empty(){break;}
        let cuts=boundaries(&bytes,eof,parallel);
        let consumed=cuts.last().map_or(0,|p|p.1);
        ensure!(consumed>0,"chunking did not advance");
        let base=out.size;
        let build=|(a,b):(usize,usize)|Chunk{offset:base+a as u64,len:(b-a) as u32,hash:digest(&bytes[a..b])};
        let chunks:Vec<Chunk>=if parallel&&consumed>=2*REGION{
            hash_pool().install(||{
                let (chunks,())=rayon::join(||cuts.par_iter().copied().map(build).collect(),||{h.update_rayon(&bytes[..consumed]);});
                chunks
            })
        }else{h.update(&bytes[..consumed]);cuts.into_iter().map(build).collect()};
        out.chunks.extend(chunks);out.size+=consumed as u64;
        if eof{break;}
        bytes.copy_within(consumed..,0);bytes.truncate(bytes.len()-consumed);
    }
    out.hash=h.finalize().to_hex().to_string();Ok(out)
}
#[cfg(test)]
mod chunk_tests{
    use super::*;
    fn reference(bytes:&[u8])->Manifest{
        let mut out=Manifest{size:bytes.len() as u64,hash:digest(bytes),chunks:vec![]};
        let mut start=0;let mut rolling=0u64;
        for(i,&v)in bytes.iter().enumerate(){
            rolling=rolling.wrapping_shl(1).wrapping_add(GEAR[v as usize]);
            let n=i+1-start;
            if n==MAX_CHUNK||(n>=MIN_CHUNK&&rolling&(if n<NORMAL_CHUNK{(1<<19)-1}else{(1<<17)-1})==0){
                out.chunks.push(Chunk{offset:start as u64,len:n as u32,hash:digest(&bytes[start..i+1])});start=i+1;rolling=0;
            }
        }
        if start<bytes.len(){out.chunks.push(Chunk{offset:start as u64,len:(bytes.len()-start) as u32,hash:digest(&bytes[start..])});}
        out
    }
    #[test]
    fn parallel_chunk_boundaries_are_wire_compatible(){
        let mut x=391u64;
        let data:Vec<u8>=(0..WINDOW*2+12345).map(|_|{x^=x<<13;x^=x>>7;x^=x<<17;x as u8}).collect();
        for n in [0,1,65535,65536,262144,MAX_CHUNK,WINDOW-1,WINDOW,WINDOW+1,data.len()]{
            let b=&data[..n];let expected=reference(b);
            assert_eq!(manifest_with(b,false).unwrap(),expected);
            assert_eq!(manifest(b).unwrap(),expected);
        }
        let zero=vec![0;WINDOW+17];assert_eq!(manifest(&zero[..]).unwrap(),reference(&zero));
    }
}
pub fn read_chunk(f:&mut File,c:&Chunk)->Result<Vec<u8>>{
    let mut b=vec![0;c.len as usize];f.seek(SeekFrom::Start(c.offset))?;f.read_exact(&mut b)?;
    ensure!(digest(&b)==c.hash,"chunk changed");Ok(b)
}
pub fn write_chunk(f:&mut File,c:&Chunk,b:&[u8])->Result<()>{
    ensure!(b.len()==c.len as usize && digest(b)==c.hash,"invalid chunk");
    f.seek(SeekFrom::Start(c.offset))?;f.write_all(b)?;Ok(())
}
pub fn sync_dir(p:&Path)->Result<()>{
    #[cfg(unix)] { File::open(p)?.sync_all()?; }
    #[cfg(not(unix))] let _=p;
    Ok(())
}
pub fn verify_manifest(p:&Path,m:&Manifest)->Result<()>{
    ensure!(m.valid(),"invalid manifest");
    let mut file=File::open(p)?;ensure!(file.metadata()?.len()==m.size,"file size mismatch");
    let mut h=blake3::Hasher::new();
    for c in &m.chunks{let data=read_chunk(&mut file,c)?;h.update(&data);}
    ensure!(h.finalize().to_hex().as_str()==m.hash,"file hash mismatch");Ok(())
}
pub fn verify_file(p:&Path,e:&Entry)->Result<()>{
    let mut f=File::open(p)?;
    let mut h=blake3::Hasher::new();
    let n=std::io::copy(&mut f,&mut h)?;
    ensure!(n==e.size&&h.finalize().to_hex().as_str()==e.hash,"file hash mismatch");Ok(())
}
#[derive(Clone,Serialize,Deserialize,Debug)]
pub struct Apply { pub path:String,pub old:Entry,pub new:Entry,pub stage:String,pub backup:String }
impl Workspace {
    pub fn apply(&self,a:&Apply)->Result<()>{
        let p=self.path(&a.path)?;
        let before=self.inspect(&a.path,None,true)?;
        if before.same(&a.new){return sync_dir(p.parent().unwrap())}
        let backup=self.work.join(&a.backup);
        let stage=self.work.join(&a.stage);
        ensure!(before.same(&a.old)||(!before.exists()&&(backup.exists()||a.old.kind=="dir")),"destination changed");
        if a.new.kind=="file"{verify_file(&stage,&a.new)?;}
        if before.kind=="dir"{ensure!(a.new.kind!="dir","directory conflict");fs::remove_dir(&p)?;}
        if before.kind=="file"{
            ensure!(!backup.exists(),"retired version already exists");
            fs::rename(&p,&backup)?;sync_dir(&self.work)?;
            if let Err(e)=verify_file(&backup,&a.old){let _=fs::hard_link(&backup,&p);return Err(e);}
        }
        if !before.exists()&&backup.exists()&&a.old.kind=="file"{verify_file(&backup,&a.old)?;}
        if a.new.kind=="dir"{fs::create_dir(&p)?;}
        else if a.new.kind=="file"{fs::hard_link(&stage,&p)?;}
        else if a.new.exists(){bail!("unsupported entry");}
        sync_dir(p.parent().unwrap())?;Ok(())
    }
}
pub fn new_id()->String{uuid::Uuid::new_v4().simple().to_string()}
pub fn prefix(name:&str)->u8{blake3::hash(name.as_bytes()).as_bytes()[0]}
pub fn summaries(entries:&Entries)->BTreeMap<u8,String>{
    let mut groups:BTreeMap<u8,blake3::Hasher>=BTreeMap::new();
    for (p,e) in entries{
        let h=groups.entry(prefix(p)).or_default();
        h.update(&(p.len() as u64).to_le_bytes());h.update(p.as_bytes());
        let mut v=e.wire();v.modified=0;
        h.update(&serde_json::to_vec(&v).expect("entry serialization"));
    }
    groups.into_iter().map(|(p,h)|(p,h.finalize().to_hex().to_string())).collect()
}
