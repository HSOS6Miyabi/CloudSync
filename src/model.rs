use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::{self, File}, io::{Read, Seek, SeekFrom, Write}, path::{Path, PathBuf}, time::UNIX_EPOCH};
use walkdir::WalkDir;

pub const WORK: &str = ".cloudsync-work";
pub const MAX_CHUNK: usize = 1024 * 1024;
pub type Entries = BTreeMap<String, Entry>;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub kind: String,
    pub hash: String,
    pub size: u64,
    pub revision: u64,
    #[serde(default)]
    pub modified: u64,
    #[serde(default)]
    pub object_id: String,
    #[serde(default, skip_serializing_if="String::is_empty")]
    pub file_key: String,
}

impl Entry {
    pub fn directory() -> Self { Self {kind: "dir".into(), ..Self::default()} }
    pub fn same(&self, b: &Self) -> bool { self.kind == b.kind && self.hash == b.hash && self.size == b.size }
    pub fn exists(&self) -> bool { !self.kind.is_empty() }
    pub fn wire(&self) -> Self { let mut x=self.clone(); x.file_key.clear(); x }
    pub fn valid(&self) -> bool {
        match self.kind.as_str() {
            "" | "dir" => self.size==0 && self.hash.is_empty(),
            "file" => valid_hash(&self.hash),
            _ => false
        }
    }
}
pub fn digest(bytes: &[u8]) -> String { blake3::hash(bytes).to_hex().to_string() }
pub fn valid_hash(s: &str) -> bool { s.len()==64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) }
pub fn valid_path(s: &str) -> bool {
    !s.is_empty() && s.len()<=8192 && !s.contains(['\\', ':', '\0']) &&
    s.split('/').all(|p| {
        let stem=p.split('.').next().unwrap_or("").to_ascii_uppercase();
        !p.is_empty() && p!="." && p!=".." && !p.eq_ignore_ascii_case(WORK)
        && !p.ends_with([' ','.']) && !p.chars().any(|c| c.is_control() || "<>\"|?*".contains(c))
        && !matches!(stem.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$")
        && !(stem.len()==4 && (stem.starts_with("COM")||stem.starts_with("LPT")) && matches!(stem.as_bytes()[3],b'1'..=b'9'))
    })
}
#[derive(Clone)]
pub struct Workspace { pub root: PathBuf, pub state: PathBuf, pub work: PathBuf, identity: String, work_identity: String, _locks: std::sync::Arc<(File,File)> }
impl Workspace {
    pub fn open(root: &Path, state: &Path) -> Result<Self> {
        let root=root.canonicalize().context("open workspace")?;
        ensure!(root.is_dir(),"workspace must be a directory");
        fs::create_dir_all(state)?;
        let state=state.canonicalize()?;
        ensure!(!state.starts_with(&root),"state must be outside workspace");
        let work=root.join(WORK);
        if !work.exists(){fs::create_dir(&work)?;}
        let m=fs::symlink_metadata(&work)?;
        ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid work directory");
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
        let locks=std::sync::Arc::new((lock(&work.join("instance.lock"))?,lock(&state.join("instance.lock"))?));
        Ok(Self{root,state,work,identity,work_identity,_locks:locks})
    }
    pub fn verify(&self)->Result<()> {
        let m=fs::metadata(&self.root)?;
        ensure!(m.is_dir() && file_key(&self.root,&m)==self.identity,"workspace unavailable or replaced");
        let work=fs::symlink_metadata(&self.work)?;
        ensure!(work.is_dir()&&!work.file_type().is_symlink()&&file_key(&self.work,&work)==self.work_identity,"workspace staging directory replaced");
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
        if let Some(mut e)=crate::cloud::placeholder(&p)?{e.file_key=key;return Ok((e,None));}
        let modified=mtime(&m);
        if !force {if let Some(e)=old {if e.kind=="file"&&e.modified==modified&&e.size==m.len()&&e.file_key==key{return Ok((e.clone(),None));}}}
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
fn file_key(_: &Path,m:&fs::Metadata)->String{use std::os::unix::fs::MetadataExt;format!("{}:{}",m.dev(),m.ino())}
#[cfg(windows)]
fn file_key(p:&Path,_:&fs::Metadata)->String{crate::cloud::file_id(p).unwrap_or_default()}
#[cfg(not(any(unix,windows)))]
fn file_key(_: &Path,_:&fs::Metadata)->String{String::new()}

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
pub fn manifest(mut r:impl Read)->Result<Manifest>{
    use std::io::BufRead;
    let mut reader=std::io::BufReader::with_capacity(MAX_CHUNK,&mut r);
    let mut h=blake3::Hasher::new();
    let mut out=Manifest::default();
    let mut b=Vec::with_capacity(MAX_CHUNK);
    let mut roll=0u64;
    loop{
        let buf=reader.fill_buf()?;
        if buf.is_empty(){break;}
        let mut used=0;
        for &v in buf{
            used+=1;b.push(v);roll=roll.wrapping_shl(1).wrapping_add(GEAR[v as usize]);
            let n=b.len();
            if n==MAX_CHUNK||(n>=65536 && roll & if n<262144{(1<<19)-1}else{(1<<17)-1} ==0){
                h.update(&b);out.chunks.push(Chunk{offset:out.size,len:n as u32,hash:digest(&b)});out.size+=n as u64;b.clear();roll=0;break;
            }
        }
        reader.consume(used);
    }
    if !b.is_empty(){h.update(&b);out.chunks.push(Chunk{offset:out.size,len:b.len() as u32,hash:digest(&b)});out.size+=b.len() as u64;}
    out.hash=h.finalize().to_hex().to_string();Ok(out)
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
