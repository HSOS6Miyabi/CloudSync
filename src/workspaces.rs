//! Per-user desktop workspace registry, used for Shell commands and safe removal.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{fs::{self,File,OpenOptions},io::Write,path::{Path,PathBuf}};

#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Registration{
    pub profile:String,pub root:PathBuf,pub state:PathBuf,pub mode:String,pub cloud:bool,
    root_id:String,state_id:String,
}
#[derive(Debug,Serialize)]
pub struct Selection{pub workspace:Registration,pub relative:String,pub excluded:bool,pub repository_path:String}
pub struct Registry{directory:PathBuf}
impl Registration{
    /// Stable directory identity used by the desktop binary IPC contract.
    pub fn root_id(&self)->&str{&self.root_id}
    pub fn state_id(&self)->&str{&self.state_id}
}
fn valid_profile(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||c==b'-')}
fn identity(p:&Path)->Result<String>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink(),"workspace directory is invalid");
    let id=crate::model::file_key(p,&m);
    ensure!(!id.is_empty(),"cannot identify workspace directory");Ok(id)
}
fn overlap(a:&Path,b:&Path)->bool{
    // canonical paths normally preserve on-disk casing. Windows also compares
    // case-insensitively to catch roots entered with alternate casing.
    #[cfg(windows)]
    {
        let a=a.to_string_lossy().to_lowercase();let b=b.to_string_lossy().to_lowercase();
        let a=Path::new(&a);let b=Path::new(&b);a.starts_with(b)||b.starts_with(a)
    }
    #[cfg(not(windows))]
    {a.starts_with(b)||b.starts_with(a)}
}
impl Registry{
    pub fn user()->Result<Self>{
        let directory=std::env::var_os("LOCALAPPDATA").context("desktop workspace directory unavailable")?;
        Ok(Self{directory:PathBuf::from(directory).join("CloudSync").join("Workspaces")})
    }
    fn lock(&self)->Result<File>{
        fs::create_dir_all(&self.directory)?;
        ensure!(!fs::symlink_metadata(&self.directory)?.file_type().is_symlink(),"invalid registry directory");
        let p=self.directory.join("registry.lock");
        if let Ok(m)=fs::symlink_metadata(&p){ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid registry lock");}
        let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(p)?;
        fs2::FileExt::lock_exclusive(&f)?;Ok(f)
    }
    fn list_unlocked(&self)->Result<Vec<Registration>>{
        let mut out=Vec::new();
        for p in fs::read_dir(&self.directory)?{
            let p=p?;let path=p.path();
            if path.extension().and_then(|v|v.to_str())!=Some("json"){continue}
            let m=p.metadata()?;ensure!(p.file_type()?.is_file()&&m.len()<=65536,"invalid workspace record");
            let v:Registration=serde_json::from_reader(File::open(&path)?)?;
            ensure!(valid_profile(&v.profile)&&path.file_stem().and_then(|s|s.to_str())==Some(&v.profile),"invalid profile record");
        ensure!(matches!(v.mode.as_str(),"native"|"direct"|"restic"|"wps"),"invalid profile mode");
            out.push(v);
        }
        Ok(out)
    }
    pub fn list(&self)->Result<Vec<Registration>>{let _lock=self.lock()?;self.list_unlocked()}
    pub fn register(&self,profile:&str,root:&Path,state:&Path,mode:&str,cloud:bool)->Result<()>{
        ensure!(valid_profile(profile)&&matches!(mode,"native"|"direct"|"restic"|"wps"),"invalid desktop profile");
        let _lock=self.lock()?;
        let root=root.canonicalize()?;
        let (state,internal)=crate::model::prepare_state_directory(&root,state,true)?;
        ensure!(internal||!overlap(&root,&state),"workspace and index must be disjoint except reserved .cloudsync-work/index");
        let root_id=identity(&root)?;let state_id=identity(&state)?;
        for old in self.list_unlocked()?{
            if old.profile==profile{
                if old.cloud{ensure!(old.root_id==root_id&&old.state_id==state_id&&old.mode==mode&&cloud,"detach existing online-only workspace first");}
                continue
            }
            for a in [&root,&state]{for b in [&old.root,&old.state]{ensure!(!overlap(a,b),"workspace or index overlaps desktop profile {}",old.profile);}}
        }
        let record=Registration{profile:profile.into(),root,state,mode:mode.into(),cloud,root_id,state_id};
        self.save(&record)
    }
    fn save(&self,r:&Registration)->Result<()>{
        let mut tmp=tempfile::NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(&mut tmp,r)?;tmp.write_all(b"\n")?;tmp.as_file().sync_all()?;
        tmp.persist(self.directory.join(format!("{}.json",r.profile))).map_err(|e|e.error)?;
        crate::model::sync_dir(&self.directory)
    }
    pub fn detached(&self,profile:&str)->Result<()>{
        let _lock=self.lock()?;
        if let Some(mut r)=self.list_unlocked()?.into_iter().find(|r|r.profile==profile){r.cloud=false;self.save(&r)?;}
        Ok(())
    }
    pub fn select(&self,path:&Path)->Result<Selection>{
        let path=path.canonicalize()?;
        let _lock=self.lock()?;
        for r in self.list_unlocked()?{
            let Ok(rel)=path.strip_prefix(&r.root)else{continue};
            if rel.as_os_str().is_empty(){continue}
            ensure!(identity(&r.root)?==r.root_id&&identity(&r.state)?==r.state_id,"workspace or index replaced");
            let relative=rel.to_str().context("unsupported workspace path")?.replace('\\',"/");
            ensure!(crate::model::valid_path(&relative),"invalid workspace selection");
            let excluded=crate::exclusions::Rules::read(&r.state)?.excludes(&relative);
            let mut prefix="workspace".to_owned();
            if r.mode=="restic"{
                use rusqlite::OptionalExtension;
                let db=rusqlite::Connection::open_with_flags(r.state.join("restic-workspace.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                db.busy_timeout(std::time::Duration::from_secs(3))?;
                let head:Option<String>=db.query_row("SELECT value FROM meta WHERE key='restic_head'",[],|r|r.get(0)).optional()?;
                if let Some(head)=head{let head:serde_json::Value=serde_json::from_str(&head)?;prefix=head.get("root").and_then(|v|v.as_str()).context("invalid repository head")?.to_owned();}
            }
            let repository_path=if prefix.is_empty(){relative.clone()}else{format!("{prefix}/{relative}")};
            return Ok(Selection{workspace:r,relative,excluded,repository_path})
        }
        anyhow::bail!("Select a file or directory inside a configured CloudSync workspace")
    }
    pub fn exclude(&self,path:&Path,exclude:bool)->Result<Selection>{
        let selection=self.select(path)?;
        crate::exclusions::set_manual(&selection.workspace.state,&selection.relative,exclude)?;
        let signal=selection.workspace.state.join("sync.request");
        let mut tmp=tempfile::NamedTempFile::new_in(&selection.workspace.state)?;
        tmp.write_all(b"1\n")?;tmp.as_file().sync_all()?;tmp.persist(signal).map_err(|e|e.error)?;
        let mut selection=selection;
        selection.excluded=crate::exclusions::Rules::read(&selection.workspace.state)?.excludes(&selection.relative);
        Ok(selection)
    }
    #[cfg(windows)]
    pub fn prepare_uninstall(&self)->Result<()>{
        let _lock=self.lock()?;
        for mut r in self.list_unlocked()?{
            if !r.cloud{continue}
            ensure!(identity(&r.root)?==r.root_id,"workspace unavailable: {}",r.root.display());
            if crate::cloud::owned_root(&r.root)?{
                // A Restic root must be disconnected using its repository
                // credentials, so its durable snapshot reference can be removed.
                ensure!(r.mode!="restic","keep repository files locally and disconnect profile {} before uninstalling",r.profile);
                crate::cloud::detach(&r.root,None,None)?;
            }
            r.cloud=false;self.save(&r)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_internal_index_is_only_overlap_exception(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("one");let other=t.path().join("two");
        fs::create_dir(&root).unwrap();fs::create_dir(&other).unwrap();
        let state=root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        reg.register("one",&root,&state,"wps",false).unwrap();
        assert!(reg.register("one",&root,&root.join("bad-index"),"wps",false).is_err());
        assert!(!root.join("bad-index").exists());
        assert!(reg.register("two",&other,&state,"direct",false).is_err());
        fs::write(state.join("wps-sync.db"),b"test-only").unwrap();
        assert!(reg.select(&state.join("wps-sync.db")).is_err());
        assert_eq!(reg.list().unwrap().len(),1);
    }
    #[test]
    fn isolated_profiles_and_manual_rules(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry")};
        let a=t.path().join("one");let b=t.path().join("two");
        let x=t.path().join("ix");let y=t.path().join("iy");
        fs::create_dir(&a).unwrap();fs::create_dir(&b).unwrap();
        reg.register("one",&a,&x,"native",false).unwrap();
        reg.register("two",&b,&y,"direct",false).unwrap();
        assert!(reg.register("three",&a,&y,"restic",true).is_err());
        fs::write(a.join("a.txt"),"one").unwrap();fs::write(b.join("a.txt"),"two").unwrap();
        assert!(reg.exclude(&a.join("a.txt"),true).unwrap().excluded);
        assert!(!reg.select(&b.join("a.txt")).unwrap().excluded);
        assert!(!reg.exclude(&a.join("a.txt"),false).unwrap().excluded);
        assert_eq!(reg.list().unwrap().len(),2);
        assert!(reg.select(t.path()).is_err());
    }
}
