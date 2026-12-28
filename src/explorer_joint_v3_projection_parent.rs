//! Hold registered CF root and ordinary ancestor names. Live registration
//! qualification belongs to the owner; a CF root is not an ordinary child.
use super::*;
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle,
    FILE_LIST_DIRECTORY,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,
    FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,GetFinalPathNameByHandleW};
const MAX_PARENTS:usize=64;
pub(super) struct ParentFence {
    root:PathBuf,parent:PathBuf,volume:u64,file_id:u64,root_handle:File,
    ancestors:Vec<(PathBuf,File,String)>,missing:Vec<PathBuf>,
}
fn root_check(f:&File,path:&Path,volume:u64,file_id:u64)->Result<()>{
    let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut info)}!=0
        &&info.dwFileAttributes&0x10!=0&&u64::from(info.dwVolumeSerialNumber)==volume
        &&((u64::from(info.nFileIndexHigh)<<32)|u64::from(info.nFileIndexLow))==file_id,
        "projection held CF root identity changed");
    security::locked_path_matches(f,path)?;
    ensure!(path.canonicalize()?==path,"projection canonical CF root changed");Ok(())
}
fn ordinary_lease(path:&Path)->Result<(PathBuf,File,String)>{
    let meta=security::ordinary(path,true)?;
    ensure!(meta.file_attributes()&RESIDENT_FORBIDDEN_ATTRS==0,"projection parent nonresident");
    let id=security::identity(path,true)?;let h=crate::model::ordinary_directory_lease(path)?;
    ensure!(crate::model::ordinary_handle_identity(&h,true)?==id&&security::identity(path,true)?==id,"projection parent identity changed");
    Ok((path.to_owned(),h,id))
}
impl ParentFence{
    pub(super) fn plan(owner:&JointV3RootOwner,parent:&Path)->Result<Self>{
        owner.verify_live_owner()?;
        let rel=parent.strip_prefix(&owner.sync_root).context("projection parent outside registered root")?;
        let mut ancestors=Vec::new();
        let root_parent=owner.sync_root.parent().context("projection CF root parent")?;
        let mut paths=root_parent.ancestors().filter(|p|!p.as_os_str().is_empty()).collect::<Vec<_>>();paths.reverse();
        for p in paths{ancestors.push(ordinary_lease(p)?);}
        let root_handle=fs::OpenOptions::new().access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&owner.sync_root)?;
        root_check(&root_handle,&owner.sync_root,owner.root_volume,owner.root_file)?;
        let mut current=owner.sync_root.clone();let mut missing=Vec::new();
        for component in rel.components(){
            let std::path::Component::Normal(name)=component else{bail!("projection parent component refused")};
            current.push(name);
            if missing.is_empty(){
                match fs::symlink_metadata(&current){
                    Ok(_)=>ancestors.push(ordinary_lease(&current)?),
                    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>missing.push(current.clone()),
                    Err(e)=>return Err(e.into()),
                }
            }else{missing.push(current.clone());}
            ensure!(ancestors.len()+missing.len()<=MAX_PARENTS,"projection parent depth exceeds bound");
        }
        let out=Self{root:owner.sync_root.clone(),parent:parent.to_owned(),volume:owner.root_volume,file_id:owner.root_file,root_handle,ancestors,missing};
        out.verify()?;owner.verify_live_owner()?;Ok(out)
    }
    pub(super) fn existing(owner:&JointV3RootOwner,parent:&Path)->Result<Self>{
        let out=Self::plan(owner,parent)?;
        ensure!(out.missing.is_empty(),"projection parent missing; durable creation intent required");Ok(out)
    }
    pub(super) fn verify(&self)->Result<()>{
        for(p,h,id) in &self.ancestors{
            ensure!(crate::model::ordinary_handle_identity(h,true)?==*id&&security::identity(p,true)?==*id
                &&security::ordinary(p,true)?.file_attributes()&RESIDENT_FORBIDDEN_ATTRS==0,"projection ancestor lease drift");
        }
        root_check(&self.root_handle,&self.root,self.volume,self.file_id)
    }
    // Only for a held no-delete leaf under THIS qualified parent chain.
    // Do not use ordinary(parent) on the legitimate CF root reparse point.
    pub(super) fn verify_item_handle(&self,target:&Path,held:&File,item_id:&str)->Result<()>{
        self.verify()?;
        ensure!(self.missing.is_empty()&&target.parent()==Some(self.parent.as_path())
            &&target.starts_with(&self.root)&&target!=self.root,
            "projection held leaf parent changed");
        let m=held.metadata()?;
        ensure!(m.is_file()&&m.file_attributes()&RESIDENT_FORBIDDEN_ATTRS==0
            &&security::locked_id(held)?==item_id,"projection held leaf identity/residency changed");
        let expected:Vec<u16>=target.as_os_str().encode_wide().collect();
        let mut actual=vec![0u16;32768];
        let n=unsafe{GetFinalPathNameByHandleW(held.as_raw_handle() as _,actual.as_mut_ptr(),actual.len() as u32,0)} as usize;
        let fold=|c:u16|if (65..=90).contains(&c){c+32}else{c};
        ensure!(n>0&&n<actual.len()&&n==expected.len()&&actual[..n].iter().copied().map(fold).eq(expected.into_iter().map(fold)),
            "projection held leaf final path changed");
        self.verify()
    }
    pub(super) fn missing_relative(&self)->Result<Vec<String>>{
        self.missing.iter().map(|p|Ok(p.strip_prefix(&self.root)?.to_str().context("nonunicode projection parent")?.replace('\\',"/"))).collect()
    }
    pub(super) fn create_missing(&mut self,db:&Connection,pending:&projection_intent::Pending,
        fence:&dyn Fn()->Result<()>)->Result<()>{
        let expected=self.missing_relative()?;pending.authorize_missing_parents(db,&expected)?;
        for path in std::mem::take(&mut self.missing){
            self.verify()?;fence()?;
            ensure!(fs::symlink_metadata(&path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"late projection parent occupant");
            fs::create_dir(&path)?;
            self.ancestors.push(ordinary_lease(&path)?);
            self.verify()?;fence()?;
        }
        Ok(())
    }
}
