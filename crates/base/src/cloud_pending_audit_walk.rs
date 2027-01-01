//! Shared bounded pending-Shell observation. The walk never hashes or recalls
//! payloads. A missing/unreadable/truncated census must not settle directories.
use std::{collections::BTreeSet,fs,path::{Path,PathBuf}};
use crate::model::{valid_path,has_reserved_dot_segment,WORK};

#[doc(hidden)] pub struct Item { pub rel:String, pub path:PathBuf,pub metadata:fs::Metadata,pub excluded:bool }
#[doc(hidden)] pub struct Walk { pub items:Vec<Item>,pub complete:bool }
impl Walk {
    #[doc(hidden)] pub fn directory_settle_allowed(&self,rel:&str,blocked:&BTreeSet<String>)->bool{
        self.complete&&!blocked.contains(rel)
    }
}
pub fn block_ancestors(rel:&str,blocked:&mut BTreeSet<String>){
    let mut cur=rel;while let Some((parent,_))=cur.rsplit_once('/'){
        if !blocked.insert(parent.to_owned()){break;}cur=parent;
    }
}
pub fn collect(root:&Path,budget:usize,excluded:impl Fn(&str)->bool,admit_dir:impl Fn(&Path,&fs::Metadata)->bool)->Walk{
    collect_with(root,budget,excluded,admit_dir,|_|{})
}
fn collect_with(root:&Path,budget:usize,excluded:impl Fn(&str)->bool,admit_dir:impl Fn(&Path,&fs::Metadata)->bool,before_read:impl Fn(&Path))->Walk{
    let mut walk=Walk{items:Vec::new(),complete:true};let mut visited=0usize;
    let mut stack=vec![root.to_path_buf()];
    'dirs: while let Some(dir)=stack.pop(){
        if !fs::symlink_metadata(&dir).is_ok_and(|m|m.is_dir()&&!m.file_type().is_symlink()&&admit_dir(&dir,&m)){walk.complete=false;continue;}
        before_read(&dir);
        let entries=match fs::read_dir(&dir){Ok(e)=>e,Err(_)=>{walk.complete=false;continue}};
        for entry in entries{
            if visited>=budget{walk.complete=false;break 'dirs;}
            visited+=1;
            let entry=match entry{Ok(e)=>e,Err(_)=>{walk.complete=false;continue}};
            if entry.file_name().to_string_lossy().eq_ignore_ascii_case(WORK){continue;}
            let path=entry.path();let Some(raw)=path.strip_prefix(root).ok().and_then(Path::to_str)else{walk.complete=false;continue};
            let rel=raw.replace('\\',"/");
            if has_reserved_dot_segment(&rel){continue;}
            if !valid_path(&rel){walk.complete=false;continue;}
            let metadata=match fs::symlink_metadata(&path){Ok(m)=>m,Err(_)=>{walk.complete=false;continue}};
            if metadata.file_type().is_symlink(){continue;}
            let excluded=excluded(&rel);
            if metadata.is_dir()&&!excluded{
                if !admit_dir(&path,&metadata){walk.complete=false;continue;}
                stack.push(path.clone());
            }
            walk.items.push(Item{rel,path,metadata,excluded});
        }
    }
    walk
}
#[cfg(test)] mod tests{
    use super::*;
    #[test] fn real_walk_partial_budget_never_settles_any_directory()->anyhow::Result<()>{
        let d=tempfile::tempdir()?;fs::create_dir(d.path().join("a"))?;fs::create_dir(d.path().join("b"))?;fs::write(d.path().join("a/leaf"),b"x")?;
        let complete=collect(d.path(),3,|_|false,|_,_|true);assert!(complete.complete);assert!(complete.directory_settle_allowed("a",&BTreeSet::new()));
        let partial=collect(d.path(),2,|_|false,|_,_|true);assert!(!partial.complete);assert!(!partial.directory_settle_allowed("b",&BTreeSet::new()));Ok(())
    }
    #[test] fn real_read_dir_disappearance_is_incomplete()->anyhow::Result<()>{
        let d=tempfile::tempdir()?;let gone=d.path().join("gone");fs::create_dir(&gone)?;fs::create_dir(d.path().join("healthy"))?;
        let walk=collect_with(d.path(),16,|_|false,|_,_|true,|p|if p==gone{fs::remove_dir(p).unwrap()});
        assert!(!walk.complete);assert!(!walk.directory_settle_allowed("healthy",&BTreeSet::new()));
        assert!(collect(&gone,16,|_|false,|_,_|true).items.is_empty());assert!(!collect(&gone,16,|_|false,|_,_|true).complete);Ok(())
    }
    #[test] fn excluded_subtree_and_unknown_block_are_not_current()->anyhow::Result<()>{
        let d=tempfile::tempdir()?;fs::create_dir(d.path().join("skip"))?;fs::write(d.path().join("skip/leaf"),b"x")?;
        let walk=collect(d.path(),16,|p|p=="skip",|_,_|true);assert!(walk.complete);assert_eq!(walk.items.len(),1);assert!(walk.items[0].excluded);
        let mut blocked=BTreeSet::new();block_ancestors("a/b/leaf",&mut blocked);assert!(!walk.directory_settle_allowed("a/b",&blocked));assert!(walk.directory_settle_allowed("other",&blocked));Ok(())
    }
}
