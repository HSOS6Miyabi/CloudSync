//! Client-local synchronization exclusions. Paths use the same case folding as the index.
use anyhow::{ensure,Context,Result};
use std::{collections::BTreeSet,fs::File,io::Read,path::Path};

const MAX_BYTES:usize=1024*1024;

#[derive(Clone,Debug,Default,PartialEq,Eq,serde::Serialize)]
pub struct Rules(BTreeSet<String>);

impl Rules {
    pub fn parse(text:&str)->Result<Self>{
        let mut paths=BTreeSet::new();
        for line in text.trim_start_matches('\u{feff}').lines(){
            if line.is_empty(){continue;}
            let p=line.replace('\\',"/");
            ensure!(crate::model::valid_path(&p),"invalid excluded path: {line}");
            paths.insert(p.to_lowercase());
        }
        Ok(Self(paths))
    }
    pub fn read(state:&Path)->Result<Self>{
        let file=match File::open(state.join("exclusions.txt")){
            Ok(f)=>f,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(Self::default()),
            Err(e)=>return Err(e).context("open exclusions.txt"),
        };
        let mut bytes=Vec::new();
        file.take((MAX_BYTES+1) as u64).read_to_end(&mut bytes)?;
        ensure!(bytes.len()<=MAX_BYTES,"exclusions.txt exceeds 1 MiB");
        Self::parse(std::str::from_utf8(&bytes)?)
    }
    pub fn is_empty(&self)->bool{self.0.is_empty()}
    pub fn excludes(&self,p:&str)->bool{
        if self.is_empty(){return false;}
        let p=p.to_lowercase();
        self.0.contains(&p)||p.match_indices('/').any(|(i,_)|self.0.contains(&p[..i]))
    }
    pub fn intersects(&self,p:&str)->bool{
        if self.excludes(p){return true;}
        let prefix=format!("{}/",p.to_lowercase());
        self.0.range(prefix.clone()..).next().is_some_and(|r|r.starts_with(&prefix))
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_and_subtree_paths(){
        let rules=Rules::parse("Data\\Private\r\nother.txt\n").unwrap();
        assert!(rules.excludes("data/private"));
        assert!(rules.excludes("DATA/PRIVATE/child.txt"));
        assert!(!rules.excludes("data/private2"));
        assert!(!rules.excludes("data"));
        assert!(rules.intersects("data"));
        assert!(!rules.intersects("database"));
        for invalid in ["../outside","/absolute","C:/file",".cloudsync-work/x","a/*","a//b"]{
            assert!(Rules::parse(invalid).is_err(),"{invalid}");
        }
    }
}
