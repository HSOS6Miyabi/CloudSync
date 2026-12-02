//! Compare immutable tree IDs before visiting changed repository namespaces.
use super::*;
use rc::{repofile::Tree,TreeId};
use std::collections::{BTreeMap,BTreeSet};

impl Session{
    pub fn entry_version(&self,snapshot:&str,path:&str)->Result<Option<FileVersion>>{
        let snapshot=self.repo.get_snapshot_from_str(snapshot,|_|true)?;
        self.node(&snapshot,path)?.map(|node|version(&snapshot,path,&node)).transpose()
    }
    pub fn changed_paths(&self,before:&str,after:&str,root:&str)->Result<Option<Vec<String>>>{
        let first=self.repo.get_snapshot_from_str(before,|_|true)?;
        let second=self.repo.get_snapshot_from_str(after,|_|true)?;
        let first=self.node(&first,root)?.context("previous repository root is missing")?;
        let second=self.node(&second,root)?.context("repository root is missing")?;
        ensure!(first.is_dir()&&second.is_dir(),"repository root is not a directory");
        let mut output=Vec::new();
        let mut stack=vec![(String::new(),first.subtree,second.subtree)];
        while let Some((prefix,left,right))=stack.pop(){
            if left==right{continue}
            let load=|id:Option<TreeId>|->Result<BTreeMap<String,Node>>{
                let tree=if let Some(id)=id{self.repo.get_tree(&id)?}else{Tree{nodes:Vec::new()}};
                let mut result=BTreeMap::new();
                for node in tree.nodes{
                    let name=node.name().to_str().context("non-Unicode repository name")?.to_owned();
                    ensure!(result.insert(name,node).is_none(),"duplicate repository tree name");
                }
                Ok(result)
            };
            let mut left=load(left)?;let mut right=load(right)?;
            let names:BTreeSet<_>=left.keys().chain(right.keys()).cloned().collect();
            for name in names{
                let a=left.remove(&name);let b=right.remove(&name);
                if a==b{continue}
                let path=if prefix.is_empty(){name}else{format!("{prefix}/{name}")};
                ensure!(model::valid_path(&path),"unsupported changed repository path");
                if a.as_ref().is_some_and(Node::is_dir)&&b.as_ref().is_some_and(Node::is_dir){
                    let a=a.unwrap();let b=b.unwrap();
                    if a.subtree!=b.subtree{stack.push((path,a.subtree,b.subtree));}
                }else{output.push(path);}
                if output.len()>8192||stack.len()>8192{return Ok(None)}
            }
        }
        output.sort();Ok(Some(output))
    }
}
