use crate::model::{valid_path,Entries,Entry};
use anyhow::{ensure,Result};
use std::collections::{BTreeMap,BTreeSet};

pub fn validate_paths(source:&str,destination:&str)->Result<()>{
    ensure!(valid_path(source)&&valid_path(destination),"invalid move path");
    let a=source.to_lowercase();let b=destination.to_lowercase();
    ensure!(!under(&a,&b)&&!under(&b,&a),"overlapping move paths");
    Ok(())
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Side{Local,Remote}
#[derive(Clone,Debug)]
pub struct DirectoryDecision{pub side:Side,pub preserve:bool}

pub fn under(path:&str,root:&str)->bool{
    path==root||path.strip_prefix(root).is_some_and(|rest|rest.starts_with('/'))
}
pub fn subtree<'a>(entries:&'a Entries,root:&'a str)->impl Iterator<Item=(&'a String,&'a Entry)>+'a{
    let exact=entries.get_key_value(root).into_iter();
    let prefix=format!("{root}/");
    exact.chain(entries.range(prefix.clone()..).take_while(move|(p,_)|p.starts_with(&prefix)))
}
fn same_tree(a:&Entries,b:&Entries,root:&str)->bool{
    let mut x=subtree(a,root);let mut y=subtree(b,root);
    loop{match(x.next(),y.next()){
        (None,None)=>return true,
        (Some((p,e)),Some((q,f))) if p==q&&e.same(f)=>{},
        _=>return false,
    }}
}
pub fn decision<'a>(plan:&'a BTreeMap<String,DirectoryDecision>,p:&str)->Option<&'a DirectoryDecision>{
    plan.get(p).or_else(||p.match_indices('/').find_map(|(i,_)|plan.get(&p[..i])))
}
// A change of node type affects an entire subtree. Decide which version
// wins before scheduling the individual filesystem mutations.
pub fn plan(base:&Entries,local:&Entries,remote:&Entries)->BTreeMap<String,DirectoryDecision>{
    let keys:BTreeSet<_>=local.iter().filter(|(p,e)|e.kind=="dir"&&remote.get(*p).is_none_or(|v|v.kind!="dir")).map(|(p,_)|p)
        .chain(remote.iter().filter(|(p,e)|e.kind=="dir"&&local.get(*p).is_none_or(|v|v.kind!="dir")).map(|(p,_)|p)).collect();
    let mut out=BTreeMap::new();
    for p in keys{
        if decision(&out,p).is_some(){continue;}
        let l=local.get(p).map_or("",|e|e.kind.as_str());
        let r=remote.get(p).map_or("",|e|e.kind.as_str());
        if l==r||(l!="dir"&&r!="dir"){continue;}
        let l_changed=!same_tree(base,local,p);let r_changed=!same_tree(base,remote,p);
        let side=if l_changed&&!r_changed{Side::Local}else{Side::Remote};
        out.insert(p.clone(),DirectoryDecision{side,preserve:l_changed&&r_changed});
    }
    out
}
pub fn rank(p:&str,b:&Entry,l:&Entry,r:&Entry,plan:&BTreeMap<String,DirectoryDecision>)->(i32,i32){
    let depth=p.matches('/').count() as i32;
    if let Some(d)=decision(plan,p){
        let target=if d.side==Side::Local{l}else{r};
        let before=if d.side==Side::Local{r}else{l};
        if target.kind=="dir"&&before.kind!="dir"{return(0,depth);}
        if !target.exists()||before.kind=="dir"&&target.kind!="dir"{return(2,-depth);}
        return(1,depth);
    }
    if !b.exists()&&(l.kind=="dir"||r.kind=="dir"){(0,depth)}
    else if b.exists()&&(!l.exists()||!r.exists()){(2,-depth)}
    else{(1,depth)}
}
#[cfg(test)]
mod tests{
    use super::*;
    fn f(s:&str)->Entry{crate::model::manifest(s.as_bytes()).unwrap().entry()}
    #[test]
    fn deletion_and_child_changes_are_a_subtree_conflict(){
        let b=Entries::from([("folder".into(),Entry::directory()),("folder/a".into(),f("a"))]);
        let mut l=b.clone();l.insert("folder/a".into(),f("local"));
        let r=Entries::new();let p=plan(&b,&l,&r);
        assert_eq!(p["folder"].side,Side::Remote);assert!(p["folder"].preserve);
        assert_eq!(decision(&p,"folder/a").unwrap().side,Side::Remote);
        assert!(decision(&p,"folder2/a").is_none());
        assert_eq!(plan(&b,&r,&b)["folder"].side,Side::Local);
        assert_eq!(plan(&b,&r,&l)["folder"].side,Side::Remote);
    }
}
