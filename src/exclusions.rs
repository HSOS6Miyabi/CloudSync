//! Client-local exclusions. Literal paths and compiled glob rules are evaluated
//! against the same case-folded namespace used by the synchronization index.
use anyhow::{ensure,Context,Result};
use globset::{GlobBuilder,GlobSet,GlobSetBuilder};
use std::{collections::BTreeSet,fs::{self,File,OpenOptions},io::{Read,Write},path::Path,sync::Arc};

const MAX_BYTES:usize=1024*1024;
const MAX_GLOBS:usize=1024;
const DEFAULT_GLOBS:[&str;3]=["*.crdownload","*.tmp","*.temp"];

#[derive(Clone,Debug,serde::Serialize)]
pub struct Rules{
    defaults:bool,
    paths:BTreeSet<String>,
    patterns:BTreeSet<String>,
    #[serde(skip_serializing_if="Option::is_none")]
    allow_scope:Option<(u64,crate::allow_roots::Selection)>,
    #[serde(skip)]
    matcher:Arc<Matcher>,
}
#[derive(Debug)]
struct Matcher{basename:GlobSet,path:GlobSet}
impl Default for Rules{
    fn default()->Self{Self::parse("").expect("built-in exclusion rules")}
}
fn read_text(path:&Path)->Result<String>{
    let file=match File::open(path){
        Ok(f)=>f,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(String::new()),
        Err(e)=>return Err(e).with_context(||format!("open {}",path.display())),
    };
    let mut bytes=Vec::new();
    file.take((MAX_BYTES+1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len()<=MAX_BYTES,"exclusion file exceeds 1 MiB");
    Ok(String::from_utf8(bytes)?)
}
impl Rules{
    pub fn parse(text:&str)->Result<Self>{
        let mut paths=BTreeSet::new();
        let mut patterns=BTreeSet::new();
        let mut defaults=true;
        for line in text.trim_start_matches('\u{feff}').lines(){
            if line.is_empty()||line.starts_with('#'){continue;}
            if line=="@no-defaults"{defaults=false;continue;}
            if let Some(pattern)=line.strip_prefix("glob:"){
                let p=pattern.replace('\\',"/").to_lowercase();
                ensure!(!p.is_empty()&&p.len()<=8192&&!p.starts_with('/')&&!p.contains([':', '\0'])&&
                    p.split('/').all(|c|!c.is_empty()&&c!="."&&c!=".."&&!c.eq_ignore_ascii_case(crate::model::WORK)),
                    "invalid excluded glob: {line}");
                patterns.insert(p);
            }else{
                let p=line.strip_prefix("path:").unwrap_or(line).replace('\\',"/");
                ensure!(crate::model::valid_path(&p),"invalid excluded path: {line}");
                paths.insert(p.to_lowercase());
            }
        }
        ensure!(patterns.len()<=MAX_GLOBS,"too many exclusion globs");
        let mut basename=GlobSetBuilder::new();
        let mut path=GlobSetBuilder::new();
        for p in patterns.iter().map(String::as_str).chain(DEFAULT_GLOBS.iter().copied().filter(|_|defaults)){
            let g=GlobBuilder::new(p).literal_separator(true).backslash_escape(false).build()?;
            if p.contains('/'){path.add(g);}else{basename.add(g);}
        }
        Ok(Self{defaults,paths,patterns,allow_scope:None,matcher:Arc::new(Matcher{basename:basename.build()?,path:path.build()?})})
    }
    pub fn read(state:&Path)->Result<Self>{
        let custom=read_text(&state.join("exclusions.txt"))?;
        let manual=read_text(&state.join("exclusions.manual.txt"))?;
        let integration=if std::env::var_os("CLOUDSYNC_DOCUMENT_INDEXER_CLIENT").as_deref()==Some(std::ffi::OsStr::new("1")){"\nglob:.document-indexer-*"}else{""};
        Self::parse(&format!("{custom}\n{manual}{integration}"))
    }
    /// Only a backend that has verified its configured binding may attach
    /// this previously validated client-local policy. Old unconfigured
    /// clients retain the original serialized Rules shape.
    pub fn with_selection_policy(mut self,policy:&crate::allow_roots::Policy)->Self{
        if policy.revision()!=0{self.allow_scope=Some((policy.revision(),policy.selection().clone()));}
        self
    }
    pub fn is_empty(&self)->bool{!self.defaults&&self.paths.is_empty()&&self.patterns.is_empty()&&self.allow_scope.is_none()}
    fn manual_excludes(&self,p:&str)->bool{
        if !self.defaults&&self.paths.is_empty()&&self.patterns.is_empty(){return false;}
        let p=p.to_lowercase();
        if self.paths.contains(&p)||self.matcher.path.is_match(&p){return true;}
        let mut start=0;
        for (i,_) in p.match_indices('/'){
            if self.paths.contains(&p[..i])||self.matcher.path.is_match(&p[..i])||self.matcher.basename.is_match(&p[start..i]){return true;}
            start=i+1;
        }
        self.matcher.basename.is_match(&p[start..])
    }
    pub fn scope(&self,p:&str)->crate::allow_roots::Scope{
        use crate::allow_roots::Scope;
        if p.split('/').any(|part|part.eq_ignore_ascii_case(crate::model::WORK)){return Scope::Exclude}
        if self.manual_excludes(p){return Scope::Exclude}
        self.allow_scope.as_ref().map_or(Scope::Include,|(_,selection)|selection.classify(p,false).unwrap_or(Scope::Exclude))
    }
    /// Traversal-only ancestors are not transfer or deletion targets.
    pub fn excludes(&self,p:&str)->bool{self.scope(p)!=crate::allow_roots::Scope::Include}
    pub fn may_scan(&self,p:&str,is_directory:bool)->bool{
        match self.scope(p){crate::allow_roots::Scope::Include=>true,crate::allow_roots::Scope::TraverseOnly=>is_directory,crate::allow_roots::Scope::Exclude=>false}
    }
    /// Explicitly selected descendants are known even before they are indexed.
    /// Wildcard descendants are checked against the index during reconciliation.
    pub fn intersects(&self,p:&str)->bool{
        if self.excludes(p){return true;}
        let prefix=format!("{}/",p.to_lowercase());
        if self.paths.range(prefix.clone()..).next().is_some_and(|r|r.starts_with(&prefix)){return true}
        if let Some((_,crate::allow_roots::Selection::Overrides{prefix:policy,..}))=&self.allow_scope{
            if policy.iter().any(|(r,include)|!*include&&r.starts_with(&prefix)){return true}
        }
        false
    }
    pub fn globs(&self)->impl Iterator<Item=&str>{
        self.patterns.iter().map(String::as_str).chain(DEFAULT_GLOBS.iter().copied().filter(|_|self.defaults))
    }
    pub fn literals(&self)->impl Iterator<Item=&str>{self.paths.iter().map(String::as_str)}
}
/// Keep menu selections separate from the editable glob file. Serialize writers
/// and replace the list atomically so the running agent never reads half a rule.
pub fn set_manual(state:&Path,relative:&str,exclude:bool)->Result<()>{
    let name=relative.replace('\\',"/");
    ensure!(crate::model::valid_path(&name),"invalid excluded path");
    let lock=OpenOptions::new().create(true).truncate(false).read(true).write(true).open(state.join("exclusions.lock"))?;
    fs2::FileExt::lock_exclusive(&lock)?;
    let destination=state.join("exclusions.manual.txt");
    let old=read_text(&destination)?;
    let mut paths=BTreeSet::new();
    for line in old.lines(){
        let p=line.strip_prefix("path:").context("invalid manual exclusion record")?;
        ensure!(crate::model::valid_path(p),"invalid manual exclusion record");
        paths.insert(p.to_lowercase());
    }
    if exclude{paths.insert(name.to_lowercase());}else{paths.remove(&name.to_lowercase());}
    let mut tmp=tempfile::NamedTempFile::new_in(state)?;
    for p in paths{writeln!(tmp,"path:{p}")?;}
    ensure!(tmp.as_file().metadata()?.len()<=MAX_BYTES as u64,"manual exclusion list exceeds 1 MiB");
    tmp.as_file().sync_all()?;
    tmp.persist(&destination).map_err(|e|e.error)?;
    crate::model::sync_dir(state)?;
    Ok(())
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
        for invalid in ["../outside","/absolute","C:/file",".cloudsync-work/x","a/*","a//b","glob:../x","glob:/foo","glob:a//b"]{
            assert!(Rules::parse(invalid).is_err(),"{invalid}");
        }
    }
    #[test]
    fn reserved_work_components_are_hard_excluded_even_without_selection(){
        use crate::allow_roots::{Scope,Selection};
        for input in ["","@no-defaults","glob:private"]{
            let plain=Rules::parse(input).unwrap();
            let mut all=plain.clone();
            // The selection value is a test input, not a grant or persisted policy.
            all.allow_scope=Some((1,Selection::All));
            for rules in [&plain,&all]{
                for p in [".cloudsync-work",".CLOUDSYNC-WORK/index","docs/.cloudsync-work/index","docs/.CloudSync-Work/data/object"]{
                    assert_eq!(rules.scope(p),Scope::Exclude,"{p}");
                    assert!(rules.excludes(p),"{p}");
                    assert!(!rules.may_scan(p,true),"{p}");
                    assert!(!rules.may_scan(p,false),"{p}");
                    assert!(rules.intersects(p),"{p}");
                }
                for p in ["docs","docs/.cloudsync-workx","docs/.cloudsync-work-old/file","docs/foo.cloudsync-work/file","docs/work/index"]{
                    assert_eq!(rules.scope(p),Scope::Include,"{p}");
                    assert!(rules.may_scan(p,true),"{p}");
                }
            }
        }
    }
    #[test]
    fn defaults_and_custom_globs(){
        let rules=Rules::parse("# personal rules\nglob:node_modules\nglob:projects/**/cache\npath:literal[1]").unwrap();
        for p in ["file.TMP","downloads/file.crdownload","x/y/a.temp","x/NODE_MODULES/dep/file","projects/x/y/cache/item","literal[1]"]{
            assert!(rules.excludes(p),"{p}");
        }
        for p in ["my.tmp.doc","node_modules2/lib","projects/cache2/item","literal1","docs/readme"]{
            assert!(!rules.excludes(p),"{p}");
        }
        assert!(!Rules::parse("@no-defaults").unwrap().excludes("file.tmp"));
    }
    #[test]
    fn manual_rules_are_persistent_and_separate(){
        let t=tempfile::tempdir().unwrap();
        fs::write(t.path().join("exclusions.txt"),"glob:cache\n").unwrap();
        set_manual(t.path(),"Folder/Keep[1]",true).unwrap();
        assert!(Rules::read(t.path()).unwrap().excludes("folder/keep[1]/a"));
        set_manual(t.path(),"folder/keep[1]",false).unwrap();
        let r=Rules::read(t.path()).unwrap();
        assert!(!r.excludes("folder/keep[1]/a"));
        assert!(r.excludes("x/cache/a"));
    }
}
