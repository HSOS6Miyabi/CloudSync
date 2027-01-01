//! Client-local exclusions. Literal paths and compiled glob rules are evaluated
//! against the same case-folded namespace used by the synchronization index.
use anyhow::{ensure,Context,Result};
use globset::{GlobBuilder,GlobSet,GlobSetBuilder};
use std::{collections::BTreeSet,fs::{File,OpenOptions},io::{Read,Write},path::Path,sync::Arc};
#[cfg(test)] use std::fs;

#[path="shell_observations.rs"]
#[doc(hidden)] pub mod observed;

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
    // Both lists are joined before parsing, so a BOM would hide the first rule
    // of the second one.
    if bytes.starts_with(b"\xEF\xBB\xBF"){bytes.drain(..3);}
    Ok(String::from_utf8(bytes)?)
}
impl Rules{
    pub fn parse(text:&str)->Result<Self>{
        Self::parse_inner(text,false)
    }
    /// Lenient parser for on-disk exclusion files: skips malformed glob/path
    /// lines, caps glob count, and skips invalid glob regexes while emitting
    /// `AUTO REPAIR` telemetry and keeping `@no-defaults` and all valid rules.
    pub fn parse_lenient(text:&str)->Result<Self>{
        Self::parse_inner(text,true)
    }
    fn parse_inner(text:&str,lenient:bool)->Result<Self>{
        let mut paths=BTreeSet::new();
        let mut patterns=BTreeSet::new();
        let mut defaults=true;
        for line in text.trim_start_matches('\u{feff}').lines(){
            let line=line.trim_end_matches('\r');
            if line.is_empty()||(lenient&&line.trim().is_empty())||line.starts_with('#'){continue;}
            if line=="@no-defaults"{defaults=false;continue;}
            if let Some(pattern)=line.strip_prefix("glob:"){
                let p=pattern.replace('\\',"/").to_lowercase();
                let valid=!p.is_empty()&&p.len()<=8192&&!p.starts_with('/')&&!p.contains([':', '\0'])&&
                    p.split('/').all(|c|!c.is_empty()&&c!="."&&c!=".."&&!c.eq_ignore_ascii_case(crate::model::WORK));
                if !valid{
                    if lenient{
                        crate::sync_protocol::emit_auto_repair("exclusions","skipped-malformed-glob",true,"exclusions.txt");
                        continue;
                    }
                    ensure!(valid,"invalid exclusion glob");
                }
                if patterns.len()>=MAX_GLOBS{
                    if lenient{
                        crate::sync_protocol::emit_auto_repair("exclusions","capped-glob-count",true,"exclusions.txt");
                        continue;
                    }
                    ensure!(patterns.len()<MAX_GLOBS,"too many exclusion globs");
                }
                patterns.insert(p);
            }else{
                let p=line.strip_prefix("path:").unwrap_or(line).replace('\\',"/");
                if !crate::model::valid_path(&p){
                    if lenient{
                        crate::sync_protocol::emit_auto_repair("exclusions","skipped-malformed-path",true,"exclusions.txt");
                        continue;
                    }
                    ensure!(crate::model::valid_path(&p),"invalid exclusion path");
                }
                paths.insert(p.to_lowercase());
            }
        }
        let mut basename=GlobSetBuilder::new();
        let mut path=GlobSetBuilder::new();
        for p in patterns.iter().map(String::as_str).chain(DEFAULT_GLOBS.iter().copied().filter(|_|defaults)){
            match GlobBuilder::new(p).literal_separator(true).backslash_escape(false).build(){
                Ok(g)=>{if p.contains('/'){path.add(g);}else{basename.add(g);}}
                Err(e)=>{
                    if lenient{
                        crate::sync_protocol::emit_auto_repair("exclusions","skipped-invalid-glob-regex",true,"exclusions.txt");
                    }else{
                        return Err(e.into());
                    }
                }
            }
        }
        Ok(Self{defaults,paths,patterns,allow_scope:None,matcher:Arc::new(Matcher{basename:basename.build()?,path:path.build()?})})
    }
    pub fn read(state:&Path)->Result<Self>{
        let read_with_bak=|name:&str|->Result<String>{
            let p=state.join(name);
            match read_text(&p){
                Ok(t)=>Ok(t),
                Err(e)=>{
                    let bak=state.join(format!("{name}.bak"));
                    if bak.is_file(){
                        if let Ok(t)=read_text(&bak){
                            let _=crate::db_recovery::quarantine_file(state,&p,false);
                            crate::sync_protocol::emit_auto_repair("exclusions","restored-backup",true,name);
                            return Ok(t);
                        }
                    }
                    Err(e)
                }
            }
        };
        let custom=read_with_bak("exclusions.txt")?;
        let manual=read_with_bak("exclusions.manual.txt")?;
        let integration=if std::env::var_os("CLOUDSYNC_DOCUMENT_INDEXER_CLIENT").as_deref()==Some(std::ffi::OsStr::new("1")){"\nglob:.document-indexer-*"}else{""};
        Self::parse_lenient(&format!("{custom}\n{manual}{integration}"))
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
        let outcome=if self.manual_excludes(p){Scope::Exclude}else{
            self.allow_scope.as_ref().map_or(Scope::Include,|(_,selection)|selection.classify(p,false).unwrap_or(Scope::Exclude))
        };
        observed::observe(self,p,outcome);
        outcome
    }
    /// Traversal-only ancestors are not transfer or deletion targets.
    /// A local-only Shell exclusion marker never adds a manual exclusion.
    #[cfg(windows)]
    #[doc(hidden)] pub fn outside_selection(&self,p:&str)->bool{
        !self.manual_excludes(p) && self.allow_scope.as_ref().is_some_and(|(_,s)|
            matches!(s.classify(p,false),Ok(crate::allow_roots::Scope::Exclude)))
    }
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
    /// The desktop keeps an advisory per-worker copy for Explorer. Always
    /// send the selection after backend binding and never send credentials.
    /// A stale or oversized snapshot must not authorize a rule mutation.
    #[doc(hidden)] pub fn publish_shell_scope(&self,state:&Path,selected:Option<&[String]>)->Option<observed::Capture>{
        use crate::allow_roots::Selection;
        use crate::sync_protocol as ipc;
        use std::sync::Mutex;
        if !ipc::is_event_pipe_connected(){return None;}
        let mut roots=Vec::<(&str,bool)>::new();
        let default_include=if let Some(folders)=selected{
            roots.extend(folders.iter().map(|s|(s.as_str(),true)));
            false
        }else{match self.allow_scope.as_ref().map(|(_,s)|s){
            None|Some(Selection::All)=>true,
            Some(Selection::Only(list))=>{roots.extend(list.iter().map(|p|(p.as_str(),true)));false}
            Some(Selection::Overrides{default_include,prefix})=>{
                roots.extend(prefix.iter().map(|(p,b)|(p.as_str(),*b)));*default_include
            }
        }};
        let mut payload=(||->Result<_>{
            let manual=read_text(&state.join("exclusions.manual.txt"))?;
            let manual:BTreeSet<String>=manual.lines().filter_map(|line|line.strip_prefix("path:"))
                .map(str::to_lowercase).collect();
            let custom=Self::parse(&read_text(&state.join("exclusions.txt"))?)?;
            let blocked=self.paths.iter().filter(|p|!manual.contains(*p)||custom.excludes(p)).collect::<Vec<_>>();
            let value=serde_json::json!({"valid":true,"default_include":default_include,
                "roots":roots,"skip_dot":selected.is_some(),"manual":manual,"blocked":blocked,
                "patterns":self.globs().collect::<Vec<_>>()});
            ensure!(serde_json::to_vec(&value)?.len()<ipc::MAX_EVENT_PAYLOAD-512,"shell snapshot too large");
            Ok(value)
        })().unwrap_or_else(|_|serde_json::json!({"valid":false}));
        static LAST:Mutex<Option<blake3::Hash>>=Mutex::new(None);
        let raw=serde_json::to_vec(&payload).ok()?;
        let digest=blake3::hash(&raw);
        let mut last=LAST.lock().unwrap_or_else(|e|e.into_inner());
        let changed=*last!=Some(digest);
        if changed{
            payload["epoch"]=digest.to_hex().to_string().into();
            ipc::emit_provider_notice("cloudsync","shell-scope-v1",&payload);
            *last=Some(digest);
        }
        (payload["valid"]==true).then(|| observed::start(self,digest,changed))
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
    // An unreadable list is not an empty one: replacing it would drop every
    // exclusion, and the excluded files would start to sync.
    let old=read_text(&destination).context("manual exclusions are unreadable; list kept unchanged")?;
    let mut paths=BTreeSet::new();
    // Comments, glob rules, `@no-defaults` and lines nobody can read.
    let mut other=Vec::new();
    for line in old.lines(){
        // Same path syntax as `Rules::parse_inner`.
        let path=|line:&str|{
            let p=line.strip_prefix("path:").unwrap_or(line).replace('\\',"/").to_lowercase();
            (!line.starts_with('#')&&line!="@no-defaults"&&crate::model::valid_path(&p)).then_some(p)
        };
        if line.trim().is_empty(){continue;}
        match path(line).or_else(||path(line.trim())){
            Some(p)=>{paths.insert(p);}
            None=>other.push(line),
        }
    }
    if exclude{paths.insert(name.to_lowercase());}else{paths.remove(&name.to_lowercase());}
    if destination.try_exists()?{
        std::fs::copy(&destination,state.join("exclusions.manual.txt.bak")).context("back up manual exclusions; list kept unchanged")?;
    }
    let mut tmp=tempfile::NamedTempFile::new_in(state)?;
    for line in other{writeln!(tmp,"{line}")?;}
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
    #[test]
    fn unreadable_manual_rules_are_an_error_and_stay_untouched(){
        let t=tempfile::tempdir().unwrap();
        let list=t.path().join("exclusions.manual.txt");let bak=t.path().join("exclusions.manual.txt.bak");
        // One bad byte in front of the private folder the user excluded.
        let broken=b"path:caf\xe9\npath:private\n";
        fs::write(&list,broken).unwrap();fs::write(&bak,b"path:private\n").unwrap();
        assert!(set_manual(t.path(),"other",true).is_err());
        assert_eq!(fs::read(&list).unwrap(),broken);
        assert_eq!(fs::read(&bak).unwrap(),b"path:private\n");
    }
    #[test]
    fn editing_manual_rules_keeps_every_rule_the_reader_honours(){
        let t=tempfile::tempdir().unwrap();
        let list=t.path().join("exclusions.manual.txt");
        fs::write(&list,"\u{feff}path:first\r\nData\\Private\r\n# note\nglob:*.iso\n@no-defaults\npath:bad//path\n").unwrap();
        let check=|other:bool|{
            let rules=Rules::read(t.path()).unwrap();
            for (path,excluded) in [("first",true),("data/private/x",true),("disk.iso",true),("note.tmp",false),("other",other)]{
                assert_eq!(rules.excludes(path),excluded,"{path}");
            }
        };
        check(false);
        set_manual(t.path(),"Other",true).unwrap();
        check(true);
        let text=fs::read_to_string(&list).unwrap();
        assert!(text.contains("# note\n")&&text.contains("path:bad//path\n"),"{text}");
        set_manual(t.path(),"Data/Private",false).unwrap();
        assert!(!Rules::read(t.path()).unwrap().excludes("data/private/x"));
    }
    #[test]
    fn failed_backup_keeps_the_manual_rules(){
        let t=tempfile::tempdir().unwrap();
        let list=t.path().join("exclusions.manual.txt");
        fs::write(&list,b"path:private\n").unwrap();
        fs::create_dir(t.path().join("exclusions.manual.txt.bak")).unwrap();
        assert!(set_manual(t.path(),"private",false).is_err());
        assert_eq!(fs::read(&list).unwrap(),b"path:private\n");
    }
}
