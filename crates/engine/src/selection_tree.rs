//! Scoped, read-only directory browser and reviewed selective-sync proposal.
//!
//! This is an adapter for an already authorized configured workspace, NOT an
//! authorization entry point. Callers must construct it from that backend's
//! trusted root and binding. There is deliberately no product CLI/IPC wiring
//! yet. Only Windows ordinary local directories are supported by this adapter.
use cloudsync_base::allow_roots::{Binding, LocalPolicyStore, Outcome, Policy, Proposal, Selection};
use cloudsync_base::model::valid_path;
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet, VecDeque}, fs::File, io, path::{Path, PathBuf}};

const PAGE_SIZE:usize=256;
const MAX_NODES:usize=100_000;
const MAX_DIRECTORY_RECORDS:usize=1_000_000;
const SEARCH_DIR_BUDGET:usize=32;
const MAX_DEPTH:usize=128;
const MAX_PENDING:usize=128;
#[derive(Clone,Debug,Eq,PartialEq)]
pub enum Error { Invalid, WrongScope, Stale, Unsupported, TooLarge, NotReviewed, Io(io::ErrorKind), Policy(cloudsync_base::allow_roots::Error) }
impl From<io::Error> for Error {fn from(e:io::Error)->Self{Self::Io(e.kind())}}
impl From<cloudsync_base::allow_roots::Error> for Error {fn from(e:cloudsync_base::allow_roots::Error)->Self{Self::Policy(e)}}
pub type Result<T>=std::result::Result<T,Error>;

#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Node {pub cursor:String,pub relative:String,pub label:String,pub has_children:bool}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Query {pub parent_cursor:String,pub continuation:String,pub search:String}
#[derive(Clone,Debug,Serialize)]
pub struct Page {pub binding:Binding,pub parent_cursor:String,pub search:String,pub entries:Vec<Node>,pub continuation:String}
#[derive(Clone,Debug,Serialize)]
pub struct Preview {pub expected_revision:u64,pub default_include:bool,pub added_or_changed:usize,pub removed:usize}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Identity{volume:u64,id:[u8;16]}
struct Child {name:String,id:[u8;16]}
#[cfg(windows)]
mod platform{
    use super::*;
    use std::os::windows::{fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle};
    use windows_sys::Win32::{Foundation::{GetLastError,ERROR_NO_MORE_FILES,HANDLE},Storage::FileSystem::{
        GetFileInformationByHandleEx,FileIdInfo,FileIdExtdDirectoryInfo,FILE_ID_INFO,FILE_ID_EXTD_DIR_INFO,
        FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_ATTRIBUTE_DIRECTORY,FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_LIST_DIRECTORY,FILE_READ_ATTRIBUTES,
    }};
    #[doc(hidden)] pub fn open(path:&Path)->Result<(File,Identity)>{
        // Share-read/write, deliberately not share-delete, while the request
        // traverses this ancestor. Never resolve the last reparse point.
        let f=std::fs::OpenOptions::new().read(true).access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
        let m=f.metadata()?;
        let attrs=m.file_attributes();
        if !m.is_dir()||attrs&FILE_ATTRIBUTE_DIRECTORY==0||attrs&FILE_ATTRIBUTE_REPARSE_POINT!=0{return Err(Error::WrongScope)}
        let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
        if unsafe{GetFileInformationByHandleEx(f.as_raw_handle() as HANDLE,FileIdInfo,(&mut id as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}==0 {
            return Err(io::Error::last_os_error().into());
        }
        if id.FileId.Identifier==[0;16]{return Err(Error::Unsupported)}
        Ok((f,Identity{volume:id.VolumeSerialNumber,id:id.FileId.Identifier}))
    }
    pub(super) fn children(file:&File)->Result<Vec<Child>>{
        // Enumerate the opened directory handle, NEVER re-open a path in
        // read_dir after checking it. Directory entries carry 128-bit ids.
        let mut out=Vec::new();let mut total=0usize;
        let header=std::mem::offset_of!(FILE_ID_EXTD_DIR_INFO,FileName);
        const WORDS:usize=8192;
        let mut buffer=vec![0u64;WORDS];
        let size=WORDS*std::mem::size_of::<u64>();
        loop{
            buffer.fill(0);
            let ok=unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as HANDLE,FileIdExtdDirectoryInfo,buffer.as_mut_ptr().cast(),size as u32)};
            if ok==0{
                if unsafe{GetLastError()}==ERROR_NO_MORE_FILES{break}
                return Err(io::Error::last_os_error().into());
            }
            let mut offset=0usize;
            loop{
                if offset%8!=0||offset.checked_add(std::mem::size_of::<FILE_ID_EXTD_DIR_INFO>()).is_none_or(|n|n>size){return Err(Error::Invalid)}
                let entry=unsafe{&*(buffer.as_ptr().cast::<u8>().add(offset).cast::<FILE_ID_EXTD_DIR_INFO>())};
                let bytes=entry.FileNameLength as usize;
                let end=offset.checked_add(header).and_then(|n|n.checked_add(bytes)).ok_or(Error::Invalid)?;
                if bytes==0||bytes%2!=0||end>size{return Err(Error::Invalid)}
                let next=entry.NextEntryOffset as usize;
                if next!=0&&(next%8!=0||next<header+bytes||offset.checked_add(next).is_none_or(|n|n>=size)){return Err(Error::Invalid)}
                total=total.checked_add(1).ok_or(Error::TooLarge)?;
                if total>MAX_DIRECTORY_RECORDS{return Err(Error::TooLarge)}
                if entry.FileAttributes&FILE_ATTRIBUTE_DIRECTORY!=0 && entry.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT==0 {
                    let name=String::from_utf16(unsafe{std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>().add(offset+header).cast::<u16>(),bytes/2)}).map_err(|_|Error::Invalid)?;
                    if name!="."&&name!=".."&&valid_path(&name)&&!name.contains('/'){
                        let id=entry.FileId.Identifier;
                        if id==[0;16]{return Err(Error::Unsupported)}
                        if out.len()>=MAX_NODES{return Err(Error::TooLarge)}
                        out.push(Child{name,id});
                    }
                }
                if next==0{break}offset+=next;
            }
        }
        Ok(out)
    }
}
#[cfg(not(windows))]
mod platform{
    use super::*;
    #[doc(hidden)] pub fn open(_: &Path)->Result<(File,Identity)>{Err(Error::Unsupported)}
    pub(super) fn children(_: &File)->Result<Vec<Child>>{Err(Error::Unsupported)}
}
struct Record {node:Node,parent:Option<String>,leaf:String,id:Identity,depth:usize}
struct Search {queue:VecDeque<String>,matches:VecDeque<String>}
enum Work {Children{ordered:Vec<String>,offset:usize},Search(Search)}
struct Pending {query:Query,work:Work}
#[derive(Clone,Debug,PartialEq,Eq)]
struct Reviewed {expected:u64,selection:Selection}

pub struct TreeSession {
    binding:Binding,root:PathBuf,root_cursor:String,nodes:BTreeMap<String,Record>,by_path:BTreeMap<String,String>,
    pending:BTreeMap<String,Pending>,reviewed:Option<Reviewed>,closed:bool,
    name_cipher:Option<(wps365_sdk::RcloneNameCipher,wps365_sdk::NameEncryptionMode,wps365_sdk::NameEncoding)>,
}
fn token()->Result<String>{
    let mut bytes=[0u8;16];getrandom::fill(&mut bytes).map_err(|_|Error::Unsupported)?;
    Ok(bytes.iter().map(|b|format!("{b:02x}")).collect())
}
fn safe_label(label:&str)->bool{!label.is_empty()&&label.len()<=1024&&!label.chars().any(char::is_control)}
fn relative(parent:&str,leaf:&str)->Result<String>{
    let path=if parent.is_empty(){leaf.to_lowercase()}else{format!("{parent}/{}",leaf.to_lowercase())};
    if !valid_path(&path){return Err(Error::Invalid)}Ok(path)
}
fn entries(selection:&Selection)->BTreeMap<String,bool>{
    match selection{Selection::All=>BTreeMap::new(),Selection::Only(roots)=>roots.iter().cloned().map(|p|(p,true)).collect(),
        Selection::Overrides{prefix,..}=>prefix.iter().cloned().collect()}
}
fn default_include(selection:&Selection)->bool{
    match selection{Selection::All=>true,Selection::Only(_)=>false,Selection::Overrides{default_include,..}=>*default_include}
}
impl TreeSession{
    /// Only a trusted configured local workspace may call this. Do not pass
    /// an arbitrary root/binding originating in a UI or remote API request.
    pub fn open(configured_root:&Path,binding:Binding,display_label:&str)->Result<Self>{
        if !configured_root.is_absolute()||!safe_label(display_label){return Err(Error::Invalid)}
        let (_handle,first)=platform::open(configured_root)?;
        let root=configured_root.canonicalize()?;
        let (_resolved,confirmed)=platform::open(&root)?;
        if confirmed!=first{return Err(Error::WrongScope)}
        let root_cursor=token()?;
        let node=Node{cursor:root_cursor.clone(),relative:String::new(),label:display_label.into(),has_children:true};
        let mut nodes=BTreeMap::new();nodes.insert(root_cursor.clone(),Record{node,parent:None,leaf:String::new(),id:first,depth:0});
        let by_path=BTreeMap::from([(String::new(),root_cursor.clone())]);
        Ok(Self{binding,root,root_cursor,nodes,by_path,pending:BTreeMap::new(),reviewed:None,closed:false,name_cipher:None})
    }
    pub fn root(&self)->&Node{&self.nodes[&self.root_cursor].node}
    pub fn binding(&self)->&Binding{&self.binding}
    // Optional transient search projection; never change issued canonical policy paths.
    pub(crate) fn set_name_decryption(&mut self,binding:&Binding,password:&str,password2:Option<&str>,mode_spec:&str)->Result<bool>{
        self.active(binding)?;self.open_chain(&self.root_cursor)?;
        self.pending.retain(|_,p|p.query.search.is_empty());
        self.reviewed=None;self.name_cipher=None;
        if password.is_empty(){return Ok(false)}
        if password.encode_utf16().count()>4096||password2.is_some_and(|p|p.encode_utf16().count()>4096)||mode_spec.len()>64{return Err(Error::TooLarge)}
        let (mode,encoding)=wps365_sdk::NameEncryptionMode::parse_mode_and_encoding(mode_spec).map_err(|_|Error::Invalid)?;
        if mode==wps365_sdk::NameEncryptionMode::Off{return Ok(false)}
        let cipher=wps365_sdk::RcloneNameCipher::new(password,password2.filter(|s|!s.is_empty())).map_err(|_|Error::Invalid)?;
        self.name_cipher=Some((cipher,mode,encoding));Ok(true)
    }
    fn matches_search(&self,key:&str,needle:&str)->Result<bool>{
        let record=self.nodes.get(key).ok_or(Error::Stale)?;
        if record.node.relative.contains(needle){return Ok(true)}
        let Some((cipher,mode,encoding))=&self.name_cipher else{return Ok(false)};
        // Decrypt exact raw leaf spelling, not the folded canonical path.
        let mut segments=Vec::new();let mut current=key;
        loop{
            let r=self.nodes.get(current).ok_or(Error::Stale)?;
            let Some(parent)=r.parent.as_deref() else{if current!=self.root_cursor{return Err(Error::WrongScope)}break};
            if segments.len()>=MAX_DEPTH{return Err(Error::TooLarge)}
            segments.push(r.leaf.as_str());current=parent;
        }
        segments.reverse();
        Ok(cipher.decrypt_path_lossy(&segments.join("/"),*mode,*encoding).to_lowercase().contains(needle))
    }
    fn active(&self,binding:&Binding)->Result<()>{
        if self.closed{return Err(Error::Stale)}if binding!=&self.binding{return Err(Error::WrongScope)}Ok(())
    }
    fn fresh_token(&self)->Result<String>{
        for _ in 0..4{let t=token()?;if !self.nodes.contains_key(&t)&&!self.pending.contains_key(&t){return Ok(t)}}Err(Error::Unsupported)
    }
    // Keep the validated chain pinned only for one filesystem request.
    fn open_chain(&self,cursor:&str)->Result<Vec<File>>{
        let mut chain=vec![];let mut key=cursor;
        loop{
            let record=self.nodes.get(key).ok_or(Error::WrongScope)?;
            chain.push(record);
            if chain.len()>MAX_DEPTH+1{return Err(Error::TooLarge)}
            let Some(parent)=&record.parent else{if key!=self.root_cursor{return Err(Error::WrongScope)}break};
            key=parent;
        }
        chain.reverse();
        let mut path=self.root.clone();let mut handles=Vec::with_capacity(chain.len());
        for record in chain{
            if !record.leaf.is_empty(){path.push(&record.leaf)}
            let (handle,id)=platform::open(&path).map_err(|e|match e{Error::Io(io::ErrorKind::NotFound)=>Error::Stale,other=>other})?;
            if id!=record.id{return Err(Error::Stale)}
            handles.push(handle);
        }
        Ok(handles)
    }
    fn direct_children(&mut self,cursor:&str)->Result<Vec<String>>{
        let parent=self.nodes.get(cursor).ok_or(Error::WrongScope)?;
        if parent.depth>=MAX_DEPTH{return Err(Error::TooLarge)}
        let depth=parent.depth+1;let parent_path=parent.node.relative.clone();let volume=parent.id.volume;
        let handles=self.open_chain(cursor)?;
        let physical=platform::children(handles.last().ok_or(Error::Invalid)?)?;
        let mut result=Vec::new();let mut additions=Vec::new();let mut seen=BTreeSet::new();let mut new_tokens=BTreeSet::new();
        for child in physical{
            let path=relative(&parent_path,&child.name)?;
            if !seen.insert(path.clone()){return Err(Error::Invalid)} // case-fold ambiguity
            let id=Identity{volume,id:child.id};
            if let Some(existing)=self.by_path.get(&path){
                let record=self.nodes.get(existing).ok_or(Error::Invalid)?;
                if record.id!=id||record.parent.as_deref()!=Some(cursor)||record.leaf!=child.name{return Err(Error::Stale)}
                result.push(existing.clone());continue
            }
            if self.nodes.len()+additions.len()>=MAX_NODES{return Err(Error::TooLarge)}
            let key=self.fresh_token()?;if !new_tokens.insert(key.clone()){return Err(Error::Unsupported)}
            let node=Node{cursor:key.clone(),relative:path.clone(),label:child.name.clone(),has_children:true};
            additions.push((path,key.clone(),Record{node,parent:Some(cursor.to_owned()),leaf:child.name,id,depth}));
            result.push(key);
        }
        // Publish no partial directory information if any row is ambiguous.
        for (path,key,record) in additions{self.by_path.insert(path,key.clone());self.nodes.insert(key,record);}
        result.sort_by(|a,b|self.nodes[a].node.relative.cmp(&self.nodes[b].node.relative));
        Ok(result)
    }
    pub fn load(&mut self,binding:&Binding,query:Query)->Result<Page>{
        self.active(binding)?;
        if query.search.len()>1024||query.search.chars().any(char::is_control)||!self.nodes.contains_key(&query.parent_cursor){
            return Err(Error::WrongScope)
        }
        if !query.search.is_empty()&&query.parent_cursor!=self.root_cursor{return Err(Error::WrongScope)}
        let mut work=if query.continuation.is_empty(){
            // Opening a new enumeration invalidates any old page in that
            // stream; a new search supersedes every previous search.
            self.pending.retain(|_,p|{
                if query.search.is_empty(){!p.query.search.is_empty()||p.query.parent_cursor!=query.parent_cursor}
                else{p.query.search.is_empty()}
            });
            if query.search.is_empty(){Work::Children{ordered:self.direct_children(&query.parent_cursor)?,offset:0}}
            else{Work::Search(Search{queue:VecDeque::from([self.root_cursor.clone()]),matches:VecDeque::new()})}
        }else{
            let page=self.pending.get(&query.continuation).ok_or(Error::Stale)?;
            if page.query.parent_cursor!=query.parent_cursor||page.query.search!=query.search{return Err(Error::WrongScope)}
            // One-use, bound continuation; replays are stale, even after an error.
            self.pending.remove(&query.continuation).ok_or(Error::Stale)?.work
        };
        let mut keys=vec![];
        let more=match &mut work{
            Work::Children{ordered,offset}=>{
                // Cached ordering is a snapshot; parent replacement or
                // conversion to a link is still rejected on every page.
                self.open_chain(&query.parent_cursor)?;
                let end=ordered.len().min(offset.saturating_add(PAGE_SIZE));
                keys.extend_from_slice(&ordered[*offset..end]);*offset=end;end<ordered.len()
            },
            Work::Search(search)=>{
                let needle=query.search.to_lowercase();let mut iterations=0;
                while search.matches.len()<PAGE_SIZE&&iterations<SEARCH_DIR_BUDGET{
                    let Some(parent)=search.queue.pop_front()else{break};
                    let children=self.direct_children(&parent)?;
                    for key in children{
                        if self.matches_search(&key,&needle)?{search.matches.push_back(key.clone());}
                        search.queue.push_back(key);
                    }
                    iterations+=1;
                }
                for _ in 0..PAGE_SIZE{if let Some(key)=search.matches.pop_front(){keys.push(key)}else{break}}
                !search.matches.is_empty()||!search.queue.is_empty()
            }
        };
        let continuation=if more{
            if self.pending.len()>=MAX_PENDING{return Err(Error::TooLarge)}
            let next=self.fresh_token()?;self.pending.insert(next.clone(),Pending{query:Query{parent_cursor:query.parent_cursor.clone(),continuation:String::new(),search:query.search.clone()},work});
            next
        }else{String::new()};
        let entries=keys.into_iter().map(|key|self.nodes[&key].node.clone()).collect();
        Ok(Page{binding:self.binding.clone(),parent_cursor:query.parent_cursor,search:query.search,entries,continuation})
    }
    pub fn policy(&self,store:&LocalPolicyStore)->Result<Policy>{
        self.active(&self.binding)?;
        let p=store.load()?;if p.binding()!=&self.binding{return Err(Error::WrongScope)}Ok(p)
    }
    fn validate_candidate(&self,store:&LocalPolicyStore,binding:&Binding,expected:u64,selection:Selection)->Result<(Policy,Selection)>{
        self.active(binding)?;self.open_chain(&self.root_cursor)?;
        let current=self.policy(store)?;
        if current.revision()!=expected{return Err(Error::Policy(cloudsync_base::allow_roots::Error::Conflict))}
        let selection=selection.checked()?;
        let old=entries(current.selection());
        for (path,include) in entries(&selection){
            // A stored but not loaded existing rule is retained intact.
            // New or changed rules require an observed authorized directory
            // and revalidation of its actual identity, not a free-form path.
            if old.get(&path)==Some(&include){continue}
            let key=self.by_path.get(&path).ok_or(Error::WrongScope)?;
            self.open_chain(key)?;
        }
        Ok((current,selection))
    }
    pub fn preview(&mut self,store:&LocalPolicyStore,binding:&Binding,expected:u64,selection:Selection)->Result<Preview>{
        self.reviewed=None;
        let (current,selection)=self.validate_candidate(store,binding,expected,selection)?;
        let old=entries(current.selection());let next=entries(&selection);
        let added_or_changed=next.iter().filter(|(path,value)|old.get(*path)!=Some(*value)).count();
        let removed=old.keys().filter(|path|!next.contains_key(*path)).count();
        let preview=Preview{expected_revision:expected,default_include:default_include(&selection),added_or_changed,removed};
        self.reviewed=Some(Reviewed{expected,selection});Ok(preview)
    }
    pub fn commit(&mut self,store:&LocalPolicyStore,binding:&Binding,expected:u64,selection:Selection)->Result<Outcome>{
        self.active(binding)?;
        let selection=selection.checked()?;
        let reviewed=self.reviewed.take().ok_or(Error::NotReviewed)?;
        if reviewed.expected!=expected||reviewed.selection!=selection{return Err(Error::NotReviewed)}
        let (_,selection)=self.validate_candidate(store,binding,expected,selection)?;
        Ok(store.apply(expected,binding,Proposal::Replace(selection))?)
    }
    /// Cancel never reads or writes policy storage; discard session cursors
    /// and review authority. The caller must explicitly create a new session.
    pub fn cancel(&mut self)->Outcome{
        self.closed=true;self.pending.clear();self.reviewed=None;self.name_cipher=None;Outcome::Cancelled
    }
}

#[cfg(all(test,windows))]
mod tests{
    use super::*;
    use cloudsync_base::allow_roots::Scope;
    use std::{fs,process::Command};
    fn binding()->Binding{Binding::new("direct-local","synthetic-instance","authorized-root").unwrap()}
    fn query(parent:&str,next:&str,search:&str)->Query{Query{parent_cursor:parent.into(),continuation:next.into(),search:search.into()}}
    fn fixture()->(tempfile::TempDir,PathBuf,PathBuf,PathBuf){
        let dir=tempfile::tempdir().unwrap();
        let root=dir.path().join("root");let state=dir.path().join("state");let outside=dir.path().join("outside");
        for p in [&root,&state,&outside]{fs::create_dir(p).unwrap()}
        (dir,root,state,outside)
    }
    #[test]
    fn real_scoped_directory_pagination_junction_and_search(){
        let (_temp,root,_state,outside)=fixture();
        for i in 0..520{fs::create_dir(root.join(format!("folder-{i:03}"))).unwrap()}
        fs::create_dir(root.join("folder-001").join("nested")).unwrap();
        fs::create_dir(outside.join("outside-marker")).unwrap();
        fs::create_dir(root.join(".cloudsync-work")).unwrap();
        fs::write(root.join("plain.txt"),b"not a directory").unwrap();
        let junction=root.join("external-junction");
        // The only command here creates a junction in the test's own new root.
        let mk=Command::new("cmd.exe").args(["/d","/c","mklink","/J"]).arg(&junction).arg(&outside).output().unwrap();
        assert!(mk.status.success(),"test junction unavailable");
        let b=binding();let mut t=TreeSession::open(&root,b.clone(),"Workspace").unwrap();let root_id=t.root().cursor.clone();
        let other=Binding::new("direct-local","other-instance","authorized-root").unwrap();
        assert!(matches!(t.load(&other,query(&root_id,"","")),Err(Error::WrongScope)));
        assert!(matches!(t.load(&b,query("not-issued","","")),Err(Error::WrongScope)));
        let a=t.load(&b,query(&root_id,"","")).unwrap();assert_eq!(a.entries.len(),256);
        assert!(!a.entries.iter().any(|n|n.label=="external-junction"));
        assert!(matches!(t.load(&b,query(&root_id,&a.continuation,"wrong")),Err(Error::WrongScope)));
        let next=t.load(&b,query(&root_id,&a.continuation,"")).unwrap();assert_eq!(next.entries.len(),256);
        assert!(matches!(t.load(&b,query(&root_id,&a.continuation,"")),Err(Error::Stale)));
        let tail=t.load(&b,query(&root_id,&next.continuation,"")).unwrap();assert_eq!(tail.entries.len(),8);
        let all=a.entries.iter().chain(next.entries.iter()).chain(tail.entries.iter()).map(|n|n.relative.as_str()).collect::<BTreeSet<_>>();
        assert_eq!(all.len(),520);assert!(!all.contains("external-junction")&&!all.contains(".cloudsync-work"));
        let nested=t.load(&b,query(&a.entries[1].cursor,"","")).unwrap();
        assert_eq!(nested.entries[0].relative,"folder-001/nested");
        let mut page=t.load(&b,query(&root_id,"","nested")).unwrap();let mut matches=page.entries;
        for _ in 0..64{if page.continuation.is_empty(){break}page=t.load(&b,query(&root_id,&page.continuation,"nested")).unwrap();matches.extend(page.entries);}
        assert!(page.continuation.is_empty());assert_eq!(matches.iter().map(|n|n.relative.as_str()).collect::<Vec<_>>(),["folder-001/nested"]);
        let page=t.load(&b,query(&root_id,"","outside-marker")).unwrap();assert!(page.entries.is_empty());
        // A new search invalidates the old token (even for the same root).
        if !page.continuation.is_empty(){
            let _new=t.load(&b,query(&root_id,"","folder-519")).unwrap();
            assert!(matches!(t.load(&b,query(&root_id,&page.continuation,"outside-marker")),Err(Error::Stale)));
        }
        // Explicitly release the only synthetic junction before test tempdir cleanup.
        fs::remove_dir(&junction).unwrap();assert!(outside.join("outside-marker").is_dir());
    }
    #[test]
    fn reviewed_policy_writes_once_and_stale_physical_identity_rejected(){
        let (_temp,root,state,_outside)=fixture();
        fs::create_dir(root.join("alpha")).unwrap();fs::create_dir(root.join("beta")).unwrap();
        let b=binding();let store=LocalPolicyStore::open(state.clone(),b.clone()).unwrap();
        fs::write(state.join("exclusions.manual.txt"),b"path:manual\n").unwrap();
        let mut t=TreeSession::open(&root,b.clone(),"Workspace").unwrap();let id=t.root().cursor.clone();
        let page=t.load(&b,query(&id,"","")).unwrap();let alpha=page.entries[0].cursor.clone();
        let chosen=Selection::Overrides{default_include:true,prefix:vec![("alpha".into(),false)]};
        assert!(matches!(t.commit(&store,&b,0,chosen.clone()),Err(Error::NotReviewed)));
        let p=t.preview(&store,&b,0,chosen.clone()).unwrap();assert_eq!(p.added_or_changed,1);
        assert_eq!(fs::read_dir(&state).unwrap().count(),1);assert_eq!(store.load().unwrap().revision(),0);
        assert!(matches!(t.commit(&store,&b,0,Selection::All),Err(Error::NotReviewed)));
        t.preview(&store,&b,0,chosen.clone()).unwrap();
        assert_eq!(t.commit(&store,&b,0,chosen.clone()).unwrap(),Outcome::Committed(1));
        assert_eq!(store.load().unwrap().classify(&b,"alpha/file",false).unwrap(),Scope::Exclude);
        assert_eq!(store.load().unwrap().classify(&b,"beta/file",false).unwrap(),Scope::Include);
        assert_eq!(fs::read(state.join("exclusions.manual.txt")).unwrap(),b"path:manual\n");
        assert!(matches!(t.preview(&store,&b,1,Selection::Only(vec!["undiscovered".into()])),Err(Error::WrongScope)));
        assert!(matches!(t.preview(&store,&b,0,Selection::All),Err(Error::Policy(cloudsync_base::allow_roots::Error::Conflict))));
        fs::rename(root.join("alpha"),root.join("alpha-old")).unwrap();fs::create_dir(root.join("alpha")).unwrap();
        assert!(matches!(t.load(&b,query(&alpha,"","")),Err(Error::Stale)));
        assert_eq!(t.cancel(),Outcome::Cancelled);assert_eq!(store.load().unwrap().revision(),1);
        assert!(matches!(t.load(&b,query(&id,"","")),Err(Error::Stale)));
    }
}
