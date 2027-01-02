//! Persistent Windows NTFS change observation. A journal checkpoint is
//! recorded only after its corresponding filesystem observations are durable.
use crate::index::Index;
use cloudsync_base::{model::{Entries,Workspace},observer::Scan};
use anyhow::Result;
use serde::{Deserialize,Serialize};

#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct Cursor{volume:u64,root:u64,journal:u64,next:i64}

#[cfg(any(windows,test))]
mod records{
    use super::*;
    use cloudsync_base::model::{valid_path,WORK};
    use anyhow::{ensure,Context};
    use std::collections::{BTreeMap,HashMap};
    pub const MAX_PATHS:usize=262_144;
    const STRUCTURAL:u32=0x100|0x200|0x1000|0x2000|0x10000|0x100000;
    const DIRECTORY:u32=0x10;
    #[derive(Debug)]
    pub struct Record{pub id:u64,pub parent:u64,pub usn:i64,pub reason:u32,pub attrs:u32,pub name:String}
    fn u16_at(b:&[u8],i:usize)->u16{u16::from_le_bytes(b[i..i+2].try_into().unwrap())}
    fn u32_at(b:&[u8],i:usize)->u32{u32::from_le_bytes(b[i..i+4].try_into().unwrap())}
    fn u64_at(b:&[u8],i:usize)->u64{u64::from_le_bytes(b[i..i+8].try_into().unwrap())}
    pub fn parse(buf:&[u8])->Result<(i64,Vec<Record>)>{
        ensure!(buf.len()>=8,"truncated USN journal header");
        let next=u64_at(buf,0) as i64;
        let mut at=8;let mut out=Vec::new();
        while at<buf.len(){
            let b=&buf[at..];
            ensure!(b.len()>=60,"truncated USN record");
            let n=u32_at(b,0) as usize;
            ensure!(n>=60&&n<=b.len()&&n%8==0&&u16_at(b,4)==2,"unsupported USN record");
            let len=u16_at(b,56) as usize;let off=u16_at(b,58) as usize;
            let name=if len==0{String::new()}else{
                ensure!(off>=60&&off<=n&&len<=n-off&&len%2==0,"invalid USN filename");
                String::from_utf16(&b[off..off+len].chunks_exact(2).map(|x|u16::from_le_bytes([x[0],x[1]])).collect::<Vec<_>>())?
            };
            let usn=u64_at(b,24) as i64;
            ensure!(usn>=0&&usn<next,"invalid USN record position");
            out.push(Record{id:u64_at(b,8),parent:u64_at(b,16),usn,reason:u32_at(b,40),attrs:u32_at(b,52),name});
            at+=n;
        }
        Ok((next,out))
    }
    // Limited-access reads can return file identities with the filename removed.
    // Resolve only affected IDs in their indexed parents, once per directory.
    #[derive(Default)]
    pub struct MissingNames{
        parents:BTreeMap<(String,u64),BTreeMap<u64,bool>>,
        count:usize,
    }
    impl MissingNames{
        #[cfg(test)]
        pub fn count_for_test(&self)->usize{self.count}
        pub fn queue(&mut self,parent:&str,parent_id:u64,id:u64,structural:bool)->Result<()>{
            let ids=self.parents.entry((parent.to_owned(),parent_id)).or_default();
            if !ids.contains_key(&id){self.count+=1;}
            *ids.entry(id).or_default()|=structural;
            ensure!(self.count<=MAX_PATHS,"USN filename resolution exceeds path budget");
            Ok(())
        }
        #[cfg(windows)]
        pub fn resolve(self,w:&Workspace,volume:u64,mut mark:impl FnMut(String,bool)->Result<()>)->Result<()>{
            if self.parents.is_empty(){return Ok(());}
            w.verify()?;
            let mut inspected=0usize;
            for ((parent,parent_id),ids) in self.parents{
                if parent.split('/').any(|p|p.eq_ignore_ascii_case(WORK)){continue;}
                let p=if parent.is_empty(){w.root.clone()}else{w.path(&parent)?};
                let expected=format!("{volume:x}:{parent_id:x}");
                let current=match std::fs::symlink_metadata(&p){
                    Ok(m)=>Some(m),
                    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>None,
                    Err(e)=>return Err(e.into()),
                };
                if !current.as_ref().is_some_and(|m|m.is_dir()&&!m.file_type().is_symlink()&&cloudsync_base::model::file_key(&p,m)==expected){
                    ensure!(!parent.is_empty(),"workspace root changed");
                    mark(parent,true)?;
                    continue;
                }
                for child in std::fs::read_dir(&p)?{
                    inspected+=1;
                    ensure!(inspected<=262144,"USN filename resolution exceeds directory entry budget");
                    let child=child?;
                    if child.file_name().to_string_lossy().eq_ignore_ascii_case(WORK){continue;}
                    let meta=std::fs::symlink_metadata(child.path())?;
                    let key=cloudsync_base::model::file_key(&child.path(),&meta);
                    let (v,id)=key.split_once(':').context("missing file identity while resolving USN records")?;
                    ensure!(u64::from_str_radix(v,16)?==volume,"workspace crosses a volume boundary");
                    let id=u64::from_str_radix(id,16)?;
                    let Some(structural)=ids.get(&id) else{continue;};
                    let filename=child.file_name().into_string().map_err(|_|anyhow::anyhow!("unsupported NTFS filename"))?;
                    let name=if parent.is_empty(){filename}else{format!("{parent}/{filename}")};
                    mark(name,*structural&&meta.is_dir())?;
                }
            }
            w.verify()
        }
    }
    pub struct Paths<'a>{
        ids:HashMap<u64,Vec<(&'a str,bool)>>,
        root:u64,
        pub paths:BTreeMap<String,bool>,
        pub missing:MissingNames,
    }
    impl<'a> Paths<'a>{
        pub fn new(old:&'a Entries,cursor:&Cursor)->Result<Self>{
            let mut ids:HashMap<u64,Vec<(&str,bool)>>=HashMap::new();
            for(p,e)in old{
                let(v,i)=e.file_key.split_once(':').context("missing NTFS file identity")?;
                ensure!(u64::from_str_radix(v,16)?==cursor.volume,"workspace crosses a volume boundary");
                let id=u64::from_str_radix(i,16)?;
                ids.entry(id).or_default().push((p,e.kind=="dir"));
            }
            Ok(Self{ids,root:cursor.root,paths:BTreeMap::new(),missing:MissingNames::default()})
        }
        pub fn mark_path(&mut self,p:String,structural:bool)->Result<()>{
            if p.split('/').any(|s|s.eq_ignore_ascii_case(WORK)){return Ok(());}
            ensure!(valid_path(&p),"unsupported NTFS journal path");
            *self.paths.entry(p).or_default()|=structural;
            ensure!(self.paths.len()<=MAX_PATHS,"NTFS journal replay exceeds path budget");
            Ok(())
        }
        pub fn add(&mut self,r:Record)->Result<()>{
            let structural=r.reason&STRUCTURAL!=0;
            if r.id==self.root{
                ensure!(!structural,"workspace root changed");
                return Ok(());
            }
            let known=self.ids.get(&r.id).cloned().unwrap_or_default();
            let has_known=!known.is_empty();
            for(p,dir)in known{self.mark_path(p.to_owned(),structural&&dir)?;}
            // A moved or newly created directory is scanned as a subtree.
            // Its children need not yet have entries in the file ID map.
            let parents=if r.parent==self.root{vec![("",true)]}else{self.ids.get(&r.parent).cloned().unwrap_or_default()};
            for(p,dir)in parents{
                if !dir{continue;}
                if r.name.is_empty(){
                    if structural||!has_known{self.missing.queue(p,r.parent,r.id,structural||!has_known)?;}
                    continue;
                }
                ensure!(!r.name.contains(['/', '\\', '\0']),"invalid NTFS filename");
                let name=if p.is_empty(){r.name.clone()}else{format!("{p}/{}",r.name)};
                self.mark_path(name,structural&&r.attrs&DIRECTORY!=0)?;
            }
            Ok(())
        }
    }
}
#[cfg(windows)]
mod native{
    use super::*;
    use anyhow::ensure;
    use std::{ffi::c_void,os::windows::ffi::OsStrExt,path::Path};
    extern "C"{
        fn cs_usn_open(root:*const u16,handle:*mut *mut c_void,volume:*mut u64,root_id:*mut u64)->i32;
        fn cs_usn_query(handle:*mut c_void,journal:*mut u64,first:*mut i64,next:*mut i64)->i32;
        fn cs_usn_read(handle:*mut c_void,journal:u64,start:i64,buf:*mut u8,cap:u32,used:*mut u32)->i32;
        fn cs_usn_close(handle:*mut c_void);
    }
    fn hr(v:i32)->Result<()>{ensure!(v>=0,"USN journal HRESULT 0x{:08X}",v as u32);Ok(())}
    struct Volume{handle:*mut c_void,volume:u64,root:u64}
    impl Drop for Volume{fn drop(&mut self){unsafe{cs_usn_close(self.handle)}}}
    impl Volume{
        fn open(root:&Path)->Result<Self>{
            let wide:Vec<u16>=root.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut handle=std::ptr::null_mut();let(mut volume,mut id)=(0,0);
            hr(unsafe{cs_usn_open(wide.as_ptr(),&mut handle,&mut volume,&mut id)})?;
            ensure!(!handle.is_null(),"invalid USN volume handle");
            Ok(Self{handle,volume,root:id})
        }
        fn query(&self)->Result<(Cursor,i64)>{
            let(mut journal,mut first,mut next)=(0,0,0);
            hr(unsafe{cs_usn_query(self.handle,&mut journal,&mut first,&mut next)})?;
            ensure!(first>=0&&first<=next,"invalid USN journal range");
            Ok((Cursor{volume:self.volume,root:self.root,journal,next},first))
        }
        fn changes_indexed(&self,w:&Workspace,db:&Index,previous:&Cursor,current:&Cursor,client:Option<bool>)->Result<std::collections::BTreeMap<String,bool>>{
            use std::collections::BTreeMap;
            let prefix=format!("{:x}:",current.volume);
            let upper=format!("{:x};",current.volume);
            let source=match client{Some(true)=>"client_entries WHERE scope=2 AND",Some(false)=>"entries WHERE",None=>"backup_ids WHERE"};
            // Three index range lookups avoid traversing all known file IDs on
            // every journal read. Missing or foreign identities force a scan.
            let invalid_sql=format!("SELECT EXISTS(SELECT 1 FROM {source} json_extract(entry,'$.file_key') IS NULL)
                OR EXISTS(SELECT 1 FROM {source} json_extract(entry,'$.file_key')<?1)
                OR EXISTS(SELECT 1 FROM {source} json_extract(entry,'$.file_key')>=?2)");
            let invalid:bool=db.db.prepare_cached(&invalid_sql)?.query_row(rusqlite::params![prefix,upper],|r|r.get(0))?;
            ensure!(!invalid,"workspace crosses a volume boundary or has missing file identities");
            let mut paths=BTreeMap::<String,bool>::new();
            let lookup_sql=format!("SELECT path,json_extract(entry,'$.kind')='dir' FROM {source} json_extract(entry,'$.file_key')=?1 LIMIT 8193");
            let mut q=db.db.prepare_cached(&lookup_sql)?;
            let mut cached=std::collections::HashMap::<u64,Vec<(String,bool)>>::new();
            let mut cached_bytes=0usize;
            let mut lookup=|id:u64|->Result<Vec<(String,bool)>>{
                if let Some(paths)=cached.get(&id){return Ok(paths.clone());}
                let key=format!("{:x}:{id:x}",current.volume);
                let rows=q.query_map([key],|r|Ok((r.get(0)?,r.get(1)?)))?;
                let out:Vec<(String,bool)>=rows.collect::<rusqlite::Result<_>>()?;
                ensure!(out.len()<=records::MAX_PATHS,"too many hard links");
                // Repeated IDs and unrelated volume events are common.
                let size=64+out.iter().map(|(p,_)|p.len()+32).sum::<usize>();
                if out.len()<=16&&size<=64*1024{
                    if cached.len()>=16384||cached_bytes+size>4*1024*1024{cached.clear();cached_bytes=0;}
                    cached_bytes+=size;cached.insert(id,out.clone());
                }
                Ok(out)
            };
            let mut mark=|p:String,structural:bool|->Result<()>{
                if p.split('/').any(|s|s.eq_ignore_ascii_case(cloudsync_base::model::WORK)){return Ok(());}
                ensure!(cloudsync_base::model::valid_path(&p),"unsupported NTFS journal path");
                *paths.entry(p).or_default()|=structural;
                ensure!(paths.len()<=records::MAX_PATHS,"NTFS journal replay exceeds path budget");Ok(())
            };
            let mut missing=records::MissingNames::default();
            let mut at=previous.next;let mut buf=vec![0u8;1024*1024];
            for _ in 0..64{
                if at>=current.next{break;}
                let mut used=0;hr(unsafe{cs_usn_read(self.handle,current.journal,at,buf.as_mut_ptr(),buf.len() as u32,&mut used)})?;
                ensure!(used as usize<=buf.len(),"invalid USN response length");
                let(next,rs)=records::parse(&buf[..used as usize])?;ensure!(next>at,"USN journal did not advance");
                for r in rs{
                    ensure!(r.usn>=at,"USN journal moved backwards");
                    if r.usn>=current.next{continue;}
                    let structural=r.reason&(0x100|0x200|0x1000|0x2000|0x10000|0x100000)!=0;
                    if r.id==current.root{ensure!(!structural,"workspace root changed");continue;}
                    let known=lookup(r.id)?;
                    let has_known=!known.is_empty();
                    for(p,dir)in known{mark(p,structural&&dir)?;}
                    let parents=if r.parent==current.root{vec![(String::new(),true)]}else{lookup(r.parent)?};
                    for(p,dir)in parents{
                        if !dir{continue;}
                        if r.name.is_empty(){
                            if structural||!has_known{missing.queue(&p,r.parent,r.id,structural||!has_known)?;}
                            continue;
                        }
                        ensure!(!r.name.contains(['/', '\\', '\0']),"invalid NTFS filename");
                        let name=if p.is_empty(){r.name.clone()}else{format!("{p}/{}",r.name)};
                        mark(name,structural&&r.attrs&0x10!=0)?;
                    }
                }
                at=next;
            }
            ensure!(at>=current.next,"USN journal replay exceeds read budget");
            missing.resolve(w,current.volume,&mut mark)?;
            drop(mark);Ok(paths)
        }
        fn changes(&self,w:&Workspace,old:&Entries,previous:&Cursor,current:&Cursor)->Result<std::collections::BTreeMap<String,bool>>{
            let mut paths=records::Paths::new(old,current)?;
            let mut at=previous.next;
            let mut buf=vec![0u8;1024*1024];
            // Work and memory are bounded even on a busy shared volume.
            for _ in 0..64{
                if at>=current.next{break;}
                let mut used=0;
                hr(unsafe{cs_usn_read(self.handle,current.journal,at,buf.as_mut_ptr(),buf.len() as u32,&mut used)})?;
                ensure!(used as usize<=buf.len(),"invalid USN response length");
                let (next,rs)=records::parse(&buf[..used as usize])?;
                ensure!(next>at,"USN journal did not advance");
                for r in rs{
                    ensure!(r.usn>=at,"USN journal moved backwards");
                    if r.usn<current.next{paths.add(r)?;}
                }
                at=next;
            }
            ensure!(at>=current.next,"USN journal replay exceeds read budget");
            let missing=std::mem::take(&mut paths.missing);
            missing.resolve(w,current.volume,|p,structural|paths.mark_path(p,structural))?;
            Ok(paths.paths)
        }
    }
    use rusqlite::OptionalExtension;
    pub fn capture(root:&Path)->Result<Cursor>{Ok(Volume::open(root)?.query()?.0)}
    pub fn idle(w:&Workspace,db:&Index)->Result<bool>{
        let saved:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='ntfs_usn_cursor'",[],|r|r.get(0)).optional()?;
        let Some(saved)=saved else{return Ok(true);};
        let previous:Cursor=serde_json::from_str(&saved)?;
        match Volume::open(&w.root).and_then(|v|v.query()){
            Ok((current,first))=>Ok(previous==current&&previous.next>=first),
            Err(_)=>Ok(false),
        }
    }
    pub fn plan_client(w:&Workspace,db:&Index,requested:Scan,resume:bool)->Result<(Scan,Option<Cursor>)>{
        plan_with(w,db,requested,resume,|volume,previous,current|volume.changes_indexed(w,db,previous,current,Some(true)))
    }
    pub fn plan_backup(w:&Workspace,db:&Index,requested:Scan,resume:bool)->Result<(Scan,Option<Cursor>)>{
        plan_with(w,db,requested,resume,|volume,previous,current|volume.changes_indexed(w,db,previous,current,None))
    }
    pub fn plan_server(w:&Workspace,db:&Index,requested:Scan,resume:bool)->Result<(Scan,Option<Cursor>)>{
        plan_with(w,db,requested,resume,|volume,previous,current|volume.changes_indexed(w,db,previous,current,Some(false)))
    }
    pub fn plan(w:&Workspace,db:&Index,old:&Entries,requested:Scan,resume:bool)->Result<(Scan,Option<Cursor>)>{
        plan_with(w,db,requested,resume,|volume,previous,current|volume.changes(w,old,previous,current))
    }
    fn plan_with(w:&Workspace,db:&Index,requested:Scan,resume:bool,replay:impl FnOnce(&Volume,&Cursor,&Cursor)->Result<std::collections::BTreeMap<String,bool>>)->Result<(Scan,Option<Cursor>)>{
        let saved:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='ntfs_usn_cursor'",[],|r|r.get(0)).optional()?;
        let previous:Option<Cursor>=saved.as_deref().and_then(|s|serde_json::from_str(s).ok());
        let volume=match Volume::open(&w.root).and_then(|v|{let range=v.query()?;Ok((v,range))}){
            Ok(v)=>v,Err(e)=>{
                if saved.is_some(){eprintln!("USN journal unavailable; verifying workspace: {e:#}");}
                return Ok((if saved.is_some(){Scan::Full(true)}else{requested},None));
            },
        };
        let (volume,(current,first))=volume;
        if !resume{return Ok((requested,Some(current)));}
        let Some(previous)=previous else{
            if matches!(std::env::var("CLOUDSYNC_DOCUMENT_INDEXER_PIPE").as_deref(), Ok("1" | "2")) {
                eprintln!("USN JOURNAL enabled");
            }else{println!("USN JOURNAL enabled");}
            return Ok((Scan::Full(true),Some(current)));
        };
        if previous.volume!=current.volume||previous.root!=current.root||previous.journal!=current.journal||previous.next<first||previous.next>current.next{
            eprintln!("USN journal checkpoint expired or changed; verifying workspace");
            return Ok((Scan::Full(true),Some(current)));
        }
        let mut paths=if previous.next==current.next{std::collections::BTreeMap::new()}else{
            match replay(&volume,&previous,&current){
                Ok(p)=>p,Err(e)=>{eprintln!("USN replay requires directory verification: {e:#}");return Ok((Scan::Full(true),Some(current)));}
            }
        };
        if let Scan::Paths(observed)=requested{for(p,structural)in observed{*paths.entry(p).or_default()|=structural;}}
        if paths.len()>records::MAX_PATHS{return Ok((Scan::Full(true),Some(current)));}
        Ok((if paths.is_empty(){Scan::Unchanged}else{Scan::Paths(paths)},Some(current)))
    }
}
#[cfg(windows)]
pub fn capture(root:&std::path::Path)->Result<Cursor>{native::capture(root)}
pub fn plan_client(w:&Workspace,db:&Index,requested:Scan,resume:bool)->Result<(Scan,Option<Cursor>)>{
    #[cfg(windows)]{native::plan_client(w,db,requested,resume)}
    #[cfg(not(windows))]{let _=(w,db,resume);Ok((requested,None))}
}
pub fn plan_backup(w:&Workspace,db:&Index,requested:Scan,resume:bool)->Result<(Scan,Option<Cursor>)>{
    #[cfg(windows)]{native::plan_backup(w,db,requested,resume)}
    #[cfg(not(windows))]{let _=(w,db,resume);Ok((requested,None))}
}
pub fn plan_server(w:&Workspace,db:&Index,requested:Scan,resume:bool)->Result<(Scan,Option<Cursor>)>{
    #[cfg(windows)]{native::plan_server(w,db,requested,resume)}
    #[cfg(not(windows))]{let _=(w,db,resume);Ok((requested,None))}
}
pub fn idle(w:&Workspace,db:&Index)->Result<bool>{
    #[cfg(windows)]{native::idle(w,db)}
    #[cfg(not(windows))]{let _=(w,db);Ok(true)}
}
pub fn plan(w:&Workspace,db:&Index,old:&Entries,requested:Scan,resume:bool)->Result<(Scan,Option<Cursor>)>{
    #[cfg(windows)]{native::plan(w,db,old,requested,resume)}
    #[cfg(not(windows))]{let _=(w,db,old,resume);Ok((requested,None))}
}
pub fn save(db:&Index,cursor:Option<&Cursor>)->Result<()>{
    #[cfg(windows)]{
        if let Some(c)=cursor{
            db.db.execute("INSERT INTO meta VALUES ('ntfs_usn_cursor',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE meta.value<>excluded.value",[serde_json::to_string(c)?])?;
        }else{db.db.execute("DELETE FROM meta WHERE key='ntfs_usn_cursor'",[])?;}
    }
    #[cfg(not(windows))]let _=(db,cursor);
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    use cloudsync_base::model::Entry;
    use records::*;
    #[test]
    fn journal_record_parsing_and_bounds(){
        let mut b=vec![0u8;72];
        b[..8].copy_from_slice(&200i64.to_le_bytes());
        let r=&mut b[8..];r[..4].copy_from_slice(&64u32.to_le_bytes());r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&3u64.to_le_bytes());r[16..24].copy_from_slice(&2u64.to_le_bytes());
        r[24..32].copy_from_slice(&100i64.to_le_bytes());r[40..44].copy_from_slice(&0x100u32.to_le_bytes());
        r[56..58].copy_from_slice(&2u16.to_le_bytes());r[58..60].copy_from_slice(&60u16.to_le_bytes());r[60..62].copy_from_slice(&65u16.to_le_bytes());
        let (next,rs)=parse(&b).unwrap();assert_eq!(next,200);assert_eq!(rs.len(),1);assert_eq!(rs[0].name,"A");assert_eq!(rs[0].usn,100);
        assert!(parse(&b[..71]).is_err());
        let mut redacted=b.clone();redacted[64..68].fill(0);
        let (_,rs)=parse(&redacted).unwrap();assert_eq!(rs[0].id,3);assert_eq!(rs[0].parent,2);assert!(rs[0].name.is_empty());
        b[12]=3;assert!(parse(&b).is_err());
    }
    #[test]
    fn journal_rename_hardlinks_and_unrelated_paths(){
        let old=Entries::from([("dir".into(),Entry{kind:"dir".into(),file_key:"a:2".into(),..Entry::default()}),("dir/file".into(),Entry{kind:"file".into(),file_key:"a:3".into(),..Entry::default()}),("linked".into(),Entry{kind:"file".into(),file_key:"a:3".into(),..Entry::default()})]);
        let c=Cursor{volume:10,root:1,journal:1,next:200};let mut p=Paths::new(&old,&c).unwrap();
        p.add(Record{id:2,parent:1,usn:100,reason:0x2000,attrs:0x10,name:"moved".into()}).unwrap();
        p.add(Record{id:3,parent:99,usn:101,reason:1,attrs:0,name:"outside".into()}).unwrap();
        p.add(Record{id:99,parent:100,usn:102,reason:1,attrs:0,name:"unrelated".into()}).unwrap();
        p.add(Record{id:88,parent:1,usn:103,reason:0x100,attrs:0x10,name:".cloudsync-work".into()}).unwrap();
        assert_eq!(p.paths.len(),4);assert_eq!(p.paths.get("moved"),Some(&true));assert_eq!(p.paths.get("dir"),Some(&true));assert!(p.paths.contains_key("dir/file")&&p.paths.contains_key("linked"));
        assert!(p.add(Record{id:1,parent:9,usn:104,reason:0x2000,attrs:0x10,name:"root".into()}).is_err());
    }
    #[test]
    fn nameless_records_use_indexed_parents(){
        let old=Entries::from([("folder".into(),Entry{kind:"dir".into(),file_key:"a:2".into(),..Entry::default()}),("folder/file".into(),Entry{kind:"file".into(),file_key:"a:3".into(),..Entry::default()})]);
        let c=Cursor{volume:10,root:1,journal:1,next:200};
        let mut p=Paths::new(&old,&c).unwrap();
        p.add(Record{id:3,parent:2,usn:101,reason:1,attrs:0,name:String::new()}).unwrap();
        assert_eq!(p.paths.get("folder/file"),Some(&false));
        p.add(Record{id:4,parent:2,usn:102,reason:0x100,attrs:0,name:String::new()}).unwrap();
        p.add(Record{id:5,parent:999,usn:103,reason:0x100,attrs:0,name:String::new()}).unwrap();
        // Duplicate records coalesce; unrelated parents do not expand the work set.
        p.add(Record{id:4,parent:2,usn:104,reason:0x100,attrs:0,name:String::new()}).unwrap();
        assert_eq!(p.missing.count_for_test(),1);
    }
    #[cfg(windows)]
    #[test]
    fn ntfs_replay_when_volume_access_is_available(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");std::fs::create_dir(&root).unwrap();
        let w=Workspace::open(&root,&t.path().join("state")).unwrap();
        let db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
        std::fs::write(root.join("a"),b"before").unwrap();
        let (mode,cursor)=plan(&w,&db,&Entries::new(),Scan::Full(true),false).unwrap();
        let old=cloudsync_base::observer::scan(&w,&Entries::new(),mode).unwrap();save(&db,cursor.as_ref()).unwrap();
        if cursor.is_none(){
            assert_ne!(std::env::var("CLOUDSYNC_REQUIRE_USN_TEST").as_deref(),Ok("1"),"USN journal must be readable on this runner");
            eprintln!("NTFS USN journal not accessible to this process; full scan fallback active");return;
        }
        std::fs::rename(root.join("a"),root.join("b")).unwrap();std::fs::write(root.join("b"),b"after").unwrap();
        let (mode,_)=plan(&w,&db,&old,Scan::Full(true),true).unwrap();
        assert!(matches!(mode,Scan::Paths(_)),"expected NTFS replay, got {mode:?}");
        let next=cloudsync_base::observer::scan(&w,&old,mode).unwrap();
        assert_eq!(next,w.scan(&old,true).unwrap());
    }
}
