//! V2 single-inode Windows native Server absent-create route and isolated
//! private replacement prototype. New creation uses the tagged Index Pending,
//! exact identity/ACL and no-clobber move. General replacement remains unreleased.
//! No payload copy/hardlink; only bounded verification and durable metadata.
#![cfg(windows)]
use anyhow::{ensure,Context,Result};
#[cfg(test)] use anyhow::bail;
#[cfg(test)] use rusqlite::{Connection,OptionalExtension};
use serde::{Serialize,Deserialize};
use std::{fs::{self,File,OpenOptions},path::{Path,PathBuf},os::windows::fs::OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,DELETE,FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
use crate::{managed_local_security as security,upload_source::StableUploadSource};

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Witness{physical:String,size:u64,digest:String,acl:String}
#[cfg(test)]
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Intent{
    version:u32,id:String,root:String,root_id:String,source:String,target:String,history:String,
    new:Witness,old:Option<Witness>,
}
#[cfg(test)]
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum Position{Initial,Retired,Published}
#[cfg(test)]
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) enum Settlement{Committed,PreviouslyCommitted}
#[cfg(test)]
fn valid_leaf(s:&str)->bool{
    !s.is_empty()&&s.len()<=180&&s!="."&&s!=".."&&!s.ends_with(['.',' '])&&
        s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'|b'_'))
}
#[cfg(test)]
fn root_path(root:&Path)->Result<PathBuf>{
    security::private_dir(root)?;
    let path=root.canonicalize()?;
    ensure!(path==root,"v2 move directory must be a canonical private root");
    Ok(path)
}
#[cfg(test)]
fn validate(i:&Intent,root:&Path)->Result<()>{
    ensure!(i.version==2&&crate::model::valid_hash(&i.id),"invalid v2 intent identity");
    ensure!(root.to_str()==Some(i.root.as_str())&&security::identity(root,true)?==i.root_id,"v2 owner root changed");
    ensure!([&i.source,&i.target,&i.history].iter().all(|s|valid_leaf(s))&&
        !i.source.eq_ignore_ascii_case(&i.target)&&!i.source.eq_ignore_ascii_case(&i.history)&&
        !i.target.eq_ignore_ascii_case(&i.history),"v2 move names overlap or escape scope");
    ensure!(i.source==format!("upload-{}",i.id)&&i.history==format!("history-{}",i.id),
        "v2 move names not bound to upload");
    ensure!(i.new.physical.len()<=128&&crate::model::valid_hash(&i.new.digest)&&!i.new.acl.is_empty(),
        "invalid v2 new witness");
    if let Some(old)=&i.old{
        ensure!(old.physical!=i.new.physical&&old.physical.len()<=128&&
            crate::model::valid_hash(&old.digest)&&!old.acl.is_empty(),"invalid v2 predecessor");
    }
    Ok(())
}
#[cfg(test)]
fn shared_move_handle(p:&Path)->Result<(StableUploadSource,File)>{
    let held=StableUploadSource::open(p)?;
    let file=OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    security::locked_path_matches(&file,p)?;
    // Only private current-owner files in this primitive. A general Server
    // live target may have another ACL; don't change it or enable that route.
    security::private_file_locked(&file)?;
    held.verify_unchanged()?;
    Ok((held,file))
}
fn witness(file:&File)->Result<Witness>{
    let physical=security::locked_id(file)?;
    let acl=security::acl_fingerprint_handle(file)?;
    let size=file.metadata()?.len();
    let actual=crate::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(file)?,&mut std::io::sink(),size)?;
    ensure!(actual.size==size&&security::locked_id(file)?==physical&&security::acl_fingerprint_handle(file)?==acl,
        "v2 move file changed during observation");
    Ok(Witness{physical,size,digest:actual.digest,acl})
}
#[cfg(test)]
fn observe(path:&Path)->Result<Option<Witness>>{
    match fs::symlink_metadata(path){
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>Ok(None),
        Err(error)=>Err(error.into()),
        Ok(_) => {
            let (held,file)=shared_move_handle(path)?;
            let actual=witness(&file)?;
            held.verify_unchanged()?;
            Ok(Some(actual))
        }
    }
}
#[cfg(test)]
fn classify(root:&Path,intent:&Intent)->Result<Position>{
    validate(intent,root)?;
    let source=observe(&root.join(&intent.source))?;
    let target=observe(&root.join(&intent.target))?;
    let history=observe(&root.join(&intent.history))?;
    if source.as_ref()==Some(&intent.new)&&target==intent.old&&history.is_none(){return Ok(Position::Initial)}
    if source.as_ref()==Some(&intent.new)&&target.is_none()&&history==intent.old&&intent.old.is_some(){return Ok(Position::Retired)}
    if source.is_none()&&target.as_ref()==Some(&intent.new)&&history==intent.old{return Ok(Position::Published)}
    bail!("v2 upload state ambiguous, changed generation or unqualified data: preserve all")
}
#[cfg(test)]
fn move_exact(root:&Path,intent:&Intent,from:&Path,to:&Path,expected:&Witness)->Result<()>{
    root_path(root)?;validate(intent,root)?;
    let (held,file)=shared_move_handle(from)?;
    ensure!(witness(&file)?==*expected,"v2 physical generation changed before move");
    ensure!(fs::symlink_metadata(to).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "v2 destination occupied or uncertain");
    held.verify_unchanged()?;
    security::locked_path_matches(&file,from)?;validate(intent,root)?;
    // The existing native helper emits FileRenameInfo ReplaceIfExists=0.
    // It is safe on this nonexclusive identity handle; it verifies pathname
    // after the syscall. Another application's access is not disabled.
    security::rename_locked(&file,to)?;
    ensure!(witness(&file)?==*expected,"v2 moved bytes/ACL/gen changed; HOLD");
    security::locked_path_matches(&file,to)?;validate(intent,root)?;
    // Unknown sync/rename completion is not retried blindly. classify()
    // revalidates both exact physical identity and content before proceeding.
    crate::model::sync_dir(root)?;
    Ok(())
}
#[cfg(test)]
fn schema(db:&Connection)->Result<()>{
    // Use a durable transactional DB rather than a newly created sidecar
    // filename whose directory entry might not survive a Windows power loss.
    let synchronous:i64=db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
    let mode:String=db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
    ensure!(db.is_autocommit()&&db.path().is_some_and(|path|!path.is_empty())&&synchronous>=2&&
        matches!(mode.as_str(),"delete"|"truncate"|"persist"|"wal"),
        "v2 publication requires an on-disk FULL SQLite autocommit journal");
    db.execute_batch("CREATE TABLE IF NOT EXISTS server_single_stage_v2(id TEXT PRIMARY KEY,intent BLOB NOT NULL,receipt BLOB)")?;
    Ok(())
}
#[cfg(test)]
fn load(db:&Connection,id:&str)->Result<Option<(Intent,Option<Vec<u8>>)>>{
    let row:Option<(Vec<u8>,Option<Vec<u8>>)>=db.query_row("SELECT intent,receipt FROM server_single_stage_v2 WHERE id=?1",[id],
        |r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    row.map(|(blob,receipt)|Ok((serde_json::from_slice(&blob)?,receipt))).transpose()
}
#[cfg(test)]
fn prepare(db:&Connection,root:&Path,id:&str,target:&str,expected_size:u64,expected_digest:&str)->Result<Intent>{
    let root=root_path(root)?;
    schema(db)?;
    ensure!(crate::model::valid_hash(id)&&valid_leaf(target),"invalid v2 publication scope");
    let source=format!("upload-{id}");let history=format!("history-{id}");
    let new=observe(&root.join(&source))?.context("v2 original upload missing")?;
    let old=observe(&root.join(target))?;
    ensure!(new.size==expected_size&&new.digest==expected_digest,"v2 upload manifest differs");
    // Private ACL must already be correct, not rewritten. This narrow
    // qualification requires the same actual ACL as the private predecessor.
    if let Some(old)=&old{ensure!(old.acl==new.acl,"v2 target ACL differs; publication not qualified");}
    let intent=Intent{version:2,id:id.into(),root:root.to_str().context("non-UTF8 private root")?.into(),
        root_id:security::identity(&root,true)?,source,target:target.into(),history,new,old};
    validate(&intent,&root)?;
    ensure!(classify(&root,&intent)?==Position::Initial,"v2 fresh publication not initial");
    let blob=serde_json::to_vec(&intent)?;
    // create once; a previous/unknown generation is never silently rebound.
    db.execute("INSERT INTO server_single_stage_v2(id,intent) VALUES(?1,?2)",rusqlite::params![id,blob])?;
    Ok(intent)
}
#[cfg(test)]
fn recover(db:&Connection,root:&Path,id:&str,stop_after:Option<Position>)->Result<Settlement>{
    let root=root_path(root)?;schema(db)?;
    let (intent,receipt)=load(db,id)?.context("no durable v2 publication intent")?;
    validate(&intent,&root)?;
    ensure!(id==intent.id,"v2 durable upload id differs");
    if let Some(receipt)=receipt{
        // Durable commit receipt records the accepted generation. Later
        // independent edits are new changes; a retry must never overwrite them.
        ensure!(receipt==serde_json::to_vec(&intent.new)?,"v2 commit receipt inconsistent");
        return Ok(Settlement::PreviouslyCommitted)
    }
    let position=classify(&root,&intent)?;
    if stop_after==Some(position){bail!("fixture interrupted after {position:?}")}
    if position==Position::Initial{
        if let Some(old)=&intent.old{
            move_exact(&root,&intent,&root.join(&intent.target),&root.join(&intent.history),old)?;
            ensure!(classify(&root,&intent)?==Position::Retired,"v2 retired state not qualified");
            if stop_after==Some(Position::Retired){bail!("fixture interrupted after retirement")}
        }
        move_exact(&root,&intent,&root.join(&intent.source),&root.join(&intent.target),&intent.new)?;
    }else if position==Position::Retired{
        move_exact(&root,&intent,&root.join(&intent.source),&root.join(&intent.target),&intent.new)?;
    }
    ensure!(classify(&root,&intent)?==Position::Published,"v2 publish generation not qualified");
    if stop_after==Some(Position::Published){bail!("fixture interrupted after publication")}
    // Caller still needs real Server index transaction integration: this
    // isolated receipt never claims the legacy server revision committed.
    let receipt=serde_json::to_vec(&intent.new)?;
    ensure!(db.execute("UPDATE server_single_stage_v2 SET receipt=?1 WHERE id=?2 AND receipt IS NULL",
        rusqlite::params![receipt,id])?==1,"v2 settlement state changed");
    Ok(Settlement::Committed)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture()->Result<(tempfile::TempDir,PathBuf,Connection)>{
        let temporary=tempfile::tempdir()?;
        let root=temporary.path().canonicalize()?.join("private");
        security::create_private(&root)?;
        let root=root.canonicalize()?;
        let db=Connection::open(temporary.path().join("journal.db"))?;
        db.execute_batch("PRAGMA synchronous=FULL;PRAGMA journal_mode=DELETE;")?;
        Ok((temporary,root,db))
    }
    fn make(root:&Path,name:&str,bytes:&[u8])->Result<Witness>{
        let file=root.join(name);
        security::fixture_write_owned_file(&file,bytes)?;
        observe(&file)?.context("fixture data absent")
    }
    #[test]
    fn v2_move_recovery_no_clobber_and_receipt_preserve_old_inode()->Result<()>{
        for stop in [Position::Initial,Position::Retired,Position::Published]{
            let (_temporary,root,db)=fixture()?;
            let id="a".repeat(64);let stage=format!("upload-{id}");let history=format!("history-{id}");
            let old=make(&root,"target",b"old synthetic bytes")?;
            let new=make(&root,&stage,b"new synthetic bytes")?;
            let intent=prepare(&db,&root,&id,"target",new.size,&new.digest)?;
            assert!(recover(&db,&root,&id,Some(stop)).is_err());
            assert_eq!(classify(&root,&intent)?,stop);
            assert_eq!(recover(&db,&root,&id,None)?,Settlement::Committed);
            assert_eq!(observe(&root.join("target"))?,Some(new));
            assert_eq!(observe(&root.join(history))?,Some(old));
            assert!(!root.join(stage).exists());
            // Only final target and the old history inode; no input candidate.
            assert_eq!(fs::read_dir(&root)?.count(),2);
            fs::write(root.join("target"),b"third party postcommit edit")?;
            assert_eq!(recover(&db,&root,&id,None)?,Settlement::PreviouslyCommitted);
            assert_eq!(fs::read(root.join("target"))?,b"third party postcommit edit");
        }
        Ok(())
    }
    #[test]
    fn v2_move_shared_read_handle_keeps_working()->Result<()>{
        use std::io::Read;
        let (_temporary,root,db)=fixture()?;
        let id="d".repeat(64);let stage=format!("upload-{id}");
        let old=make(&root,"target",b"old read handle remains readable")?;
        let new=make(&root,&stage,b"new generation")?;
        let mut open=OpenOptions::new().read(true)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(root.join("target"))?;
        prepare(&db,&root,&id,"target",new.size,&new.digest)?;
        assert_eq!(recover(&db,&root,&id,None)?,Settlement::Committed);
        let mut bytes=Vec::new();open.read_to_end(&mut bytes)?;
        assert_eq!(bytes,b"old read handle remains readable");
        assert_eq!(observe(&root.join(format!("history-{id}")))?,Some(old));
        assert_eq!(observe(&root.join("target"))?,Some(new));
        Ok(())
    }
    #[test]
    fn v2_move_real_512mib_same_inode_no_second_stage()->Result<()>{
        use std::io::Write;
        let (_temporary,root,db)=fixture()?;
        let id="c".repeat(64);let stage=format!("upload-{id}");
        let target=root.join("target");let history=root.join(format!("history-{id}"));
        let path=root.join(&stage);
        security::fixture_write_owned_file(&path,b"")?;
        let mut file=OpenOptions::new().write(true).open(&path)?;
        let mut block=vec![0u8;1024*1024];
        let mut seed=0x7f43012bu32;
        let mut hash=blake3::Hasher::new();
        for _ in 0..512{
            for chunk in block.chunks_exact_mut(4){
                seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;
                chunk.copy_from_slice(&seed.to_le_bytes());
            }
            file.write_all(&block)?;hash.update(&block);
        }
        file.sync_all()?;drop(file);
        let physical=security::identity(&path,false)?;
        let expected=hash.finalize().to_hex().to_string();
        let old=make(&root,"target",b"last good synthetic predecessor")?;
        prepare(&db,&root,&id,"target",512*1024*1024,&expected)?;
        assert_eq!(recover(&db,&root,&id,None)?,Settlement::Committed);
        let new=observe(&target)?.context("v2 published data missing")?;
        assert_eq!(new.physical,physical);assert_eq!(new.digest,expected);assert_eq!(new.size,512*1024*1024);
        assert_eq!(observe(&history)?,Some(old));assert!(!path.exists());
        assert_eq!(fs::read_dir(&root)?.count(),2);
        Ok(())
    }
    #[test]
    fn v2_move_unknown_generation_refuses_without_deletion()->Result<()>{
        let (_temporary,root,db)=fixture()?;
        let id="b".repeat(64);let stage=format!("upload-{id}");let history=format!("history-{id}");
        let old=make(&root,"target",b"old")?;let new=make(&root,&stage,b"desired")?;
        prepare(&db,&root,&id,"target",new.size,&new.digest)?;
        assert!(recover(&db,&root,&id,Some(Position::Retired)).is_err());
        let foreign=make(&root,"target",b"desired")?;
        assert_ne!(foreign.physical,new.physical);
        assert!(recover(&db,&root,&id,None).is_err());
        assert_eq!(observe(&root.join(&stage))?,Some(new));
        assert_eq!(observe(&root.join(&history))?,Some(old));
        assert_eq!(observe(&root.join("target"))?,Some(foreign));
        assert_eq!(fs::read_dir(&root)?.count(),3);
        Ok(())
    }
}
// Production candidate for a new, previously absent native Server file.
// This type is persisted inside Index's tagged Pending, not a side marker.
// The existing receipt+index transaction settles it after verified move.
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewCreateIntent{
    version:u32,upload_id:String,target:String,root:String,root_id:String,
    work_id:String,parent_chain:Vec<(String,String)>,source:Witness,
    // Legacy v2 pending records predate state DB ownership. Their absent
    // field has canonical old serialization; new writes always set Some.
    #[serde(default,skip_serializing_if="Option::is_none")]
    source_owner:Option<super::server_upload_state::StageOwner>,
}
impl NewCreateIntent{
    fn stage_name(&self)->String{format!("single-stage-v2-{}",self.upload_id)}
    pub(crate) fn validate_receipt(&self,m:&crate::index::Mutation)->Result<()>{
        ensure!(self.version==2&&crate::model::valid_hash(&m.id)&&self.upload_id==m.id&&self.target==m.path&&
            m.entry.kind=="file"&&m.entry.valid()&&self.source.size==m.entry.size&&self.source.digest==m.entry.hash&&
            !self.root.is_empty()&&!self.root_id.is_empty()&&!self.work_id.is_empty()&&!self.source.physical.is_empty()&&!self.source.acl.is_empty(),
            "invalid v2 create receipt binding");
        Ok(())
    }
    fn upload_name(&self)->String{format!("upload-{}",self.upload_id)}
    fn verify_owner(&self,file:&File)->Result<()>{
        ensure!(security::locked_id(file)?==self.source.physical&&
            security::acl_fingerprint_handle(file)?==self.source.acl&&file.metadata()?.len()==self.source.size,
            "v2 publication owner or length differs");
        if let Some(owner)=&self.source_owner{owner.verify(file)?;}
        Ok(())
    }
    pub(crate) fn validate(&self,p:&crate::index::Pending)->Result<()>{
        let m=p.mutation.as_ref().context("v2 creation mutation missing")?;
        ensure!(self.version==2&&crate::model::valid_hash(&self.upload_id)&&self.upload_id==m.id&&
            self.target==m.path&&self.target==p.apply.path&&self.stage_name()==p.apply.stage&&p.apply.backup.is_empty()&&
            !p.apply.old.exists()&&p.apply.new.kind=="file"&&p.apply.new==m.entry&&
            self.source.size==m.entry.size&&self.source.digest==m.entry.hash&&
            !self.root.is_empty()&&!self.root_id.is_empty()&&!self.work_id.is_empty()&&
            !self.parent_chain.is_empty()&&self.parent_chain.len()<=256&&!self.source.physical.is_empty()&&
            !self.source.acl.is_empty(),"invalid v2 absent-create binding");
        Ok(())
    }
    fn paths(&self,w:&crate::model::Workspace)->Result<(PathBuf,PathBuf)>{
        w.verify()?;
        ensure!(w.root.to_str()==Some(self.root.as_str())&&security::identity(&w.root,true)?==self.root_id&&
            security::identity(&w.work,true)?==self.work_id,"v2 workspace generation changed");
        let target=w.path(&self.target)?;
        let actual=ordinary_parent_chain(w,&target)?;
        ensure!(actual==self.parent_chain,"v2 destination parent generation changed");
        Ok((w.work.join(self.upload_name()),target))
    }
}
fn ordinary_parent_chain(w:&crate::model::Workspace,target:&Path)->Result<Vec<(String,String)>>{
    use std::os::windows::fs::MetadataExt;
    let parent=target.parent().context("v2 target parent missing")?;
    let relative=parent.strip_prefix(&w.root)?;
    let mut directory=w.root.clone();
    let mut result=Vec::new();
    for part in std::iter::once(None).chain(relative.components().map(Some)){
        if let Some(part)=part{ensure!(matches!(part,std::path::Component::Normal(_)),"v2 parent escape");directory.push(part);}
        let m=fs::symlink_metadata(&directory)?;
        ensure!(m.is_dir()&&m.file_attributes()&0x400==0,"v2 creation parent must be ordinary, not an alias");
        result.push((directory.to_str().context("v2 parent Unicode unavailable")?.to_owned(),security::identity(&directory,true)?));
    }
    Ok(result)
}
fn shared_ordinary_move(p:&Path)->Result<(StableUploadSource,File)>{
    let held=StableUploadSource::open(p)?;
    let file=OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    security::locked_path_matches(&file,p)?;
    let _=security::locked_id(&file)?;
    // acl_fingerprint also validates current owner and readable group+DACL.
    let _=security::acl_fingerprint_handle(&file)?;
    held.verify_unchanged()?;
    Ok((held,file))
}
fn shared_ordinary_read(p:&Path)->Result<(StableUploadSource,File)>{
    let held=StableUploadSource::open(p)?;
    let file=held.open_reader()?;
    security::locked_path_matches(&file,p)?;
    let _=security::locked_id(&file)?;
    let _=security::acl_fingerprint_handle(&file)?;
    Ok((held,file))
}
fn observe_ordinary(path:&Path)->Result<Option<Witness>>{
    match fs::symlink_metadata(path){
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>Ok(None),
        Err(error)=>Err(error.into()),
        Ok(_)=>{
            let (held,file)=shared_ordinary_read(path)?;
            let actual=witness(&file)?;
            held.verify_unchanged()?;
            Ok(Some(actual))
        }
    }
}
pub(super) fn prepare_new_create(w:&crate::model::Workspace,p:&crate::index::Pending,manifest:&crate::model::Manifest,expected_owner:Option<&super::server_upload_state::StageOwner>)->Result<NewCreateIntent>{
    w.verify()?;
    let m=p.mutation.as_ref().context("v2 creation mutation missing")?;
    ensure!(crate::model::valid_hash(&m.id)&&p.apply.stage==format!("single-stage-v2-{}",m.id)&&
        !p.apply.old.exists()&&p.apply.new.kind=="file","v2 route is an absent-file creation only");
    let stage=w.work.join(format!("upload-{}",m.id));
    let target=w.path(&p.apply.path)?;
    ensure!(fs::symlink_metadata(&target).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "v2 creation target occupied or unknown");
    let (held,file)=shared_ordinary_move(&stage)?;
    expected_owner.context("v2 stage has no durable DB ownership")?.verify(&file)?;
    ensure!(manifest.valid()&&manifest.entry().same(&p.apply.new)&&held.len()==manifest.size,
        "v2 upload manifest differs");
    let physical=security::locked_id(&file)?;
    let acl=security::acl_fingerprint_handle(&file)?;
    use std::io::Read;
    let mut input=cloudsync_transfer_io::file::input(&file)?;
    let mut hash=blake3::Hasher::new();let mut chunk=Vec::new();
    for part in &manifest.chunks{
        chunk.resize(part.len as usize,0);input.read_exact(&mut chunk)?;
        ensure!(crate::model::digest(&chunk)==part.hash,"v2 upload chunk differs");
        hash.update(&chunk);
    }
    let mut probe=[0u8;1];
    ensure!(input.read(&mut probe)?==0&&hash.finalize().to_hex().as_str()==manifest.hash,
        "v2 complete upload digest differs");
    drop(input);
    let source=Witness{physical,size:manifest.size,digest:manifest.hash.clone(),acl};
    held.verify_unchanged()?;
    ensure!(security::locked_id(&file)?==source.physical&&security::acl_fingerprint_handle(&file)?==source.acl,
        "v2 upload identity/ACL changed during manifest read");
    // Old code created a new inherited current-owner candidate, then copied
    // the whole upload only if its owner/group/DACL exactly matched. Compare
    // against an empty security-only candidate instead; no payload copy.
    let acl_probe=tempfile::Builder::new().prefix("history-copy-v2-acl-")
        .make_in(&w.work,security::create_server_upload_candidate)?;
    ensure!(acl_probe.as_file().metadata()?.len()==0&&security::acl_fingerprint_handle(acl_probe.as_file())?==source.acl,
        "v2 upload ACL differs from the formerly required independent publication candidate");
    acl_probe.close().context("clean exact empty ACL probe before publication")?;
    let intent=NewCreateIntent{
        version:2,upload_id:m.id.clone(),target:m.path.clone(),
        root:w.root.to_str().context("v2 root Unicode unavailable")?.to_owned(),
        root_id:security::identity(&w.root,true)?,work_id:security::identity(&w.work,true)?,
        parent_chain:ordinary_parent_chain(w,&target)?,source,
        source_owner:Some(expected_owner.context("v2 stage has no durable DB ownership")?.clone()),
    };
    intent.validate(p)?;intent.paths(w)?;
    let parent=&intent.parent_chain.last().context("v2 parent identity missing")?.1;
    ensure!(intent.source.physical.split(':').next()==parent.split(':').next(),
        "v2 upload and target parent must share the same native volume");
    Ok(intent)
}
pub(crate) fn apply_new_create(w:&crate::model::Workspace,p:&crate::index::Pending,intent:&NewCreateIntent)->Result<()>{
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,FILE_READ_ATTRIBUTES,FILE_LIST_DIRECTORY};
    intent.validate(p)?;
    let (stage,target)=intent.paths(w)?;
    // Check occupancy before reading data. A same-name foreign file is
    // not a source candidate and its body must not be examined.
    let present=|path:&Path|->Result<bool>{match fs::symlink_metadata(path){
        Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into()),
    }};
    let(stage_present,target_present)=(present(&stage)?,present(&target)?);
    if !stage_present&&target_present{
        let (held,file)=shared_ordinary_read(&target)?;
        intent.verify_owner(&file)?;held.verify_unchanged()?;
        // Receipt path independently hashes exact target at commit.
        return Ok(())
    }
    ensure!(stage_present&&!target_present,
        "v2 create state ambiguous or foreign same-content target; preserve all");
    let parent=target.parent().context("v2 destination parent missing")?;
    let parent_handle=OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(parent)?;
    ensure!(crate::model::ordinary_handle_identity(&parent_handle,true)?==intent.parent_chain.last().context("v2 parent missing")?.1,
        "v2 destination parent changed");
    let (held,file)=shared_ordinary_move(&stage)?;
    intent.verify_owner(&file)?;
    ensure!(witness(&file)?==intent.source,"v2 upload generation changed before create");
    held.verify_unchanged()?;intent.paths(w)?;
    ensure!(fs::symlink_metadata(&target).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"v2 target occupied");
    security::rename_into_verified_directory(&file,&parent_handle,target.file_name().context("v2 leaf missing")?,
        &intent.source.physical,&intent.source.acl,&intent.parent_chain.last().context("v2 parent missing")?.1,None)?;
    security::locked_path_matches(&file,&target)?;
    intent.verify_owner(&file)?;
    intent.paths(w)?;
    crate::model::sync_dir(parent)?;
    Ok(())
}
pub(crate) struct CreateReadbackLease{
    held:StableUploadSource,file:File,intent:NewCreateIntent,
}
impl CreateReadbackLease{
    pub(crate) fn verify(&self,w:&crate::model::Workspace)->Result<()>{
        let (_,target)=self.intent.paths(w)?;
        security::locked_path_matches(&self.file,&target)?;
        self.held.verify_unchanged()?;
        self.intent.verify_owner(&self.file)?;
        // Independent final byte-domain proof, immediately before SQLite
        // receipt commit. Native generation stamps cannot detect every
        // shared mmap rewrite. Avoid pre-commit redundant earlier full reads.
        let hash=blake3::Hash::from_hex(&self.intent.source.digest)?;
        self.held.verify_no_body_content(crate::upload_source::ContentDigest::new(self.intent.source.size,hash))?;
        self.intent.paths(w)?;self.intent.verify_owner(&self.file)?;
        security::locked_path_matches(&self.file,&target)?;
        Ok(())
    }
}
pub(crate) fn verify_new_create(w:&crate::model::Workspace,p:&crate::index::Pending,intent:&NewCreateIntent,e:&crate::model::Entry)->Result<CreateReadbackLease>{
    intent.validate(p)?;
    let (stage,target)=intent.paths(w)?;
    ensure!(fs::symlink_metadata(&stage).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "v2 upload pathname was unexpectedly recreated; keep pending");
    let (held,file)=shared_ordinary_read(&target)?;
    intent.verify_owner(&file)?;held.verify_unchanged()?;intent.paths(w)?;
    ensure!(e.same(&p.apply.new)&&e.file_key==held.legacy_file_key(),
        "v2 index readback does not match the exact published inode and bytes");
    Ok(CreateReadbackLease{held,file,intent:intent.clone()})
}
