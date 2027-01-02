//! WPS Windows ordinary existing-file download replacement.
//! No filesystem target-ID CAS exists. Instead hold the exact old file,
//! prepare a same-parent no-replace stage with equivalent ACL, durably arm the
//! existing guard-only journal, move old by handle to a private own directory,
//! and publish new by kernel no-replace. No destructive recovery/replay.
//! On ambiguity retain pending, old and prospective new bytes. A successful
//! baseline transaction clears the pending row atomically, keeping the old
//! quarantine as historical recovery data. Process-level observation only:
//! no claim that Windows directory metadata is power-loss durable.
use super::*;
use cloudsync_base::managed_local_security as security;
#[cfg(test)] use std::io::Write;

const MAX_RECORD:usize=65536;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Fact{legacy:String,physical:String,acl:String,hash:String,size:u64,modified:u64}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RemoteRevision{
    pub(super) group:i64,pub(super) file:i64,pub(super) parent:i64,pub(super) version:i64,
    pub(super) stored_size:u64,pub(super) stored_sha1:String,pub(super) name:String,pub(super) mtime:i64,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Record{
    schema:u8,op:String,path:String,epoch:u64,phase:String,
    scope:String,transform:String,prior:Option<String>,
    parent_chain:Vec<(String,String,String)>,old:Fact,new_hash:String,new_size:u64,remote:RemoteRevision,
    stage:Option<Fact>,quarantine_directory:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]quarantine_old_acl:Option<String>,
}
impl Record{
    fn quarantined_old(&self)->Fact{
        let mut f=self.old.clone();
        if let Some(acl)=&self.quarantine_old_acl{f.acl=acl.clone();}
        f
    }
}
struct Names{active:PathBuf,stage:PathBuf,dir:PathBuf,old:PathBuf}
impl Names{
    fn new(w:&Workspace,path:&str,id:&str)->Result<Self>{
        ensure!(model::valid_path(path)&&id.len()==64&&id.bytes().all(|b|b.is_ascii_hexdigit()),"invalid WPS replacement scope");
        let active=w.path(path)?;
        let stage=active.parent().context("replacement parent absent")?.join(format!(".cloudsync-localapply-stage-{id}.tmp"));
        let dir=w.work.join(format!("wps-replace-{id}"));
        let old=dir.join("original");
        Ok(Self{active,stage,dir,old})
    }
}
fn absent(p:&Path)->bool{fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)}
pub(super) fn retained_error(e:anyhow::Error)->anyhow::Error{
    if e.downcast_ref::<crate::wps::startup::Fault>().is_some(){return e}
    e.context(crate::wps::startup::Fault{stage:crate::wps::startup::Stage::Synchronization,
        code:crate::wps::startup::Code::ReconciliationRequired,metadata_type:None})
}
fn fact(f:&mut ExclusiveStage,limit:u64)->Result<Fact>{
    let (legacy,physical)=seed_only_source_identity(f)?;
    let prior=f.metadata()?;let acl=security::acl_fingerprint_handle(f)?;
    let bytes=cloudsync_base::ordinary_file::copy_checked(&mut f.reader(),&mut std::io::sink(),limit)?;
    let after=f.metadata()?;
    ensure!(bytes.size==limit&&prior.len()==limit&&after.len()==limit&&prior.modified()?==after.modified()?
        &&seed_only_source_identity(f)?==(legacy.clone(),physical.clone())
        &&security::acl_fingerprint_handle(f)?==acl,"locked WPS replacement bytes/identity changed");
    let modified=after.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos().min(u64::MAX as u128) as u64;
    Ok(Fact{legacy,physical,acl,hash:bytes.digest,size:bytes.size,modified})
}
fn check_fact(f:&mut ExclusiveStage,path:&Path,want:&Fact)->Result<()>{
    seed_only_held_path_matches(f,path)?;
    // The same exclusive handle already verified the full digest; no other
    // opener can write/replace it. Recheck identity/extent/time/ACL without
    // needlessly rereading a potentially very large object at each barrier.
    let m=f.metadata()?;let modified=m.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos().min(u64::MAX as u128) as u64;
    ensure!(seed_only_source_identity(f)?==(want.legacy.clone(),want.physical.clone())&&m.len()==want.size
        &&modified==want.modified&&security::acl_fingerprint_handle(f)?==want.acl,"held replacement fact changed");
    seed_only_held_path_matches(f,path)
}
fn directory_full_id(file:&fs::File)->Result<String>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO};
    // File-only locked_id intentionally rejects directories. The existing
    // directory lease qualifies ordinary no-reparse directory attributes;
    // then take the complete native identity from that same held handle.
    let _=model::ordinary_handle_identity(file,true)?;
    use std::os::windows::fs::MetadataExt;
    ensure!(security::wps_replace_directory_attrs(file.metadata()?.file_attributes()),"unsafe WPS replacement directory attributes");
    let mut full:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,
        (&mut full as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&full.VolumeSerialNumber!=0&&full.FileId.Identifier!=[0;16],"replacement full directory identity unavailable");
    let id=full.FileId.Identifier.iter().map(|b|format!("{b:02x}")).collect::<String>();
    Ok(format!("{:016x}:{id}",full.VolumeSerialNumber))
}
struct HeldDirs(Vec<(PathBuf,fs::File,String,String)>);
impl HeldDirs{
    fn open(paths:&[&Path])->Result<Self>{
        let mut all=BTreeSet::new();
        for path in paths{
            security::local_ntfs(path)?;
            for p in path.ancestors().filter(|p|p.is_absolute()){all.insert(p.to_path_buf());}
        }
        ensure!(!all.is_empty()&&all.len()<=192,"WPS replacement parent scope bound");
        let mut out=Vec::new();
        for p in all{
            let f=security::wps_replace_directory_lease(&p)?;
            let id=directory_full_id(&f)?;let acl=security::wps_replace_directory_acl(&f)?;
            out.push((p,f,id,acl));
        }
        let this=Self(out);this.verify()?;Ok(this)
    }
    fn verify(&self)->Result<()>{
        for (p,f,id,acl) in &self.0{
            let named=security::wps_replace_directory_lease(p)?;
            ensure!(p.canonicalize()?==*p&&directory_full_id(f)?==*id&&security::wps_replace_directory_acl(f)?==*acl
                &&directory_full_id(&named)?==*id&&security::wps_replace_directory_acl(&named)?==*acl,
                "replacement held directory changed");
        }
        Ok(())
    }
    fn identities(&self)->Vec<(String,String,String)>{
        // Stable role/order and IDs; absolute local paths are not journal authority.
        self.0.iter().enumerate().map(|(i,(_,_,id,acl))|(i.to_string(),id.clone(),acl.clone())).collect()
    }
}
fn meta(db:&Connection,key:&str)->Result<String>{
    db.query_row("SELECT value FROM main.wps_meta WHERE key=?1 COLLATE BINARY",[key],|r|r.get(0)).context("replacement binding unavailable")
}
fn prior(db:&Connection,path:&str)->Result<Option<String>>{
    let prefix=format!("{path}/");
    let upper=format!("{path}0");
    ensure!(!db.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_base WHERE path >= ?1 AND path < ?2 AND path COLLATE BINARY!=?3 AND substr(path,1,length(?1)) COLLATE BINARY=?1)",
        params![prefix,upper,path],|r|r.get::<_,bool>(0))?,"replacement file baseline has descendants");
    Ok(db.query_row("SELECT data FROM main.wps_base WHERE path=?1 COLLATE BINARY",[path],|r|r.get(0)).optional()?)
}
fn record_bytes(r:&Record)->Result<Vec<u8>>{let b=serde_json::to_vec(r)?;ensure!(b.len()<=MAX_RECORD,"replacement record bound");Ok(b)}
fn begin(db:&mut Connection,r:&Record)->Result<()>{
    super::super::local_replace_guard::require_clear(db)?;
    ensure!(db.query_row("PRAGMA synchronous",[],|row|row.get::<_,i64>(0))?>=2,"replacement requires FULL SQLite sync");
    let tx=db.transaction()?;
    super::super::local_replace_guard::require_clear(&tx)?;
    let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE name='wps_local_replace_pending_v1')",[],|row|row.get(0))?;
    if !exists{
        tx.execute_batch(&format!("{};{};",super::super::local_replace_guard::PENDING_DDL,super::super::local_replace_guard::RECEIPT_DDL))?;
    }
    super::super::local_replace_guard::require_clear(&tx)?;
    ensure!(prior(&tx,&r.path)?==r.prior&&meta(&tx,"binding")?==r.scope&&meta(&tx,"transform_fingerprint")?==r.transform,
        "replacement baseline/scope changed before intent");
    ensure!(tx.execute("INSERT INTO main.wps_local_replace_pending_v1(op,path,epoch,record) VALUES(?1,?2,?3,?4)",
        params![r.op,r.path,r.epoch,record_bytes(r)?])?==1,"replacement intent not inserted");
    tx.commit()?;Ok(())
}
fn verify_record(db:&Connection,r:&Record)->Result<()>{
    ensure!(super::super::local_replace_guard::qualified_schema(db)?,"replacement journal schema changed");
    let actual:Option<(String,u64,Vec<u8>)>=db.query_row("SELECT path,epoch,record FROM main.wps_local_replace_pending_v1 WHERE op=?1 COLLATE BINARY",
        [&r.op],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
    ensure!(actual==Some((r.path.clone(),r.epoch,record_bytes(r)?))
        &&db.query_row("SELECT count(*) FROM main.wps_local_replace_pending_v1",[],|row|row.get::<_,u64>(0))?==1
        &&db.query_row("SELECT count(*) FROM main.wps_local_replace_receipt_v1",[],|row|row.get::<_,u64>(0))?==0
        &&prior(db,&r.path)?==r.prior&&meta(db,"binding")?==r.scope&&meta(db,"transform_fingerprint")?==r.transform,
        "replacement durable intent/baseline/scope changed");
    Ok(())
}
fn advance(db:&mut Connection,r:&mut Record,phase:&str,stage:Option<Fact>,directory:Option<String>,quarantine_old_acl:Option<String>)->Result<()>{
    let mut next=r.clone();next.epoch=next.epoch.checked_add(1).context("replacement epoch overflow")?;next.phase=phase.into();
    if let Some(stage)=stage{next.stage=Some(stage)}
    if let Some(directory)=directory{next.quarantine_directory=Some(directory)}
    if let Some(acl)=quarantine_old_acl{next.quarantine_old_acl=Some(acl)}
    let tx=db.transaction()?;verify_record(&tx,r)?;
    ensure!(tx.execute("UPDATE main.wps_local_replace_pending_v1 SET epoch=?1,record=?2 WHERE op=?3 AND epoch=?4 AND record=?5",
        params![next.epoch,record_bytes(&next)?,r.op,r.epoch,record_bytes(r)?])?==1,"replacement journal CAS changed");
    tx.commit()?;verify_record(db,&next)?;*r=next;Ok(())
}

// Retain the old writer only to construct legacy-journal recovery fixtures.
// Production replacements use the common native owned-stage journal.
#[cfg(test)]
pub(super) struct Published{
    r:Record,names:Names,parents:HeldDirs,private_dir:HeldDirs,
    old:ExclusiveStage,stage:ExclusiveStage,
}
#[cfg(test)]
impl Published{
    fn check(&mut self,w:&Workspace,authority:&impl Fn()->Result<()>)->Result<()>{
        w.verify()?;authority()?;self.parents.verify()?;self.private_dir.verify()?;
        security::private_dir(&self.names.dir)?;
        let dir=security::wps_replace_directory_lease(&self.names.dir)?;
        ensure!(self.r.quarantine_directory.as_deref()==Some(directory_full_id(&dir)?.as_str()),
            "replacement quarantine directory changed");
        let quarantined_old=self.r.quarantined_old();
        check_fact(&mut self.old,&self.names.old,&quarantined_old)?;
        check_fact(&mut self.stage,&self.names.active,self.r.stage.as_ref().context("replacement stage fact absent")?)?;
        ensure!(absent(&self.names.stage),"replacement stage name reoccupied");
        self.parents.verify()?;authority()?;Ok(())
    }
    pub(super) fn entry(&mut self,w:&Workspace,authority:&impl Fn()->Result<()>)->Result<Entry>{
        self.check(w,authority)?;
        let f=self.r.stage.as_ref().context("replacement stage absent")?;
        Ok(Entry{kind:"file".into(),hash:f.hash.clone(),size:f.size,modified:f.modified,file_key:f.legacy.clone(),..Entry::default()})
    }
    pub(super) fn commit(mut self,w:&Workspace,db:&mut Connection,baseline:&mut BTreeMap<String,Baseline>,value:Baseline,authority:&impl Fn()->Result<()>)->Result<()>{
        let result=(||->Result<()>{
            let entry=self.entry(w,authority)?;
            ensure!(self.r.phase=="published"&&value.local_entry()==entry&&value.group_id==self.r.remote.group
                &&value.remote_id==self.r.remote.file&&value.parent_id==self.r.remote.parent&&value.fver==self.r.remote.version
                &&value.remote_size==self.r.remote.stored_size&&value.fsha==self.r.remote.stored_sha1
                &&value.remote_name==self.r.remote.name&&value.remote_mtime==self.r.remote.mtime,
                "replacement proposed baseline differs from exact publication");
            let tx=db.transaction()?;verify_record(&tx,&self.r)?;
            self.check(w,authority)?;
            let data=serde_json::to_string(&value)?;
            let n=if let Some(old)=&self.r.prior{
                tx.execute("UPDATE main.wps_base SET data=?1 WHERE path=?2 COLLATE BINARY AND data=?3 COLLATE BINARY",params![data,self.r.path,old])?
            }else{
                tx.execute("INSERT INTO main.wps_base(path,data) VALUES(?1,?2)",params![self.r.path,data])?
            };
            ensure!(n==1,"replacement exact baseline CAS failed");
            // Exact pending clear and new baseline are one transaction. The
            // actual original remains in the unique private quarantine.
            ensure!(tx.execute("DELETE FROM main.wps_local_replace_pending_v1 WHERE op=?1 AND epoch=?2 AND record=?3",
                params![self.r.op,self.r.epoch,record_bytes(&self.r)?])?==1,"replacement exact pending clear failed");
            self.check(w,authority)?;
            tx.commit()?;
            baseline.insert(self.r.path.clone(),value);
            Ok(())
        })();
        result.map_err(retained_error)
    }
}

/// Legacy same-volume replacement fixture used only to exercise recovery
/// of existing old journal rows. No production writer or fallback may
/// create another payload inode through this path.
#[cfg(test)]
pub(super) fn publish(w:&Workspace,db:&mut Connection,baseline:&BTreeMap<String,Baseline>,path:&str,expected:&Entry,
    download:tempfile::NamedTempFile,hash:&str,size:u64,remote:RemoteRevision,authority:&impl Fn()->Result<()>,
    before_publish:impl FnOnce(&Path)->Result<()>)->Result<Published>{
    ensure!(expected.kind=="file"&&!expected.file_key.is_empty()&&remote.group>0&&remote.file>0&&remote.parent>=0&&remote.version>0,
        "replacement expected ordinary file/remote identity unavailable");
    w.verify()?;authority()?;
    let id=format!("{}{}",model::new_id(),model::new_id());let names=Names::new(w,path,&id)?;
    require_ordinary_download_destination(&names.active,expected)?;
    let parents=HeldDirs::open(&[names.active.parent().context("replacement parent missing")?,&w.work,&w.root,&w.state])?;
    let mut old=security::open_move_io(&names.active,false)?;
    let old_fact=fact(&mut old,expected.size)?;
    ensure!(old_fact.legacy==expected.file_key&&old_fact.hash==expected.hash&&old_fact.modified==expected.modified,
        "replacement original no longer matches scanned file");
    seed_only_held_path_matches(&old,&names.active)?;
    ensure!(absent(&names.stage)&&absent(&names.dir),"replacement own names occupied");
    let prior_raw=prior(db,path)?;
    let prior_parsed=prior_raw.as_ref().map(|s|serde_json::from_str::<Baseline>(s)).transpose()?;
    ensure!(prior_parsed.as_ref()==baseline.get(path),"replacement raw and memory baseline differ");
    let mut r=Record{schema:1,op:id,path:path.into(),epoch:1,phase:"planned".into(),
        scope:meta(db,"binding")?,transform:meta(db,"transform_fingerprint")?,prior:prior_raw,
        parent_chain:parents.identities(),old:old_fact,new_hash:hash.into(),new_size:size,remote,
        stage:None,quarantine_directory:None,quarantine_old_acl:None};
    parents.verify()?;w.verify()?;authority()?;
    begin(db,&r)?; // no workspace namespace mutation before durable intent
    let result=(||->Result<Published>{
        security::create_private(&names.dir)?;
        let private_dir=HeldDirs::open(&[&names.dir])?;
        security::private_dir(&names.dir)?;
        let qhandle=security::wps_replace_directory_lease(&names.dir)?;let qdir=directory_full_id(&qhandle)?;
        ensure!(qdir.split(':').next()==r.old.physical.split(':').next(),"replacement quarantine volume differs");
        advance(db,&mut r,"directory",None,Some(qdir),None)?;
        // Same parent preserves ordinary inheritance. Protected originals
        // require the exact privileged helper; unknown ACLs fail closed.
        let mut stage=if security::acl_is_protected(&old)?{
            security::create_private_replacement_io(&old,&names.stage)?
        }else{security::open_move_io(&names.stage,true)?};
        ensure!(security::acl_fingerprint_handle(&stage)?==r.old.acl,"replacement stage ACL differs; retain original");
        let actual=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(download.as_file())?,&mut stage.writer(),size)?;
        ensure!(actual.size==size&&actual.digest==hash,"replacement download staging differs");
        stage.sync_all()?;
        let staged=fact(&mut stage,size)?;
        ensure!(staged.hash==hash&&staged.acl==r.old.acl&&staged.physical!=r.old.physical&&staged.physical.split(':').next()==r.old.physical.split(':').next(),"replacement staged content/ACL/identity differs");
        advance(db,&mut r,"prepared",Some(staged),None,None)?;
        parents.verify()?;private_dir.verify()?;w.verify()?;authority()?;
        check_fact(&mut old,&names.active,&r.old)?;
        check_fact(&mut stage,&names.stage,r.stage.as_ref().context("staged fact absent")?)?;
        advance(db,&mut r,"quarantine_armed",None,None,None)?;
        parents.verify()?;private_dir.verify()?;authority()?;
        security::rename_locked(&old,&names.old)?;
        // Moving a file with an inherited DACL into the private quarantine
        // directory (protected 3-ACE DACL) causes NTFS to mark the file's DACL
        // protected while preserving its effective ACEs. Require private_file_locked
        // and persist the quarantined ACL if it changed.
        let quarantined_acl=security::acl_fingerprint_handle(&old)?;
        let quarantine_old_acl=if quarantined_acl!=r.old.acl{
            security::private_file_locked(&old)?;
            Some(quarantined_acl)
        }else{None};
        let mut expected_quarantined=r.old.clone();
        if let Some(acl)=&quarantine_old_acl{expected_quarantined.acl=acl.clone();}
        check_fact(&mut old,&names.old,&expected_quarantined)?;
        ensure!(absent(&names.active),"replacement old path already occupied; retain both");
        advance(db,&mut r,"publish_armed",None,None,quarantine_old_acl)?;
        parents.verify()?;private_dir.verify()?;authority()?;
        check_fact(&mut stage,&names.stage,r.stage.as_ref().context("staged fact absent")?)?;
        ensure!(absent(&names.active),"replacement destination appeared; retain both");
        before_publish(&names.active)?;
        // No ReplaceIfExists: a late file/dir/placeholder is never overwritten.
        security::rename_locked(&stage,&names.active)?;
        check_fact(&mut stage,&names.active,r.stage.as_ref().context("staged fact absent")?)?;
        advance(db,&mut r,"published",None,None,None)?;
        let mut published=Published{r,names,parents,private_dir,old,stage};
        published.check(w,authority)?;
        Ok(published)
    })();
    result.map_err(retained_error)
}
// Read-only pending recovery inspection. Only cold exact stopped state, never
// opens a provider or writable database. This is not permission to clear an
// intent, resume synchronization, move, delete or overwrite any file.
#[path="local_replace_recovery.rs"]
mod recovery;
pub(super) use recovery::{inspect_pending,settle_published};
#[cfg(test)]
mod tests{
    use super::*;
    const OLD:&[u8]=b"original local synthetic bytes";
    const NEW:&[u8]=b"new remote synthetic bytes";
    const LATE:&[u8]=b"late editor synthetic bytes";
    struct Fixture{_temp:tempfile::TempDir,w:Workspace,db:Connection,memory:BTreeMap<String,Baseline>,expected:Entry}
    impl Fixture{
        fn open()->Result<Self>{
            ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"owned replacement fixture USN admission required");
            let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;
            let local=root.join("root");let state=root.join("state");
            security::create_private(&local)?;security::create_private(&state)?;
            let w=Workspace::open(&local,&state)?;
            let active=w.root.join("a.bin");
            let mut old=security::open_move_io(&active,true)?;
            old.writer().write_all(OLD)?;old.sync_all()?;drop(old);
            let expected=w.inspect("a.bin",None,true)?;
            ensure!(expected.hash==blake3::hash(OLD).to_hex().as_str(),"fixture original differs");
            let base=Baseline{upload_revision:None,stored_codec:None,kind:"file".into(),hash:expected.hash.clone(),size:expected.size,
                local_mtime:expected.modified,local_file_key:expected.file_key.clone(),group_id:7,remote_id:9,parent_id:6,
                remote_name:"a.bin".into(),fver:1,remote_mtime:1,remote_size:OLD.len() as u64,fsha:String::new()};
            let db_path=w.state.join("replace-test.sqlite");
            let empty=security::open_move_io(&db_path,true)?;drop(empty);
            let db=Connection::open(&db_path)?;
            db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
                CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
                CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL) WITHOUT ROWID;
                INSERT INTO wps_meta VALUES('binding','synthetic'),('transform_fingerprint','off');")?;
            db.execute("INSERT INTO wps_base VALUES('a.bin',?1)",[serde_json::to_string(&base)?])?;
            let memory=BTreeMap::from([("a.bin".into(),base)]);
            Ok(Self{_temp:temp,w,db,memory,expected})
        }
        fn remote()->RemoteRevision{RemoteRevision{group:7,file:9,parent:6,version:2,stored_size:NEW.len() as u64,stored_sha1:String::new(),name:"a.bin".into(),mtime:2}}
        fn publish(&mut self,late:impl FnOnce(&Path)->Result<()>)->Result<Published>{
            let mut stage=tempfile::NamedTempFile::new_in(&self.w.work)?;
            stage.write_all(NEW)?;stage.as_file().sync_all()?;
            publish(&self.w,&mut self.db,&self.memory,"a.bin",&self.expected,stage,&blake3::hash(NEW).to_hex().to_string(),
                NEW.len() as u64,Self::remote(),&||Ok(()),late)
        }
        fn replacement_base(&self,p:&mut Published)->Result<Baseline>{
            let actual=p.entry(&self.w,&||Ok(()))?;
            let mut base=self.memory["a.bin"].clone();
            base.hash=actual.hash;base.size=actual.size;base.local_mtime=actual.modified;base.local_file_key=actual.file_key;
            base.fver=2;base.remote_mtime=2;base.remote_size=actual.size;Ok(base)
        }
        fn read_pending(&self)->Result<Record>{
            let raw:Vec<u8>=self.db.query_row("SELECT record FROM wps_local_replace_pending_v1",[],|r|r.get(0))?;
            Ok(serde_json::from_slice(&raw)?)
        }
        fn raw_baseline(&self)->Result<Option<String>>{prior(&self.db,"a.bin")}
    }

    #[test]
    fn wps_existing_download_replacement_normal_and_late_target_preserve_exact_bytes()->Result<()>{
        assert!(security::wps_replace_directory_attrs(0x10));
        assert!(!security::wps_replace_directory_attrs(0x410));
        assert!(!security::wps_replace_directory_attrs(0x400));
        assert!(!security::wps_replace_directory_attrs(0x80));
        {
            let f=Fixture::open()?;
            let lease=security::wps_replace_directory_lease(&f.w.root)?;
            let same=security::wps_replace_directory_lease(&f.w.root)?;
            assert_eq!(directory_full_id(&lease)?,directory_full_id(&same)?);
            assert_eq!(security::wps_replace_directory_acl(&lease)?,security::wps_replace_directory_acl(&same)?);
            let file=security::open_move_io(&f.w.root.join("a.bin"),false)?;
            assert!(directory_full_id(&file).is_err());
            assert!(security::wps_replace_directory_acl(&file).is_err());
            assert!(security::wps_replace_directory_lease(&f.w.root.join("a.bin")).is_err());
        }
        // Normal no-race branch: actual old/new held FileID, same-parent
        // DACL, full bytes, durable pending, baseline and retained old.
        let mut f=Fixture::open()?;let mut p=f.publish(|_|Ok(()))?;
        let old=p.names.old.clone();let original=p.r.old.clone();let new=p.r.stage.clone().context("stage missing")?;
        assert_ne!(original.physical,new.physical);
        let base=f.replacement_base(&mut p)?;
        p.commit(&f.w,&mut f.db,&mut f.memory,base.clone(),&||Ok(()))?;
        super::super::super::local_replace_guard::require_clear(&f.db)?;
        assert_eq!(fs::read(f.w.root.join("a.bin"))?,NEW);assert_eq!(fs::read(&old)?,OLD);
        let mut held=security::open_move_io(&old,false)?;assert_eq!(fact(&mut held,original.size)?,original);drop(held);
        let mut held=security::open_move_io(&f.w.root.join("a.bin"),false)?;assert_eq!(fact(&mut held,new.size)?,new);drop(held);
        assert_eq!(f.raw_baseline()?,Some(serde_json::to_string(&base)?));
        assert_eq!(f.memory["a.bin"],base);
        // Late same-name creator between last absence check and actual
        // no-replace syscall. Neither its FileID nor bytes may change.
        let mut f=Fixture::open()?;let before=f.raw_baseline()?;
        let mut late_fact=None;
        let error=f.publish(|path|{
            let mut new=security::open_move_io(path,true)?;
            new.writer().write_all(LATE)?;new.sync_all()?;
            late_fact=Some(fact(&mut new,LATE.len() as u64)?);Ok(())
        }).err().context("late target unexpectedly published")?;
        assert_eq!(error.downcast_ref::<crate::wps::startup::Fault>().map(|v|v.code),Some(crate::wps::startup::Code::ReconciliationRequired));
        let pending=f.read_pending()?;assert_eq!(pending.phase,"publish_armed");
        let names=Names::new(&f.w,&pending.path,&pending.op)?;
        assert_eq!(fs::read(&names.active)?,LATE);assert_eq!(fs::read(&names.old)?,OLD);assert_eq!(fs::read(&names.stage)?,NEW);
        let mut held=security::open_move_io(&names.active,false)?;
        assert_eq!(fact(&mut held,LATE.len() as u64)?,late_fact.context("late fact missing")?);drop(held);
        let mut held=security::open_move_io(&names.old,false)?;assert_eq!(fact(&mut held,pending.old.size)?,pending.old);drop(held);
        let stage=pending.stage.as_ref().context("pending stage absent")?;
        let mut held=security::open_move_io(&names.stage,false)?;assert_eq!(&fact(&mut held,stage.size)?,stage);drop(held);
        assert_eq!(f.raw_baseline()?,before);
        drop(f.db);
        f.db=Connection::open(f.w.state.join("replace-test.sqlite"))?;
        let err=super::super::super::local_replace_guard::require_sync_clear(&f.db).err().context("pending replacement did not block restart")?;
        assert_eq!(err.downcast_ref::<crate::wps::startup::Fault>().map(|v|v.code),Some(crate::wps::startup::Code::ReconciliationRequired));
        assert_eq!(f.raw_baseline()?,before);
        Ok(())
    }

    #[test]
    fn wps_existing_download_replacement_refuses_same_byte_identity_drift_and_retains_on_sql_change()->Result<()>{
        let mut f=Fixture::open()?;let before=f.raw_baseline()?;
        let original=f.w.root.join("original-parked.bin");let active=f.w.root.join("a.bin");
        fs::rename(&active,&original)?;
        let mut different=security::open_move_io(&active,true)?;different.writer().write_all(OLD)?;different.sync_all()?;drop(different);
        assert!(f.publish(|_|panic!("same-byte newcomer cannot publish")).is_err());
        assert_eq!(fs::read(&active)?,OLD);assert_eq!(fs::read(&original)?,OLD);
        assert_eq!(f.raw_baseline()?,before);
        super::super::super::local_replace_guard::require_clear(&f.db)?;
        // An exact raw baseline drift after real publication cannot clear
        // intent or adopt new bytes as confirmed. The own test changes only
        // its synthetic SQLite row; old/new physical data remain intact.
        let mut f=Fixture::open()?;let mut p=f.publish(|_|Ok(()))?;let intended=f.replacement_base(&mut p)?;
        let old=p.names.old.clone();let mut drift=f.memory["a.bin"].clone();drift.fver=99;
        let raw=serde_json::to_string(&drift)?;
        f.db.execute("UPDATE wps_base SET data=?1 WHERE path='a.bin'",[&raw])?;
        let err=p.commit(&f.w,&mut f.db,&mut f.memory,intended,&||Ok(())).err().context("drift silently settled")?;
        assert_eq!(err.downcast_ref::<crate::wps::startup::Fault>().map(|v|v.code),Some(crate::wps::startup::Code::ReconciliationRequired));
        assert_eq!(f.raw_baseline()?,Some(raw));assert_eq!(f.memory["a.bin"].fver,1);
        assert_eq!(fs::read(&old)?,OLD);assert_eq!(fs::read(f.w.root.join("a.bin"))?,NEW);
        assert_eq!(f.read_pending()?.phase,"published");
        assert!(super::super::super::local_replace_guard::require_sync_clear(&f.db).is_err());
        Ok(())
    }

    #[test]
    fn wps_existing_replacement_cold_pending_inspection_preserves_late_and_published_states()->Result<()>{
        assert!(recovery::resident_attrs(0x80));
        for flag in [0x40,0x400,0x1000,0x40000,0x400000]{assert!(!recovery::resident_attrs(flag));}
        // A new dedicated inspection fixture intentionally creates retained
        // state using the real product writer, then stops/reopens read-only.
        let mut late=Fixture::open()?;
        let err=late.publish(|path|{
            let mut f=security::open_move_io(path,true)?;
            f.writer().write_all(LATE)?;f.sync_all()?;Ok(())
        }).err().context("late target must remain held")?;
        assert!(err.downcast_ref::<crate::wps::startup::Fault>().is_some());
        let pending=late.read_pending()?;let names=Names::new(&late.w,&pending.path,&pending.op)?;
        let root=late.w.root.clone();let state=late.w.state.clone();
        drop(late.db);drop(late.w);
        let db=state.join("wps-sync.db");fs::rename(state.join("replace-test.sqlite"),&db)?;
        let raw=fs::read(&db)?;
        let result=inspect_pending(&root,&state,true,1024)?;
        assert_eq!(result["phase"],"publish_armed");
        assert_eq!(result["active"]["status"],"unknown_identity_retained");
        assert_eq!(result["download_stage"]["status"],"recorded_download");
        assert_eq!(result["original_quarantine"]["status"],"recorded_original");
        assert_eq!(result["already_published_candidate"],false);
        assert_eq!(result["settlement_enabled"],false);
        assert_eq!(fs::read(&db)?,raw);assert_eq!(fs::read(&names.active)?,LATE);
        assert_eq!(fs::read(&names.old)?,OLD);assert_eq!(fs::read(&names.stage)?,NEW);
        for leaf in ["wps-sync.db-wal","wps-sync.db-shm","wps-sync.db-journal"]{assert!(absent(&state.join(leaf)))}
        let side=state.join("wps-sync.db-wal");fs::write(&side,b"retained synthetic WAL")?;
        assert!(inspect_pending(&root,&state,true,1024).is_err());
        assert_eq!(fs::read(&side)?,b"retained synthetic WAL");assert_eq!(fs::read(&db)?,raw);

        let mut published=Fixture::open()?;
        let p=published.publish(|_|Ok(()))?;let old=p.names.old.clone();drop(p);
        let root=published.w.root.clone();let state=published.w.state.clone();
        drop(published.db);drop(published.w);
        let db=state.join("wps-sync.db");fs::rename(state.join("replace-test.sqlite"),&db)?;
        let raw=fs::read(&db)?;
        let result=inspect_pending(&root,&state,true,1024)?;
        assert_eq!(result["phase"],"published");assert_eq!(result["already_published_candidate"],true);
        assert_eq!(result["settlement_enabled"],false);
        assert_eq!(result["upload_history_provenance"],"upload_history_unqualified_retained");
        assert!(result["proposed_baseline_digest"].is_null());
        assert_eq!(result["active"]["status"],"recorded_download");
        assert_eq!(result["original_quarantine"]["status"],"recorded_original");
        assert_eq!(result["download_stage"]["status"],"absent");
        let limited=inspect_pending(&root,&state,true,1)?;
        assert_eq!(limited["already_published_candidate"],false);
        assert_eq!(limited["active"]["status"],"read_budget_exceeded");
        assert_eq!(fs::read(&db)?,raw);assert_eq!(fs::read(root.join("a.bin"))?,NEW);assert_eq!(fs::read(old)?,OLD);
        Ok(())
    }

    #[test]
    fn wps_existing_replacement_proposed_baseline_requires_exact_upload_history()->Result<()>{
        let mut f=Fixture::open()?;
        f.db.execute_batch(recovery::UPLOAD_DDL)?;
        let p=f.publish(|_|Ok(()))?;let pending=p.r.clone();let old=p.names.old.clone();drop(p);
        let root=f.w.root.clone();let state=f.w.state.clone();
        drop(f.db);drop(f.w);
        let db=state.join("wps-sync.db");fs::rename(state.join("replace-test.sqlite"),&db)?;
        let original=fs::read(&db)?;
        let no_history=inspect_pending(&root,&state,true,2048)?;
        assert_eq!(no_history["already_published_candidate"],true);
        assert_eq!(no_history["upload_history_provenance"],"exact_no_matching_revision");
        let none_digest=no_history["proposed_baseline_digest"].as_str().context("no-history proof absent")?.to_owned();
        assert!(cloudsync_base::ordinary_file::valid_digest(&none_digest));
        assert!(cloudsync_base::ordinary_file::valid_digest(no_history["observation_digest"].as_str().unwrap()));
        assert_eq!(no_history["operation"],pending.op);
        assert_eq!(fs::read(&db)?,original);

        let id="a".repeat(32);let dir=state.join("wps-upload-history-v1");security::create_private(&dir)?;
        let path=dir.join(format!("{id}.revision"));
        let mut archive=security::open_move_io(&path,true)?;archive.writer().write_all(NEW)?;archive.sync_all()?;drop(archive);
        let writer=Connection::open(&db)?;
        writer.execute("INSERT INTO wps_upload_revision VALUES(?1,'a.bin',7,6,'a.bin',9,1,?2,?3,9,2)",
            params![id,pending.new_hash,pending.new_size])?;drop(writer);
        let original=fs::read(&db)?;
        let qualified=inspect_pending(&root,&state,true,2048)?;
        assert_eq!(qualified["upload_history_provenance"],"confirmed_archive");
        assert_ne!(qualified["proposed_baseline_digest"],none_digest.as_str());
        assert_eq!(qualified["settlement_enabled"],false);
        assert_eq!(fs::read(&db)?,original);assert_eq!(fs::read(&path)?,NEW);
        let writer=Connection::open(&db)?;
        writer.execute("INSERT INTO wps_upload_revision VALUES(?1,'a.bin',7,6,'a.bin',9,1,?2,?3,NULL,NULL)",
            params!["b".repeat(32),pending.new_hash,pending.new_size])?;drop(writer);
        let original=fs::read(&db)?;
        let held=inspect_pending(&root,&state,true,2048)?;
        assert_eq!(held["upload_history_provenance"],"upload_history_unqualified_retained");
        assert!(held["proposed_baseline_digest"].is_null());
        assert_eq!(held["settlement_enabled"],false);
        assert_eq!(fs::read(&db)?,original);assert_eq!(fs::read(old)?,OLD);
        assert_eq!(fs::read(root.join("a.bin"))?,NEW);
        Ok(())
    }

    // Separate stopped settlement fixtures; earlier inspection and publication
    // fixtures remain unchanged. Create the index under the actual owned ACL
    // and exact production table shapes before publishing synthetic bytes.
    struct SettleFixture {
        _temp:tempfile::TempDir,root:PathBuf,state:PathBuf,db:PathBuf,
        names:Names,pending:Record,prior_raw:Option<String>,review:serde_json::Value,
        archive:Option<PathBuf>,
    }
    impl SettleFixture {
        fn open(with_archive:bool)->Result<Self>{
            let mut f=Fixture::open()?;
            let db=f.w.state.join("settle-test.sqlite");
            let empty=security::open_move_io(&db,true)?;drop(empty);
            let writer=Connection::open(&db)?;
            writer.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
                CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
                CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                INSERT INTO wps_meta VALUES('binding','synthetic'),('transform_fingerprint','off');")?;
            writer.execute_batch(recovery::UPLOAD_DDL)?;
            writer.execute("INSERT INTO wps_base VALUES('a.bin',?1)",[serde_json::to_string(&f.memory["a.bin"])?])?;
            f.db=writer;
            let prior_raw=f.raw_baseline()?;
            let p=f.publish(|_|Ok(()))?;let pending=p.r.clone();let names=Names::new(&f.w,&pending.path,&pending.op)?;drop(p);
            let archive=if with_archive {
                let id="a".repeat(32);let dir=f.w.state.join("wps-upload-history-v1");security::create_private(&dir)?;
                let path=dir.join(format!("{id}.revision"));
                let mut output=security::open_move_io(&path,true)?;output.writer().write_all(NEW)?;output.sync_all()?;drop(output);
                f.db.execute("INSERT INTO wps_upload_revision VALUES(?1,'a.bin',7,6,'a.bin',9,1,?2,?3,9,2)",
                    params![id,pending.new_hash,pending.new_size])?;
                Some(path)
            }else{None};
            let root=f.w.root.clone();let state=f.w.state.clone();
            drop(f.db);drop(f.w);
            let final_db=state.join("wps-sync.db");fs::rename(&db,&final_db)?;
            security::private_file(&final_db)?;
            let review=inspect_pending(&root,&state,true,4096)?;
            ensure!(review["already_published_candidate"]==true&&review["settlement_enabled"]==false,"fixture review unavailable");
            ensure!(review["upload_history_provenance"]==if with_archive{"confirmed_archive"}else{"exact_no_matching_revision"},"fixture provenance differs");
            Ok(Self{_temp:f._temp,root,state,db:final_db,names,pending,prior_raw,review,archive})
        }
        fn settle(&self,before_tx:impl FnOnce()->Result<()>,before_commit:impl FnOnce()->Result<()>,
            after_commit:impl FnOnce()->Result<()>)->Result<serde_json::Value>{
            let value=|key:&str|self.review[key].as_str().context("fixture review digest absent");
            recovery::settle_with_hooks(&self.root,&self.state,true,4096,recovery::Review{
                operation:value("operation")?,epoch:self.review["epoch"].as_u64().context("fixture epoch absent")?,
                pending:value("pending_digest")?,observation:value("observation_digest")?,proposed:value("proposed_baseline_digest")?},
                before_tx,before_commit,after_commit)
        }
        fn cold(&self)->Result<()>{
            for leaf in ["wps-sync.db-wal","wps-sync.db-shm","wps-sync.db-journal"]{
                ensure!(absent(&self.state.join(leaf)),"owned settlement fixture unexpectedly contains {leaf}");
            }
            Ok(())
        }
        // A normal SQLITE_OPEN_READ_ONLY connection on a WAL-mode DB may
        // open WAL/SHM sidecars. Test observations must not manufacture that
        // condition before the actual stopped settlement is exercised.
        fn read_index<T>(&self,read:impl FnOnce(&Connection)->Result<T>)->Result<T>{
            self.cold()?;
            let text=self.db.to_str().context("owned fixture DB path")?;
            let drive=text.strip_prefix(r"\\?\").unwrap_or(text);
            ensure!(drive.as_bytes().get(1)==Some(&b':')&&Path::new(drive).canonicalize()?==self.db,
                "owned fixture DB URI mapping changed");
            let mut uri=reqwest::Url::from_file_path(Path::new(drive)).map_err(|_|anyhow!("owned fixture DB URI unavailable"))?;
            uri.set_query(Some("mode=ro&immutable=1"));
            let db=Connection::open_with_flags(uri.as_str(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_URI)?;
            let result=read(&db);drop(db);self.cold()?;result
        }
        fn close_fixture_writer(&self,writer:Connection)->Result<()>{
            // The fault hooks deliberately change only this owned test DB.
            // Flush its WAL before closing; do not test the cold gate by
            // accidentally leaving observer/fixture-generated sidecars.
            let (busy,_,_):(i64,i64,i64)=writer.query_row("PRAGMA wal_checkpoint(TRUNCATE)",[],
                |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
            ensure!(busy==0,"owned fixture WAL checkpoint busy");
            drop(writer);self.cold()
        }
        fn rows(&self)->Result<(Option<String>,Option<Vec<u8>>)>{
            self.read_index(|db|{
                let pending=db.query_row("SELECT record FROM wps_local_replace_pending_v1",[],|r|r.get(0)).optional()?;
                Ok((prior(db,"a.bin")?,pending))
            })
        }
        fn physical(&self)->Result<()>{
            assert!(absent(&self.names.stage));
            self.physical_data()
        }
        fn physical_data(&self)->Result<()>{
            let quarantined_old=self.pending.quarantined_old();
            for (path,want) in [(&self.names.active,self.pending.stage.as_ref().context("fixture stage absent")?),(&self.names.old,&quarantined_old)]{
                let mut f=security::open_move_io(path,false)?;assert_eq!(&fact(&mut f,want.size)?,want);
            }
            if let Some(archive)=&self.archive{assert_eq!(fs::read(archive)?,NEW);}
            Ok(())
        }
        fn final_baseline(&self)->Result<()>{
            assert!(absent(&self.names.stage));
            self.final_baseline_data()
        }
        fn final_baseline_data(&self)->Result<()>{
            let (base,pending)=self.rows()?;assert!(pending.is_none());
            let raw=base.context("settlement baseline absent")?;
            assert_eq!(model::digest(raw.as_bytes()),self.review["proposed_baseline_digest"].as_str().unwrap());
            let actual:Baseline=serde_json::from_str(&raw)?;
            assert_eq!(actual.hash,self.pending.new_hash);assert_eq!(actual.fver,2);
            if self.archive.is_some(){
                let rev=actual.upload_revision.context("confirmed provenance lost")?;
                assert_eq!(rev.id,"a".repeat(32));assert_eq!(rev.hash,self.pending.new_hash);
            }else{assert!(actual.upload_revision.is_none());}
            self.read_index(|db|super::super::super::local_replace_guard::require_clear(db))?;
            self.physical_data()
        }
    }

    #[test]
    fn wps_published_settlement_exact_provenance_and_stale_review_refusal()->Result<()>{
        for has_archive in [false,true]{
            let f=SettleFixture::open(has_archive)?;
            let output=f.settle(||Ok(()),||Ok(()),||Ok(()))?;
            assert_eq!(output["status"],"settled_existing_publication");
            assert_eq!(output["files_mutated"],false);assert_eq!(output["provider_called"],false);
            f.final_baseline()?;
            let before=f.rows()?;
            assert!(f.settle(||panic!("stale review reached tx"),||Ok(()),||Ok(())).is_err());
            assert_eq!(f.rows()?,before);f.physical()?;
        }
        Ok(())
    }

    #[test]
    fn wps_published_settlement_commit_boundary_rollback_and_unknown()->Result<()>{
        let f=SettleFixture::open(true)?;let before=f.rows()?;
        assert_eq!(before.0,f.prior_raw);assert_eq!(before.1,Some(record_bytes(&f.pending)?));
        let reached=std::cell::Cell::new(false);
        let err=f.settle(||Ok(()),||{reached.set(true);bail!("fixture before commit")},||panic!("rollback reached commit")).err().context("rollback unexpectedly settled")?;
        assert!(reached.get()&&format!("{err:#}").contains("fixture before commit"),
            "precommit injection did not produce its intended error: {err:#}");
        assert_eq!(f.rows()?,before);f.physical()?;
        let f=SettleFixture::open(true)?;
        let reached=std::cell::Cell::new(false);
        let err=f.settle(||Ok(()),||Ok(()),||{reached.set(true);bail!("fixture response lost after commit")}).err().context("unknown unexpectedly reported success")?;
        assert!(reached.get(),"postcommit injection not reached: {err:#}");
        assert_eq!(err.downcast_ref::<crate::wps::startup::Fault>().map(|e|e.code),Some(crate::wps::startup::Code::ReconciliationRequired),"{err:#}");
        f.final_baseline()?;
        let after=f.rows()?;
        assert!(f.settle(||panic!("unknown replay reached tx"),||Ok(()),||Ok(())).is_err());
        assert_eq!(f.rows()?,after);f.physical()?;

        // A same-name unknown stage can appear despite the parent identity
        // lease. Before commit it causes rollback; after commit it causes
        // uncertain readback, never removal or a second settlement attempt.
        for after in [false,true]{
            let f=SettleFixture::open(false)?;let before=f.rows()?;
            let late=std::cell::RefCell::new(None);
            let create_late=||->Result<()>{
                let mut file=security::open_move_io(&f.names.stage,true)?;
                file.writer().write_all(LATE)?;file.sync_all()?;
                *late.borrow_mut()=Some(fact(&mut file,LATE.len() as u64)?);Ok(())
            };
            let result=if after{f.settle(||Ok(()),||Ok(()),create_late)}
                else{f.settle(||Ok(()),create_late,||panic!("late stage rollback reached commit"))};
            let err=result.err().context("late stage unexpectedly reported success")?;
            assert!(late.borrow().is_some(),"late stage injection not reached: {err:#}");
            assert_eq!(err.downcast_ref::<crate::wps::startup::Fault>().map(|e|e.code),Some(crate::wps::startup::Code::ReconciliationRequired),"{err:#}");
            if after {
                assert!(format!("{err:#}").contains("settlement outcome uncertain"),"{err:#}");
                f.final_baseline_data()?;
            }else{
                assert!(format!("{err:#}").contains("settlement rolled back"),"{err:#}");
                assert_eq!(f.rows()?,before);f.physical_data()?;
            }
            let current=f.rows()?;
            assert!(f.settle(||panic!("late stage retry reached tx"),||Ok(()),||Ok(())).is_err());
            assert_eq!(f.rows()?,current);
            let mut file=security::open_move_io(&f.names.stage,false)?;
            assert_eq!(fact(&mut file,LATE.len() as u64)?,late.into_inner().context("late stage hook absent")?);
            drop(file);assert_eq!(fs::read(&f.names.stage)?,LATE);f.physical_data()?;
        }
        Ok(())
    }

    #[test]
    fn wps_published_settlement_reviewed_identity_and_sql_drift_hold()->Result<()>{
        let f=SettleFixture::open(false)?;let before=f.rows()?;
        let parked=f.root.join("retained-published-copy.bin");fs::rename(&f.names.active,&parked)?;
        let mut newcomer=security::open_move_io(&f.names.active,true)?;newcomer.writer().write_all(NEW)?;newcomer.sync_all()?;
        let newcomer_fact=fact(&mut newcomer,NEW.len() as u64)?;drop(newcomer);
        assert!(f.settle(||panic!("identity drift reached tx"),||Ok(()),||Ok(())).is_err());
        assert_eq!(f.rows()?,before);
        let mut held=security::open_move_io(&f.names.active,false)?;assert_eq!(fact(&mut held,NEW.len() as u64)?,newcomer_fact);drop(held);
        let mut held=security::open_move_io(&parked,false)?;assert_eq!(fact(&mut held,NEW.len() as u64)?,*f.pending.stage.as_ref().unwrap());drop(held);
        assert_eq!(fs::read(&f.names.old)?,OLD);
        // Exact production DDL drift is distinct from changed row bytes.
        // First alter only our stopped meta table after the reviewed snapshot;
        // unchanged metadata/row values must not authorize a different table.
        let f=SettleFixture::open(false)?;let before=f.rows()?;
        let writer=Connection::open(&f.db)?;
        writer.execute_batch("ALTER TABLE wps_meta ADD COLUMN fixture_extra TEXT;")?;f.close_fixture_writer(writer)?;
        let raw=fs::read(&f.db)?;
        assert_eq!(f.rows()?,before);
        let e=f.settle(||panic!("altered meta schema reached writable tx"),||Ok(()),||Ok(())).err()
            .context("altered meta schema settled")?;
        assert!(format!("{e:#}").contains("baseline/meta table schema not qualified"),"{e:#}");
        assert_eq!(fs::read(&f.db)?,raw);assert_eq!(f.rows()?,before);f.physical()?;

        // Independently inject a base DDL change only after the reviewed
        // cold read and just before the real IMMEDIATE transaction. It must
        // fail at the transaction's schema gate, not at a changed row CAS.
        let f=SettleFixture::open(false)?;let before=f.rows()?;
        let schema=std::cell::RefCell::new(None);
        let result=f.settle(||{
            let writer=Connection::open(&f.db)?;
            writer.execute_batch("ALTER TABLE wps_base ADD COLUMN fixture_extra TEXT;")?;
            let sql:String=writer.query_row("SELECT sql FROM main.sqlite_master WHERE name='wps_base'",[],|r|r.get(0))?;
            assert!(sql.contains("fixture_extra"));f.close_fixture_writer(writer)?;
            *schema.borrow_mut()=Some(sql);assert_eq!(f.rows()?,before);Ok(())
        },||panic!("altered base schema reached commit"),||panic!("altered base schema committed"));
        let e=result.err().context("altered base schema settled")?;
        assert!(schema.borrow().is_some()&&format!("{e:#}").contains("baseline/meta table schema not qualified"),"{e:#}");
        let actual:String=f.read_index(|observer|Ok(observer.query_row("SELECT sql FROM main.sqlite_master WHERE name='wps_base'",[],|r|r.get(0))?))?;
        assert_eq!(actual,schema.into_inner().context("base DDL fault did not execute")?);
        assert_eq!(f.rows()?,before);f.physical()?;

        for drift in ["baseline","pending","history"]{
            let f=SettleFixture::open(true)?;
            let changed=std::cell::RefCell::new(None);
            let result=f.settle(||{
                let db=Connection::open(&f.db)?;
                match drift{
                    "baseline"=>{db.execute("UPDATE wps_base SET data=data||' ' WHERE path='a.bin'",[])?;},
                    "pending"=>{db.execute("UPDATE wps_local_replace_pending_v1 SET epoch=7 WHERE op=?1",[&f.pending.op])?;},
                    _=>{db.execute("UPDATE wps_upload_revision SET confirmed_ver=NULL WHERE id=?1",["a".repeat(32)])?;}
                }
                f.close_fixture_writer(db)?;*changed.borrow_mut()=Some(f.rows()?);Ok(())
            },||panic!("SQL drift reached commit"),||panic!("SQL drift committed"));
            let err=result.err().context("SQL drift unexpectedly settled")?;
            assert!(changed.borrow().is_some(),"SQL drift hook did not execute: {err:#}");
            assert_eq!(f.rows()?,changed.into_inner().context("SQL drift hook did not execute")?);
            f.physical()?;
        }
        Ok(())
    }
}