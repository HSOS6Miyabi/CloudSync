// Detached first-step qualification journal contract. Dedicated private DB
// only; not the product draft or ordinary Direct index. No provider access,
// no request dispatch, no observed settlement, no cleanup or retry route.
use super::{Scope,ProbeIntent,Expectation,Condition,put,BODY1,hex,digest,seal};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,DropBehavior,Transaction,TransactionBehavior};
use serde::Serialize;

const MAX_RAW:usize=32*1024;
const DDL:&str="CREATE TABLE cs_s3_qualification_attempt_v1(slot INTEGER PRIMARY KEY CHECK(slot=1),scope_raw BLOB NOT NULL,intent_raw BLOB NOT NULL,intent_digest TEXT NOT NULL,nonce TEXT NOT NULL,probe_key TEXT NOT NULL,census_receipt TEXT NOT NULL,phase TEXT NOT NULL CHECK(phase IN ('prepared','armed')),request_raw BLOB,request_digest TEXT)";
fn raw<T:Serialize>(v:&T)->Result<Vec<u8>>{
    let b=serde_json::to_vec(v)?;ensure!(!b.is_empty()&&b.len()<=MAX_RAW,"qualification journal record extent");Ok(b)
}
fn checked(raw:&[u8],d:&str)->Result<()>{
    ensure!(!raw.is_empty()&&raw.len()<=MAX_RAW&&hex(d,64)&&digest(raw)==d,"qualification journal raw digest mismatch");Ok(())
}
fn schema(db:&Connection,empty:bool)->Result<()>{
    let mut s=db.prepare("PRAGMA database_list")?;
    let names=s.query_map([],|r|r.get::<_,String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(names.iter().any(|n|n=="main")&&names.iter().all(|n|n=="main"||n=="temp"),"attached qualification DB refused");
    let temp:i64=db.query_row("SELECT count(*) FROM sqlite_temp_master",[],|r|r.get(0))?;
    let writable:i64=db.query_row("PRAGMA writable_schema",[],|r|r.get(0))?;
    let count:i64=db.query_row("SELECT count(*) FROM main.sqlite_schema",[],|r|r.get(0))?;
    ensure!(temp==0&&writable==0,"qualification connection not isolated");
    if empty{ensure!(count==0,"qualification DB already has schema; no reinitialize");return Ok(())}
    let exact:i64=db.query_row("SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name='cs_s3_qualification_attempt_v1' AND tbl_name=name AND sql=?1",[DDL],|r|r.get(0))?;
    ensure!(count==1&&exact==1,"qualification schema not exact");Ok(())
}
fn write<T>(db:&mut Connection,action:impl FnOnce(&Transaction<'_>)->Result<T>)->Result<T>{
    ensure!(db.is_autocommit(),"qualification outer transaction refused");
    let sync:i64=db.query_row("PRAGMA main.synchronous",[],|r|r.get(0))?;
    let journal:String=db.query_row("PRAGMA main.journal_mode",[],|r|r.get(0))?;
    ensure!(sync>=2&&journal=="delete","qualification requires FULL rollback journal");
    let mut tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match action(&tx){
        Ok(v)=>{tx.set_drop_behavior(DropBehavior::Ignore);tx.commit().context("qualification commit uncertain; inspect only, do not retry")?;Ok(v)}
        Err(e)=>{tx.set_drop_behavior(DropBehavior::Ignore);match tx.rollback(){
            Ok(())=>Err(e.context("qualification transaction rolled back")),
            Err(r)=>Err(e.context(format!("qualification rollback uncertain: {r}; discard connection, inspect only, do not retry"))),
        }}
    }
}
#[derive(Debug,Eq,PartialEq)]
enum Phase{PreparedNoDispatch,ArmedHold}
#[derive(Debug)]
struct Observation{phase:Phase, intent_digest:String, request_digest:Option<String>}
struct Row{
    scope:Vec<u8>,intent:Vec<u8>,intent_digest:String,nonce:String,key:String,census:String,
    phase:String,request:Option<Vec<u8>>,request_digest:Option<String>,
}
fn read_row(db:&Connection,current:&Scope,reviewed:&str)->Result<(Row,ProbeIntent)>{
    current.validate()?;
    ensure!(hex(reviewed,64),"reviewed qualification intent digest invalid");
    let count:i64=db.query_row("SELECT count(*) FROM main.cs_s3_qualification_attempt_v1",[],|r|r.get(0))?;
    let bounded:i64=db.query_row("SELECT count(*) FROM main.cs_s3_qualification_attempt_v1 WHERE slot=1
        AND typeof(scope_raw)='blob' AND length(scope_raw) BETWEEN 1 AND ?1
        AND typeof(intent_raw)='blob' AND length(intent_raw) BETWEEN 1 AND ?1
        AND typeof(intent_digest)='text' AND length(CAST(intent_digest AS BLOB))=64
        AND typeof(nonce)='text' AND length(CAST(nonce AS BLOB))=32
        AND typeof(probe_key)='text' AND length(CAST(probe_key AS BLOB)) BETWEEN 1 AND 512
        AND typeof(census_receipt)='text' AND length(CAST(census_receipt AS BLOB))=64
        AND typeof(phase)='text' AND length(CAST(phase AS BLOB)) BETWEEN 5 AND 8
        AND ((phase='prepared' AND request_raw IS NULL AND request_digest IS NULL)
         OR (phase='armed' AND typeof(request_raw)='blob' AND length(request_raw) BETWEEN 1 AND ?1
          AND typeof(request_digest)='text' AND length(CAST(request_digest AS BLOB))=64))",
        [MAX_RAW as i64],|r|r.get(0))?;
    ensure!(count==1&&bounded==1,"qualification journal stored shape/extent");
    let row=db.query_row("SELECT scope_raw,intent_raw,intent_digest,nonce,probe_key,census_receipt,phase,request_raw,request_digest FROM main.cs_s3_qualification_attempt_v1 WHERE slot=1",[],|r|Ok(Row{
        scope:r.get(0)?,intent:r.get(1)?,intent_digest:r.get(2)?,nonce:r.get(3)?,key:r.get(4)?,
        census:r.get(5)?,phase:r.get(6)?,request:r.get(7)?,request_digest:r.get(8)?}))?;
    checked(&row.intent,&row.intent_digest)?;
    ensure!(row.scope==raw(current)?&&row.intent_digest==reviewed&&hex(&row.nonce,32)&&hex(&row.census,64)
        &&row.key==current.key(&row.nonce),"qualification current scope/nonce/predecessor changed");
    // Reconstruct only equality against the independent current scope and
    // exact reviewed historical digest. Never deserialize stored owner authority.
    let intent=ProbeIntent{scope:current.clone(),nonce:row.nonce.clone(),key:row.key.clone(),census_prefix:current.prefix(),census_receipt:row.census.clone()};
    ensure!(raw(&intent)?==row.intent&&intent.digest()?==row.intent_digest,"qualification canonical intent differs");
    match row.phase.as_str(){
        "prepared"=>ensure!(row.request.is_none()&&row.request_digest.is_none(),"prepared request not absent"),
        "armed"=>{
            let request=put(&row.key,Condition::Absent,BODY1);
            let want=raw(&request)?;
            let actual=row.request.as_deref().context("armed request missing")?;
            let seal=row.request_digest.as_deref().context("armed request digest missing")?;
            checked(actual,seal)?;
            ensure!(actual==want,"armed request not exact");
        }
        _=>anyhow::bail!("qualification phase unknown"),
    }
    Ok((row,intent))
}
fn prepare(db:&mut Connection,current:&Scope,intent:&ProbeIntent,reviewed:&str)->Result<()>{
    current.validate()?;
    ensure!(&intent.scope==current&&intent.digest()?==reviewed&&hex(reviewed,64)
        &&hex(&intent.nonce,32)&&hex(&intent.census_receipt,64)&&intent.census_prefix==current.prefix()&&intent.key==current.key(&intent.nonce),"qualification intent/current mismatch");
    let scope=raw(current)?;let intent_raw=raw(intent)?;
    write(db,|tx|{
        schema(tx,true)?;
        tx.execute_batch(DDL)?;
        ensure!(tx.execute("INSERT INTO main.cs_s3_qualification_attempt_v1 VALUES(1,?1,?2,?3,?4,?5,?6,'prepared',NULL,NULL)",
            params![scope,intent_raw,reviewed,intent.nonce,intent.key,intent.census_receipt])?==1,"qualification prepare insert");
        schema(tx,false)?;
        let(row,_)=read_row(tx,current,reviewed)?;
        ensure!(row.phase=="prepared","qualification prepare readback");Ok(())
    })
}
// A model-only permit analogue returned only after a natural durable commit.
// It never dispatches a request and cannot be recreated by read-only inspect.
struct ArmedTicket{request:Expectation,intent_digest:String,request_digest:String}
fn arm_first(db:&mut Connection,current:&Scope,reviewed:&str,after_commit:impl FnOnce()->Result<()>)->Result<ArmedTicket>{
    let ticket=write(db,|tx|{
        schema(tx,false)?;
        let(row,intent)=read_row(tx,current,reviewed)?;
        ensure!(row.phase=="prepared","qualification already armed; inspect only, no replay");
        let request=put(&intent.key,Condition::Absent,BODY1);
        let request_raw=raw(&request)?;let request_digest=seal(&request)?;
        ensure!(tx.execute("UPDATE main.cs_s3_qualification_attempt_v1 SET phase='armed',request_raw=?1,request_digest=?2
          WHERE slot=1 AND scope_raw=?3 AND intent_raw=?4 AND intent_digest=?5 AND nonce=?6 AND probe_key=?7
            AND census_receipt=?8 AND phase='prepared' AND request_raw IS NULL AND request_digest IS NULL",
            params![request_raw,request_digest,row.scope,row.intent,row.intent_digest,row.nonce,row.key,row.census])?==1,
            "qualification prepared→armed CAS lost");
        let(armed,_)=read_row(tx,current,reviewed)?;
        ensure!(armed.phase=="armed"&&armed.request_digest.as_deref()==Some(request_digest.as_str()),"qualification armed readback mismatch");
        Ok(ArmedTicket{request,intent_digest:reviewed.into(),request_digest})
    })?;
    after_commit().context("qualification arm result unknown; inspect only, do not retry")?;
    Ok(ticket)
}
fn inspect(db:&Connection,current:&Scope,reviewed:&str)->Result<Observation>{
    ensure!(db.is_autocommit(),"qualification outer transaction refused");
    let mut tx=db.unchecked_transaction()?;
    let result=(||->Result<Observation>{
        schema(&tx,false)?;
        let(row,_)=read_row(&tx,current,reviewed)?;
        Ok(Observation{phase:if row.phase=="prepared"{Phase::PreparedNoDispatch}else{Phase::ArmedHold},
            intent_digest:row.intent_digest,request_digest:row.request_digest})
    })();
    tx.set_drop_behavior(DropBehavior::Ignore);
    tx.rollback().context("qualification read close uncertain; discard connection")?;
    result
}

#[cfg(all(test,windows))]
mod tests{
    use super::*;
    use cloudsync_base::managed_local_security as security;
    use rusqlite::OpenFlags;
    use std::{fs::{self,File,OpenOptions},io::Read,path::{Path,PathBuf},os::windows::fs::{MetadataExt,OpenOptionsExt}};
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};
    fn h(c:char)->String{c.to_string().repeat(64)}
    fn scope()->Scope{
        let mut s=Scope{draft_scope_digest:h('a'),root_identity_digest:h('b'),state_identity_digest:h('c'),
            held_lock_scope_digest:h('d'),destination_digest:h('e'),operator_session_digest:h('f'),
            binding_digest:h('1'),repo_id:h('2'),operator_root:"/fixture-only/".into(),
            owner_key:String::new(),owner_record_digest:h('3'),owner_etag:"\"owner\"".into()};
        s.owner_key=s.owner();s
    }
    fn pending(s:&Scope)->Result<ProbeIntent>{
        let nonce="5".repeat(32);
        let census=super::super::FreshCensus{scope_digest:seal(s)?,listed_prefix:s.prefix(),list_complete:true,continuation:None,keys:vec![s.owner()],
            probe_key:s.key(&nonce),probe_absent:true,observation_receipt_digest:h('4')};
        ProbeIntent::plan(s,s,&nonce,&census)
    }
    struct Fixture{_temp:tempfile::TempDir,path:PathBuf}
    impl Fixture{
        fn new()->Result<Self>{
            let t=tempfile::tempdir()?;let dir=t.path().canonicalize()?.join("private");
            security::create_private(&dir)?;
            let path=dir.join("qualification.sqlite");
            let f=security::open_move_locked(&path,true)?;security::private_file_locked(&f)?;drop(f);
            Ok(Self{_temp:t,path})
        }
        fn writer(&self)->Result<Connection>{
            let db=Connection::open_with_flags(&self.path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;Ok(db)
        }
        fn reader(&self)->Result<(File,Connection)>{
            self.cold()?;
            let m=fs::symlink_metadata(&self.path)?;
            ensure!(m.is_file()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0
                &&m.len()>=100&&m.len()<=4*1024*1024,"fixture cold database extent/attributes");
            let mut f=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&self.path)?;
            security::private_file_locked(&f)?;security::locked_path_matches(&f,&self.path)?;
            let id=security::locked_id(&f)?;
            ensure!(security::identity(&self.path,false)?==id&&f.metadata()?.len()==m.len()
                &&f.metadata()?.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"fixture cold database identity changed");
            let mut header=[0u8;100];f.read_exact(&mut header)?;
            ensure!(&header[..16]==b"SQLite format 3\0"&&header[18]==1&&header[19]==1,
                "fixture cold rollback-format SQLite required");
            let text=self.path.to_str().context("local fixture path")?;
            let drive=text.strip_prefix(r"\\?\").unwrap_or(text);
            ensure!(Path::new(drive).canonicalize()?==self.path,"fixture URI changed");
            let mut uri=reqwest::Url::from_file_path(Path::new(drive)).map_err(|_|anyhow::anyhow!("fixture URI"))?;
            uri.set_query(Some("mode=ro&immutable=1"));
            let db=Connection::open_with_flags(uri.as_str(),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI)?;
            self.cold()?;
            ensure!(security::locked_id(&f)?==id&&security::identity(&self.path,false)?==id&&f.metadata()?.len()==m.len(),"fixture cold database changed");
            Ok((f,db))
        }
        fn cold(&self)->Result<()>{
            ensure!(fs::read_dir(self.path.parent().context("fixture parent")?)?.count()==1,"fixture sidecar unexpectedly present");Ok(())
        }
    }
    #[test]
    fn direct_s3_qualification_durable_arm_cold_reopen_no_ticket_replay()->Result<()>{
        let f=Fixture::new()?;let current=scope();
        let reviewed={
            let intent=pending(&current)?;let reviewed=intent.digest()?;
            let mut db=f.writer()?;prepare(&mut db,&current,&intent,&reviewed)?;
            assert!(prepare(&mut db,&current,&intent,&reviewed).is_err());
            reviewed
        }; // no ProbeIntent survives the first process-shaped scope
        f.cold()?;let before=fs::read(&f.path)?;
        {
            let (_held,ro)=f.reader()?;
            let got=inspect(&ro,&current,&reviewed)?;
            assert_eq!(got.phase,Phase::PreparedNoDispatch);assert_eq!(got.intent_digest,reviewed);
            assert!(got.request_digest.is_none());
        }
        f.cold()?;assert_eq!(fs::read(&f.path)?,before);
        {
            let mut db=f.writer()?;
            let error=arm_first(&mut db,&current,&reviewed,||anyhow::bail!("owned lost ticket result"))
                .err().context("lost arm result returned ticket")?;
            assert!(format!("{error:#}").contains("inspect only, do not retry"));
        }
        f.cold()?;let armed=fs::read(&f.path)?;
        {
            let (_held,ro)=f.reader()?;
            let got=inspect(&ro,&current,&reviewed)?;
            assert_eq!(got.phase,Phase::ArmedHold);assert!(got.request_digest.is_some());
            let mut stale=current.clone();stale.draft_scope_digest=h('9');
            assert!(inspect(&ro,&stale,&reviewed).is_err());
            assert!(inspect(&ro,&current,&h('9')).is_err());
        }
        f.cold()?;assert_eq!(fs::read(&f.path)?,armed);
        {
            let mut db=f.writer()?;
            assert!(arm_first(&mut db,&current,&reviewed,||panic!("replay commit")).is_err());
        }
        f.cold()?;assert_eq!(fs::read(&f.path)?,armed);
        // A WAL-mode header in this owned negative fixture must be refused
        // before immutable SQLite could ignore unobserved recovery state.
        let mut wal_header=armed.clone();wal_header[18]=2;wal_header[19]=2;
        fs::write(&f.path,&wal_header)?;
        let e=f.reader().err().context("fixture WAL header admitted")?;
        assert!(format!("{e:#}").contains("cold rollback-format"));
        f.cold()?;assert_eq!(fs::read(&f.path)?,wal_header);
        fs::write(&f.path,&armed)?;
        // Independent positive natural arm return and exact subsequent HOLD.
        let g=Fixture::new()?;let i=pending(&current)?;let id=i.digest()?;
        {
            let mut db=g.writer()?;prepare(&mut db,&current,&i,&id)?;
            let t=arm_first(&mut db,&current,&id,||Ok(()))?;
            assert_eq!(t.intent_digest,id);assert_eq!(t.request,put(&i.key,Condition::Absent,BODY1));
            assert_eq!(t.request_digest,seal(&t.request)?);
        }
        g.cold()?;let mut db=g.writer()?;
        assert_eq!(inspect(&db,&current,&id)?.phase,Phase::ArmedHold);
        assert!(arm_first(&mut db,&current,&id,||panic!("repeated ticket")).is_err());
        db.execute("UPDATE cs_s3_qualification_attempt_v1 SET nonce=?1 WHERE slot=1",["6".repeat(32)])?;
        assert!(inspect(&db,&current,&id).is_err());
        db.execute("UPDATE cs_s3_qualification_attempt_v1 SET nonce=?1,request_digest=?2 WHERE slot=1",params![i.nonce,h('9')])?;
        assert!(inspect(&db,&current,&id).is_err());
        Ok(())
    }
}
