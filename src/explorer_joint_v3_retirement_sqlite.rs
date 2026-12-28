// Test-only private SQLite seam for the typed retirement model. No product opener,
// native call, real root, or registration authority. Fixed records and bounded plan.
use super::*;
use anyhow::{ensure, Context, Result as AResult};
use rusqlite::{params, Connection, DropBehavior, OptionalExtension, TransactionBehavior};
const MAX_PLAN: usize = 1024 * 1024;
const DDL: [&str;3] = [
    "CREATE TABLE retire_state(slot INTEGER PRIMARY KEY CHECK(slot=1),row BLOB NOT NULL)",
    "CREATE TABLE retire_plan(slot INTEGER PRIMARY KEY CHECK(slot=1),raw BLOB NOT NULL,digest BLOB NOT NULL)",
    "CREATE TABLE retire_receipt(slot INTEGER PRIMARY KEY CHECK(slot=1),raw BLOB NOT NULL)"
];
const NAMES: [&str;3] = ["retire_state","retire_plan","retire_receipt"];
// Fixed-width canonical row encoding, never parse arbitrary dynamic JSON.
fn row(v: &Durable) -> Vec<u8> {
    let mut b=Vec::with_capacity(147);
    for n in [v.scope.root_id,v.scope.state_id,v.scope.owner_epoch,v.scope.registration] { b.extend(n.to_be_bytes()); }
    b.extend(v.scope.publication_census); b.extend(v.scope.data_census);
    b.push(match v.phase {Phase::Registered=>0,Phase::ArmedRevert=>1,Phase::PlainVerified=>2,Phase::UnregisterAttempted=>3,Phase::Retired=>4});
    b.push(u8::from(v.token.is_some())); b.extend(v.token.unwrap_or(0).to_be_bytes());
    b.push(match v.retirement_basis {None=>0,Some(RetirementBasis::IssuedAndObservedAbsent)=>1,Some(RetirementBasis::ReconciledAbsenceOnly)=>2}); b
}
fn schema(db:&Connection, empty:bool)->AResult<()> {
    let attached:i64=db.query_row("SELECT count(*) FROM pragma_database_list WHERE name NOT IN ('main','temp')",[],|r|r.get(0))?;
    let temp:i64=db.query_row("SELECT count(*) FROM sqlite_temp_master",[],|r|r.get(0))?;
    let writable:i64=db.query_row("PRAGMA writable_schema",[],|r|r.get(0))?;
    ensure!(attached==0 && temp==0 && writable==0,"unknown schema connection");
    let count:i64=db.query_row("SELECT count(*) FROM main.sqlite_master",[],|r|r.get(0))?;
    if empty {ensure!(count==0,"not empty");return Ok(());}
    ensure!(count==3,"unexpected schema count");
    // Compare within SQLite: no schema text leaves the engine.
    for (name,ddl) in NAMES.into_iter().zip(DDL) {
        let count:i64=db.query_row("SELECT count(*) FROM main.sqlite_master WHERE type='table' AND name=?1 AND tbl_name=?1 AND sql=?2",params![name,ddl],|r|r.get(0))?;
        ensure!(count==1,"unexpected schema text");
    }
    Ok(())
}
fn read_fixed(db:&Connection, table:usize, cap:usize)->AResult<Option<Vec<u8>>> {
    let (count,select)=match table {
        0=>("SELECT count(*) FROM main.retire_state","SELECT row FROM main.retire_state WHERE slot=1 AND typeof(row)='blob' AND length(row)=?1"),
        1=>("SELECT count(*) FROM main.retire_receipt","SELECT raw FROM main.retire_receipt WHERE slot=1 AND typeof(raw)='blob' AND length(raw)=?1"),
        _=>anyhow::bail!("unsupported table"),
    };
    let n:i64=db.query_row(count,[],|r|r.get(0))?;
    let raw=db.query_row(select,[cap as i64],|r|r.get(0)).optional()?;
    ensure!(n==i64::from(raw.is_some()),"invalid fixed record");
    Ok(raw)
}
fn plan(db:&Connection, expected:&Durable)->AResult<Option<Vec<u8>>> {
    let n:i64=db.query_row("SELECT count(*) FROM main.retire_plan",[],|r|r.get(0))?;
    let value:Option<(Vec<u8>,Vec<u8>)>=db.query_row("SELECT raw,digest FROM main.retire_plan WHERE slot=1 AND typeof(raw)='blob' AND length(raw) BETWEEN 1 AND ?1 AND typeof(digest)='blob' AND length(digest)=32",[MAX_PLAN as i64],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    ensure!(n==i64::from(value.is_some()),"invalid plan shape");
    if let Some((raw,seal))=value {ensure!(blake3::hash(&raw).as_bytes()==seal.as_slice() && seal.as_slice()==expected.scope.data_census,"plan seal/owner mismatch");Ok(Some(raw))} else {Ok(None)}
}
fn receipt(v:&Durable)->Vec<u8>{let mut b=row(v);b.extend(blake3::hash(&b).as_bytes());b}
fn inspect(db:&Connection, expected:&Durable)->AResult<()> {
    schema(db,false)?;
    let exact=row(expected);
    ensure!(read_fixed(db,0,exact.len())?.as_deref()==Some(exact.as_slice()),"stale exact row");
    let p=plan(db,expected)?;
    ensure!(p.is_some()==(expected.phase!=Phase::Registered),"plan presence drift");
    let sealed=receipt(expected);
    let actual=read_fixed(db,1,sealed.len())?;
    ensure!(if expected.phase==Phase::Retired {actual.as_deref()==Some(sealed.as_slice())}else{actual.is_none()},"receipt drift");
    Ok(())
}
fn atomic<T>(db:&mut Connection, f:impl FnOnce(&Connection)->AResult<T>)->AResult<T>{
    let full:i64=db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
    ensure!(full==2,"FULL durability required");
    let mut tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.set_drop_behavior(DropBehavior::Ignore);
    match f(&tx) {
        Ok(v)=>{tx.commit().context("commit result uncertain; inspect only")?;Ok(v)}
        Err(e)=>{tx.rollback().with_context(||format!("rollback uncertain after {e:#}; inspect only"))?;Err(e)}
    }
}
fn init(db:&mut Connection, initial:&Durable)->AResult<()> {
    ensure!(initial.phase==Phase::Registered && initial.token.is_none() && initial.retirement_basis.is_none(),"wrong initial state");
    atomic(db,|tx|{schema(tx,true)?;for ddl in DDL{tx.execute_batch(ddl)?;}tx.execute("INSERT INTO retire_state VALUES(1,?1)",[row(initial)])?;inspect(tx,initial)})
}
fn transition(db:&mut Connection, old:&Durable, next:&Durable, new_plan:Option<&[u8]>,
    before_commit:impl FnOnce()->AResult<()>, after_commit:impl FnOnce()->AResult<()>)->AResult<()> {
    ensure!(old.scope==next.scope,"scope drift");
    ensure!(old.retirement_basis.is_none() && next.retirement_basis.is_some()==(next.phase==Phase::Retired),"retirement provenance shape");
    let valid=match (old.phase,next.phase) {
        (Phase::Registered,Phase::ArmedRevert)=>old.token.is_none() && next.token.is_some_and(|n|n!=0) && new_plan.is_some(),
        (Phase::ArmedRevert,Phase::PlainVerified)|(Phase::PlainVerified,Phase::UnregisterAttempted)|(Phase::UnregisterAttempted,Phase::Retired)=>old.token.is_some() && old.token==next.token && new_plan.is_none(),
        _=>false
    };
    ensure!(valid,"not an adjacent exact transition");
    atomic(db,|tx|{
        inspect(tx,old)?;
        if let Some(raw)=new_plan {
            ensure!(!raw.is_empty() && raw.len()<=MAX_PLAN && blake3::hash(raw).as_bytes()==&next.scope.data_census,"new plan extent/seal");
            tx.execute("INSERT INTO retire_plan VALUES(1,?1,?2)",params![raw,&next.scope.data_census[..]])?;
        }
        ensure!(tx.execute("UPDATE retire_state SET row=?1 WHERE slot=1 AND row=?2",params![row(next),row(old)])?==1,"row CAS");
        if next.phase==Phase::Retired {tx.execute("INSERT INTO retire_receipt VALUES(1,?1)",[receipt(next)])?;}
        inspect(tx,next)?;
        before_commit()
    })?;
    after_commit().context("committed result unobserved; inspect only")
}
#[cfg(windows)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use rusqlite::OpenFlags;
    struct Fixture { _tmp:tempfile::TempDir,path:PathBuf }
    impl Fixture {
        fn new()->AResult<Self>{
            let tmp=tempfile::tempdir()?;let private=tmp.path().join("private");
            crate::managed_local_security::create_private(&private)?;
            let path=private.join("retire.sqlite");drop(crate::managed_local_security::open_move_locked(&path,true)?);
            crate::managed_local_security::private_file(&path)?;Ok(Self{_tmp:tmp,path})
        }
        fn writer(&self)->AResult<Connection>{
            let db=Connection::open_with_flags(&self.path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.pragma_update(None,"journal_mode","DELETE")?;db.pragma_update(None,"synchronous","FULL")?;Ok(db)
        }
        fn read(&self,v:&Durable)->AResult<()>{
            let cold=||->AResult<()>{for suffix in ["-wal","-shm","-journal"]{ensure!(!PathBuf::from(format!("{}{suffix}",self.path.display())).try_exists()?,"fixture sidecar");}Ok(())};
            cold()?;let prior=std::fs::read(&self.path)?;
            {let db=Connection::open_with_flags(&self.path,OpenFlags::SQLITE_OPEN_READ_ONLY)?;inspect(&db,v)?;}
            cold()?;ensure!(std::fs::read(&self.path)?==prior,"read-only changed bytes");Ok(())
        }
    }
    const PLAN:&[u8]=b"owned-model-retirement-inventory";
    fn initial()->Durable{Durable{scope:Scope{root_id:1,state_id:2,owner_epoch:3,registration:4,publication_census:[5;32],data_census:*blake3::hash(PLAN).as_bytes()},phase:Phase::Registered,token:None,retirement_basis:None}}
    fn with_phase(old:&Durable,phase:Phase)->Durable{Durable{scope:old.scope.clone(),phase,token:Some(7),retirement_basis:if phase==Phase::Retired {Some(RetirementBasis::ReconciledAbsenceOnly)}else{None}}}
    fn ok()->AResult<()>{Ok(())}
    #[test]
    fn v3_retirement_sqlite_atomic_plan_and_reopen_no_replay()->AResult<()>{
        let f=Fixture::new()?;let a=initial();let b=with_phase(&a,Phase::ArmedRevert);
        {let mut db=f.writer()?;init(&mut db,&a)?;
         assert!(transition(&mut db,&a,&b,Some(PLAN),||anyhow::bail!("precommit"),ok).is_err());inspect(&db,&a)?;
         transition(&mut db,&a,&b,Some(PLAN),ok,ok)?;}
        f.read(&b)?;
        {let mut db=f.writer()?;assert!(transition(&mut db,&a,&b,Some(PLAN),ok,ok).is_err());inspect(&db,&b)?;}
        let c=with_phase(&a,Phase::PlainVerified);let d=with_phase(&a,Phase::UnregisterAttempted);let e=with_phase(&a,Phase::Retired);
        {let mut db=f.writer()?;transition(&mut db,&b,&c,None,ok,ok)?;transition(&mut db,&c,&d,None,ok,ok)?;
         assert!(transition(&mut db,&d,&e,None,||anyhow::bail!("precommit"),ok).is_err());inspect(&db,&d)?;
         assert!(transition(&mut db,&d,&e,None,ok,||anyhow::bail!("lost result")).is_err());}
        f.read(&e)?;
        {let mut db=f.writer()?;
         let mut wrong=e.clone();wrong.retirement_basis=Some(RetirementBasis::IssuedAndObservedAbsent);
         assert!(inspect(&db,&wrong).is_err());assert!(transition(&mut db,&d,&e,None,ok,ok).is_err());inspect(&db,&e)?;}
        Ok(())
    }
    #[test]
    fn v3_retirement_sqlite_refuses_stale_scope_schema_and_unbounded_plan()->AResult<()>{
        let f=Fixture::new()?;let a=initial();let b=with_phase(&a,Phase::ArmedRevert);
        let mut db=f.writer()?;init(&mut db,&a)?;
        assert!(transition(&mut db,&a,&b,Some(&vec![0;MAX_PLAN+1]),ok,ok).is_err());inspect(&db,&a)?;
        transition(&mut db,&a,&b,Some(PLAN),ok,ok)?;
        let mut wrong=b.clone();wrong.scope.root_id=99;assert!(inspect(&db,&wrong).is_err());
        db.execute("UPDATE retire_plan SET raw=?1 WHERE slot=1",[vec![0u8;MAX_PLAN+1]])?;
        assert!(inspect(&db,&b).is_err());
        db.execute("UPDATE retire_plan SET raw=?1 WHERE slot=1",[PLAN])?;inspect(&db,&b)?;
        db.execute_batch("CREATE TABLE unrelated(x);")?;assert!(inspect(&db,&b).is_err());Ok(())
    }
}
