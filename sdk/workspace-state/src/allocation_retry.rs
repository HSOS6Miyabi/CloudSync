//! Durable, shared remote allocation retry budget.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,Transaction};
const MODULE:&str="upload_allocation_retry";
const VERSION:i64=1;
const DAY:i64=86400;
const DELAYS:[i64;6]=[10,60,300,1800,1800,1800];

#[derive(Debug,PartialEq,Eq)]
pub struct RetryDeferred{pub earliest_unix:i64}
impl std::fmt::Display for RetryDeferred{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"remote allocation retry deferred until {}",self.earliest_unix)}
}
impl std::error::Error for RetryDeferred{}

pub fn init(c:&mut Connection)->Result<()>{
    crate::ensure_schema(c,MODULE,VERSION,|tx|{
        tx.execute_batch(r#"
CREATE TABLE allocation_retry_scope(
 provider TEXT NOT NULL,target TEXT NOT NULL,last_seen INTEGER NOT NULL CHECK(last_seen>=0),
 PRIMARY KEY(provider,target)
) WITHOUT ROWID;
CREATE TABLE allocation_retry_attempt(
 provider TEXT NOT NULL,target TEXT NOT NULL,attempt TEXT NOT NULL,
 logical_b3 TEXT,logical_len INTEGER CHECK(logical_len>=0),outcome TEXT NOT NULL CHECK(outcome IN ('armed','failed','uncertain','confirmed')),
 at INTEGER NOT NULL CHECK(at>=0), CHECK((logical_b3 IS NULL)=(logical_len IS NULL)),
 PRIMARY KEY(provider,target,attempt),
 FOREIGN KEY(provider,target) REFERENCES allocation_retry_scope(provider,target)
) WITHOUT ROWID;
CREATE UNIQUE INDEX allocation_retry_active ON allocation_retry_attempt(provider,target) WHERE outcome IN ('armed','uncertain');
CREATE INDEX allocation_retry_times ON allocation_retry_attempt(provider,target,at);
CREATE TRIGGER allocation_retry_no_drop_active BEFORE DELETE ON allocation_retry_attempt
 WHEN OLD.outcome IN ('armed','uncertain') BEGIN SELECT RAISE(ABORT,'allocation outcome unresolved'); END;
"#)?;
        Ok(())
    })
}
fn check_args(provider:&str,target:&str,now:i64)->Result<()>{
    ensure!(!provider.is_empty()&&provider.len()<=64&&!target.is_empty()&&target.len()<=4096&&now>=0,"invalid allocation scope/time");
    Ok(())
}
pub fn check(tx:&Transaction<'_>,provider:&str,target:&str,now:i64)->Result<()>{
    check_args(provider,target,now)?;
    let seen:Option<i64>=tx.query_row("SELECT last_seen FROM allocation_retry_scope WHERE provider=?1 AND target=?2",params![provider,target],|r|r.get(0)).optional()?;

    let unknown:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM allocation_retry_attempt WHERE provider=?1 AND target=?2 AND outcome IN ('armed','uncertain'))",params![provider,target],|r|r.get(0))?;
    ensure!(!unknown,"prior remote allocation outcome unresolved");
    if let Some(last)=seen{if now<last{return Err(RetryDeferred{earliest_unix:last}.into())}}
    let floor=now-DAY;
    let mut q=tx.prepare("SELECT at FROM allocation_retry_attempt WHERE provider=?1 AND target=?2 AND outcome='failed' AND at>?3 ORDER BY at")?;
    let ts=q.query_map(params![provider,target,floor],|r|r.get::<_,i64>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    if let Some(last)=ts.last(){
        let n=ts.len();
        let mut earliest=last.checked_add(DELAYS[n.min(6)-1]).context("retry deadline overflow")?;
        if n>=6{earliest=earliest.max(ts[n-6].checked_add(DAY).context("retry budget deadline overflow")?)}
        if now<earliest{return Err(RetryDeferred{earliest_unix:earliest}.into())}
    }
    Ok(())
}
// Must be in the SAME transaction that records create-armed before remote I/O.
pub fn arm(tx:&Transaction<'_>,provider:&str,target:&str,attempt:&str,logical:Option<(&str,u64)>,now:i64)->Result<()>{
    check(tx,provider,target,now)?;
    ensure!(!attempt.is_empty()&&attempt.len()<=128&&logical.is_none_or(|(s,n)|s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())&&n<=i64::MAX as u64),"invalid allocation attempt");
    tx.execute("INSERT INTO allocation_retry_scope VALUES(?1,?2,?3) ON CONFLICT(provider,target) DO UPDATE SET last_seen=excluded.last_seen",params![provider,target,now])?;
    // Only expired known-failed events. Never touch unresolved evidence.
    tx.execute("DELETE FROM allocation_retry_attempt WHERE provider=?1 AND target=?2 AND outcome IN ('failed','confirmed') AND at<=?3",params![provider,target,now-DAY])?;
    let (logical_b3,logical_len)=logical.map_or((None,None),|(b3,len)|(Some(b3),Some(len))); tx.execute("INSERT INTO allocation_retry_attempt VALUES(?1,?2,?3,?4,?5,'armed',?6)",params![provider,target,attempt,logical_b3,logical_len,now])?;
    Ok(())
}
// Caller must prove own exact current attempt stopped before commit; never from unknown crash.
pub fn known_failed(tx:&Transaction<'_>,provider:&str,target:&str,attempt:&str,now:i64)->Result<()>{
    check_args(provider,target,now)?;
    let last:i64=tx.query_row("SELECT last_seen FROM allocation_retry_scope WHERE provider=?1 AND target=?2",params![provider,target],|r|r.get(0))?;
    // Clock rollback retains original evidence; no premature reallocation.
    ensure!(now>=last,"allocation clock moved backwards");
    ensure!(tx.execute("UPDATE allocation_retry_attempt SET outcome='failed',at=?4 WHERE provider=?1 AND target=?2 AND attempt=?3 AND outcome='armed'",params![provider,target,attempt,now])?==1,"allocation attempt not armed");
    tx.execute("UPDATE allocation_retry_scope SET last_seen=?3 WHERE provider=?1 AND target=?2",params![provider,target,now])?;
    Ok(())
}
// Optional explicit unknown marker. Crash-left 'armed' has same no-replay effect.
pub fn uncertain(tx:&Transaction<'_>,provider:&str,target:&str,attempt:&str)->Result<()>{
    ensure!(tx.execute("UPDATE allocation_retry_attempt SET outcome='uncertain' WHERE provider=?1 AND target=?2 AND attempt=?3 AND outcome='armed'",params![provider,target,attempt])?==1,"allocation attempt not armed");
    Ok(())
}
// Caller must prove original positive remote identity + exact wire evidence.
// The original row is converted to a terminal failed-like state only for guarded removal,
// inside a single transaction; there is no externally visible wrong failure state.
pub fn confirmed(tx:&Transaction<'_>,provider:&str,target:&str,attempt:&str,now:i64)->Result<()>{
    check_args(provider,target,now)?;
    let last:i64=tx.query_row("SELECT last_seen FROM allocation_retry_scope WHERE provider=?1 AND target=?2",params![provider,target],|r|r.get(0))?;
    ensure!(now>=last,"allocation clock moved backwards");
    ensure!(tx.execute("UPDATE allocation_retry_attempt SET outcome='confirmed' WHERE provider=?1 AND target=?2 AND attempt=?3 AND outcome IN ('armed','uncertain')",params![provider,target,attempt])?==1,"allocation original positive receipt absent");
    tx.execute("DELETE FROM allocation_retry_attempt WHERE provider=?1 AND target=?2 AND outcome IN ('failed','confirmed')",params![provider,target])?;
    tx.execute("UPDATE allocation_retry_scope SET last_seen=?3 WHERE provider=?1 AND target=?2",params![provider,target,now])?;
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    use rusqlite::TransactionBehavior;
    use std::{path::{Path,PathBuf},sync::{Arc,Barrier}};
    fn with<T>(p:&Path,f:impl FnOnce(&Transaction<'_>)->Result<T>)->Result<T>{
        let mut c=crate::open(p)?; init(&mut c)?;
        let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result=f(&tx)?;tx.commit()?;Ok(result)
    }
    fn run_arm(p:&Path,t:&str,id:&str,d:Option<&str>,now:i64)->Result<()>{
        with(p,|tx|arm(tx,"wps",t,id,d.map(|b| (b,20)),now))
    }
    fn fail(p:&Path,t:&str,id:&str,now:i64)->Result<()>{
        with(p,|tx|known_failed(tx,"wps",t,id,now))
    }
    fn deadline(e:anyhow::Error)->i64{e.downcast_ref::<RetryDeferred>().unwrap().earliest_unix}
    #[test]
    fn transient_failure_recovers_and_confirmed_success_resets()->Result<()>{
        let p=tempfile::tempdir()?;let p=p.path();let hash="a".repeat(64);
        with(p,|tx|check(tx,"wps","a",100))?; // merely check source busy/unstarted, no charge
        run_arm(p,"a","1",Some(&hash),100)?;
        fail(p,"a","1",101)?;
        assert_eq!(deadline(run_arm(p,"a","2",Some(&hash),110).unwrap_err()),111);
        run_arm(p,"a","2",Some(&hash),111)?;
        with(p,|tx|confirmed(tx,"wps","a","2",112))?;
        run_arm(p,"a","3",Some(&hash),112)?;
        Ok(())
    }
    #[test]
    fn fresh_nonce_and_missing_or_changed_logical_cannot_bypass_parent_bucket()->Result<()>{
        let p=tempfile::tempdir()?;let p=p.path();
        for (n,now) in [1000,1010,1070,1370,3170,4970].into_iter().enumerate(){
            let h=if n%2==0{Some(if n<4{"a".repeat(64)}else{"b".repeat(64)})}else{None};
            let id=format!("fresh-wire-id-{n}");run_arm(p,"b",&id,h.as_deref(),now)?;
            fail(p,"b",&id,now)?;
        }
        assert_eq!(deadline(run_arm(p,"b","fresh-id",None,6770).unwrap_err()),87400);
        run_arm(p,"b","fresh-id",None,87400)?;
        run_arm(p,"healthy-other","first",None,6770)?;
        Ok(())
    }
    #[test]
    fn unknown_armed_or_explicit_uncertain_never_time_replays()->Result<()>{
        let p=tempfile::tempdir()?;let p=p.path();
        run_arm(p,"c","1",None,100)?;
        assert!(run_arm(p,"c","2",None,1_000_000).is_err());
        with(p,|tx|uncertain(tx,"wps","c","1"))?;
        assert!(fail(p,"c","1",1_000_000).is_err());
        assert!(run_arm(p,"c","3",None,1_000_000).is_err());
        Ok(())
    }
    #[test]
    fn clock_rollback_and_durable_rollback()->Result<()>{
        let p=tempfile::tempdir()?;let p=p.path();
        run_arm(p,"d","1",None,100)?;
        fail(p,"d","1",110)?;
        assert_eq!(deadline(run_arm(p,"d","2",None,105).unwrap_err()),110);
        let err=with::<()>(p,|tx|{arm(tx,"wps","e","1",None,100)?;anyhow::bail!("rollback synthetic work")}).unwrap_err();
        assert!(err.to_string().contains("rollback synthetic"));
        run_arm(p,"e","1",None,100)?;
        Ok(())
    }
    #[test]
    fn shared_db_concurrent_reserve_only_one_before_actual_allocation()->Result<()>{
        let tmp=tempfile::tempdir()?;let p=Arc::new(PathBuf::from(tmp.path()));
        // Keep directory alive independent of TempDir ownership.
        std::fs::create_dir_all(p.as_ref())?;
        with(&p,|_|Ok(()))?;
        let barrier=Arc::new(Barrier::new(4));
        let threads=(0..4).map(|n|{let p=p.clone();let barrier=barrier.clone();std::thread::spawn(move||{
            barrier.wait();run_arm(&p,"target",&format!("attempt-{n}"),None,100).is_ok()
        })}).collect::<Vec<_>>();
        assert_eq!(threads.into_iter().map(|t|t.join().unwrap()).filter(|v|*v).count(),1);
        Ok(())
    }
    #[test]
    fn owner_components_independent_and_unknown_schema_fails_closed()->Result<()>{
        let p=tempfile::tempdir()?;let mut c=crate::open(p.path())?;
        crate::ensure_schema(&mut c,"another_component",1,|tx|{tx.execute_batch("CREATE TABLE other_demo(id INTEGER)")?;Ok(())})?;
        init(&mut c)?;c.execute("UPDATE schema_versions SET version=999 WHERE module=?1",[MODULE])?;
        assert!(init(&mut c).is_err());
        let version:i64=c.query_row("SELECT version FROM schema_versions WHERE module='another_component'",[],|r|r.get(0))?;
        assert_eq!(version,1);Ok(())
    }
}
