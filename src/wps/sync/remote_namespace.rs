//! Host namespace uncertainty barrier. Once armed, neither restart nor a
//! later sync may dispatch another mutation. No automatic recovery is implied.
use super::*;
const KEY:&str="remote_namespace_intent_v1";

pub(super) fn require_clear(db:&Connection)->Result<()> {
    let pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key=?1)",[KEY],|r|r.get(0))?;
    if pending {
        return Err(crate::wps::startup::reconciliation_required("WPS remote rename/move unresolved; retain index and reconcile manually before syncing or removal"));
    }
    Ok(())
}

pub(super) fn arm(db:&mut Connection,old:&str,new:&str,base:&Baseline,group:i64,parent:i64,name:&str,
    #[cfg(feature="owned-wps-loopback-fixture")] fail_before_commit:bool)->Result<()> {
    ensure!(model::valid_path(old)&&model::valid_path(new)&&old!=new&&base.kind=="file"&&base.remote_id>0&&base.group_id>0&&base.parent_id>=0&&base.fver>0&&group>0&&parent>=0&&!name.is_empty(),"invalid WPS namespace intent");
    let tx=db.transaction()?;
    require_clear(&tx)?;
    let raw:String=tx.query_row("SELECT data FROM wps_base WHERE path=?1",[old],|r|r.get(0))?;
    ensure!(serde_json::from_str::<Baseline>(&raw)?==*base,"WPS namespace baseline changed");
    let target:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM wps_base WHERE path=?1)",[new],|r|r.get(0))?;
    ensure!(!target,"WPS namespace target baseline exists");
    let binding:String=tx.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
    let transform:String=tx.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'",[],|r|r.get(0))?;
    let intent=serde_json::json!({"old":old,"new":new,"baseline":base,"binding":binding,"transform":transform,"target_group":group,"target_parent":parent,"target_name":name});
    ensure!(tx.execute("INSERT INTO wps_meta(key,value) VALUES(?1,?2)",params![KEY,intent.to_string()])?==1,"cannot arm WPS namespace intent");
    // The owned test may deliberately return from an uncommitted transaction,
    // exercising the SQLite rollback without installing a prohibited trigger.
    #[cfg(feature="owned-wps-loopback-fixture")]
    ensure!(!fail_before_commit,"fixture namespace arm interrupted");
    tx.commit()?;
    Ok(())
}

pub(super) fn settle(db:&mut Connection,old:&str,new:&str,updated:&Baseline,
    #[cfg(feature="owned-wps-loopback-fixture")] fail_before_commit:bool)->Result<()> {
    let tx=db.transaction()?;
    ensure!(tx.execute("DELETE FROM wps_base WHERE path=?1",[old])?==1,"WPS namespace baseline unavailable");
    ensure!(tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2)",params![new,serde_json::to_string(updated)?])?==1,"WPS namespace target baseline unavailable");
    ensure!(tx.execute("DELETE FROM wps_meta WHERE key=?1",[KEY])?==1,"WPS namespace intent unavailable");
    #[cfg(feature="owned-wps-loopback-fixture")]
    ensure!(!fail_before_commit,"fixture namespace settlement interrupted");
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pending_namespace_barrier_reports_typed_reconciliation() {
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)").unwrap();
        require_clear(&db).unwrap();
        // Any present row, even damaged or unparseable, must fail closed.
        db.execute("INSERT INTO wps_meta VALUES(?1,'untrusted')",[KEY]).unwrap();
        let error=require_clear(&db).unwrap_err();
        let fault=error.downcast_ref::<crate::wps::startup::Fault>().unwrap();
        assert_eq!(fault.code,crate::wps::startup::Code::ReconciliationRequired);
    }
}
