//! Host namespace uncertainty barrier. Once armed, neither restart nor a
//! later sync may dispatch another mutation. No automatic recovery is implied.
use super::*;
const KEY:&str="remote_namespace_intent_v1";

pub(super) fn require_clear(db:&Connection)->Result<()> {
    let pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key=?1)",[KEY],|r|r.get(0))?;
    if pending {
        let hold=crate::wps::startup::reconciliation_required("WPS remote rename/move unresolved; retain index and reconcile manually before syncing or removal");
        return Err(match pending_folder(db)? {
            Some(moved)=>hold.context(FolderMoveUnconfirmed{from:moved.old,to:moved.new}),
            None=>hold,
        });
    }
    Ok(())
}
/// An unconfirmed folder move does not stop the opening: every pass first looks
/// it up in the cloud, and stops there if it is still unconfirmed.
pub(super) fn require_clear_or_folder(db:&Connection)->Result<()> {
    if pending_folder(db)?.is_some(){return Ok(())}
    require_clear(db)
}

/// Names the folder and the way out. Contains workspace paths only.
#[derive(Debug)]
pub(in crate::wps) struct FolderMoveUnconfirmed{from:String,to:String}
impl std::fmt::Display for FolderMoveUnconfirmed{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        write!(f,"folder {} -> {} is not confirmed by WPS; rename or move the folder to this place in WPS yourself, and synchronization continues; nothing was changed on this computer, keep the index",self.from,self.to)
    }
}
impl std::error::Error for FolderMoveUnconfirmed{}

pub(super) fn arm(db:&mut Connection,old:&str,new:&str,base:&Baseline,group:i64,parent:i64,name:&str,more:bool,
    #[cfg(feature="owned-wps-loopback-fixture")] fail_before_commit:bool)->Result<()> {
    ensure!(model::valid_path(old)&&model::valid_path(new)&&old!=new&&(base.kind=="file"&&base.fver>0||base.kind=="dir")&&base.remote_id>0&&base.group_id>0&&base.parent_id>=0&&group>0&&parent>=0&&!name.is_empty(),"invalid WPS namespace intent");
    let tx=db.transaction()?;
    require_clear(&tx)?;
    let raw:String=tx.query_row("SELECT data FROM wps_base WHERE path=?1",[old],|r|r.get(0))?;
    ensure!(serde_json::from_str::<Baseline>(&raw)?==*base,"WPS namespace baseline changed");
    let target:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM wps_base WHERE path=?1)",[new],|r|r.get(0))?;
    ensure!(!target,"WPS namespace target baseline exists");
    let binding:String=tx.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
    let transform:String=tx.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'",[],|r|r.get(0))?;
    let intent=serde_json::json!({"old":old,"new":new,"baseline":base,"binding":binding,"transform":transform,"target_group":group,"target_parent":parent,"target_name":name,"more":more});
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

/// A folder move whose result is unknown.
pub(super) struct PendingFolder{pub old:String,pub new:String,pub group:i64,pub parent:i64,pub id:i64,pub name:String,
    /// Renamed in its old parent, to be moved by a second request.
    pub more:bool}
pub(super) fn pending_folder(db:&Connection)->Result<Option<PendingFolder>> {
    let raw:Option<String>=db.query_row("SELECT value FROM wps_meta WHERE key=?1",[KEY],|r|r.get(0)).optional()?;
    Ok(raw.and_then(|raw|{
        let intent:serde_json::Value=serde_json::from_str(&raw).ok()?;
        let base=intent.get("baseline").filter(|base|base["kind"]=="dir")?;
        let text=|key:&str|intent[key].as_str().map(str::to_owned);
        Some(PendingFolder{old:text("old")?,new:text("new")?,group:intent["target_group"].as_i64()?,parent:intent["target_parent"].as_i64()?,
            id:base["remote_id"].as_i64()?,name:text("target_name")?,more:intent["more"]==true})
    }))
}
/// The result of the recorded request is known.
pub(super) fn clear(db:&Connection)->Result<()> {
    ensure!(db.execute("DELETE FROM wps_meta WHERE key=?1",[KEY])?==1,"WPS namespace intent unavailable");
    Ok(())
}
/// The folder row and every row below it, as (old path, new path, new state).
pub(super) fn settle_folder(db:&mut Connection,rows:&[(String,String,Baseline)],armed:bool,fail_before_commit:bool)->Result<()> {
    let tx=db.transaction()?;
    for (old,..) in rows{
        ensure!(tx.execute("DELETE FROM wps_base WHERE path=?1",[old])?==1,"WPS namespace baseline unavailable");
    }
    for (_,new,base) in rows{
        ensure!(tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2)",params![new,serde_json::to_string(base)?])?==1,"WPS namespace target baseline unavailable");
    }
    ensure!(!armed||tx.execute("DELETE FROM wps_meta WHERE key=?1",[KEY])?==1,"WPS namespace intent unavailable");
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
        assert!(require_clear_or_folder(&db).is_err());
        // A folder is looked up again after opening. Until then the stop names
        // it. windows/wps_watch_diagnostic.h reads exactly this text.
        let intent=serde_json::json!({"old":"Team/a","new":"Team/b","baseline":{"kind":"dir","remote_id":7},"target_group":1,"target_parent":2,"target_name":"b","more":false});
        db.execute("UPDATE wps_meta SET value=?1",[intent.to_string()]).unwrap();
        require_clear_or_folder(&db).unwrap();
        let error=require_clear(&db).unwrap_err();
        let text=crate::wps::startup::public_watch_failure(crate::wps::startup::Stage::Synchronization,&error);
        assert!(text.starts_with("WPS watch stage synchronization (reconciliation-required): folder Team/a -> Team/b is not confirmed by WPS; "),"{text}");
        clear(&db).unwrap();
        require_clear(&db).unwrap();
    }
}
