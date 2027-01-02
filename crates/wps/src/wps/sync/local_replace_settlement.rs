//! Explicit settlement only of an already physically published replacement.
//! No remote requests, no file content/namespace mutation or automatic retry.
//! Review digests are observational and must be requalified under current
//! stopped instance locks, exact held files and one SQLite IMMEDIATE/FULL CAS.
use super::*;

pub(in super::super) struct Review<'a>{
    pub(in super::super) operation:&'a str,
    pub(in super::super) epoch:u64,
    pub(in super::super) pending:&'a str,
    pub(in super::super) observation:&'a str,
    pub(in super::super) proposed:&'a str,
}
impl Review<'_>{
    fn valid(&self)->bool{
        self.operation.len()==64&&self.operation.bytes().all(|b|b.is_ascii_hexdigit())
            &&self.epoch==6&&[self.pending,self.observation,self.proposed].iter().all(|s|cloudsync_base::ordinary_file::valid_digest(s))
    }
}
fn settlement_schema(db:&Connection)->Result<()>{
    ensure!(super::super::super::super::local_replace_guard::qualified_schema(db)?,
        "WPS replacement settlement journal schema not qualified");
    // The production tables have these exact SQLite DDLs, without trigger,
    // view, generated column or temporary shadow. The old general guard
    // intentionally does not impose this additional writable-recovery gate.
    for (name,ddl) in [
        ("wps_base","CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID"),
        ("wps_meta","CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)"),
    ]{
        let actual:Option<String>=db.query_row("SELECT sql FROM main.sqlite_master
            WHERE name=?1 COLLATE BINARY AND type='table' AND tbl_name=name",
            [name],|row|row.get(0)).optional()?;
        ensure!(actual.as_deref()==Some(ddl),"WPS replacement settlement baseline/meta table schema not qualified");
    }
    Ok(())
}
fn reopen_db(path:&Path,id:&(String,String),acl:&str,size:u64,modified:std::time::SystemTime)->Result<fs::File>{
    let m=security::ordinary(path,false)?;
    ensure!(resident_attrs(m.file_attributes())&&m.len()==size&&m.modified()?==modified,"WPS replacement index observation changed");
    // Data-read handle denies delete (unlike metadata-only handles) and lets
    // SQLite open this same existing file read/write. No create/truncate.
    let f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
    seed_only_held_path_matches(&f,path)?;
    let held=f.metadata()?;
    ensure!(held.is_file()&&resident_attrs(held.file_attributes())&&held.len()==size&&held.modified()?==modified
        &&seed_only_source_identity(&f)?==*id&&security::acl_fingerprint_handle(&f)?==acl,
        "WPS replacement index physical identity changed");
    security::private_file_locked(&f)?;
    Ok(f)
}
pub(in super::super::super) fn settle_published(root:&Path,state:&Path,execute:bool,max_bytes:u64,
    operation:&str,epoch:u64,pending:&str,observation:&str,proposed:&str)->Result<serde_json::Value>{
    settle_with_hooks(root,state,execute,max_bytes,Review{operation,epoch,pending,observation,proposed},
        ||Ok(()),||Ok(()),||Ok(()))
}
// Direct closures only, never environment switches or user-selectable fault
// injection. Production always supplies three no-op closures.
pub(in super::super) fn settle_with_hooks(root:&Path,state:&Path,execute:bool,max_bytes:u64,review:Review<'_>,
    before_tx:impl FnOnce()->Result<()>,before_commit:impl FnOnce()->Result<()>,
    after_commit:impl FnOnce()->Result<()>)->Result<serde_json::Value>{
    ensure!(execute&&review.valid()&&max_bytes>0&&max_bytes<=MAX_READ,
        "WPS replacement settlement requires exact explicit reviewed published observation");
    ensure!(root.is_absolute()&&state.is_absolute(),"explicit existing WPS root and index required");
    verify_history_local_path(root,false)?;verify_history_local_path(state,false)?;
    let root=security::existing_dir(root)?;let state=security::existing_dir(state)?;
    let work=root.join(model::WORK);
    ensure!(root!=state&&work!=state,"WPS replacement index scope invalid");
    resident_ancestors(&root)?;resident_ancestors(&state)?;resident_ancestors(&work)?;
    security::private_dir(&state)?;
    let owners=HeldDirs::open(&[&root,&state,&work])?;
    let locks=StoppedLocks::open(&work,&state)?;
    owners.verify()?;locks.verify()?;
    cold(&state)?;
    let db_path=state.join("wps-sync.db");
    let held_db=read_only(&db_path)?;security::private_file_locked(&held_db)?;
    let id=seed_only_source_identity(&held_db)?;let acl=security::acl_fingerprint_handle(&held_db)?;
    let db_meta=held_db.metadata()?;
    let db=Connection::open_with_flags(uri(&db_path)?.as_str(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_URI)?;
    let r=exact_row(&db)?.context("WPS replacement exact pending operation no longer available; do not replay")?;
    ensure!(r.phase=="published"&&r.op==review.operation&&r.epoch==review.epoch
        &&model::digest(&record_bytes(&r)?)==review.pending,"WPS replacement reviewed pending changed");
    settlement_schema(&db)?;verify_record(&db,&r)?;
    let active=root.join(&r.path);
    let parent=active.parent().context("WPS replacement parent missing")?;
    let names=Names{active:active.clone(),stage:parent.join(format!(".cloudsync-localapply-stage-{}.tmp",r.op)),
        dir:work.join(format!("wps-replace-{}",r.op)),old:work.join(format!("wps-replace-{}/original",r.op))};
    resident_ancestors(parent)?;resident_ancestors(&names.dir)?;
    let parents=HeldDirs::open(&[parent,&work,&root,&state])?;
    ensure!(parents.identities()==r.parent_chain,"WPS replacement recorded parent owner changed");
    security::private_dir(&names.dir)?;
    let quarantine=HeldDirs::open(&[&names.dir])?;
    let dir=security::wps_replace_directory_lease(&names.dir)?;
    ensure!(r.quarantine_directory.as_deref()==Some(directory_full_id(&dir)?.as_str()),"WPS replacement quarantine changed");
    let stage=r.stage.as_ref().context("WPS replacement stage fact missing")?;
    let mut remaining=max_bytes;
    let mut current=observe(&names.active,&[(stage,"recorded_download")],&mut remaining)?;
    let quarantined_old=r.quarantined_old();
    let mut original=observe(&names.old,&[(&quarantined_old,"recorded_original")],&mut remaining)?;
    ensure!(current.status=="recorded_download"&&original.status=="recorded_original"&&absent(&names.stage),
        "WPS replacement not exact already-published; all files and pending retained");
    let mut proof=proposed_baseline(&db,&state,&r,&mut remaining)?;
    let proposed=serde_json::to_vec(&proof.value)?;
    let expected_revision=proof.value.upload_revision.clone();let expected_source=proof.source;
    ensure!(model::digest(&proposed)==review.proposed,"WPS replacement proposed baseline changed");
    let root_id=owner_identity(&owners,&root)?;let state_id=owner_identity(&owners,&state)?;
    let observation=model::digest(&serde_json::to_vec(&(
        &root_id,&state_id,review.pending,current.status,"absent",original.status,true,
        proof.source,Some(review.proposed.to_owned())))?);
    ensure!(observation==review.observation,"WPS replacement reviewed observation changed");
    let mut verify_files=||->Result<()>{
        resident_ancestors(parent)?;resident_ancestors(&root)?;resident_ancestors(&state)?;
        resident_ancestors(&work)?;resident_ancestors(&names.dir)?;
        owners.verify()?;locks.verify()?;parents.verify()?;quarantine.verify()?;
        security::private_dir(&state)?;security::private_dir(&names.dir)?;
        current.verify(&names.active)?;original.verify(&names.old)?;proof.verify()?;
        ensure!(absent(&names.stage),"WPS replacement stage name occupied; retain all files");
        Ok(())
    };
    verify_files()?;
    settlement_schema(&db)?;verify_record(&db,&r)?;cold(&state)?;
    seed_only_held_path_matches(&held_db,&db_path)?;
    // Stop immutable RO connection and release its deny-write lease. During
    // that boundary the actual instance/parent/file/archive leases remain.
    // Reopen only the same private DB physical ID and metadata; SQL state is
    // also requalified under the IMMEDIATE transaction before any mutation.
    drop(db);drop(held_db);
    let held_db=reopen_db(&db_path,&id,&acl,db_meta.len(),db_meta.modified()?)?;
    cold(&state)?;verify_files()?;
    before_tx()?;
    let mut db=Connection::open_with_flags(&db_path,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(Duration::from_secs(3))?;
    db.pragma_update(None,"synchronous","FULL")?;
    ensure!(db.query_row("PRAGMA synchronous",[],|row|row.get::<_,i64>(0))?>=2,"WPS settlement requires FULL SQLite sync");
    let data=String::from_utf8(proposed)?;
    let mut tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let check_db=||->Result<()>{
        seed_only_held_path_matches(&held_db,&db_path)?;
        ensure!(seed_only_source_identity(&held_db)?==id&&resident_attrs(held_db.metadata()?.file_attributes())
            &&security::acl_fingerprint_handle(&held_db)?==acl,"WPS replacement settlement index changed");
        Ok(())
    };
    let precommit=(||->Result<()>{
    check_db()?;verify_files()?;
    settlement_schema(&tx)?;verify_record(&tx,&r)?;
    let (revision,source)=selected_revision(&tx,&r)?;
    ensure!(revision==expected_revision&&source==expected_source,"WPS replacement upload history changed");
    let n=if let Some(old)=&r.prior{
        tx.execute("UPDATE main.wps_base SET data=?1 WHERE path=?2 COLLATE BINARY AND data=?3 COLLATE BINARY",
            params![data,r.path,old])?
    }else{
        tx.execute("INSERT INTO main.wps_base(path,data) VALUES(?1,?2)",params![r.path,data])?
    };
    ensure!(n==1,"WPS replacement settlement baseline CAS failed");
    ensure!(tx.execute("DELETE FROM main.wps_local_replace_pending_v1 WHERE op=?1 AND epoch=?2 AND record=?3",
        params![r.op,r.epoch,record_bytes(&r)?])?==1,"WPS replacement settlement exact pending clear failed");
    before_commit()?;
    check_db()?;verify_files()?;
    let (revision,source)=selected_revision(&tx,&r)?;
    ensure!(revision==expected_revision&&source==expected_source,"WPS replacement upload history changed before commit");
    settlement_schema(&tx)?;
    ensure!(prior(&tx,&r.path)?.as_deref()==Some(data.as_str())
        &&meta(&tx,"binding")?==r.scope&&meta(&tx,"transform_fingerprint")?==r.transform
        &&exact_row(&tx)?.is_none(),"WPS replacement settlement readback differs");
        Ok(())
    })();
    if let Err(error)=precommit{
        // Normal precommit errors explicitly roll back; do not rely on Drop
        // silently swallowing a failed rollback. If rollback is uncertain,
        // discard this connection and do not retry or assert pending state.
        tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
        match tx.rollback(){
            Ok(())=>return Err(retained_error(error.context("WPS replacement settlement rolled back; pending retained"))),
            Err(rollback)=>return Err(retained_error(error.context(format!(
                "WPS replacement settlement rollback outcome uncertain: {rollback}; inspect stopped index, do not retry")))),
        }
    }
    // An error at commit or after it is ambiguous. Never retry the operation
    // or manufacture a success receipt from an absent row alone.
    tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
    tx.commit().map_err(|e|retained_error(anyhow::Error::from(e).context("WPS replacement settlement outcome uncertain; inspect stopped index, do not retry")))?;
    let post=(||->Result<()>{
        after_commit()?;check_db()?;verify_files()?;settlement_schema(&db)?;
        ensure!(prior(&db,&r.path)?.as_deref()==Some(data.as_str())
            &&meta(&db,"binding")?==r.scope&&meta(&db,"transform_fingerprint")?==r.transform
            &&exact_row(&db)?.is_none(),"WPS replacement settlement final readback differs");
        Ok(())
    })();
    post.map_err(|e|retained_error(e.context("WPS replacement settlement outcome uncertain; inspect stopped index, do not retry")))?;
    Ok(serde_json::json!({"status":"settled_existing_publication","operation":r.op,"epoch":r.epoch,
        "proposed_baseline_digest":review.proposed,"pending_digest":review.pending,"observation_digest":review.observation,
        "root_identity":root_id,"state_identity":state_id,
        "baseline_updated":true,"pending_cleared":true,"index_mutated":true,"files_mutated":false,
        "files_mutated_scope":"workspace_data_objects_only",
        "provider_called":false,"automatic_recovery":false,"read_budget_used_bytes":max_bytes-remaining}))
}