//! Private projection payload journal. Not a native or backend proof issuer.
//! The owner must hold its private state lock, current backend proof and exact
//! writable target handle. No automatic recovery/replay or history removal.
use super::*;
use std::io::{Seek,SeekFrom,Write};
const HISTORY:&str="projection-update-history.v1";
const TABLE:&str="joint_v3_projection_update_v1";
const DDL:&str="CREATE TABLE joint_v3_projection_update_v1(token TEXT PRIMARY KEY,plan BLOB NOT NULL,seal TEXT NOT NULL,created_id TEXT,receipt TEXT) WITHOUT ROWID";
const MAX_HISTORY:i64=128;
const META_MAX:i64=32768;
// Bounded retained data, not automatic pruning. Explicit HOLD when full.
const MAX_OPERATION_BYTES:u64=128*1024*1024*1024;
const MAX_HISTORY_BYTES:u64=256*1024*1024*1024;
const FREE_RESERVE:u64=1024*1024*1024;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Payload {pub(super) id:String,pub(super) bytes:u64,pub(super) digest:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub(super) token:String,pub(super) root_id:String,pub(super) registration:String,
    pub(super) owner_epoch:String,pub(super) item_id:String,pub(super) relative:String,
    pub(super) source_id:String,pub(super) old_ack:String,
    pub(super) fresh:bool,pub(super) missing_parents:Vec<String>,
    pub(super) prior_generation:u64,pub(super) next_generation:u64,
    pub(super) prior_catalog:String,pub(super) next_catalog:String,
    pub(super) prior_baseline:String,pub(super) next_baseline:String,
    pub(super) old:Payload,pub(super) new:Payload,
}
pub(super) struct ProjectionAckFields<'a>{
    pub(super) root_physical_id:&'a str,pub(super) registration_generation_hex:&'a str,
    pub(super) item_physical_id:&'a str,pub(super) source_physical_id:&'a str,
    pub(super) relative_path:&'a str,pub(super) catalog_generation:u64,
    pub(super) layout_tag:&'a str,pub(super) ack_digest:&'a str,
}
impl<'a> From<&'a JointV3PublicationReceipt> for ProjectionAckFields<'a>{
    fn from(r:&'a JointV3PublicationReceipt)->Self{Self{
        root_physical_id:&r.root_physical_id,registration_generation_hex:&r.registration_generation_hex,
        item_physical_id:&r.item_physical_id,source_physical_id:&r.source_physical_id,
        relative_path:&r.relative_path,catalog_generation:r.catalog_generation,layout_tag:r.layout_mode.tag(),ack_digest:&r.ack_digest}}
}
pub(super) struct Pending {
    plan:Plan,raw:Vec<u8>,seal:String,lease:RootLease,
    old:File,new:File,written:bool,created_id:Option<String>,
}
fn hash(raw:&[u8])->String{blake3::hash(raw).to_hex().to_string()}
fn hex16(s:&str)->bool{s.len()==32&&s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))}
fn optional_dir(p:&Path)->Result<bool>{
    match fs::symlink_metadata(p){Ok(_)=>{security::private_dir(p)?;Ok(true)},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}
}
fn table_present(db:&Connection)->Result<bool>{
    let n:i64=db.query_row("SELECT count(*) FROM main.sqlite_master WHERE name=?1",[TABLE],|r|r.get(0))?;
    if n==0{return Ok(false)}
    let exact:i64=db.query_row("SELECT count(*) FROM main.sqlite_master WHERE name=?1 AND type='table' AND tbl_name=name AND sql=?2",params![TABLE,DDL],|r|r.get(0))?;
    ensure!(n==1&&exact==1,"projection journal schema changed");Ok(true)
}
// Historical records are preserved. Any pending row, missing history,
// orphan stage, malformed bounded metadata or differing inventory holds.
// Completed histories here are metadata/identity checked, NOT a fresh full
// content integrity claim. The explicit recovery observation below hashes
// both retained payloads before returning any data-preservation observation.
pub(super) fn check_idle(db:&Connection,state:&Path)->Result<u64> {
    let root=state.join(HISTORY);let exists=optional_dir(&root)?;
    ensure!(table_present(db)?==exists,"projection journal anchor mismatch");
    if !exists{return Ok(0)}
    let lease=RootLease::open(&root)?;
    let n:i64=db.query_row("SELECT count(*) FROM main.joint_v3_projection_update_v1",[],|r|r.get(0))?;
    ensure!((0..=MAX_HISTORY).contains(&n),"projection history bound reached");
    let mut q=db.prepare("SELECT token,plan,seal,receipt,created_id FROM main.joint_v3_projection_update_v1
        WHERE typeof(token)='text' AND length(CAST(token AS BLOB))=32
        AND typeof(plan)='blob' AND length(plan) BETWEEN 1 AND ?1
        AND typeof(seal)='text' AND length(CAST(seal AS BLOB))=64
        AND typeof(receipt)='text' AND length(CAST(receipt AS BLOB))=128
        AND (created_id IS NULL OR (typeof(created_id)='text' AND length(CAST(created_id AS BLOB))=25)) LIMIT 129")?;
    let mut rows=q.query([META_MAX])?;let mut names=BTreeSet::new();let mut total=0u64;
    while let Some(r)=rows.next()?{
        let token:String=r.get(0)?;let raw:Vec<u8>=r.get(1)?;let seal:String=r.get(2)?;let receipt:String=r.get(3)?;
        ensure!(hex16(&token)&&receipt.is_ascii()&&receipt.len()==128&&hash(&raw)==seal,"projection history seal");
        let (ack,receipt_seal)=receipt.split_at(64);
        let created:Option<String>=r.get(4)?;
        ensure!(valid_digest_hex(ack),"projection receipt ACK");
        let plan:Plan=serde_json::from_slice(&raw)?;
        ensure!(plan.token==token&&serde_json::to_vec(&plan)?==raw,"projection history plan");
        let item=if plan.fresh {created.as_deref().context("fresh projection missing created ID")?}
            else {ensure!(created.is_none(),"existing projection unexpected created ID");plan.item_id.as_str()};
        ensure!(item.len()==25&&hash(format!("{seal}{ack}{item}").as_bytes())==receipt_seal,"projection receipt seal");
        ensure!(names.insert(token.clone()),"duplicate history");
        let size=plan.old.bytes.checked_add(plan.new.bytes).context("projection history extent overflow")?;
        ensure!(size<=MAX_OPERATION_BYTES,"projection history operation cap");
        total=total.checked_add(size).context("projection history total overflow")?;
        ensure!(total<=MAX_HISTORY_BYTES,"projection retained history cap");
        let dir=root.join(token);let stage=RootLease::open(&dir)?;
        for (name,payload) in [("old.bin",&plan.old),("new.bin",&plan.new)]{
            let p=dir.join(name);let f=security::private_archive_locked(&p)?;
            ensure!(security::locked_id(&f)?==payload.id&&f.metadata()?.len()==payload.bytes,"projection historical payload missing/drifted");
            security::locked_path_matches(&f,&p)?;
        }
        let actual=fs::read_dir(&dir)?.map(|e|Ok(e?.file_name())).collect::<Result<BTreeSet<_>>>()?;
        ensure!(actual==["old.bin","new.bin"].into_iter().map(std::ffi::OsString::from).collect(),"projection payload census");
        stage.verify()?;
    }
    ensure!(names.len() as i64==n,"projection pending or malformed row HOLD; no replay");
    let actual=fs::read_dir(&root)?.map(|e|e?.file_name().into_string().map_err(|_|anyhow::anyhow!("projection history name"))).collect::<Result<BTreeSet<_>>>()?;
    ensure!(actual==names,"projection orphan or missing history HOLD");
    lease.verify()?;Ok(total)
}
fn budget(state:&Path,retained:u64,old:u64,new:u64)->Result<()>{
    let operation=old.checked_add(new).context("projection payload extent overflow")?;
    ensure!(operation<=MAX_OPERATION_BYTES&&retained.checked_add(operation).is_some_and(|n|n<=MAX_HISTORY_BYTES),
        "projection retained payload bound reached; no automatic cleanup");
    let wide:Vec<u16>=state.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut available=0u64;
    ensure!(unsafe{windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(wide.as_ptr(),&mut available,std::ptr::null_mut(),std::ptr::null_mut())}!=0,
        "projection staging volume space unknown");
    ensure!(operation.checked_add(FREE_RESERVE).is_some_and(|n|n<=available),"projection staging disk capacity HOLD");
    Ok(())
}
fn hash_file(f:&mut File,bytes:u64)->Result<String>{
    f.seek(SeekFrom::Start(0))?;let mut left=bytes;let mut buf=[0u8;256*1024];let mut h=blake3::Hasher::new();
    while left>0{let n=left.min(buf.len() as u64) as usize;f.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
    ensure!(f.read(&mut buf[..1])?==0&&f.metadata()?.len()==bytes,"projection extent/EOF drift");Ok(h.finalize().to_hex().to_string())
}
fn stage(dir:&Path,name:&str,source:&mut File,bytes:u64,expected:&str)->Result<(File,Payload)>{
    let p=dir.join(name);let mut f=security::open_move_locked(&p,true)?;security::private_file_locked(&f)?;
    let id=security::locked_id(&f)?;
    source.seek(SeekFrom::Start(0))?;
    ensure!(std::io::copy(&mut (&mut *source).take(bytes.checked_add(1).context("projection extent overflow")?),&mut f)?==bytes,"projection stage extent");
    f.sync_all()?;ensure!(hash_file(&mut f,bytes)?==expected,"projection stage payload mismatch");
    security::locked_path_matches(&f,&p)?;
    Ok((f,Payload{id,bytes,digest:expected.to_owned()}))
}
fn full(db:&Connection)->Result<()>{let n:i64=db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;ensure!(n==2,"projection journal requires FULL");Ok(())}
// Single atomic SQLite insert after both private payloads are flushed and
// read back. A crash before this insert leaves an orphan history HOLD. No
// target write is permitted until this returns a private in-process Pending.
pub(super) fn arm(db:&Connection,state:&Path,mut plan:Plan,target:&mut File,source:&mut File,
    old_digest:&str,new_bytes:u64,new_digest:&str,fence:&dyn Fn()->Result<()>)->Result<Pending>{
    let retained=check_idle(db,state)?;full(db)?;fence()?;
    ensure!(!plan.fresh&&plan.missing_parents.is_empty()&&hex16(&plan.token)&&valid_digest_hex(&plan.old_ack)&&plan.next_generation>plan.prior_generation
        &&valid_digest_hex(old_digest)&&valid_digest_hex(new_digest)&&old_digest!=new_digest
        &&security::locked_id(target)?==plan.item_id&&security::locked_id(source)?==plan.source_id,
        "projection update plan not qualified");
    let old_bytes=target.metadata()?.len();budget(state,retained,old_bytes,new_bytes)?;
    let history=state.join(HISTORY);
    if !optional_dir(&history)?{security::create_private(&history)?;db.execute_batch(DDL)?;}
    let history_lease=RootLease::open(&history)?;
    let n:i64=db.query_row("SELECT count(*) FROM main.joint_v3_projection_update_v1",[],|r|r.get(0))?;
    ensure!(n<MAX_HISTORY,"projection history bound reached");
    let dir=history.join(&plan.token);security::create_private(&dir)?;let lease=RootLease::open(&dir)?;
    let (old,a)=stage(&dir,"old.bin",target,old_bytes,old_digest)?;
    let (new,b)=stage(&dir,"new.bin",source,new_bytes,new_digest)?;
    plan.old=a;plan.new=b;
    ensure!(hash_file(target,old_bytes)?==old_digest&&hash_file(source,new_bytes)?==new_digest,"projection source/prior drift before arm");
    fence()?;lease.verify()?;history_lease.verify()?;
    let raw=serde_json::to_vec(&plan)?;ensure!(raw.len()<=META_MAX as usize,"projection plan extent");let seal=hash(&raw);
    db.execute("INSERT INTO joint_v3_projection_update_v1 VALUES(?1,?2,?3,NULL,NULL)",params![plan.token,raw,seal])
        .context("projection arm commit uncertain; preserve both payloads")?;
    let pending=Pending{plan,raw,seal,lease,old,new,written:false,created_id:None};pending.check(db)?;Ok(pending)
}
fn valid_fresh_parent_plan(plan:&Plan)->bool{
    if !crate::model::valid_path(&plan.relative)||!valid_digest_hex(&plan.next_catalog)
        ||!valid_digest_hex(&plan.next_baseline)||plan.missing_parents.len()>64 {return false;}
    let mut prior:Option<&str>=None;
    for p in &plan.missing_parents{
        if !crate::model::valid_path(p)||!plan.relative.strip_prefix(p).is_some_and(|tail|tail.starts_with('/'))
            ||prior.is_some_and(|old|!p.strip_prefix(old).is_some_and(|tail|tail.starts_with('/')&&!tail[1..].contains('/'))){return false;}
        prior=Some(p);
    }
    prior.map_or(true,|p|plan.relative.strip_prefix(p).is_some_and(|tail|tail.starts_with('/')&&!tail[1..].contains('/')))
}

// Fresh target path is known absent, but no native item FileID exists yet.
// The zero-byte old.bin is only an explicit absence witness, not old content.
pub(super) fn arm_fresh(db:&Connection,state:&Path,mut plan:Plan,source:&mut File,new_bytes:u64,new_digest:&str,
    fence:&dyn Fn()->Result<()>)->Result<Pending>{
    let retained=check_idle(db,state)?;full(db)?;fence()?;
    ensure!(plan.fresh&&plan.item_id.is_empty()&&plan.prior_generation==0&&plan.old_ack.is_empty()
        &&plan.next_generation>0&&hex16(&plan.token)&&valid_digest_hex(new_digest)
        &&valid_fresh_parent_plan(&plan)&&security::locked_id(source)?==plan.source_id,"fresh projection plan not qualified");
    budget(state,retained,0,new_bytes)?;
    let history=state.join(HISTORY);
    if !optional_dir(&history)?{security::create_private(&history)?;db.execute_batch(DDL)?;}
    let history_lease=RootLease::open(&history)?;
    let n:i64=db.query_row("SELECT count(*) FROM main.joint_v3_projection_update_v1",[],|r|r.get(0))?;
    ensure!(n<MAX_HISTORY,"projection history bound reached");
    let dir=history.join(&plan.token);security::create_private(&dir)?;let lease=RootLease::open(&dir)?;
    let old=security::open_move_locked(&dir.join("old.bin"),true)?;security::private_file_locked(&old)?;old.sync_all()?;
    plan.old=Payload{id:security::locked_id(&old)?,bytes:0,digest:hash(b"")};
    let(new,payload)=stage(&dir,"new.bin",source,new_bytes,new_digest)?;plan.new=payload;
    ensure!(hash_file(source,new_bytes)?==new_digest,"fresh source changed before arm");
    fence()?;lease.verify()?;history_lease.verify()?;
    let raw=serde_json::to_vec(&plan)?;ensure!(raw.len()<=META_MAX as usize,"projection plan extent");let seal=hash(&raw);
    db.execute("INSERT INTO joint_v3_projection_update_v1 VALUES(?1,?2,?3,NULL,NULL)",params![plan.token,raw,seal])
        .context("fresh arm uncertain; no creation replay")?;
    let pending=Pending{plan,raw,seal,lease,old,new,written:false,created_id:None};pending.check(db)?;Ok(pending)
}
// Explicit scoped pending inspection: no mutation, native authority, claim
// reconstruction or replay. A generation/owner mismatch or missing payload
// holds. This only reports whether both retained bytes match the sealed plan.
#[allow(dead_code)]
pub(super) fn review_pending(db:&Connection,state:&Path,expected:&Plan)->Result<(Payload,Payload)>{
    ensure!(hex16(&expected.token)&&table_present(db)?,"pending review token/schema");
    let (raw,seal):(Vec<u8>,String)=db.query_row("SELECT plan,seal FROM main.joint_v3_projection_update_v1 WHERE token=?1 AND receipt IS NULL
        AND typeof(plan)='blob' AND length(plan) BETWEEN 1 AND ?2 AND typeof(seal)='text' AND length(CAST(seal AS BLOB))=64",
        params![expected.token,META_MAX],|r|Ok((r.get(0)?,r.get(1)?)))?;
    ensure!(hash(&raw)==seal,"pending review seal changed");
    let p:Plan=serde_json::from_slice(&raw)?;let mut expected=expected.clone();expected.old=p.old.clone();expected.new=p.new.clone();
    ensure!(p==expected&&serde_json::to_vec(&p)?==raw
        &&p.old.bytes.checked_add(p.new.bytes).is_some_and(|n|n<=MAX_OPERATION_BYTES),"pending review scope or extent");
    let root=state.join(HISTORY);let lease=RootLease::open(&root.join(&p.token))?;
    for(name,stored) in [("old.bin",&p.old),("new.bin",&p.new)]{
        let path=root.join(&p.token).join(name);let mut f=security::private_archive_locked(&path)?;
        security::locked_path_matches(&f,&path)?;
        ensure!(security::locked_id(&f)?==stored.id&&hash_file(&mut f,stored.bytes)?==stored.digest,"pending payload integrity changed");
        ensure!(security::locked_id(&f)?==stored.id,"pending payload identity changed");
    }
    lease.verify()?;
    Ok((p.old,p.new))
}
impl Pending {
    fn item_id(&self)->Result<&str>{
        if self.plan.fresh {self.created_id.as_deref().context("fresh item identity not committed")}
        else {Ok(self.plan.item_id.as_str())}
    }
    pub(super) fn authorize_missing_parents(&self,db:&Connection,missing:&[String])->Result<()>{
        self.check(db)?;ensure!(self.plan.fresh&&!self.written&&self.created_id.is_none()
            &&self.plan.missing_parents==missing,"fresh parent intent changed");Ok(())
    }
    // CREATE_NEW happened only after the plan was persisted. Bind its actual
    // physical identity before writing a single data byte. Any lost result HOLD.
    pub(super) fn write_fresh_once(mut self,db:&Connection,target:&mut File,fence:&dyn Fn()->Result<()>)->Result<Self>{
        self.check(db)?;fence()?;
        ensure!(self.plan.fresh&&!self.written&&self.created_id.is_none()&&target.metadata()?.len()==0,"fresh target not empty");
        let id=security::locked_id(target)?;
        ensure!(db.execute("UPDATE joint_v3_projection_update_v1 SET created_id=?1 WHERE token=?2 AND plan=?3 AND seal=?4 AND created_id IS NULL AND receipt IS NULL",
            params![id,self.plan.token,self.raw,self.seal])?==1,"fresh identity arm uncertain");
        self.created_id=Some(id);self.written=true;self.check(db)?;
        ensure!(hash_file(&mut self.new,self.plan.new.bytes)?==self.plan.new.digest,"fresh staged data changed");
        self.new.seek(SeekFrom::Start(0))?;target.seek(SeekFrom::Start(0))?;
        ensure!(std::io::copy(&mut self.new,target)?==self.plan.new.bytes,"fresh projection write uncertain");
        target.sync_all()?;
        ensure!(security::locked_id(target)?==self.item_id()?&&hash_file(target,self.plan.new.bytes)?==self.plan.new.digest,"fresh projection readback uncertain");
        fence()?;self.check(db)?;Ok(self)
    }
    fn check(&self,db:&Connection)->Result<()>{
        self.lease.verify()?;
        let n:i64=db.query_row("SELECT count(*) FROM main.joint_v3_projection_update_v1 WHERE token=?1 AND plan=?2 AND seal=?3 AND created_id IS ?4 AND receipt IS NULL",params![self.plan.token,self.raw,self.seal,self.created_id],|r|r.get(0))?;
        ensure!(n==1&&hash(&self.raw)==self.seal,"projection intent changed");
        for (f,p) in [(&self.old,&self.plan.old),(&self.new,&self.plan.new)]{
            ensure!(security::locked_id(f)?==p.id&&f.metadata()?.len()==p.bytes,"projection payload handle drift");
        }
        Ok(())
    }
    // Consumes the private in-process write right. No public reopen constructor.
    // If write or final readback fails, the DB remains armed and both payloads
    // survive; no rollback by pathname, replay, or restoration is attempted.
    #[cfg(test)]
    fn write_once(self,db:&Connection,target:&mut File,fence:&dyn Fn()->Result<()>)->Result<Self>{
        self.write_once_with(db,target,fence,&||Ok(()),||Ok(()))
    }
    pub(super) fn write_once_checked(self,db:&Connection,target:&mut File,fence:&dyn Fn()->Result<()>,prewrite:&dyn Fn()->Result<()>)->Result<Self>{
        self.write_once_with(db,target,fence,prewrite,||Ok(()))
    }
    fn write_once_with(mut self,db:&Connection,target:&mut File,fence:&dyn Fn()->Result<()>,
        prewrite:&dyn Fn()->Result<()>,after_clear:impl FnOnce()->Result<()>)->Result<Self>{
        self.check(db)?;fence()?;ensure!(!self.written&&!self.plan.fresh,"projection write claim already used or wrong route");
        self.written=true;
        ensure!(security::locked_id(target)?==self.plan.item_id
            &&hash_file(target,self.plan.old.bytes)?==self.plan.old.digest
            &&hash_file(&mut self.old,self.plan.old.bytes)?==self.plan.old.digest
            &&hash_file(&mut self.new,self.plan.new.bytes)?==self.plan.new.digest,"projection prewrite mismatch");
        // Final exact prior ACK observation in same held writer session.
        // An unavailable native read or drift cannot permit target truncation.
        prewrite()?;fence()?;
        target.seek(SeekFrom::Start(0))?;self.new.seek(SeekFrom::Start(0))?;
        target.set_len(0)?;
        after_clear().context("projection write interrupted; retain old/new and HOLD")?;
        ensure!(std::io::copy(&mut self.new,target)?==self.plan.new.bytes,"projection write uncertain");
        target.sync_all()?;
        ensure!(security::locked_id(target)?==self.plan.item_id&&hash_file(target,self.plan.new.bytes)?==self.plan.new.digest,"projection write readback uncertain");
        fence()?;self.check(db)?;Ok(self)
    }
    pub(super) fn require_ack_row(&self,row:&StoredItemRow,receipt:&JointV3PublicationReceipt)->Result<()>{
        self.require_ack_fields(row,&ProjectionAckFields::from(receipt))
    }
    pub(super) fn require_ack_fields(&self,row:&StoredItemRow,receipt:&ProjectionAckFields<'_>)->Result<()>{
        ensure!(row.state=="Acknowledged"&&row.relative_path==self.plan.relative
            &&row.catalog_generation==self.plan.next_generation
            &&row.source_digest==self.plan.new.digest
            &&row.catalog_digest==self.plan.next_catalog&&row.baseline_digest==self.plan.next_baseline
            &&row.layout_tag==receipt.layout_tag
            &&row.ack_digest.as_deref()==Some(receipt.ack_digest),
            "projection exact durable ACK/next catalog/source changed");
        Ok(())
    }
    pub(super) fn finish(self,db:&Connection,target:&mut File,receipt:&JointV3PublicationReceipt,fence:&dyn Fn()->Result<()>)->Result<()>{
        self.finish_fields(db,target,&ProjectionAckFields::from(receipt),fence)
    }
    pub(super) fn finish_fields(mut self,db:&Connection,target:&mut File,receipt:&ProjectionAckFields<'_>,fence:&dyn Fn()->Result<()>)->Result<()>{
        self.check(db)?;full(db)?;fence()?;ensure!(self.written,"projection write not issued");
        ensure!(receipt.root_physical_id==self.plan.root_id&&receipt.registration_generation_hex==self.plan.registration
            &&receipt.item_physical_id==self.item_id()?&&receipt.source_physical_id==self.plan.source_id
            &&receipt.relative_path==self.plan.relative&&receipt.catalog_generation==self.plan.next_generation
            &&valid_digest_hex(&receipt.ack_digest)
            &&security::locked_id(target)?==self.item_id()?
            &&hash_file(target,self.plan.new.bytes)?==self.plan.new.digest
            &&hash_file(&mut self.old,self.plan.old.bytes)?==self.plan.old.digest
            &&hash_file(&mut self.new,self.plan.new.bytes)?==self.plan.new.digest,"projection receipt or data mismatch");
        ensure!(db.execute("UPDATE joint_v3_projection_update_v1 SET receipt=?1 WHERE token=?2 AND plan=?3 AND seal=?4 AND created_id IS ?5 AND receipt IS NULL",params![format!("{}{}",receipt.ack_digest,hash(format!("{}{}{}",self.seal,receipt.ack_digest,self.item_id()?).as_bytes())),self.plan.token,self.raw,self.seal,self.created_id])?==1,"projection receipt CAS uncertain");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn same_fid_fixture(root:&Path)->Result<(Connection,File,File,Plan,Vec<u8>,Vec<u8>)>{
        let db_path=root.join("journal.sqlite");drop(security::open_move_locked(&db_path,true)?);
        let db=Connection::open_with_flags(&db_path,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.pragma_update(None,"journal_mode","DELETE")?;db.pragma_update(None,"synchronous","FULL")?;
        let mut target=security::open_move_locked(&root.join("display.bin"),true)?;
        let mut source=security::open_move_locked(&root.join("source.bin"),true)?;
        // Larger than the detached small-payload test model; streamed owned data.
        let old=vec![7u8;2*1024*1024+17];let new=vec![9u8;3*1024*1024+29];
        target.write_all(&old)?;target.sync_all()?;source.write_all(&new)?;source.sync_all()?;
        let id=security::locked_id(&target)?;let source_id=security::locked_id(&source)?;
        let dummy=Payload{id:String::new(),bytes:0,digest:String::new()};
        let plan=Plan{token:"01".repeat(16),root_id:"synthetic-root".into(),registration:"02".repeat(16),
            owner_epoch:"03".repeat(16),item_id:id,relative:"display.bin".into(),source_id,
            old_ack:"a".repeat(64),fresh:false,missing_parents:vec![],prior_generation:1,next_generation:2,prior_catalog:"b".repeat(64),next_catalog:"c".repeat(64),
            prior_baseline:"d".repeat(64),next_baseline:"e".repeat(64),old:dummy.clone(),new:dummy};
        Ok((db,target,source,plan,old,new))
    }
    #[test]
    fn v3_streamed_projection_same_fid_and_interrupted_payload_retention()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("private");security::create_private(&root)?;let root=root.canonicalize()?;
        let (db,mut target,mut source,plan,old,new)=same_fid_fixture(&root)?;
        let pending=arm(&db,&root,plan.clone(),&mut target,&mut source,&hash(&old),new.len() as u64,&hash(&new),&||Ok(()))?;
        assert!(check_idle(&db,&root).is_err());
        let pending=pending.write_once(&db,&mut target,&||Ok(()))?;
        assert_eq!(security::locked_id(&target)?,plan.item_id);
        assert_eq!(hash_file(&mut target,new.len() as u64)?,hash(&new));
        let receipt=JointV3PublicationReceipt{root_physical_id:plan.root_id.clone(),item_physical_id:plan.item_id.clone(),
            source_physical_id:plan.source_id.clone(),relative_path:plan.relative.clone(),registration_generation_hex:plan.registration.clone(),
            catalog_generation:2,layout_mode:JointV3LayoutMode::NonSplitMarker4{wire_bytes:new.len() as u64},
            published_resources:vec![],logical_resources:vec![],readback_states:vec![],ack_digest:"f".repeat(64),id5_published:false,id7_published:false,confirmed_empty_display:false};
        pending.finish(&db,&mut target,&receipt,&||Ok(()))?;check_idle(&db,&root)?;
        let stage=root.join(HISTORY).join(&plan.token);
        assert_eq!(fs::read(stage.join("old.bin"))?,old);assert_eq!(fs::read(stage.join("new.bin"))?,new);
        let t2=tempfile::tempdir()?;let root=t2.path().join("private");security::create_private(&root)?;let root=root.canonicalize()?;
        let (db,mut target,mut source,plan,old,new)=same_fid_fixture(&root)?;
        let pending=arm(&db,&root,plan.clone(),&mut target,&mut source,&hash(&old),new.len() as u64,&hash(&new),&||Ok(()))?;
        assert!(pending.write_once_with(&db,&mut target,&||Ok(()),&||Ok(()),||bail!("fixture after clear")).is_err());
        assert_eq!(security::locked_id(&target)?,plan.item_id);assert_eq!(target.metadata()?.len(),0);
        drop(target);drop(source);drop(db);
        let stage=root.join(HISTORY).join(&plan.token);
        assert_eq!(fs::read(stage.join("old.bin"))?,old);assert_eq!(fs::read(stage.join("new.bin"))?,new);
        let before=fs::read(root.join("journal.sqlite"))?;
        let ro=Connection::open_with_flags(root.join("journal.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        assert!(check_idle(&ro,&root).is_err());
        let(a,b)=review_pending(&ro,&root,&plan)?;assert_eq!(a.digest,hash(&old));assert_eq!(b.digest,hash(&new));
        let old_path=stage.join("old.bin");let old_id=security::identity(&old_path,false)?;
        fs::write(&old_path,vec![8u8;old.len()])?;assert_eq!(security::identity(&old_path,false)?,old_id);
        assert!(review_pending(&ro,&root,&plan).is_err());
        drop(ro);assert_eq!(fs::read(root.join("journal.sqlite"))?,before);
        let t3=tempfile::tempdir()?;let root=t3.path().join("private");security::create_private(&root)?;let root=root.canonicalize()?;
        let (db,mut target,mut source,plan,old,new)=same_fid_fixture(&root)?;
        let pending=arm(&db,&root,plan.clone(),&mut target,&mut source,&hash(&old),new.len() as u64,&hash(&new),&||Ok(()))?;
        let mut entered=false;
        let called=std::cell::Cell::new(false);
        assert!(pending.write_once_with(&db,&mut target,&||Ok(()),&||{called.set(true);bail!("fixture prior ACK drift")},||{entered=true;Ok(())}).is_err());
        assert!(called.get()&&!entered);assert_eq!(security::locked_id(&target)?,plan.item_id);
        assert_eq!(hash_file(&mut target,old.len() as u64)?,hash(&old));
        assert!(check_idle(&db,&root).is_err());let(a,b)=review_pending(&db,&root,&plan)?;
        assert_eq!(a.digest,hash(&old));assert_eq!(b.digest,hash(&new));
        Ok(())
    }

    #[test]
    fn v3_streamed_fresh_projection_intent_binds_created_id_and_refuses_collision()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("private");security::create_private(&root)?;let root=root.canonicalize()?;
        let (db,old_target,mut source,mut plan,old,new)=same_fid_fixture(&root)?;
        drop(old_target);plan.fresh=true;plan.item_id.clear();plan.old_ack.clear();
        plan.prior_generation=0;plan.prior_catalog.clear();plan.prior_baseline.clear();
        plan.relative="newdir/deeper/new.bin".into();plan.missing_parents=vec!["newdir".into(),"newdir/deeper".into()];
        let target_path=root.join("newdir").join("deeper").join("new.bin");
        assert!(!target_path.exists()&&!root.join("newdir").exists());
        let pending=arm_fresh(&db,&root,plan.clone(),&mut source,new.len() as u64,&hash(&new),&||Ok(()))?;
        assert!(!root.join("newdir").exists());assert!(check_idle(&db,&root).is_err());
        assert!(pending.authorize_missing_parents(&db,&["wrong".into()]).is_err());
        pending.authorize_missing_parents(&db,&plan.missing_parents)?;
        // Owned synthetic fixture represents parent creation after the exact
        // intent; this is not a test of native registered-root authority.
        fs::create_dir(root.join("newdir"))?;fs::create_dir(root.join("newdir/deeper"))?;
        let mut target=fs::OpenOptions::new().read(true).write(true).share_mode(0).create_new(true).open(&target_path)?;
        let id=security::locked_id(&target)?;
        let before:Option<String>=db.query_row("SELECT created_id FROM joint_v3_projection_update_v1",[],|r|r.get(0))?;
        assert!(before.is_none());assert_eq!(target.metadata()?.len(),0);
        let pending=pending.write_fresh_once(&db,&mut target,&||Ok(()))?;
        let bound:String=db.query_row("SELECT created_id FROM joint_v3_projection_update_v1",[],|r|r.get(0))?;
        assert_eq!(bound,id);assert_eq!(hash_file(&mut target,new.len() as u64)?,hash(&new));
        let receipt=JointV3PublicationReceipt{root_physical_id:plan.root_id.clone(),item_physical_id:id,
            source_physical_id:plan.source_id.clone(),relative_path:plan.relative.clone(),registration_generation_hex:plan.registration.clone(),
            catalog_generation:2,layout_mode:JointV3LayoutMode::NonSplitMarker4{wire_bytes:new.len() as u64},
            published_resources:vec![],logical_resources:vec![],readback_states:vec![],ack_digest:"f".repeat(64),id5_published:false,id7_published:false,confirmed_empty_display:false};
        pending.finish(&db,&mut target,&receipt,&||Ok(()))?;check_idle(&db,&root)?;
        let stage=root.join(HISTORY).join(&plan.token);
        let raw:Vec<u8>=db.query_row("SELECT plan FROM joint_v3_projection_update_v1",[],|r|r.get(0))?;
        let sealed:Plan=serde_json::from_slice(&raw)?;
        assert!(sealed.fresh&&sealed.item_id.is_empty()&&sealed.old.bytes==0&&sealed.old.digest==hash(b""));
        assert_eq!(fs::read(stage.join("old.bin"))?,b"");assert_eq!(fs::read(stage.join("new.bin"))?,new);
        assert_eq!(fs::read(root.join("display.bin"))?,old);
        // Independent late occupant after durable absence intent: CreateNew
        // refuses it; pending remains and the new payload is retained.
        let t2=tempfile::tempdir()?;let root=t2.path().join("private");security::create_private(&root)?;let root=root.canonicalize()?;
        let (db,old_target,mut source,mut plan,old,new)=same_fid_fixture(&root)?;
        drop(old_target);plan.fresh=true;plan.item_id.clear();plan.old_ack.clear();plan.prior_generation=0;
        plan.prior_catalog.clear();plan.prior_baseline.clear();plan.relative="late.bin".into();
        let pending=arm_fresh(&db,&root,plan.clone(),&mut source,new.len() as u64,&hash(&new),&||Ok(()))?;
        let late=root.join("late.bin");fs::write(&late,b"independent occupant")?;
        let id=security::identity(&late,false)?;
        assert!(fs::OpenOptions::new().write(true).create_new(true).open(&late).is_err());
        drop(pending);assert!(check_idle(&db,&root).is_err());
        let created:Option<String>=db.query_row("SELECT created_id FROM joint_v3_projection_update_v1",[],|r|r.get(0))?;
        assert!(created.is_none());assert_eq!(security::identity(&late,false)?,id);
        assert_eq!(fs::read(&late)?,b"independent occupant");
        assert_eq!(fs::read(root.join("display.bin"))?,old);
        assert_eq!(fs::read(root.join(HISTORY).join(&plan.token).join("new.bin"))?,new);
        Ok(())
    }
}
