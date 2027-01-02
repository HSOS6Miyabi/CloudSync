//! Startup check of the content encryption key, shared by the storage drivers.
//! A second key in one workspace leaves files that neither key can read alone,
//! so a driver checks the key before it uploads, deletes or downloads anything.
use crate::{
    model::Workspace,
    owned_workspace_state::open_owned_workspace_state,
    storage_transforms::WorkspaceTransforms,
    sync_autorepair::{classify_error,ErrorKind},
};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,OptionalExtension};
use std::{cmp::Reverse,collections::{BTreeSet,BinaryHeap}};
use wps365_sdk::transform::{CRYPT_BLOCK_SIZE,CRYPT_HEADER_SIZE,CRYPT_MAGIC};

const MODULE:&str="content_key";
const VERSION:i64=1;
/// Files read to prove a key that was never recorded: the newest and an even
/// spread, because one run of CloudSync writes all its files with one key.
const MAX_PROOF_FILES:usize=256;
const SHOWN_FILES:usize=10;

/// The configured key does not read the files of this workspace, or files that
/// would confirm it are gone.
#[derive(Debug)]
pub struct KeyMismatch{unconfirmed:bool}
#[cfg(test)]
impl KeyMismatch{
    pub(crate) fn for_test(unconfirmed:bool)->Self{Self{unconfirmed}}
}
impl std::fmt::Display for KeyMismatch{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str(if self.unconfirmed{"the encryption key cannot be confirmed for every file stored by this workspace"}
            else{"the encryption key does not match the files stored by this workspace"})
    }
}
impl std::error::Error for KeyMismatch{}
pub fn is_mismatch(error:&anyhow::Error)->bool{error.downcast_ref::<KeyMismatch>().is_some()}
/// No stored file speaks against the key, but not every one confirms it.
pub fn is_unconfirmed(error:&anyhow::Error)->bool{error.downcast_ref::<KeyMismatch>().is_some_and(|m|m.unconfirmed)}

/// The files a driver has recorded as stored encrypted.
pub trait EncryptedFiles{
    fn count(&self)->Result<usize>;
    /// Whether a key without a record needs the proof of every file. Otherwise a
    /// sample is read, and files without provable content do not count.
    fn every_file_must_prove(&self)->bool{false}
    /// Whether this file was recorded without any content.
    fn recorded_empty(&self,_path:&str)->Result<bool>{Ok(false)}
    /// Every file in path order, with its modification time where known.
    fn each(&self,visit:&mut dyn FnMut(&str,i64)->Result<()>)->Result<()>;
    /// At most `limit` stored bytes from the start. `None` without such a file.
    fn read_start(&self,path:&str,limit:u64)->Result<Option<Vec<u8>>>;
}

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub enum KeyGate{
    #[default]Unchecked,
    /// The user continues with the configured key although stored files use another.
    Accept,
    Checked,
}
impl KeyGate{
    pub fn checked(self)->bool{self==Self::Checked}
    /// Other settings were loaded. An explicit choice of the user remains.
    pub fn reset(&mut self){if self.checked(){*self=Self::Unchecked;}}
    pub fn check(&mut self,w:&Workspace,driver:&str,files:&impl EncryptedFiles,key:Option<&WorkspaceTransforms>)->Result<()>{
        if !self.checked(){
            admit(w,driver,files,key,*self==Self::Accept)?;
            *self=Self::Checked;
        }
        Ok(())
    }
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct KeyRecord{pub identity:Option<String>,pub encrypts:bool}

pub fn read_record(w:&Workspace)->Result<Option<KeyRecord>>{
    let Some(db)=open_owned_workspace_state(w,false)? else{return Ok(None)};
    let version:Option<i64>=db.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    let Some(version)=version else{return Ok(None)};
    ensure!(version==VERSION,"the encryption key record has an unsupported version");
    Ok(db.query_row("SELECT identity,encrypts FROM content_key WHERE id=1",[],
        |r|Ok(KeyRecord{identity:r.get(0)?,encrypts:r.get(1)?})).optional()?)
}
fn write_record(w:&Workspace,record:&KeyRecord)->Result<()>{
    let mut db=open_owned_workspace_state(w,true)?.context("workspace state unavailable")?;
    cloudsync_workspace_state::ensure_schema(&mut db,MODULE,VERSION,|tx|{
        tx.execute_batch("CREATE TABLE content_key(id INTEGER PRIMARY KEY CHECK(id=1),identity TEXT,encrypts INTEGER NOT NULL)")?;
        Ok(())
    })?;
    db.execute("INSERT INTO content_key VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET identity=excluded.identity,encrypts=excluded.encrypts",
        params![record.identity,record.encrypts])?;
    Ok(())
}

fn sample(files:&impl EncryptedFiles,total:usize)->Result<Vec<String>>{
    let half=MAX_PROOF_FILES/2;
    let step=if total<=MAX_PROOF_FILES{1}else{total/half};
    let limit=if step==1{MAX_PROOF_FILES}else{half};
    let (mut spread,mut newest,mut index)=(BTreeSet::new(),BinaryHeap::new(),0);
    files.each(&mut |path,modified|{
        if index%step==0&&spread.len()<limit{spread.insert(path.to_owned());}
        index+=1;
        if step>1&&(newest.len()<half||newest.peek().is_some_and(|Reverse((oldest,_))|modified>*oldest)){
            newest.push(Reverse((modified,path.to_owned())));
            if newest.len()>half{newest.pop();}
        }
        Ok(())
    })?;
    spread.extend(newest.into_iter().map(|Reverse((_,path))|path));
    Ok(spread.into_iter().collect())
}
fn shown(files:&[String])->String{
    let mut text=files.iter().take(SHOWN_FILES).map(|p|format!("{p:?}")).collect::<Vec<_>>().join(", ");
    if files.len()>SHOWN_FILES{text.push_str(&format!(" and {} more",files.len()-SHOWN_FILES));}
    text
}
fn counted(files:usize)->String{if files==1{"1 file".into()}else{format!("{files} files")}}
fn are(files:usize)->String{format!("{} {}",counted(files),if files==1{"is"}else{"are"})}
fn refused(detail:String)->anyhow::Error{refusal(detail,false)}
fn refusal(detail:String,unconfirmed:bool)->anyhow::Error{
    anyhow::anyhow!("{detail} Nothing was uploaded, downloaded or deleted.").context(KeyMismatch{unconfirmed})
}

/// What the key reads. Each file costs at most one cipher block.
#[derive(Default)]
struct Proof{
    fits:usize,other:Vec<String>,
    /// Empty by the record and in the storage: no content that a key could lose.
    empty:usize,
    missing:Vec<String>,
    /// Stored bytes that are no encrypted content although the record says so.
    replaced:Vec<String>,
    unreadable:usize,failed:Option<anyhow::Error>,
}
impl Proof{
    const UNPROVEN:&'static str="the encryption key could not be checked because stored files could not be read; nothing was changed";
    fn add(&mut self,files:&impl EncryptedFiles,key:&WorkspaceTransforms,path:&str)->Result<()>{
        let opens=files.read_start(path,(CRYPT_HEADER_SIZE+CRYPT_BLOCK_SIZE) as u64)
            .and_then(|wire|wire.map(|wire|Ok((key.opens_crypt_prefix(&wire)?,wire))).transpose());
        match opens{
            Ok(Some((Some(true),_)))=>self.fits+=1,
            Ok(Some((Some(false),_)))=>self.other.push(path.to_owned()),
            Ok(Some((None,wire)))=>{
                if wire.len()==CRYPT_HEADER_SIZE&&wire.starts_with(CRYPT_MAGIC)&&files.recorded_empty(path)?{self.empty+=1;}
                else{self.replaced.push(path.to_owned());}
            }
            Ok(None)=>self.missing.push(path.to_owned()),
            Err(error)=>{
                // An offline storage fails for every file; one broken file does not.
                if matches!(classify_error(&error),ErrorKind::NetworkOrTransport|ErrorKind::RateLimitOrService|ErrorKind::AuthExpired){
                    return Err(error.context(Self::UNPROVEN));
                }
                self.unreadable+=1;self.failed=Some(error);
            }
        }
        Ok(())
    }
    fn finish(mut self)->Result<Self>{
        match self.failed.take(){
            Some(error) if self.fits==0&&self.other.is_empty()=>Err(error.context(Self::UNPROVEN)),
            _=>Ok(self),
        }
    }
}

/// Refuses a key that does not fit the stored files, and records one that does.
pub fn admit(w:&Workspace,driver:&str,files:&impl EncryptedFiles,next:Option<&WorkspaceTransforms>,accept:bool)->Result<()>{
    let identity=match next{Some(t)=>t.crypt_key_identity()?.map(|k|k.to_hex().to_string()),None=>None};
    let encrypts=next.is_some_and(|t|t.policy().base().encrypt||t.policy().rules().iter().any(|r|r.patch.encrypt==Some(true)));
    if identity.is_none()&&files.count()?==0{return Ok(())}

    let recorded=read_record(w)?;
    let record=KeyRecord{identity,encrypts};
    if let Some(old)=recorded.as_ref().filter(|old|old.identity==record.identity){
        if old.encrypts&&!encrypts{
            eprintln!("{driver} encryption is switched off: new and changed files are stored unencrypted from now on.");
        }
        return if *old==record{Ok(())}else{write_record(w,&record)};
    }
    let total=files.count()?;
    // No stored file depends on a key, so a new or corrected one is harmless.
    if total==0{return write_record(w,&record)}

    let key=next.filter(|_|record.identity.is_some());
    if accept{
        if let Some(key)=key{
            let mut proof=Proof::default();
            files.each(&mut |path,_|proof.add(files,key,path))?;
            let proof=proof.finish()?;
            for path in &proof.other{eprintln!("{driver} encryption key does not read: {path}");}
            eprintln!("{driver} encryption key accepted. Encrypted files: {total}, readable: {}, not readable with this key: {}, not checked because of read errors: {}. Save the unreadable files again to upload them with this key.",
                proof.fits,proof.other.len(),proof.unreadable);
        }else{
            eprintln!("{driver} continues without an encryption key. Files that stay encrypted in the storage: {total}.");
        }
        return write_record(w,&record);
    }
    let Some(key)=key else{
        return Err(refused(format!("The storage holds {total} encrypted files of this workspace, but no encryption password is configured. Restore the original password and salt.")));
    };
    if recorded.is_some_and(|old|old.identity.is_some()){
        return Err(refused(format!("The encryption password or salt changed, but the storage holds {total} files encrypted with the original one. Restore the original password and salt, or use a new workspace for the new key.")));
    }

    let mut proof=Proof::default();
    if files.every_file_must_prove(){files.each(&mut |path,_|proof.add(files,key,path))?;}
    else{for path in sample(files,total)?{proof.add(files,key,&path)?;}}
    let proof=proof.finish()?;
    if !proof.other.is_empty(){
        return Err(refused(if proof.fits==0{
            format!("The configured encryption password or salt does not open {} stored by this workspace: {}. Restore the original password and salt.",counted(proof.other.len()),shown(&proof.other))
        }else{
            format!("The configured encryption password and salt open {} of {} checked files, but not: {}. Those were stored with another key or are damaged. Restore the original password and salt if this is the wrong one. To keep it, run the same command once with --once --accept-encryption-key, which lists every affected file.",
                proof.fits,proof.fits+proof.other.len(),shown(&proof.other))
        }));
    }
    if files.every_file_must_prove()&&proof.fits+proof.empty!=total{
        ensure!(proof.unreadable==0,Proof::UNPROVEN);
        // The confirmed files are no proof for the others, but nothing says the key is wrong.
        let mut text=format!("Only {} of {} encrypted files confirm the configured encryption key.",proof.fits,total-proof.empty);
        if !proof.missing.is_empty(){
            text.push_str(&format!(" {} missing in the storage, so the key cannot be confirmed for them: {}.",are(proof.missing.len()),shown(&proof.missing)));
        }
        if !proof.replaced.is_empty(){
            text.push_str(&format!(" {} no longer the encrypted content that this workspace stored, so the key cannot be confirmed for them: {}.",are(proof.replaced.len()),shown(&proof.replaced)));
        }
        text.push_str(" Restore them in the storage, or run the same command once with --once --accept-encryption-key to keep the configured key.");
        return Err(refusal(text,true));
    }
    if proof.fits==0{
        // Empty, replaced or missing files fit every key, so nothing speaks
        // against this one. The next start tries again.
        eprintln!("{driver} encryption key could not be confirmed: none of the {total} encrypted files has content that proves it. Synchronization continues.");
        return Ok(());
    }
    write_record(w,&record)?;
    eprintln!("{driver} encryption key confirmed with {} of {total} encrypted files and recorded.",proof.fits);
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn large_workspaces_are_sampled_over_time_and_path()->Result<()>{
        struct Listed(Vec<(String,i64)>);
        impl EncryptedFiles for Listed{
            fn count(&self)->Result<usize>{Ok(self.0.len())}
            fn each(&self,visit:&mut dyn FnMut(&str,i64)->Result<()>)->Result<()>{self.0.iter().try_for_each(|(p,m)|visit(p,*m))}
            fn read_start(&self,_:&str,_:u64)->Result<Option<Vec<u8>>>{Ok(None)}
        }
        let list=|n:usize|Listed((0..n).map(|i|(format!("{i:05}"),i64::from(i==4999))).collect());
        assert_eq!(sample(&list(MAX_PROOF_FILES),MAX_PROOF_FILES)?.len(),MAX_PROOF_FILES);
        let files=sample(&list(10_000),10_000)?;
        assert!(files.len()<=MAX_PROOF_FILES&&files.iter().any(|p|p=="04999"));
        for tenth in 0..10{assert!(files.iter().any(|p|p.starts_with(&format!("0{tenth}"))),"{tenth}");}
        Ok(())
    }
}
