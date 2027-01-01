//! Shared host adapter: an existing explicitly allocated native final
//! candidate, not a temp-file factory or publication transaction.
use anyhow::{ensure,Result};
use cloudsync_transfer_io::{file::Exclusive,owned_final_stage::OwnedFinalStage};
use std::{fs::{self,File},io::{self,Read,Write},path::{Path,PathBuf},sync::{Arc,atomic::{AtomicBool,Ordering}}};
use crate::managed_local_security as security;

/// The higher-level durable owner must supply a real CreateNew non-delete-
/// on-close stage, positively verify its parent/operation reservation, and
/// retain the pending journal on any uncertainty. Binding it here never
/// grants namespace mutation or allows opening a different path.
pub(crate) struct NativeOwnedFinalStage<P>{
    file:Exclusive,path:PathBuf,id:String,acl:String,cap:u64,owner:P,discarded:Arc<AtomicBool>,
}
/// Opaque live-owner discard receipt. Only exact successful native
/// disposition and an absent name readback can set this bit.
pub(crate) struct NativeDiscardWitness{path:PathBuf,id:String,done:Arc<AtomicBool>}
impl NativeDiscardWitness{
    pub(crate) fn prove(&self,path:&Path,id:&str)->Result<()>{
        ensure!(self.done.load(Ordering::Acquire)&&self.path==path&&self.id==id
            &&fs::symlink_metadata(path).is_err_and(|e|e.kind()==io::ErrorKind::NotFound),
            "native unpublished discard unproved");Ok(())
    }
}
impl<P:Fn(&Path,&File)->Result<()>> NativeOwnedFinalStage<P>{
    pub(crate) fn bind_created(file:Exclusive,path:PathBuf,cap:u64,owner:P)->Result<Self>{
        ensure!(path.is_absolute()&&cap!=u64::MAX,"invalid native final stage path/capacity");
        owner(&path,&file)?;
        security::locked_path_matches(&file,&path)?;
        ensure!(file.metadata()?.len()==0,"native final stage already contains payload");
        let id=security::full_file_identity_handle(&file)?;
        let acl=security::acl_fingerprint_handle(&file)?;
        let stage=Self{file,path,id,acl,cap,owner,discarded:Arc::new(AtomicBool::new(false))};stage.check()?;Ok(stage)
    }
    pub(crate) fn discard_witness(&self)->NativeDiscardWitness{NativeDiscardWitness{path:self.path.clone(),id:self.id.clone(),done:self.discarded.clone()}}
    fn check(&self)->Result<()>{
        (self.owner)(&self.path,&self.file)?;
        security::locked_path_matches(&self.file,&self.path)?;
        ensure!(security::full_file_identity_handle(&self.file)?==self.id
            &&security::acl_fingerprint_handle(&self.file)?==self.acl
            &&self.file.metadata()?.len()<=self.cap,"native final candidate identity/ACL/extent changed");
        Ok(())
    }
    /// Actual held output handed to the journal publisher; never reopen or
    /// rename by filename here. On error no automatic path removal occurs.
    pub(crate) fn into_held(self)->Result<(Exclusive,PathBuf,String)>{
        self.check()?;Ok((self.file,self.path,self.id))
    }
}
fn io_error(e:anyhow::Error)->io::Error{io::Error::other(e.into_boxed_dyn_error())}
impl<P:Fn(&Path,&File)->Result<()>> OwnedFinalStage for NativeOwnedFinalStage<P>{
    fn max_logical_bytes(&self)->u64{self.cap}
    fn writer(&mut self)->io::Result<Box<dyn Write+'_>>{
        self.check().map_err(io_error)?;Ok(Box::new(self.file.writer()))
    }
    fn readback(&self)->io::Result<Box<dyn Read+'_>>{
        self.check().map_err(io_error)?;Ok(Box::new(self.file.reader()))
    }
    fn sync(&self)->io::Result<()>{self.file.sync_all()}
    fn verify_identity(&self)->io::Result<()>{self.check().map_err(io_error)}
    fn discard(self)->io::Result<()>{
        self.check().map_err(io_error)?;
        // Explicit known-unpublished owner disposal only. Drop itself never
        // requests deletion. No operation on the current pathname.
        security::delete_locked(&self.file).map_err(io_error)?;
        let Self{file,path,discarded,..}=self;drop(file);
        if !fs::symlink_metadata(&path).is_err_and(|e|e.kind()==io::ErrorKind::NotFound){return Err(io::Error::other("native discard absence unproved"))}
        discarded.store(true,Ordering::Release);Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn native_discard_token_requires_actual_held_disposition_and_absent_name()->Result<()>{
        let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;let path=root.join("candidate");
        let file=security::create_private_final_stage_io(&path)?;
        let id=security::full_file_identity_handle(&file)?;
        let stage=NativeOwnedFinalStage::bind_created(file,path.clone(),1024,|p:&Path,f:&File|{
            ensure!(p.parent()==Some(root.as_path()),"fixture owner mismatch");security::locked_path_matches(f,p)
        })?;
        let witness=stage.discard_witness();
        assert!(witness.prove(&path,&id).is_err());
        let mut stage=stage;stage.writer()?.write_all(b"actual private candidate")?;
        stage.discard()?;
        witness.prove(&path,&id)?;
        assert!(witness.prove(&path,&"0".repeat(49)).is_err());
        fs::write(&path,b"foreign generation")?;
        assert!(witness.prove(&path,&id).is_err());
        assert_eq!(fs::read(&path)?,b"foreign generation");Ok(())
    }
}
