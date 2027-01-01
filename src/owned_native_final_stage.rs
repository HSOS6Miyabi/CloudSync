//! Shared host adapter: an existing explicitly allocated native final
//! candidate, not a temp-file factory or publication transaction.
use anyhow::{ensure,Result};
use cloudsync_transfer_io::{file::Exclusive,owned_final_stage::OwnedFinalStage};
use std::{fs::File,io::{self,Read,Write},path::{Path,PathBuf}};
use crate::managed_local_security as security;

/// The higher-level durable owner must supply a real CreateNew non-delete-
/// on-close stage, positively verify its parent/operation reservation, and
/// retain the pending journal on any uncertainty. Binding it here never
/// grants namespace mutation or allows opening a different path.
pub(crate) struct NativeOwnedFinalStage<P>{
    file:Exclusive,path:PathBuf,id:String,acl:String,cap:u64,owner:P,
}
impl<P:Fn(&Path,&File)->Result<()>> NativeOwnedFinalStage<P>{
    pub(crate) fn bind_created(file:Exclusive,path:PathBuf,cap:u64,owner:P)->Result<Self>{
        ensure!(path.is_absolute()&&cap!=u64::MAX,"invalid native final stage path/capacity");
        owner(&path,&file)?;
        security::locked_path_matches(&file,&path)?;
        ensure!(file.metadata()?.len()==0,"native final stage already contains payload");
        let id=security::full_file_identity_handle(&file)?;
        let acl=security::acl_fingerprint_handle(&file)?;
        let stage=Self{file,path,id,acl,cap,owner};stage.check()?;Ok(stage)
    }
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
        security::delete_locked(&self.file).map_err(io_error)
    }
}
