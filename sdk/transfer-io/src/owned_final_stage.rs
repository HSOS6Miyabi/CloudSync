//! A target-agnostic owned final payload inode. The transfer/decoder may
//! produce the sole stage and verify its complete bytes, but only the
//! authoritative host journal may bind a final name or publish/replace it.
use std::io::{self,Read,Write};

pub trait OwnedFinalStage:Sized{
    /// Scope-specific budget applied to actual logical output bytes.
    fn max_logical_bytes(&self)->u64;
    /// Independent positional writer at zero for the owned stage. No
    /// pathname reopened and no new full-size intermediate object.
    fn writer(&mut self)->io::Result<Box<dyn Write+'_>>;
    /// Independent readback cursor at zero for the same physical identity.
    fn readback(&self)->io::Result<Box<dyn Read+'_>>;
    fn sync(&self)->io::Result<()>;
    /// Actual physical/scope ownership proof. Not a content digest witness.
    fn verify_identity(&self)->io::Result<()>;
    /// Explicit known-unpublished discard, consuming this exact owner.
    /// Implementations must use held identity or equivalent checked native
    /// operation, never remove an arbitrary current pathname.
    fn discard(self)->io::Result<()>;
}

/// Ownership transfer guard. Drop releases the owned object/handles only;
/// it intentionally never requests deletion. The stage implementation's Drop
/// must preserve any durable or uncertain stage. Abort is explicit, and only
/// legal after the caller positively knows no publication was dispatched.
pub struct OwnedFinalStageGuard<S:OwnedFinalStage>{stage:S}
impl<S:OwnedFinalStage> OwnedFinalStageGuard<S>{
    pub fn new(stage:S)->Self{Self{stage}}
    pub fn stage(&self)->&S{&self.stage}
    pub fn stage_mut(&mut self)->&mut S{&mut self.stage}
    pub fn take(self)->S{self.stage}
    pub fn abort(self)->io::Result<()>{self.stage.discard()}
}
