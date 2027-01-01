//! Exact raw stored-stream visitor for callers retaining an independent
//! provider/scope/provenance receipt. Never auto-decode or create a wire file.
//! A visitor may only write a private, uncommitted sink: bytes are not an
//! authority until the complete raw receipt and revision checks succeed.
use super::*;
use super::transformed_range::{check_revision,wire_receipt};

#[derive(Clone,Debug,Eq,PartialEq)]
pub struct VerifiedStoredStreamObservation{
    pub size:u64,pub blake3:String,pub sha1:String,pub has_rclone_magic:bool,
}
impl WpsClient{
    /// Visit the exact selected stored revision once. Both known stored SHA-1
    /// and version/size are mandatory; a previously retained strong BLAKE3 may
    /// additionally be required. No arbitrary URL, no file spool and no retry
    /// into a visitor-owned sink once the visitor has started.
    #[doc(hidden)]
    pub fn visit_verified_stored_revision<T>(&self,group:i64,file:i64,version:i64,size:u64,
        sha1:&str,expected_blake3:Option<&str>,visitor:impl FnOnce(&mut dyn Read)->Result<T>,
    )->Result<(T,VerifiedStoredStreamObservation)>{
        ensure!(!self.seed_only_ephemeral,"saved-seed raw stream visitor is not authorized");
        ensure!(version>0&&sha1.len()==40&&sha1.bytes().all(|b|b.is_ascii_hexdigit())&&
            expected_blake3.is_none_or(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())),"invalid expected WPS stored revision");
        let before=self.metadata(file)?;
        ensure!(check_revision(&before,group,file)?==size&&before.fver==version&&(before.fsha.is_empty()||before.fsha.eq_ignore_ascii_case(sha1)),
            "WPS stored stream differs from expected revision");
        let mut visitor=Some(visitor);
        let result=self.download_complete_with_consumer(group,file,None,None,|response,advertised,_|{
            use CompleteDownloadAttemptError::{Retry,Terminal};
            if advertised.is_some_and(|n|n!=size){return Err(Terminal(anyhow!("WPS stored revision response extent differs")));}
            let mut wire=CompleteDownloadReader::new(response,Some(size),None,None);
            let mut head=[0u8;8];let prefix=(size.min(8)) as usize;
            if let Err(e)=wire.read_exact(&mut head[..prefix]){return Err(Retry(e.into()));}
            let has_magic=prefix==8&&head==*crate::transform::CRYPT_MAGIC;
            let mut replay=std::io::Cursor::new(&head[..prefix]).chain(&mut wire);
            let visit=visitor.take().ok_or_else(||Terminal(anyhow!("WPS private stored visitor was already used")))?;
            // No automatic retry into a partially written owner stage.
            let value=visit(&mut replay).map_err(Terminal)?;drop(replay);
            let receipt=wire_receipt(wire,Some(size)).map_err(|e|match e{Retry(e)|Terminal(e)=>Terminal(e)})?;
            let actual=VerifiedStoredStreamObservation{size:receipt.size,blake3:receipt.hash.to_hex().to_string(),sha1:receipt.sha1,has_rclone_magic:has_magic};
            if !actual.sha1.eq_ignore_ascii_case(sha1)||expected_blake3.is_some_and(|s|!actual.blake3.eq_ignore_ascii_case(s)){
                return Err(Terminal(anyhow!("WPS stored stream digest differs from exact provenance")));
            }
            Ok((value,actual))
        })?;
        ensure!(self.metadata(file)?==before,"WPS stored revision changed during private visitor");
        Ok(result)
    }
}
