//! WPS logical observation and transformed random reads. Reuses the same
//! complete-response reader/codec as full materialization, but emits only a
//! <=4MiB private logical window (or zero bytes for metadata/digest queries).
//! No stored, intermediate, decoded, or plaintext cache file is created.
use super::*;
use crate::transform::LogicalRangeSink;
use std::io;

/// Observed, revision-bracketed logical/stored content; no File or path is
/// retained. This is not mutation authority or proof of an immutable object.
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct LogicalObjectObservation{
    pub group_id:i64,pub file_id:i64,pub version:i64,
    pub size:u64,pub hash:String,pub sha1:String,
    pub stored_size:u64,pub stored_sha1:String,pub stored_hash:String,
    pub codec:&'static str,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct WireReceipt{pub(super) size:u64,pub(super) hash:blake3::Hash,pub(super) sha1:String}
pub(super) fn wire_receipt<R:Read>(reader:CompleteDownloadReader<'_,R>,declared:Option<u64>)->std::result::Result<WireReceipt,CompleteDownloadAttemptError>{
    if !reader.eof||reader.failed||declared.is_some_and(|n|n!=reader.total){
        return Err(CompleteDownloadAttemptError::Retry(anyhow!("WPS transformed response EOF or extent differs")));
    }
    Ok(WireReceipt{size:reader.total,hash:reader.blake.finalize(),sha1:hex(&reader.sha1.finalize())})
}
pub(super) fn check_revision(file:&WpsFile,group:i64,id:i64)->Result<u64>{
    ensure!(file.groupid==group&&file.id==id&&!file.deleted&&file.ftype.eq_ignore_ascii_case("file")&&file.fver>0,
        "WPS logical observation has no exact current file revision");
    u64::try_from(file.fsize).context("WPS logical observation has invalid stored length")
}
fn terminal(e:anyhow::Error)->CompleteDownloadAttemptError{CompleteDownloadAttemptError::Terminal(e)}
fn decode_failure<R:Read>(reader:&CompleteDownloadReader<'_,R>,e:anyhow::Error)->CompleteDownloadAttemptError{
    if reader.should_retry(){CompleteDownloadAttemptError::Retry(e)}else{terminal(e)}
}
impl WpsClient{
    /// Observe the actual logical bytes and stored protocol digest without
    /// creating a file. Retains legacy pathless transform selection rules.
    pub fn observe_logical(&self,group:i64,id:i64)->Result<LogicalObjectObservation>{
        self.observe_logical_inner(group,id,None)
    }
    /// Per-path equivalent; preserves the existing auto/legacy codec rules.
    pub fn observe_logical_for_path(&self,group:i64,id:i64,path:&str)->Result<LogicalObjectObservation>{
        self.observe_logical_inner(group,id,Some(path))
    }
    /// Exact-size logical digest observation for a known uploaded version.
    /// Unlike the legacy range size hint, this is a strict decoded-byte cap
    /// even when stored and logical lengths happen to be equal.
    pub fn observe_logical_exact_size_for_path(&self,group:i64,id:i64,path:&str,logical_size:u64)->Result<LogicalObjectObservation>{
        let (legacy,policy)=self.snapshot_transforms();
        let transform=select_path_transform(legacy.as_ref(),policy.as_ref(),Some(path))?;
        self.read_logical_observed(group,id,Some(path),0,0,None,Some(logical_size),transform,policy.as_ref()).map(|(_,receipt)|receipt)
    }
    fn observe_logical_inner(&self,group:i64,id:i64,path:Option<&str>)->Result<LogicalObjectObservation>{
        let (legacy,policy)=self.snapshot_transforms();
        let transform=select_path_transform(legacy.as_ref(),policy.as_ref(),path)?;
        self.read_logical_observed(group,id,path,0,0,None,None,transform,policy.as_ref()).map(|(_,receipt)|receipt)
    }
    pub(super) fn read_transformed_range_verified(&self,group:i64,id:i64,path:Option<&str>,offset:u64,len:usize,
        expected_size:Option<u64>,legacy:&TransformV2,policy:Option<&TransformPolicyV2>)->Result<Vec<u8>>{
        self.read_logical_observed(group,id,path,offset,len,expected_size,None,Some(legacy),policy).map(|(window,_)|window)
    }
    fn read_logical_observed(&self,group:i64,id:i64,path:Option<&str>,offset:u64,len:usize,expected_size:Option<u64>,exact_logical:Option<u64>,
        legacy:Option<&TransformV2>,policy:Option<&TransformPolicyV2>)->Result<(Vec<u8>,LogicalObjectObservation)>{
        ensure!(!self.seed_only_ephemeral,"saved-seed logical observation is not authorized");
        let end=offset.checked_add(len as u64).context("WPS logical range overflow")?;
        ensure!(len<=4*1024*1024,"WPS transformed range exceeds bounded window");
        let version=self.metadata(id)?;
        let metadata_size=check_revision(&version,group,id)?;
        // WPS .pof exports may have a wire size/checksum different from the
        // original object metadata. Preserve this existing distinction, but
        // require independently verified actual export bytes, not weak stat.
        let converted=path.unwrap_or(&version.fname).to_ascii_lowercase().ends_with(".pof");
        let regular_stored=(!converted).then_some(metadata_size);
        let logical_limit=exact_logical.or_else(||expected_size.filter(|n|regular_stored.is_some_and(|stored|*n!=stored)));
        let (window,logical,codec,receipt)=self.download_complete_with_consumer(group,id,None,None,|response,advertised,_|{
            if regular_stored.zip(advertised).is_some_and(|(stored,n)|stored!=n){return Err(terminal(anyhow!("WPS transformed response extent differs from revision")));}
            let declared=regular_stored.or(advertised);
            let mut wire=CompleteDownloadReader::new(response,declared,None,None);
            let mut window=Vec::new();window.try_reserve_exact(len).map_err(|e|terminal(e.into()))?;
            let mut sink=LogicalRangeSink::new(&mut window,offset,len as u64).map_err(terminal)?
                .with_max_total(logical_limit.unwrap_or(u64::MAX)).with_sha1();
            // Sole policy/legacy/header decoder used by normal full download,
            // private range and digest-only observation, including chunked
            // unknown-length converted exports. No per-range transform files.
            let (total,codec)=decode_complete_download(&mut wire,declared,&mut sink,path,None,legacy,policy)
                .map_err(|e|decode_failure(&wire,e))?;
            let logical=sink.finish(total).map_err(terminal)?;drop(sink);
            if exact_logical.is_some_and(|n|n!=logical.total){return Err(terminal(anyhow!("WPS exact logical observation extent differs")));}
            let receipt=wire_receipt(wire,declared)?;
            ensure_range_receipt(total,logical.selected,window.len(),end,len,expected_size,receipt.size).map_err(terminal)?;
            Ok((window,logical,codec,receipt))
        })?;
        ensure!(self.metadata(id)?==version,"WPS logical observation revision changed");
        let has_sha=!converted&&version.fsha.len()==40&&version.fsha.bytes().all(|b|b.is_ascii_hexdigit());
        if has_sha{
            ensure!(receipt.sha1.eq_ignore_ascii_case(&version.fsha),"WPS logical observation stored SHA-1 differs");
        }else{
            // Missing provider digest or converted export: weak stat alone
            // never proves bytes. Replay the actual extent into digest-only
            // sink; no second decode, body buffer or file is needed.
            let replay=self.download_complete_with_consumer(group,id,None,None,|response,advertised,_|{
                if advertised.is_some_and(|n|n!=receipt.size){return Err(terminal(anyhow!("WPS logical observation replay extent differs")));}
                let mut wire=CompleteDownloadReader::new(response,Some(receipt.size),None,None);
                if let Err(e)=io::copy(&mut wire,&mut io::sink()){return Err(decode_failure(&wire,e.into()));}
                wire_receipt(wire,Some(receipt.size))
            })?;
            ensure!(replay==receipt&&self.metadata(id)?==version,"WPS logical observation wire revision changed");
        }
        Ok((window,LogicalObjectObservation{group_id:group,file_id:id,version:version.fver,
            size:logical.total,hash:logical.digest.to_hex().to_string(),sha1:hex(&logical.sha1.context("logical SHA-1 unavailable")?),
            stored_size:receipt.size,stored_sha1:receipt.sha1,stored_hash:receipt.hash.to_hex().to_string(),codec}))
    }
}
fn ensure_range_receipt(logical:u64,selected:u64,actual:usize,end:u64,len:usize,expected:Option<u64>,stored:u64)->Result<()>{
    ensure!(expected.is_none_or(|n|n==logical||n==stored),"WPS transformed range expected extent differs");
    ensure!(end<=logical&&selected==len as u64&&actual==len,"WPS transformed logical range beyond verified extent");Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn transformed_wire_digest_rejects_short_and_trailing_and_keeps_no_file()->Result<()>{
        let full=vec![0x27;4096];let mut reader=CompleteDownloadReader::new(io::Cursor::new(&full),Some(4096),None,None);
        io::copy(&mut reader,&mut io::sink())?;let r=wire_receipt(reader,Some(4096)).ok().unwrap();assert_eq!(r.hash,blake3::hash(&full));
        let mut short=CompleteDownloadReader::new(io::Cursor::new(&full[..4095]),Some(4096),None,None);io::copy(&mut short,&mut io::sink())?;
        assert!(wire_receipt(short,Some(4096)).is_err());
        let mut extra=CompleteDownloadReader::new(io::Cursor::new(&full),Some(4095),None,None);assert!(io::copy(&mut extra,&mut io::sink()).is_err());
        assert!(wire_receipt(extra,Some(4095)).is_err());Ok(())
    }
}
