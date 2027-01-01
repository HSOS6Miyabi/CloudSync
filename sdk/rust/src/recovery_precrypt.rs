// Recovery helper for an OLD nonce. A durable original inner len/B3 pin is
// independently required for compressed data. Re-derive a bounded group table
// only from an exact full prepass before touching any missing/torn member.
#[derive(Clone,Copy,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct PrecryptIdentity{pub bytes:u64,pub blake3:[u8;32]}
enum RecoveryEncoder{Raw,LargePair(LargeRclonePairPlan)}
pub struct VerifiedPrecryptReplay{
    encoder:RecoveryEncoder,logical:ExpectedLogical,inner:PrecryptIdentity,
    group_size:usize,proofs:Vec<ReplayGroup>,
}
struct RecoveryProofWriter<'a>{
    pending:Vec<u8>, group_size:usize, proof:&'a mut Vec<ReplayGroup>,
    checked:Option<&'a [ReplayGroup]>, out:Option<&'a mut dyn Write>,
    index:usize,total:u64,hash:blake3::Hasher,max:u64,
}
impl RecoveryProofWriter<'_>{
    fn emit(&mut self)->std::io::Result<()>{
        if self.pending.is_empty(){return Ok(())}
        if self.index>=REPLAY_PROOF_MAX_GROUPS{return Err(stream_error("recovery proof budget exceeded"))}
        let p=ReplayGroup{size:self.pending.len() as u32,digest:blake3::hash(&self.pending)};
        if let Some(known)=self.checked{
            if known.get(self.index)!=Some(&p){return Err(stream_error("recovery pre-encryption group changed; nonce reuse refused"))}
            self.out.as_mut().ok_or_else(||stream_error("missing recovery output"))?.write_all(&self.pending)?;
        }else{self.proof.push(p);}
        self.index+=1;self.pending.clear();Ok(())
    }
    fn finish(mut self,inner:PrecryptIdentity)->Result<()>{
        self.emit()?;
        ensure!(self.total==inner.bytes&&*self.hash.finalize().as_bytes()==inner.blake3,"recovery original inner identity differs");
        if let Some(known)=self.checked{ensure!(self.index==known.len(),"recovery proof group count differs");}
        Ok(())
    }
}
impl Write for RecoveryProofWriter<'_>{
    fn write(&mut self,mut input:&[u8])->std::io::Result<usize>{
        let n=input.len();let total=self.total.checked_add(n as u64).ok_or_else(||stream_error("recovery length overflow"))?;
        if total>self.max{return Err(stream_error("recovery exceeds original inner extent"))}
        self.total=total;self.hash.update(input);
        while !input.is_empty(){
            let m=(self.group_size-self.pending.len()).min(input.len());
            self.pending.extend_from_slice(&input[..m]);input=&input[m..];
            if self.pending.len()==self.group_size{self.emit()?;}
        }
        Ok(n)
    }
    fn flush(&mut self)->std::io::Result<()>{Ok(())}
}
impl RecoveryEncoder{
    fn write<R:Read+Seek,W:Write>(&self,mut source:R,mut out:W,expected:ExpectedLogical)->Result<()>{
        source.seek(SeekFrom::Start(0))?;
        match self{
            Self::Raw=>{let mut logical=InputDigest::new(source,expected);std::io::copy(&mut logical,&mut out)?;logical.verify()?;}
            Self::LargePair(plan)=>{plan.write_data_replay(source,out,None,None)?;}
        }
        Ok(())
    }
}
impl VerifiedPrecryptReplay{
    pub fn inner_identity(&self)->PrecryptIdentity{self.inner}
    /// No arbitrary old nonce can be used until a full original inner pin
    /// and the original logical identity have been independently proven.
    /// The proof table is metadata only; each group is checked before any
    /// potentially changed plaintext reaches the existing nonce's cipher.
    pub fn write_verified<R:Read+Seek,W:Write>(&self,source:R,out:W,key:&RcloneCrypt,nonce:[u8;24])->Result<u64>{
        let mut enc=CryptStreamWriter::with_nonce(key,out,nonce)?;
        let mut no_record=Vec::new();
        let mut proof=RecoveryProofWriter{pending:Vec::with_capacity(self.group_size),group_size:self.group_size,
            proof:&mut no_record,checked:Some(&self.proofs),out:Some(&mut enc),index:0,total:0,hash:blake3::Hasher::new(),max:self.inner.bytes};
        self.encoder.write(source,&mut proof,self.logical)?;proof.finish(self.inner)?;
        let n=enc.finish()?;ensure!(n==RcloneCrypt::encrypted_size(self.inner.bytes),"recovery cipher extent differs");Ok(n)
    }
}
pub fn prepare_verified_precrypt_replay<R:Read+Seek>(name:&str,mut source:R,logical:ExpectedLogical,
    mode:CompressModeV2,level:u32,limits:DecodeStageLimits,original_inner:Option<PrecryptIdentity>,
    original_actual_mode:Option<u8>)->Result<VerifiedPrecryptReplay>{
    ensure!(logical.len<=limits.max_plain,"recovery logical bound");
    let (encoder,inner)=if mode==CompressModeV2::Off{
        let raw=PrecryptIdentity{bytes:logical.len,blake3:logical.blake3};
        ensure!(original_inner.is_none_or(|v|v==raw),"raw recovery original identity mismatch");
        (RecoveryEncoder::Raw,raw)
    }else{
        let original=original_inner.context("old encrypted compressed intent has no original inner identity; HOLD")?;
        let recipe=plan_new_large_rclone_pair(name,&mut source,logical.len,mode,level,limits)?;
        ensure!(recipe.expected.blake3==logical.blake3&&Some(recipe.metadata_struct.mode)==original_actual_mode&&recipe.data_len==original.bytes&&recipe.data_blake3==original.blake3,
            "original compressed inner identity or recipe differs; HOLD");
        (RecoveryEncoder::LargePair(recipe),original)
    };
    ensure!(inner.bytes<=limits.max_stored&&RcloneCrypt::encrypted_size(inner.bytes)<=limits.max_stored,"recovery original inner/wire bound");
    let group_size=replay_group_size(inner.bytes)?;
    let mut proofs=Vec::new();
    let mut record=RecoveryProofWriter{pending:Vec::with_capacity(group_size),group_size,proof:&mut proofs,checked:None,out:None,
        index:0,total:0,hash:blake3::Hasher::new(),max:inner.bytes};
    encoder.write(&mut source,&mut record,logical)?;record.finish(inner)?;
    Ok(VerifiedPrecryptReplay{encoder,logical,inner,group_size,proofs})
}
#[cfg(test)]
mod recovery_nonce_proof_tests{
    use super::*;
    #[test]fn old_compressed_without_inner_refuses_before_reads()->Result<()>{
        let expected=ExpectedLogical{len:10,blake3:[1;32]};
        let limits=DecodeStageLimits{max_plain:100,max_stored:100,max_metadata:1024};
        let r=prepare_verified_precrypt_replay("a",std::io::Cursor::new(Vec::new()),expected,CompressModeV2::Gzip,1,limits,None,Some(RCLONE_COMPRESS_MODE_GZIP));
        assert!(format!("{:#}",r.err().unwrap()).contains("no original inner identity"));Ok(())
    }
    #[test]fn exact_raw_old_nonce_and_changed_group_refusal()->Result<()>{
        let data=vec![17;3*1024*1024];let expected=ExpectedLogical{len:data.len() as u64,blake3:*blake3::hash(&data).as_bytes()};
        let limits=DecodeStageLimits{max_plain:expected.len,max_stored:expected.len+1024*1024,max_metadata:1024};
        let p=prepare_verified_precrypt_replay("a",std::io::Cursor::new(&data),expected,CompressModeV2::Off,1,limits,None,None)?;
        let key=RcloneCrypt::new("synthetic-nonce-fixture",None)?;let nonce=[42;24];let mut old=Vec::new();
        key.encrypt_with_nonce(&data[..],&mut old,nonce)?;
        let mut actual=Vec::new();p.write_verified(std::io::Cursor::new(&data),&mut actual,&key,nonce)?;assert_eq!(actual,old);
        let mut changed=data.clone();changed[0]=2;let mut rejected=Vec::new();
        assert!(p.write_verified(std::io::Cursor::new(&changed),&mut rejected,&key,nonce).is_err());
        assert_eq!(rejected.len(),CRYPT_HEADER_SIZE,"only public header may be emitted, no changed group encryption");Ok(())
    }
    #[test]fn compressed_original_inner_exact_or_hold()->Result<()>{
        let data=b"synthetic recoverable official compressed blocks".repeat(100000);
        let expected=ExpectedLogical{len:data.len() as u64,blake3:*blake3::hash(&data).as_bytes()};
        let limits=DecodeStageLimits{max_plain:expected.len,max_stored:expected.len+1024*1024,max_metadata:256*1024};
        let plan=plan_new_large_rclone_pair("a",std::io::Cursor::new(&data),expected.len,CompressModeV2::Zstd,3,limits)?;
        let original=PrecryptIdentity{bytes:plan.data_len,blake3:plan.data_blake3};let mode=Some(plan.metadata_struct.mode);
        let mut bad=original;bad.blake3[0]^=1;
        assert!(prepare_verified_precrypt_replay("a",std::io::Cursor::new(&data),expected,CompressModeV2::Zstd,3,limits,Some(bad),mode).is_err());
        let p=prepare_verified_precrypt_replay("a",std::io::Cursor::new(&data),expected,CompressModeV2::Zstd,3,limits,Some(original),mode)?;
        let key=RcloneCrypt::new("synthetic-nonce-fixture",None)?;let nonce=[13;24];let mut old=Vec::new();
        plan.write_data_replay(std::io::Cursor::new(&data),&mut old,Some(&key),Some(nonce))?;
        let mut actual=Vec::new();p.write_verified(std::io::Cursor::new(&data),&mut actual,&key,nonce)?;assert_eq!(actual,old);Ok(())
    }
}
