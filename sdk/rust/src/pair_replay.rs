// Exact existing official large rclone compression-pair dialect, without any
// payload spool. The opener/fence retain a shared source lease in callers.
// Unlike legacy write_data_replay(crypt, nonce), a changed pre-crypt group is
// never passed to encryption with a previously selected nonce.
/// Preserve the existing caller's stored Zstd block-index interpretation.
/// LargeOfficial is the existing large-plan logical-offset dialect.
/// ManagedCompatibility is the existing private-stage compressed-offset dialect.
#[derive(Clone,Copy,Debug)]
pub enum RclonePairReplayDialect{LargeOfficial,ManagedCompatibility}
type PairFence=std::sync::Arc<dyn Fn()->Result<()>+Send+Sync>;
pub struct PreparedRclonePairReplay {
    inner:std::sync::Arc<LargeRclonePairPlan>,
    dialect:RclonePairReplayDialect,
    open:StreamOpener,
    fence:PairFence,
    crypt:Option<RcloneCrypt>,
    nonce:Option<[u8;24]>,
    proofs:Vec<ReplayGroup>,
    group_size:usize,
    data_len:u64,
    data_hash:blake3::Hash,
    sidecar:Vec<u8>,
    sidecar_hash:blake3::Hash,
}
fn pair_inner_reader(plan:std::sync::Arc<LargeRclonePairPlan>,dialect:RclonePairReplayDialect,open:StreamOpener,fence:PairFence)->Result<UploadReader>{
    let len=plan.data_len;let digest=blake3::Hash::from_bytes(plan.data_blake3);
    Ok(Box::new(crate::bounded_producer::start(len,digest,move|out|{
        fence()?;
        if matches!(dialect,RclonePairReplayDialect::LargeOfficial){
            plan.write_data_replay(open()?,out,None,None)?;
        }else{
            let mut file=open()?;file.seek(SeekFrom::Start(0))?;
            let mut reader=InputDigest::new(&mut file,plan.expected);
            let actual=encode_pair_attempt(&mut reader,out,plan.expected,plan.selected,plan.level,plan.limits,u32::MAX)?;
            reader.verify()?;
            ensure!(actual.0&&actual.3==plan.data_len&&actual.4==plan.data_blake3,"managed compatibility replay differs");
        }
        fence()
    })?))
}
impl PreparedRclonePairReplay {
    pub fn data_name(&self)->&str{&self.inner.data_name}
    pub fn metadata_name(&self)->&str{&self.inner.metadata_name}
    /// Actual stored sidecar, already bounded. Encrypted iff data is encrypted.
    pub fn metadata(&self)->&[u8]{&self.sidecar}
    pub fn metadata_blake3(&self)->blake3::Hash{self.sidecar_hash}
    pub fn metadata_struct(&self)->&RcloneObjectMetadata{&self.inner.metadata_struct}
    pub fn data_len(&self)->u64{self.data_len}
    pub fn data_blake3(&self)->blake3::Hash{self.data_hash}
    pub fn inner_len(&self)->u64{self.inner.data_len}
    pub fn logical_len(&self)->u64{self.inner.expected.len}
    pub fn logical_blake3(&self)->blake3::Hash{blake3::Hash::from_bytes(self.inner.expected.blake3)}
    /// Fresh bounded producer; exact same wire is allowed only with identical
    /// pre-encryption groups and final logical/wire EOF receipts. Caller must
    /// still use verified conditional publication, never replay a remote commit.
    pub fn start(&self)->Result<Box<dyn Read+Send>>{
        let plan=self.inner.clone();let dialect=self.dialect;let open=self.open.clone();let fence=self.fence.clone();
        let proofs=self.proofs.clone();let group_size=self.group_size;
        let crypt=self.crypt.clone();let nonce=self.nonce;
        let length=self.data_len;let digest=self.data_hash;
        Ok(Box::new(crate::bounded_producer::start(length,digest,move|out|{
            let raw=pair_inner_reader(plan,dialect,open,fence.clone())?;
            let mut stream:UploadReader=Box::new(ProofGroupReader::check(raw,proofs,group_size));
            if let Some(crypt)=crypt{
                stream=Box::new(CryptUploadReader::with_nonce(stream,crypt,nonce.context("missing pair replay nonce")?));
            }
            ensure!(std::io::copy(&mut stream,out)?==length,"pair replay wire extent");
            fence()
        })?))
    }
}
pub fn prepare_rclone_pair_replay(name:&str,expected:ExpectedLogical,mode:CompressModeV2,level:u32,
    limits:DecodeStageLimits,crypt:Option<RcloneCrypt>,
    open:impl Fn()->Result<File>+Send+Sync+'static,
    fence:impl Fn()->Result<()>+Send+Sync+'static)->Result<PreparedRclonePairReplay>{
    prepare_rclone_pair_replay_with_dialect(name,expected,mode,level,limits,crypt,RclonePairReplayDialect::LargeOfficial,open,fence)
}
pub fn prepare_rclone_pair_replay_with_dialect(name:&str,expected:ExpectedLogical,mode:CompressModeV2,level:u32,
    limits:DecodeStageLimits,crypt:Option<RcloneCrypt>,dialect:RclonePairReplayDialect,
    open:impl Fn()->Result<File>+Send+Sync+'static,
    fence:impl Fn()->Result<()>+Send+Sync+'static)->Result<PreparedRclonePairReplay>{
    let open:StreamOpener=std::sync::Arc::new(open);
    let fence:PairFence=std::sync::Arc::new(fence);
    fence()?;
    let inner=std::sync::Arc::new(match dialect{
        RclonePairReplayDialect::LargeOfficial=>plan_new_large_rclone_pair(name,open()?,expected.len,mode,level,limits)?,
        RclonePairReplayDialect::ManagedCompatibility=>plan_managed_pair_replay(name,open()?,expected,mode,level,limits)?,
    });
    ensure!(inner.expected.blake3==expected.blake3,"pair logical digest differs from expected");
    fence()?;
    let data_len=if crypt.is_some(){RcloneCrypt::encrypted_size(inner.data_len)}else{inner.data_len};
    ensure!(data_len<=limits.max_stored,"pair wire exceeds limit");
    let group_size=replay_group_size(inner.data_len)?;
    let proof=std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut stream:UploadReader=Box::new(ProofGroupReader::record(pair_inner_reader(inner.clone(),dialect,open.clone(),fence.clone())?,proof.clone(),group_size));
    let nonce=if let Some(c)=crypt.clone(){
        let mut nonce=[0;24];getrandom::fill(&mut nonce).map_err(|e|anyhow::anyhow!("pair nonce: {e}"))?;
        stream=Box::new(CryptUploadReader::with_nonce(stream,c,nonce));Some(nonce)
    }else{None};
    let mut buf=[0;128*1024];let mut data_hash=blake3::Hasher::new();let mut total=0u64;
    loop{let n=stream.read(&mut buf)?;if n==0{break}total=total.checked_add(n as u64).context("pair wire length overflow")?;ensure!(total<=data_len,"pair wire length exceeds plan");data_hash.update(&buf[..n]);}
    ensure!(total==data_len,"pair wire extent differs");drop(stream);fence()?;
    let proofs=std::sync::Arc::try_unwrap(proof).map_err(|_|anyhow::anyhow!("pair proof ownership lost"))?.into_inner().map_err(|_|anyhow::anyhow!("pair proof poisoned"))?;
    let mut sidecar=Vec::new();
    if let Some(c)=&crypt{c.encrypt(&inner.metadata[..],&mut sidecar)?;}else{sidecar.extend_from_slice(&inner.metadata);}
    ensure!(sidecar.len() as u64<=RcloneCrypt::encrypted_size(limits.max_metadata as u64),"pair sidecar bound");
    let sidecar_hash=blake3::hash(&sidecar);
    Ok(PreparedRclonePairReplay{inner,dialect,open,fence,crypt,nonce,proofs,group_size,data_len,data_hash:data_hash.finalize(),sidecar,sidecar_hash})
}

// Mirrors existing encode_rclone_pair_stage_with_factory measurement and
// metadata, not the official LargePlan index dialect. Actual replay reuses
// its exact encoder, no materialized wire and no format reinterpretation.
fn plan_managed_pair_replay(name:&str,mut source:File,expected:ExpectedLogical,mode:CompressModeV2,level:u32,
    limits:DecodeStageLimits)->Result<LargeRclonePairPlan>{
    ensure!(!name.is_empty()&&!name.contains(['/', '\\', '\0'])&&expected.len<=limits.max_plain&&expected.len<=i64::MAX as u64,"invalid logical name or resource size");
    ensure!(valid_compression_level(mode,level),"invalid compression level");
    ensure!(source.seek(SeekFrom::End(0))?==expected.len,"source size changed");
    source.seek(SeekFrom::Start(0))?;
    if mode!=CompressModeV2::Off{ensure!(expected.len.div_ceil(GZIP_BLOCK_SIZE as u64).max(1)<=limits.max_metadata as u64,"compression metadata exceeds caller limit");}
    let mut reader=InputDigest::new(&mut source,expected);
    let (ok,mut gzip,mut zstd,mut size,mut hash)=encode_pair_attempt(&mut reader,std::io::sink(),expected,mode,level,limits,u32::MAX)?;
    if ok{reader.verify()?;}drop(reader);
    let useful=ok&&mode!=CompressModeV2::Off&&expected.len>0&&(expected.len as f64)/(size.max(1) as f64)>RCLONE_COMPRESS_MIN_RATIO;
    let selected=if useful{mode}else{CompressModeV2::Off};
    if !useful&&mode!=CompressModeV2::Off{
        // Full raw proof is required after a nonrepresentable compressed
        // prefix. If it was representable, the input already matched.
        if !ok{
            source.seek(SeekFrom::Start(0))?;let mut raw=InputDigest::new(&mut source,expected);
            std::io::copy(&mut raw,&mut std::io::sink())?;raw.verify()?;
        }
        size=expected.len;hash=expected.blake3;ensure!(size<=limits.max_stored,"stored raw exceeds limit");
        if mode==CompressModeV2::Gzip{gzip=Some(RcloneGzipMetadata{block_size:0,size:0,block_data:None});}
        if mode==CompressModeV2::Zstd{zstd=Some(RcloneZstdMetadata{block_size:0,size:0,block_data:None});}
    }
    let actual=match selected{CompressModeV2::Off=>RCLONE_COMPRESS_MODE_UNCOMPRESSED,CompressModeV2::Gzip=>RCLONE_COMPRESS_MODE_GZIP,CompressModeV2::Zstd=>RCLONE_COMPRESS_MODE_ZSTD};
    let meta=RcloneObjectMetadata{mode:actual,size:expected.len as i64,blake3:Some(blake3::Hash::from_bytes(expected.blake3).to_hex().to_string()),md5:None,
        mime_type:mime_guess::from_path(name).first_or_octet_stream().essence_str().to_owned(),gzip,zstd:zstd.map(serde_json::to_value).transpose()?};
    let metadata=serde_json::to_vec(&meta)?;ensure!(metadata.len()<=limits.max_metadata,"rclone sidecar exceeds caller limit");
    Ok(LargeRclonePairPlan{data_name:rclone_compress_data_name(name,expected.len,actual)?,metadata_name:format!("{name}.json"),metadata,metadata_struct:meta,
        data_len:size,data_blake3:hash,expected,selected,level,limits})
}

#[cfg(test)]
mod pair_replay_no_spool_tests {
    use super::*;
    #[test]
    fn actual_512mib_compatible_crypt_gzip_replay()->Result<()>{
        let dir=tempfile::tempdir()?;let path=dir.path().join("source.bin");
        let mut file=File::create(&path)?;let mut h=blake3::Hasher::new();
        let n=512*1024*1024u64;let mut block=vec![0;1024*1024];
        for i in 0..n/block.len() as u64{block[..8].copy_from_slice(&i.to_le_bytes());file.write_all(&block)?;h.update(&block);}
        file.sync_all()?;drop(file);
        let expected=ExpectedLogical{len:n,blake3:*h.finalize().as_bytes()};
        let limits=DecodeStageLimits{max_plain:n,max_stored:n+1024*1024,max_metadata:256*1024};
        let stable=std::sync::Arc::new(cloudsync_transfer_io::source::StableSource::open(&path)?);
        #[cfg(windows)] {
            use std::os::windows::fs::OpenOptionsExt;
            // Ask for read/write/delete access on another shared handle while
            // holding the original source. No write or delete is performed.
            let outside=std::fs::OpenOptions::new().access_mode(0x80000000|0x40000000|0x10000).share_mode(7).open(&path)?;
            drop(outside);stable.verify_unchanged()?;
        }
        let opener=stable.clone();let guard=stable.clone();
        let key=RcloneCrypt::new("synthetic-pair-fixture",Some("fixture"))?;
        let p=prepare_rclone_pair_replay("source.bin",expected,CompressModeV2::Gzip,1,limits,Some(key.clone()),move||Ok(opener.open_reader()?),move||Ok(guard.verify_unchanged()?))?;
        assert_eq!(p.metadata_struct().mode,RCLONE_COMPRESS_MODE_GZIP);
        assert_eq!(dir.path().read_dir()?.count(),1);
        let mut meta=Vec::new();key.decrypt(p.metadata(),&mut meta)?;
        assert_eq!(serde_json::to_vec(p.metadata_struct())?,meta);
        let mut wire=p.start()?;let mut b=vec![0;128*1024];let mut wire_hash=blake3::Hasher::new();let mut actual=0u64;
        loop{let m=wire.read(&mut b)?;if m==0{break}wire_hash.update(&b[..m]);actual+=m as u64;}
        assert_eq!(actual,p.data_len());assert_eq!(wire_hash.finalize(),p.data_blake3());
        let mut logical=KeyedHashSink{h:blake3::Hasher::new(),n:0};
        let decoded=key.decrypt_stream(p.start()?)?;
        assert_eq!(decode_rclone_pair_streaming_with_receipt(p.data_name(),decoded,p.inner_len(),&meta,expected,limits,&mut logical)?,(n,expected.blake3));
        assert_eq!(logical.n,n);assert_eq!(*logical.h.finalize().as_bytes(),expected.blake3);
        assert_eq!(dir.path().read_dir()?.count(),1);
        println!("actual logical={n} wire={actual} wire_b3={} sidecar={} proof_groups={} files=1(source only)",p.data_blake3(),p.metadata().len(),p.proofs.len());
        Ok(())
    }
    #[test]
    fn managed_zstd_exact_existing_stage_dialect()->Result<()>{
        let dir=tempfile::tempdir()?;let path=dir.path().join("source.bin");
        let bytes=b"bounded pair exact managed dialect fixture data".repeat(300000);
        std::fs::write(&path,&bytes)?;
        let expected=ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(&bytes).as_bytes()};
        let limits=DecodeStageLimits{max_plain:expected.len,max_stored:expected.len+1024*1024,max_metadata:256*1024};
        // Old stage used solely as explicit small synthetic wire oracle.
        let legacy=encode_rclone_pair_to_private_stage_v2_with_factory("source.bin",File::open(&path)?,expected,CompressModeV2::Zstd,3,limits,dir.path(),|p|Ok(tempfile::NamedTempFile::new_in(p)?))?;
        let source=path.clone();
        let p=prepare_rclone_pair_replay_with_dialect("source.bin",expected,CompressModeV2::Zstd,3,limits,None,RclonePairReplayDialect::ManagedCompatibility,move||Ok(File::open(&source)?),||Ok(()))?;
        assert_eq!(p.data_name(),legacy.data_name);assert_eq!(p.metadata(),legacy.metadata);
        assert_eq!(p.data_len(),legacy.data_len);assert_eq!(*p.data_blake3().as_bytes(),legacy.data_blake3);
        let mut exact=Vec::new();p.start()?.read_to_end(&mut exact)?;assert_eq!(exact,std::fs::read(legacy.data_path())?);
        drop(legacy);assert_eq!(dir.path().read_dir()?.count(),1);Ok(())
    }
    #[test]
    fn same_nonce_first_changed_group_never_released()->Result<()>{
        let dir=tempfile::tempdir()?;let path=dir.path().join("source.bin");
        let bytes=vec![33;3*1024*1024];std::fs::write(&path,&bytes)?;
        let expected=ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(&bytes).as_bytes()};
        let limits=DecodeStageLimits{max_plain:expected.len,max_stored:expected.len+1024*1024,max_metadata:256*1024};
        let src=path.clone();let key=RcloneCrypt::new("synthetic-pair-fixture",Some("fixture"))?;
        // No-op native fence only in this test isolates the crypt group check.
        let p=prepare_rclone_pair_replay("source.bin",expected,CompressModeV2::Off,1,limits,Some(key),move||Ok(File::open(&src)?),||Ok(()))?;
        let mut f=std::fs::OpenOptions::new().write(true).open(&path)?;f.write_all(b"changed")?;f.sync_all()?;drop(f);
        let mut out=Vec::new();assert!(p.start()?.read_to_end(&mut out).is_err());assert!(out.is_empty(),"changed first group encrypted/released");
        assert_eq!(dir.path().read_dir()?.count(),1);Ok(())
    }
    struct KeyedHashSink{h:blake3::Hasher,n:u64}
    impl Write for KeyedHashSink{
        fn write(&mut self,b:&[u8])->std::io::Result<usize>{self.n+=b.len() as u64;self.h.update(b);Ok(b.len())}
        fn flush(&mut self)->std::io::Result<()>{Ok(())}
    }
}
