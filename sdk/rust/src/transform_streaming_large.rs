// Additive O(1)-memory / zero-spill streaming helpers for >1GiB chunk interop.
// Included at the end of `sdk/rust/src/transform.rs`; existing SDK contracts remain unchanged.

/// Streaming `Read` adapter over an rclone `crypt` ciphertext stream.
/// Checks the 32-byte header framing/magic and authenticates each 64 KiB
/// XSalsa20-Poly1305 data frame using the header nonce, incrementally without
/// spilling decrypted bytes to disk. The header itself has no independent
/// authentication tag; a header-only empty object has no data frame to verify.
pub struct RcloneCryptStreamReader<'a, R> {
    crypt: &'a RcloneCrypt,
    input: R,
    nonce: [u8; 24],
    /// Single reusable 64 KiB + 16 B frame buffer; authenticated plaintext sits
    /// in-place at `frame_buf[plain_pos..plain_end]` with zero per-block allocs.
    frame_buf: Vec<u8>,
    plain_pos: usize,
    plain_end: usize,
    eof: bool,
    failed: bool,
}

impl RcloneCrypt {
    /// Exact plaintext length corresponding to a structurally valid
    /// ciphertext length. This is not an integrity or authentication check.
    pub fn plaintext_size(encrypted_len: u64) -> Result<u64> {
        ensure!(
            encrypted_len >= CRYPT_HEADER_SIZE as u64,
            "rclone crypt: ciphertext shorter than 32-byte header ({encrypted_len} bytes)"
        );
        let body = encrypted_len - CRYPT_HEADER_SIZE as u64;
        if body == 0 {
            return Ok(0);
        }
        let full_blocks = body / (CRYPT_BLOCK_SIZE as u64);
        let rem = body % (CRYPT_BLOCK_SIZE as u64);
        if rem > 0 {
            ensure!(
                rem > CRYPT_BLOCK_OVERHEAD as u64,
                "rclone crypt: truncated final ciphertext block ({rem} bytes)"
            );
        }
        Ok(full_blocks * (CRYPT_BLOCK_DATA_SIZE as u64)
            + if rem > 0 {
                rem - CRYPT_BLOCK_OVERHEAD as u64
            } else {
                0
            })
    }

    /// Wrap `input` in an authenticated incremental decrypting `Read` stream.
    pub fn decrypt_stream<'a, R: Read>(&'a self, mut input: R) -> Result<RcloneCryptStreamReader<'a, R>> {
        let mut header = [0u8; CRYPT_HEADER_SIZE];
        let got = read_full(&mut input, &mut header).context("read rclone crypt header")?;
        if got < CRYPT_HEADER_SIZE {
            bail!("rclone crypt: file is too short to be encrypted ({got} bytes)");
        }
        if &header[..CRYPT_MAGIC.len()] != CRYPT_MAGIC {
            bail!("rclone crypt: not an encrypted file - bad magic string");
        }
        let nonce: [u8; 24] = header[CRYPT_MAGIC.len()..].try_into().expect("24-byte nonce");
        Ok(RcloneCryptStreamReader {
            crypt: self,
            input,
            nonce,
            frame_buf: vec![0u8; CRYPT_BLOCK_SIZE],
            plain_pos: CRYPT_BLOCK_OVERHEAD,
            plain_end: CRYPT_BLOCK_OVERHEAD,
            eof: false,
            failed: false,
        })
    }
}

impl<R: Read> Read for RcloneCryptStreamReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        // A failed frame may already have advanced the input. It is not safe
        // to resume with the old nonce or expose bytes from the failed frame.
        if self.failed {
            return Err(std::io::Error::other("rclone crypt stream reader already failed"));
        }
        if out.is_empty() {
            return Ok(0);
        }
        if self.plain_pos >= self.plain_end {
            if self.eof {
                return Ok(0);
            }
            let count = match read_full(&mut self.input, &mut self.frame_buf) {
                Ok(n) => n,
                Err(e) => {
                    self.failed = true;
                    return Err(e);
                }
            };
            if count == 0 {
                self.eof = true;
                return Ok(0);
            }
            if count < CRYPT_BLOCK_SIZE {
                if count <= CRYPT_BLOCK_OVERHEAD {
                    self.failed = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("rclone crypt: truncated final block ({count} bytes)"),
                    ));
                }
                if let Err(e) = self.crypt.open_block_in_place(&self.nonce, &mut self.frame_buf[..count]) {
                    self.failed = true;
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()));
                }
                let mut trailing = [0u8; 1];
                match self.input.read(&mut trailing) {
                    Ok(0) => {}
                    Ok(_) => {
                        self.failed = true;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "rclone crypt: trailing data after final block",
                        ));
                    }
                    Err(e) => {
                        self.failed = true;
                        return Err(e);
                    }
                }
                self.plain_pos = CRYPT_BLOCK_OVERHEAD;
                self.plain_end = count;
                self.eof = true;
            } else {
                if let Err(e) = self.crypt.open_block_in_place(&self.nonce, &mut self.frame_buf[..count]) {
                    self.failed = true;
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()));
                }
                increment_nonce(&mut self.nonce);
                self.plain_pos = CRYPT_BLOCK_OVERHEAD;
                self.plain_end = count;
            }
        }
        let avail = self.plain_end - self.plain_pos;
        let take = avail.min(out.len());
        out[..take].copy_from_slice(&self.frame_buf[self.plain_pos..self.plain_pos + take]);
        self.plain_pos += take;
        Ok(take)
    }
}

fn encode_seekable_zstd_official_logical_offsets<R: Read, W: Write>(
    mut input: R,
    mut out: W,
    level: u32,
    max_metadata: usize,
) -> Result<Option<Vec<u32>>> {
    ensure!(valid_compression_level(CompressModeV2::Zstd,level), "zstd level must be 1..=22");
    let mut logical_offsets = vec![0u32];
    let mut entries = Vec::new();
    let mut compressed_total = 0u64;
    let mut logical_total = 0u64;
    let mut block = vec![0u8; ZSTD_BLOCK_SIZE];
    loop {
        let n = read_full(&mut input, &mut block)?;
        if n == 0 {
            break;
        }
        ensure!(
            entries.len().checked_add(12).is_some_and(|sz| sz <= max_metadata.saturating_mul(4)),
            "zstd seek table exceeds metadata budget"
        );
        let mut frame = Vec::new();
        encode_zstd_stream(&block[..n], &mut frame, level, Some(n as u64))?;
        let compressed = u32::try_from(frame.len()).context("zstd frame too large")?;
        compressed_total = compressed_total
            .checked_add(u64::from(compressed))
            .context("zstd compressed total overflow")?;
        logical_total = logical_total
            .checked_add(n as u64)
            .context("zstd logical total overflow")?;
        // The rclone seek-table wire format stores cumulative logical offsets
        // in u32. Return an unrepresentable result, not a wrapped offset.
        // The caller discards the partial private compression stage.
        if compressed_total > u32::MAX as u64 || logical_total > u32::MAX as u64 {
            return Ok(None);
        }
        logical_offsets.push(logical_total as u32);
        entries.extend(compressed.to_le_bytes());
        entries.extend((n as u32).to_le_bytes());
        entries.extend(zstd_frame_checksum(&block[..n]).to_le_bytes());
        out.write_all(&frame)?;
    }
    let count = u32::try_from(logical_offsets.len() - 1).context("too many Zstd frames")?;
    let len = u32::try_from(entries.len())
        .context("zstd table too large")?
        .checked_add(9)
        .context("zstd table too large")?;
    out.write_all(&SEEK_TABLE_SKIPPABLE.to_le_bytes())?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(&entries)?;
    out.write_all(&count.to_le_bytes())?;
    out.write_all(&[0x80])?;
    out.write_all(&SEEKABLE_MAGIC.to_le_bytes())?;
    Ok(Some(logical_offsets))
}

/// Large-scale streaming rclone-compress pair encoder.
/// Preserves official rclone cumulative logical offsets in `CompressionMetadataZstd`
/// and supports >1GiB streams with bounded per-block RAM.
pub fn encode_rclone_pair_large_to_private_stage<R: Read + Seek>(
    name: &str,
    source: R,
    expected: ExpectedLogical,
    mode: CompressModeV2,
    level: u32,
    limits: DecodeStageLimits,
    stage_dir: &Path,
) -> Result<StagedRclonePair> {
    encode_large_inner(name, source, expected.len, Some(expected.blake3), mode, level, limits, stage_dir)
}

/// For a new source with no prior content identity. The caller must hold
/// a stable file through staging and revalidate it before publication.
/// A retry as raw must match any completed compression pass.
pub fn encode_new_large_to_private_stage<R: Read + Seek>(
    name: &str, source: R, len: u64, mode: CompressModeV2, level: u32,
    limits: DecodeStageLimits, stage_dir: &Path,
) -> Result<StagedRclonePair> {
    encode_large_inner(name, source, len, None, mode, level, limits, stage_dir)
}

#[allow(clippy::too_many_arguments)]
fn encode_large_inner<R: Read + Seek>(
    name: &str, mut source: R, len: u64, mut pin: Option<[u8; 32]>,
    mode: CompressModeV2, level: u32, limits: DecodeStageLimits, stage_dir: &Path,
) -> Result<StagedRclonePair> {
    ensure!(
        !name.is_empty()
            && !name.contains(['/', '\\', '\0'])
            && len <= limits.max_plain
            && len <= i64::MAX as u64,
        "invalid logical name or resource size"
    );
    ensure!(valid_compression_level(mode,level), "invalid compression level for {mode:?}");
    let m = std::fs::symlink_metadata(stage_dir)?;
    ensure!(
        m.is_dir() && !m.file_type().is_symlink(),
        "invalid private staging directory"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(m.file_attributes() & 0x400 == 0, "private staging reparse point");
    }
    ensure!(
        source.seek(SeekFrom::End(0))? == len,
        "source size changed"
    );
    source.seek(SeekFrom::Start(0))?;
    let blocks = len.div_ceil(GZIP_BLOCK_SIZE as u64).max(1);
    if mode != CompressModeV2::Off {
        ensure!(
            blocks <= (limits.max_metadata as u64).saturating_mul(2),
            "compression block count exceeds metadata budget"
        );
    }
    let mut stage = Some(tempfile::NamedTempFile::new_in(stage_dir)?);
    let mut reader = InputDigest::with_pin(&mut source, len, pin);
    let mut writer = LimitedStored::new(payload::Writer::new(stage.as_ref().expect("stage file").as_file(), 0)?, limits.max_stored, mode != CompressModeV2::Off);
    let mut representable = true;
    let (mut gzip, mut zstd) = match mode {
        CompressModeV2::Off => {
            std::io::copy(&mut reader, &mut writer)?;
            (None, None)
        }
        CompressModeV2::Gzip => {
            let (size, index) = gzip_compress(&mut reader, &mut writer, level)?;
            ensure!(size == len, "gzip source size changed");
            (
                Some(RcloneGzipMetadata {
                    block_size: GZIP_BLOCK_SIZE,
                    size: len as i64,
                    block_data: Some(index),
                }),
                None,
            )
        }
        CompressModeV2::Zstd => {
            match encode_seekable_zstd_official_logical_offsets(
                &mut reader,
                &mut writer,
                level,
                limits.max_metadata,
            )? {
                Some(index) => (
                    None,
                    Some(RcloneZstdMetadata {
                        block_size: ZSTD_BLOCK_SIZE,
                        size: len as i64,
                        block_data: Some(index),
                    }),
                ),
                None => {
                    representable = false;
                    (None, None)
                }
            }
        }
    };
    if representable {
        pin = Some(reader.verify()?);
    }
    drop(reader);
    writer.flush()?;
    let mut size = writer.total;
    let mut hash = writer.hash.as_ref().map(|h| *h.finalize().as_bytes());
    drop(writer);
    let useful = representable
        && mode != CompressModeV2::Off
        && len > 0
        && (len as f64) / (size.max(1) as f64) > RCLONE_COMPRESS_MIN_RATIO;
    let actual = if useful {
        match mode {
            CompressModeV2::Gzip => RCLONE_COMPRESS_MODE_GZIP,
            CompressModeV2::Zstd => RCLONE_COMPRESS_MODE_ZSTD,
            CompressModeV2::Off => unreachable!(),
        }
    } else {
        if mode != CompressModeV2::Off {
            // The compressed attempt is private and may be an incomplete
            // unrepresentable prefix. Rewind, re-read and verify the entire
            // logical source before publishing the independent raw stage.
            // Release the entire compressed attempt before allocating any
            // raw fallback. A failed/unknown cleanup cannot authorize another
            // full payload object in this private staging namespace.
            if let Some(old_stage) = stage.take() {
                let prior = old_stage.path().to_owned();
                old_stage.close().context("discard compressed attempt before raw fallback")?;
                #[cfg(test)]
                let cleanup = qualified_single_stage_tests::fixture_post_close_metadata(&prior);
                #[cfg(not(test))]
                let cleanup = std::fs::symlink_metadata(&prior);
                ensure!(cleanup.is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
                    "compressed attempt cleanup not confirmed; raw fallback held");
            }
            source.seek(SeekFrom::Start(0))?;
            let raw = tempfile::NamedTempFile::new_in(stage_dir)?;
            let mut fresh = InputDigest::with_pin(&mut source, len, pin);
            let mut raw_writer = LimitedStored::new(payload::Writer::new(raw.as_file(), 0)?, limits.max_stored, false);
            std::io::copy(&mut fresh, &mut raw_writer)?;
            pin = Some(fresh.verify()?);
            raw_writer.flush()?;
            size = raw_writer.total;
            hash = None;
            drop(raw_writer);
            drop(fresh);
            stage = Some(raw);
        }
        if mode == CompressModeV2::Gzip {
            gzip = Some(RcloneGzipMetadata {
                block_size: 0,
                size: 0,
                block_data: None,
            });
        }
        if mode == CompressModeV2::Zstd {
            zstd = Some(RcloneZstdMetadata {
                block_size: 0,
                size: 0,
                block_data: None,
            });
        }
        RCLONE_COMPRESS_MODE_UNCOMPRESSED
    };
    let logical = pin.context("source digest unavailable")?;
    let meta = RcloneObjectMetadata {
        mode: actual,
        size: len as i64,
        blake3: Some(blake3::Hash::from(logical).to_hex().to_string()),
        md5: None,
        mime_type: mime_guess::from_path(name)
            .first_or_octet_stream()
            .essence_str()
            .to_owned(),
        gzip,
        zstd: zstd.map(serde_json::to_value).transpose()?,
    };
    let metadata = serde_json::to_vec(&meta)?;
    ensure!(
        metadata.len() <= limits.max_metadata,
        "rclone sidecar exceeds caller limit"
    );
    let stage = stage.expect("staged file");
    stage.as_file().sync_all()?;
    let data_name = rclone_compress_data_name(name, len, actual)?;
    Ok(StagedRclonePair {
        data: stage,
        data_name,
        metadata_name: format!("{name}.json"),
        metadata,
        metadata_struct: meta,
        data_len: size,
        data_blake3: hash.unwrap_or(logical),
    })
}

/// Actual single-pass encoded pair metadata and wire receipt. The caller
/// owns its only destination writer/inode; no SDK temporary stage exists.
/// `None` is a refused compressed attempt, never an uncompressed fallback.
pub struct EncodedLargeRclonePair {
    pub data_name:String, pub metadata_name:String, pub metadata:Vec<u8>,
    pub metadata_struct:RcloneObjectMetadata, pub data_len:u64, pub data_blake3:[u8;32],
}

/// Encode only a useful, representable, exact requested compressed pair
/// into the caller's fresh owned writer. Its logical source is pinned by
/// `expected` and checked during this single codec pass. No extra content
/// copy, scratch file, raw fallback, or second codec pass is performed.
/// The caller must retain the actual output handle, dispose/retain a
/// rejected or partial output by its owned identity, and independently
/// verify the physical output before publication. `None` may leave partial
/// bytes in that writer and grants no publication authority.
pub fn encode_rclone_pair_large_qualified_to_writer<R:Read+Seek,W:Write>(
    name:&str,mut source:R,expected:ExpectedLogical,mode:CompressModeV2,
    level:u32,limits:DecodeStageLimits,output:W,
)->Result<Option<EncodedLargeRclonePair>>{
    let len=expected.len;
    ensure!(!name.is_empty()&&!name.contains(['/', '\\', '\0'])&&len>0&&len<=limits.max_plain&&len<=i64::MAX as u64,
        "invalid logical name or resource size");
    ensure!(mode!=CompressModeV2::Off&&valid_compression_level(mode,level),"qualified writer requires explicit compression");
    ensure!(source.seek(SeekFrom::End(0))?==len,"source size changed");source.seek(SeekFrom::Start(0))?;
    ensure!(len.div_ceil(GZIP_BLOCK_SIZE as u64).max(1)<=(limits.max_metadata as u64).saturating_mul(2),"compression block budget");
    let mut reader=InputDigest::new(&mut source,expected);
    let (ok,gzip,zstd,size,hash)=large_pair_attempt(&mut reader,output,len,mode,level,limits)?;
    if !ok{return Ok(None)}
    let logical=reader.verify()?;
    if len as f64/(size.max(1) as f64)<=RCLONE_COMPRESS_MIN_RATIO{return Ok(None)}
    let actual=match mode{CompressModeV2::Gzip=>RCLONE_COMPRESS_MODE_GZIP,CompressModeV2::Zstd=>RCLONE_COMPRESS_MODE_ZSTD,
        CompressModeV2::Off=>unreachable!("explicit compressed writer")};
    let meta=RcloneObjectMetadata{mode:actual,size:len as i64,blake3:Some(blake3::Hash::from(logical).to_hex().to_string()),
        md5:None,mime_type:mime_guess::from_path(name).first_or_octet_stream().essence_str().to_owned(),
        gzip,zstd:zstd.map(serde_json::to_value).transpose()?};
    let metadata=serde_json::to_vec(&meta)?;ensure!(metadata.len()<=limits.max_metadata,"rclone sidecar exceeds caller limit");
    Ok(Some(EncodedLargeRclonePair{data_name:rclone_compress_data_name(name,len,actual)?,metadata_name:format!("{name}.json"),
        metadata,metadata_struct:meta,data_len:size,data_blake3:hash}))
}

/// Private-replay plan for the existing official large rclone pair dialect.
/// Measurement uses a bounded sink, never a full compressed staging file.
pub struct LargeRclonePairPlan {
    pub data_name:String, pub metadata_name:String, pub metadata:Vec<u8>,
    pub metadata_struct:RcloneObjectMetadata, pub data_len:u64, pub data_blake3:[u8;32],
    expected:ExpectedLogical, selected:CompressModeV2, level:u32, limits:DecodeStageLimits,
}
fn large_pair_attempt<R:Read,W:Write>(reader:&mut InputDigest<R>,out:W,len:u64,mode:CompressModeV2,
    level:u32,limits:DecodeStageLimits)->Result<(bool,Option<RcloneGzipMetadata>,Option<RcloneZstdMetadata>,u64,[u8;32])>{
    let mut writer=LimitedStored::new(out,limits.max_stored,true);
    let mut ok=true;
    let (gzip,zstd)=match mode{
        CompressModeV2::Off=>{std::io::copy(reader,&mut writer)?;(None,None)},
        CompressModeV2::Gzip=>{let(size,index)=gzip_compress(reader,&mut writer,level)?;ensure!(size==len,"gzip source size changed");
            (Some(RcloneGzipMetadata{block_size:GZIP_BLOCK_SIZE,size:len as i64,block_data:Some(index)}),None)},
        CompressModeV2::Zstd=>match encode_seekable_zstd_official_logical_offsets(reader,&mut writer,level,limits.max_metadata)?{
            Some(index)=>(None,Some(RcloneZstdMetadata{block_size:ZSTD_BLOCK_SIZE,size:len as i64,block_data:Some(index)})),
            None=>{ok=false;(None,None)}
        },
    };
    writer.flush()?;
    let hash=*writer.hash.as_ref().context("missing measured hash")?.finalize().as_bytes();
    Ok((ok,gzip,zstd,writer.total,hash))
}
pub fn plan_new_large_rclone_pair<R:Read+Seek>(name:&str,mut source:R,len:u64,mode:CompressModeV2,
    level:u32,limits:DecodeStageLimits)->Result<LargeRclonePairPlan>{
    ensure!(!name.is_empty()&&!name.contains(['/', '\\', '\0'])&&len<=limits.max_plain&&len<=i64::MAX as u64,
        "invalid logical name or source size");
    ensure!(valid_compression_level(mode,level),"invalid compression level");
    ensure!(source.seek(SeekFrom::End(0))?==len,"source size changed");source.seek(SeekFrom::Start(0))?;
    if mode!=CompressModeV2::Off{
        ensure!(len.div_ceil(GZIP_BLOCK_SIZE as u64).max(1)<=(limits.max_metadata as u64).saturating_mul(2),"compression block budget");
    }
    let mut reader=InputDigest::with_pin(&mut source,len,None);
    let (ok,mut gzip,mut zstd,mut size,mut hash)=large_pair_attempt(&mut reader,std::io::sink(),len,mode,level,limits)?;
    let logical=if ok{Some(reader.verify()?)}else{None};drop(reader);
    let useful=ok&&mode!=CompressModeV2::Off&&len>0&&(len as f64)/(size.max(1) as f64)>RCLONE_COMPRESS_MIN_RATIO;
    let selected=if useful{mode}else{CompressModeV2::Off};
    let logical=if useful || mode==CompressModeV2::Off{
        logical.context("missing measured logical digest")?
    }else{
        // A representable but unhelpful attempt already measured the logical
        // bytes. Only an unrepresentable prefix requires one full raw scan.
        let digest=if let Some(known)=logical{known}else{
            source.seek(SeekFrom::Start(0))?;let mut raw=InputDigest::with_pin(&mut source,len,None);
            std::io::copy(&mut raw,&mut std::io::sink())?;raw.verify()?
        };
        ensure!(len<=limits.max_stored,"raw pair extent exceeds caller limit");
        size=len;hash=digest;
        if mode==CompressModeV2::Gzip{gzip=Some(RcloneGzipMetadata{block_size:0,size:0,block_data:None});}
        if mode==CompressModeV2::Zstd{zstd=Some(RcloneZstdMetadata{block_size:0,size:0,block_data:None});}
        digest
    };
    let actual=match selected{CompressModeV2::Off=>RCLONE_COMPRESS_MODE_UNCOMPRESSED,
        CompressModeV2::Gzip=>RCLONE_COMPRESS_MODE_GZIP,CompressModeV2::Zstd=>RCLONE_COMPRESS_MODE_ZSTD};
    let meta=RcloneObjectMetadata{mode:actual,size:len as i64,blake3:Some(blake3::Hash::from(logical).to_hex().to_string()),
        md5:None,mime_type:mime_guess::from_path(name).first_or_octet_stream().essence_str().to_owned(),
        gzip,zstd:zstd.map(serde_json::to_value).transpose()?};
    let metadata=serde_json::to_vec(&meta)?;ensure!(metadata.len()<=limits.max_metadata,"rclone sidecar exceeds caller limit");
    Ok(LargeRclonePairPlan{data_name:rclone_compress_data_name(name,len,actual)?,metadata_name:format!("{name}.json"),
        metadata,metadata_struct:meta,data_len:size,data_blake3:hash,expected:ExpectedLogical{len,blake3:logical},selected,level,limits})
}
impl LargeRclonePairPlan{
    /// Replay the exact selected codec into the final part writer, optionally
    /// through rclone's bounded crypt writer. A changed source or non-identical
    /// compressed replay fails the operation before final publication.
    pub fn write_data<R:Read+Seek,W:Write>(&self,source:R,output:W,crypt:Option<&RcloneCrypt>)->Result<u64>{
        self.write_data_replay(source,output,crypt,None)
    }
    /// Recover an exact previously measured wire with its public header nonce.
    pub fn write_data_replay<R:Read+Seek,W:Write>(&self,mut source:R,mut output:W,crypt:Option<&RcloneCrypt>,nonce:Option<[u8;24]>)->Result<u64>{
        source.seek(SeekFrom::Start(0))?;
        let mut reader=InputDigest::new(&mut source,self.expected);
        let (actual,wire_size)=if let Some(crypt)=crypt{
            let mut enc=if let Some(nonce)=nonce{CryptStreamWriter::with_nonce(crypt,&mut output,nonce)?}else{CryptStreamWriter::new(crypt,&mut output)?};
            let actual=large_pair_attempt(&mut reader,&mut enc,self.expected.len,self.selected,self.level,self.limits)?;
            let wire=enc.finish()?;(actual,wire)
        }else{
            let actual=large_pair_attempt(&mut reader,&mut output,self.expected.len,self.selected,self.level,self.limits)?;
            let wire=actual.3;(actual,wire)
        };
        reader.verify()?;
        ensure!(actual.0&&actual.3==self.data_len&&actual.4==self.data_blake3,"large pair replay differs");
        let expected_wire=if crypt.is_some(){RcloneCrypt::encrypted_size(self.data_len)}else{self.data_len};
        ensure!(wire_size==expected_wire&&wire_size<=self.limits.max_stored,"large pair wire length exceeds limit");
        output.flush()?;
        Ok(wire_size)
    }
}

fn decode_seekable_zstd_single_pass<R: Read, W: Write>(
    mut data: R,
    stored_len: u64,
    meta: &RcloneZstdMetadata,
    out: &mut W,
) -> Result<u64> {
    ensure!(meta.size >= 0 && stored_len >= 17, "invalid zstd size/seek table");
    let offsets = meta.block_data.as_ref().context("missing zstd block table")?;
    ensure!(
        !offsets.is_empty() && offsets.first() == Some(&0),
        "zstd block table mismatch"
    );
    let expected_frames = offsets.len() - 1;
    let mut observed: Vec<(u32, u32, u32)> = Vec::with_capacity(expected_frames);
    let mut dctx = zstd::zstd_safe::DCtx::create();
    dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(
        RCLONE_ZSTD_MAX_WINDOW_LOG,
    ))
    .map_err(|code| anyhow::anyhow!("zstd window log parameter error: {code}"))?;

    let mut in_buf = vec![0u8; 64 * 1024];
    let mut in_pos = 0usize;
    let mut in_len = 0usize;
    let mut out_buf = vec![0u8; 128 * 1024];
    let mut consumed_total = 0u64;

    for _ in 0..expected_frames {
        dctx.reset(zstd::zstd_safe::ResetDirective::SessionOnly)
            .map_err(|code| anyhow::anyhow!("zstd reset error: {code}"))?;
        let mut frame_compressed = 0u64;
        let mut frame_decoded = 0u64;
        let mut xxh = xxhash_rust::xxh64::Xxh64::new(0);
        loop {
            if in_pos == in_len {
                in_len = data.read(&mut in_buf)?;
                in_pos = 0;
                ensure!(in_len > 0, "unexpected EOF inside zstd seekable frame");
            }
            let mut input_slice = zstd::zstd_safe::InBuffer::around(&in_buf[in_pos..in_len]);
            let mut output_slice = zstd::zstd_safe::OutBuffer::around(&mut out_buf);
            let hint = dctx
                .decompress_stream(&mut output_slice, &mut input_slice)
                .map_err(|code| anyhow::anyhow!("zstd frame decode failed: {code}"))?;
            let read_now = input_slice.pos();
            let wrote_now = output_slice.pos();
            in_pos += read_now;
            frame_compressed = frame_compressed
                .checked_add(read_now as u64)
                .context("zstd frame compressed overflow")?;
            consumed_total = consumed_total
                .checked_add(read_now as u64)
                .context("zstd stream offset overflow")?;
            if wrote_now > 0 {
                frame_decoded = frame_decoded
                    .checked_add(wrote_now as u64)
                    .context("zstd frame decoded overflow")?;
                ensure!(
                    frame_decoded <= ZSTD_BLOCK_SIZE as u64,
                    "zstd frame decoded length exceeds 1MiB block cap"
                );
                let slice = &output_slice.as_slice()[..wrote_now];
                xxh.update(slice);
                out.write_all(slice)?;
            }
            if hint == 0 {
                break;
            }
        }
        ensure!(
            frame_compressed > 0
                && frame_compressed <= 8 * 1024 * 1024
                && frame_decoded > 0
                && frame_decoded <= ZSTD_BLOCK_SIZE as u64,
            "invalid zstd seekable frame dimensions"
        );
        observed.push((
            u32::try_from(frame_compressed)?,
            u32::try_from(frame_decoded)?,
            xxh.digest() as u32,
        ));
    }

    let table_len = stored_len
        .checked_sub(consumed_total)
        .context("zstd frames exceeded stored length")?;
    ensure!(
        (17..=64 * 1024 * 1024).contains(&table_len),
        "invalid zstd seek table byte size ({table_len})"
    );
    let mut table = Vec::with_capacity(table_len as usize);
    if in_pos < in_len {
        table.extend_from_slice(&in_buf[in_pos..in_len]);
    }
    while (table.len() as u64) < table_len {
        let n = data.read(&mut in_buf)?;
        ensure!(n > 0, "truncated zstd seek table");
        table.extend_from_slice(&in_buf[..n]);
    }
    let mut extra = [0u8; 1];
    ensure!(
        table.len() as u64 == table_len && data.read(&mut extra)? == 0,
        "unexpected trailing bytes after zstd seek table"
    );
    let footer = &table[table.len() - 9..];
    ensure!(
        read_seek_u32(&footer[5..])? == SEEKABLE_MAGIC,
        "missing zstd seekable footer magic"
    );
    let num_frames = read_seek_u32(footer)? as usize;
    let desc = footer[4];
    ensure!(
        desc & 0x7c == 0 && num_frames == expected_frames,
        "zstd seek table frame count or descriptor mismatch"
    );
    let checksum = desc & 0x80 != 0;
    let entry_size = if checksum { 12usize } else { 8usize };
    let expected_table_len = num_frames
        .checked_mul(entry_size)
        .and_then(|x| x.checked_add(17))
        .context("zstd seek table length overflow")?;
    ensure!(
        table.len() == expected_table_len
            && read_seek_u32(&table[..4])? == SEEK_TABLE_SKIPPABLE
            && read_seek_u32(&table[4..8])? as usize == expected_table_len - 8,
        "zstd seek table header mismatch"
    );
    let mut positions = SeekOffsetMatch::new();
    for (i, &(obs_c, obs_d, obs_xxh)) in observed.iter().enumerate() {
        let off = 8 + i * entry_size;
        let tbl_c = read_seek_u32(&table[off..])?;
        let tbl_d = read_seek_u32(&table[off + 4..])?;
        ensure!(
            obs_c == tbl_c && obs_d == tbl_d,
            "zstd frame {i} size disagrees with seek table"
        );
        if checksum {
            let tbl_xxh = read_seek_u32(&table[off + 8..])?;
            ensure!(obs_xxh == tbl_xxh, "zstd frame {i} XXH64 checksum mismatch");
        }
        positions.advance(
            tbl_c as usize,
            tbl_d as usize,
            offsets[i + 1],
            consumed_total,
            meta.size as u64,
        )?;
    }
    let total = positions.logical;
    positions.finish(consumed_total, meta.size as u64)?;
    Ok(total)
}

/// Zero-spill streaming decoder for rclone-compress pairs (`Mode 0`, `Mode 2`, `Mode 4`).
/// Consumes `data` in a single forward pass without `Seek` or temporary spill files,
/// verifying the sidecar digest, authenticated BLAKE3, logical length, and format-specific block/seek tables.
/// The writer can receive decoded prefixes before final verification returns.
/// Callers must retain those bytes privately and discard them on Err; a sink
/// flush or the last data frame is not an authenticated publication receipt.
pub fn decode_rclone_pair_streaming<R: Read, W: Write>(
    data_name: &str, data: R, stored_len: u64, metadata: &[u8],
    expected: ExpectedLogical, limits: DecodeStageLimits, out: W,
) -> Result<u64> {
    decode_rclone_pair_streaming_with_receipt(data_name, data, stored_len, metadata, expected, limits, out)
        .map(|(len, _)| len)
}

/// Return length and BLAKE3 only after validating the complete logical stream,
/// the sidecar (including any historical MD5), and the output flush.
pub fn decode_rclone_pair_streaming_with_receipt<R: Read, W: Write>(
    data_name: &str, data: R, stored_len: u64, metadata: &[u8],
    expected: ExpectedLogical, limits: DecodeStageLimits, out: W,
) -> Result<(u64, [u8; 32])> {
    decode_rclone_pair_streaming_inner(data_name,data,stored_len,metadata,expected.len,Some(expected.blake3),limits,out,false)
}

/// Legacy sidecar-only observation for non-manifest consumers. This preserves
/// historical MD5 (including empty raw/gzip MD5) and format/size verification.
/// Returned BLAKE3 is observed actual content, not external authentication.
/// Output must remain private until complete decode and caller wire checks.
pub fn decode_rclone_pair_streaming_observed<R:Read,W:Write>(
    data_name:&str,data:R,stored_len:u64,metadata:&[u8],logical_len:u64,limits:DecodeStageLimits,out:W,
)->Result<(u64,[u8;32])>{
    decode_rclone_pair_streaming_inner(data_name,data,stored_len,metadata,logical_len,None,limits,out,false)
}
/// Native CloudSync logical receipt; no SHA/MD digest fallback even if the
/// incoming metadata claims a historical sidecar. The existing explicit
/// compatibility functions preserve the actual rclone interoperability API.
pub fn decode_native_blake3_pair_streaming<R:Read,W:Write>(
    data_name:&str,data:R,stored_len:u64,metadata:&[u8],expected:ExpectedLogical,limits:DecodeStageLimits,out:W,
)->Result<(u64,[u8;32])>{
    decode_rclone_pair_streaming_inner(data_name,data,stored_len,metadata,expected.len,Some(expected.blake3),limits,out,true)
}
pub fn decode_native_blake3_pair_observed<R:Read,W:Write>(
    data_name:&str,data:R,stored_len:u64,metadata:&[u8],logical_len:u64,limits:DecodeStageLimits,out:W,
)->Result<(u64,[u8;32])>{
    decode_rclone_pair_streaming_inner(data_name,data,stored_len,metadata,logical_len,None,limits,out,true)
}
fn decode_rclone_pair_streaming_inner<R:Read,W:Write>(
    data_name:&str,data:R,stored_len:u64,metadata:&[u8],expected_len:u64,expected_hash:Option<[u8;32]>,
    limits:DecodeStageLimits,out:W,blake3_only:bool,
)->Result<(u64,[u8;32])>{
    ensure!(
        metadata.len() <= limits.max_metadata
            && expected_len <= limits.max_plain
            && stored_len <= limits.max_stored,
        "object exceeds caller streaming resource limits"
    );
    let meta: RcloneObjectMetadata =
        serde_json::from_slice(metadata).context("decode rclone sidecar")?;
    ensure!(
        u64::try_from(meta.size).ok() == Some(expected_len),
        "sidecar and expected logical size disagree"
    );
    if blake3_only{meta.require_native_blake3(expected_hash.as_ref())?;}else{meta.validate_digest(expected_hash.as_ref())?;}
    let mut stored = ExactStoredReader {
        input: data,
        remaining: stored_len,
        ended: false,
    };
    // `require_native_blake3` left a sidecar with MD5 only for an authenticated BLAKE3.
    let md5 = if blake3_only { "" } else { meta.md5.as_deref().unwrap_or_default() };
    let mut sink = StageDigest::new(out, expected_len, md5);
    match meta.mode {
        RCLONE_COMPRESS_MODE_UNCOMPRESSED => {
            ensure!(
                data_name.ends_with(".bin") && stored_len == expected_len,
                "raw pair name/size mismatch"
            );
            std::io::copy(&mut stored, &mut sink)?;
            stored.finish()?;
        }
        RCLONE_COMPRESS_MODE_GZIP => {
            ensure!(
                rclone_gzip_name_matches_size(data_name, expected_len),
                "gzip pair name/size mismatch"
            );
            let gz = meta.gzip.as_ref().context("missing gzip metadata")?;
            ensure!(
                gz.block_size == GZIP_BLOCK_SIZE && gz.size == meta.size,
                "invalid gzip block metadata"
            );
            let blocks = gz.block_data.as_ref().context("missing gzip block table")?;
            let min = if expected_len == 0 {
                1
            } else {
                expected_len.div_ceil(GZIP_BLOCK_SIZE as u64)
            };
            ensure!(
                !blocks.is_empty() && blocks.len() as u64 >= min,
                "incomplete gzip block table"
            );
            let sum = blocks.iter().try_fold(0u64, |acc, &n| {
                acc.checked_add(u64::from(n)).context("gzip table overflow")
            })?;
            ensure!(
                sum.checked_add(8) == Some(stored_len),
                "gzip block table stored length mismatch"
            );
            let mut decoder =
                flate2::bufread::GzDecoder::new(BufReader::with_capacity(64 * 1024, &mut stored));
            std::io::copy(&mut decoder, &mut sink)?;
            let mut source = decoder.into_inner();
            ensure!(source.fill_buf()?.is_empty(), "unexpected trailing gzip bytes");
            stored.finish()?;
        }
        RCLONE_COMPRESS_MODE_ZSTD => {
            ensure!(
                data_name.ends_with(".zst")
                    && rclone_compress_original_size(data_name) == Some(expected_len),
                "zstd pair name/size mismatch"
            );
            let z: RcloneZstdMetadata =
                serde_json::from_value(meta.zstd.clone().context("missing zstd metadata")?)?;
            ensure!(
                z.size == meta.size && z.block_size == ZSTD_BLOCK_SIZE,
                "zstd sidecar data mismatch"
            );
            decode_seekable_zstd_single_pass(&mut stored, stored_len, &z, &mut sink)?;
            stored.finish()?;
        }
        other => bail!("unsupported rclone compression mode {other}"),
    }
    let digest=match expected_hash{Some(blake3)=>sink.verify(ExpectedLogical{len:expected_len,blake3},&meta)?,None=>sink.verify_observed(&meta)?};
    sink.flush()?;
    Ok((sink.total, digest))
}

/// Single-pass streaming Gzip decompression helper verifying zero trailing unconsumed bytes.
pub fn gzip_decompress_streaming<R: Read, W: Write>(data: R, out: &mut W) -> Result<u64> {
    let mut decoder = flate2::bufread::GzDecoder::new(BufReader::with_capacity(64 * 1024, data));
    let written = std::io::copy(&mut decoder, out)?;
    let mut source = decoder.into_inner();
    ensure!(source.fill_buf()?.is_empty(), "trailing foreign gzip bytes");
    Ok(written)
}

#[cfg(test)]
mod observed_pair_tests{
    use super::*;
    #[test]
    fn old_md5_sidecar_observed_stream_and_strong_expected_stays_required()->Result<()>{
        use protocol_digest::Digest;
        let plain=vec![b'p';2*1024*1024+333];
        let parts=compress_rclone_parts("fixture",&plain,3)?;
        let mut meta=parts.metadata_struct.clone();meta.blake3=None;
        let len=plain.len() as u64;let stored=parts.data.len() as u64;
        let limits=DecodeStageLimits{max_plain:len,max_stored:stored,max_metadata:1024*1024};
        let md5=::hex::encode(protocol_digest::Md5::digest(&plain));
        for old_md5 in [md5,String::new()]{
            meta.md5=Some(old_md5);let encoded=serde_json::to_vec(&meta)?;
            let mut out=Vec::new();
            let (n,observed)=decode_rclone_pair_streaming_observed(&parts.data_name,&parts.data[..],stored,&encoded,len,limits,&mut out)?;
            assert_eq!(n,len);assert_eq!(observed,*blake3::hash(&plain).as_bytes());assert_eq!(out,plain);
            assert!(decode_rclone_pair_streaming_with_receipt(&parts.data_name,&parts.data[..],stored,&encoded,
                ExpectedLogical{len,blake3:[0;32]},limits,std::io::sink()).is_err());
        }
        meta.md5=Some("00000000000000000000000000000000".into());
        assert!(decode_rclone_pair_streaming_observed(&parts.data_name,&parts.data[..],stored,&serde_json::to_vec(&meta)?,len,limits,std::io::sink()).is_err());
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn md5_sidecar_of_old_builds_needs_the_authenticated_blake3()->Result<()>{
    use protocol_digest::Digest;
    struct NoRead;
    impl Read for NoRead{
        fn read(&mut self,_:&mut[u8])->std::io::Result<usize>{panic!("legacy sidecar reached payload I/O")}
    }
    let plain=b"actual native digest fixture".repeat(4096);
    let pair=compress_rclone_parts("owned.txt",&plain,6)?;
    let expected=ExpectedLogical{len:plain.len()as u64,blake3:*blake3::hash(&plain).as_bytes()};
    let stored=pair.data.len()as u64;
    let limits=DecodeStageLimits{max_plain:expected.len,max_stored:stored,max_metadata:256*1024};
    let mut meta=pair.metadata_struct.clone();meta.blake3=None;
    meta.md5=Some(::hex::encode(protocol_digest::Md5::digest(&plain)));
    let legacy=serde_json::to_vec(&meta)?;
    // Without an authenticated digest nothing but the MD5 could prove the content.
    assert!(decode_native_blake3_pair_observed(&pair.data_name,NoRead,stored,&legacy,expected.len,limits,std::io::sink()).is_err());
    assert_eq!(decode_rclone_pair_streaming_with_receipt(&pair.data_name,&pair.data[..],stored,&legacy,expected,limits,std::io::sink())?,(expected.len,expected.blake3));
    assert_eq!(decode_native_blake3_pair_streaming(&pair.data_name,&pair.data[..],stored,&pair.metadata,expected,limits,std::io::sink())?,(expected.len,expected.blake3));
    let stage=tempfile::tempdir()?;
    // 0.1.4 wrote this, for gzip also with an empty MD5. The BLAKE3 of the record decides.
    meta.md5=Some(String::new());let empty=serde_json::to_vec(&meta)?;
    meta.md5=Some("0".repeat(32));let wrong_md5=serde_json::to_vec(&meta)?;
    for old in [&legacy,&empty,&wrong_md5]{
        assert_eq!(decode_native_blake3_pair_streaming(&pair.data_name,&pair.data[..],stored,old,expected,limits,std::io::sink())?,(expected.len,expected.blake3));
        let read=decode_native_blake3_pair_to_private_stage(&pair.data_name,std::io::Cursor::new(&pair.data),old,expected,limits,stage.path())?;
        assert_eq!(std::fs::read(read.path())?,plain);
    }
    let other=ExpectedLogical{blake3:[7;32],..expected};
    assert!(decode_native_blake3_pair_streaming(&pair.data_name,&pair.data[..],stored,&legacy,other,limits,std::io::sink()).is_err());
    assert!(decode_native_blake3_pair_to_private_stage(&pair.data_name,std::io::Cursor::new(&pair.data),&legacy,other,limits,stage.path()).is_err());
    assert_eq!(std::fs::read_dir(stage.path())?.count(),0);
    Ok(())
}

#[cfg(test)]
mod qualified_single_stage_tests{
    use super::*;
    use std::{collections::BTreeSet,fs::{self,File},io::{self,Cursor}};
    #[test]
    fn large_qualified_writer_exact_receipt_and_strict_refusal()->Result<()>{
        let dir=tempfile::tempdir()?;let path=dir.path().join("owned-final.bin");
        let mut output=File::options().read(true).write(true).create_new(true).open(&path)?;
        let plain=b"owned compressible input".repeat(32768);
        let expected=ExpectedLogical{len:plain.len() as u64,blake3:*blake3::hash(&plain).as_bytes()};
        let limits=DecodeStageLimits{max_plain:expected.len,max_stored:expected.len+1024*1024,max_metadata:256*1024};
        let pair=encode_rclone_pair_large_qualified_to_writer("owned.dat",Cursor::new(&plain),expected,CompressModeV2::Zstd,6,limits,&mut output)?
            .context("strict useful compression required")?;
        output.sync_all()?;assert_eq!(fs::read_dir(dir.path())?.count(),1);
        assert_eq!(output.metadata()?.len(),pair.data_len);output.seek(SeekFrom::Start(0))?;
        let mut wire=blake3::Hasher::new();let count=io::copy(&mut output,&mut wire)?;
        assert_eq!((count,*wire.finalize().as_bytes()),(pair.data_len,pair.data_blake3));output.seek(SeekFrom::Start(0))?;
        assert_eq!(decode_native_blake3_pair_streaming(&pair.data_name,&mut output,pair.data_len,&pair.metadata,expected,limits,io::sink())?,(expected.len,expected.blake3));
        drop(output);fs::remove_file(&path)?;
        // Strict prequalification rejects instead of creating a second/raw object.
        let mut rejected=File::options().read(true).write(true).create_new(true).open(&path)?;
        let small=b"abc";let expected=ExpectedLogical{len:3,blake3:*blake3::hash(small).as_bytes()};
        assert!(encode_rclone_pair_large_qualified_to_writer("owned.dat",Cursor::new(small),expected,
            CompressModeV2::Zstd,6,limits,&mut rejected)?.is_none());
        assert_eq!(fs::read_dir(dir.path())?.count(),1);
        Ok(())
    }
    struct CensusReader<'a>{file:File,dir:&'a Path,seen:&'a mut BTreeSet<std::ffi::OsString>,samples:&'a mut usize,since:u64}
    impl Read for CensusReader<'_>{
        fn read(&mut self,b:&mut[u8])->io::Result<usize>{
            if self.since==u64::MAX||self.since>=8*1024*1024{
                let leaves=fs::read_dir(self.dir)?.map(|v|v.map(|e|e.file_name())).collect::<io::Result<Vec<_>>>()?;
                // First read of both codec and raw passes sees exactly ONE
                // actual file. Both full payload representations never coexist.
                if leaves.len()!=1{return Err(io::Error::other("multiple or missing owned payload stages"))}
                self.seen.insert(leaves[0].clone());*self.samples+=1;self.since=0;
            }
            let n=self.file.read(b)?;self.since+=n as u64;Ok(n)
        }
    }
    impl Seek for CensusReader<'_>{
        fn seek(&mut self,p:SeekFrom)->io::Result<u64>{if matches!(p,SeekFrom::Start(0)){self.since=u64::MAX;}self.file.seek(p)}
    }
    fn actual_fallback_census(n:u64)->Result<()>{
        let base=tempfile::tempdir()?;let source=base.path().join("source.bin");let stage=base.path().join("stage");fs::create_dir(&stage)?;
        let mut output=File::options().write(true).create_new(true).open(&source)?;
        let mut seed=blake3::Hasher::new();seed.update(b"owned strict fallback incompressible source");let mut random=seed.finalize_xof();
        let mut block=vec![0u8;1024*1024];let mut logical=blake3::Hasher::new();let mut left=n;
        while left>0{let count=left.min(block.len()as u64)as usize;random.fill(&mut block[..count]);output.write_all(&block[..count])?;logical.update(&block[..count]);left-=count as u64;}
        output.sync_all()?;drop(output);
        let expected=ExpectedLogical{len:n,blake3:*logical.finalize().as_bytes()};
        let limits=DecodeStageLimits{max_plain:n,max_stored:n+32*1024*1024,max_metadata:8*1024*1024};
        let mut leaves=BTreeSet::new();let mut samples=0;
        let reader=CensusReader{file:File::open(&source)?,dir:&stage,seen:&mut leaves,samples:&mut samples,since:u64::MAX};
        let pair=encode_rclone_pair_large_to_private_stage("owned.bin",reader,expected,CompressModeV2::Zstd,6,limits,&stage)?;
        assert_eq!(pair.metadata_struct.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED);
        assert_eq!((pair.data_len,pair.data_blake3),(n,expected.blake3));
        assert_eq!(leaves.len(),2,"sequential compressed attempt and raw stage required");
        assert!(samples>=2);assert_eq!(fs::read_dir(&stage)?.count(),1);
        assert!(leaves.contains(pair.data_path().file_name().context("retained raw leaf")?));
        let mut actual=blake3::Hasher::new();let read=io::copy(&mut File::open(pair.data_path())?,&mut actual)?;
        assert_eq!((read,*actual.finalize().as_bytes()),(n,expected.blake3));
        drop(pair);assert_eq!(fs::read_dir(&stage)?.count(),0);
        eprintln!("sequential actual fallback logical={n} census_samples={samples} peak_payload_files=1 final=BLAKE3-verified");Ok(())
    }
    // Exact one-shot test hook: after the real close, but before the real
    // cleanup confirmation. The normal SDK has no hook or extra IO branch.
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    enum CleanupFault{PostCloseExisting,PostCloseOtherError}
    struct CleanupFixture{dir:std::path::PathBuf,mode:CleanupFault,observed:std::rc::Rc<std::cell::RefCell<Option<std::path::PathBuf>>>}
    thread_local!{static CLEANUP_FIXTURE:std::cell::RefCell<Option<CleanupFixture>>=const{std::cell::RefCell::new(None)};}
    const FOREIGN_FIXTURE:&[u8]=b"owned test-only foreign replacement retained";
    pub(super) fn fixture_post_close_metadata(prior:&Path)->io::Result<fs::Metadata>{
        if let Some(f)=CLEANUP_FIXTURE.with(|s|s.borrow_mut().take()){
            if prior.parent()!=Some(f.dir.as_path())||prior.file_name().is_none(){return Err(io::Error::other("cleanup fixture escaped exact stage directory"))}
            if !fs::symlink_metadata(prior).is_err_and(|e|e.kind()==io::ErrorKind::NotFound){return Err(io::Error::other("fixture did not reach real removed compressed attempt"))}
            *f.observed.borrow_mut()=Some(prior.to_owned());
            match f.mode{
                CleanupFault::PostCloseExisting=>{
                    // Real filesystem replacement in this owned TempDir only.
                    // It must not be overwritten or removed by fallback.
                    let mut foreign=File::options().write(true).create_new(true).open(prior)?;
                    foreign.write_all(FOREIGN_FIXTURE)?;foreign.sync_all()?;drop(foreign);
                },
                CleanupFault::PostCloseOtherError=>{
                    // Explicitly synthetic metadata error, at the actual
                    // post-close decision; no ACL mutations or external paths.
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied,"synthetic post-close metadata failure"));
                }
            }
        }
        fs::symlink_metadata(prior)
    }
    struct CleanupProbe<'a>{
        source:File,dir:&'a Path,block_close:bool,held:&'a mut Option<File>,
        seen:&'a mut BTreeSet<std::path::PathBuf>,rewinds:&'a mut usize,bytes:&'a mut u64,
    }
    impl Read for CleanupProbe<'_>{
        fn read(&mut self,buf:&mut[u8])->io::Result<usize>{
            let leaves=fs::read_dir(self.dir)?.map(|e|e.map(|x|x.path())).collect::<io::Result<Vec<_>>>()?;
            if leaves.len()!=1{return Err(io::Error::other("cleanup probe saw multiple or missing payload names"))}
            if self.seen.insert(leaves[0].clone())&&self.block_close&&self.held.is_none(){
                #[cfg(windows)]{
                    use std::os::windows::fs::OpenOptionsExt;
                    // Real Windows sharing denial of Delete while preserving
                    // ordinary read/write access to the owned temporary file.
                    *self.held=Some(File::options().read(true).share_mode(0x1|0x2).open(&leaves[0])?);
                }
                #[cfg(not(windows))]return Err(io::Error::other("cleanup close sharing fixture is Windows-only"));
            }
            let n=self.source.read(buf)?;*self.bytes+=n as u64;Ok(n)
        }
    }
    impl Seek for CleanupProbe<'_>{
        fn seek(&mut self,p:SeekFrom)->io::Result<u64>{if matches!(p,SeekFrom::Start(0)){*self.rewinds+=1;}self.source.seek(p)}
    }
    fn actual_cleanup_negative(block_close:bool,mode:Option<CleanupFault>)->Result<()>{
        let base=tempfile::tempdir()?;let source=base.path().join("source.bin");let stage=base.path().join("stage");fs::create_dir(&stage)?;
        let n=8*1024*1024;let mut data=vec![0u8;n];let mut random=blake3::Hasher::new();random.update(b"owned incompressible fallback cleanup failure fixture");random.finalize_xof().fill(&mut data);
        let expected=ExpectedLogical{len:n as u64,blake3:*blake3::hash(&data).as_bytes()};
        let mut file=File::options().write(true).create_new(true).open(&source)?;file.write_all(&data)?;file.sync_all()?;drop(file);drop(data);
        let observed=std::rc::Rc::new(std::cell::RefCell::new(None));
        if let Some(mode)=mode{CLEANUP_FIXTURE.with(|slot|{assert!(slot.borrow().is_none());slot.replace(Some(CleanupFixture{dir:stage.clone(),mode,observed:observed.clone()}));});}
        let limits=DecodeStageLimits{max_plain:n as u64,max_stored:(n+32*1024*1024)as u64,max_metadata:8*1024*1024};
        let mut seen=BTreeSet::new();let mut rewinds=0;let mut bytes=0;let mut held=None;
        let probe=CleanupProbe{source:File::open(&source)?,dir:&stage,block_close,held:&mut held,seen:&mut seen,rewinds:&mut rewinds,bytes:&mut bytes};
        let result=encode_rclone_pair_large_to_private_stage("owned.bin",probe,expected,CompressModeV2::Zstd,6,limits,&stage);
        let remaining=CLEANUP_FIXTURE.with(|slot|slot.borrow_mut().take());assert!(remaining.is_none(),"fixture failed to reach actual post-close decision");
        let error=result.err().context("cleanup failure unexpectedly authorized a raw stage")?;let reason=format!("{error:#}");
        assert_eq!(rewinds,1,"one initial seek only; no raw fallback rewind");assert_eq!(bytes,n as u64,"one complete compression input pass only");assert_eq!(seen.len(),1,"never open or read with a second payload stage");
        let prior=seen.iter().next().context("actual compressed attempt path")?;
        if block_close{
            assert!(reason.contains("discard compressed attempt before raw fallback"),"must reach actual OS close error: {reason}");
            assert!(held.is_some()&&prior.is_file(),"held compressed attempt must not be silently unlinked");assert_eq!(fs::read_dir(&stage)?.count(),1);
            let meta=fs::metadata(prior)?;assert!(meta.len()>0,"actual owned compressed residual");
        }else{
            assert!(reason.contains("compressed attempt cleanup not confirmed; raw fallback held"),"must reach metadata decision: {reason}");
            assert_eq!(observed.borrow().as_ref(),Some(prior),"exact closed attempt path, not a substitute");
            match mode.context("post-close mode")?{
                CleanupFault::PostCloseExisting=>{assert_eq!(fs::read_dir(&stage)?.count(),1);assert_eq!(fs::read(prior)?,FOREIGN_FIXTURE)},
                CleanupFault::PostCloseOtherError=>{assert_eq!(fs::read_dir(&stage)?.count(),0);assert!(fs::symlink_metadata(prior).is_err_and(|e|e.kind()==io::ErrorKind::NotFound));},
            }
        }
        // After failure inspect the original fixture source independently; any
        // retained attempt/foreign sentinel stays until the exact owned test
        // directory is dropped. The SDK did not perform another allocation.
        assert_eq!(*blake3::hash(&fs::read(&source)?).as_bytes(),expected.blake3);
        drop(held);
        eprintln!("fallback cleanup blocked close={block_close} post={mode:?} logical={n} initial_rewind={rewinds} source_bytes={bytes} payload_names={} reason={reason}",seen.len());
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn large_legacy_fallback_close_sharing_failure_holds_raw_stage()->Result<()>{actual_cleanup_negative(true,None)}
    #[test]
    fn large_legacy_fallback_post_close_existing_path_holds_raw_stage()->Result<()>{actual_cleanup_negative(false,Some(CleanupFault::PostCloseExisting))}
    #[test]
    fn large_legacy_fallback_post_close_other_metadata_error_holds_raw_stage()->Result<()>{actual_cleanup_negative(false,Some(CleanupFault::PostCloseOtherError))}
    #[test]
    fn large_legacy_fallback_sequential_owned_payload_census()->Result<()>{actual_fallback_census(8*1024*1024)}
    #[test]
    #[ignore="explicit owned 512 MiB actual disk census"]
    fn large_legacy_fallback_512_mib_sequential_owned_payload_census()->Result<()>{actual_fallback_census(512*1024*1024)}
}
