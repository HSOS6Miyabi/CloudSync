/// Shared no-spool decoder for HTTP bodies without an advertised length.
/// A transport's verified EOF and bounded output are still required. The
/// sender's object identity/digest must be established separately by caller.
pub fn decode_self_describing_stream_bounded<R:Read,W:Write>(
    input:R,stored_len:Option<u64>,output:W,crypt:Option<&RcloneCrypt>,
    expected_legacy:Option<TransformEffectiveV2>,budget:BoundedDecodeBudget)
    ->Result<(u64,&'static str)>{
    if let Some(n)=stored_len{return decode_self_describing_reader_bounded(input,n,output,crypt,expected_legacy,budget)}
    budget.validate(0)?;
    let meter=std::cell::Cell::new((0u64,0u64));
    let mut stored=UnknownStoredReader{input,meter:&meter,cap:budget.max_cipher_bytes,peak:budget.max_peak_bytes,eof:false,failed:false};
    let out=UnknownDecodeOutput{output,meter:&meter,cap:budget.max_decoded_bytes,peak:budget.max_peak_bytes,failed:false};
    let mut outer_head=[0u8;CRYPT_HEADER_SIZE];
    let outer_len=peek_header(&mut stored,&mut outer_head)?;
    let is_crypt=outer_head[..outer_len].starts_with(CRYPT_MAGIC);
    let (written,mode)=if is_crypt{
        let crypt=crypt.context("encrypted object detected but no crypt key is configured")?;
        let replay=std::io::Cursor::new(&outer_head[..outer_len]).chain(&mut stored);
        let initial=budget.max_decoded_bytes.max(budget.max_intermediate_bytes).min(budget.max_peak_bytes);
        let mut decrypted=CryptDecodeReader::new(replay,crypt,initial)?;
        let mut inner_head=[0u8;CS_COMP_HEADER_SIZE];
        let inner_len=peek_header(&mut decrypted,&mut inner_head)?;
        let mode=detected_auto_compression(&inner_head[..inner_len],expected_legacy)?;
        // CryptDecodeReader authenticates a full frame before yielding any of
        // it; already-buffered bytes count against the selected domain cap.
        let consumed=initial-decrypted.remaining_budget;
        let cap=if mode==CompressModeV2::Off{budget.max_decoded_bytes}else{budget.max_intermediate_bytes};
        ensure!(consumed<=cap,"decrypted stream exceeds selected domain bound");
        decrypted.remaining_budget=decrypted.remaining_budget.min(cap-consumed);
        let replay=std::io::Cursor::new(&inner_head[..inner_len]).chain(&mut decrypted);
        let n=decode_compression_bounded(mode,replay,out,budget.max_decoded_bytes,budget.max_zstd_window_log)?;
        let mut extra=[0u8;1];
        ensure!(decrypted.read(&mut extra)?==0&&decrypted.done,"decrypted EOF unavailable");
        drop(decrypted);(n,mode)
    }else{
        let mode=detected_auto_compression(&outer_head[..outer_len],expected_legacy)?;
        let replay=std::io::Cursor::new(&outer_head[..outer_len]).chain(&mut stored);
        (decode_compression_bounded(mode,replay,out,budget.max_decoded_bytes,budget.max_zstd_window_log)?,mode)
    };
    let mut extra=[0u8;1];
    ensure!(stored.read(&mut extra)?==0&&stored.eof&&!stored.failed,"stored stream EOF unavailable");
    let (_,decoded)=meter.get();ensure!(written==decoded,"decoded stream count differs");
    Ok((written,match(is_crypt,mode){
        (false,CompressModeV2::Off)=>"plain",(false,CompressModeV2::Gzip)=>"gzip",(false,CompressModeV2::Zstd)=>"zstd",
        (true,CompressModeV2::Off)=>"crypt",(true,CompressModeV2::Gzip)=>"gzip+crypt",(true,CompressModeV2::Zstd)=>"zstd+crypt",
    }))
}
struct UnknownStoredReader<'a,R>{
    input:R,meter:&'a std::cell::Cell<(u64,u64)>,cap:u64,peak:u64,eof:bool,failed:bool,
}
impl<R:Read> Read for UnknownStoredReader<'_,R>{
    fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{
        if b.is_empty(){return Ok(0)}if self.failed{return Err(stream_error("stored stream already failed"))}if self.eof{return Ok(0)}
        let (stored,decoded)=self.meter.get();
        let cap=self.cap.saturating_sub(stored).min(self.peak.saturating_sub(stored.saturating_add(decoded)));
        let limit=cap.saturating_add(1).min(b.len() as u64) as usize;
        let result=self.input.read(&mut b[..limit]);
        match result{
            Ok(n) if n as u64<=cap=>{if n==0{self.eof=true;}self.meter.set((stored+n as u64,decoded));Ok(n)}
            Ok(_)=>{self.failed=true;Err(stream_error("stored stream exceeds bound"))}
            Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>Err(e),
            Err(e)=>{self.failed=true;Err(e)}
        }
    }
}
struct UnknownDecodeOutput<'a,W>{
    output:W,meter:&'a std::cell::Cell<(u64,u64)>,cap:u64,peak:u64,failed:bool,
}
impl<W:Write> Write for UnknownDecodeOutput<'_,W>{
    fn write(&mut self,b:&[u8])->std::io::Result<usize>{
        if self.failed{return Err(stream_error("decoded stream already failed"))}
        let (stored,decoded)=self.meter.get();
        let cap=self.cap.saturating_sub(decoded).min(self.peak.saturating_sub(stored.saturating_add(decoded)));
        if b.len() as u64>cap{self.failed=true;return Err(stream_error("decoded stream exceeds bound"))}
        match self.output.write(b){
            Ok(n) if n<=b.len()=>{self.meter.set((stored,decoded+n as u64));Ok(n)}
            Ok(_)=>{self.failed=true;Err(stream_error("invalid decoded write count"))}
            Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>Err(e),
            Err(e)=>{self.failed=true;Err(e)}
        }
    }
    fn flush(&mut self)->std::io::Result<()>{self.output.flush()}
}
#[cfg(test)]
mod unknown_decode_stream_tests{
    use super::*;
    #[test]
    fn unknown_plain_and_crypt_compressed_exact()->Result<()>{
        let plain=b"synthetic chunked streaming decode".repeat(15000);
        let budget=BoundedDecodeBudget{max_cipher_bytes:4*1024*1024,max_decoded_bytes:4*1024*1024,max_intermediate_bytes:4*1024*1024,max_peak_bytes:8*1024*1024,max_zstd_window_log:27};
        let mut out=Vec::new();
        assert_eq!(decode_self_describing_stream_bounded(&plain[..],None,&mut out,None,None,budget)?,(plain.len() as u64,"plain"));assert_eq!(out,plain);
        let key=RcloneCrypt::new("synthetic-chunked-fixture",None)?;
        for mode in [CompressModeV2::Gzip,CompressModeV2::Zstd]{
            let mut inner=CsCompHeader{codec:mode,original_len:plain.len() as u64}.encode().to_vec();
            if mode==CompressModeV2::Gzip{gzip_compress(&plain[..],&mut inner,1)?;}else{zstd_compress(&plain[..],&mut inner,3)?;}
            let mut body=Vec::new();key.encrypt(&inner[..],&mut body)?;
            out.clear();let (n,tag)=decode_self_describing_stream_bounded(&body[..],None,&mut out,Some(&key),None,budget)?;
            assert_eq!(n,plain.len() as u64);assert_eq!(out,plain);assert_eq!(tag,if mode==CompressModeV2::Gzip{"gzip+crypt"}else{"zstd+crypt"});
            let mut damaged=body.clone();damaged.pop();assert!(decode_self_describing_stream_bounded(&damaged[..],None,&mut Vec::new(),Some(&key),None,budget).is_err());
            let mut low=budget;low.max_intermediate_bytes=(inner.len()-1) as u64;
            assert!(decode_self_describing_stream_bounded(&body[..],None,&mut Vec::new(),Some(&key),None,low).is_err());
        }
        let mut low=budget;low.max_cipher_bytes=plain.len() as u64-1;
        assert!(decode_self_describing_stream_bounded(&plain[..],None,&mut Vec::new(),None,None,low).is_err());
        low=budget;low.max_peak_bytes=2*plain.len() as u64-1;
        assert!(decode_self_describing_stream_bounded(&plain[..],None,&mut Vec::new(),None,None,low).is_err());
        Ok(())
    }
    #[test]fn unknown_crypt_only_auth_and_trailing()->Result<()>{
        let plain=vec![23;2*CRYPT_BLOCK_DATA_SIZE+5];let key=RcloneCrypt::new("synthetic-unknown",None)?;
        let mut body=Vec::new();key.encrypt(&plain[..],&mut body)?;
        let budget=BoundedDecodeBudget{max_cipher_bytes:body.len() as u64+1024,max_decoded_bytes:plain.len() as u64,max_intermediate_bytes:0,max_peak_bytes:2*body.len() as u64+1024,max_zstd_window_log:27};
        let mut out=Vec::new();assert_eq!(decode_self_describing_stream_bounded(&body[..],None,&mut out,Some(&key),None,budget)?,(plain.len() as u64,"crypt"));assert_eq!(out,plain);
        body.push(1);assert!(decode_self_describing_stream_bounded(&body[..],None,&mut Vec::new(),Some(&key),None,budget).is_err());
        Ok(())
    }
}
