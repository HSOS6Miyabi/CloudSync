//! Decodes a download while it arrives. The network pushes stored bytes in and
//! the decoded bytes go straight to the caller's unpublished file, so neither a
//! stored nor a decoded second copy of the file exists.
use super::{decode_any_reader, WorkspaceTransforms};
use anyhow::{ensure, Context, Result};
use cloudsync_transfer_io::{Pull, Push};
use std::{
    io::{self, Read, Write},
    sync::{Arc, Mutex},
};

const CHUNK: usize = 256 * 1024;

#[derive(Default)]
struct Input {
    bytes: Vec<u8>,
    at: usize,
    ended: bool,
}
enum Step {
    /// The decoder used up its input.
    Input,
    Output(Vec<u8>),
    Done(Result<(u64, &'static str)>),
}

pub struct DecodeWriter<W> {
    decoder: Pull<Step>,
    input: Arc<Mutex<Input>>,
    out: W,
    result: Option<Result<(u64, &'static str)>>,
}

impl<W: Write> DecodeWriter<W> {
    /// `stored_len` is the exact number of bytes that will be written.
    pub fn new(
        transforms: Option<&WorkspaceTransforms>, relative_path: &str,
        recorded_codec: Option<&str>, stored_len: u64, out: W,
    ) -> Self {
        let transforms = transforms.cloned();
        let (path, codec) = (relative_path.to_owned(), recorded_codec.map(str::to_owned));
        let input = Arc::new(Mutex::new(Input::default()));
        let shared = input.clone();
        // Pure computation: this end waits for the network and for the file.
        let decoder = Pull::new(move |steps: &Push<Step>| {
            let mut output = Output { steps, bytes: Vec::with_capacity(CHUNK) };
            let result = decode_any_reader(transforms.as_ref(), &path, codec.as_deref(),
                Source { steps, input: &shared }, stored_len, &mut output);
            let _ = output.flush();
            steps.send(Step::Done(result));
        });
        Self { decoder, input, out, result: None }
    }

    fn run(&mut self) -> io::Result<()> {
        loop {
            match self.decoder.next()? {
                Some(Step::Input) => return Ok(()),
                Some(Step::Output(bytes)) => self.out.write_all(&bytes)?,
                Some(Step::Done(result)) => {
                    self.result = Some(result);
                    return Ok(());
                }
                None => return Err(io::Error::other("the decoder stopped without a result")),
            }
        }
    }

    /// Call only after the download verified the stored bytes: a damaged
    /// download must not be reported as a wrong key.
    pub fn finish(mut self) -> Result<(u64, &'static str)> {
        self.input.lock().unwrap_or_else(|e| e.into_inner()).ended = true;
        while self.result.is_none() {
            self.run()?;
        }
        let result = self.result.take().expect("decoder result")?;
        self.out.flush()?;
        Ok(result)
    }
}

impl<W: Write> Write for DecodeWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Once decoding failed, the rest still passes, so that the download can
        // verify what was stored and say which of the two is wrong.
        if self.result.is_some() || bytes.is_empty() {
            return Ok(bytes.len());
        }
        let n = bytes.len().min(CHUNK);
        {
            let mut input = self.input.lock().unwrap_or_else(|e| e.into_inner());
            input.bytes.clear();
            input.bytes.extend_from_slice(&bytes[..n]);
            input.at = 0;
        }
        self.run()?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Source<'a> {
    steps: &'a Push<Step>,
    input: &'a Mutex<Input>,
}
impl Read for Source<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            {
                let mut input = self.input.lock().unwrap_or_else(|e| e.into_inner());
                let n = out.len().min(input.bytes.len() - input.at);
                if n > 0 {
                    out[..n].copy_from_slice(&input.bytes[input.at..input.at + n]);
                    input.at += n;
                    return Ok(n);
                }
                if input.ended {
                    return Ok(0);
                }
            }
            self.steps.send(Step::Input);
        }
    }
}

struct Output<'a> {
    steps: &'a Push<Step>,
    bytes: Vec<u8>,
}
impl Write for Output<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(CHUNK - self.bytes.len());
        self.bytes.extend_from_slice(&bytes[..n]);
        if self.bytes.len() == CHUNK {
            self.flush()?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        if !self.bytes.is_empty() {
            let full = std::mem::replace(&mut self.bytes, Vec::with_capacity(CHUNK));
            self.steps.send(Step::Output(full));
        }
        Ok(())
    }
}

/// Passes an ordinary download through and notices a stored format that says so
/// itself, for a workspace without any processor setting.
enum PlainOrDecoded<'a, W> {
    /// The first bytes, until they can hold a complete header.
    Probing(&'a mut W, Vec<u8>),
    Plain(&'a mut W),
    Decoding(DecodeWriter<&'a mut W>),
}

struct SelfDescribingGuardWriter<'a, W> {
    state: Option<PlainOrDecoded<'a, W>>,
    stored_len: u64,
    local_path: Option<&'a std::path::Path>,
    rel_path: &'a str,
}

impl<'a, W: std::io::Write> SelfDescribingGuardWriter<'a, W> {
    fn new(out: &'a mut W, stored_len: u64, local_path: Option<&'a std::path::Path>, rel_path: &'a str) -> Self {
        let prefix = Vec::with_capacity(wps365_sdk::transform::CRYPT_HEADER_SIZE);
        Self { state: Some(PlainOrDecoded::Probing(out, prefix)), stored_len, local_path, rel_path }
    }

    fn finish(self) -> Result<Option<&'static str>> {
        match self.state.context("logical download already failed")? {
            PlainOrDecoded::Probing(out, prefix) => out.write_all(&prefix)?,
            PlainOrDecoded::Plain(_) => {}
            PlainOrDecoded::Decoding(decoder) => return Ok(Some(decoder.finish()?.1)),
        }
        Ok(None)
    }
}

impl<W: std::io::Write> std::io::Write for SelfDescribingGuardWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use wps365_sdk::transform::{probe_self_describing_header, SelfDescribingKind, CRYPT_HEADER_SIZE};
        let (out, mut prefix) = match self.state.take() {
            Some(PlainOrDecoded::Probing(out, prefix)) => (out, prefix),
            mut other => {
                let written = match &mut other {
                    Some(PlainOrDecoded::Plain(out)) => out.write(buf),
                    Some(PlainOrDecoded::Decoding(decoder)) => decoder.write(buf),
                    _ => Err(std::io::Error::other("logical download already failed")),
                };
                self.state = other;
                return written;
            }
        };
        let taken = buf.len().min(CRYPT_HEADER_SIZE - prefix.len());
        prefix.extend_from_slice(&buf[..taken]);
        self.state = Some(if prefix.len() < CRYPT_HEADER_SIZE {
            PlainOrDecoded::Probing(out, prefix)
        } else {
            match probe_self_describing_header(&prefix) {
                SelfDescribingKind::RcloneCrypt => {
                    super::report_decrypt_error(
                        self.local_path,
                        self.rel_path,
                        super::DecryptFailureKind::MissingKey,
                        false,
                    );
                    return Err(std::io::Error::other(format!(
                        "encrypted stored file {} requires decryption key",
                        self.rel_path
                    )));
                }
                SelfDescribingKind::CsComp(_) => {
                    let mut decoder = DecodeWriter::new(None, self.rel_path, None, self.stored_len, out);
                    decoder.write_all(&prefix)?;
                    PlainOrDecoded::Decoding(decoder)
                }
                SelfDescribingKind::Plain => {
                    out.write_all(&prefix)?;
                    PlainOrDecoded::Plain(out)
                }
            }
        });
        Ok(taken)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Shared staged logical-download cursor. The provider writes its actual stored
/// bytes through this cursor and must verify stored length/hash and version
/// independently before calling finish. The caller owns exactly one unpublished
/// destination stage (or a digest sink); no stored or decoded second file is made.
/// An I/O error poisons the cursor: never resume/replay into a partially written
/// candidate. Final publication, BLAKE3, durability and native ownership remain
/// the caller's qualified stage/transaction contract.
pub struct LogicalDownloadWriter<'a, W: Write> {
    state: Option<LogicalMode<'a,W>>,
    local_path: Option<&'a std::path::Path>,
    path: &'a str,
}
enum LogicalMode<'a,W> {
    Auto(SelfDescribingGuardWriter<'a,W>),
    Configured(DecodeWriter<&'a mut W>),
}
impl<'a,W:Write> LogicalDownloadWriter<'a,W> {
    pub fn new(transforms: Option<&WorkspaceTransforms>, recorded_codec: Option<&str>,
        local_path: Option<&'a std::path::Path>, path: &'a str, stored_len:u64,
        out:&'a mut W)->Result<Self>{
        let non_plain=recorded_codec.is_some_and(|c|!c.is_empty()&&c!="plain");
        let state=match transforms{
            Some(tx)=>LogicalMode::Configured(DecodeWriter::new(Some(tx),path,recorded_codec,stored_len,out)),
            // Compression is not encryption. The existing common decoder
            // qualifies actual CSCOMP/legacy compression and rejects crypt
            // headers without a key; preserve the recorded codec for legacy
            // gzip rather than opening a raw second-stage or guessing plain.
            None if matches!(recorded_codec,Some("gzip"|"zstd"))=>
                LogicalMode::Configured(DecodeWriter::new(None,path,recorded_codec,stored_len,out)),
            None if !non_plain=>LogicalMode::Auto(SelfDescribingGuardWriter::new(out,stored_len,local_path,path)),
            None=>{
                super::report_decrypt_error(local_path,path,super::DecryptFailureKind::MissingKey,false);
                anyhow::bail!("cannot download transformed file {path} ({}) without configured preprocessor key",recorded_codec.unwrap_or("unknown"));
            }
        };
        Ok(Self{state:Some(state),local_path,path})
    }
    /// Only after the provider's actual stored bytes / version proof succeeds.
    pub fn finish(mut self)->Result<&'static str>{
        match self.state.take().context("logical download cursor failed; discard candidate")?{
            LogicalMode::Auto(guard)=>Ok(guard.finish()?.unwrap_or("plain")),
            LogicalMode::Configured(decoder)=>match decoder.finish(){
                Ok((_,detected))=>Ok(detected),
                Err(error)=>{
                    if let Some(kind)=super::classify_decrypt_failure(&error){
                        super::report_decrypt_error(self.local_path,self.path,kind,false);
                    }
                    Err(error)
                }
            }
        }
    }
}
impl<W:Write> Write for LogicalDownloadWriter<'_,W>{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        let result=match self.state.as_mut(){
            Some(LogicalMode::Auto(guard))=>guard.write(bytes),
            Some(LogicalMode::Configured(decoder))=>decoder.write(bytes),
            None=>Err(io::Error::other("logical download cursor failed; discard candidate")),
        };
        if result.is_err(){self.state=None;}
        result
    }
    fn flush(&mut self)->io::Result<()>{
        if self.state.is_none(){return Err(io::Error::other("logical download cursor failed; discard candidate"));}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_transforms::decode_any_file;
    use std::collections::BTreeMap;

    #[test]
    fn shared_logical_download_cursor_refuses_replay_after_sink_failure(){
        struct Fail;
        impl Write for Fail{
            fn write(&mut self,_:&[u8])->io::Result<usize>{Err(io::Error::other("synthetic sink failure"))}
            fn flush(&mut self)->io::Result<()>{Ok(())}
        }
        let mut sink=Fail;
        let bytes=[0x42u8;128];
        let mut cursor=LogicalDownloadWriter::new(None,None,None,"synthetic.bin",bytes.len() as u64,&mut sink).unwrap();
        assert!(cursor.write_all(&bytes).is_err());
        assert!(cursor.write_all(&bytes).is_err());
        assert!(cursor.finish().is_err());
    }

    #[test]
    fn shared_recorded_compression_without_key_decodes_but_crypt_never_passes()->Result<()>{
        use wps365_sdk::transform::{CompressModeV2,TransformConfigV2,TransformV2};
        let plain=vec![b'Q';128*1024];
        let encode=|compress,encrypt|TransformV2::new(TransformConfigV2{
            compress,encrypt,crypt_password:"fixture password".into(),..Default::default()
        })?.encode_bytes(&plain);
        for (mode,tag) in [(CompressModeV2::Gzip,"gzip"),(CompressModeV2::Zstd,"zstd")]{
            let wire=encode(mode,false)?;
            let mut out=Vec::new();
            let mut cursor=LogicalDownloadWriter::new(None,Some(tag),None,"fixture.bin",wire.len() as u64,&mut out)?;
            cursor.write_all(&wire)?;
            assert_eq!(cursor.finish()?,tag);
            assert_eq!(out,plain);
            let crypt=encode(mode,true)?;
            let mut out=Vec::new();
            let mut cursor=LogicalDownloadWriter::new(None,Some(tag),None,"fixture.bin",crypt.len() as u64,&mut out)?;
            cursor.write_all(&crypt)?;
            assert!(cursor.finish().is_err(),"actual crypt must not be mistaken for compression");
            assert!(out.is_empty(),"crypt without a key wrote bytes");
        }
        let mut legacy=Vec::new();
        wps365_sdk::transform::gzip_compress(&plain[..],&mut legacy,1)?;
        let mut out=Vec::new();
        let mut cursor=LogicalDownloadWriter::new(None,Some("gzip"),None,"fixture.bin",legacy.len() as u64,&mut out)?;
        cursor.write_all(&legacy)?;assert_eq!(cursor.finish()?,"gzip");assert_eq!(out,plain);
        let mut sink=Vec::new();
        assert!(LogicalDownloadWriter::new(None,Some("zstd+crypt"),None,"fixture.bin",0,&mut sink).is_err());
        assert!(sink.is_empty());
        Ok(())
    }

    fn workspace(password: &str) -> WorkspaceTransforms {
        let options = [("transform_encrypt", "true"), ("transform_compress", "zstd"), ("transform_crypt_password", password)];
        let options: BTreeMap<_, _> = options.map(|(k, v)| (k.to_owned(), v.to_owned())).into();
        WorkspaceTransforms::from_config(&options, &BTreeMap::new()).unwrap().unwrap()
    }

    fn streamed(tx: Option<&WorkspaceTransforms>, codec: Option<&str>, wire: &[u8], chunk: usize) -> Result<(Vec<u8>, &'static str)> {
        let mut out = Vec::new();
        let mut writer = DecodeWriter::new(tx, "file.bin", codec, wire.len() as u64, &mut out);
        for part in wire.chunks(chunk) {
            writer.write_all(part)?;
        }
        let (size, tag) = writer.finish()?;
        assert_eq!(size, out.len() as u64);
        Ok((out, tag))
    }

    /// The stream and the file decoder must agree on every stored form, the odd
    /// ones included.
    #[test]
    fn a_stream_decodes_like_the_file() -> Result<()> {
        use wps365_sdk::transform::{CompressModeV2, CsCompHeader, TransformConfigV2, TransformV2};
        let plain: Vec<u8> = (0..700_001u32).flat_map(|i| (i / 7).to_le_bytes()).collect();
        let tx = workspace("right password");
        let stored = |encrypt, compress| TransformV2::new(TransformConfigV2 {
            encrypt, compress, crypt_password: "right password".into(), ..Default::default()
        })?.encode_bytes(&plain);
        let gzip = { let mut bytes = Vec::new(); wps365_sdk::transform::gzip_compress(&plain[..], &mut bytes, 1)?; bytes };
        let odd = [b"CSCOMP\0\x01".as_slice(), &[0xff; 40]].concat();
        let header = CsCompHeader { codec: CompressModeV2::Gzip, original_len: 1 }.encode().to_vec();
        let crypt_odd = TransformV2::new(TransformConfigV2 {
            encrypt: true, crypt_password: "right password".into(), ..Default::default()
        })?.encode_bytes(&odd)?;
        let temp = tempfile::tempdir()?;
        let (src, dst) = (temp.path().join("stored"), temp.path().join("decoded"));
        for (name, tx, codec, wire) in [
            ("crypt+zstd", Some(&tx), None, stored(true, CompressModeV2::Zstd)?),
            ("crypt+gzip", Some(&tx), Some("gzip+crypt"), stored(true, CompressModeV2::Gzip)?),
            ("crypt", Some(&tx), None, stored(true, CompressModeV2::Off)?),
            ("zstd without settings", None, None, stored(false, CompressModeV2::Zstd)?),
            ("plain", Some(&tx), None, plain.clone()),
            ("empty", Some(&tx), None, Vec::new()),
            ("one byte", Some(&tx), None, vec![1]),
            ("a user's gzip", None, None, gzip.clone()),
            ("recorded gzip", None, Some("gzip"), gzip),
            ("looks like a header", None, None, odd.clone()),
            ("encrypted, looks like a header", Some(&tx), None, crypt_odd),
            ("header only", None, None, header),
            ("plain but recorded encrypted", Some(&tx), Some("crypt"), b"plain".to_vec()),
            ("no key", None, None, stored(true, CompressModeV2::Off)?),
        ] {
            std::fs::write(&src, &wire)?;
            let expected = decode_any_file(tx, "file.bin", codec, &src, &dst)
                .and_then(|(_, tag)| Ok((std::fs::read(&dst)?, tag)));
            for chunk in [1 << 20, 65_537] {
                let actual = streamed(tx, codec, &wire, chunk);
                match (&expected, &actual) {
                    (Ok(a), Ok(b)) => assert!(a == b, "{name}"),
                    (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string(), "{name}"),
                    _ => panic!("{name}: file {:?}, stream {:?}", expected.as_ref().map(|v| v.1), actual.as_ref().map(|v| v.1)),
                }
            }
            // Small pieces split every header and frame.
            if wire.len() < 10_000 {
                assert_eq!(streamed(tx, codec, &wire, 1).is_ok(), expected.is_ok(), "{name}");
            }
        }
        Ok(())
    }

    #[test]
    fn damage_fails_at_the_end_and_never_blocks_the_download() -> Result<()> {
        use crate::storage_transforms::{classify_decrypt_failure, DecryptFailureKind};
        use wps365_sdk::transform::{TransformConfigV2, TransformV2};
        let tx = workspace("right password");
        let wire = TransformV2::new(TransformConfigV2 {
            encrypt: true, crypt_password: "right password".into(), ..Default::default()
        })?.encode_bytes(&[3u8; 900_000])?;
        let decode = |tx: &WorkspaceTransforms, wire: &[u8], announced: usize| {
            let mut writer = DecodeWriter::new(Some(tx), "file.bin", None, announced as u64, io::sink());
            for part in wire.chunks(100) {
                writer.write_all(part).expect("the download must be able to finish and verify");
            }
            writer.finish()
        };
        decode(&tx, &wire, wire.len())?;
        let wrong = decode(&workspace("wrong password"), &wire, wire.len()).unwrap_err();
        assert!(matches!(classify_decrypt_failure(&wrong), Some(DecryptFailureKind::WrongKey)), "{wrong:#}");
        let mut flipped = wire.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(decode(&tx, &flipped, wire.len()).is_err());
        assert!(decode(&tx, &wire[..wire.len() - 1], wire.len()).is_err());
        assert!(decode(&tx, &wire, wire.len() - 1).is_err());
        Ok(())
    }

    #[test]
    fn a_full_disk_ends_the_download_at_once() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let wire = vec![1u8; 4 * CHUNK];
        let mut writer = DecodeWriter::new(None, "file.bin", None, wire.len() as u64, Full);
        assert_eq!(writer.write_all(&wire).unwrap_err().kind(), io::ErrorKind::StorageFull);
    }
}
