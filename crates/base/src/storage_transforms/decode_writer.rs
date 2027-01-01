//! Decodes a download while it arrives. The network pushes stored bytes in and
//! the decoded bytes go straight to the caller's unpublished file, so neither a
//! stored nor a decoded second copy of the file exists.
use super::{decode_any_reader, WorkspaceTransforms};
use anyhow::{ensure, Result};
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_transforms::decode_any_file;
    use std::collections::BTreeMap;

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
