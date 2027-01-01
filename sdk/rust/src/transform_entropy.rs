// Self-describing transparent compression envelope (`CSCOMP\0\x01`),
// comprehensive high-entropy extension blacklist, and dynamic low-entropy gate.
// Included directly into `sdk/rust/src/transform.rs`.

/// 8-byte magic for CloudSync's self-describing single-object compression envelope.
///
/// Layout (24 bytes total, all integers little-endian):
/// - `0..8`:   magic `b"CSCOMP\0\x01"`
/// - `8`:      codec (`1` = gzip, `2` = zstd)
/// - `9`:      flags (`0`, reserved)
/// - `10..12`: reserved (`0u16`)
/// - `12..20`: original plaintext length (`u64`)
/// - `20..24`: CRC32 of bytes `0..20` (`u32`)
///
/// Note: Adding this header intentionally breaks wire compatibility with raw
/// external single-object gzip/zstd readers (rclone/OpenList). Pure `crypt`
/// remains 100% standard rclone `RCLONE\0\0` format. In combined mode
/// (`compress + crypt`), `CSCOMP\0\x01` sits inside the encrypted payload so
/// decrypting with any standard rclone crypt key reveals the self-describing
/// compression header cleanly.
pub const CS_COMP_MAGIC: &[u8; 8] = b"CSCOMP\0\x01";
pub const CS_COMP_HEADER_SIZE: usize = 24;
pub const CS_COMP_CODEC_GZIP: u8 = 1;
pub const CS_COMP_CODEC_ZSTD: u8 = 2;

/// Minimum file size in bytes before dynamic compression is attempted.
pub const COMPRESS_MIN_BYTES: u64 = 128;
/// Maximum Shannon entropy (bits/byte) allowed for attempting compression.
pub const SHANNON_ENTROPY_MAX_BITS: f64 = 7.5;
/// Maximum compressed-to-plaintext ratio (must save >= 5% AND shrink strictly).
pub const COMPRESS_MAX_RATIO: f64 = 0.95;

/// Parsed 24-byte `CSCOMP\0\x01` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CsCompHeader {
    pub codec: CompressModeV2,
    pub original_len: u64,
}

impl CsCompHeader {
    pub fn encode(self) -> [u8; CS_COMP_HEADER_SIZE] {
        let mut buf = [0u8; CS_COMP_HEADER_SIZE];
        buf[..8].copy_from_slice(CS_COMP_MAGIC);
        buf[8] = match self.codec {
            CompressModeV2::Gzip => CS_COMP_CODEC_GZIP,
            CompressModeV2::Zstd => CS_COMP_CODEC_ZSTD,
            CompressModeV2::Off => 0,
        };
        buf[12..20].copy_from_slice(&self.original_len.to_le_bytes());
        let crc = crc32fast::hash(&buf[..20]);
        buf[20..24].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < CS_COMP_HEADER_SIZE {
            return None;
        }
        if &bytes[..8] != CS_COMP_MAGIC || bytes[9] != 0 || bytes[10] != 0 || bytes[11] != 0 {
            return None;
        }
        let codec = match bytes[8] {
            CS_COMP_CODEC_GZIP => CompressModeV2::Gzip,
            CS_COMP_CODEC_ZSTD => CompressModeV2::Zstd,
            _ => return None,
        };
        let expected_crc = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
        if crc32fast::hash(&bytes[..20]) != expected_crc {
            return None;
        }
        let original_len = u64::from_le_bytes(bytes[12..20].try_into().ok()?);
        Some(Self { codec, original_len })
    }

    pub fn codec_tag(self) -> &'static str {
        match self.codec {
            CompressModeV2::Gzip => "gzip",
            CompressModeV2::Zstd => "zstd",
            CompressModeV2::Off => "plain",
        }
    }
}

/// Result of inspecting the first 24..32 bytes of a stored object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfDescribingKind {
    Plain,
    RcloneCrypt,
    CsComp(CsCompHeader),
}

/// Classify a stored object's leading bytes (`>= 24` for `CSCOMP`, `>= 32` for `RCLONE`).
pub fn probe_self_describing_header(bytes: &[u8]) -> SelfDescribingKind {
    if bytes.len() >= CRYPT_HEADER_SIZE && bytes.starts_with(CRYPT_MAGIC) {
        return SelfDescribingKind::RcloneCrypt;
    }
    if let Some(hdr) = CsCompHeader::parse(bytes) {
        return SelfDescribingKind::CsComp(hdr);
    }
    SelfDescribingKind::Plain
}

/// Strictly lexicographically sorted lowercase ASCII list of already-compressed
/// or inherently high-entropy file extensions that transparent compression ALWAYS skips.
/// Kept 100% identical to `windows/incompressible_extensions.h::kHighEntropyExtensions`
/// (verified by unit test).
pub const HIGH_ENTROPY_EXTENSIONS: &[&str] = &[
    "3ds",
    "3g2",
    "3gp",
    "3mf",
    "7z",
    "aab",
    "aac",
    "ac3",
    "ace",
    "aes",
    "age",
    "alac",
    "amr",
    "ape",
    "apk",
    "apng",
    "appimage",
    "appx",
    "appxbundle",
    "arj",
    "arw",
    "asar",
    "asc",
    "asf",
    "astc",
    "av1",
    "avi",
    "avif",
    "avro",
    "awb",
    "azw3",
    "ba2",
    "bik",
    "bitlocker",
    "bk2",
    "blend",
    "bpg",
    "br",
    "brotli",
    "bsa",
    "bundle",
    "bz2",
    "cab",
    "cb7",
    "cbr",
    "cbz",
    "chd",
    "chm",
    "cia",
    "ckpt",
    "cr2",
    "cr3",
    "crx",
    "cso",
    "cur",
    "dds",
    "deb",
    "dff",
    "divx",
    "djv",
    "djvu",
    "dmg",
    "dng",
    "docm",
    "docx",
    "dotx",
    "dsf",
    "dts",
    "dtshd",
    "eac3",
    "ear",
    "egg",
    "enc",
    "eot",
    "epub",
    "esd",
    "exr",
    "f4v",
    "fbx",
    "flac",
    "flatpak",
    "flif",
    "flv",
    "gcz",
    "gguf",
    "gif",
    "glb",
    "gpg",
    "gz",
    "gzip",
    "h264",
    "h265",
    "h5",
    "hc",
    "hdf5",
    "heic",
    "heif",
    "hevc",
    "hif",
    "icns",
    "ico",
    "ipa",
    "ivf",
    "j2k",
    "jar",
    "jfif",
    "jks",
    "jp2",
    "jpe",
    "jpeg",
    "jpf",
    "jpg",
    "jpx",
    "jxl",
    "kdb",
    "kdbx",
    "key",
    "keystore",
    "ktx",
    "ktx2",
    "lha",
    "luks",
    "lz",
    "lz4",
    "lzh",
    "lzma",
    "lzo",
    "m2ts",
    "m2v",
    "m4a",
    "m4b",
    "m4p",
    "m4v",
    "mka",
    "mkv",
    "mobi",
    "mov",
    "mp3",
    "mp4",
    "mpc",
    "mpeg",
    "mpg",
    "mpq",
    "msix",
    "msixbundle",
    "mts",
    "mxf",
    "nds",
    "nef",
    "npz",
    "nso",
    "nsp",
    "numbers",
    "nupkg",
    "odf",
    "odg",
    "odp",
    "ods",
    "odt",
    "ofr",
    "oga",
    "ogg",
    "ogm",
    "ogv",
    "onepkg",
    "onnx",
    "opus",
    "orc",
    "orf",
    "oxps",
    "p12",
    "pages",
    "pak",
    "par2",
    "parquet",
    "pbo",
    "pbp",
    "pck",
    "pef",
    "pfx",
    "pgp",
    "pkg",
    "png",
    "potx",
    "ppsx",
    "pptm",
    "pptx",
    "pt",
    "pth",
    "pub",
    "pvr",
    "qoi",
    "ra",
    "raf",
    "rar",
    "rclone",
    "rm",
    "rmvb",
    "rpm",
    "rvz",
    "rw2",
    "safetensors",
    "skp",
    "snap",
    "snappy",
    "spx",
    "squashfs",
    "srw",
    "swm",
    "sz",
    "tak",
    "tbz2",
    "tc",
    "tgz",
    "ts",
    "tta",
    "txz",
    "tzst",
    "uasset",
    "unity3d",
    "upk",
    "usdz",
    "veracrypt",
    "vob",
    "vp8",
    "vp9",
    "vpk",
    "vsdx",
    "vsix",
    "war",
    "wbfs",
    "webm",
    "webp",
    "whl",
    "wim",
    "wma",
    "wmv",
    "woff",
    "woff2",
    "wv",
    "xci",
    "xlsm",
    "xlsx",
    "xltx",
    "xpi",
    "xps",
    "xvid",
    "xz",
    "z",
    "zip",
    "zst",
    "zstd",
    "zz",
];

/// Zero-allocation check returning true if `path` has a high-entropy or
/// already-compressed extension. Handles `.clsy`-escaped names (`photo.jpg.clsy`)
/// and extension-only dotfiles (`.jpg`, `.zip`).
pub fn is_high_entropy_extension(path: &str) -> bool {
    let mut leaf = match path.rfind(['/', '\\']) {
        Some(pos) => &path[pos + 1..],
        None => path,
    };
    if leaf.is_empty() {
        return false;
    }
    // Strip a single trailing `.clsy` (case-insensitive) when another dot precedes it.
    if leaf.len() > 5 && leaf.as_bytes()[leaf.len() - 5..].eq_ignore_ascii_case(b".clsy") {
        let stem = &leaf[..leaf.len() - 5];
        if stem.contains('.') {
            leaf = stem;
        }
    }
    let Some(dot) = leaf.rfind('.') else {
        return false;
    };
    let ext_raw = &leaf[dot + 1..];
    if ext_raw.is_empty() || ext_raw.len() > 16 || !ext_raw.is_ascii() {
        return false;
    }
    let mut lower = [0u8; 16];
    for (i, &b) in ext_raw.as_bytes().iter().enumerate() {
        lower[i] = b.to_ascii_lowercase();
    }
    let Ok(ext) = std::str::from_utf8(&lower[..ext_raw.len()]) else {
        return false;
    };
    HIGH_ENTROPY_EXTENSIONS.binary_search(&ext).is_ok()
}

/// Compute Shannon entropy in bits/byte over `sample` (`0.0..=8.0`).
pub fn shannon_entropy_bits(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let counts = histogram::counts(sample);
    let total = sample.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn read_sample_slice(file: &File, offset: u64, len: usize, out: &mut Vec<u8>) -> Result<()> {
    let mut reader = payload::Reader::new(file, offset)?;
    let start = out.len();
    out.resize(start + len, 0);
    let got = read_full(&mut reader, &mut out[start..])?;
    out.truncate(start + got);
    Ok(())
}

/// Sample up to 64 KiB of `file` via IOCP (head 32 KiB + mid 16 KiB + tail 16 KiB)
/// and return its Shannon entropy in bits/byte.
pub fn sample_file_entropy(file: &File, file_len: u64) -> Result<f64> {
    if file_len == 0 {
        return Ok(0.0);
    }
    let mut sample = Vec::with_capacity((file_len as usize).min(64 * 1024));
    if file_len <= 64 * 1024 {
        read_sample_slice(file, 0, file_len as usize, &mut sample)?;
    } else {
        read_sample_slice(file, 0, 32 * 1024, &mut sample)?;
        let mid = (file_len / 2).saturating_sub(8 * 1024);
        read_sample_slice(file, mid, 16 * 1024, &mut sample)?;
        let tail = file_len.saturating_sub(16 * 1024);
        read_sample_slice(file, tail, 16 * 1024, &mut sample)?;
    }
    Ok(shannon_entropy_bits(&sample))
}

/// Return true only if `file` is NOT blacklisted, is at least `COMPRESS_MIN_BYTES`,
/// and has sampled Shannon entropy `<= SHANNON_ENTROPY_MAX_BITS`.
pub fn should_attempt_compression_for_file(
    relative_path: Option<&str>,
    file: &File,
    file_len: u64,
) -> Result<bool> {
    if relative_path.is_some_and(is_high_entropy_extension) {
        return Ok(false);
    }
    if file_len < COMPRESS_MIN_BYTES {
        return Ok(false);
    }
    Ok(sample_file_entropy(file, file_len)? <= SHANNON_ENTROPY_MAX_BITS)
}

/// In-memory counterpart to [`should_attempt_compression_for_file`].
pub fn should_attempt_compression_for_bytes(relative_path: Option<&str>, data: &[u8]) -> bool {
    if relative_path.is_some_and(is_high_entropy_extension) {
        return false;
    }
    if (data.len() as u64) < COMPRESS_MIN_BYTES {
        return false;
    }
    if data.len() <= 64 * 1024 {
        return shannon_entropy_bits(data) <= SHANNON_ENTROPY_MAX_BITS;
    }
    let mut sample = Vec::with_capacity(64 * 1024);
    sample.extend_from_slice(&data[..32 * 1024]);
    let mid = (data.len() / 2).saturating_sub(8 * 1024);
    sample.extend_from_slice(&data[mid..mid + 16 * 1024]);
    let tail = data.len() - 16 * 1024;
    sample.extend_from_slice(&data[tail..]);
    shannon_entropy_bits(&sample) <= SHANNON_ENTROPY_MAX_BITS
}

/// Compress `input` into a `CSCOMP\0\x01`-framed stream stored inside a private
/// spool file (zero extra copies). Returns `(spool, stored_len, original_len)`.
pub(crate) fn compress_to_cscomp_stage<R: Read>(
    codec: CompressModeV2,
    level: u32,
    input: R,
    work_dir: &Path,
) -> Result<(PrivateStage, u64, u64)> {
    ensure!(codec != CompressModeV2::Off, "compress_to_cscomp_stage requires gzip or zstd");
    let spool = PrivateStage::new_in(work_dir).context("create compression spill file")?;
    {
        let mut w = spool.writer()?;
        w.write_all(&[0u8; CS_COMP_HEADER_SIZE])
            .context("reserve CSCOMP header bytes")?;
        w.flush()?;
    }
    let plain_len = match codec {
        CompressModeV2::Gzip => {
            let (sz, _) = gzip_compress(input, spool.writer_at(CS_COMP_HEADER_SIZE as u64)?, level)?;
            sz
        }
        CompressModeV2::Zstd => {
            zstd_compress(input, spool.writer_at(CS_COMP_HEADER_SIZE as u64)?, level)?
        }
        CompressModeV2::Off => unreachable!(),
    };
    let header = CsCompHeader {
        codec,
        original_len: plain_len,
    }
    .encode();
    {
        let mut hw = spool.writer()?;
        hw.write_all(&header).context("write CSCOMP header")?;
        hw.flush()?;
    }
    let stored_len = spool.file().metadata()?.len();
    Ok((spool, stored_len, plain_len))
}

/// Decompress a `CSCOMP\0\x01` stream starting AFTER the 24-byte header,
/// verifying the decoded length matches `header.original_len`.
pub(crate) fn decompress_cscomp_body<R: Read, W: Write>(
    header: CsCompHeader,
    body: R,
    output: W,
) -> Result<u64> {
    let written = match header.codec {
        CompressModeV2::Gzip => gzip_decompress(body, output).context("decompress CSCOMP gzip stream")?,
        CompressModeV2::Zstd => zstd_decompress(body, output).context("decompress CSCOMP zstd stream")?,
        CompressModeV2::Off => bail!("invalid CSCOMP codec Off"),
    };
    ensure!(
        written == header.original_len,
        "CSCOMP decoded length mismatch: expected {}, got {written}",
        header.original_len
    );
    Ok(written)
}

/// Read up to `buf.len()` bytes from the start of a stream (handles short reads).
fn peek_header<R: Read>(mut reader: R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(filled)
}

/// Fully self-describing standalone file decoder used across all storage drivers.
///
/// Order of detection:
/// 1. `RCLONE\0\0` (32+ bytes): decrypt using `crypt` (fails closed if missing/wrong key),
///    then inspect inner bytes for `CSCOMP\0\x01` (unconditional decompress!) or
///    `expected_legacy` gzip/zstd (backward compatibility).
/// 2. `CSCOMP\0\x01` (24+ bytes): **unconditionally** decompress WITHOUT needing any
///    key or local compression rule.
/// 3. Legacy unframed gzip (`1F 8B`) / zstd (`28 B5 2F FD`): ONLY when `expected_legacy`
///    explicitly indicates that codec (so genuine user `.gz`/`.zst` files are never corrupted!).
/// 4. Plaintext: copies raw `src` to `dst` and returns `"plain"`.
pub fn decode_self_describing_file(
    src: &Path,
    dst: &Path,
    crypt: Option<&RcloneCrypt>,
    expected_legacy: Option<TransformEffectiveV2>,
) -> Result<(u64, &'static str)> {
    let mut head = [0u8; CRYPT_HEADER_SIZE];
    let head_len = {
        let input = File::open(src)
            .with_context(|| format!("open self-describing input {}", src.display()))?;
        peek_header(payload::input(&input)?, &mut head)?
    };
    let copy_raw = || -> Result<u64> {
        let input = File::open(src)
            .with_context(|| format!("open raw input {}", src.display()))?;
        let output = File::create(dst)
            .with_context(|| format!("create raw output {}", dst.display()))?;
        let written = std::io::copy(
            &mut payload::input(&input)?,
            &mut payload::Writer::new(&output, 0)?,
        )
        .with_context(|| format!("copy raw {} -> {}", src.display(), dst.display()))?;
        output.sync_all().context("sync raw output")?;
        Ok(written)
    };

    match probe_self_describing_header(&head[..head_len]) {
        SelfDescribingKind::RcloneCrypt => {
            let crypt = crypt.context("encrypted object detected but no crypt key is configured")?;
            let work = dst.parent().unwrap_or_else(|| Path::new("."));
            let spill = PrivateStage::new_in(work).context("create auto-decrypt spill")?;
            let input = File::open(src)?;
            crypt
                .decrypt(payload::input(&input)?, spill.writer()?)
                .context("decrypt stored content")?;
            let mut inner_head = [0u8; CS_COMP_HEADER_SIZE];
            let inner_len = peek_header(spill.reader()?, &mut inner_head)?;
            if let Some(hdr) = CsCompHeader::parse(&inner_head[..inner_len]) {
                let output = File::create(dst)?;
                let written = decompress_cscomp_body(
                    hdr,
                    spill.reader_at(CS_COMP_HEADER_SIZE as u64)?,
                    payload::Writer::new(&output, 0)?,
                )?;
                output.sync_all()?;
                return Ok((
                    written,
                    match hdr.codec {
                        CompressModeV2::Gzip => "gzip+crypt",
                        CompressModeV2::Zstd => "zstd+crypt",
                        CompressModeV2::Off => "crypt",
                    },
                ));
            }
            if let Some(legacy) = expected_legacy {
                if legacy.compress == CompressModeV2::Gzip
                    && inner_len >= 2
                    && inner_head[..2] == [0x1f, 0x8b]
                {
                    let output = File::create(dst)?;
                    let written =
                        gzip_decompress(spill.reader()?, payload::Writer::new(&output, 0)?)?;
                    output.sync_all()?;
                    return Ok((written, "gzip+crypt"));
                }
                if legacy.compress == CompressModeV2::Zstd
                    && inner_len >= 4
                    && inner_head[..4] == [0x28, 0xb5, 0x2f, 0xfd]
                {
                    let output = File::create(dst)?;
                    let written =
                        zstd_decompress(spill.reader()?, payload::Writer::new(&output, 0)?)?;
                    output.sync_all()?;
                    return Ok((written, "zstd+crypt"));
                }
            }
            let output = File::create(dst)?;
            let written =
                std::io::copy(&mut spill.reader()?, &mut payload::Writer::new(&output, 0)?)?;
            output.sync_all()?;
            Ok((written, "crypt"))
        }
        SelfDescribingKind::CsComp(hdr) => {
            let input = File::open(src)?;
            let output = File::create(dst)?;
            let written = decompress_cscomp_body(
                hdr,
                payload::Reader::new(&input, CS_COMP_HEADER_SIZE as u64)?,
                payload::Writer::new(&output, 0)?,
            )?;
            output.sync_all()?;
            Ok((written, hdr.codec_tag()))
        }
        SelfDescribingKind::Plain => {
            if let Some(legacy) = expected_legacy {
                if legacy.compress == CompressModeV2::Gzip
                    && head_len >= 2
                    && head[..2] == [0x1f, 0x8b]
                {
                    let input = File::open(src)?;
                    let output = File::create(dst)?;
                    let written =
                        gzip_decompress(payload::input(&input)?, payload::Writer::new(&output, 0)?)?;
                    output.sync_all()?;
                    return Ok((written, "gzip"));
                }
                if legacy.compress == CompressModeV2::Zstd
                    && head_len >= 4
                    && head[..4] == [0x28, 0xb5, 0x2f, 0xfd]
                {
                    let input = File::open(src)?;
                    let output = File::create(dst)?;
                    let written =
                        zstd_decompress(payload::input(&input)?, payload::Writer::new(&output, 0)?)?;
                    output.sync_all()?;
                    return Ok((written, "zstd"));
                }
            }
            Ok((copy_raw()?, "plain"))
        }
    }
}

/// Probe up to the first 32 bytes of `path` using the shared IOCP file reader.
pub fn probe_file_self_describing_header(path: &Path) -> SelfDescribingKind {
    let Ok(file) = File::open(path) else {
        return SelfDescribingKind::Plain;
    };
    let Ok(reader) = payload::input(&file) else {
        return SelfDescribingKind::Plain;
    };
    let mut head = [0u8; CRYPT_HEADER_SIZE];
    match peek_header(reader, &mut head) {
        Ok(n) => probe_self_describing_header(&head[..n]),
        Err(_) => SelfDescribingKind::Plain,
    }
}

#[cfg(test)]
mod transform_entropy_tests {
    use super::*;

    #[test]
    fn high_entropy_extension_list_is_strictly_sorted_and_unique() {
        for pair in HIGH_ENTROPY_EXTENSIONS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "HIGH_ENTROPY_EXTENSIONS must be strictly sorted & unique: {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }
        assert!(HIGH_ENTROPY_EXTENSIONS.len() >= 170);
        for hit in [
            "photo.JPG",
            "dir/video.mp4",
            "a\\b\\archive.7z",
            "deck.PPTX",
            "file.zip.clsy",
            ".jpg",
            ".ZST",
            "model.safetensors",
            "data.parquet",
            "font.woff2",
        ] {
            assert!(is_high_entropy_extension(hit), "expected high-entropy: {hit}");
        }
        for miss in [
            "notes.txt",
            "config.json",
            "app.log",
            "source.rs",
            "report.csv",
            "noext",
            "dir/folder",
            "notes.txt.clsy",
            ".gitignore",
            "archive.tar",
            "raw.bmp",
            "audio.wav",
            "db.sqlite",
        ] {
            assert!(!is_high_entropy_extension(miss), "expected compressible: {miss}");
        }
    }

    #[test]
    fn cscomp_header_roundtrip_and_crc_validation() {
        for codec in [CompressModeV2::Gzip, CompressModeV2::Zstd] {
            let hdr = CsCompHeader {
                codec,
                original_len: 123_456_789,
            };
            let raw = hdr.encode();
            assert_eq!(&raw[..8], CS_COMP_MAGIC);
            assert_eq!(CsCompHeader::parse(&raw), Some(hdr));
            assert_eq!(probe_self_describing_header(&raw), SelfDescribingKind::CsComp(hdr));

            // Flipping any byte breaks CRC/magic validation.
            let mut bad = raw;
            bad[12] ^= 1;
            assert_eq!(CsCompHeader::parse(&bad), None);
            assert_eq!(probe_self_describing_header(&bad), SelfDescribingKind::Plain);
        }
        assert_eq!(CsCompHeader::parse(&[0u8; 23]), None);
    }

    #[test]
    fn entropy_gate_skips_random_data_and_accepts_text() {
        let text = b"CloudSync repeatable text log entry 2027-01-01\n".repeat(200);
        assert!(should_attempt_compression_for_bytes(Some("app.log"), &text));
        assert!(!should_attempt_compression_for_bytes(Some("app.zip"), &text));
        assert!(!should_attempt_compression_for_bytes(Some("tiny.txt"), b"hello"));

        let random: Vec<u8> = (0..3000u32)
            .flat_map(|i| *blake3::hash(&i.to_le_bytes()).as_bytes())
            .collect();
        assert!(shannon_entropy_bits(&random) > SHANNON_ENTROPY_MAX_BITS);
        assert!(!should_attempt_compression_for_bytes(Some("blob.bin"), &random));
    }

    #[test]
    fn self_describing_decode_works_zero_config_and_preserves_legacy_and_real_gz() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plain = b"zero-config cross-device self-describing content ".repeat(500);
        let src = dir.path().join("note.txt");
        std::fs::write(&src, &plain)?;

        let crypt = RcloneCrypt::new("cross-device-pw", Some("salt"))?;

        for compress in [CompressModeV2::Gzip, CompressModeV2::Zstd] {
            // Plain -> CSCOMP (unencrypted): decodes with NO crypt key and NO legacy rule!
            let tx = TransformV2::new(TransformConfigV2 {
                encrypt: false,
                compress,
                crypt_password: String::new(),
                crypt_password2: None,
                gzip_level: if compress == CompressModeV2::Zstd { 3 } else { 6 },
            })?;
            let wire = dir.path().join(format!("wire-{compress:?}"));
            let out = dir.path().join(format!("out-{compress:?}"));
            tx.encode_file(&src, &wire)?;
            let (sz, tag) = decode_self_describing_file(&wire, &out, None, None)?;
            assert_eq!(sz as usize, plain.len());
            assert_eq!(tag, match compress { CompressModeV2::Gzip => "gzip", CompressModeV2::Zstd => "zstd", CompressModeV2::Off => unreachable!() });
            assert_eq!(std::fs::read(&out)?, plain);

            // CSCOMP + RCLONE crypt: decodes with ONLY crypt key and NO compression rule!
            let txe = TransformV2::new(TransformConfigV2 {
                encrypt: true,
                compress,
                crypt_password: "cross-device-pw".into(),
                crypt_password2: Some("salt".into()),
                gzip_level: if compress == CompressModeV2::Zstd { 3 } else { 6 },
            })?;
            let ewire = dir.path().join(format!("ewire-{compress:?}"));
            let eout = dir.path().join(format!("eout-{compress:?}"));
            txe.encode_file(&src, &ewire)?;
            assert!(decode_self_describing_file(&ewire, &eout, None, None).is_err());
            let (esz, etag) = decode_self_describing_file(&ewire, &eout, Some(&crypt), None)?;
            assert_eq!(esz as usize, plain.len());
            assert_eq!(etag, match compress { CompressModeV2::Gzip => "gzip+crypt", CompressModeV2::Zstd => "zstd+crypt", CompressModeV2::Off => unreachable!() });
            assert_eq!(std::fs::read(&eout)?, plain);
        }

        // Genuine raw user .gz file with NO expected_legacy must stay untouched ("plain")!
        let mut raw_gz = Vec::new();
        gzip_compress(&plain[..], &mut raw_gz, 6)?;
        let gz_src = dir.path().join("user.tar.gz");
        let gz_out = dir.path().join("user.out");
        std::fs::write(&gz_src, &raw_gz)?;
        let (_, tag) = decode_self_describing_file(&gz_src, &gz_out, None, None)?;
        assert_eq!(tag, "plain");
        assert_eq!(std::fs::read(&gz_out)?, raw_gz);

        // With legacy policy explicitly configured, the raw .gz DOES decode!
        let (_, legacy_tag) = decode_self_describing_file(
            &gz_src,
            &gz_out,
            None,
            Some(TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Gzip }),
        )?;
        assert_eq!(legacy_tag, "gzip");
        assert_eq!(std::fs::read(&gz_out)?, plain);
        Ok(())
    }

    #[test]
    fn adaptive_encode_skips_high_entropy_and_keeps_encryption() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let random: Vec<u8> = (0..3000u32)
            .flat_map(|i| *blake3::hash(&i.to_le_bytes()).as_bytes())
            .collect();
        let rand_src = dir.path().join("random.bin");
        std::fs::write(&rand_src, &random)?;

        // Compress-only skips incompressible file -> Ok(None).
        let comp = TransformV2::new(TransformConfigV2 {
            encrypt: false,
            compress: CompressModeV2::Zstd,
            ..Default::default()
        })?;
        assert!(comp.encode_to_temp_adaptive(Some("random.bin"), &rand_src, dir.path())?.is_none());

        // Compress + Encrypt skips compression, keeps encryption -> "crypt".
        let both = TransformV2::new(TransformConfigV2 {
            encrypt: true,
            compress: CompressModeV2::Zstd,
            crypt_password: "adaptive-pw".into(),
            ..Default::default()
        })?;
        let (stage, sz, tag) = both
            .encode_to_temp_adaptive(Some("random.bin"), &rand_src, dir.path())?
            .expect("encrypted output required");
        assert_eq!(tag, "crypt");
        assert_eq!(sz, RcloneCrypt::encrypted_size(random.len() as u64));
        let wire = dir.path().join("rand.enc");
        stage.persist(&wire)?;
        let out = dir.path().join("rand.dec");
        let crypt = RcloneCrypt::new("adaptive-pw", None)?;
        let (dsz, dtag) = decode_self_describing_file(&wire, &out, Some(&crypt), None)?;
        assert_eq!(dtag, "crypt");
        assert_eq!(dsz as usize, random.len());
        assert_eq!(std::fs::read(&out)?, random);

        // Blacklisted extension (even with highly compressible content!) skips compression.
        let text = b"AAAAAAAAAAAAAAAAAAAA".repeat(200);
        let jpg_src = dir.path().join("fake.jpg");
        std::fs::write(&jpg_src, &text)?;
        assert!(comp.encode_to_temp_adaptive(Some("folder/fake.jpg"), &jpg_src, dir.path())?.is_none());
        let (_, _, tag_jpg) = both
            .encode_to_temp_adaptive(Some("folder/fake.jpg"), &jpg_src, dir.path())?
            .unwrap();
        assert_eq!(tag_jpg, "crypt");
        Ok(())
    }
}
