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

fn read_sample_slice<R:Read>(mut reader:R,len:usize,out:&mut Vec<u8>)->Result<()> {
    let start=out.len();out.resize(start+len,0);
    let got=read_full(&mut reader,&mut out[start..])?;
    out.truncate(start+got);Ok(())
}
/// Same bounded sampling geometry for an actual already-held positional
/// source. Offset openers must supply independent readers, never seek a
/// shared mutable cursor or reopen an exclusively-held native name.
pub(crate) fn sample_positional_entropy<R:Read>(file_len:u64,mut open:impl FnMut(u64)->Result<R>)->Result<f64>{
    if file_len==0{return Ok(0.0)}
    let mut sample=Vec::with_capacity((file_len as usize).min(64*1024));
    if file_len<=64*1024{
        read_sample_slice(open(0)?,file_len as usize,&mut sample)?;
    }else{
        read_sample_slice(open(0)?,32*1024,&mut sample)?;
        read_sample_slice(open((file_len/2).saturating_sub(8*1024))?,16*1024,&mut sample)?;
        read_sample_slice(open(file_len.saturating_sub(16*1024))?,16*1024,&mut sample)?;
    }
    Ok(shannon_entropy_bits(&sample))
}
/// Sample up to 64 KiB of an ordinary native file using the existing
/// platform-selected positional reader. No extra file open or allocation.
pub fn sample_file_entropy(file:&File,file_len:u64)->Result<f64>{
    sample_positional_entropy(file_len,|offset|Ok(payload::Reader::new(file,offset)?))
}
pub(crate) fn should_attempt_compression_for_positional<R:Read>(relative_path:Option<&str>,file_len:u64,open:impl FnMut(u64)->Result<R>)->Result<bool>{
    if relative_path.is_some_and(is_high_entropy_extension)||file_len<COMPRESS_MIN_BYTES{return Ok(false)}
    Ok(sample_positional_entropy(file_len,open)?<=SHANNON_ENTROPY_MAX_BITS)
}

/// Return true only if `file` is NOT blacklisted, is at least `COMPRESS_MIN_BYTES`,
/// and has sampled Shannon entropy `<= SHANNON_ENTROPY_MAX_BITS`.
pub fn should_attempt_compression_for_file(relative_path:Option<&str>,file:&File,file_len:u64)->Result<bool>{
    should_attempt_compression_for_positional(relative_path,file_len,|offset|Ok(payload::Reader::new(file,offset)?))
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

fn detected_auto_compression(
    head: &[u8],
    expected_legacy: Option<TransformEffectiveV2>,
) -> Result<CompressModeV2> {
    if let Some(hdr) = CsCompHeader::parse(head) {
        return Ok(hdr.codec);
    }
    // A malformed reserved envelope is evidence of damage, not raw content.
    // This tightened check belongs to the new verified-stream API; the
    // existing standalone File API retains its historical behavior below.
    ensure!(!head.starts_with(CS_COMP_MAGIC), "malformed CSCOMP envelope");
    Ok(match expected_legacy.map(|v| v.compress) {
        Some(CompressModeV2::Gzip) if head.starts_with(&[0x1f, 0x8b]) => CompressModeV2::Gzip,
        Some(CompressModeV2::Zstd) if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) => CompressModeV2::Zstd,
        _ => CompressModeV2::Off,
    })
}

/// Shared self-describing verified-stream decoder for a caller-owned private
/// sink (final unpublished file, bounded range sink, or digest/count sink).
/// No stored or decrypted intermediate file is created. Unlike a public
/// destination-path operation, a private sink may contain partial output on
/// failure: callers must not expose it until this function and their source
/// identity/digest/final publication gates have all succeeded.
///
/// The exact stored byte extent is mandatory. CSCOMP is detected regardless
/// of configuration; genuine raw gzip/zstd content remains raw unless the
/// caller explicitly supplied the matching legacy codec. A reserved malformed
/// header, missing/wrong crypt key, truncated/trailing data, or budget violation
/// fails closed. A configured legacy codec is a detection hint, not evidence
/// that a raw file was required to be encrypted; a caller with recorded
/// encrypted-object authority must additionally require the returned codec.
pub fn decode_self_describing_reader_bounded<R: Read, W: Write>(
    input: R,
    stored_len: u64,
    output: W,
    crypt: Option<&RcloneCrypt>,
    expected_legacy: Option<TransformEffectiveV2>,
    budget: BoundedDecodeBudget,
) -> Result<(u64, &'static str)> {
    budget.validate(stored_len)?;
    let output_cap = budget.max_decoded_bytes.min(budget.max_peak_bytes - stored_len);
    let mut stored = ExactStoredReader { input, remaining: stored_len, ended: false };
    let mut outer_head = [0u8; CRYPT_HEADER_SIZE];
    let outer_len = peek_header(&mut stored, &mut outer_head)?;
    let is_crypt = outer_head[..outer_len].starts_with(CRYPT_MAGIC);
    let (written, mode) = if is_crypt {
        let crypt = crypt.context("encrypted object detected but no crypt key is configured")?;
        // Reuse the authenticated bounded 64KiB frame decoder. The exact
        // inner wire length is derived from ciphertext framing; no speculative
        // gzip/crypt file and no reading or writing a physical temporary file.
        let inner_size = RcloneCrypt::plaintext_size(stored_len)?;
        let replay = std::io::Cursor::new(&outer_head[..outer_len]).chain(&mut stored);
        let mut decrypted = CryptDecodeReader::new(replay, crypt, inner_size)?;
        let mut inner_head = [0u8; CS_COMP_HEADER_SIZE];
        let inner_len = peek_header(&mut decrypted, &mut inner_head)?;
        let mode = detected_auto_compression(&inner_head[..inner_len], expected_legacy)?;
        if mode != CompressModeV2::Off {
            // This is a decoded compressed byte-count budget, not allocated
            // temporary storage. The stream retains only a bounded frame.
            ensure!(inner_size <= budget.max_intermediate_bytes, "decrypted compressed stream exceeds budget");
        } else {
            ensure!(inner_size <= output_cap, "decrypted logical stream exceeds budget");
        }
        let replay = std::io::Cursor::new(&inner_head[..inner_len]).chain(&mut decrypted);
        let n = decode_compression_bounded(mode, replay, output, output_cap, budget.max_zstd_window_log)?;
        let mut extra = [0u8; 1];
        ensure!(decrypted.read(&mut extra)? == 0 && decrypted.remaining_budget == 0,
            "decrypted transform extent or EOF differs");
        drop(decrypted);
        (n, mode)
    } else {
        let mode = detected_auto_compression(&outer_head[..outer_len], expected_legacy)?;
        let replay = std::io::Cursor::new(&outer_head[..outer_len]).chain(&mut stored);
        let n = decode_compression_bounded(mode, replay, output, output_cap, budget.max_zstd_window_log)?;
        (n, mode)
    };
    stored.finish()?;
    let tag = match (is_crypt, mode) {
        (false, CompressModeV2::Off) => "plain",
        (false, CompressModeV2::Gzip) => "gzip",
        (false, CompressModeV2::Zstd) => "zstd",
        (true, CompressModeV2::Off) => "crypt",
        (true, CompressModeV2::Gzip) => "gzip+crypt",
        (true, CompressModeV2::Zstd) => "zstd+crypt",
    };
    Ok((written, tag))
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
    let (source,mut input)=open_explicit_path_source(src,dst)?;
    let output=File::create(dst).with_context(||format!("create explicit decoded output {}",dst.display()))?;
    let writer=payload::Writer::new(&output,0)?;
    let result=decode_self_describing_from(&mut input,source.len(),writer,crypt,expected_legacy,u64::MAX)?;
    input.finish(&source)?;output.sync_all()?;
    Ok(result)
}

/// A stream is decoded before its stored bytes are verified, so a damaged or
/// hostile one must not fill the disk. CSCOMP states the decoded length. Old raw
/// gzip cannot exceed this ratio; old raw zstd can, so the floor leaves room for
/// real files that are almost empty.
fn headerless_decoded_limit(stored_len: u64) -> u64 {
    const DEFLATE_RATIO: u64 = 1032;
    const FLOOR: u64 = 16 << 30;
    stored_len.saturating_mul(DEFLATE_RATIO).max(FLOOR)
}

/// The same decoding for stored bytes that arrive as a stream, for example from
/// the network. `output` is private: publish it only after this function and the
/// caller's own check of the stored bytes succeeded. Input beyond or short of
/// `stored_len` is an error.
pub fn decode_self_describing_reader<R: Read, W: Write>(
    input: R,
    stored_len: u64,
    output: W,
    crypt: Option<&RcloneCrypt>,
    expected_legacy: Option<TransformEffectiveV2>,
) -> Result<(u64, &'static str)> {
    let mut stored = ExactStoredReader { input, remaining: stored_len, ended: false };
    let limit = headerless_decoded_limit(stored_len);
    let result = decode_self_describing_from(&mut stored, stored_len, output, crypt, expected_legacy, limit)?;
    stored.finish()?;
    Ok(result)
}

fn decode_self_describing_from<R: Read, W: Write>(
    mut input: &mut R,
    stored_len: u64,
    writer: W,
    crypt: Option<&RcloneCrypt>,
    expected_legacy: Option<TransformEffectiveV2>,
    headerless_limit: u64,
) -> Result<(u64, &'static str)> {
    // The historical explicit-file API treats malformed reserved CSCOMP bytes as
    // raw unless a valid header or matching legacy compression signature is
    // present. Preserve that detection contract; actual compression/crypt
    // streams must still authenticate and finish exactly.
    let detect=|head:&[u8]|->CompressModeV2{
        if let Some(hdr)=CsCompHeader::parse(head){return hdr.codec;}
        match expected_legacy.map(|v|v.compress){
            Some(CompressModeV2::Gzip) if head.starts_with(&[0x1f,0x8b])=>CompressModeV2::Gzip,
            Some(CompressModeV2::Zstd) if head.starts_with(&[0x28,0xb5,0x2f,0xfd])=>CompressModeV2::Zstd,
            _=>CompressModeV2::Off,
        }
    };
    let limit=|head:&[u8],mode|if mode==CompressModeV2::Off||CsCompHeader::parse(head).is_some(){u64::MAX}else{headerless_limit};
    let mut head=[0u8;CRYPT_HEADER_SIZE];let n=peek_header(&mut input,&mut head)?;
    let is_crypt=head[..n].starts_with(CRYPT_MAGIC);
    let replay=std::io::Cursor::new(&head[..n]).chain(&mut input);
    let (written,mode)=if is_crypt{
        let key=crypt.context("encrypted object detected but no crypt key is configured")?;
        let mut decrypted=CryptDecodeReader::new(replay,key,stored_len)?;
        let mut inner=[0u8;CS_COMP_HEADER_SIZE];let n=peek_header(&mut decrypted,&mut inner)?;
        let mode=detect(&inner[..n]);let limit=limit(&inner[..n],mode);
        let written=decode_compression_bounded(mode,std::io::Cursor::new(&inner[..n]).chain(&mut decrypted),writer,limit,27)?;
        let mut probe=[0u8;1];ensure!(decrypted.read(&mut probe)?==0&&decrypted.done&&!decrypted.failed,"unconsumed decrypted content");
        (written,mode)
    }else{
        let mode=detect(&head[..n]);let limit=limit(&head[..n],mode);
        (decode_compression_bounded(mode,replay,writer,limit,27)?,mode)
    };
    Ok((written,match (is_crypt,mode){
        (false,CompressModeV2::Off)=>"plain",(false,CompressModeV2::Gzip)=>"gzip",(false,CompressModeV2::Zstd)=>"zstd",
        (true,CompressModeV2::Off)=>"crypt",(true,CompressModeV2::Gzip)=>"gzip+crypt",(true,CompressModeV2::Zstd)=>"zstd+crypt",
    }))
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

    fn streaming_auto_budget(stored: usize) -> BoundedDecodeBudget {
        BoundedDecodeBudget {
            max_cipher_bytes: stored as u64 + 8,
            max_decoded_bytes: 2 << 20,
            max_intermediate_bytes: 2 << 20,
            max_peak_bytes: stored as u64 + (2 << 20),
            max_zstd_window_log: 27,
        }
    }

    /// A few kilobytes that expand to 64 MiB must end at the allowed length.
    #[test]
    fn a_hostile_stream_stops_at_the_allowed_length() -> Result<()> {
        const BOMB: u64 = 64 << 20;
        const STATED: u64 = 1000;
        struct Count(u64);
        impl Write for Count {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0 += bytes.len() as u64;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let key = RcloneCrypt::new("synthetic-bomb-key", None)?;
        for codec in [CompressModeV2::Gzip, CompressModeV2::Zstd] {
            let zeros = || std::io::repeat(0).take(BOMB);
            let mut raw = Vec::new();
            match codec {
                CompressModeV2::Gzip => { gzip_compress(zeros(), &mut raw, 9)?; }
                _ => { zstd_compress(zeros(), &mut raw, 3)?; }
            }
            assert!(raw.len() < 100_000, "{codec:?}");
            let mut framed = CsCompHeader { codec, original_len: STATED }.encode().to_vec();
            framed.extend_from_slice(&raw);
            let mut encrypted = Vec::new();
            key.encrypt(&framed[..], &mut encrypted)?;
            for stored in [&framed, &encrypted] {
                let mut out = Count(0);
                assert!(decode_self_describing_reader(&stored[..], stored.len() as u64, &mut out, Some(&key), None).is_err());
                assert!(out.0 <= STATED, "{codec:?} wrote {}", out.0);
            }
            // Without a header the caller's limit counts.
            let legacy = Some(TransformEffectiveV2 { encrypt: false, compress: codec });
            let mut out = Count(0);
            assert!(decode_self_describing_from(&mut &raw[..], raw.len() as u64, &mut out, None, legacy, STATED).is_err());
            assert!(out.0 <= STATED, "{codec:?} wrote {}", out.0);
            // The same old file is accepted while it stays below the limit.
            let mut out = Count(0);
            decode_self_describing_reader(&raw[..], raw.len() as u64, &mut out, None, legacy)?;
            assert_eq!(out.0, BOMB);
        }
        Ok(())
    }

    #[test]
    fn verified_auto_reader_keeps_raw_gzip_and_decodes_explicit_legacy() -> Result<()> {
        let plain = b"real legacy gzip bytes".repeat(300);
        let mut gzip = Vec::new();
        gzip_compress(plain.as_slice(), &mut gzip, 6)?;
        let mut out = Vec::new();
        let budget = streaming_auto_budget(gzip.len());
        assert_eq!(decode_self_describing_reader_bounded(gzip.as_slice(), gzip.len() as u64,
            &mut out, None, None, budget)?, (gzip.len() as u64, "plain"));
        assert_eq!(out, gzip);
        out.clear();
        let expected = TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Gzip };
        assert_eq!(decode_self_describing_reader_bounded(gzip.as_slice(), gzip.len() as u64,
            &mut out, None, Some(expected), budget)?, (plain.len() as u64, "gzip"));
        assert_eq!(out, plain);
        Ok(())
    }

    #[test]
    fn verified_auto_reader_streams_cscomp_and_crypt_without_intermediate() -> Result<()> {
        let mut plain = Vec::with_capacity(300_000);
        // Incompressible fixture crosses several authenticated 64KiB frames
        // even inside a gzip/zstd stream, exercising nested reader boundaries.
        let mut random=0x3b3b_72f0_54ad_a1b9u64;
        for _ in 0..300_000 {random^=random<<13;random^=random>>7;random^=random<<17;plain.push(random as u8);}
        let crypt = RcloneCrypt::new("synthetic-auto-stream-key", None)?;
        for (mode, plain_tag, crypt_tag) in [
            (CompressModeV2::Gzip, "gzip", "gzip+crypt"),
            (CompressModeV2::Zstd, "zstd", "zstd+crypt"),
        ] {
            let mut body = CsCompHeader { codec: mode, original_len: plain.len() as u64 }.encode().to_vec();
            match mode {
                CompressModeV2::Gzip => { gzip_compress(plain.as_slice(), &mut body, 6)?; }
                CompressModeV2::Zstd => { zstd_compress(plain.as_slice(), &mut body, 3)?; }
                CompressModeV2::Off => unreachable!(),
            }
            let mut out = Vec::new();
            assert_eq!(decode_self_describing_reader_bounded(body.as_slice(), body.len() as u64,
                &mut out, None, None, streaming_auto_budget(body.len()))?, (plain.len() as u64, plain_tag));
            assert_eq!(out, plain);
            let mut encrypted = Vec::new();
            crypt.encrypt(body.as_slice(), &mut encrypted)?;
            assert!(encrypted.len()>3*CRYPT_BLOCK_SIZE);
            out.clear();
            let budget = streaming_auto_budget(encrypted.len());
            assert_eq!(decode_self_describing_reader_bounded(encrypted.as_slice(), encrypted.len() as u64,
                &mut out, Some(&crypt), None, budget)?, (plain.len() as u64, crypt_tag));
            assert_eq!(out, plain);
            let mut low = budget;
            low.max_intermediate_bytes = (body.len() - 1) as u64;
            assert!(decode_self_describing_reader_bounded(encrypted.as_slice(), encrypted.len() as u64,
                &mut Vec::new(), Some(&crypt), None, low).is_err());
        }
        let mut encrypted = Vec::new();
        crypt.encrypt(plain.as_slice(), &mut encrypted)?;
        let mut out = Vec::new();
        let mut budget = streaming_auto_budget(encrypted.len());
        budget.max_intermediate_bytes = 0; // crypt-only has no intermediate
        assert_eq!(decode_self_describing_reader_bounded(encrypted.as_slice(), encrypted.len() as u64,
            &mut out, Some(&crypt), None, budget)?, (plain.len() as u64, "crypt"));
        assert_eq!(out, plain);
        assert!(decode_self_describing_reader_bounded(encrypted.as_slice(), encrypted.len() as u64,
            &mut Vec::new(), None, None, budget).is_err());
        *encrypted.last_mut().unwrap() ^= 1;
        assert!(decode_self_describing_reader_bounded(encrypted.as_slice(), encrypted.len() as u64,
            &mut Vec::new(), Some(&crypt), None, budget).is_err());
        Ok(())
    }

    #[test]
    fn verified_auto_reader_rejects_truncated_trailing_and_malformed_envelopes() -> Result<()> {
        let raw = b"synthetic raw bytes";
        let budget = streaming_auto_budget(raw.len());
        assert!(decode_self_describing_reader_bounded(raw.as_slice(), raw.len() as u64 - 1,
            &mut Vec::new(), None, None, budget).is_err());
        assert!(decode_self_describing_reader_bounded(raw.as_slice(), raw.len() as u64 + 1,
            &mut Vec::new(), None, None, budget).is_err());
        let mut malformed = CS_COMP_MAGIC.to_vec(); malformed.extend_from_slice(&[0; 3]);
        assert!(decode_self_describing_reader_bounded(malformed.as_slice(), malformed.len() as u64,
            &mut Vec::new(), None, None, streaming_auto_budget(malformed.len())).is_err());
        let mut gzip = CsCompHeader { codec: CompressModeV2::Gzip, original_len: raw.len() as u64 }.encode().to_vec();
        gzip_compress(raw.as_slice(), &mut gzip, 6)?;
        gzip.extend_from_slice(b"trailing");
        assert!(decode_self_describing_reader_bounded(gzip.as_slice(), gzip.len() as u64,
            &mut Vec::new(), None, None, streaming_auto_budget(gzip.len())).is_err());
        Ok(())
    }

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
