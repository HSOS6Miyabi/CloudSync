//! Native Microsoft Graph `file.hashes` (`quickXorHash`, `sha256Hash`, `sha1Hash`).
//! Graph v1 documents quickXorHash for home and work/school, SHA1 if
//! available, and explicitly marks sha256Hash unsupported. Legacy parsed
//! field evidence is still retained for exact-revision conflict checks.
use anyhow::{ensure, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use protocol_digest::Digest as _;
use std::io::{self, Read, Write};

mod periodic;

/// Native content hashes reported by Microsoft Graph on `driveItem.file.hashes`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct FileHashes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) quick_xor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) sha1: Option<String>,
}

fn parse_hex_hash(value: &Value, expected_len: usize, label: &str) -> Result<Option<String>> {
    let Some(raw) = value.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    ensure!(
        raw.len() == expected_len && raw.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid OneDrive {label}"
    );
    Ok(Some(raw.to_ascii_lowercase()))
}

fn parse_quick_xor(value: &Value) -> Result<Option<String>> {
    let Some(raw) = value.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|_| anyhow::anyhow!("invalid OneDrive quickXorHash encoding"))?;
    ensure!(decoded.len() == 20, "invalid OneDrive quickXorHash length");
    Ok(Some(
        base64::engine::general_purpose::STANDARD.encode(decoded),
    ))
}

impl FileHashes {
    pub(super) fn parse(item: &Value) -> Result<Self> {
        let hashes = &item["file"]["hashes"];
        if !hashes.is_object() {
            return Ok(Self::default());
        }
        Ok(Self {
            quick_xor: parse_quick_xor(&hashes["quickXorHash"])?,
            sha256: parse_hex_hash(&hashes["sha256Hash"], 64, "sha256Hash")?,
            sha1: parse_hex_hash(&hashes["sha1Hash"], 40, "sha1Hash")?,
        })
    }

    pub(super) fn any(&self) -> bool {
        self.quick_xor.is_some() || self.sha256.is_some() || self.sha1.is_some()
    }

    /// The initial preflight can supply fields absent from a delta record.
    /// Compare its actual evidence to the final observation too, without an
    /// extra GET, and never silently lose the selected supported checksum.
    pub(super) fn verify_observed_again(&self,after:&Self)->Result<()>{
        for (before,later,label) in [
            (&self.quick_xor,&after.quick_xor,"quickXorHash"),
            (&self.sha1,&after.sha1,"sha1Hash"),(&self.sha256,&after.sha256,"sha256Hash"),
        ]{
            if let (Some(a),Some(b))=(before,later){ensure!(a==b,"OneDrive {label} changed during transfer");}
        }
        if self.sha1.is_some(){ensure!(after.sha1==self.sha1,"OneDrive selected SHA1 missing after transfer");}
        else if self.quick_xor.is_some(){ensure!(after.quick_xor==self.quick_xor,"OneDrive selected QuickXor missing after transfer");}
        Ok(())
    }
    /// Merge hashes from two observations of the same item revision (e.g. a
    /// delta record and a follow-up `GET /items/{id}`), rejecting any conflict.
    pub(super) fn merge(&self, other: &Self) -> Result<Self> {
        fn combine(a: &Option<String>, b: &Option<String>, label: &str) -> Result<Option<String>> {
            match (a, b) {
                (Some(x), Some(y)) => {
                    ensure!(x == y, "OneDrive {label} changed during transfer");
                    Ok(Some(x.clone()))
                }
                (Some(x), None) | (None, Some(x)) => Ok(Some(x.clone())),
                (None, None) => Ok(None),
            }
        }
        Ok(Self {
            quick_xor: combine(&self.quick_xor, &other.quick_xor, "quickXorHash")?,
            sha256: combine(&self.sha256, &other.sha256, "sha256Hash")?,
            sha1: combine(&self.sha1, &other.sha1, "sha1Hash")?,
        })
    }
}

/// Microsoft QuickXorHash (160-bit width, 11-bit circular shift per byte,
/// little-endian 64-bit byte length XORed into the final 8 bytes).
#[derive(Clone, Debug, Default)]
pub(super) struct QuickXorHash {
    data: [u8; 20],
    length: u64,
    shift: usize,
}

impl QuickXorHash {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn update(&mut self, bytes: &[u8]) {
        // 160 shifts by 11 bits return to the same phase, even when the
        // previous read ended mid-period. XOR commutes with bit placement.
        self.length = self.length.wrapping_add(bytes.len() as u64);
        if bytes.len() >= 2 * periodic::PERIOD {
            let (head, folded, tail) = periodic::fold(bytes);
            self.scatter(head);
            self.scatter(&folded);
            self.scatter(tail);
        } else {
            self.scatter(bytes);
        }
    }

    fn scatter(&mut self, bytes: &[u8]) {
        for &b in bytes {
            let byte_idx = self.shift / 8;
            let bit_idx = self.shift % 8;
            let shifted = (b as u16) << bit_idx;
            self.data[byte_idx] ^= (shifted & 0xff) as u8;
            self.data[(byte_idx + 1) % 20] ^= (shifted >> 8) as u8;
            self.shift += 11;
            if self.shift >= 160 {
                self.shift -= 160;
            }
        }
    }

    pub(super) fn finalize(mut self) -> [u8; 20] {
        let len_bytes = self.length.to_le_bytes();
        for (slot, byte) in self.data[12..20].iter_mut().zip(len_bytes) {
            *slot ^= byte;
        }
        self.data
    }

    pub(super) fn finalize_base64(self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.finalize())
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Exact bytes sent to the server, accumulated once per logical range.
/// This also works when the source is a single-run transform stream which
/// cannot be reopened or regenerated after its final packet.
pub(super) struct SentHashes {
    pub(super) blake3: blake3::Hasher,
    quick_xor: QuickXorHash,
}
impl SentHashes {
    pub(super) fn new() -> Self {
        Self { blake3: blake3::Hasher::new(), quick_xor: QuickXorHash::new() }
    }
    pub(super) fn update(&mut self, bytes: &[u8], track_blake3: bool) {
        if track_blake3 { self.blake3.update(bytes); }
        // Graph v1 documents QuickXor as the only guaranteed native hash
        // across OneDrive home/work. Do not precompute speculative SHA.
        self.quick_xor.update(bytes);
    }
    /// True only when the selected native receipt was actually present and
    /// matched. Missing requires independent exact BLAKE3 readback; conflict
    /// is never rescued by a different algorithm.
    pub(super) fn verify(self,expected:&FileHashes)->Result<bool>{
        let Some(hash)=&expected.quick_xor else{return Ok(false)};
        ensure!(self.quick_xor.finalize_base64()==*hash,"OneDrive quickXorHash verification failed");
        Ok(true)
    }
}
/// Computes only the native Graph hashes present on an item and verifies them
/// in a single streaming pass.
pub(super) struct Verifier<'a> {
    expected: &'a FileHashes,
    quick_xor: Option<QuickXorHash>,
    sha256: Option<protocol_digest::Sha256>,
    sha1: Option<protocol_digest::Sha1>,
}

impl<'a> Verifier<'a> {
    /// Known actual metadata: use the strongest supported advertised hash.
    /// A legacy unsupported SHA256-only receipt is not a native proof.
    pub(super) fn selected(expected:&'a FileHashes)->Result<Self>{
        if expected.sha1.is_some(){
            Ok(Self{expected,quick_xor:None,sha256:None,sha1:Some(protocol_digest::Sha1::new())})
        }else if expected.quick_xor.is_some(){
            Ok(Self{expected,quick_xor:Some(QuickXorHash::new()),sha256:None,sha1:None})
        }else{
            ensure!(!expected.any(),"OneDrive receipt has no supported native content hash");
            Ok(Self{expected,quick_xor:None,sha256:None,sha1:None})
        }
    }

    #[cfg(test)]
    pub(super) fn new(expected: &'a FileHashes) -> Self {
        Self {
            expected,
            quick_xor: expected.quick_xor.as_ref().map(|_| QuickXorHash::new()),
            sha256: expected.sha256.as_ref().map(|_| protocol_digest::Sha256::new()),
            sha1: expected.sha1.as_ref().map(|_| protocol_digest::Sha1::new()),
        }
    }

    pub(super) fn update(&mut self, bytes: &[u8]) {
        if let Some(h) = &mut self.quick_xor {
            h.update(bytes);
        }
        if let Some(h) = &mut self.sha256 {
            h.update(bytes);
        }
        if let Some(h) = &mut self.sha1 {
            h.update(bytes);
        }
    }

    pub(super) fn verify(self) -> Result<()> {
        if let (Some(expected), Some(h)) = (&self.expected.quick_xor, self.quick_xor) {
            let actual = h.finalize_base64();
            ensure!(
                actual == *expected,
                "OneDrive quickXorHash verification failed"
            );
        }
        if let (Some(expected), Some(h)) = (&self.expected.sha256, self.sha256) {
            let actual = hex_lower(&h.finalize());
            ensure!(
                actual == *expected,
                "OneDrive sha256Hash verification failed"
            );
        }
        if let (Some(expected), Some(h)) = (&self.expected.sha1, self.sha1) {
            let actual = hex_lower(&h.finalize());
            ensure!(actual == *expected, "OneDrive sha1Hash verification failed");
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn verify_reader(expected: &'a FileHashes, mut reader: impl Read) -> Result<()> {
        if !expected.any() {
            return Ok(());
        }
        let mut verifier = Self::new(expected);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            verifier.update(&buf[..n]);
        }
        verifier.verify()
    }
}

pub(super) struct VerifyingWriter<'a, W> {
    out: &'a mut W,
    verifier: Verifier<'a>,
}

impl<'a, W: Write> VerifyingWriter<'a, W> {
    pub(super) fn selected(out:&'a mut W,expected:&'a FileHashes)->Result<Self>{
        Ok(Self{out,verifier:Verifier::selected(expected)?})
    }

    pub(super) fn finish(self) -> Result<()> {
        self.verifier.verify()
    }
}

impl<W: Write> Write for VerifyingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.verifier.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
pub(super) fn compute_all(data: &[u8]) -> Value {
    let mut qx = QuickXorHash::new();
    qx.update(data);
    let sha256 = hex_lower(&protocol_digest::Sha256::digest(data)).to_ascii_uppercase();
    let sha1 = hex_lower(&protocol_digest::Sha1::digest(data)).to_ascii_uppercase();
    serde_json::json!({
        "quickXorHash": qx.finalize_base64(),
        "sha256Hash": sha256,
        "sha1Hash": sha1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn quick_xor_hash_matches_microsoft_test_vectors() {
        for (input, expected) in [
            (b"".as_slice(), "AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            (b"a".as_slice(), "YQAAAAAAAAAAAAAAAQAAAAAAAAA="),
            (b"hello".as_slice(), "aCgDG9jwBgAAAAAABQAAAAAAAAA="),
            (b"Hello".as_slice(), "SCgDG9jwBgAAAAAABQAAAAAAAAA="),
            (b"hello world".as_slice(), "aCgDG9jwBhDc4Q1yawMZAAAAAAA="),
        ] {
            let mut h = QuickXorHash::new();
            h.update(input);
            assert_eq!(h.finalize_base64(), expected, "input={input:?}");
        }
    }

    #[test]
    fn quick_xor_all_stream_phases_match_original_scatter() {
        let mut state = 7u32;
        let bytes: Vec<_> = (0..67_000).map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 24) as u8
        }).collect();
        for phase in 0..160 {
            for length in [319, 320, 321, 479, 480, 481, 65536 + phase] {
                let end = length + phase;
                let mut reference = QuickXorHash::new();
                reference.scatter(&bytes[..end]);
                reference.length = end as u64;
                let mut streamed = QuickXorHash::new();
                streamed.update(&bytes[..phase]);
                streamed.update(&bytes[phase..end]);
                assert_eq!(streamed.finalize(), reference.finalize());
            }
        }
    }

    #[test]
    fn quick_xor_hash_handles_160_bit_wraparound_and_streaming() {
        // Test inputs spanning the 160-bit wraparound (index 14: shift=154) and
        // multiple 160-byte periods.
        let payload: Vec<u8> = (0..1024usize).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        let mut whole = QuickXorHash::new();
        whole.update(&payload);
        let expected = whole.finalize_base64();
        for step in [1usize, 3, 7, 13, 19, 160, 161, 500] {
            let mut streamed = QuickXorHash::new();
            for chunk in payload.chunks(step) {
                streamed.update(chunk);
            }
            assert_eq!(streamed.finalize_base64(), expected, "step={step}");
        }
        // Single-byte at index 14 (shift=154: byte 19 bit 2, overflows 2 bits to byte 0).
        let mut wrap = vec![0u8; 15];
        wrap[14] = 0b1100_0001;
        let mut h = QuickXorHash::new();
        h.update(&wrap);
        let digest = h.finalize();
        assert_eq!(digest[19], 0b0000_0100);
        assert_eq!(digest[0], 0b0000_0011);
        assert_eq!(digest[12], 15);
    }

    #[test]
    fn parse_and_verify_native_graph_hashes() {
        let data = b"Microsoft Graph native sync payload";
        let item = json!({"file": {"hashes": compute_all(data)}});
        let parsed = FileHashes::parse(&item).unwrap();
        assert!(parsed.quick_xor.is_some());
        assert!(parsed.sha256.is_some());
        assert!(parsed.sha1.is_some());
        Verifier::verify_reader(&parsed, data.as_slice()).unwrap();
        assert!(Verifier::verify_reader(&parsed, b"tampered".as_slice()).is_err());

        // Reject malformed hashes.
        assert!(FileHashes::parse(&json!({"file": {"hashes": {"quickXorHash": "not-20-bytes"}}})).is_err());
        assert!(FileHashes::parse(&json!({"file": {"hashes": {"sha256Hash": "abcd"}}})).is_err());
        assert!(FileHashes::parse(&json!({"file": {"hashes": {"sha1Hash": "zzzz"}}})).is_err());
    }

    #[test]
    fn selected_supported_native_hash_never_downgrades(){
        let data=b"abc";
        let mut expected=FileHashes::parse(&json!({"file":{"hashes":compute_all(data)}})).unwrap();
        let mut selected=Verifier::selected(&expected).unwrap();
        assert!(selected.sha1.is_some()&&selected.quick_xor.is_none()&&selected.sha256.is_none());
        selected.update(data);selected.verify().unwrap();
        expected.sha1=Some("0".repeat(40));
        let mut selected=Verifier::selected(&expected).unwrap();
        selected.update(data);assert!(selected.verify().is_err(),"correct QuickXor cannot rescue wrong SHA1");
        expected.sha1=None;
        let mut selected=Verifier::selected(&expected).unwrap();
        assert!(selected.sha1.is_none()&&selected.quick_xor.is_some()&&selected.sha256.is_none());
        selected.update(data);selected.verify().unwrap();
        let mut after=expected.clone();after.quick_xor=None;
        assert!(expected.verify_observed_again(&after).is_err());
        after=expected.clone();after.sha256=Some("0".repeat(64));
        assert!(expected.verify_observed_again(&after).is_err(),"metadata conflicts remain fatal");
        expected.quick_xor=None;
        assert!(Verifier::selected(&expected).is_err(),"unsupported SHA256-only metadata is not a qualified checksum");
    }
    #[test]
    fn sent_receipt_hashes_exact_blocks_with_optional_wire_blake3_reuse() {
        let payload = b"immutable planned payload".repeat(10_000);
        let expected = FileHashes::parse(&json!({"file":{"hashes":compute_all(&payload)}})).unwrap();
        for track in [true, false] {
            let mut sent = SentHashes::new();
            for block in payload.chunks(777) { sent.update(block, track); }
            assert_eq!(sent.blake3.finalize(), if track { blake3::hash(&payload) } else { blake3::hash(b"") });
            assert!(sent.verify(&expected).unwrap());
        }
        let mut wrong = SentHashes::new(); wrong.update(b"different bytes", true);
        assert!(wrong.verify(&expected).is_err());
        let mut missing=expected.clone();missing.quick_xor=None;
        let mut sent=SentHashes::new();sent.update(&payload,true);
        assert!(!sent.verify(&missing).unwrap(),"other native fields cannot replace selected upload proof");
    }

    #[test]
    fn merge_combines_disjoint_hashes_and_rejects_conflicts() {
        let a = FileHashes {
            quick_xor: Some("YQAAAAAAAAAAAAAAAQAAAAAAAAA=".into()),
            sha256: None,
            sha1: None,
        };
        let b = FileHashes {
            quick_xor: Some("YQAAAAAAAAAAAAAAAQAAAAAAAAA=".into()),
            sha256: Some("ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb".into()),
            sha1: None,
        };
        let merged = a.merge(&b).unwrap();
        assert_eq!(merged.quick_xor, a.quick_xor);
        assert_eq!(merged.sha256, b.sha256);

        let conflicting = FileHashes {
            quick_xor: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
            sha256: None,
            sha1: None,
        };
        assert!(a.merge(&conflicting).is_err());
    }
}
