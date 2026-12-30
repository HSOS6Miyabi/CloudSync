//! Zero-buffering streaming ZIP writer (STORE method 0) with:
//! - IEEE CRC-32 computed on the fly
//! - General purpose bit 3 (data descriptor) + bit 11 (UTF-8 filenames)
//! - ZIP64 extra fields & EOCD64 when sizes/offsets exceed 4 GiB or 65,535 entries
//! - Strict path validation and bounded entry count (DoS guard)
use anyhow::{ensure, Result};
use bytes::Bytes;
use std::io;
use tokio::sync::mpsc;

pub(super) const MAX_ENTRIES: usize = 10_000;
pub(super) const CHUNK_SIZE: usize = 64 * 1024;
const FLAG_DATA_DESCRIPTOR: u16 = 1 << 3;
const FLAG_UTF8: u16 = 1 << 11;
const FLAGS: u16 = FLAG_DATA_DESCRIPTOR | FLAG_UTF8;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub(super) struct Crc32(u32);

impl Crc32 {
    pub fn new() -> Self {
        Self(!0)
    }
    pub fn update(&mut self, bytes: &[u8]) {
        let mut c = self.0;
        for &b in bytes {
            c = CRC32_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
        }
        self.0 = c;
    }
    pub fn finalize(self) -> u32 {
        !self.0
    }
}

/// Convert Unix epoch seconds to (DOS time, DOS date).
fn unix_to_dos(secs: u64) -> (u16, u16) {
    let dt = time::OffsetDateTime::from_unix_timestamp(secs as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let year = dt.year().clamp(1980, 2107) as u16;
    let month = dt.month() as u16;
    let day = dt.day() as u16;
    let hour = dt.hour() as u16;
    let minute = dt.minute() as u16;
    let second = (dt.second() / 2) as u16;
    let dos_time = (hour << 11) | (minute << 5) | second;
    let dos_date = ((year - 1980) << 9) | (month << 5) | day;
    (dos_time, dos_date)
}

/// Validate a ZIP entry relative path, rejecting absolute paths, drive
/// letters, backslashes, control characters, and `..` segments.
pub(super) fn validate_entry_name(name: &str, is_dir: bool) -> Result<String> {
    ensure!(!name.is_empty(), "empty zip entry name");
    ensure!(
        !name.starts_with('/') && !name.contains('\\') && !name.contains('\0'),
        "invalid zip entry path"
    );
    let bytes = name.as_bytes();
    ensure!(
        !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'),
        "drive letter not allowed in zip entry"
    );
    ensure!(
        !name.chars().any(char::is_control),
        "control char not allowed in zip entry"
    );
    let trimmed = name.trim_matches('/');
    ensure!(!trimmed.is_empty(), "empty zip entry path");
    for seg in trimmed.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "traversal segment not allowed in zip entry"
        );
    }
    ensure!(trimmed.len() <= 4096, "zip entry name too long");
    if is_dir {
        Ok(format!("{trimmed}/"))
    } else {
        Ok(trimmed.to_owned())
    }
}

struct CentralRecord {
    name: Vec<u8>,
    crc32: u32,
    size: u64,
    offset: u64,
    dos_time: u16,
    dos_date: u16,
    is_dir: bool,
    zip64_dd: bool,
}

pub(super) struct ZipEmitter {
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    offset: u64,
    records: Vec<CentralRecord>,
}

impl ZipEmitter {
    pub fn new(tx: mpsc::Sender<Result<Bytes, io::Error>>) -> Self {
        Self {
            tx,
            offset: 0,
            records: Vec::new(),
        }
    }

    async fn emit(&mut self, data: Vec<u8>) -> Result<()> {
        self.offset = self
            .offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("zip offset overflow"))?;
        self.tx
            .send(Ok(Bytes::from(data)))
            .await
            .map_err(|_| anyhow::anyhow!("zip client disconnected"))?;
        Ok(())
    }

    pub async fn add_dir(&mut self, name: &str, mtime: u64) -> Result<()> {
        ensure!(self.records.len() < MAX_ENTRIES, "zip entry limit exceeded");
        let clean = validate_entry_name(name, true)?;
        let (dos_time, dos_date) = unix_to_dos(mtime);
        let start = self.offset;
        let name_bytes = clean.into_bytes();

        // Local file header for directory entry (no data descriptor needed, size 0).
        let mut lfh = Vec::with_capacity(30 + name_bytes.len());
        lfh.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        lfh.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        lfh.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes()); // method: STORE
        lfh.extend_from_slice(&dos_time.to_le_bytes());
        lfh.extend_from_slice(&dos_date.to_le_bytes());
        lfh.extend_from_slice(&0u32.to_le_bytes()); // crc32
        lfh.extend_from_slice(&0u32.to_le_bytes()); // compressed size
        lfh.extend_from_slice(&0u32.to_le_bytes()); // uncompressed size
        lfh.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes()); // extra len
        lfh.extend_from_slice(&name_bytes);
        self.emit(lfh).await?;

        self.records.push(CentralRecord {
            name: name_bytes,
            crc32: 0,
            size: 0,
            offset: start,
            dos_time,
            dos_date,
            is_dir: true,
            zip64_dd: false,
        });
        Ok(())
    }

    /// Begin a streamed file entry using data descriptor + UTF-8 flags.
    pub async fn begin_file(&mut self, name: &str, mtime: u64, size_hint: u64) -> Result<FileHandle> {
        ensure!(self.records.len() < MAX_ENTRIES, "zip entry limit exceeded");
        let clean = validate_entry_name(name, false)?;
        let (dos_time, dos_date) = unix_to_dos(mtime);
        let start = self.offset;
        let name_bytes = clean.into_bytes();
        let zip64 = size_hint > u32::MAX as u64;
        let ver: u16 = if zip64 { 45 } else { 20 };

        let mut lfh = Vec::with_capacity(30 + name_bytes.len());
        lfh.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        lfh.extend_from_slice(&ver.to_le_bytes());
        lfh.extend_from_slice(&FLAGS.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes()); // method: STORE
        lfh.extend_from_slice(&dos_time.to_le_bytes());
        lfh.extend_from_slice(&dos_date.to_le_bytes());
        lfh.extend_from_slice(&0u32.to_le_bytes()); // crc32 (in data descriptor)
        lfh.extend_from_slice(&0u32.to_le_bytes()); // comp size (in data descriptor)
        lfh.extend_from_slice(&0u32.to_le_bytes()); // uncomp size (in data descriptor)
        lfh.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes()); // extra len
        lfh.extend_from_slice(&name_bytes);
        self.emit(lfh).await?;

        Ok(FileHandle {
            name: name_bytes,
            crc: Crc32::new(),
            size: 0,
            offset: start,
            dos_time,
            dos_date,
            zip64_hint: zip64,
        })
    }

    pub async fn write_chunk(&mut self, fh: &mut FileHandle, chunk: Bytes) -> Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        fh.crc.update(&chunk);
        fh.size = fh
            .size
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("zip entry size overflow"))?;
        self.offset = self
            .offset
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("zip offset overflow"))?;
        self.tx
            .send(Ok(chunk))
            .await
            .map_err(|_| anyhow::anyhow!("zip client disconnected"))?;
        Ok(())
    }

    pub async fn end_file(&mut self, fh: FileHandle) -> Result<()> {
        let crc = fh.crc.finalize();
        let zip64 = fh.zip64_hint || fh.size > u32::MAX as u64;
        let mut dd = Vec::with_capacity(if zip64 { 24 } else { 16 });
        dd.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
        dd.extend_from_slice(&crc.to_le_bytes());
        if zip64 {
            dd.extend_from_slice(&fh.size.to_le_bytes());
            dd.extend_from_slice(&fh.size.to_le_bytes());
        } else {
            dd.extend_from_slice(&(fh.size as u32).to_le_bytes());
            dd.extend_from_slice(&(fh.size as u32).to_le_bytes());
        }
        self.emit(dd).await?;

        self.records.push(CentralRecord {
            name: fh.name,
            crc32: crc,
            size: fh.size,
            offset: fh.offset,
            dos_time: fh.dos_time,
            dos_date: fh.dos_date,
            is_dir: false,
            zip64_dd: zip64,
        });
        Ok(())
    }

    pub async fn finish(mut self) -> Result<()> {
        let cd_start = self.offset;
        let records = std::mem::take(&mut self.records);
        let entry_count = records.len() as u64;
        let mut need_eocd64 = entry_count > u16::MAX as u64 || cd_start > u32::MAX as u64;

        for rec in &records {
            let mut extra = Vec::new();
            let need_size64 = rec.zip64_dd || rec.size > u32::MAX as u64;
            let need_off64 = rec.offset > u32::MAX as u64;
            if need_size64 || need_off64 {
                need_eocd64 = true;
                let mut payload_len = 0u16;
                if need_size64 {
                    payload_len += 16;
                }
                if need_off64 {
                    payload_len += 8;
                }
                extra.extend_from_slice(&0x0001u16.to_le_bytes()); // ZIP64 extra ID
                extra.extend_from_slice(&payload_len.to_le_bytes());
                if need_size64 {
                    extra.extend_from_slice(&rec.size.to_le_bytes());
                    extra.extend_from_slice(&rec.size.to_le_bytes());
                }
                if need_off64 {
                    extra.extend_from_slice(&rec.offset.to_le_bytes());
                }
            }
            let ver_needed: u16 = if !extra.is_empty() { 45 } else { 20 };
            let flags = if rec.is_dir { FLAG_UTF8 } else { FLAGS };
            let ext_attr: u32 = if rec.is_dir {
                0x10 | (0o040755u32 << 16)
            } else {
                0o100644u32 << 16
            };
            let mut cdh = Vec::with_capacity(46 + rec.name.len() + extra.len());
            cdh.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cdh.extend_from_slice(&(3u16 << 8 | 45u16).to_le_bytes()); // version made by: Unix + 4.5
            cdh.extend_from_slice(&ver_needed.to_le_bytes());
            cdh.extend_from_slice(&flags.to_le_bytes());
            cdh.extend_from_slice(&0u16.to_le_bytes()); // method: STORE
            cdh.extend_from_slice(&rec.dos_time.to_le_bytes());
            cdh.extend_from_slice(&rec.dos_date.to_le_bytes());
            cdh.extend_from_slice(&rec.crc32.to_le_bytes());
            cdh.extend_from_slice(&(if need_size64 { u32::MAX } else { rec.size as u32 }).to_le_bytes());
            cdh.extend_from_slice(&(if need_size64 { u32::MAX } else { rec.size as u32 }).to_le_bytes());
            cdh.extend_from_slice(&(rec.name.len() as u16).to_le_bytes());
            cdh.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            cdh.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cdh.extend_from_slice(&0u16.to_le_bytes()); // disk number start
            cdh.extend_from_slice(&0u16.to_le_bytes()); // internal file attrs
            cdh.extend_from_slice(&ext_attr.to_le_bytes());
            cdh.extend_from_slice(&(if need_off64 { u32::MAX } else { rec.offset as u32 }).to_le_bytes());
            cdh.extend_from_slice(&rec.name);
            cdh.extend_from_slice(&extra);
            self.emit(cdh).await?;
        }

        let cd_size = self.offset - cd_start;
        if cd_size > u32::MAX as u64 {
            need_eocd64 = true;
        }
        if need_eocd64 {
            let eocd64_off = self.offset;
            let mut e64 = Vec::with_capacity(56);
            e64.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
            e64.extend_from_slice(&44u64.to_le_bytes()); // size of remaining EOCD64
            e64.extend_from_slice(&45u16.to_le_bytes()); // version made by
            e64.extend_from_slice(&45u16.to_le_bytes()); // version needed
            e64.extend_from_slice(&0u32.to_le_bytes()); // disk number
            e64.extend_from_slice(&0u32.to_le_bytes()); // disk with CD
            e64.extend_from_slice(&entry_count.to_le_bytes());
            e64.extend_from_slice(&entry_count.to_le_bytes());
            e64.extend_from_slice(&cd_size.to_le_bytes());
            e64.extend_from_slice(&cd_start.to_le_bytes());
            self.emit(e64).await?;

            let mut loc = Vec::with_capacity(20);
            loc.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
            loc.extend_from_slice(&0u32.to_le_bytes());
            loc.extend_from_slice(&eocd64_off.to_le_bytes());
            loc.extend_from_slice(&1u32.to_le_bytes());
            self.emit(loc).await?;
        }

        let mut eocd = Vec::with_capacity(22);
        eocd.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        let cnt16 = entry_count.min(u16::MAX as u64) as u16;
        let cd_size32 = cd_size.min(u32::MAX as u64) as u32;
        let cd_off32 = cd_start.min(u32::MAX as u64) as u32;
        eocd.extend_from_slice(&cnt16.to_le_bytes());
        eocd.extend_from_slice(&cnt16.to_le_bytes());
        eocd.extend_from_slice(&cd_size32.to_le_bytes());
        eocd.extend_from_slice(&cd_off32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        self.emit(eocd).await?;
        Ok(())
    }
}

pub(super) struct FileHandle {
    name: Vec<u8>,
    crc: Crc32,
    size: u64,
    offset: u64,
    dos_time: u16,
    dos_date: u16,
    zip64_hint: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn u16_le(b: &[u8], i: usize) -> u16 {
        u16::from_le_bytes([b[i], b[i + 1]])
    }
    fn u32_le(b: &[u8], i: usize) -> u32 {
        u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
    }

    fn parse_and_verify(buf: &[u8]) -> BTreeMap<String, (bool, Vec<u8>)> {
        let eocd = buf.len() - 22;
        assert_eq!(u32_le(buf, eocd), 0x0605_4b50);
        let count = u16_le(buf, eocd + 10) as usize;
        let cd_size = u32_le(buf, eocd + 12) as usize;
        let cd_off = u32_le(buf, eocd + 16) as usize;
        assert_eq!(cd_off + cd_size, eocd);

        let mut out = BTreeMap::new();
        let mut p = cd_off;
        for _ in 0..count {
            assert_eq!(u32_le(buf, p), 0x0201_4b50);
            let flags = u16_le(buf, p + 8);
            assert_ne!(flags & FLAG_UTF8, 0, "UTF-8 flag must be set");
            let method = u16_le(buf, p + 10);
            assert_eq!(method, 0);
            let crc = u32_le(buf, p + 16);
            let comp = u32_le(buf, p + 20) as usize;
            let uncomp = u32_le(buf, p + 24) as usize;
            assert_eq!(comp, uncomp);
            let name_len = u16_le(buf, p + 28) as usize;
            let extra_len = u16_le(buf, p + 30) as usize;
            let comment_len = u16_le(buf, p + 32) as usize;
            let lfh_off = u32_le(buf, p + 42) as usize;
            let name = String::from_utf8(buf[p + 46..p + 46 + name_len].to_vec()).unwrap();
            p += 46 + name_len + extra_len + comment_len;

            assert_eq!(u32_le(buf, lfh_off), 0x0403_4b50);
            let l_flags = u16_le(buf, lfh_off + 6);
            let l_name_len = u16_le(buf, lfh_off + 26) as usize;
            let l_extra_len = u16_le(buf, lfh_off + 28) as usize;
            let data_start = lfh_off + 30 + l_name_len + l_extra_len;
            let data = buf[data_start..data_start + uncomp].to_vec();
            let mut hasher = Crc32::new();
            hasher.update(&data);
            assert_eq!(hasher.finalize(), crc, "CRC32 mismatch for {name}");
            let is_dir = name.ends_with('/');
            if !is_dir {
                assert_ne!(l_flags & FLAG_DATA_DESCRIPTOR, 0);
                let dd = data_start + uncomp;
                assert_eq!(u32_le(buf, dd), 0x0807_4b50);
                assert_eq!(u32_le(buf, dd + 4), crc);
                assert_eq!(u32_le(buf, dd + 8) as usize, uncomp);
                assert_eq!(u32_le(buf, dd + 12) as usize, uncomp);
            }
            out.insert(name, (is_dir, data));
        }
        out
    }

    #[tokio::test]
    async fn zip_nested_chinese_binary_empty_dir() -> Result<()> {
        let (tx, mut rx) = mpsc::channel(8);
        let bin_data: Vec<u8> = (0..100_000).map(|i| (i * 37 % 256) as u8).collect();
        let bin_clone = bin_data.clone();
        let producer = tokio::spawn(async move {
            let mut z = ZipEmitter::new(tx);
            z.add_dir("空目录", 1_700_000_000).await?;
            let mut fh = z.begin_file("文档/中文报告.txt", 1_700_000_001, 24).await?;
            z.write_chunk(&mut fh, Bytes::from_static("你好，CloudSync 世界!".as_bytes()))
                .await?;
            z.end_file(fh).await?;

            let mut fh = z.begin_file("data/nested/blob.bin", 1_700_000_002, bin_clone.len() as u64).await?;
            for chunk in bin_clone.chunks(CHUNK_SIZE) {
                z.write_chunk(&mut fh, Bytes::copy_from_slice(chunk)).await?;
            }
            z.end_file(fh).await?;
            z.finish().await
        });
        let mut archive = Vec::new();
        while let Some(chunk) = rx.recv().await {
            archive.extend_from_slice(&chunk?);
        }
        producer.await??;

        let parsed = parse_and_verify(&archive);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed["空目录/"], (true, vec![]));
        assert_eq!(
            parsed["文档/中文报告.txt"],
            (false, "你好，CloudSync 世界!".as_bytes().to_vec())
        );
        assert_eq!(parsed["data/nested/blob.bin"], (false, bin_data));
        Ok(())
    }

    #[test]
    fn zip_entry_validation() {
        assert!(validate_entry_name("../evil", false).is_err());
        assert!(validate_entry_name("/abs/file", false).is_err());
        assert!(validate_entry_name("C:/win/file", false).is_err());
        assert!(validate_entry_name("a\\b", false).is_err());
        assert!(validate_entry_name("a/./b", false).is_err());
        assert_eq!(validate_entry_name("folder", true).unwrap(), "folder/");
        assert_eq!(validate_entry_name("中文/文件.txt", false).unwrap(), "中文/文件.txt");
    }

    #[test]
    fn crc32_standard_vector() {
        let mut c = Crc32::new();
        c.update(b"123456789");
        assert_eq!(c.finalize(), 0xCBF4_3926);
    }
}
