//! Path-based storage and the connection probe share the native Graph client.
//! The synchronization engine itself works with stable item IDs and delta.
use super::{http, validate_name, Drive, Item};
use crate::{ordinary_file::Identity, remote_store::Stat};
use anyhow::{ensure, Context, Result};
use std::{
    io::{self, Write},
    path::Path,
};

fn allocate_read_buffer(size: u64, offset: u64, len: u64) -> Result<Vec<u8>> {
    ensure!(
        offset <= size && len <= size - offset,
        "invalid OneDrive read range"
    );
    let capacity = usize::try_from(len).context("OneDrive read length exceeds memory")?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .context("unable to allocate OneDrive read buffer")?;
    Ok(bytes)
}

impl Drive {
    pub fn connection_test(&self, write: bool) -> Result<()> {
        // Probe listing permission without enumerating the entire drive or
        // interpreting unsupported siblings (e.g. a shared shortcut).
        let url = format!(
            "{}/children?$select=id&$top=1",
            self.item_url(&self.root_id)
        );
        let response = self.http.request(reqwest::Method::GET, &url, |r| r)?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "OneDrive connection test listing failed ({})",
            response.status()
        );
        let page: serde_json::Value = http::read_json_bounded(
            response,
            http::MAX_META_JSON,
            "invalid OneDrive connection test response",
        )?;
        ensure!(
            page["value"].is_array(),
            "missing OneDrive connection test listing"
        );
        if write {
            let name = format!(".cloudsync-connection-test-{}", crate::model::new_id());
            let bytes = b"CloudSync storage connection test";
            let mut source = super::upload::UploadSource::from_projection(bytes::Bytes::from_static(bytes));
            // Never clean up by name. A failed creation or ambiguous response
            // must not remove an unrelated file that happens to occupy it.
            let created = self.upload(&self.root_id, &name, None, &mut source)?;
            ensure!(
                !created.folder && created.parent_id == self.root_id && created.name == name,
                "unexpected OneDrive connection test receipt"
            );
            let readback = (|| -> Result<()> {
                let mut data = Vec::new();
                ensure!(
                    created.size == bytes.len() as u64,
                    "unexpected OneDrive probe size"
                );
                self.download(&created, 0, created.size, &mut data)?;
                ensure!(data.as_slice() == bytes, "OneDrive probe read-back differs");
                Ok(())
            })();
            self.delete(&created)
                .context("OneDrive probe cleanup failed")?;
            readback?;
        }
        println!(
            "OneDrive storage connection test passed (drive_id={})",
            self.drive_id
        );
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn store_quota(&self) -> Result<Option<(u64, u64)>> {
        let q = self.quota()?;
        Ok(q.used_bytes.zip(q.total_bytes))
    }

    pub(crate) fn store_stat(&self, path: &str) -> Result<Option<Stat>> {
        Ok(self.lookup(path)?.map(|item| Stat {
            file: !item.folder,
            size: if item.folder { 0 } else { item.size },
            modified: Some((i128::from(item.modified) * 1_000_000_000).to_string()),
        }))
    }

    pub(crate) fn store_mkdir(&self, path: &str) -> Result<()> {
        self.mkdir(path)?;
        Ok(())
    }

    pub(crate) fn store_list(&self, path: &str) -> Result<Vec<(String, bool)>> {
        let parent = if path.is_empty() {
            self.root_id.clone()
        } else {
            let Some(item) = self.lookup(path)? else {
                return Ok(Vec::new());
            };
            ensure!(item.folder, "OneDrive listing requires a folder");
            item.id
        };
        let children = self.children(&parent)?;
        let mut entries = Vec::with_capacity(children.len());
        for item in children {
            ensure!(item.parent_id == parent, "unexpected OneDrive item parent");
            validate_name(&item.name)?;
            let name = if path.is_empty() {
                item.name
            } else {
                format!("{path}/{}", item.name)
            };
            entries.push((name, item.folder));
        }
        Ok(entries)
    }

    fn store_file(&self, path: &str) -> Result<Item> {
        let item = self.lookup(path)?.context("OneDrive file missing")?;
        ensure!(!item.folder, "expected a OneDrive file");
        Ok(item)
    }

    pub(crate) fn store_read(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        let item = self.store_file(path)?;
        let mut bytes = allocate_read_buffer(item.size, offset, len)?;
        self.download(&item, offset, len, &mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn store_copy(
        &self,
        path: &str,
        size: u64,
        out: &mut impl Write,
    ) -> Result<Identity> {
        let item = self.store_file(path)?;
        ensure!(item.size == size, "OneDrive file size changed");
        let mut sink = DigestWriter {
            out,
            hash: blake3::Hasher::new(),
            written: 0,
        };
        self.download(&item, 0, size, &mut sink)?;
        ensure!(sink.written == size, "short OneDrive file");
        let after = self.store_file(path)?;
        ensure!(
            item.id == after.id && item.etag == after.etag,
            "OneDrive file changed during read"
        );
        Ok(Identity {
            size,
            digest: sink.hash.finalize().to_hex().to_string(),
        })
    }

    pub(crate) fn store_publish(&self, path: &str, source: &Path) -> Result<()> {
        let held=crate::upload_source::StableUploadSource::open(source)?;
        let file=held.open_reader()?;
        let identity=crate::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),held.len())?;
        ensure!(identity.size==held.len(),"OneDrive source length changed");
        held.verify_unchanged()?;
        self.store_publish_source(path,super::upload::UploadSource::from_stable(held,identity.digest))
    }

    pub(crate) fn store_publish_parts(&self,path:&str,parts:&[bytes::Bytes])->Result<()>{
        self.store_publish_source(path,super::upload::UploadSource::from_parts(parts)?)
    }

    fn store_publish_source(&self,path:&str,mut source:super::upload::UploadSource)->Result<()>{
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        validate_name(name)?;
        let parent_id = if parent.is_empty() {
            self.root_id.clone()
        } else {
            let dir = self
                .lookup(parent)?
                .context("OneDrive destination parent missing")?;
            ensure!(dir.folder, "OneDrive destination parent is not a folder");
            dir.id
        };
        let prior = self.lookup(path)?;
        if let Some(old) = prior.as_ref() {
            ensure!(
                !old.folder && old.name == name && old.parent_id == parent_id,
                "ambiguous OneDrive destination"
            );
        }
        self.upload(&parent_id, name, prior.as_ref(), &mut source)?;
        Ok(())
    }

    pub(crate) fn store_delete(&self, path: &str, allow_empty_folder: bool) -> Result<()> {
        let Some(item) = self.lookup(path)? else {
            return Ok(());
        };
        ensure!(item.id != self.root_id, "refusing to delete OneDrive root");
        ensure!(
            !item.folder || allow_empty_folder,
            "expected a OneDrive file"
        );
        // Graph directory deletion is recursive. Only the native empty-folder
        // check may handle a folder, never descend into an unverified tree.
        self.delete(&item)
    }
}

struct DigestWriter<'a, W> {
    out: &'a mut W,
    hash: blake3::Hasher,
    written: u64,
}

impl<W: Write> Write for DigestWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.hash.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use crate::remote_store::OpenDirectStore;
    use crate::remote_store::OpenStore;
    use super::*;
    use crate::remote_store::Config;

    #[test]
    fn generic_destination_requires_drive_and_ignores_credential_rotation() {
        let mut config = Config {
            processor_family:crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,
            backend: "onedrive".into(),
            options: Default::default(),
            credentials: [("access_token".into(), "OLD".into())].into(),
        };
        assert!(config.destination_fingerprint().is_err());
        assert!(config.open().is_err());
        config.options.insert("drive_id".into(), "first".into());
        let original = config.destination_fingerprint().unwrap();
        config
            .credentials
            .insert("access_token".into(), "NEW".into());
        assert_eq!(original, config.destination_fingerprint().unwrap());
        config.options.insert("drive_id".into(), "second".into());
        assert_ne!(original, config.destination_fingerprint().unwrap());
        config.options.insert("drive_id".into(), "first".into());
        config.options.insert("root".into(), "documents".into());
        assert_ne!(original, config.destination_fingerprint().unwrap());
        assert!(config
            .open_direct()
            .err()
            .unwrap()
            .to_string()
            .contains("native onedrive"));
    }

    #[test]
    fn digest_counts_only_delivered_bytes() {
        let mut storage = [0u8; 2];
        let mut slice = storage.as_mut_slice();
        let mut sink = DigestWriter {
            out: &mut slice,
            hash: blake3::Hasher::new(),
            written: 0,
        };
        assert_eq!(sink.write(b"abc").unwrap(), 2);
        assert_eq!(sink.written, 2);
        assert_eq!(sink.hash.finalize(), blake3::hash(b"ab"));
    }

    #[test]
    fn store_read_buffer_rejects_unbounded_or_out_of_range_lengths() {
        assert!(allocate_read_buffer(16, 0, u64::MAX).is_err());
        assert!(allocate_read_buffer(16, 10, 7).is_err());
        assert!(allocate_read_buffer(16, 17, 0).is_err());
        let buf = allocate_read_buffer(16, 4, 12).unwrap();
        assert!(buf.capacity() >= 12);
    }
}
