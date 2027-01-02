//! Google Drive side of the shared encryption key check.
use super::{http::Client, index::Index, store::{file_size, read_item}};
use anyhow::Result;
use cloudsync_base::content_key_check::EncryptedFiles;

pub(super) struct Stored<'a> {
    pub(super) client: &'a Client,
    pub(super) index: &'a Index,
}

impl EncryptedFiles for Stored<'_> {
    fn count(&self) -> Result<usize> {
        self.index.encrypted_count()
    }

    fn each(&self, visit: &mut dyn FnMut(&str, i64) -> Result<()>) -> Result<()> {
        self.index.each_encrypted(visit)
    }

    fn read_start(&self, path: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let Some(row) = self.index.get(path)? else { return Ok(None) };
        let item = self.client.find(&row.remote.id)?.filter(|item| !item.trashed && !item.folder());
        let Some(item) = item else { return Ok(None) };
        let len = file_size(&item)?.min(limit);
        let mut bytes = Vec::with_capacity(len as usize);
        read_item(self.client, &item, 0, len, &mut bytes, false)?;
        Ok(Some(bytes))
    }
}
