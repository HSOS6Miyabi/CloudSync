//! Path-based storage over the same Drive v3 client as the ID-based syncer.
//! Drive allows duplicate names. Every path component must resolve exactly,
//! and successful writes must still resolve to the expected object afterwards.
use super::{
    format_system_time_rfc3339,
    http::{Client, RetryPolicy},
    media::{transfer_selected, transfer_without_identity},
    Item, Scope,
};
use cloudsync_base::{model::valid_path, ordinary_file::Identity, storage_config::Stat,transfer::{raw_content_range_matches,raw_identity_encoding}};
use anyhow::{ensure, Context, Result};
use reqwest::{header, Method, StatusCode};
use std::{collections::HashSet, io::Write, path::Path};

pub struct Drive {
    pub(super) client: Client,
    pub(super) scope: Scope,
    pub(super) account: String,
    pub(super) transforms: Option<std::sync::Arc<cloudsync_base::storage_transforms::WorkspaceTransforms>>,
    pub(super) key_gate: cloudsync_base::content_key_check::KeyGate,
}

impl cloudsync_base::storage_capability::DirectoryUploadLimit for Drive {}

pub(super) fn file_size(item: &Item) -> Result<u64> {
    ensure!(
        !item.folder() && !item.unsupported(),
        "expected a Google Drive binary file"
    );
    Ok(item
        .size
        .as_deref()
        .context("missing Google Drive file size")?
        .parse()?)
}

/// Reads one exact version of a file, whatever its name is now. Only a copy of the
/// whole file has an identity.
pub(super) fn read_item(client: &Client, item: &Item, offset: u64, len: u64, out: &mut impl Write, with_identity: bool) -> Result<Option<Identity>> {
    let size = file_size(item)?;
    ensure!(
        offset <= size && len <= size - offset && (!with_identity || (offset == 0 && len == size)),
        "invalid Google Drive range or changed size"
    );
    let current = client.get(&item.id)?;
    ensure!(current.same(item), "Google Drive file changed before read");
    let partial = len != size;
    if partial {
        ensure!(len != 0, "empty Google Drive range");
    }
    let route = format!("/drive/v3/files/{}", item.id);
    let etag = current.etag.as_deref();
    let range_header = partial.then(|| format!("bytes={offset}-{}", offset + len - 1));
    let response = client.send_with_retry(RetryPolicy::Read, || {
        let mut request = client
            .request(Method::GET, &route)?
            .query(&[("alt", "media"), ("supportsAllDrives", "true")])
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(tag) = etag {
            request = request.header(header::IF_MATCH, tag);
        }
        if let Some(range) = &range_header {
            request = request.header(header::RANGE, range);
        }
        Ok(request)
    })?;
    ensure!(
        response.content_length().is_none_or(|n| n == len)
            && raw_identity_encoding(response.headers()),
        "unexpected Google Drive media length or encoding"
    );
    if partial {
        let expected = format!("bytes {offset}-{}/{size}", offset + len - 1);
        ensure!(
            response.status() == StatusCode::PARTIAL_CONTENT
                && raw_content_range_matches(response.headers(),Some(expected.as_str())),
            "Google Drive returned an incorrect media range"
        );
    } else {
        ensure!(
            response.status() == StatusCode::OK && raw_content_range_matches(response.headers(),None),
            "unexpected Google Drive full media response"
        );
    }
    if with_identity {
        // A copy requests the entire object and consumes its BLAKE3.
        return Ok(Some(Identity { size: len, digest: transfer_selected(response, out, len, item)? }));
    }
    // A byte read never consumes a workspace identity. Full reads still verify
    // the selected native checksum; partial reads cannot do so.
    transfer_without_identity(response, out, len, (!partial).then_some(item))?;
    Ok(None)
}

impl Drive {
    #[doc(hidden)] #[inline]
    pub fn history_transport_advertisement(&self)->cloudsync_base::remote_history::HistoryTransportAdvertisement{self.client.history_transport_advertisement()}

    #[doc(hidden)] #[inline]
    pub fn recycle_advertisement(&self)->cloudsync_base::remote_recycle::RecycleAdvertisement{self.client.recycle_advertisement()}
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)] pub fn offline() -> Self {
        Self {
            client: Client::for_test("http://127.0.0.1:1"),
            scope: Scope { root_id: "r".into(), drive_id: None },
            account: "a".into(),
            transforms: None,
            key_gate: Default::default(),
        }
    }
    pub fn open(config: &cloudsync_base::storage_config::Config) -> Result<Self> {
        Self::open_with_storage(config, None)
    }
    pub fn open_with_storage(config: &cloudsync_base::storage_config::Config, storage_path: Option<&Path>) -> Result<Self> {
        config.validate_processor_family()?;
        let transforms = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
            storage_path,
            &config.backend,
            &config.options,
            &config.credentials,
        )?
        .map(std::sync::Arc::new);
        let (client, scope, account) = super::connect(config)?;
        Ok(Self {
            client,
            scope,
            account,
            transforms,
            key_gate: Default::default(),
        })
    }

    /// Keep the configured encryption key even when stored files need another
    /// one. The next pass lists those files and records the key.
    pub fn accept_encryption_key(&mut self) {
        self.key_gate = cloudsync_base::content_key_check::KeyGate::Accept;
    }

    /// Actual authenticated Drive scope, required before new workspace binding.
    pub fn verify_family_destination(&self,config:&cloudsync_base::storage_config::Config)->Result<()>{
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        ensure!(config.backend=="google-drive"&&config.options.get("root_id").is_some_and(|id|id==&self.scope.root_id)
            &&config.options.get("drive_id")==self.scope.drive_id.as_ref(),
            "Google Drive authenticated folder differs from explicit family destination");
        Ok(())
    }
    fn walk(&self, path: &str, mkdir: bool) -> Result<Option<Item>> {
        ensure!(
            path.is_empty() || valid_path(path),
            "invalid Google Drive storage path"
        );
        let mut current = self.client.get(&self.scope.root_id)?;
        ensure!(
            current.id == self.scope.root_id
                && current.folder()
                && !current.trashed
                && current.drive_id == self.scope.drive_id,
            "Google Drive storage root changed"
        );
        if path.is_empty() {
            return Ok(Some(current));
        }
        let mut seen = HashSet::from([current.id.clone()]);
        for name in path.split('/') {
            ensure!(current.folder(), "Google Drive path crosses a file");
            let next = match self.client.child(&self.scope, &current.id, name)? {
                Some(item) => item,
                None if mkdir => {
                    let id = self.client.generate_id()?;
                    ensure!(
                        !seen.contains(&id)
                            && self.client.get(&current.id)?.same(&current)
                            && self.client.child(&self.scope, &current.id, name)?.is_none(),
                        "Google Drive folder destination changed"
                    );
                    let folder = self.client.create_folder(&id, &current.id, name)?;
                    ensure!(
                        self.client
                            .child(&self.scope, &current.id, name)?
                            .is_some_and(|i| i.same(&folder)),
                        "Google Drive folder creation not confirmed"
                    );
                    folder
                }
                None => return Ok(None),
            };
            ensure!(
                next.name == name && !next.unsupported() && seen.insert(next.id.clone()),
                "ambiguous, cyclic or unsupported Google Drive storage path"
            );
            // A folder can remain readable by ID after another writer moves
            // it outside the selected root. Do not descend on a stale listing.
            if next.folder() {
                ensure!(
                    self.client.get(&next.id)?.same(&next),
                    "Google Drive folder moved or changed during lookup"
                );
            }
            current = next;
        }
        Ok(Some(current))
    }

    fn verify_path(&self, path: &str, item: &Item) -> Result<()> {
        ensure!(
            self.walk(path, false)?.is_some_and(|i| i.same(item)),
            "Google Drive storage path or version changed"
        );
        Ok(())
    }

    /// Explicit metadata-only inspection. Duplicate/incomplete listing fails
    /// through the existing scoped walk; version is not an eTag substitute.
    #[doc(hidden)] pub fn store_observe_existing_object(&self,path:&str)->Result<cloudsync_base::storage_object_metadata::UnqualifiedStoredObjectMetadata>{
        use cloudsync_base::storage_object_metadata::{strong_condition,UnqualifiedStoredObjectMetadata};
        let found=self.walk(path,false)?.context("Google Drive scoped object unavailable")?;
        let actual=self.client.get(&found.id)?;
        ensure!(actual.same(&found)&&!actual.trashed&&actual.parents.len()==1&&actual.drive_id==self.scope.drive_id,
            "Google Drive observed object changed");
        let stored_bytes=file_size(&actual)?;
        let condition=actual.etag.as_deref().and_then(strong_condition);
        let observation=UnqualifiedStoredObjectMetadata{relative:path.into(),root_id:self.scope.root_id.clone(),
            parent_id:actual.parents[0].clone(),object_id:actual.id,version:actual.version,condition,stored_bytes};
        observation.validate()?;Ok(observation)
    }

    #[doc(hidden)] pub fn store_stat(&self, path: &str) -> Result<Option<Stat>> {
        let Some(item) = self.walk(path, false)? else {
            return Ok(None);
        };
        Ok(Some(Stat {
            file: !item.folder(),
            size: if item.folder() { 0 } else { file_size(&item)? },
            modified: item.modified_time,
        }))
    }

    #[doc(hidden)] pub fn store_mkdir(&self, path: &str) -> Result<()> {
        let dir = self
            .walk(path, true)?
            .context("Google Drive folder missing")?;
        ensure!(dir.folder(), "Google Drive folder path occupied by a file");
        self.verify_path(path, &dir)
    }

    #[doc(hidden)] pub fn store_list(&self, path: &str) -> Result<Vec<(String, bool)>> {
        let Some(dir) = self.walk(path, false)? else {
            return Ok(Vec::new());
        };
        ensure!(dir.folder(), "Google Drive listing requires a folder");
        let children = self.client.children(&self.scope, &dir.id)?;
        let mut entries = Vec::with_capacity(children.len());
        for item in children {
            ensure!(
                !item.unsupported() && item.id != self.scope.root_id,
                "unsupported Google Drive storage entry"
            );
            let folder = item.folder();
            let name = if path.is_empty() {
                item.name
            } else {
                format!("{path}/{}", item.name)
            };
            ensure!(valid_path(&name), "invalid Google Drive child path");
            entries.push((name, folder));
        }
        Ok(entries)
    }

    fn download(
        &self,
        path: &str,
        offset: u64,
        len: u64,
        with_identity: bool,
        out: &mut impl Write,
    ) -> Result<Option<Identity>> {
        let item = self
            .walk(path, false)?
            .context("Google Drive file missing")?;
        let identity = read_item(&self.client, &item, offset, len, out, with_identity)?;
        self.verify_path(path, &item)?;
        Ok(identity)
    }

    #[doc(hidden)] pub fn store_read(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        ensure!(
            len <= 128 * 1024 * 1024,
            "Google Drive read exceeds memory limit"
        );
        let mut bytes = Vec::new();
        if len != 0 {
            let _ = self.download(path, offset, len, false, &mut bytes)?;
        }
        Ok(bytes)
    }

    #[doc(hidden)] pub fn store_copy(
        &self,
        path: &str,
        size: u64,
        out: &mut impl Write,
    ) -> Result<Identity> {
        self.download(path, 0, size, true, out)?
            .context("missing Google Drive copy identity")
    }

    #[doc(hidden)] pub fn store_publish(&self, path: &str, source: &Path) -> Result<()> {
        let held=cloudsync_base::upload_source::StableUploadSource::open(source)?;
        let file=held.open_reader()?;
        let metadata=file.metadata()?;
        let modified_time=metadata.modified().ok().and_then(format_system_time_rfc3339);
        let identity=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),held.len())?;
        ensure!(identity.size==held.len(),"Google Drive source length changed");
        held.verify_unchanged()?;
        let size=identity.size;
        self.store_publish_source(path,super::writes::UploadSource::from_stable(held,identity.digest),size,modified_time.as_deref())
    }

    #[doc(hidden)] pub fn store_publish_parts(&self,path:&str,parts:&[bytes::Bytes])->Result<()>{
        let source=super::writes::UploadSource::from_parts(parts)?;
        let size=source.size()?;
        self.store_publish_source(path,source,size,None)
    }

    fn store_publish_source(&self,path:&str,source:super::writes::UploadSource,size:u64,modified_time:Option<&str>)->Result<()>{
        ensure!(valid_path(path), "invalid Google Drive publication path");
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = self
            .walk(parent, false)?
            .context("Google Drive publication parent missing")?;
        ensure!(dir.folder(), "Google Drive publication parent is a file");
        let prior = self.client.child(&self.scope, &dir.id, name)?;
        let id = if let Some(item) = &prior {
            ensure!(
                item.name == name
                    && item.id != self.scope.root_id
                    && !item.folder()
                    && !item.unsupported(),
                "ambiguous or unsupported Google Drive destination"
            );
            item.id.clone()
        } else {
            self.client.generate_id()?
        };
        self.verify_path(parent, &dir)?;
        ensure!(
            self.client.child(&self.scope, &dir.id, name)? == prior,
            "Google Drive publication destination changed"
        );
        let uploaded = self.client.upload(
            &id,
            &dir.id,
            name,
            prior.as_ref(),
            source,
            size,
            modified_time,
        )?;
        self.verify_path(path, &uploaded)
    }

    #[doc(hidden)] pub fn store_delete(&self, path: &str, _allow_empty_folder: bool) -> Result<()> {
        let Some(item) = self.walk(path, false)? else {
            return Ok(());
        };
        // Drive folder trash is recursive, even if the last listing was empty.
        ensure!(
            item.id != self.scope.root_id && !item.folder(),
            "refusing Google Drive folder deletion"
        );
        self.client.trash(&item)?;
        ensure!(
            self.walk(path, false)?.is_none(),
            "Google Drive path still occupied after trash"
        );
        Ok(())
    }
}
