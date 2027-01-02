//! Stream the same bytes through the Drive checksums and the workspace digest.
use super::{
    http::{Client, RetryPolicy},
    parse_rfc3339, valid_id, Item,
};
use cloudsync_base::{model::{Entry,Workspace},transfer::{raw_content_range_matches,raw_identity_encoding}};
use anyhow::{ensure, Context, Result};
#[cfg(test)]
use protocol_digest::Md5;
use reqwest::{header, Method, StatusCode};
#[cfg(test)]
use protocol_digest::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
};

#[cfg(test)]
pub(super) struct Hashes {
    pub(super) entry: Entry,
    sha256: String,
    md5: String,
}

#[cfg(test)]
impl Hashes {
    pub(super) fn matches(&self, item: &Item) -> bool {
        !item.trashed
            && !item.folder()
            && !item.unsupported()
            && item.size.as_deref().and_then(|s| s.parse().ok()) == Some(self.entry.size)
            && (item.sha256_checksum.is_some() || item.md5_checksum.is_some())
            && item
                .sha256_checksum
                .as_ref()
                .is_none_or(|s| s.eq_ignore_ascii_case(&self.sha256))
            && item
                .md5_checksum
                .as_ref()
                .is_none_or(|s| s.eq_ignore_ascii_case(&self.md5))
    }
}

#[cfg(test)]
#[derive(Default)]
struct Checksums {
    local: blake3::Hasher,
    sha256: Sha256,
    md5: Md5,
}

#[cfg(test)]
impl Checksums {
    fn write(&mut self, dst: &mut impl Write, bytes: &[u8]) -> Result<()> {
        dst.write_all(bytes)?;
        self.local.update(bytes);
        self.sha256.update(bytes);
        self.md5.update(bytes);
        Ok(())
    }

    fn finish(self, size: u64) -> Hashes {
        Hashes {
            entry: Entry {
                kind: "file".into(),
                hash: self.local.finalize().to_hex().to_string(),
                size,
                ..Entry::default()
            },
            sha256: ::hex::encode(self.sha256.finalize()),
            md5: ::hex::encode(self.md5.finalize()),
        }
    }
}

#[cfg(test)]
pub(super) fn transfer(src: impl Read, mut dst: impl Write, size: u64) -> Result<Hashes> {
    let mut sums=Checksums::default();
    transfer_chunks(src,size,|bytes|sums.write(&mut dst,bytes))?;
    Ok(sums.finish(size))
}

/// Read into the caller's sink without producing an unused workspace digest.
/// A partial range has no whole-object Drive checksum; the caller must still
/// check its exact extent and selected object generation before/after the read.
/// A full object must verify its strongest published native checksum.
pub(super) fn transfer_without_identity(
    src: impl Read,
    mut dst: impl Write,
    size: u64,
    selected_full: Option<&Item>,
) -> Result<()> {
    if let Some(item) = selected_full {
        transfer_selected_chunks(src, size, item, |bytes| {
            dst.write_all(bytes)?;
            Ok(())
        })
    } else {
        transfer_chunks(src, size, |bytes| {
            dst.write_all(bytes)?;
            Ok(())
        })
    }
}

/// Full range of an already selected exact object; a single strongest
/// published native checksum and the required BLAKE3 in one body pass.
pub(super) fn transfer_selected(src:impl Read,mut dst:impl Write,size:u64,item:&Item)->Result<String>{
    let mut hash=blake3::Hasher::new();
    transfer_selected_chunks(src,size,item,|bytes|{
        dst.write_all(bytes)?;
        hash.update(bytes);
        Ok(())
    })?;
    Ok(hash.finalize().to_hex().to_string())
}

fn transfer_selected_chunks(
    src: impl Read,
    size: u64,
    item: &Item,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut native = super::writes::NativeSent::for_item(item)?;
    transfer_chunks(src, size, |bytes| {
        consume(bytes)?;
        native.update(bytes);
        Ok(())
    })?;
    native.verify(item)
}
fn transfer_chunks(src:impl Read,size:u64,consume:impl FnMut(&[u8])->Result<()>)->Result<()>{
    use cloudsync_base::transfer::{exact_body_chunks,ExactBodyMessages};
    exact_body_chunks::<false,true>(src,size,ExactBodyMessages{
        interrupted:"Google Drive transfer read failed",oversize:"Google Drive transfer exceeds expected size",short:"truncated Google Drive transfer",
    },consume)
}

/// Opens a regular local file without following symlinks, FIFOs, or Windows reparse points.
pub(super) fn open_ordinary_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let src = options.open(path)?;
    let metadata = src.metadata()?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "expected an ordinary regular file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "Google Drive refuses reparse points"
        );
    }
    Ok(src)
}

fn verify_ordinary_ancestors(w: &Workspace, target: &Path) -> Result<()> {
    for parent in target.ancestors().skip(1).take_while(|p| *p != w.root) {
        let md = fs::symlink_metadata(parent)?;
        if cloudsync_base::links::is_approved_junction(parent, &w.root) {
            ensure!(
                fs::metadata(parent)?.is_dir(),
                "Google Drive approved junction target is not a directory"
            );
            continue;
        }
        ensure!(
            md.is_dir() && !md.file_type().is_symlink(),
            "Google Drive ancestor is not an ordinary directory"
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                md.file_attributes() & 0x400 == 0,
                "Google Drive refuses reparse point ancestors"
            );
        }
    }
    Ok(())
}

/// Compare an actual local generation against the already selected remote
/// item without calculating hashes not used by the comparison.
pub(super) fn matches_local(w:&Workspace,path:&str,expected:&Entry,item:&Item)->Result<bool>{
    ensure!(expected.kind=="file"&&expected.valid(),"expected an ordinary local file");
    if item.trashed||item.folder()||item.unsupported()
        ||item.size.as_deref().and_then(|s|s.parse::<u64>().ok())!=Some(expected.size)
        ||(item.sha256_checksum.is_none()&&item.md5_checksum.is_none()){
        return Ok(false)
    }
    let mut native=super::writes::NativeSent::for_item(item)?;
    if let Some((_,bytes,strm_entry))=cloudsync_base::links::read_symlink_strm_for_rel(&w.root,path)?{
        ensure!(strm_entry.same(expected),"local Google Drive symlink projection changed");
        native.update(&bytes);
        return Ok(native.verify(item).is_ok())
    }
    let target = w.path(path)?;
    verify_ordinary_ancestors(w, &target)?;
    let src = if cloudsync_base::links::is_approved_hardlink(&target, &w.root) {
        let f = File::open(&target)?;
        let md = f.metadata()?;
        ensure!(
            md.is_file() && !md.file_type().is_symlink(),
            "expected an approved hardlink regular file"
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                md.file_attributes() & 0x400 == 0,
                "Google Drive refuses reparse points"
            );
        }
        f
    } else {
        open_ordinary_file(&target)?
    };
    let metadata = src.metadata()?;
    ensure!(
        metadata.len() == expected.size,
        "local Google Drive source changed"
    );
    let mut logical=blake3::Hasher::new();
    transfer_chunks(src,expected.size,|bytes|{
        logical.update(bytes);
        native.update(bytes);
        Ok(())
    })?;
    let observed=Entry{kind:"file".into(),size:expected.size,hash:logical.finalize().to_hex().to_string(),..Entry::default()};
    ensure!(observed.same(expected),"local Google Drive content changed during transfer");
    let current = w.inspect(path, None, true)?;
    ensure!(
        current.same(expected)
            && (expected.file_key.is_empty() || current.file_key == expected.file_key),
        "local Google Drive source changed during transfer"
    );
    Ok(native.verify(item).is_ok())
}

/// Hold the actual regular source with permissive sharing. Both preparation
/// and the committing transport check identity and content without a copy.
pub(super) fn snapshot(
    w: &Workspace,
    path: &str,
    expected: &Entry,
) -> Result<super::writes::UploadSource> {
    w.verify()?;
    ensure!(expected.kind == "file" && expected.valid(), "expected an ordinary local file");
    // Link projections are newly generated content, not a file snapshot.
    if let Some((_, bytes, entry)) = cloudsync_base::links::read_symlink_strm_for_rel(&w.root, path)? {
        ensure!(bytes.len() <= 64 * 1024, "generated link projection exceeds 64 KiB");
        ensure!(expected.valid()&&entry.same(expected),"local Google Drive symlink projection changed");
        // The bytes are an immutable bounded projection. The actual shared
        // upload receipt checks selected MD5, without redundant prehashes.
        return Ok(super::writes::UploadSource::from_projection(bytes::Bytes::from(bytes)));
    }
    let target = w.path(path)?;
    verify_ordinary_ancestors(w, &target)?;
    let held = cloudsync_base::upload_source::StableUploadSource::open_workspace(
        &target, &w.root, cloudsync_base::upload_source::WorkspaceSourcePolicy {
            resident_cloud: false, approved_hardlinks: true,
        })?;
    ensure!(held.len() == expected.size && held.modified_ns() == expected.modified
        && !expected.file_key.is_empty() && held.legacy_file_key() == expected.file_key,
        "Google Drive source identity changed");
    // No second scan/hash. The transport's exact committing bytes establish
    // the expected BLAKE3 and selected native MD5 in the same pass.
    held.verify_unchanged()?;
    Ok(super::writes::UploadSource::from_stable(held, expected.hash.clone()))
}

pub(super) fn encode_snapshot(
    _w: &Workspace,
    transforms: &cloudsync_base::storage_transforms::WorkspaceTransforms,
    path: &str,
    source: &super::writes::UploadSource,
    plain_size: u64,
) -> Result<Option<(super::writes::UploadSource, u64, &'static str)>> {
    if !transforms.active_for_path(path)? {
        return Ok(None);
    }
    if let Some((held, digest)) = source.stable() {
        return Ok(transforms.stream_upload_for_path(path, held.clone(), digest)?
            .map(|(wire, size, codec)| (super::writes::UploadSource::from_stream(wire, Some(held)), size, codec)));
    }
    let bytes = source.projection().context("Google Drive upload has no qualified transform source")?;
    ensure!(bytes.len() as u64 == plain_size, "generated projection size changed");
    let Some((encoded, codec)) = transforms.encode_generated_for_path(path, bytes)? else { return Ok(None); };
    let wire_size = encoded.len() as u64;
    Ok(Some((super::writes::UploadSource::from_projection(bytes::Bytes::from(encoded)), wire_size, codec)))
}

/// Actual logical output digest and extent. The provider's stored digests
/// are maintained independently on the incoming stream. The only output is
/// the unpublished final-stage file; no wire stage or whole-file readback.
struct LogicalSink<'a,W:Write>{
    dst:&'a mut W,
    hash:blake3::Hasher,
    size:u64,
}
impl<'a,W:Write> LogicalSink<'a,W>{
    fn new(dst:&'a mut W)->Self{Self{dst,hash:blake3::Hasher::new(),size:0}}
    fn entry(self)->Entry{Entry{kind:"file".into(),hash:self.hash.finalize().to_hex().to_string(),size:self.size,..Entry::default()}}
}
impl<W:Write> Write for LogicalSink<'_,W>{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        let n=self.dst.write(bytes)?;
        self.size=self.size.checked_add(n as u64).ok_or_else(||io::Error::other("Google Drive logical extent overflow"))?;
        self.hash.update(&bytes[..n]);Ok(n)
    }
    fn flush(&mut self)->io::Result<()>{self.dst.flush()}
}

/// Own cleanup between NamedTempFile::keep and the durable apply journal.
pub(super) struct DownloadStage {
    pub(super) name: String,
    pub(super) path: PathBuf,
    pub(super) journaled: bool,
}

impl Drop for DownloadStage {
    fn drop(&mut self) {
        if !self.journaled {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// One validated selected remote generation for a single download attempt.
pub(super) struct DownloadBasis {
    current: Item,
    size: u64,
}
impl DownloadBasis {
    pub(super) fn stored_bytes(&self) -> u64 { self.size }
}
pub(super) fn prepare_download(client:&Client,item:&Item)->Result<DownloadBasis>{
    super::listing::validate_metadata(item)?;
    ensure!(
        valid_id(&item.id)
            && !item.trashed
            && !item.folder()
            && !item.unsupported()
            && (item.sha256_checksum.is_some() || item.md5_checksum.is_some()),
        "expected a downloadable Google Drive file with a checksum"
    );
    let size: u64 = item
        .size
        .as_ref()
        .context("missing Google Drive file size")?
        .parse()?;
    let current = client.get(&item.id)?;
    ensure!(
        current.same(item),
        "Google Drive file changed before download"
    );
    Ok(DownloadBasis{current,size})
}

/// Stream exactly this selected revision into a caller-owned unpublished
/// final output. The caller alone controls its held native identity, ACL,
/// file publication and durable receipt; this function never creates a file.
/// Caller verifies its workspace owner before creating/opening the output.
pub(super) fn download_into<W:Write>(
    client:&Client,w:&Workspace,item:&Item,basis:DownloadBasis,
    display_path:&str,policy_path:&str,previous:&Entry,
    transforms:Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    recorded_codec:Option<&str>,out:&mut W,
)->Result<(Entry,&'static str,cloudsync_base::transfer::FileProgress)>{
    let DownloadBasis{current,size}=basis;
    ensure!(current.same(item),"Google Drive download basis differs");
    let route = format!("/drive/v3/files/{}", item.id);
    let etag = current.etag.as_deref();
    let request = |range: Option<(u64, u64)>| client.send_with_retry(RetryPolicy::Read, || {
        let mut request = client
            .request(Method::GET, &route)?
            .query(&[("alt", "media"), ("supportsAllDrives", "true")])
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(tag) = etag {
            request = request.header(header::IF_MATCH, tag);
        }
        if let Some((start,end))=range {
            request=request.header(header::RANGE,format!("bytes={start}-{end}"));
        }
        Ok(request)
    });
    let mut progress = cloudsync_base::transfer::FileProgress::start(&w.root, display_path, false, size,
        previous.exists().then_some(previous.file_key.as_str()));
    let feedback_path=w.path(policy_path).ok();
    let mut logical=LogicalSink::new(out);
    let mut decoder=cloudsync_base::storage_transforms::LogicalDownloadWriter::new(
        transforms,recorded_codec,feedback_path.as_deref(),policy_path,size,&mut logical)?;
    // The Drive-native wire checksum adapter is also used by uploads.
    // Logical BLAKE3 is measured exactly once on the decoded output, so an
    // ordinary untransformed file does not incur a second BLAKE3 pass.
    let mut wire=super::writes::NativeSent::for_item(item)?;
    let mut consume=|bytes:&[u8]|->Result<()>{
        progress.writer(&mut decoder).write_all(bytes)?;
        wire.update(bytes);Ok(())
    };
    if !cloudsync_base::transfer::try_http_ranges(size,
        |start,end| request(Some((start,end))), &mut consume)? {
        let response=request(None)?;
        ensure!(
            response.status() == StatusCode::OK
                && response.content_length().is_none_or(|n| n == size)
                && raw_identity_encoding(response.headers())
                && raw_content_range_matches(response.headers(),None),
            "unexpected Google Drive media response"
        );
        transfer_chunks(response,size,&mut consume)?;
    }
    wire.verify(item).context("Google Drive download checksum mismatch")?;
    ensure!(
        client.get(&item.id)?.same(item),
        "Google Drive file changed during download"
    );
    // Only after the real stored size, the selected strongest checksum
    // and exact remote version match may shared decode report its result.
    let detected=decoder.finish()?;
    let entry=logical.entry();
    if detected=="plain"{
        ensure!(entry.size==size,"Google Drive plain stored/logical extent differs");
    }
    Ok((entry,detected,progress))
}

/// Ownership of the stage passes to the caller only after both metadata and
/// bytes agree. Workspace::apply verifies the BLAKE3 again before publication,
/// and hard-linking preserves the native remote `modifiedTime` applied below.
pub(super) fn download_decoded(
    client: &Client,
    w: &Workspace,
    item: &Item,
    display_path: &str,
    policy_path: &str,
    previous: &Entry,
    transforms: Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    recorded_codec: Option<&str>,
) -> Result<(DownloadStage, Entry, &'static str, cloudsync_base::transfer::FileProgress)> {
    let basis=prepare_download(client,item)?;
    w.verify()?;
    let stage = tempfile::Builder::new()
        .prefix("google-drive-download-")
        .rand_bytes(32)
        .tempfile_in(&w.work)?;
    let (entry,detected,progress)={
        let mut out=cloudsync_transfer_io::file::Writer::new(stage.as_file(),0)?;
        download_into(client,w,item,basis,display_path,policy_path,previous,transforms,recorded_codec,&mut out)?
    };
    if let Some(modified) = item.modified_time.as_deref().and_then(parse_rfc3339) {
        stage.as_file().set_modified(modified)?;
    }
    cloudsync_transfer_io::file::sync(stage.as_file())?;
    w.verify()?;
    cloudsync_base::model::sync_dir(&w.work)?;
    let leaf = stage
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid download stage name")?
        .to_owned();
    let (_, path) = stage.keep().map_err(|err| err.error)?;
    let stage = DownloadStage {
        name: leaf,
        path,
        journaled: false,
    };
    Ok((stage, entry, detected, progress))
}

/// Compatibility fixture selector; production callers always supply codec
/// policy and use the same single-stage pipeline.
#[cfg(test)]
pub(super) fn download(client:&Client,w:&Workspace,item:&Item,path:&str,previous:&Entry)
    ->Result<(DownloadStage,Entry,cloudsync_base::transfer::FileProgress)>{
    let (stage,entry,_,progress)=download_decoded(client,w,item,path,path,previous,None,None)?;
    Ok((stage,entry,progress))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_without_identity_partial_has_exact_extent_and_preserves_write_errors() {
        let bytes = b"abc";
        let mut output = Vec::new();
        transfer_without_identity(&bytes[..], &mut output, 3, None).unwrap();
        assert_eq!(output, bytes);
        assert!(transfer_without_identity(&bytes[..], io::sink(), 2, None).is_err());
        assert!(transfer_without_identity(&bytes[..], io::sink(), 4, None).is_err());
        assert!(transfer_without_identity(io::empty(), io::sink(), 0, None).is_ok());
        assert!(transfer_without_identity(&bytes[..], io::sink(), 0, None).is_err());
        let mut no_space: &mut [u8] = &mut [];
        assert!(transfer_without_identity(&bytes[..], &mut no_space, 3, None).is_err());
    }

    #[test]
    fn read_without_identity_full_still_requires_strongest_native_checksum() {
        let mut item: Item = serde_json::from_value(serde_json::json!({
            "id":"file","name":"file","mimeType":"application/octet-stream","version":"1",
            "trashed":false,"size":"3",
            "sha256Checksum":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "md5Checksum":"00000000000000000000000000000000"
        })).unwrap();
        let mut output = Vec::new();
        transfer_without_identity(&b"abc"[..], &mut output, 3, Some(&item)).unwrap();
        assert_eq!(output, b"abc");
        assert!(transfer_without_identity(&b"abc"[..], io::sink(), 2, Some(&item)).is_err());
        assert!(transfer_without_identity(&b"abc"[..], io::sink(), 4, Some(&item)).is_err());

        item.sha256_checksum = Some("0".repeat(64));
        item.md5_checksum = Some("900150983cd24fb0d6963f7d28e17f72".into());
        assert!(
            transfer_without_identity(&b"abc"[..], io::sink(), 3, Some(&item)).is_err(),
            "a valid MD5 cannot rescue a selected wrong SHA256"
        );
        item.sha256_checksum = None;
        assert!(transfer_without_identity(&b"abc"[..], io::sink(), 3, Some(&item)).is_ok());
        item.md5_checksum = None;
        let mut destination = Vec::new();
        assert!(transfer_without_identity(&b"abc"[..], &mut destination, 3, Some(&item)).is_err());
        assert!(destination.is_empty(), "missing native checksum rejected before writing");
    }
    #[test]
    fn selected_full_native_checksum_is_strict_and_never_falls_back(){
        use super::super::writes::NativeSent;
        let mut item:Item=serde_json::from_value(serde_json::json!({
            "id":"file","name":"file","mimeType":"application/octet-stream","version":"1",
            "trashed":false,"size":"3","sha256Checksum":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "md5Checksum":"900150983cd24fb0d6963f7d28e17f72"
        })).unwrap();
        let mut selected=NativeSent::for_item(&item).unwrap();
        assert!(matches!(&selected,NativeSent::Sha256(_)));
        selected.update(b"abc");
        let mut missing=item.clone();missing.sha256_checksum=None;
        assert!(selected.verify(&missing).is_err());
        assert_eq!(transfer_selected(&b"abc"[..],io::sink(),3,&item).unwrap(),blake3::hash(b"abc").to_hex().to_string());
        item.sha256_checksum=Some("0".repeat(64));
        assert!(transfer_selected(&b"abc"[..],io::sink(),3,&item).is_err(),"valid MD5 must not rescue a wrong SHA256");
        item.sha256_checksum=None;
        assert!(matches!(NativeSent::for_item(&item).unwrap(),NativeSent::Md5(_)));
        assert!(transfer_selected(&b"abc"[..],io::sink(),3,&item).is_ok());
        item.md5_checksum=None;
        let mut destination=Vec::new();
        assert!(transfer_selected(&b"abc"[..],&mut destination,3,&item).is_err());
        assert!(destination.is_empty());
    }
    #[test]
    fn verifies_exact_length_and_every_supplied_checksum() {
        let mut item: Item = serde_json::from_value(serde_json::json!({
            "id":"file", "name":"file", "mimeType":"text/plain", "version":"1",
            "trashed":false, "size":"3", "md5Checksum":"900150983cd24fb0d6963f7d28e17f72"
        }))
        .unwrap();
        let hashes = transfer(&b"abc"[..], io::sink(), 3).unwrap();
        assert!(hashes.matches(&item));
        item.sha256_checksum = Some("0".repeat(64));
        assert!(!hashes.matches(&item));
        item.sha256_checksum =
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into());
        assert!(hashes.matches(&item));
        item.md5_checksum = None;
        assert!(hashes.matches(&item));
        item.sha256_checksum = None;
        assert!(!hashes.matches(&item));
        assert!(transfer(&b"abc"[..], io::sink(), 2).is_err());
        assert!(transfer(&b"abc"[..], io::sink(), 4).is_err());
        assert!(transfer(io::empty(), io::sink(), 0).is_ok());
    }

    #[test]
    fn local_comparison_keeps_selected_identity_and_stale_source_fence()->Result<()>{
        let d=tempfile::tempdir()?;
        let root=d.path().join("root");fs::create_dir(&root)?;
        fs::write(root.join("file"),b"abc")?;
        let w=Workspace::open(&root,&d.path().join("state"))?;
        let entry=w.inspect("file",None,true)?;
        let mut remote:Item=serde_json::from_value(serde_json::json!({
            "id":"file","name":"file","mimeType":"application/octet-stream","version":"1","trashed":false,
            "size":"3","sha256Checksum":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "md5Checksum":"900150983cd24fb0d6963f7d28e17f72"
        }))?;
        assert!(matches_local(&w,"file",&entry,&remote)?);
        remote.sha256_checksum=Some("0".repeat(64));
        assert!(!matches_local(&w,"file",&entry,&remote)?);
        remote.sha256_checksum=None;
        assert!(matches_local(&w,"file",&entry,&remote)?);
        fs::write(root.join("file"),b"xyz")?;
        assert!(matches_local(&w,"file",&entry,&remote).is_err());
        Ok(())
    }
    #[test]
    fn held_upload_allows_local_edit_and_rejects_stale_scan() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("root");
        std::fs::create_dir(&root)?;
        let w = Workspace::open(&root, &temp.path().join("state"))?;
        let file = root.join("example.bin");
        let original = vec![0xab; 70_000];
        std::fs::write(&file, &original)?;
        let expected = w.inspect("example.bin", None, true)?;
        let stage = snapshot(&w, "example.bin", &expected)?;
        let mut exact = vec![0; original.len()];
        stage.read_block(0, &mut exact)?;
        assert_eq!(exact, original);
        std::fs::write(&file, vec![0xcd; original.len()])?;
        // Two writes within one tick of the clock leave the same time. Then only
        // the digest of the sent bytes tells them apart, see
        // multipart_local_digest_failure_preserves_typed_deferred_across_redaction.
        let later = std::fs::metadata(&file)?.modified()? + std::time::Duration::from_secs(1);
        File::options().write(true).open(&file)?.set_modified(later)?;
        assert!(stage.reader_at(0).is_err(), "edited ordinary source must be deferred, not copied");
        assert!(snapshot(&w, "example.bin", &expected).is_err());
        Ok(())
    }

    #[test]
    fn transfer_retries_interrupted_reads_and_open_ordinary_rejects_dirs() -> Result<()> {
        struct FlakyReader<'a> {
            data: &'a [u8],
            pos: usize,
            interrupted: bool,
        }
        impl Read for FlakyReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
                }
                let n = buf.len().min(self.data.len() - self.pos);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        let mut out = Vec::new();
        let h = transfer(
            FlakyReader {
                data: b"hello",
                pos: 0,
                interrupted: false,
            },
            &mut out,
            5,
        )?;
        assert_eq!(out, b"hello");
        assert_eq!(h.entry.size, 5);

        let dir = tempfile::tempdir()?;
        assert!(open_ordinary_file(dir.path()).is_err());
        Ok(())
    }


    #[test]
    fn strma_stage_preserves_native_link_text() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        fs::create_dir(&root)?;
        let target = dir.path().join("电影 %20%2F");
        fs::write(&target, b"external target")?;
        let link = root.join("video");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &link).context("creating a symbolic link needs Windows developer mode or an administrator")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link)?;
        let name = "video.strma";
        let w = Workspace::open(&root, &dir.path().join("state"))?;
        let entry = w.inspect(name, None, true)?;
        let stage = snapshot(&w, name, &entry)?;
        assert_eq!(stage.projection().unwrap().len() as u64,entry.size);
        assert_eq!(blake3::hash(stage.projection().unwrap()).to_hex().as_str(),entry.hash.as_str());
        assert_eq!(stage.projection().unwrap(), format!("{}\n", target.display()).as_bytes());
        Ok(())
    }

    #[test]
    fn encode_decode_stage_and_record_codec_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        fs::create_dir(&root)?;
        let w = Workspace::open(&root, &dir.path().join("state"))?;
        // Compression is skipped below 5% savings. Exercise both codecs.
        let plain = &b"google drive dynamic transform payload".repeat(32)[..];
        fs::write(root.join("note.txt"), plain)?;
        let local = w.inspect("note.txt", None, true)?;
        let src = snapshot(&w, "note.txt", &local)?;

        let opts = std::collections::BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_encrypt".into(), "true".into()),
            ("transform_crypt_password".into(), "gd-test-passphrase-1234".into()),
        ]);
        let tx = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(
            &opts,
            &std::collections::BTreeMap::new(),
        )?
        .unwrap();
        let (enc, wire_size, codec) = encode_snapshot(&w, &tx, "note.txt", &src, local.size)?.unwrap();
        assert_eq!(codec, "zstd+crypt");

        let item: Item = serde_json::from_value(serde_json::json!({
            "id": "gd1", "name": "note.txt", "mimeType": "text/plain", "version": "1",
            "trashed": false, "parents": ["root"], "size": wire_size.to_string(),
        }))?;
        let mut output=tempfile::Builder::new().prefix("google-drive-download-").rand_bytes(32).tempfile_in(&w.work)?;
        let mut logical=LogicalSink::new(&mut output);
        let mut writer=cloudsync_base::storage_transforms::LogicalDownloadWriter::new(
            Some(&tx),Some(codec),None,"note.txt",wire_size,&mut logical)?;
        let mut offset=0;let mut buf=vec![0;64*1024];
        while offset<wire_size{
            let n=(wire_size-offset).min(buf.len() as u64) as usize;
            enc.read_block(offset,&mut buf[..n])?;writer.write_all(&buf[..n])?;offset+=n as u64;
        }
        let detected=writer.finish()?;
        let dec_entry=logical.entry();
        output.as_file().sync_all()?;
        assert_eq!(detected,"zstd+crypt");
        assert_eq!(dec_entry.size as usize,plain.len());
        assert_eq!(dec_entry.hash,blake3::hash(plain).to_hex().to_string());
        assert_eq!(fs::read(output.path())?,plain);
        let candidates=fs::read_dir(&w.work)?.filter_map(|e|e.ok()).filter(|e|e.file_name().to_string_lossy().starts_with("google-drive-download-")).count();
        assert_eq!(candidates,1,"sole logical output only");

        let record = super::super::Record {
            local: dec_entry,
            remote: item,
            stored_codec: Some(codec.into()),
        };
        let encoded = serde_json::to_string(&record)?;
        let decoded: super::super::Record = serde_json::from_str(&encoded)?;
        assert_eq!(decoded.stored_codec.as_deref(), Some("zstd+crypt"));
        Ok(())
    }
}
