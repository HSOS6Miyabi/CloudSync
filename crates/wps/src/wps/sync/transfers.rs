//! Only transport runs concurrently. The pass owner stages each snapshot and
//! revision, then confirms the result and publishes it on the same thread.
use super::*;

use cloudsync_base::transfer::range_part;
pub(super) struct Upload {
    path: String,
    le: Entry,
    source_path: PathBuf,
    was_wps_placeholder: bool,
    group_id: i64,
    parent_id: i64,
    remote_name: String,
    existing: Option<RemoteNode>,
    source: UploadSource,
    actual_hash: String,
    actual_size: u64,
    upload_revision: UploadRevision,
    transfer:Option<(transfer_intent::Journal,transfer_intent::Source)>,
}

enum HeldLiveInput{
    Logical(fs::File),
    Raw(wps365_sdk::client::ObservedRawWireSha1),
}
enum UploadSource {
    SeedOnly(tempfile::NamedTempFile),
    Live(std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>,HeldLiveInput),
    Projection{root:PathBuf,path:String,bytes:Vec<u8>,file_key:String,raw:Option<wps365_sdk::client::ObservedRawGeneratedSha1>},
}
impl UploadSource {
    fn file(&self)->Result<&fs::File> {match self{Self::SeedOnly(t)=>Ok(t.as_file()),Self::Live(_,HeldLiveInput::Logical(f))=>Ok(f),
        Self::Live(_,HeldLiveInput::Raw(raw))=>Ok(raw.held_file()),Self::Projection{..}=>bail!("projection is an in-memory generated source")}}
    fn raw_sha1_for_equal_update(&self)->Option<&str>{match self{
        Self::Live(_,HeldLiveInput::Raw(raw))=>Some(raw.sha1()),
        Self::Projection{raw:Some(raw),..}=>Some(raw.sha1()),_=>None
    }}
    fn verify(&self)->Result<()> {
        match self{
            Self::Live(s,_)=>s.verify_unchanged()?,
            Self::Projection{root,path,bytes,file_key,..}=>{
                let Some((_,current,entry))=cloudsync_base::links::read_symlink_strm_for_rel(root,path)? else{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())};
                if current!=*bytes||entry.file_key!=*file_key{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
            },
            Self::SeedOnly(_)=>{}
        }
        Ok(())
    }
    fn verify_current_content(&self,size:u64,hash:&str)->Result<()>{
        if let Self::Live(stable,_)=self{
            stable.verify_no_body_content(cloudsync_transfer_io::source::ContentDigest::new(size,blake3::Hash::from_hex(hash)?))?;
        }else{self.verify()?;}
        Ok(())
    }
    fn verify_equal_entry(&self,entry:&Entry,size:u64,hash:&str)->Result<()>{
        let key=match self{
            Self::Live(stable,_)=>stable.legacy_file_key(),
            Self::Projection{file_key,..}=>file_key.as_str(),
            Self::SeedOnly(_)=>return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into()),
        };
        if entry.kind!="file"||entry.size!=size||entry.hash!=hash||entry.file_key.is_empty()||key!=entry.file_key{
            return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
        }
        self.verify_current_content(size,hash)
    }
    fn opener(&self)->Result<std::sync::Arc<dyn Fn()->Result<fs::File>+Send+Sync>>{
        Ok(match self{
            Self::Live(s,_)=>{let s=s.clone();std::sync::Arc::new(move||Ok(s.open_reader()?))},
            Self::SeedOnly(t)=>{let path=t.path().to_owned();std::sync::Arc::new(move||Ok(fs::File::open(&path)?))},
            Self::Projection{..}=>bail!("projection is an in-memory generated source"),
        })
    }
    fn seed_file_mut(&mut self)->Result<&mut fs::File>{
        match self{Self::SeedOnly(t)=>Ok(t.as_file_mut()),_=>bail!("saved-seed upload source mismatch")}
    }
}
#[derive(Debug)]
pub(super) struct PreSendSourceUnavailable;
impl std::fmt::Display for PreSendSourceUnavailable{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("upload source unavailable before submission")}
}
impl std::error::Error for PreSendSourceUnavailable{}
impl Upload {
    fn send(&mut self,client:&WpsClient,progress:Option<&TransferProgress>)->Result<(wps365_sdk::ObservedUploadOutcome,&'static str)>{
        // If admission fails here, no transport has been dispatched.
        if let Some((journal,source))=self.transfer.as_mut(){
            if let Err(error)=self.source.verify(){
                journal.abandon_prepared(source)?;
                return Err(error).context(PreSendSourceUnavailable)
            }
            journal.arm(source)?;
        }
        let result=self.send_transport(client,progress);
        if let Some((journal,source))=self.transfer.as_mut(){
            journal.record_transport(source,&result)?;
        }
        result
    }
    fn send_transport(
        &self,
        client: &WpsClient,
        progress: Option<&TransferProgress>,
    ) -> Result<(wps365_sdk::ObservedUploadOutcome, &'static str)> {
        let Self {
            path,
            group_id,
            parent_id,
            remote_name,
            existing,
            source,
            actual_size,
            actual_hash,
            ..
        } = self;
        source.verify().context(PreSendSourceUnavailable)?;
        let (group_id, parent_id, actual_size) = (*group_id, *parent_id, *actual_size);
        let block_transport_display=existing.is_none()
            && pathless_ordinary_transfer_shortcut(client.transform_active(),client.transform_policy().is_some())
            && actual_size>=20*1024*1024 && progress.is_some();
        let existing=existing.as_ref().map(|n|n.as_file());
        let identity=wps365_sdk::client::LogicalUploadIdentity::from_hex(actual_size,actual_hash).context(PreSendSourceUnavailable)?;
        let result=match source{
            UploadSource::Projection{bytes,raw:Some(raw),..}=>{
                ensure!(raw.logical()==identity,PreSendSourceUnavailable);
                client.upload_generated_memory_b3_with_raw_observation(
                    group_id,parent_id,path,remote_name,bytes,raw,existing.as_ref(),progress,&||source.verify())
            }
            UploadSource::Projection{bytes,..}=>client.upload_generated_memory_b3_observed_with_codec(
                group_id,parent_id,path,remote_name,bytes,identity,existing.as_ref(),progress,&||source.verify()),
            UploadSource::Live(stable,HeldLiveInput::Raw(raw))=>{
                ensure!(raw.logical()==identity,PreSendSourceUnavailable);
                client.upload_ordinary_live_source_b3_with_raw_observation(
                    group_id,parent_id,path,remote_name,stable.shared_source(),raw,existing.as_ref(),progress,block_transport_display,
                    &||source.verify(),source.opener()?,self.was_wps_placeholder)
            }
            _=>client.upload_ordinary_live_source_b3_observed_with_codec(
                group_id,parent_id,path,remote_name,source.file()?,identity,
                existing.as_ref(),progress,block_transport_display,&||source.verify(),source.opener()?,self.was_wps_placeholder),
        };
        result.with_context(||format!("upload {path} to WPS"))
    }
}

fn fetch_verified_ranges(
    client: &WpsClient,
    node: &RemoteNode,
    work: &Path,
    workers: usize,
    progress: Option<&TransferProgress>,
) -> Result<wps365_sdk::B3Download> {
    use protocol_digest::Digest;
    use std::io::{Seek, Write};
    let mut file = tempfile::NamedTempFile::new_in(work)?;
    let mut output=cloudsync_transfer_io::file::Writer::new(file.as_file(),0)?;
    let mut sha = protocol_digest::Sha1::new();
    let mut blake = blake3::Hasher::new();
    let mut received = 0;
    let session = client.range_session(node.group_id,node.id,node.size)?;
    cloudsync_base::transfer::ordered_async_ranges(
        0,
        node.size,
        workers,
        |offset, len| range_part(&session,offset,len,|_|{}),
        |bytes| {
            output.write_all(bytes)?;
            blake.update(bytes);
            sha.update(bytes);
            received += bytes.len() as u64;
            if let Some(cb) = progress {
                cb(received, node.size);
            }
            Ok(())
        },
    )?;
    let sha1 = ::hex::encode(sha.finalize());
    ensure!(
        received == node.size && sha1.eq_ignore_ascii_case(&node.fsha),
        "WPS range download does not match the listed revision"
    );
    drop(output);
    file.flush()?;
    file.as_file().sync_all()?;
    file.rewind()?;
    Ok(wps365_sdk::B3Download {
        file,
        size: received,
        stored_size: received,
        stored_sha1: sha1,
        hash: blake.finalize().to_hex().to_string(),
    })
}

/// Authenticated ordinary WPS Data Pack read request (`Domain::Data` only).
/// Binds the active catalog owner, repo, catalog generation, logical ID,
/// exact `Entry`, exact `PackInfo`, and exact remote WPS file version (`fver`)
/// against the requested `RemoteNode` and workspace relative `path`.
/// Never accepts an unauthenticated raw `entry`/`pack`, never ignores `node`
/// or `path`, and never falls back to `remote_preview_pack` or full-pack downloads.
pub(crate) struct OrdinaryDataPackReadRequest<
    'a,
    O: crate::wps::remote_data_pack::AuthenticatedDataPackSelectionOwner,
    C: cloudsync_formats::immutable_pack::RecordCodec,
> {
    pub(crate) store: &'a crate::wps::remote_data_pack::WpsOrdinaryDataPackStore,
    pub(crate) selection_owner: &'a O,
    pub(crate) codec: &'a C,
    pub(crate) expected_repo_id: &'a str,
    pub(crate) expected_catalog_generation: u64,
    pub(crate) expected_logical_id: &'a str,
    pub(crate) expected_entry: &'a cloudsync_formats::immutable_pack::Entry,
    pub(crate) expected_pack: &'a cloudsync_formats::immutable_pack::PackInfo,
    pub(crate) expected_remote_version: i64,
}

/// Hydrate one exact ordinary WPS Data Pack member through the shared
/// `WpsOrdinaryDataPackStore::hydrate_authenticated_selected_member_to_file`
/// path, verifying catalog/node/path/entry/version/native-target binding
/// strictly BEFORE issuing any HTTP 206 range GET, enforcing full ancestor-chain
/// fences before & after range read, writing directly to a single owned temp
/// file (zero full-pack downloads, zero whole-source secondary copies), and
/// completing an independent post-write disk/inode readback + post-delivery
/// owner fence before returning.
pub(crate) fn hydrate_ordinary_data_pack_member<
    O: crate::wps::remote_data_pack::AuthenticatedDataPackSelectionOwner,
    C: cloudsync_formats::immutable_pack::RecordCodec,
>(
    request: &OrdinaryDataPackReadRequest<'_, O, C>,
    node: &RemoteNode,
    path: &str,
    work: &Path,
    fence: impl Fn() -> Result<()>,
) -> Result<(
    wps365_sdk::B3Download,
    &'static str,
    crate::wps::remote_data_pack::HydratedDiskReadbackProof,
)> {
    ensure!(
        request.expected_entry.identity.domain == cloudsync_formats::immutable_pack::Domain::Data
            && request.expected_pack.domain == cloudsync_formats::immutable_pack::Domain::Data,
        "WPS ordinary data pack hydration strictly rejects Domain::Preview"
    );
    ensure!(
        node.kind == "file"
            && !node.is_root
            && node.path == path
            && node.fver > 0
            && node.fver == request.expected_remote_version
            && node.group_id == request.store.folder_chain().group_id
            && node.parent_id == request.store.folder_chain().object_folder.id
            && node.size == request.expected_pack.len
            && node.fsha.len() == 40
            && node.fsha.bytes().all(|b| b.is_ascii_hexdigit()),
        "WPS ordinary data pack RemoteNode/path/version disagrees with authenticated pack target"
    );
    let expected = crate::wps::remote_data_pack::ExpectedPackedMemberRequest {
        repo_id: request.expected_repo_id.to_owned(),
        catalog_generation: request.expected_catalog_generation,
        logical_path: path.to_owned(),
        logical_id: request.expected_logical_id.to_owned(),
        expected_entry: request.expected_entry.clone(),
        expected_pack: request.expected_pack.clone(),
        expected_native_target: crate::wps::remote_data_pack::WpsNativePackTargetBinding {
            group_id: node.group_id,
            parent_id: node.parent_id,
            file_id: node.id,
            version: node.fver,
            remote_name: node.remote_name.clone(),
            stored_bytes: node.size,
            stored_sha1: node.fsha.to_ascii_lowercase(),
        },
    };
    let hydrated = request
        .store
        .hydrate_authenticated_selected_member_to_file(
            request.selection_owner,
            request.codec,
            &expected,
            work,
            fence,
        )?;
    let disk_readback = hydrated.disk_readback;
    Ok((
        wps365_sdk::B3Download {
            file: hydrated.file,
            size: disk_readback.actual_disk_bytes,
            stored_size: hydrated.stored_size,
            stored_sha1: String::new(),
            hash: disk_readback.actual_disk_blake3.clone(),
        },
        hydrated.codec_tag,
        disk_readback,
    ))
}

/// Dispatch ordinary WPS download/hydration either through an authenticated
/// catalog/node/path/entry/version/native-target bound `Domain::Data` pack
/// member read or the ordinary single-object transfer path.
/// Never falls back from a failed Data Pack read to Preview pack or full-pack fetch.
pub(crate) fn fetch_with_codec_or_data_pack<
    O: crate::wps::remote_data_pack::AuthenticatedDataPackSelectionOwner,
    C: cloudsync_formats::immutable_pack::RecordCodec,
>(
    client: &WpsClient,
    node: &RemoteNode,
    path: &str,
    recorded_codec: Option<&str>,
    work: &Path,
    progress: Option<&TransferProgress>,
    data_pack: Option<&OrdinaryDataPackReadRequest<'_, O, C>>,
    fence: impl Fn() -> Result<()>,
) -> Result<(wps365_sdk::B3Download, &'static str)> {
    if let Some(request) = data_pack {
        let (dl, codec, _proof) =
            hydrate_ordinary_data_pack_member(request, node, path, work, fence)?;
        return Ok((dl, codec));
    }
    fetch_with_codec(client, node, path, recorded_codec, work, progress)
}

/// Explicit writer qualification gate for ordinary WPS Data Packing.
/// Because ordinary WPS currently lacks proven atomic conditional move/CAS,
/// requesting a Data Pack publish fails closed with an explicit HOLD.
pub(crate) fn check_ordinary_data_pack_publish_allowed(pack_requested: bool) -> Result<()> {
    if pack_requested {
        crate::wps::remote_data_pack::require_ordinary_writer_qualified()?;
    }
    Ok(())
}

/// Check a resolved shared processor policy before ordinary WPS upload:
/// if packing is requested for `relative_path`, hold cleanly rather than
/// pretending CAS exists or silently falling back to Preview pack.
pub(crate) fn check_ordinary_data_pack_write_policy(
    policy: &cloudsync_base::processor_policy::Policy,
    relative_path: &str,
) -> Result<()> {
    let eff = policy
        .resolve(policy.binding(), relative_path, true, true)
        .map_err(|e| anyhow!("resolve ordinary WPS processor policy for {relative_path}: {e}"))?;
    check_ordinary_data_pack_publish_allowed(eff.pack)
}

pub(super) fn fetch(
    client: &WpsClient,
    node: &RemoteNode,
    path: &str,
    work: &Path,
    progress: Option<&TransferProgress>,
) -> Result<wps365_sdk::B3Download> {
    Ok(fetch_with_codec(client, node, path, None, work, progress)?.0)
}

pub(super) fn fetch_with_codec(
    client: &WpsClient,
    node: &RemoteNode,
    path: &str,
    recorded_codec: Option<&str>,
    work: &Path,
    progress: Option<&TransferProgress>,
) -> Result<(wps365_sdk::B3Download, &'static str)> {
    if pathless_ordinary_transfer_shortcut(
        client.transform_active(),
        client.transform_policy().is_some(),
    ) && WpsSync::placeholder_eligible(path)
        && recorded_codec.is_none_or(|c| c == "plain")
    {
        let workers = client.transfer_threads(node.size);
        if workers > 1 && node.fsha.len() == 40 && node.fsha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            match fetch_verified_ranges(client, node, work, workers, progress) {
                Err(error) if error.is::<wps365_sdk::client::RangeIgnored>() => {}
                outcome => return outcome.map(|d| (d, "plain")),
            }
        }
        return client
            .download_ordinary_b3_with_listing_progress(
                node.group_id,
                node.id,
                work,
                node.size,
                progress,
            )
            .map(|d| (d, "plain"));
    } else {
        client.download_b3_to_for_path_with_codec_report(
            node.group_id,
            node.id,
            path,
            recorded_codec,
            work,
            progress,
        )
    }
}

#[cfg(all(test,windows))]
#[test]
fn equal_upload_held_proof_rejects_foreign_key_and_actual_same_size_local_change()->Result<()>{
    let dir=tempfile::tempdir()?;
    let path=dir.path().join("ordinary.bin");
    fs::write(&path,b"original")?;
    let stable=cloudsync_base::upload_source::StableUploadSource::open(&path)?;
    let read=stable.open_reader()?;
    let entry=Entry{kind:"file".into(),hash:model::digest(b"original"),size:8,modified:stable.modified_ns(),file_key:stable.legacy_file_key().into(),..Entry::default()};
    let source=UploadSource::Live(std::sync::Arc::new(stable),HeldLiveInput::Logical(read));
    source.verify_equal_entry(&entry,entry.size,&entry.hash)?;
    let mut foreign=entry.clone();foreign.file_key="foreign physical key".into();
    assert!(source.verify_equal_entry(&foreign,foreign.size,&foreign.hash).is_err());
    // Same length, different bytes; the shared read handle must not obstruct
    // the external writer, and the independent final proof must refuse it.
    fs::write(&path,b"modified")?;
    assert!(source.verify_equal_entry(&entry,entry.size,&entry.hash).is_err());
    assert_eq!(fs::read(&path)?,b"modified");
    Ok(())
}

impl WpsSync {
    pub fn set_transfer_limits(&mut self, limits: cloudsync_base::transfer::Limits) -> Result<()> {
        limits.validate()?;
        self.file_parallelism = limits.files;
        self.client
            .set_transfer_schedule(move |size| cloudsync_base::transfer::backoff::current(limits).threads_for(size));
        Ok(())
    }

    pub fn set_parallelism(&mut self, limit: usize) -> Result<()> {
        cloudsync_base::transfer::check_file_parallelism(limit)?;
        self.file_parallelism = limit;
        Ok(())
    }

    fn prepare_upload(
        &mut self,
        path: String,
        is_update: bool,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        representation_pending: &mut bool,
        reviewed: bool,
    ) -> Result<Option<Upload>> {
        let le = local
            .get(&path)
            .cloned()
            .with_context(|| format!("missing local file {path}"))?;
        ensure!(
            le.kind == "file",
            "upload source is not a regular file: {path}"
        );
        // Ordinary WPS Data Pack writer stays explicitly HOLD until provider
        // atomic conditional move/CAS is proven; never silently drop packing or
        // route Domain::Data through Preview pack. Enforce BOTH global family
        // config and any resolved per-path shared processor policy in state.db.
        let pack_requested = self
            .family_config
            .options
            .get("transform_pack")
            .is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "true" | "1" | "on" | "yes"
                )
            });
        check_ordinary_data_pack_publish_allowed(pack_requested)?;
        if let Some(cfg) =
            cloudsync_engine::workspace_policy_state::load_verified_explorer_processor_policy(&self.w.state)?
        {
            check_ordinary_data_pack_write_policy(&cfg.policy, &path)?;
        }
        // The specialized saved-seed test writer has not yet adopted the
        // shared no-copy source/receipt protocol. Refuse new uploads rather
        // than falling back to its former full snapshots/physical archives.
        // Existing historical recovery and download paths are independent.
        ensure!(self.seed_only_scope.is_none(),"saved-seed upload HOLD: no-copy source protocol not yet qualified");
        let source_path = self.w.path(&path)?;
        // A WPS placeholder (clean or locally edited/dirty) may become a
        // clean placeholder again after its content is uploaded. An
        // ordinary local file uploaded in FOD mode must become one too:
        // otherwise Explorer keeps showing the grey pending-sync icon
        // for a file that is already fully synchronized.
        let was_wps_placeholder = self.provider.is_some()
            && cloud::is_placeholder(&source_path)
            && cloud::wps_identity_at(&source_path)?.is_some();
        let (group_id, parent_id, remote_name, existing) =
            match planned_upload_target(&path, is_update, remote.get(&path))? {
                Some(re) => (
                    re.group_id,
                    re.parent_id,
                    re.remote_name.clone(),
                    Some(re.clone()),
                ),
                None => {
                    let (group_id, parent_id) = self.remote_parent_for(&path, local, remote)?;
                    let (_, segment) = split_parent(&path);
                    let stored = self.stored_file_name(segment)?;
                    self.reserve_wire_name(group_id, parent_id, &stored, None)?;
                    (group_id, parent_id, stored, None)
                }
            };
        if self.seed_only_scope.is_some() {
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::OriginalStaging;
        }
        // WPS may coalesce a byte-identical raw update. A real provider SHA1
        // needs an actual local wire observation, but checksumless metadata
        // needs only B3. Select after native source admission, before reading.
        let raw_compare=self.seed_only_scope.is_none()&&Self::placeholder_eligible(&path)
            &&existing.as_ref().is_some_and(|node|node.size==le.size&&
                (if node.fsha.is_empty(){self.client.ordinary_commit_metadata_supported()}else{node.fsha.len()==40&&node.fsha.bytes().all(|b|b.is_ascii_hexdigit())}))
            &&!self.client.resolve_transform_for_path(&path)?.active();
        let mut equal_probe=None;
        let (mut source,actual_hash,actual_size,held_original)=if self.seed_only_scope.is_some(){
            let (t,h,_old_seed_sha,n,held)=self.snapshot_local(&path,&le)?;
            (UploadSource::SeedOnly(t),h,n,held)
        }else if let Some((_,bytes,strm_entry))=cloudsync_base::links::read_symlink_strm_for_rel(&self.w.root,&path)?{
            if strm_entry.size!=le.size||strm_entry.hash!=le.hash||strm_entry.file_key!=le.file_key{
                return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())
            }
            if raw_compare{equal_probe=Some(self.plan_equal_upload_probe(&path,existing.as_ref().context("WPS equal target absent")?,strm_entry.size)?);}
            let raw=if equal_probe.as_ref().is_some_and(upload_confirmation::EqualUploadProbe::needs_sha1){Some(wps365_sdk::client::ObservedRawGeneratedSha1::observe(&bytes)?)}else{None};
            if raw.as_ref().is_some_and(|proof|proof.logical().bytes()!=strm_entry.size||proof.logical().blake3().to_hex().as_str()!=strm_entry.hash){
                return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
            }
            (UploadSource::Projection{root:self.w.root.clone(),path:path.clone(),bytes,file_key:strm_entry.file_key,raw},strm_entry.hash,strm_entry.size,None)
        }else{
            use std::io::Read;
            let stable=if was_wps_placeholder{cloudsync_base::upload_source::StableUploadSource::open_qualified_resident_placeholder(&source_path,&self.w.root)?}else if cloudsync_base::links::is_approved_hardlink(&source_path,&self.w.root){cloudsync_base::upload_source::StableUploadSource::open_approved_hardlink(&source_path,&self.w.root)?}else{cloudsync_base::upload_source::StableUploadSource::open(&source_path)?};
            let synthetic=wps_placeholder_at(&source_path,&path).ok().flatten().is_some_and(|id|id.hash()==le.hash&&id.size==le.size);
            if raw_compare&&!synthetic{
                if stable.len()!=le.size{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                equal_probe=Some(self.plan_equal_upload_probe(&path,existing.as_ref().context("WPS equal target absent")?,stable.len())?);
            }
            let (held,hash,size)=if equal_probe.as_ref().is_some_and(upload_confirmation::EqualUploadProbe::needs_sha1){
                let observed=wps365_sdk::client::ObservedRawWireSha1::observe(stable.shared_source())?;
                let identity=observed.logical();
                (HeldLiveInput::Raw(observed),identity.blake3().to_hex().to_string(),identity.bytes())
            }else{
                let file=stable.open_reader()?;
                let mut input=cloudsync_transfer_io::file::Reader::new(&file,0)?;
                let mut b=vec![0u8;1024*1024];
                let mut proof=cloudsync_transfer_io::source::ContentProofObserver::new(stable.len());
                loop{let got=input.read(&mut b)?;if got==0{break;}proof.observe(&b[..got])?;}
                drop(input);let digest=proof.finish()?.digest();
                (HeldLiveInput::Logical(file),blake3::Hash::from_bytes(digest.blake3).to_hex().to_string(),digest.bytes)
            };
            stable.verify_unchanged()?;
            if size!=stable.len()||size!=le.size||(!synthetic&&hash!=le.hash){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());}
            (UploadSource::Live(std::sync::Arc::new(stable),held),hash,size,None)
        };
        if let (Some(node),Some(probe))=(existing.as_ref(),equal_probe.as_ref()) {
            if self.already_current_upload_held(&path,&le,node,&actual_hash,source.raw_sha1_for_equal_update(),actual_size,probe,
                ||source.verify_equal_entry(&le,actual_size,&actual_hash))? {
                // No request body was consumed: the held source just supplied
                // the independent current identity/content proof, not a third scan.
                self.adopt_equal_file(&path, &le, node, representation_pending)?;
                // No upload took place. Report nothing to transfer history.
                return Ok(None);
            }
        }
        if self.seed_only_scope.is_some() {
            ensure!(
                self.seed_only_upload_original.is_none(),
                "saved-seed original already held"
            );
            self.seed_only_upload_original =
                Some(held_original.context("saved-seed original physical hold unavailable")?);
        }
        if reviewed {
            self.check_conflict_version(
                &path,
                &le,
                existing
                    .as_ref()
                    .context("WPS conflict remote unavailable")?,
            )?;
        }
        source.verify()?;
        let (upload_revision,transfer)=if self.seed_only_scope.is_some(){
            (self.stage_seed_upload_revision(&path,group_id,parent_id,&remote_name,existing.as_ref(),source.seed_file_mut()?,&actual_hash,actual_size)?,None)
        }else{
            let (generation,generated)=match &source{
                UploadSource::Live(stable,_) => (Some(stable.generation_fingerprint()?),false),
                UploadSource::Projection{..}=>(None,true),
                _=>bail!("ordinary WPS source admission changed"),
            };
            let (r,journal,evidence)=self.stage_metadata_upload_revision(&path,&le.file_key,group_id,parent_id,&remote_name,existing.as_ref(),&actual_hash,actual_size,generation,generated,le.modified)?;
            (r,Some((journal,evidence)))
        };
        if let Some(original) = self.seed_only_upload_original.as_mut() {
            original.verify(&source_path, &actual_hash, actual_size)?;
        }
        Ok(Some(Upload {
            path,
            le,
            source_path,
            was_wps_placeholder,
            group_id,
            parent_id,
            remote_name,
            existing,
            source,
            actual_hash,
            actual_size,
            upload_revision,transfer,
        }))
    }

    pub(super) fn apply_upload(
        &mut self,
        path: String,
        is_update: bool,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        start: impl FnOnce() -> Option<TransferProgress>,
        representation_pending: &mut bool,
        reviewed: bool,
    ) -> Result<()> {
        let Some(mut stage) = self.prepare_upload(
            path,
            is_update,
            local,
            remote,
            representation_pending,
            reviewed,
        )?
        else {
            return Ok(());
        };
        let callback = start();
        let progress = callback.as_ref();
        let result = if self.seed_only_scope.is_some() {
            ensure!(
                stage.existing.is_none(),
                "saved-seed upload cannot replace an object"
            );
            self.verify_seed_only_upload_archive(&stage.upload_revision)?;
            self.seed_only_snapshot()?;
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::UploadRequest;
            self.client.upload_seed_only_observed_exact(
                stage.group_id,
                stage.parent_id,
                &stage.remote_name,
                stage.source.seed_file_mut()?,
                stage.actual_size,
                &stage.actual_hash,
                progress,
            ).map(|outcome| (outcome, "plain"))
        } else {
            stage.send(&self.client, progress)
        };
        let (res, actual_codec) = match result {
            Ok((o, c)) => (Ok(o), Some(c)),
            Err(e) => (Err(e), None),
        };
        self.finish_upload(stage, res, actual_codec, representation_pending)
    }

    fn finish_upload(
        &mut self,
        stage: Upload,
        upload_result: Result<wps365_sdk::ObservedUploadOutcome>,
        actual_codec: Option<&str>,
        representation_pending: &mut bool,
    ) -> Result<()> {
        let Upload {
            path,
            le,
            source_path,
            was_wps_placeholder,
            group_id,
            parent_id,
            remote_name,
            existing,
            source,
            actual_hash,
            actual_size,
            upload_revision,mut transfer,
        } = stage;
        let outcome = match upload_result {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(fault) = error.downcast_ref::<wps365_sdk::client::UploadFault>() {
                    use cloudsync_base::transfer::backoff::{pressure, Axis};
                    if matches!(fault.http, 408 | 429 | 502 | 503 | 504)
                        || matches!(fault.reason, "rate-limited" | "storage-timeout" | "connection-reset") {
                        if fault.stage.starts_with("part-") && !self.client.serial_block_uploads()
                            && self.client.transfer_threads(actual_size)>1 {
                            pressure(Axis::Parts,1);
                        } else if self.file_parallelism>1 {
                            pressure(Axis::Files,1);
                        }
                    }
                }
                if self.seed_only_scope.is_none()
                    && transfer.as_ref().is_some_and(|(j,s)|j.phase(s).is_ok_and(|p|
                        p==cloudsync_workspace_state::transfer_intent::TransferPhase::KnownUnpublished))
                {
                    // The SDK has not sent a file commit. No visible
                    // revision can be confirmed, even after a part PUT.
                    self.discard_untransmitted_upload_revision(&upload_revision);
                }
                return Err(error);
            }
        };
        if !self.seed_only_scope.is_some(){
            let (journal,evidence)=transfer.as_ref().context("ordinary WPS transfer authority absent")?;
            ensure!(journal.phase(evidence)?==cloudsync_workspace_state::transfer_intent::TransferPhase::Positive,
                "ordinary WPS actual response identity unknown; preserve durable pending");
        }
        self.client.check_bound_sync_session()?;
        // WPS listings and the baseline describe the stored bytes
        // (compressed/encrypted when transforms are on). The local
        // entry stays plaintext: hash/size below are of the local file.
        let stored_size = outcome.stored_size;
        let stored_sha1 = outcome.stored_sha1.clone();
        ensure!(stored_sha1.len()==40&&stored_sha1.bytes().all(|b|b.is_ascii_hexdigit()),"actual WPS stored-wire SHA1 unavailable; retain unconfirmed upload");
        if self.seed_only_scope.is_none(){
            // Positive observed response is a separate durable stored-wire
            // witness. Logical BLAKE3/size and stored SHA-1/size are distinct;
            // recovery must never compare a transformed body in the wrong domain.
            if let Some(hint)=outcome.commit_identity_hint.as_ref(){
                validate_observed_commit_hint(hint,group_id,parent_id,&remote_name,stored_size,&stored_sha1)?;
                let wire=serde_json::json!({"revision_id":upload_revision.id,"group":group_id,"parent":parent_id,"name":remote_name,
                    "file_id":hint.file_id,"version":hint.version,"size":stored_size,"sha1":stored_sha1,"codec":actual_codec.context("live transfer codec unavailable")?});
                self.db.execute("INSERT INTO wps_meta(key,value) VALUES(?1,?2)",params![format!("upload_wire_v2_{}",upload_revision.id),serde_json::to_string(&wire)?])?;
            }
            let stable=source.verify().and_then(|_| {
                if matches!(&source,UploadSource::Projection{..}){self.ensure_local_unchanged(&path,Some(&le))?;}
                Ok(())
            });
            // Preserve an actual SDK response before HOLD, but the normal
            // strict confirmation below arms it itself (only once).
            if stable.is_err() || !self.client.ordinary_commit_metadata_supported(){
                if let Some(hint)=outcome.commit_identity_hint.as_ref(){
                    validate_observed_commit_hint(hint,group_id,parent_id,&remote_name,stored_size,&stored_sha1)?;
                    UploadAttempt::track_receipt(&self.db,&upload_revision,&le.file_key,hint,&stored_sha1,true)?;
                }
            }
            stable?;
        }
        let mut ordinary_commit_hold = None;
        let uploaded = if self.seed_only_scope.is_some() {
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::UploadRemoteConfirm;
            ensure!(
                existing.is_none() && stored_size == actual_size,
                "saved-seed upload cannot replace or transform an object"
            );
            self.seed_only_confirm_uploaded(
                group_id,
                parent_id,
                &remote_name,
                outcome.commit_identity_hint.as_ref(),
                &actual_hash,
                actual_size,
                &stored_sha1,
            )?
        } else if self.client.ordinary_commit_metadata_supported() {
            // All documented direct/rapid/block SDK paths now preserve
            // the actual raw presence-aware response hint. No reconstruction
            // from request-filled compatibility DTO fields is permitted.
            let hint = outcome.commit_identity_hint.as_ref().context(
                "ordinary commit result identity unavailable; preserve pending revision",
            )?;
            let (file, hold) = self.confirm_ordinary_stable_upload(
                group_id,
                parent_id,
                &remote_name,
                existing.as_ref(),
                hint,
                stored_size,
                &stored_sha1,
                &source_path,
                &le,
                &upload_revision,
            )?;
            ordinary_commit_hold = hold;
            file
        } else {
            // Keep existing alternate/transform path only for an actual
            // positive response identity, never a name-only adoption.
            let hint = outcome.commit_identity_hint.as_ref().context(
                "ordinary commit result identity unavailable; preserve pending revision",
            )?;
            validate_observed_commit_hint(
                hint,
                group_id,
                parent_id,
                &remote_name,
                stored_size,
                &stored_sha1,
            )?;
            ensure!(
                outcome
                    .file
                    .as_ref()
                    .is_some_and(|f| f.id == hint.file_id && f.fver == hint.version),
                "ordinary compatibility DTO identity differs; preserve pending revision"
            );
            // A plain file without a provider checksum is proved by reading
            // this exact version back. Transformed files stay pending.
            let reads_back = actual_codec == Some("plain")
                || !metadata_only_upload_revision(&self.db,&upload_revision.id)?;
            let uploaded = self.find_uploaded(
                group_id,
                parent_id,
                &remote_name,
                existing.as_ref(),
                outcome.file.as_ref(),
                stored_size,
                &stored_sha1,
                reads_back,
            )?;
            let checksum_ok = stored_sha1.len() == 40
                && stored_sha1.bytes().all(|b| b.is_ascii_hexdigit())
                && uploaded.fsha.eq_ignore_ascii_case(&stored_sha1);
            if !checksum_ok {
                ensure!(reads_back,"WPS upload checksum missing; metadata-only revision remains pending for reconciliation");
                self.verify_ambiguous_upload(
                    group_id, parent_id, &path, &remote_name, &uploaded,
                    &actual_hash, actual_size, stored_size, &stored_sha1,
                )
                .context("ordinary alternate upload readback failed; preserve pending revision")?;
            }
            uploaded
        };
        let actual = Entry {
            kind: "file".into(),
            hash: actual_hash,
            size: actual_size,
            modified: le.modified,
            file_key: le.file_key.clone(),
            ..Entry::default()
        };
        if let Some(original) = self.seed_only_upload_original.as_mut() {
            original.verify(&source_path, &actual.hash, actual.size)?;
        }
        if self.seed_only_scope.is_some() {
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::UploadLocalConfirm;
            self.verify_seed_only_upload_archive(&upload_revision)?;
            self.seed_only_diag_revision = SeedOnlyRevisionObservation::Unknown;
        }
        if let Some(held) = ordinary_commit_hold.as_mut() {
            held.verify()?;
        } else if self.seed_only_scope.is_none() {
            source.verify_current_content(actual.size,&actual.hash)?;
            if matches!(&source,UploadSource::Projection{..}){self.ensure_local_unchanged(&path,Some(&le))?;}
        }
        if self.seed_only_scope.is_some(){
            self.confirm_upload_revision(&upload_revision, group_id, uploaded.id, uploaded.fver)?;
        }
        // Shared source lease has completed; CFAPI representation work must not compete with our own read handle.
        drop(source);
        if self.seed_only_scope.is_some() {
            self.seed_only_diag_revision = SeedOnlyRevisionObservation::Confirmed;
        }
        let mut base = Baseline::from_parts(&actual, &uploaded, parent_id);
        base.stored_codec = Some(match actual_codec {
            Some(c) => c.to_owned(),
            None => self.client.codec_tag_for_path(&path)?.to_owned(),
        });
        let completed_revision_id=upload_revision.id.clone();
        base.upload_revision = Some(upload_revision);
        base.group_id = group_id;
        if let Some(provider) = self.provider.as_ref() {
            // The identity describes the local file (plaintext length)
            // while the remote revision comes from the committed listing.
            // Do not gate marking on `uploaded.fsize == actual_size`:
            // that compares stored bytes with local plaintext length and
            // is not a validity condition for marking an uploaded file.
            // FOD is disabled while transparent transforms are active;
            // an ineligible/converted upload is left ordinary below.
            let next = WpsIdentity::new(
                &path,
                group_id,
                uploaded.id,
                uploaded.fver,
                actual_size,
                uploaded.mtime,
                &uploaded.fsha,
            );
            let eligible = WpsSync::placeholder_eligible(&path);
            let use_fod = eligible
                && base.stored_codec.as_deref() == Some("plain")
                && !self.path_effective_transformed(&path)
                && uploaded.fsize >= 0
                && uploaded.fsize as u64 == actual_size
                && next.validate().is_ok()
                && serde_json::to_vec(&next).is_ok_and(|bytes| bytes.len() <= 4096);
            if use_fod {
                match provider.mark(&source_path, &next, &actual) {
                    Ok(()) => {
                        #[cfg(windows)]
                        self.settle_explorer_file(&source_path, &next, &actual.file_key);
                        let synthetic = next.entry();
                        base.hash = synthetic.hash;
                        base.size = synthetic.size;
                        base.local_mtime = synthetic.modified;
                    }
                    Err(error) => {
                        *representation_pending = true;
                        eprintln!("WPS placeholder mark after upload failed for {path}: {error:#}");
                        if was_wps_placeholder || cloud::is_placeholder(&source_path) {
                            if let Err(revert_err) = provider.revert_local(&source_path) {
                                eprintln!("WPS placeholder could not be restored to an ordinary file after upload for {path}: {revert_err:#}");
                            }
                        }
                    }
                }
            } else if eligible {
                // Transformed, entropy-skipped, or oversized-identity files stay
                // fully resident locally, but still receive an in-sync pinned
                // `CloudSync.Resident.v1:<blake3>` placeholder so Explorer shows ✓
                // instead of perpetual blue sync arrows.
                if let Err(error) = cloud::mark_resident_synced(&source_path, &actual) {
                    *representation_pending = true;
                    eprintln!("WPS resident placeholder mark after upload failed for {path}: {error:#}");
                    if was_wps_placeholder {
                        if let Err(revert_err) = provider.revert_local(&source_path) {
                            eprintln!("WPS placeholder could not be restored to an ordinary file after upload for {path}: {revert_err:#}");
                        }
                    }
                }
            } else if was_wps_placeholder || cloud::is_placeholder(&source_path) {
                if let Err(error) = provider.revert_local(&source_path) {
                    *representation_pending = true;
                    eprintln!("WPS placeholder could not be restored to an ordinary file after upload for {path}: {error:#}");
                }
            }
        }
        if self.seed_only_scope.is_some() {
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::UploadBaseline;
            let revision = base
                .upload_revision
                .as_ref()
                .context("saved-seed upload baseline revision unavailable")?;
            self.verify_seed_only_upload_archive(revision)?;
        }
        if let Some(held) = ordinary_commit_hold.as_mut() {
            held.verify()?;
        }
        let durable_verification=if let Some((journal,evidence))=transfer.as_mut(){
            evidence.verify_prior_baseline(&self.db)?;
            let confirmation=serde_json::json!({"kind":"exact-remote-and-local-confirmed",
                "file_id":uploaded.id,"version":uploaded.fver,"group":group_id,"parent":parent_id,
                "name":remote_name,"size":stored_size,"stored_sha1":stored_sha1,
                "baseline":base});
            journal.verified(evidence,&confirmation)?;
            self.confirm_upload_revision(base.upload_revision.as_ref().context("verified upload revision missing")?,group_id,uploaded.id,uploaded.fver)?;
            Some(confirmation)
        }else{None};
        replace_baseline_tree_atomic(&mut self.db, &mut self.baseline, &path, base.clone())?;
        if let Some((journal,evidence))=transfer.as_mut(){
            ensure!(exact_baseline_raw(&self.db,&path)?.as_deref()==Some(serde_json::to_string(&base)?.as_str()),"WPS baseline readback differs before native settlement");
            self.client.settle_confirmed_block_receipt(group_id,parent_id,&remote_name,stored_size,&stored_sha1,uploaded.id,uploaded.fver)?;
            // Verified remains durable if native settlement or projection
            // fails. Re-running SDK settlement is idempotent, not a replay.
            journal.projected(&self.db,evidence,durable_verification.as_ref().context("verification missing")?,&base)?;
        }
        if self.seed_only_scope.is_none(){
            if let Err(e)=self.retire_metadata_upload_source_journal(&completed_revision_id){eprintln!("WPS metadata witness retained: {e:#}");}
        }
        Self::activity(
            &path,
            "uploaded",
            cloudsync_base::sync_protocol::ItemKind::File,
            actual_size,
        );
        Ok(())
    }
}

pub(super) enum Finished {
    AlreadyCurrent(ActionEffects),
    Uploaded(Box<Upload>, Result<(wps365_sdk::ObservedUploadOutcome, &'static str)>),
    Downloaded(wps365_sdk::B3Download, &'static str),
    #[cfg(windows)] ExistingOwnedDownload(Option<TransferProgress>),
}

pub(super) type Window = cloudsync_base::transfer::FileWindow<Action, Finished>;

pub(super) fn independent(
    a: &Action,
    b: &Action,
    local: &Entries,
    remote: &BTreeMap<String, RemoteNode>,
) -> bool {
    let (a, b) = (a.path(), b.path());
    if let (Some(x), Some(y)) = (local.get(a), local.get(b)) {
        if !x.file_key.is_empty() && x.file_key == y.file_key {
            return false;
        }
    }
    if let (Some(x), Some(y)) = (remote.get(a), remote.get(b)) {
        if (x.group_id, x.id) == (y.group_id, y.id) {
            return false;
        }
    }
    let (a, b) = (a.to_lowercase(), b.to_lowercase());
    a != b && !a.starts_with(&format!("{b}/")) && !b.starts_with(&format!("{a}/"))
}

impl WpsSync {
    pub(super) fn submit_file(
        &mut self,
        window: &mut Window,
        action: Action,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        start: impl FnOnce() -> Option<TransferProgress>,
    ) -> Result<()> {
        self.client.check_bound_sync_session()?;
        let path = action.path().to_owned();
        self.require_native_replacement_path_clear(&path)?;
        self.shared_upload_path_clear(&path)?;
        let client = self.client.clone();
        if matches!(action, Action::DownloadFile { .. }) {
            let node = self.resolve_remote_node(remote, &path, "file")?;
            self.require_upload_action_clear(&path,
                node.group_id,
                node.parent_id,
                &node.remote_name,
                node.id,
                None,
            )?;
            self.ensure_local_unchanged(&path, local.get(&path))?;
            if let Some(expected) = local.get(&path) {
                require_ordinary_download_destination(&self.w.path(&path)?, expected)?;
            }
            #[cfg(windows)]
            if local.get(&path).is_some(){
                // Keep the actual owner/replacement journal on coordinator.
                // Other independent absent downloads and uploads remain parallel.
                let progress=start();
                return window.submit(action,move||Ok(Finished::ExistingOwnedDownload(progress)))
            }
            // Nothing is transferred while it is not known whether the local
            // version may be replaced. Asked again right before replacing it.
            if let Some(expected) = local.get(&path) {
                self.own_version_at_stake(&path, expected, &node)?;
            }
            let work = self.w.work.clone();
            let progress = start();
            let recorded_codec = self.baseline.get(&path).and_then(|b| b.stored_codec.clone());
            return window.submit(action, move || {
                client.check_bound_sync_session()?;
                fetch_with_codec_or_data_pack::<
                    crate::wps::remote_data_pack::NoopDataPackSelectionOwner,
                    cloudsync_formats::repository_key_codec::DataPackKeySuite,
                >(
                    &client,
                    &node,
                    &path,
                    recorded_codec.as_deref(),
                    &work,
                    progress.as_ref(),
                    None,
                    || client.check_bound_sync_session(),
                )
                .map(|(dl, codec)| Finished::Downloaded(dl, codec))
            });
        }
        let is_update = matches!(action, Action::UpdateFile { .. });
        ensure!(
            is_update || matches!(action, Action::UploadNew { .. }),
            "invalid WPS transfer"
        );
        let mut effects = ActionEffects::default();
        let stage = self.prepare_upload(
            path,
            is_update,
            local,
            remote,
            &mut effects.representation_pending,
            false,
        )?;
        let progress = stage.as_ref().and_then(|_| start());
        window.submit(action, move || {
            let Some(mut stage) = stage else {
                return Ok(Finished::AlreadyCurrent(effects));
            };
            let outcome = stage.send(&client, progress.as_ref());
            Ok(Finished::Uploaded(Box::new(stage), outcome))
        })
    }

    /// Production ordinary WPS sync/hydrate caller for an authenticated
    /// catalog-selected `Domain::Data` pack member.
    ///
    /// Enforces active `WpsSync` workspace/family/session ownership, selected
    /// folder membership (`self.roots`), clear upload/replacement path fences,
    /// full catalog/node/path/entry/version/native-target binding, full
    /// ancestor-chain verification before & after range read, and independent
    /// post-write disk/inode readback + post-delivery owner fence.
    #[allow(dead_code)]
    pub(super) fn hydrate_authenticated_data_pack_member_for_path<
        O: crate::wps::remote_data_pack::AuthenticatedDataPackSelectionOwner,
        C: cloudsync_formats::immutable_pack::RecordCodec,
    >(
        &self,
        path: &str,
        node: &RemoteNode,
        expected_local: Option<&Entry>,
        request: &OrdinaryDataPackReadRequest<'_, O, C>,
    ) -> Result<(
        wps365_sdk::B3Download,
        &'static str,
        crate::wps::remote_data_pack::HydratedDiskReadbackProof,
    )> {
        self.processor_family.cloudsync()?;
        self.processor_family
            .verify_workspace(&self.w, &self.family_config)?;
        self.client.check_bound_sync_session()?;
        ensure!(
            self.seed_only_scope.is_none(),
            "ordinary WPS Data Pack hydration refuses saved-seed mode"
        );
        self.require_native_replacement_path_clear(path)?;
        self.shared_upload_path_clear(path)?;
        self.require_upload_action_clear(
            path,
            node.group_id,
            node.parent_id,
            &node.remote_name,
            node.id,
            None,
        )?;
        self.ensure_local_unchanged(path, expected_local)?;
        let selected = request.store.binding();
        ensure!(
            self.roots.iter().any(|r| {
                r.group_id == selected.group_id && r.folder_id == selected.selected_folder_id
            }),
            "WPS ordinary data pack selected folder is not registered in this WpsSync owner"
        );
        let db_binding: String =
            self.db
                .query_row("SELECT value FROM wps_meta WHERE key='binding'", [], |r| {
                    r.get(0)
                })?;
        ensure!(
            db_binding.len() == 64
                && db_binding
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
            "WPS ordinary data pack sync owner DB binding unavailable"
        );
        let client = self.client.clone();
        hydrate_ordinary_data_pack_member(request, node, path, &self.w.work, || {
            client.check_bound_sync_session()?;
            self.processor_family
                .verify_workspace(&self.w, &self.family_config)?;
            self.ensure_local_unchanged(path, expected_local)?;
            Ok(())
        })
    }

    pub(super) fn complete_file(
        &mut self,
        ready: Finished,
        action: Action,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        effects: &mut ActionEffects,
    ) -> Result<()> {
        match ready {
            Finished::AlreadyCurrent(done) => {
                *effects = done;
                Ok(())
            }
            Finished::Uploaded(stage, outcome) => {
                let (res, codec) = match outcome {
                    Ok((o, c)) => (Ok(o), Some(c)),
                    Err(e) => (Err(e), None),
                };
                self.finish_upload(*stage, res, codec, &mut effects.representation_pending)
            }
            #[cfg(windows)]
            Finished::ExistingOwnedDownload(progress)=>{
                self.apply_download_with_progress(action.path(),remote,local.get(action.path()),
                    progress.as_ref(),&mut effects.created_feedback_id,false,None)
            }
            Finished::Downloaded(file, codec) => {
                self.client.check_bound_sync_session()?;
                let path = action.path();
                self.apply_download_with_progress(
                    path,
                    remote,
                    local.get(path),
                    None,
                    &mut effects.created_feedback_id,
                    false,
                    Some((file, codec)),
                )
            }
        }
    }
}

#[cfg(test)]
mod ordinary_data_pack_transfer_tests {
    use super::*;

    #[test]
    fn wps_transfers_ordinary_data_pack_writer_gate_holds_and_policy_check_enforces() -> Result<()> {
        assert!(check_ordinary_data_pack_publish_allowed(false).is_ok());
        let hold = check_ordinary_data_pack_publish_allowed(true)
            .expect_err("ordinary WPS data pack writer must HOLD");
        assert!(hold.to_string().contains("HOLD"));
        let gc_hold = crate::wps::remote_data_pack::require_ordinary_gc_qualified()
            .expect_err("ordinary WPS data pack physical GC must HOLD");
        assert!(gc_hold.to_string().contains("HOLD"));

        let binding = cloudsync_base::allow_roots::Binding::new("wps-ordinary", "t-state", "t-root")
            .map_err(|_| anyhow!("binding"))?;
        let policy_off = cloudsync_base::processor_policy::Policy::new(
            binding.clone(),
            cloudsync_base::processor_policy::Effective::default(),
            vec![],
        )
        .map_err(|e| anyhow!("{e}"))?;
        assert!(check_ordinary_data_pack_write_policy(&policy_off, "Docs/file.txt").is_ok());

        let policy_pack = cloudsync_base::processor_policy::Policy::new(
            binding,
            cloudsync_base::processor_policy::Effective {
                pack: true,
                ..cloudsync_base::processor_policy::Effective::default()
            },
            vec![],
        )
        .map_err(|e| anyhow!("{e}"))?;
        let err = check_ordinary_data_pack_write_policy(&policy_pack, "Docs/file.txt")
            .expect_err("pack=true policy must HOLD on ordinary WPS");
        assert!(err.to_string().contains("HOLD"));
        Ok(())
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[test]
    fn wps_transfers_prod_caller_binds_catalog_node_path_version_and_rejects_stale_or_foreign_before_get(
    ) -> Result<()> {
        use crate::wps::remote_data_pack::tests::{
            new_anchor_store, setup_mini_fixture, FixtureSelectionOwner,
        };
        use crate::wps::remote_data_pack::{
            AuthenticatedDataPackSelection, DataPackAnchorMode, WpsNativePackTargetBinding,
            WpsOrdinaryDataPackStore, DEFAULT_MAX_MEMBER_RANGE_BYTES,
        };
        use std::cell::{Cell, RefCell};

        let fx = setup_mini_fixture()?;
        let (_dir, mut anchor_store) = new_anchor_store()?;
        let store = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            &mut anchor_store,
            &fx.workspace_scope,
            DataPackAnchorMode::InitialRegistration,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )?;
        let work = tempfile::tempdir()?;
        let repo_id = blake3::hash(b"prod-caller-repo").to_hex().to_string();
        let path = "Docs/item.bin";
        let logical_id = blake3::hash(path.as_bytes()).to_hex().to_string();
        let node = RemoteNode {
            path: path.into(),
            group_id: fx.pack_ref.group,
            id: fx.pack_ref.id,
            parent_id: fx.pack_ref.parent,
            kind: "file".into(),
            remote_name: fx.pack_ref.name.clone(),
            size: fx.pack_ref.bytes,
            mtime: 1_766_900_000,
            fver: fx.pack_ref.version,
            fsha: fx.pack_ref.sha1.clone(),
            is_root: false,
        };
        let valid_selection = AuthenticatedDataPackSelection {
            repo_id: repo_id.clone(),
            catalog_generation: 3,
            catalog_seal_digest: blake3::hash(b"cat-seal-3").to_hex().to_string(),
            baseline_seal_digest: blake3::hash(b"base-seal-3").to_hex().to_string(),
            owner_incarnation: blake3::hash(b"owner-inc-3").to_hex().to_string(),
            live_path: path.into(),
            origin_path: path.into(),
            introduced_catalog_generation: 1,
            pack_manifest_generation: 1,
            sealed_manifest_digest: fx.sealed_manifest_digest.clone(),
            expected_native_target: WpsNativePackTargetBinding {
                group_id: node.group_id,
                parent_id: node.parent_id,
                file_id: node.id,
                version: node.fver,
                remote_name: node.remote_name.clone(),
                stored_bytes: node.size,
                stored_sha1: node.fsha.clone(),
            },
            entry: fx.entry.clone(),
            pack: fx.pack.clone(),
        };
        let owner = FixtureSelectionOwner {
            selected: RefCell::new(Some(valid_selection.clone())),
            calls: Cell::new(0),
            retire_after: Cell::new(None),
        };
        let req = OrdinaryDataPackReadRequest {
            store: &store,
            selection_owner: &owner,
            codec: &fx.codec,
            expected_repo_id: &repo_id,
            expected_catalog_generation: 3,
            expected_logical_id: &logical_id,
            expected_entry: &fx.entry,
            expected_pack: &fx.pack,
            expected_remote_version: node.fver,
        };

        // 1. Positive production caller hydration succeeds with verified disk/inode readback!
        fx.server.clear_storage_log();
        let (dl, codec_tag, proof) =
            hydrate_ordinary_data_pack_member(&req, &node, path, work.path(), || Ok(()))?;
        assert_eq!(codec_tag, "crypt");
        assert_eq!(dl.size, fx.plain.len() as u64);
        assert_eq!(dl.hash, fx.entry.identity.plain_digest);
        assert_eq!(proof.actual_disk_bytes, fx.plain.len() as u64);
        assert_eq!(proof.actual_disk_blake3, fx.entry.identity.plain_digest);
        assert!(!proof.physical_inode_id.is_empty());
        assert_eq!(std::fs::read(dl.file.path())?, fx.plain);

        // 2. Wrong path -> rejected STRICTLY BEFORE any HTTP storage GET!
        fx.server.clear_storage_log();
        assert!(hydrate_ordinary_data_pack_member(
            &req,
            &node,
            "Docs/other.bin",
            work.path(),
            || Ok(())
        )
        .is_err());
        assert!(fx.server.storage_log().is_empty());

        // 3. Foreign valid member from the SAME authenticated manifest (Docs/sibling.bin)
        //    substituted under Docs/item.bin -> rejected STRICTLY BEFORE any HTTP storage GET!
        let foreign_req = OrdinaryDataPackReadRequest {
            expected_entry: &fx.sibling_entry,
            expected_pack: &fx.sibling_pack,
            ..req
        };
        let foreign_node = RemoteNode {
            path: path.into(),
            group_id: fx.sibling_pack_ref.group,
            id: fx.sibling_pack_ref.id,
            parent_id: fx.sibling_pack_ref.parent,
            kind: "file".into(),
            remote_name: fx.sibling_pack_ref.name.clone(),
            size: fx.sibling_pack_ref.bytes,
            mtime: 1_766_900_000,
            fver: fx.sibling_pack_ref.version,
            fsha: fx.sibling_pack_ref.sha1.clone(),
            is_root: false,
        };
        fx.server.clear_storage_log();
        assert!(hydrate_ordinary_data_pack_member(
            &foreign_req,
            &foreign_node,
            path,
            work.path(),
            || Ok(())
        )
        .is_err());
        assert!(fx.server.storage_log().is_empty());

        // 4. Stale catalog generation -> rejected STRICTLY BEFORE any HTTP storage GET!
        let stale_req = OrdinaryDataPackReadRequest {
            expected_catalog_generation: 2,
            ..req
        };
        fx.server.clear_storage_log();
        assert!(
            hydrate_ordinary_data_pack_member(&stale_req, &node, path, work.path(), || Ok(()))
                .is_err()
        );
        assert!(fx.server.storage_log().is_empty());

        // 5. Wrong remote version (`node.fver`) -> rejected STRICTLY BEFORE any HTTP storage GET!
        let mut wrong_ver_node = node.clone();
        wrong_ver_node.fver += 1;
        fx.server.clear_storage_log();
        assert!(hydrate_ordinary_data_pack_member(
            &req,
            &wrong_ver_node,
            path,
            work.path(),
            || Ok(())
        )
        .is_err());
        assert!(fx.server.storage_log().is_empty());

        // 6. Catalog owner retires mid-hydration (before post-delivery fence) -> rejected!
        owner.calls.set(0);
        owner.retire_after.set(Some(3));
        assert!(
            hydrate_ordinary_data_pack_member(&req, &node, path, work.path(), || Ok(())).is_err()
        );
        owner.retire_after.set(None);
        owner.calls.set(0);

        // 7. Same-account ancestor move before hydration -> rejected BEFORE any HTTP storage GET!
        fx.server
            .state
            .lock()
            .unwrap()
            .folders
            .get_mut(&fx.scope.root)
            .unwrap()
            .parent_id = fx.foreign_folder_id;
        fx.server.clear_storage_log();
        assert!(
            hydrate_ordinary_data_pack_member(&req, &node, path, work.path(), || Ok(())).is_err()
        );
        assert!(fx.server.storage_log().is_empty());
        Ok(())
    }
}
