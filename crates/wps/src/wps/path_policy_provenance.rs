//! Future WPS per-path codec provenance model. No caller, index migration,
//! provider request, workspace activation or namespace mutation is included.
//! Typed records are not authority merely because they deserialize. The
//! eventual owner must hold its exact workspace/index and source/readback
//! stages, qualify the server identity and commit the receipt atomically.
//! These helpers only verify exact observations and the current rule binding.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use protocol_digest::{Digest, Sha1};
use std::io::{Read, Seek, SeekFrom, Write};
use wps365_sdk::{BoundedDecodeBudget, TransformEffectiveV2, TransformPolicyV2};

pub(crate) const INDEX_BINDING_KEY: &str = "path_policy_provenance_v1";

fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Exact post-authentication canonical root projection for the first
/// prospective single-root workspace. This does not authenticate by itself:
/// the future host must construct it from its actual held scope_binding and
/// prepare_active_root_displays result, never a config draft or stored receipt.
/// Deliberately separate from the old account/numeric root index hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FreshScopeProjection {
    scope_digest: String,
    group_id: i64,
    folder_id: i64,
    display: String,
}
impl FreshScopeProjection {
    pub(crate) fn from_observed_root(scope_digest: &str, group_id: i64, folder_id: i64, display: &str) -> Result<Self> {
        ensure!(lower_hex(scope_digest,64) && group_id > 0 && folder_id >= 0,
            "invalid WPS fresh root identity");
        ensure!(cloudsync_base::model::valid_path(display) && !display.contains('/') && !display.contains('\\')
            && !display.chars().any(|c|c.is_control()) && !display.eq_ignore_ascii_case(cloudsync_base::model::WORK),
            "invalid WPS exact canonical root display");
        Ok(Self { scope_digest:scope_digest.into(), group_id, folder_id, display:display.into() })
    }
    pub(crate) fn scope_digest(&self) -> &str { &self.scope_digest }
    pub(crate) fn group_id(&self) -> i64 { self.group_id }
    pub(crate) fn folder_id(&self) -> i64 { self.folder_id }
    pub(crate) fn display(&self) -> &str { &self.display }
    pub(crate) fn verify_projected_path(&self, path: &str, remote: &RemoteStamp) -> Result<()> {
        self.require_path(path, remote)
    }
    fn require_path(&self, path: &str, remote: &RemoteStamp) -> Result<()> {
        let (root, tail) = path.split_once('/').context("WPS projected file outside fresh root")?;
        ensure!(root == self.display && !tail.is_empty() && remote.group_id == self.group_id,
            "WPS projected root identity changed");
        // First prospective path format deliberately accepts only unaliased
        // exact raw UTF-8 names. A later alias/name-cipher projection needs
        // its own independently qualified mapping, not a guessed translation.
        let components: Vec<&str> = tail.split('/').collect();
        ensure!(components.len() <= 129 && !components.iter().any(|s|s.is_empty())
            && remote.parents.len() + 1 == components.len() && components.last() == Some(&remote.name.as_str()),
            "WPS exact projected leaf or ancestor count changed");
        let mut previous = self.folder_id;
        let mut seen = std::collections::BTreeSet::from([self.folder_id]);
        for (name, parent) in components.iter().zip(remote.parents.iter()) {
            ensure!(parent.group_id == self.group_id && parent.parent_id == previous
                && parent.folder_id > 0 && parent.version >= 0 && parent.kind == "dir"
                && *name == parent.name && seen.insert(parent.folder_id),
                "WPS exact rooted folder chain changed or has an alias/cycle");
            previous = parent.folder_id;
        }
        ensure!(remote.parent_id == previous && !seen.contains(&remote.file_id),
            "WPS exact projected leaf parent changed");
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyIndexBinding {
    schema: u8,
    scope_digest: String,
    policy_fingerprint: String,
    projection: FreshScopeProjection,
}

impl PolicyIndexBinding {
    pub(crate) fn new(scope: &FreshScopeProjection, policy: &TransformPolicyV2) -> Result<Self> {
        let checked = FreshScopeProjection::from_observed_root(&scope.scope_digest,scope.group_id,scope.folder_id,&scope.display)?;
        let policy_fingerprint = policy.fingerprint().context("active WPS path-policy required")?;
        ensure!(lower_hex(&policy_fingerprint, 64), "invalid WPS path-policy fingerprint");
        Ok(Self { schema: 1, scope_digest: scope.scope_digest.clone(), policy_fingerprint, projection:checked })
    }
    pub(crate) fn policy_fingerprint(&self) -> &str { &self.policy_fingerprint }
    fn require_current(&self, current_scope: &FreshScopeProjection, policy: &TransformPolicyV2) -> Result<()> {
        ensure!(*self == Self::new(current_scope, policy)?, "WPS path-policy binding or root projection changed or unqualified");
        Ok(())
    }
}
/// Ordered root-child to leaf-parent observations from the current
/// authenticated listing walk. A deserialized record is not authority: the
/// future owner must re-observe the complete chain before publication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ParentStamp {
    pub(crate) group_id: i64,
    pub(crate) parent_id: i64,
    pub(crate) folder_id: i64,
    pub(crate) version: i64,
    pub(crate) kind: String,
    pub(crate) name: String,
}

/// Exact provider object revision observation, not a path guess or a
/// storage-ticket capability. The caller normalizes provider SHA-1 to lower
/// hex only after independently qualifying exact listing identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoteStamp {
    pub(crate) group_id: i64,
    pub(crate) parent_id: i64,
    pub(crate) file_id: i64,
    pub(crate) version: i64,
    pub(crate) name: String,
    pub(crate) stored_size: u64,
    pub(crate) stored_sha1: String,
    pub(crate) parents: Vec<ParentStamp>,
}
impl RemoteStamp {
    fn validate(&self) -> Result<()> {
        ensure!(self.group_id > 0 && self.parent_id >= 0 && self.file_id > 0 && self.version > 0,
            "invalid WPS path-policy object revision identity");
        ensure!(!self.name.is_empty() && !self.name.chars().any(|c| c.is_control())
            && !self.name.contains('/') && !self.name.contains('\\'),
            "invalid WPS exact remote object name");
        ensure!(lower_hex(&self.stored_sha1, 40), "invalid WPS stored SHA-1 observation");
        Ok(())
    }
}

/// Independently observed exact stored bytes. Only this wire domain has a
/// WPS listing SHA-1 protocol requirement; logical content is BLAKE3-only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StreamIdentity {
    size: u64,
    blake3: String,
    sha1: String,
}
impl StreamIdentity {
    pub(crate) fn new_checked(size: u64, blake3: String, sha1: String) -> Result<Self> {
        let s = Self { size, blake3, sha1 };
        s.validate()?;
        Ok(s)
    }
    pub(crate) fn size(&self) -> u64 { self.size }
    pub(crate) fn blake3(&self) -> &str { &self.blake3 }
    pub(crate) fn sha1(&self) -> &str { &self.sha1 }
    /// Raw source and stored wire are the very same bytes; reuse the BLAKE3
    /// and extent already observed, not another source hash.
    pub(crate) fn logical(&self) -> LogicalIdentity {
        LogicalIdentity { size:self.size,blake3:self.blake3.clone(),legacy_sha1:None }
    }
    fn validate(&self) -> Result<()> {
        ensure!(lower_hex(&self.blake3, 64) && lower_hex(&self.sha1, 40), "invalid WPS stream digest");
        Ok(())
    }
    /// Reads exactly the caller-qualified extent plus one EOF probe with a
    /// fixed 64 KiB buffer. The future stage owner must retain its same
    /// immutable file handle/root and enforce quota; this is no path reopen.
    pub(crate) fn observe<R: Read + Seek>(held: &mut R, expected_size: u64) -> Result<Self> {
        held.seek(SeekFrom::Start(0))?;
        let observed=Self::observe_from_start(held,expected_size)?;
        held.seek(SeekFrom::Start(0))?;
        Ok(observed)
    }
    /// Positional IOCP readers are freshly created at offset zero and do
    /// not implement Seek. Preserve the same full digest/extent/EOF proof.
    pub(crate) fn observe_from_start<R:Read>(held:&mut R,expected_size:u64)->Result<Self>{
        let (blake3,sha1)=observe_extent(held,expected_size,true)?;
        Self::new_checked(expected_size,blake3,sha1.context("WPS wire SHA1 absent")?)
    }
    fn matches_listing(&self, remote: &RemoteStamp) -> Result<()> {
        self.validate()?;
        remote.validate()?;
        ensure!(self.size == remote.stored_size && self.sha1 == remote.stored_sha1,
            "WPS stored extent or listing digest differs");
        Ok(())
    }
}

// Exact bounded same-stream observation. The SHA engine is instantiated
// only for stored wire, never for decoded logical content.
fn observe_extent<R:Read>(input:&mut R,size:u64,stored_wire:bool)->Result<(String,Option<String>)>{
    let mut b3=blake3::Hasher::new();
    let mut sha1=stored_wire.then(Sha1::new);
    let mut remaining=size;
    let mut buffer=[0u8;64*1024];
    while remaining!=0{
        let count=remaining.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..count]).context("WPS held stream shorter than expected")?;
        b3.update(&buffer[..count]);
        if let Some(h)=&mut sha1{h.update(&buffer[..count]);}
        remaining-=count as u64;
    }
    let mut tail=[0u8;1];
    ensure!(input.read(&mut tail)?==0,"WPS held stream longer than expected");
    Ok((b3.finalize().to_hex().to_string(),sha1.map(|h|::hex::encode(h.finalize()))))
}

/// Strong CS-owned logical content identity. The historical v1 clear SHA1
/// field is accepted only as versioned historical evidence; it is never
/// calculated or required for a new logical observation. Exact existing v1
/// records still require the same authenticated binding, wire and BLAKE3
/// proofs and are not rewritten on lookup.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct LogicalIdentity{
    size:u64,
    blake3:String,
    #[serde(default,rename="sha1",skip_serializing_if="Option::is_none")]
    legacy_sha1:Option<String>,
}
impl LogicalIdentity{
    pub(crate) fn new_checked(size:u64,blake3:String)->Result<Self>{
        let id=Self{size,blake3,legacy_sha1:None};id.validate()?;Ok(id)
    }
    pub(crate) fn size(&self)->u64{self.size}
    pub(crate) fn blake3(&self)->&str{&self.blake3}
    pub(crate) fn legacy_sha1(&self)->Option<&str>{self.legacy_sha1.as_deref()}
    fn validate(&self)->Result<()>{
        ensure!(lower_hex(&self.blake3,64)&&self.legacy_sha1.as_deref().is_none_or(|h|lower_hex(h,40)),
            "invalid WPS logical digest evidence");
        Ok(())
    }
    fn same_content(&self,other:&Self)->bool{self.size==other.size&&self.blake3==other.blake3}
    fn without_legacy(&self)->Self{Self{size:self.size,blake3:self.blake3.clone(),legacy_sha1:None}}
    pub(crate) fn observe<R:Read+Seek>(held:&mut R,size:u64)->Result<Self>{
        held.seek(SeekFrom::Start(0))?;
        let observed=Self::observe_from_start(held,size)?;
        held.seek(SeekFrom::Start(0))?;
        Ok(observed)
    }
    pub(crate) fn observe_from_start<R:Read>(held:&mut R,size:u64)->Result<Self>{
        let (blake3,unused)=observe_extent(held,size,false)?;
        debug_assert!(unused.is_none());
        Self::new_checked(size,blake3)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathPolicyReceipt {
    schema: u8,
    binding: PolicyIndexBinding,
    // Exact projected workspace path, not a filename/decryption alias.
    path: String,
    effective: TransformEffectiveV2,
    remote: RemoteStamp,
    wire: StreamIdentity,
    clear: LogicalIdentity,
}

fn effective(policy: &TransformPolicyV2, path: &str) -> Result<TransformEffectiveV2> {
    ensure!(cloudsync_base::model::valid_path(path), "invalid WPS workspace path for codec provenance");
    policy.resolve(path)
}

impl PathPolicyReceipt {
    pub(crate) fn binding(&self) -> &PolicyIndexBinding { &self.binding }
    pub(crate) fn path(&self) -> &str { &self.path }
    pub(crate) fn effective(&self) -> &TransformEffectiveV2 { &self.effective }
    pub(crate) fn remote(&self) -> &RemoteStamp { &self.remote }
    pub(crate) fn wire(&self) -> &StreamIdentity { &self.wire }
    pub(crate) fn clear(&self) -> &LogicalIdentity { &self.clear }
    /// Build a candidate index receipt from independently observed committed
    /// remote wire and logical source stages. Caller must establish those
    /// observations and commit only with the exact owned baseline transaction.
    pub(crate) fn candidate(
        binding: PolicyIndexBinding, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str,
        remote: RemoteStamp, wire: StreamIdentity, clear: LogicalIdentity,
    ) -> Result<Self> {
        binding.require_current(scope, policy)?;
        scope.require_path(path, &remote)?;
        wire.matches_listing(&remote)?;
        clear.validate()?;
        ensure!(clear.legacy_sha1.is_none(),"new WPS logical identity must not contain an old SHA1");
        let effective = effective(policy, path)?;
        if !effective.active() {
            ensure!(wire.logical().same_content(&clear), "raw WPS wire and logical digest differ");
        }
        Ok(Self { schema: 2, binding, path: path.into(), effective, remote, wire, clear })
    }
    /// Requalify an exact current path/revision against the retained receipt
    /// and current authenticated scope+policy before opening a download.
    pub(crate) fn validate_current(
        &self, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str, remote: &RemoteStamp,
    ) -> Result<()> {
        ensure!(matches!((self.schema,self.clear.legacy_sha1.is_some()),(1,true)|(2,false)),
            "unknown/mixed WPS logical receipt schema; retained");
        ensure!(self.path == path && self.remote == *remote,
            "WPS path-policy object or receipt identity changed");
        self.binding.require_current(scope, policy)?;
        scope.require_path(path, remote)?;
        ensure!(self.effective == effective(policy, path)?, "WPS path-policy codec changed");
        self.wire.matches_listing(remote)?;
        self.clear.validate()?;
        if !self.effective.active() {
            ensure!(self.wire.logical().same_content(&self.clear)
                &&self.clear.legacy_sha1.as_deref().is_none_or(|old|old==self.wire.sha1()),
                "raw WPS wire and logical digest differ");
        }
        Ok(())
    }
    /// Before decoding, verify the independently read stored body with both
    /// strong BLAKE3 and the listing SHA-1. No raw fallback on failure.
    pub(crate) fn verify_wire<R: Read + Seek>(
        &self, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str, current: &RemoteStamp, held: &mut R,
    ) -> Result<()> {
        self.validate_current(scope, policy, path, current)?;
        ensure!(StreamIdentity::observe(held, self.wire.size)? == self.wire,
            "WPS held wire digest differs from codec provenance");
        Ok(())
    }
    /// After decoding the same verified wire into a private held output, verify
    /// the complete logical stream before any publication. The caller must
    /// requalify the remote revision and workspace lease at publication.
    pub(crate) fn verify_logical<R: Read + Seek>(
        &self, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str, current: &RemoteStamp, held: &mut R,
    ) -> Result<()> {
        self.validate_current(scope, policy, path, current)?;
        ensure!(LogicalIdentity::observe(held, self.clear.size)?.same_content(&self.clear),
            "WPS decoded logical digest differs from codec provenance");
        Ok(())
    }
    /// Same complete logical proof for a freshly positioned reader over the
    /// caller-held final inode. No reopen or unchecked cursor reset.
    pub(crate) fn verify_logical_from_start<R:Read>(
        &self,scope:&FreshScopeProjection,policy:&TransformPolicyV2,path:&str,current:&RemoteStamp,held:&mut R,
    )->Result<()> {
        self.validate_current(scope,policy,path,current)?;
        ensure!(LogicalIdentity::observe_from_start(held,self.clear.size)?.same_content(&self.clear),
            "WPS decoded logical digest differs from codec provenance");Ok(())
    }
    /// Combined bounded decode proof for the same caller-held wire reader and
    /// fresh private output stage. Does not publish or alter a destination
    /// path. The owner must provide immutable deny-write wire and private
    /// cleared spill/output handles, retain custody, and recheck current
    /// catalog/provider/namespace before any actual publication.
    pub(crate) fn verify_decode_private<R: Read + Seek, W: Read + Write + Seek>(
        &self, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str, current: &RemoteStamp,
        wire: &mut R, plain: &mut W, spill: Option<&mut std::fs::File>, mut budget: BoundedDecodeBudget,
    ) -> Result<()> {
        self.verify_wire(scope, policy, path, current, wire)?;
        ensure!(self.wire.size <= budget.max_cipher_bytes && self.clear.size <= budget.max_decoded_bytes
            && self.wire.size.checked_add(self.clear.size).is_some_and(|n| n <= budget.max_peak_bytes),
            "WPS verified decode exceeds caller stage budget");
        ensure!(plain.seek(SeekFrom::End(0))? == 0, "WPS proof output stage must be fresh");
        plain.seek(SeekFrom::Start(0))?;
        budget.max_decoded_bytes = self.clear.size;
        let count = if let Some(transform) = policy.transform_for_path(path)? {
            transform.decode_reader_bounded(&mut *wire, self.wire.size, &mut *plain, spill, budget)?
        } else {
            let count = std::io::copy(&mut (&mut *wire).take(self.wire.size), &mut *plain)?;
            let mut extra = [0u8; 1];
            ensure!(wire.read(&mut extra)? == 0, "WPS raw held wire extent changed");
            count
        };
        ensure!(count == self.clear.size, "WPS verified logical extent differs");
        plain.flush()?;
        self.verify_logical(scope, policy, path, current, plain)
    }

    /// Decode a verified-revision replay into a caller-owned unpublished
    /// sink. The caller must first observe the complete wire identity and
    /// recheck the SDK visitor's actual raw B3/SHA1/extent on this replay;
    /// this method verifies the exact retained logical identity, not provider
    /// currentness by itself. No intermediate file, codec guess or raw fallback.
    pub(crate) fn verify_decode_stream_private<R:Read,W:Write>(
        &self,scope:&FreshScopeProjection,policy:&TransformPolicyV2,path:&str,current:&RemoteStamp,
        mut wire:R,plain:W,mut budget:BoundedDecodeBudget,
    )->Result<()> {
        self.validate_current(scope,policy,path,current)?;
        ensure!(self.wire.size<=budget.max_cipher_bytes&&self.clear.size<=budget.max_decoded_bytes
            &&self.wire.size.checked_add(self.clear.size).is_some_and(|n|n<=budget.max_peak_bytes),
            "WPS verified stream exceeds caller bound");
        budget.max_decoded_bytes=self.clear.size;
        let mut sink=wps365_sdk::transform::LogicalRangeSink::new(plain,0,self.clear.size)?
            .with_max_total(self.clear.size);
        let count=if let Some(transform)=policy.transform_for_path(path)?{
            transform.decode_reader_bounded(&mut wire,self.wire.size,&mut sink,None,budget)?
        }else{
            let count=std::io::copy(&mut (&mut wire).take(self.wire.size),&mut sink)?;
            let mut extra=[0u8;1];ensure!(wire.read(&mut extra)?==0,"WPS raw wire extent changed");count
        };
        ensure!(count==self.clear.size,"WPS verified logical extent differs");
        sink.verify_exact(self.clear.size,blake3::Hash::from_hex(self.clear.blake3.as_bytes())?)?;
        Ok(())
    }
    /// Namespace-only rename model. Requires exact old current proof and an
    /// equal effective recipe for the proposed target. Does not perform or
    /// authorize a namespace mutation; caller must independently hold the
    /// destination absence, current provider/owner and actual namespace intent.
    pub(crate) fn qualify_rename(
        &self, scope: &FreshScopeProjection, policy: &TransformPolicyV2, old: &str, current: &RemoteStamp,
        target_path: &str, target_parent: i64, target_name: &str, target_ancestors: &[ParentStamp],
    ) -> Result<RenameQualification> {
        self.validate_current(scope, policy, old, current)?;
        ensure!(target_path != old && effective(policy, target_path)? == self.effective,
            "WPS rename crosses a codec boundary; preserve and re-encode explicitly");
        ensure!(target_parent >= 0 && !target_name.is_empty()
            && !target_name.contains('/') && !target_name.contains('\\')
            && !target_name.chars().any(|c| c.is_control()), "invalid WPS rename target");
        let mut target_stamp = current.clone(); target_stamp.parent_id = target_parent; target_stamp.name = target_name.into(); target_stamp.parents = target_ancestors.to_vec();
        scope.require_path(target_path, &target_stamp)?;
        ensure!(target_parent != current.parent_id || target_name != current.name,
            "WPS rename did not identify a distinct remote namespace entry");
        Ok(RenameQualification { old: self.clone(), target_path: target_path.into(),
            target_parent, target_name: target_name.into(), target_ancestors: target_ancestors.to_vec() })
    }
}

pub(crate) struct RenameQualification {
    old: PathPolicyReceipt,
    target_path: String,
    target_parent: i64,
    target_name: String,
    target_ancestors: Vec<ParentStamp>,
}
impl RenameQualification {
    /// Verify the exact observed result and independently read unchanged wire.
    /// Cross-group or newly assigned object identity is not accepted here.
    /// The returned receipt is a candidate for the owner's atomic baseline
    /// transition, never evidence that a rename was executed by this helper.
    pub(crate) fn settle(
        self, scope: &FreshScopeProjection, policy: &TransformPolicyV2, current: RemoteStamp,
        observed_wire: StreamIdentity,
    ) -> Result<PathPolicyReceipt> {
        self.old.binding.require_current(scope, policy)?;
        ensure!(current.group_id == self.old.remote.group_id
            && current.file_id == self.old.remote.file_id
            && current.version >= self.old.remote.version
            && current.parent_id == self.target_parent && current.name == self.target_name
            && current.parents == self.target_ancestors,
            "WPS rename result differs from exact namespace qualification");
        ensure!(observed_wire == self.old.wire, "WPS rename changed the verified stored content");
        ensure!(effective(policy, &self.target_path)? == self.old.effective, "WPS rename codec changed");
        PathPolicyReceipt::candidate(self.old.binding, scope, policy, &self.target_path,
            current, observed_wire, self.old.clear.without_legacy())
    }
}

/// A strict terminal empty listing observation for the exact authenticated
/// positive folder, bracketed by identical raw folder metadata. This is
/// deliberately a historical census, NOT a provider no-replace/CAS proof:
/// another writer may create content immediately after the response. The
/// caller must obtain both metadata and the offset-0 page via its current
/// authenticated selected folder, and must NOT start remote writes on the
/// strength of this model. The SDK's existing StrictDirectoryCollector is
/// internal and likewise does not supply a whole-directory generation.
const FRESH_CENSUS_KEY: &str = "path_policy_fresh_empty_census_v1";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyFolderStamp {
    group_id: i64, folder_id: i64, parent_id: i64, version: i64, name: String,
}
impl EmptyFolderStamp {
    fn from_exact_raw(value: &serde_json::Value) -> Result<Self> {
        // This initial fixture-only gate accepts the exact canonical raw
        // body, never mixed aliases or a conflicting metadata wrapper.
        // Production issuer may later share SDK's strict normalization,
        // but must keep explicit identity/version/live-state evidence.
        let object = value.as_object().context("WPS fresh folder raw body absent")?;
        ensure!(!["fileinfo","data","result","Id","fileid","fileId","FileId","file_id",
            "groupId","GroupId","group_id","parentId","ParentId","parent_id",
            "version","Version","filetype","type","Type","name","Name","file_name","Deleted"]
            .iter().any(|key|object.contains_key(*key)), "WPS mixed raw folder metadata aliases held");
        let number = |key: &str| value.get(key).and_then(serde_json::Value::as_i64)
            .with_context(|| format!("WPS fresh folder missing exact numeric {key}"));
        ensure!(value.get("ftype").and_then(serde_json::Value::as_str) == Some("folder")
            && value.get("deleted").and_then(serde_json::Value::as_bool) == Some(false),
            "WPS fresh folder type or live state unqualified");
        Ok(Self { group_id:number("groupid")?,folder_id:number("id")?,parent_id:number("parentid")?,
            version:number("fver")?,name:value.get("fname").and_then(serde_json::Value::as_str)
                .context("WPS fresh folder name absent")?.into() })
    }
    fn require_scope(&self, scope: &FreshScopeProjection) -> Result<()> {
        ensure!(scope.folder_id > 0 && self.group_id == scope.group_id && self.folder_id == scope.folder_id
            && self.parent_id >= 0 && self.parent_id != self.folder_id && self.version >= 0
            && self.name == scope.display, "WPS exact fresh positive-folder identity changed");
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FreshCensusRecord {
    schema: u8,
    binding: PolicyIndexBinding,
    folder: EmptyFolderStamp,
    terminal_page_blake3: String,
}
/// Not deserializable or a remote mutation permit. Construct only from
/// freshly observed bracketed metadata and the actual requested exact page.
pub(crate) struct FreshEmptyAdmission(FreshCensusRecord);
impl FreshEmptyAdmission {
    pub(crate) fn qualify(scope: &FreshScopeProjection, policy: &TransformPolicyV2,
        before: &serde_json::Value, request_group: i64, request_folder: i64, request_offset: i64,
        raw_terminal_page: &serde_json::Value, after: &serde_json::Value) -> Result<Self> {
        ensure!(policy.has_rules() && request_group == scope.group_id && request_folder == scope.folder_id
            && request_offset == 0, "WPS explicit rule scope or empty census request changed");
        let folder = EmptyFolderStamp::from_exact_raw(before)?;
        folder.require_scope(scope)?;
        ensure!(folder == EmptyFolderStamp::from_exact_raw(after)?, "WPS folder changed during the empty census");
        ensure!(raw_terminal_page.get("next_offset").and_then(serde_json::Value::as_i64) == Some(-1)
            && raw_terminal_page.get("files").and_then(serde_json::Value::as_array).is_some_and(|files| files.is_empty()),
            "WPS exact terminal empty page absent; populated or partial folder held");
        let page = serde_json::to_vec(raw_terminal_page)?;
        ensure!(page.len() <= 128 * 1024, "WPS fresh empty page exceeds evidence bound");
        Ok(Self(FreshCensusRecord { schema:1,binding:PolicyIndexBinding::new(scope,policy)?,
            folder,terminal_page_blake3:blake3::hash(&page).to_hex().to_string() }))
    }
    fn require_current(&self, binding: &PolicyIndexBinding) -> Result<()> {
        ensure!(self.0.schema == 1 && self.0.binding == *binding
            && lower_hex(&self.0.terminal_page_blake3,64), "WPS fresh census binding changed");
        self.0.folder.require_scope(&binding.projection)
    }
}

// --------------------------------------------------------------------------
// Prospective exact SQLite transaction contract. No old table migration;
// these functions have no startup caller. Index owner must independently
// qualify a fresh workspace, complete empty remote scope and actual held
// commit/readback. A prior confirmed upload without a receipt is retained,
// not permission for automatic adoption, upload replay or state replacement.
// --------------------------------------------------------------------------
const RECEIPT_TABLE: &str = "wps_path_policy_receipt_v1";
const MAX_RECORD_BYTES: usize = 128 * 1024;

fn exact_meta(db: &Connection, key: &str) -> Result<String> {
    db.query_row("SELECT value FROM main.wps_meta WHERE key=?1 COLLATE BINARY", [key], |r| r.get(0))
        .with_context(|| format!("missing WPS exact index metadata {key}"))
}
fn require_host_binding(db: &Connection, binding: &PolicyIndexBinding) -> Result<()> {
    ensure!(binding.schema == 1 && exact_meta(db, "binding")? == binding.scope_digest
        && exact_meta(db, "transform_fingerprint")? == binding.policy_fingerprint,
        "WPS host binding differs from exact path-policy provenance");
    Ok(())
}
fn require_receipt_index(db: &Connection, binding: &PolicyIndexBinding) -> Result<()> {
    require_host_binding(db, binding)?;
    ensure!(exact_meta(db, INDEX_BINDING_KEY)? == serde_json::to_string(binding)?,
        "WPS codec provenance metadata changed; retain index");
    let raw = exact_meta(db,FRESH_CENSUS_KEY)?;
    ensure!(raw.len() <= MAX_RECORD_BYTES, "WPS fresh census metadata exceeds bound");
    let census: FreshCensusRecord = serde_json::from_str(&raw)?;
    FreshEmptyAdmission(census).require_current(binding)?;
    Ok(())
}

// rusqlite's Savepoint Drop silently discards a rollback failure. Here the
// normal error path explicitly checks rollback+release. If that cannot be
// established (or release fails), abort the entire outer transaction; never
// allow a caller to commit an ambiguous partial baseline/receipt transition.
fn checked_receipt_savepoint<T>(
    tx: &mut Transaction<'_>, op: impl FnOnce(&rusqlite::Savepoint<'_>) -> Result<T>,
) -> Result<T> {
    fn abort_outer<T>(tx: &Transaction<'_>, cause: rusqlite::Error) -> Result<T> {
        if !tx.is_autocommit() {
            if let Err(abort) = tx.execute_batch("ROLLBACK") {
                anyhow::bail!("WPS receipt savepoint failure ({cause}); outer rollback failed ({abort}); retain index and do not commit");
            }
        }
        Err(anyhow::Error::new(cause).context("WPS receipt savepoint failed; outer transaction aborted"))
    }
    let save = tx.savepoint()?;
    match op(&save) {
        Ok(value) => match save.commit() {
            Ok(()) => Ok(value),
            Err(error) => abort_outer(tx, error),
        },
        Err(original) => match save.finish() {
            Ok(()) => Err(original),
            Err(error) => abort_outer(tx, error),
        },
    }
}

/// Explicit future fresh-index initialization only. Caller must hold the
/// exact Workspace/index owner and independently prove the entire selected
/// remote scope empty; this function cannot infer that from a local database.
/// The savepoint ensures an error cannot leave half-created metadata even if
/// a caller later commits its surrounding transaction.
pub(crate) fn initialize_receipt_index(
    tx: &mut Transaction<'_>, binding: &PolicyIndexBinding, scope: &FreshScopeProjection, policy: &TransformPolicyV2,
    admission: &FreshEmptyAdmission,
) -> Result<()> {
    binding.require_current(scope, policy)?;
    admission.require_current(binding)?;
    checked_receipt_savepoint(tx, |save| {
    require_host_binding(save, binding)?;
    let prior: bool = save.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_meta WHERE key IN (?1,?2) COLLATE BINARY)", [INDEX_BINDING_KEY,FRESH_CENSUS_KEY], |r|r.get(0))?;
    let baseline: i64 = save.query_row("SELECT COUNT(*) FROM main.wps_base", [], |r|r.get(0))?;
    let uploads: i64 = save.query_row("SELECT COUNT(*) FROM main.wps_upload_revision", [], |r|r.get(0))?;
    let prior_table: bool = save.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE name=?1 COLLATE BINARY)", [RECEIPT_TABLE], |r|r.get(0))?;
    ensure!(!prior && !prior_table && baseline == 0 && uploads == 0,
        "WPS path-policy provenance requires an untouched fresh index");
    save.execute_batch("CREATE TABLE main.wps_path_policy_receipt_v1(
        path TEXT PRIMARY KEY COLLATE BINARY,
        path_key TEXT NOT NULL UNIQUE COLLATE BINARY,
        upload_revision TEXT NOT NULL UNIQUE COLLATE BINARY,
        remote_group INTEGER NOT NULL,
        remote_id INTEGER NOT NULL,
        remote_parent INTEGER NOT NULL,
        remote_name_key TEXT NOT NULL COLLATE BINARY,
        baseline_blake3 TEXT NOT NULL,
        receipt_json TEXT NOT NULL,
        UNIQUE(remote_group, remote_id),
        UNIQUE(remote_group, remote_parent, remote_name_key)
    ) WITHOUT ROWID;
    CREATE INDEX main.wps_path_policy_confirmed_object_v1 ON wps_upload_revision(group_id,confirmed_id);")?;
    ensure!(save.execute("INSERT INTO main.wps_meta(key,value) VALUES(?1,?2)",
        params![INDEX_BINDING_KEY, serde_json::to_string(binding)?])? == 1,
        "WPS receipt binding insert failed");
    ensure!(save.execute("INSERT INTO main.wps_meta(key,value) VALUES(?1,?2)",
        params![FRESH_CENSUS_KEY,serde_json::to_string(&admission.0)?])? == 1,
        "WPS fresh census metadata insert failed");
        Ok(())
    })
}

#[derive(Deserialize)]
struct BaselineUpload {
    id: String,
    hash: String,
    size: u64,
}
/// Narrow projection of the actual existing host Baseline JSON. Retain its
/// exact full raw value in the existing table; never reserialize/drop legacy
/// members or claim that this projection authenticates them.
#[derive(Deserialize)]
struct ExistingBaselineProjection {
    upload_revision: Option<BaselineUpload>,
    kind: String,
    hash: String,
    size: u64,
    group_id: i64,
    remote_id: i64,
    parent_id: i64,
    remote_name: String,
    fver: i64,
    remote_size: u64,
    fsha: String,
}

fn qualify_baseline(raw: &str, revision_id: &str, receipt: &PathPolicyReceipt) -> Result<()> {
    ensure!(!raw.is_empty() && raw.len() <= MAX_RECORD_BYTES && !revision_id.is_empty()
        && revision_id.len() <= 256, "invalid WPS exact baseline/revision record");
    let b: ExistingBaselineProjection = serde_json::from_str(raw).context("decode WPS exact baseline projection")?;
    let upload = b.upload_revision.context("WPS owned upload revision not established")?;
    ensure!(b.kind == "file" && b.hash == receipt.clear.blake3 && b.size == receipt.clear.size
        && upload.id == revision_id && upload.hash == b.hash && upload.size == b.size
        && b.group_id == receipt.remote.group_id && b.remote_id == receipt.remote.file_id
        && b.parent_id == receipt.remote.parent_id && b.remote_name == receipt.remote.name
        && b.fver == receipt.remote.version && b.remote_size == receipt.wire.size
        && b.fsha.eq_ignore_ascii_case(&receipt.wire.sha1),
        "WPS exact host baseline does not match codec provenance");
    Ok(())
}
fn require_confirmed_first_upload(db: &Connection, path: &str, revision: &str, receipt: &PathPolicyReceipt) -> Result<()> {
    let count: i64 = db.query_row("SELECT COUNT(*) FROM main.wps_upload_revision WHERE path=?1 COLLATE BINARY", [path], |r|r.get(0))?;
    ensure!(count == 1, "WPS first provenance upload scope has ambiguous retained revisions");
    let object_count: i64 = db.query_row("SELECT COUNT(*) FROM main.wps_upload_revision WHERE group_id=?1 AND confirmed_id=?2",
        params![receipt.remote.group_id, receipt.remote.file_id], |r|r.get(0))?;
    ensure!(object_count == 1, "WPS confirmed provider object has ambiguous retained revisions");
    let row = db.query_row("SELECT path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver
        FROM main.wps_upload_revision WHERE id=?1 COLLATE BINARY", [revision], |r| Ok((
            r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?, r.get::<_, i64>(5)?, r.get::<_, String>(6)?, r.get::<_, u64>(7)?,
            r.get::<_, Option<i64>>(8)?, r.get::<_, Option<i64>>(9)?
        )))?;
    ensure!(row.0 == path && row.1 == receipt.remote.group_id && row.2 == receipt.remote.parent_id
        && row.3 == receipt.remote.name && row.4 == 0 && row.5 == 0
        && row.6 == receipt.clear.blake3 && row.7 == receipt.clear.size
        && row.8 == Some(receipt.remote.file_id) && row.9 == Some(receipt.remote.version),
        "WPS first confirmed upload revision does not match codec provenance");
    Ok(())
}

/// Insert-only first confirmed upload attachment in the same existing host
/// transaction as its exact baseline. Neither updates nor replaces a prior
/// row. No provider operation, retry or remote upload is issued. The actual
/// caller must independently requalify current authenticated scope/remote
/// revision and held wire+clear stages; a candidate record is not authority.
pub(crate) fn commit_first_receipt(
    tx: &mut Transaction<'_>, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str,
    current: &RemoteStamp, revision_id: &str, baseline_raw: &str, receipt: &PathPolicyReceipt,
) -> Result<()> {
    receipt.validate_current(scope, policy, path, current)?;
    qualify_baseline(baseline_raw, revision_id, receipt)?;
    ensure!(receipt.schema==2,"legacy WPS receipt is retained read-only; only a newly qualified logical identity may be committed");
    let record = serde_json::to_string(receipt)?;
    ensure!(record.len() <= MAX_RECORD_BYTES, "WPS receipt exceeds index bound");
    checked_receipt_savepoint(tx, |save| insert_first_receipt(save, path, revision_id, baseline_raw, receipt, &record))
}

fn insert_first_receipt(save: &Connection, path: &str, revision_id: &str, baseline_raw: &str,
    receipt: &PathPolicyReceipt, record: &str) -> Result<()> {
    require_receipt_index(save, &receipt.binding)?;
    require_confirmed_first_upload(save, path, revision_id, receipt)?;
    // The policy matches paths case-insensitively. Keep exact display path and
    // remote identity, but deny case aliases and duplicate provider objects or
    // sibling-name claims in the receipt index before inserting a baseline.
    let path_key = path.to_lowercase();
    let name_key = receipt.remote.name.to_lowercase();
    let occupied: bool = save.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_base WHERE path=?1 COLLATE BINARY)
        OR EXISTS(SELECT 1 FROM main.wps_path_policy_receipt_v1
            WHERE path=?1 COLLATE BINARY OR upload_revision=?2 COLLATE BINARY OR path_key=?3 COLLATE BINARY
                OR (remote_group=?4 AND remote_id=?5)
                OR (remote_group=?4 AND remote_parent=?6 AND remote_name_key=?7 COLLATE BINARY))",
        params![path,revision_id,path_key,receipt.remote.group_id,receipt.remote.file_id,receipt.remote.parent_id,name_key], |r| r.get(0))?;
    ensure!(!occupied, "WPS first receipt/baseline or namespace identity is occupied; no replay or replacement");
    ensure!(save.execute("INSERT INTO main.wps_base(path,data) VALUES(?1,?2)", params![path,baseline_raw])? == 1,
        "WPS first baseline insert failed");
    let raw_digest = blake3::hash(baseline_raw.as_bytes()).to_hex().to_string();
    ensure!(save.execute("INSERT INTO main.wps_path_policy_receipt_v1(
        path,path_key,upload_revision,remote_group,remote_id,remote_parent,remote_name_key,baseline_blake3,receipt_json)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![path,path_key,revision_id,receipt.remote.group_id,receipt.remote.file_id,receipt.remote.parent_id,name_key,raw_digest,record])? == 1,
        "WPS first receipt insert failed");
    Ok(())
}

/// Local completion of an already independently proven first provider
/// create, never a provider request or replay. Future owner must derive scope
/// from authenticated login + exact numeric roots using host scope_binding,
/// hold its fresh private workspace, and prove the provider's exact current
/// object and both held streams. No caller or provider CAS is claimed here.
/// The pending revision was durably recorded before remote mutation; this
/// transition commits confirmation, baseline and codec receipt together.
pub(crate) fn confirm_first_receipt(
    tx: &mut Transaction<'_>, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str,
    current: &RemoteStamp, revision_id: &str, baseline_raw: &str, receipt: &PathPolicyReceipt,
) -> Result<()> {
    receipt.validate_current(scope, policy, path, current)?;
    qualify_baseline(baseline_raw, revision_id, receipt)?;
    ensure!(receipt.schema==2,"legacy WPS receipt is retained read-only; only a newly qualified logical identity may be committed");
    let record = serde_json::to_string(receipt)?;
    ensure!(record.len() <= MAX_RECORD_BYTES, "WPS receipt exceeds index bound");
    checked_receipt_savepoint(tx, |save| {
        require_receipt_index(save, &receipt.binding)?;
        // Unreceipted ordinary baseline means this is not an exclusively
        // provenance-managed index. Do not adopt or migrate it.
        let unreceipted: bool = save.query_row("SELECT EXISTS(
            SELECT 1 FROM main.wps_base b LEFT JOIN main.wps_path_policy_receipt_v1 r
            ON r.path=b.path COLLATE BINARY WHERE r.path IS NULL)", [], |r|r.get(0))?;
        ensure!(!unreceipted, "WPS codec index contains unreceipted baseline; retain");
        let changed = save.execute("UPDATE main.wps_upload_revision
            SET confirmed_id=?1,confirmed_ver=?2
            WHERE id=?3 COLLATE BINARY AND path=?4 COLLATE BINARY
            AND group_id=?5 AND parent_id=?6 AND remote_name=?7 COLLATE BINARY
            AND expected_id=0 AND expected_ver=0 AND hash=?8 COLLATE BINARY AND size=?9
            AND confirmed_id IS NULL AND confirmed_ver IS NULL",
            params![current.file_id,current.version,revision_id,path,current.group_id,current.parent_id,
                current.name,receipt.clear.blake3,receipt.clear.size])?;
        ensure!(changed == 1, "WPS exact pending create changed; no confirmation or replay");
        insert_first_receipt(save, path, revision_id, baseline_raw, receipt, &record)
    })
}

/// Read the exact current receipt, with the actual baseline and confirmed
/// upload reference requalified. Missing evidence is HOLD, never an inference
/// that the object's stored data is raw or a reason to replay an upload.
pub(crate) fn read_current_receipt(
    tx: &Transaction<'_>, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str,
    current: &RemoteStamp,
) -> Result<PathPolicyReceipt> {
    let binding = PolicyIndexBinding::new(scope, policy)?;
    require_receipt_index(tx, &binding)?;
    let row: Option<(String,String,String,String,String,i64,i64,i64,String)> =
        tx.query_row("SELECT r.upload_revision,r.baseline_blake3,r.receipt_json,b.data,
            r.path_key,r.remote_group,r.remote_id,r.remote_parent,r.remote_name_key
            FROM main.wps_path_policy_receipt_v1 r JOIN main.wps_base b ON b.path=r.path COLLATE BINARY
            WHERE r.path=?1 COLLATE BINARY", [path], |r| Ok((
                r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,
                r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?
            ))).optional()?;
    let (revision, raw_digest, record, baseline_raw, path_key, group_id, file_id, parent_id, name_key) =
        row.context("WPS current codec receipt missing; retain and do not replay")?;
    ensure!(record.len() <= MAX_RECORD_BYTES && baseline_raw.len() <= MAX_RECORD_BYTES
        && raw_digest == blake3::hash(baseline_raw.as_bytes()).to_hex().to_string(), "WPS exact receipt baseline changed");
    let receipt: PathPolicyReceipt = serde_json::from_str(&record)?;
    receipt.validate_current(scope, policy, path, current)?;
    ensure!(path_key == path.to_lowercase() && group_id == current.group_id && file_id == current.file_id
        && parent_id == current.parent_id && name_key == current.name.to_lowercase(),
        "WPS receipt namespace index differs from current exact identity");
    qualify_baseline(&baseline_raw, &revision, &receipt)?;
    require_confirmed_first_upload(tx, path, &revision, &receipt)?;
    Ok(receipt)
}

/// Requalify an opened provenance-managed SQLite index before any read or
/// controlled path-policy operation. Fails closed on unreceipted rows.
pub(crate) fn verify_receipt_index_open(
    db: &Connection, scope: &FreshScopeProjection, policy: &TransformPolicyV2,
) -> Result<PolicyIndexBinding> {
    let binding = PolicyIndexBinding::new(scope, policy)?;
    require_receipt_index(db, &binding)?;
    let unreceipted: bool = db.query_row("SELECT EXISTS(
        SELECT 1 FROM main.wps_base b LEFT JOIN main.wps_path_policy_receipt_v1 r
        ON r.path=b.path COLLATE BINARY WHERE r.path IS NULL)", [], |r| r.get(0))?;
    ensure!(!unreceipted, "WPS codec index contains unreceipted baseline; retain");
    Ok(binding)
}

fn require_confirmed_active_upload(
    db: &Connection, path: &str, revision: &str, receipt: &PathPolicyReceipt,
) -> Result<()> {
    let pending: bool = db.query_row("SELECT EXISTS(
        SELECT 1 FROM main.wps_upload_revision
        WHERE (confirmed_id IS NULL OR confirmed_ver IS NULL)
          AND (path=?1 COLLATE BINARY
               OR (group_id=?2 AND expected_id=?3)
               OR (group_id=?2 AND parent_id=?4 AND lower(remote_name)=lower(?5))))",
        params![path, receipt.remote.group_id, receipt.remote.file_id, receipt.remote.parent_id, receipt.remote.name],
        |r| r.get(0))?;
    ensure!(!pending, "WPS active path or target object has an unconfirmed upload revision; HOLD");
    let row = db.query_row("SELECT path,group_id,parent_id,remote_name,hash,size,confirmed_id,confirmed_ver
        FROM main.wps_upload_revision WHERE id=?1 COLLATE BINARY", [revision], |r| Ok((
            r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?,
            r.get::<_, String>(4)?, r.get::<_, u64>(5)?,
            r.get::<_, Option<i64>>(6)?, r.get::<_, Option<i64>>(7)?
        )))?;
    ensure!(row.0 == path && row.1 == receipt.remote.group_id && row.2 == receipt.remote.parent_id
        && row.3 == receipt.remote.name && row.4 == receipt.clear.blake3 && row.5 == receipt.clear.size
        && row.6 == Some(receipt.remote.file_id) && row.7 == Some(receipt.remote.version),
        "WPS active confirmed upload revision does not match codec provenance");
    Ok(())
}

/// Read the active current receipt across first-upload, in-place update,
/// same-policy rename, and cross-policy re-encode transitions.
pub(crate) fn read_active_receipt(
    tx: &Transaction<'_>, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str,
    current: &RemoteStamp,
) -> Result<PathPolicyReceipt> {
    let _binding = verify_receipt_index_open(tx, scope, policy)?;
    let row: Option<(String,String,String,String,String,i64,i64,i64,String)> =
        tx.query_row("SELECT r.upload_revision,r.baseline_blake3,r.receipt_json,b.data,
            r.path_key,r.remote_group,r.remote_id,r.remote_parent,r.remote_name_key
            FROM main.wps_path_policy_receipt_v1 r JOIN main.wps_base b ON b.path=r.path COLLATE BINARY
            WHERE r.path=?1 COLLATE BINARY", [path], |r| Ok((
                r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,
                r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?
            ))).optional()?;
    let (revision, raw_digest, record, baseline_raw, path_key, group_id, file_id, parent_id, name_key) =
        row.context("WPS current codec receipt missing; retain and do not replay")?;
    ensure!(record.len() <= MAX_RECORD_BYTES && baseline_raw.len() <= MAX_RECORD_BYTES
        && raw_digest == blake3::hash(baseline_raw.as_bytes()).to_hex().to_string(),
        "WPS exact receipt baseline changed");
    let receipt: PathPolicyReceipt = serde_json::from_str(&record)?;
    receipt.validate_current(scope, policy, path, current)?;
    ensure!(path_key == path.to_lowercase() && group_id == current.group_id && file_id == current.file_id
        && parent_id == current.parent_id && name_key == current.name.to_lowercase(),
        "WPS receipt namespace index differs from current exact identity");
    qualify_baseline(&baseline_raw, &revision, &receipt)?;
    require_confirmed_active_upload(tx, path, &revision, &receipt)?;
    Ok(receipt)
}

/// Confirm an already durably armed in-place update of an existing receipted
/// object (`expected_id == prior.file_id && expected_ver == prior.version`).
pub(crate) fn confirm_updated_receipt(
    tx: &mut Transaction<'_>, scope: &FreshScopeProjection, policy: &TransformPolicyV2, path: &str,
    prior: &RemoteStamp, current: &RemoteStamp, revision_id: &str, baseline_raw: &str,
    receipt: &PathPolicyReceipt,
) -> Result<()> {
    receipt.validate_current(scope, policy, path, current)?;
    ensure!(prior.group_id == current.group_id && prior.file_id == current.file_id
        && prior.parent_id == current.parent_id && prior.name == current.name
        && current.version > prior.version,
        "WPS updated receipt requires monotonic version on the same remote object");
    qualify_baseline(baseline_raw, revision_id, receipt)?;
    ensure!(receipt.schema==2,"legacy WPS receipt is retained read-only; only a newly qualified logical identity may be committed");
    let record = serde_json::to_string(receipt)?;
    ensure!(record.len() <= MAX_RECORD_BYTES, "WPS receipt exceeds index bound");
    checked_receipt_savepoint(tx, |save| {
        verify_receipt_index_open(save, scope, policy)?;
        let changed = save.execute("UPDATE main.wps_upload_revision
            SET confirmed_id=?1,confirmed_ver=?2
            WHERE id=?3 COLLATE BINARY AND path=?4 COLLATE BINARY
            AND group_id=?5 AND parent_id=?6 AND remote_name=?7 COLLATE BINARY
            AND expected_id=?8 AND expected_ver=?9 AND hash=?10 COLLATE BINARY AND size=?11
            AND confirmed_id IS NULL AND confirmed_ver IS NULL",
            params![current.file_id, current.version, revision_id, path, current.group_id, current.parent_id,
                current.name, prior.file_id, prior.version, receipt.clear.blake3, receipt.clear.size])?;
        ensure!(changed == 1, "WPS exact pending update changed; no confirmation or replay");
        ensure!(save.execute("UPDATE main.wps_base SET data=?1 WHERE path=?2 COLLATE BINARY",
            params![baseline_raw, path])? == 1, "WPS updated baseline write failed");
        let raw_digest = blake3::hash(baseline_raw.as_bytes()).to_hex().to_string();
        ensure!(save.execute("UPDATE main.wps_path_policy_receipt_v1
            SET upload_revision=?1,baseline_blake3=?2,receipt_json=?3
            WHERE path=?4 COLLATE BINARY AND remote_group=?5 AND remote_id=?6",
            params![revision_id, raw_digest, record, path, current.group_id, current.file_id])? == 1,
            "WPS updated receipt write failed");
        Ok(())
    })
}

/// Atomically settle a verified same-policy namespace rename/move after
/// independent wire readback proves the stored object identity and wire digest
/// remained unchanged.
pub(crate) fn commit_same_policy_rename(
    tx: &mut Transaction<'_>, scope: &FreshScopeProjection, policy: &TransformPolicyV2,
    old_path: &str, old_current: &RemoteStamp, settled_current: RemoteStamp,
    observed_wire: StreamIdentity, revision_id: &str, target_baseline_raw: &str,
    target_path: &str, target_parent: i64, target_name: &str, target_ancestors: &[ParentStamp],
) -> Result<PathPolicyReceipt> {
    let old_receipt = read_active_receipt(tx, scope, policy, old_path, old_current)?;
    let qual = old_receipt.qualify_rename(
        scope, policy, old_path, old_current, target_path, target_parent, target_name, target_ancestors)?;
    let new_receipt = qual.settle(scope, policy, settled_current.clone(), observed_wire)?;
    qualify_baseline(target_baseline_raw, revision_id, &new_receipt)?;
    let record = serde_json::to_string(&new_receipt)?;
    ensure!(record.len() <= MAX_RECORD_BYTES, "WPS renamed receipt exceeds index bound");
    checked_receipt_savepoint(tx, |save| {
        verify_receipt_index_open(save, scope, policy)?;
        let target_key = target_path.to_lowercase();
        let old_key = old_path.to_lowercase();
        let name_key = settled_current.name.to_lowercase();
        let conflict: bool = save.query_row("SELECT EXISTS(
            SELECT 1 FROM main.wps_base WHERE path=?1 COLLATE BINARY)
            OR EXISTS(SELECT 1 FROM main.wps_path_policy_receipt_v1
                WHERE path!=?2 COLLATE BINARY AND (
                    path=?1 COLLATE BINARY OR path_key=?3 COLLATE BINARY
                    OR upload_revision=?4 COLLATE BINARY
                    OR (remote_group=?5 AND remote_parent=?6 AND remote_name_key=?7 COLLATE BINARY)))",
            params![target_path, old_path, target_key, revision_id, settled_current.group_id,
                settled_current.parent_id, name_key], |r| r.get(0))?;
        ensure!(!conflict, "WPS rename target path or sibling identity is occupied");
        ensure!(save.execute("INSERT INTO main.wps_upload_revision(
            id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![revision_id, target_path, settled_current.group_id, settled_current.parent_id,
                settled_current.name, old_current.file_id, old_current.version,
                new_receipt.clear.blake3, new_receipt.clear.size,
                settled_current.file_id, settled_current.version])? == 1,
            "WPS rename upload revision insert failed");
        ensure!(save.execute("DELETE FROM main.wps_path_policy_receipt_v1 WHERE path=?1 COLLATE BINARY AND path_key=?2 COLLATE BINARY",
            params![old_path, old_key])? == 1, "WPS old receipt removal failed");
        ensure!(save.execute("DELETE FROM main.wps_base WHERE path=?1 COLLATE BINARY", [old_path])? == 1,
            "WPS old baseline removal failed");
        ensure!(save.execute("INSERT INTO main.wps_base(path,data) VALUES(?1,?2)",
            params![target_path, target_baseline_raw])? == 1, "WPS renamed baseline insert failed");
        let raw_digest = blake3::hash(target_baseline_raw.as_bytes()).to_hex().to_string();
        ensure!(save.execute("INSERT INTO main.wps_path_policy_receipt_v1(
            path,path_key,upload_revision,remote_group,remote_id,remote_parent,remote_name_key,baseline_blake3,receipt_json)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![target_path, target_key, revision_id, settled_current.group_id, settled_current.file_id,
                settled_current.parent_id, name_key, raw_digest, record])? == 1,
            "WPS renamed receipt insert failed");
        Ok(())
    })?;
    Ok(new_receipt)
}

/// Retire the old source baseline+receipt ONLY after a cross-policy re-encode
/// move has already committed a distinct verified target receipt with identical
/// clear logical identity and the remote source object is observed absent.
pub(crate) fn retire_source_after_cross_policy_reencode(
    tx: &mut Transaction<'_>, scope: &FreshScopeProjection, policy: &TransformPolicyV2,
    old_path: &str, old_expected: &RemoteStamp, target_path: &str, target_current: &RemoteStamp,
) -> Result<()> {
    ensure!(old_path != target_path && old_expected.file_id != target_current.file_id,
        "WPS cross-policy retirement requires distinct source and re-encoded target objects");
    let old_receipt = read_active_receipt(tx, scope, policy, old_path, old_expected)?;
    let target_receipt = read_active_receipt(tx, scope, policy, target_path, target_current)?;
    ensure!(old_receipt.clear.same_content(&target_receipt.clear) && old_receipt.effective != target_receipt.effective,
        "WPS cross-policy retirement requires identical logical clear identity across distinct effective policies");
    checked_receipt_savepoint(tx, |save| {
        verify_receipt_index_open(save, scope, policy)?;
        ensure!(save.execute("DELETE FROM main.wps_path_policy_receipt_v1 WHERE path=?1 COLLATE BINARY AND remote_id=?2",
            params![old_path, old_expected.file_id])? == 1, "WPS retired source receipt delete failed");
        ensure!(save.execute("DELETE FROM main.wps_base WHERE path=?1 COLLATE BINARY", [old_path])? == 1,
            "WPS retired source baseline delete failed");
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use wps365_sdk::{CompressModeV2, TransformConfigV2, TransformPathRuleV2, TransformRuleKindV2, TransformRulePatchV2};

    fn policy() -> TransformPolicyV2 {
        TransformPolicyV2::new(TransformConfigV2 { crypt_password:"synthetic-wps-codec-fixture".into(), ..TransformConfigV2::default() }, vec![
            TransformPathRuleV2 { kind: TransformRuleKindV2::Directory, path:"Root/Vault".into(),
                patch:TransformRulePatchV2 { encrypt:Some(true), compress:Some(CompressModeV2::Gzip) } },
        ]).unwrap()
    }
    fn fixture() -> (TransformPolicyV2, FreshScopeProjection, PathPolicyReceipt, RemoteStamp, Vec<u8>, Vec<u8>) {
        let policy = policy();
        let scope = FreshScopeProjection::from_observed_root(&"a".repeat(64),7,6,"Root").unwrap();
        let path = "Root/Vault/a.bin";
        let clear = b"synthetic codec provenance payload".repeat(512);
        let wire = policy.transform_for_path(path).unwrap().unwrap().encode_bytes(&clear).unwrap();
        assert_eq!(&wire[..8], b"RCLONE\0\0");
        let observed_wire = StreamIdentity::observe(&mut Cursor::new(&wire), wire.len() as u64).unwrap();
        let observed_clear = LogicalIdentity::observe(&mut Cursor::new(&clear), clear.len() as u64).unwrap();
        let remote = RemoteStamp { group_id:7, parent_id:8, file_id:9, version:10, name:"a.bin".into(),
            stored_size:observed_wire.size, stored_sha1:observed_wire.sha1.clone(),
            parents:vec![ParentStamp { group_id:7,parent_id:6,folder_id:8,version:3,kind:"dir".into(),name:"Vault".into() }] };
        let binding = PolicyIndexBinding::new(&scope, &policy).unwrap();
        let receipt = PathPolicyReceipt::candidate(binding, &scope, &policy, path, remote.clone(),
            observed_wire, observed_clear).unwrap();
        (policy, scope, receipt, remote, wire, clear)
    }

    #[test]
    fn logical_receipt_v2_b3_only_wire_sha1_still_strict_and_v1_evidence_qualified()->Result<()>{
        let (policy,scope,receipt,remote,wire,clear)=fixture();
        let path=receipt.path();
        let value=serde_json::to_value(&receipt)?;
        assert_eq!(value["schema"],2);
        assert!(value["clear"].get("sha1").is_none());
        assert_eq!(value["wire"]["sha1"],::hex::encode(Sha1::digest(&wire)));
        assert_eq!(receipt.clear().blake3(),blake3::hash(&clear).to_hex().as_str());
        // Old known schema is read-only, with the same exact current
        // authenticated proof and strong B3. Historical SHA is not rehashed.
        let mut old=value.clone();old["schema"]=serde_json::json!(1);
        old["clear"]["sha1"]=serde_json::json!(::hex::encode(Sha1::digest(&clear)));
        let raw=serde_json::to_string(&old)?;
        let legacy:PathPolicyReceipt=serde_json::from_str(&raw)?;
        legacy.verify_wire(&scope,&policy,path,&remote,&mut Cursor::new(&wire))?;
        legacy.verify_logical(&scope,&policy,path,&remote,&mut Cursor::new(&clear))?;
        assert_eq!(serde_json::to_value(&legacy)?,old);
        let mut mixed=old.clone();mixed["schema"]=serde_json::json!(2);
        let mixed:PathPolicyReceipt=serde_json::from_value(mixed)?;
        assert!(mixed.validate_current(&scope,&policy,path,&remote).is_err());
        let mut unknown=value.clone();unknown["schema"]=serde_json::json!(9);
        let unknown:PathPolicyReceipt=serde_json::from_value(unknown)?;
        assert!(unknown.validate_current(&scope,&policy,path,&remote).is_err());
        let mut wrong=value.clone();wrong["clear"]["blake3"]=serde_json::json!("f".repeat(64));
        let wrong:PathPolicyReceipt=serde_json::from_value(wrong)?;
        assert!(wrong.verify_logical(&scope,&policy,path,&remote,&mut Cursor::new(&clear)).is_err());
        let mut wrong=value.clone();wrong["wire"]["sha1"]=serde_json::json!("f".repeat(40));
        let wrong:PathPolicyReceipt=serde_json::from_value(wrong)?;
        assert!(wrong.verify_wire(&scope,&policy,path,&remote,&mut Cursor::new(&wire)).is_err());
        let mut foreign=remote.clone();foreign.file_id+=1;
        assert!(legacy.validate_current(&scope,&policy,path,&foreign).is_err());
        Ok(())
    }
    #[test]
    fn verified_stream_private_output_and_digest_only_reopen_match_exact_receipt()->Result<()>{
        let (policy,scope,receipt,remote,wire,clear)=fixture();
        let budget=BoundedDecodeBudget{max_cipher_bytes:wire.len() as u64,max_decoded_bytes:clear.len() as u64,
            max_intermediate_bytes:wire.len() as u64,max_peak_bytes:(wire.len()+clear.len()) as u64,max_zstd_window_log:27};
        let path=receipt.path();let mut final_private=Vec::new();
        receipt.verify_decode_stream_private(&scope,&policy,path,&remote,Cursor::new(&wire),&mut final_private,budget)?;
        assert_eq!(final_private,clear);
        // Reopen needs no clear output stage; the same exact decoder and
        // retained receipt verify logical bytes into a digest-only sink.
        receipt.verify_decode_stream_private(&scope,&policy,path,&remote,Cursor::new(&wire),std::io::sink(),budget)?;
        assert!(receipt.verify_decode_stream_private(&scope,&policy,path,&remote,Cursor::new(&wire[..wire.len()-1]),std::io::sink(),budget).is_err());
        let mut wrong=remote.clone();wrong.version+=1;
        assert!(receipt.verify_decode_stream_private(&scope,&policy,path,&wrong,Cursor::new(&wire),std::io::sink(),budget).is_err());Ok(())
    }
    #[test]
    fn path_codec_receipt_atomic_first_attach_rollback_and_no_replay() -> Result<()> {
        let (policy, scope, receipt, current, _, clear_fixture) = fixture();
        let path = "Root/Vault/a.bin";
        let id = "synthetic-confirmed-first-upload";
        let folder = serde_json::json!({"groupid":7,"id":6,"parentid":0,"fver":2,
            "fname":"Root","ftype":"folder","deleted":false});
        let empty = serde_json::json!({"files":[],"next_offset":-1});
        let partial = serde_json::json!({"files":[],"next_offset":1});
        let populated = serde_json::json!({"files":[{"id":99}],"next_offset":-1});
        let mut changed_folder = folder.clone(); changed_folder["fver"] = serde_json::json!(3);
        let mut alias_folder = folder.clone(); alias_folder["groupId"] = serde_json::json!(9);
        assert!(FreshEmptyAdmission::qualify(&scope,&policy,&alias_folder,7,6,0,&empty,&alias_folder).is_err());
        let mut wrapped_folder = folder.clone(); wrapped_folder["result"] = serde_json::json!({"fileinfo":{"groupid":9}});
        assert!(FreshEmptyAdmission::qualify(&scope,&policy,&wrapped_folder,7,6,0,&empty,&wrapped_folder).is_err());
        assert!(FreshEmptyAdmission::qualify(&scope,&policy,&folder,7,6,0,&partial,&folder).is_err());
        assert!(FreshEmptyAdmission::qualify(&scope,&policy,&folder,7,6,0,&populated,&folder).is_err());
        assert!(FreshEmptyAdmission::qualify(&scope,&policy,&folder,7,6,1,&empty,&folder).is_err());
        assert!(FreshEmptyAdmission::qualify(&scope,&policy,&folder,7,8,0,&empty,&folder).is_err());
        assert!(FreshEmptyAdmission::qualify(&scope,&policy,&folder,7,6,0,&empty,&changed_folder).is_err());
        let admission = FreshEmptyAdmission::qualify(&scope,&policy,&folder,7,6,0,&empty,&folder)?;
        let mut db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,
                parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,
                hash TEXT NOT NULL,size INTEGER NOT NULL CHECK(size>=0),confirmed_id INTEGER,confirmed_ver INTEGER);")?;
        db.execute("INSERT INTO wps_meta VALUES('binding',?1),('transform_fingerprint',?2)",
            params![scope.scope_digest, policy.fingerprint().unwrap()])?;
        {
            let mut tx = db.transaction()?;
            initialize_receipt_index(&mut tx, &receipt.binding, &scope, &policy, &admission)?;
            tx.commit()?;
        }
        db.execute("INSERT INTO wps_upload_revision VALUES(?1,?2,?3,?4,?5,0,0,?6,?7,?8,?9)",
            params![id,path,current.group_id,current.parent_id,current.name,receipt.clear.blake3,receipt.clear.size,current.file_id,current.version])?;
        let raw = serde_json::json!({
            "kind":"file","hash":receipt.clear.blake3,"size":receipt.clear.size,
            "local_mtime":12,"local_file_key":"synthetic-held-local",
            "group_id":current.group_id,"remote_id":current.file_id,"parent_id":current.parent_id,"remote_name":current.name,
            "fver":current.version,"remote_mtime":13,"remote_size":current.stored_size,"fsha":current.stored_sha1,
            "upload_revision":{"id":id,"hash":receipt.clear.blake3,"size":receipt.clear.size}
        }).to_string();
        let read = |db: &mut Connection| -> Result<PathPolicyReceipt> {
            let tx = db.transaction()?;
            let result = read_current_receipt(&tx,&scope,&policy,path,&current);
            tx.rollback()?;
            result
        };
        // A newly observed remote result must atomically confirm the durably
        // pending revision and both local rows, or leave the pending intact.
        db.execute("UPDATE wps_upload_revision SET confirmed_id=NULL,confirmed_ver=NULL WHERE id=?1",[id])?;
        db.execute_batch("CREATE TRIGGER fixture_fail_atomic_confirm BEFORE INSERT ON wps_path_policy_receipt_v1
            BEGIN SELECT RAISE(ABORT, 'synthetic second insert interruption'); END;")?;
        {
            let mut tx = db.transaction()?;
            assert!(confirm_first_receipt(&mut tx,&scope,&policy,path,&current,id,&raw,&receipt).is_err());
            tx.commit()?;
        }
        let pending: i64 = db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL AND confirmed_ver IS NULL",[],|r|r.get(0))?;
        let base: i64 = db.query_row("SELECT COUNT(*) FROM wps_base",[],|r|r.get(0))?;
        let records: i64 = db.query_row("SELECT COUNT(*) FROM wps_path_policy_receipt_v1",[],|r|r.get(0))?;
        assert_eq!((pending,base,records),(1,0,0));
        db.execute_batch("DROP TRIGGER fixture_fail_atomic_confirm")?;
        {
            let mut tx = db.transaction()?;
            // This true local success is rolled back only to keep the earlier
            // independent confirmed-row recovery branch of the fixture.
            confirm_first_receipt(&mut tx,&scope,&policy,path,&current,id,&raw,&receipt)?;
            assert_eq!(read_current_receipt(&tx,&scope,&policy,path,&current)?,receipt);
            assert!(confirm_first_receipt(&mut tx,&scope,&policy,path,&current,id,&raw,&receipt).is_err());
            tx.rollback()?;
        }
        db.execute("UPDATE wps_upload_revision SET confirmed_id=?1,confirmed_ver=?2 WHERE id=?3",
            params![current.file_id,current.version,id])?;
        // Inject failure on the second INSERT. Even if the outer caller
        // commits after the error, the savepoint must roll back the baseline.
        db.execute_batch("CREATE TRIGGER fixture_fail_receipt BEFORE INSERT ON wps_path_policy_receipt_v1
            BEGIN SELECT RAISE(ABORT, 'synthetic receipt publication interruption'); END;")?;
        {
            let mut tx = db.transaction()?;
            assert!(commit_first_receipt(&mut tx,&scope,&policy,path,&current,id,&raw,&receipt).is_err());
            tx.commit()?;
        }
        let base_count: i64 = db.query_row("SELECT COUNT(*) FROM wps_base", [], |r|r.get(0))?;
        let receipt_count: i64 = db.query_row("SELECT COUNT(*) FROM wps_path_policy_receipt_v1", [], |r|r.get(0))?;
        let confirmed_count: i64 = db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NOT NULL", [], |r|r.get(0))?;
        assert_eq!((base_count,receipt_count,confirmed_count),(0,0,1));
        assert!(read(&mut db).is_err());
        db.execute_batch("DROP TRIGGER fixture_fail_receipt;
            CREATE TRIGGER fixture_abort_receipt BEFORE INSERT ON wps_path_policy_receipt_v1
            BEGIN SELECT RAISE(ROLLBACK, 'synthetic full transaction abort'); END;")?;
        {
            let mut tx = db.transaction()?;
            assert!(commit_first_receipt(&mut tx,&scope,&policy,path,&current,id,&raw,&receipt).is_err());
            assert!(tx.is_autocommit());
            // The SQL engine aborted the transaction; no caller can turn
            // that failed transition into a committed partial baseline.
            assert!(tx.commit().is_err());
        }
        let base_count: i64 = db.query_row("SELECT COUNT(*) FROM wps_base",[],|r|r.get(0))?;
        let receipt_count: i64 = db.query_row("SELECT COUNT(*) FROM wps_path_policy_receipt_v1",[],|r|r.get(0))?;
        assert_eq!((base_count,receipt_count),(0,0));
        assert!(read(&mut db).is_err());
        db.execute_batch("DROP TRIGGER fixture_abort_receipt;")?;
        // An explicit same-receipt requalification may finish the local
        // transaction only; no external commit/replay is involved.
        let mut stale = current.clone(); stale.version += 1;
        {
            let mut tx = db.transaction()?;
            assert!(commit_first_receipt(&mut tx,&scope,&policy,path,&stale,id,&raw,&receipt).is_err());
            commit_first_receipt(&mut tx,&scope,&policy,path,&current,id,&raw,&receipt)?;
            tx.commit()?;
        }
        assert_eq!(read(&mut db)?,receipt);
        // A real prior SQLite record keeps its exact bytes, including original
        // whitespace and historical clear SHA1. No implicit migration/write.
        let v2_json:String=db.query_row("SELECT receipt_json FROM wps_path_policy_receipt_v1 WHERE path=?1",[path],|r|r.get(0))?;
        let mut legacy_value:serde_json::Value=serde_json::from_str(&v2_json)?;
        legacy_value["schema"]=serde_json::json!(1);
        legacy_value["clear"]["sha1"]=serde_json::json!(::hex::encode(Sha1::digest(&clear_fixture)));
        let legacy_json=format!(" \n{}\n",serde_json::to_string(&legacy_value)?);
        db.execute("UPDATE wps_path_policy_receipt_v1 SET receipt_json=?1 WHERE path=?2",params![legacy_json,path])?;
        let legacy={
            let tx=db.transaction()?;
            let seen=read_current_receipt(&tx,&scope,&policy,path,&current)?;
            tx.commit()?;seen
        };
        legacy.verify_logical(&scope,&policy,path,&current,&mut Cursor::new(&clear_fixture))?;
        let kept:String=db.query_row("SELECT receipt_json FROM wps_path_policy_receipt_v1 WHERE path=?1",[path],|r|r.get(0))?;
        assert_eq!(kept,legacy_json);
        // A new-schema record claiming old logical SHA evidence is not a
        // fallback or an upgrade: hold the exact original unknown bytes.
        legacy_value["schema"]=serde_json::json!(2);
        let mixed_json=serde_json::to_string(&legacy_value)?;
        db.execute("UPDATE wps_path_policy_receipt_v1 SET receipt_json=?1 WHERE path=?2",params![mixed_json,path])?;
        {
            let tx=db.transaction()?;
            assert!(read_current_receipt(&tx,&scope,&policy,path,&current).is_err());
            tx.commit()?;
        }
        let kept:String=db.query_row("SELECT receipt_json FROM wps_path_policy_receipt_v1 WHERE path=?1",[path],|r|r.get(0))?;
        assert_eq!(kept,mixed_json);
        db.execute("UPDATE wps_path_policy_receipt_v1 SET receipt_json=?1 WHERE path=?2",params![v2_json,path])?;
        assert_eq!(read(&mut db)?,receipt);
        {
            let mut tx = db.transaction()?;
            assert!(commit_first_receipt(&mut tx,&scope,&policy,path,&current,id,&raw,&receipt).is_err());
            assert!(initialize_receipt_index(&mut tx,&receipt.binding,&scope,&policy,&admission).is_err());
            tx.commit()?;
        }
        // A second retained confirmed claim for the same physical provider
        // object must retire neither baseline nor receipt; readback holds.
        db.execute("INSERT INTO wps_upload_revision VALUES('synthetic-duplicate-object','Root/Vault/other.bin',?1,?2,'other.bin',0,0,?3,?4,?5,?6)",
            params![current.group_id,current.parent_id,receipt.clear.blake3,receipt.clear.size,current.file_id,current.version])?;
        assert!(read(&mut db).is_err());
        db.execute("DELETE FROM wps_upload_revision WHERE id='synthetic-duplicate-object'",[])?;
        assert_eq!(read(&mut db)?,receipt);

        // Even a different numeric object cannot attach under a case alias
        // of the already-qualified path/sibling namespace.
        let alias_path = "Root/Vault/A.bin";
        let alias_id = "synthetic-case-alias";
        let mut alias = current.clone(); alias.file_id += 1; alias.name = "A.bin".into();
        let alias_receipt = PathPolicyReceipt::candidate(receipt.binding.clone(),&scope,&policy,alias_path,
            alias.clone(),receipt.wire.clone(),receipt.clear.clone())?;
        db.execute("INSERT INTO wps_upload_revision VALUES(?1,?2,?3,?4,?5,0,0,?6,?7,?8,?9)",
            params![alias_id,alias_path,alias.group_id,alias.parent_id,alias.name,receipt.clear.blake3,
                receipt.clear.size,alias.file_id,alias.version])?;
        let mut alias_raw: serde_json::Value = serde_json::from_str(&raw)?;
        alias_raw["remote_id"] = serde_json::json!(alias.file_id);
        alias_raw["remote_name"] = serde_json::json!(alias.name);
        alias_raw["upload_revision"]["id"] = serde_json::json!(alias_id);
        {
            let mut tx = db.transaction()?;
            assert!(commit_first_receipt(&mut tx,&scope,&policy,alias_path,&alias,alias_id,
                &alias_raw.to_string(),&alias_receipt).is_err());
            tx.commit()?;
        }
        let base_count: i64 = db.query_row("SELECT COUNT(*) FROM wps_base",[],|r|r.get(0))?;
        let receipt_count: i64 = db.query_row("SELECT COUNT(*) FROM wps_path_policy_receipt_v1",[],|r|r.get(0))?;
        assert_eq!((base_count,receipt_count),(1,1));
        assert_eq!(read(&mut db)?,receipt);
        let actual: String = db.query_row("SELECT data FROM wps_base WHERE path=?1",[path],|r|r.get(0))?;
        assert_eq!(actual,raw);
        let original_census = exact_meta(&db,FRESH_CENSUS_KEY)?;
        db.execute("UPDATE wps_meta SET value=?1 WHERE key=?2",params!["{}",FRESH_CENSUS_KEY])?;
        assert!(read(&mut db).is_err());
        db.execute("UPDATE wps_meta SET value=?1 WHERE key=?2",params![original_census,FRESH_CENSUS_KEY])?;
        assert_eq!(read(&mut db)?,receipt);
        db.execute("UPDATE wps_base SET data=?1 WHERE path=?2",params![format!(" {raw}"),path])?;
        assert!(read(&mut db).is_err());
        Ok(())
    }

    #[test]
    fn path_codec_provenance_checks_wire_logical_scope_and_exact_revision() {
        let (policy, scope, receipt, remote, wire, clear) = fixture();
        let path = "Root/Vault/a.bin";
        let restored: PathPolicyReceipt = serde_json::from_slice(&serde_json::to_vec(&receipt).unwrap()).unwrap();
        restored.verify_wire(&scope, &policy, path, &remote, &mut Cursor::new(&wire)).unwrap();
        let budget = BoundedDecodeBudget { max_cipher_bytes:wire.len() as u64,
            max_decoded_bytes:clear.len() as u64, max_intermediate_bytes:wire.len() as u64,
            max_peak_bytes:(2*wire.len()+clear.len()) as u64, max_zstd_window_log:27 };
        let mut private = Cursor::new(Vec::new());
        // As in production: the decoder reopens this handle, so it must be shareable.
        let mut spill = tempfile::NamedTempFile::new().unwrap();
        restored.verify_decode_private(&scope, &policy, path, &remote, &mut Cursor::new(&wire),
            &mut private, Some(spill.as_file_mut()), budget).unwrap();
        let decoded = private.into_inner();
        assert_eq!(decoded, clear);
        restored.verify_logical(&scope, &policy, path, &remote, &mut Cursor::new(&decoded)).unwrap();
        let mut occupied = Cursor::new(vec![1,2,3]);
        assert!(restored.verify_decode_private(&scope, &policy, path, &remote, &mut Cursor::new(&wire),
            &mut occupied, None, budget).is_err());
        assert_eq!(occupied.into_inner(), vec![1,2,3]);
        let mut corrupt = wire.clone(); corrupt[0] ^= 1;
        let mut untouched = Cursor::new(Vec::new());
        assert!(restored.verify_decode_private(&scope, &policy, path, &remote, &mut Cursor::new(corrupt),
            &mut untouched, None, budget).is_err());
        assert!(untouched.into_inner().is_empty());
        let mut extra = wire.clone(); extra.push(0);
        assert!(restored.verify_wire(&scope, &policy, path, &remote, &mut Cursor::new(extra)).is_err());
        let mut wrong = decoded; wrong[0] ^= 1;
        assert!(restored.verify_logical(&scope, &policy, path, &remote, &mut Cursor::new(wrong)).is_err());
        let mut stale = remote.clone(); stale.version += 1;
        assert!(restored.validate_current(&scope, &policy, path, &stale).is_err());
        assert!(restored.validate_current(&FreshScopeProjection::from_observed_root(&"b".repeat(64),7,6,"Root").unwrap(), &policy, path, &remote).is_err());
        assert!(restored.validate_current(&scope, &policy, "Root/public.bin", &remote).is_err());
        // Numeric account/root binding and policy stay unchanged while the
        // provider display remaps. Exact UTF-8 projection retires old proof.
        let remapped = FreshScopeProjection::from_observed_root(&scope.scope_digest,7,6,"\u{65b0}Root").unwrap();
        assert_eq!(remapped.scope_digest, scope.scope_digest);
        assert!(restored.validate_current(&remapped,&policy,path,&remote).is_err());
        assert!(restored.validate_current(&remapped,&policy,"\u{65b0}Root/Vault/a.bin",&remote).is_err());
        let case_alias = FreshScopeProjection::from_observed_root(&scope.scope_digest,7,6,"root").unwrap();
        assert!(restored.validate_current(&case_alias,&policy,path,&remote).is_err());
        let mut moved_parent = remote.clone(); moved_parent.parents[0].parent_id = 123;
        assert!(restored.validate_current(&scope,&policy,path,&moved_parent).is_err());
        let mut stale_parent = remote.clone(); stale_parent.parents[0].version += 1;
        assert!(restored.validate_current(&scope,&policy,path,&stale_parent).is_err());
        let mut substituted_parent = remote.clone(); substituted_parent.parents[0].folder_id = 123;
        substituted_parent.parent_id = 123;
        assert!(restored.validate_current(&scope,&policy,path,&substituted_parent).is_err());
        let mut renamed_parent = remote.clone(); renamed_parent.parents[0].name = "Other".into();
        assert!(restored.validate_current(&scope,&policy,path,&renamed_parent).is_err());
        assert!(PathPolicyReceipt::candidate(restored.binding.clone(),&scope,&policy,path,moved_parent,
            restored.wire.clone(),restored.clear.clone()).is_err());
        assert!(PathPolicyReceipt::candidate(restored.binding.clone(),&scope,&policy,path,renamed_parent,
            restored.wire.clone(),restored.clear.clone()).is_err());
        let wrong_group = FreshScopeProjection::from_observed_root(&scope.scope_digest,9,6,"Root").unwrap();
        assert!(restored.validate_current(&wrong_group,&policy,path,&remote).is_err());
        let raw = PathPolicyReceipt::candidate(restored.binding.clone(), &scope, &policy, "Root/public.bin",
            remote, restored.wire.clone(), restored.clear.clone());
        assert!(raw.is_err());
    }

    #[test]
    fn path_codec_namespace_rename_requires_same_recipe_and_stored_identity() {
        let (policy, scope, receipt, remote, _, _) = fixture();
        let old = "Root/Vault/a.bin";
        assert!(receipt.qualify_rename(&scope, &policy, old, &remote, "Root/public.bin", 11, "public.bin", &[]).is_err());
        assert!(receipt.qualify_rename(&scope, &policy, old, &remote, "Root/Vault/alias.bin", remote.parent_id, &remote.name, &remote.parents).is_err());
        let target = "Root/Vault/b.bin";
        let qualify = || receipt.qualify_rename(&scope, &policy, old, &remote, target, 8, "b.bin", &remote.parents).unwrap();
        let mut renamed = remote.clone(); renamed.version += 1; renamed.name = "b.bin".into();
        let mut wrong_id = renamed.clone(); wrong_id.file_id += 1;
        assert!(qualify().settle(&scope, &policy, wrong_id, receipt.wire.clone()).is_err());
        let mut changed = receipt.wire.clone(); changed.blake3 = "f".repeat(64);
        assert!(qualify().settle(&scope, &policy, renamed.clone(), changed).is_err());
        let moved = qualify().settle(&scope, &policy, renamed.clone(), receipt.wire.clone()).unwrap();
        moved.validate_current(&scope, &policy, target, &renamed).unwrap();
        assert!(moved.validate_current(&scope, &policy, old, &remote).is_err());
    }
}
