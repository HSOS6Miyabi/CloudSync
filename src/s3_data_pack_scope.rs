//! Data-only S3 pack namespace, conditional head CAS, and historical range request
//! scope (anchored on 70e5791 -> 6e8141c).
//!
//! Enforces strict domain disjointness between Direct Data Pack (`data-pack/...`),
//! Direct Split V4 (`data-split/...`), and Preview Pack (`preview/...`).
//! An authenticated owner must prove the exact Operator, namespace, and observed
//! head; a successful PUT never establishes a baseline without independent readback.

use super::{s3_preview_strong_etag, S3_PREVIEW_MANIFEST_MAX, S3_PREVIEW_PACK_MAX};
use crate::immutable_pack::{self, Domain, Entry, Manifest, PackInfo, RecordCodec};
use anyhow::{ensure, Context, Result};
use opendal::Operator;
use serde::{Deserialize, Serialize};

pub(crate) fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes().any(|b| b != b'0')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn hash(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalSeal {
    pub generation: u64,
    pub digest: String,
    pub bytes: u64,
    pub etag: String,
}

impl HistoricalSeal {
    pub fn valid(&self) -> bool {
        self.generation > 0
            && digest(&self.digest)
            && self.bytes > 0
            && self.bytes <= S3_PREVIEW_MANIFEST_MAX
            && s3_preview_strong_etag(&self.etag)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub etag: String,
    pub pointer_digest: String,
    pub pointer_bytes: u64,
    pub manifest: HistoricalSeal,
}

impl Head {
    pub fn valid(&self) -> bool {
        s3_preview_strong_etag(&self.etag)
            && digest(&self.pointer_digest)
            && self.pointer_bytes > 0
            && self.pointer_bytes <= 65536
            && self.manifest.valid()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub repo_id: String,
    pub binding_id: String,
    pub owner_incarnation: String,
    pub remote_epoch: String,
    pub operator_name: String,
    pub operator_root: String,
    pub head: Option<Head>,
}

impl Scope {
    pub fn valid(&self) -> bool {
        [
            &self.repo_id,
            &self.binding_id,
            &self.owner_incarnation,
            &self.remote_epoch,
        ]
        .into_iter()
        .all(|s| digest(s))
            && !self.operator_name.is_empty()
            && self.operator_root.starts_with('/')
            && self.operator_root.ends_with('/')
            && self.operator_root.len() > 1
            && !self.operator_root.contains("//")
            && !self.operator_root.split('/').any(|p| p == "." || p == "..")
            && self
                .operator_root
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
            && self.head.as_ref().is_none_or(Head::valid)
    }

    pub fn namespace(&self) -> Result<String> {
        ensure!(self.valid(), "invalid dedicated Data pack scope");
        Ok(format!("data-pack/{}/{}", self.binding_id, self.repo_id))
    }

    pub fn head_key(&self) -> Result<String> {
        Ok(format!("{}/head", self.namespace()?))
    }

    pub fn generations_prefix(&self, generation: u64) -> Result<String> {
        ensure!(generation > 0, "invalid Data pack generation");
        Ok(format!("{}/generations/{generation:020}", self.namespace()?))
    }

    pub fn historical_key(&self, seal: &HistoricalSeal) -> Result<String> {
        ensure!(seal.valid(), "invalid observed historical seal");
        Ok(format!(
            "{}/generations/{:020}/{}",
            self.namespace()?,
            seal.generation,
            seal.digest
        ))
    }

    pub fn pack_key(&self, id: &str) -> Result<String> {
        ensure!(digest(id), "invalid immutable Data pack identity");
        Ok(format!("{}/packs/{id}", self.namespace()?))
    }
}

/// Implementer must prove exact already-authenticated dedicated Operator, not
/// infer authority from user credentials, names, HEAD, or request arguments.
pub trait Owner {
    fn current(&self, _op: &Operator) -> Result<Option<Scope>> {
        Ok(None)
    }
    fn authorizes_transition(
        &self,
        _op: &Operator,
        _scope: &Scope,
        _next: &Manifest,
        _immutable: &HistoricalSeal,
    ) -> Result<bool> {
        Ok(false)
    }
    /// V2 authorization is explicit: a legacy owner that only understands
    /// the live projection cannot authorize a combined reference generation.
    fn authorizes_reference_transition(
        &self,_op:&Operator,_scope:&Scope,
        _next:&immutable_pack::reference_lifecycle::ReferenceManifest,
        _immutable:&HistoricalSeal,
    )->Result<bool>{Ok(false)}
    fn authorizes_selected(
        &self,
        _op: &Operator,
        _scope: &Scope,
        _view: &Selected,
    ) -> Result<bool> {
        Ok(false)
    }
}

pub(crate) fn current(op: &Operator, owner: &impl Owner) -> Result<Scope> {
    let i = op.info();
    let c = i.capability();
    let s = owner.current(op)?.context("no dedicated Data pack owner")?;
    ensure!(
        s.valid()
            && i.scheme() == "s3"
            && i.name() == s.operator_name
            && i.root() == s.operator_root
            && c.stat
            && c.read
            && c.read_with_if_match,
        "wrong S3 Data operator or native read capability"
    );
    Ok(s)
}

pub(crate) fn verify_manifest(
    scope: &Scope,
    seal: &HistoricalSeal,
    wire: &[u8],
    codec: &impl RecordCodec,
) -> Result<Manifest> {
    ensure!(
        scope.valid()
            && seal.valid()
            && codec.authenticated_manifest()
            && wire.len() as u64 == seal.bytes
            && hash(wire) == seal.digest,
        "historical Data manifest seal mismatch"
    );
    let m = codec.open_manifest(wire, seal.generation)?;
    immutable_pack::validate_manifest(&m)?;
    ensure!(
        m.generation == seal.generation
            && m.binding_id == scope.binding_id
            && m.entries.values().all(|e| e.identity.domain == Domain::Data)
            && m.packs
                .values()
                .all(|p| p.domain == Domain::Data && p.class.domain == Domain::Data)
            && m.tombstones.keys().all(|k| k.starts_with("data:")),
        "cross-domain Data manifest refused"
    );
    Ok(m)
}

/// The same historical seal and authenticated repository context cover the
/// combined reference metadata, not a local sidecar or inferred catalog.
pub(crate) fn verify_reference_manifest(scope:&Scope,seal:&HistoricalSeal,wire:&[u8],codec:&impl RecordCodec)->Result<immutable_pack::reference_lifecycle::ReferenceManifest>{
 ensure!(scope.valid()&&seal.valid()&&codec.authenticated_manifest()&&wire.len() as u64==seal.bytes&&hash(wire)==seal.digest,"historical Data reference manifest seal mismatch");
 let m=codec.open_reference_manifest(wire,seal.generation)?;
 m.validate()?;
 ensure!(m.manifest().binding_id==scope.binding_id&&m.manifest().generation==seal.generation,"Data reference manifest scope differs");Ok(m)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Condition {
    IfNoneMatchStar,
    IfMatch(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadPlan {
    pub(crate) scope: Scope,
    pub(crate) key: String,
    pub(crate) condition: Condition,
    pub(crate) predecessor: Option<Head>,
    pub(crate) next_immutable: HistoricalSeal,
    pub(crate) next_immutable_key: String,
}

impl HeadPlan {
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn condition(&self) -> &Condition {
        &self.condition
    }
    pub fn predecessor(&self) -> Option<&Head> {
        self.predecessor.as_ref()
    }
    pub fn next_immutable(&self) -> &HistoricalSeal {
        &self.next_immutable
    }
    pub fn next_immutable_key(&self) -> &str {
        &self.next_immutable_key
    }
}

pub(crate) fn head_plan(scope: &Scope, next: &HistoricalSeal) -> Result<HeadPlan> {
    ensure!(
        scope.valid()
            && next.valid()
            && scope
                .head
                .as_ref()
                .map_or(0, |h| h.manifest.generation)
                .checked_add(1)
                == Some(next.generation)
            && scope
                .head
                .as_ref()
                .is_none_or(|h| h.manifest.digest != next.digest),
        "Data pack predecessor/generation changed"
    );
    Ok(HeadPlan {
        scope: scope.clone(),
        next_immutable_key: scope.historical_key(next)?,
        key: scope.head_key()?,
        condition: scope
            .head
            .as_ref()
            .map_or(Condition::IfNoneMatchStar, |h| {
                Condition::IfMatch(h.etag.clone())
            }),
        predecessor: scope.head.clone(),
        next_immutable: next.clone(),
    })
}

/// Plan only after the immutable generation object has separately read back
/// exact bytes/ETag. Generation key includes digest so racing candidates do
/// not block each other before native head CAS; losing objects remain orphaned.
pub fn authorize_head(
    op: &Operator,
    owner: &impl Owner,
    seal: &HistoricalSeal,
    wire: &[u8],
    codec: &impl RecordCodec,
) -> Result<HeadPlan> {
    let s = current(op, owner)?;
    let info = op.info();
    let c = info.capability();
    ensure!(
        c.write && c.write_with_if_match && c.write_with_if_not_exists,
        "native S3 conditional writes unavailable"
    );
    let m = verify_manifest(&s, seal, wire, codec)?;
    let p = head_plan(&s, seal)?;
    ensure!(
        owner.authorizes_transition(op, &s, &m, seal)? && current(op, owner)? == s,
        "Data pack transition not authorized/current"
    );
    Ok(p)
}

/// The immutable V2 envelope must have actual independently verified bytes
/// and ETag. Reuse the identical S3 predecessor-conditioned HeadPlan; only
/// the authenticated content and owner authorization differ.
pub(crate) fn authorize_reference_head(op:&Operator,owner:&impl Owner,seal:&HistoricalSeal,wire:&[u8],codec:&impl RecordCodec)->Result<HeadPlan>{
    let s=current(op,owner)?;
    let c=op.info().capability();
    ensure!(c.write&&c.write_with_if_match&&c.write_with_if_not_exists,"native S3 conditional writes unavailable");
    let next=verify_reference_manifest(&s,seal,wire,codec)?;
    let plan=head_plan(&s,seal)?;
    ensure!(owner.authorizes_reference_transition(op,&s,&next,seal)?&&current(op,owner)?==s,"Data Pack reference transition not authorized/current");
    Ok(plan)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selected {
    pub catalog_generation: u64,
    pub catalog_seal: String,
    pub baseline_seal: String,
    pub historical: HistoricalSeal,
    pub entry: Entry,
    pub pack: PackInfo,
    pub pack_etag: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangePlan {
    pub(crate) scope: Scope,
    pub(crate) selected: Selected,
    pub(crate) historical_key: String,
    pub(crate) historical: HistoricalSeal,
    pub(crate) pack_key: String,
    pub(crate) if_match: String,
    pub(crate) range: String,
    pub(crate) content_range: String,
    pub(crate) length: u64,
    pub(crate) stored_digest: String,
}

impl RangePlan {
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    pub fn selected(&self) -> &Selected {
        &self.selected
    }
    pub fn historical_key(&self) -> &str {
        &self.historical_key
    }
    pub fn historical(&self) -> &HistoricalSeal {
        &self.historical
    }
    pub fn pack_key(&self) -> &str {
        &self.pack_key
    }
    pub fn if_match(&self) -> &str {
        &self.if_match
    }
    pub fn range(&self) -> &str {
        &self.range
    }
    pub fn content_range(&self) -> &str {
        &self.content_range
    }
    pub fn length(&self) -> u64 {
        self.length
    }
    pub fn stored_digest(&self) -> &str {
        &self.stored_digest
    }
}

pub(crate) fn range_plan(scope: &Scope, v: &Selected, m: &Manifest) -> Result<RangePlan> {
    let head = scope.head.as_ref().context("Data pack current head absent")?;
    ensure!(
        scope.valid()
            && v.historical.valid()
            && v.historical.generation <= head.manifest.generation
            && (v.historical.generation < head.manifest.generation || v.historical == head.manifest)
            && v.catalog_generation > 0
            && digest(&v.catalog_seal)
            && digest(&v.baseline_seal)
            && s3_preview_strong_etag(&v.pack_etag),
        "Data pack selected authority invalid"
    );
    let e = &v.entry;
    let p = &v.pack;
    ensure!(
        m.generation == v.historical.generation
            && m.binding_id == scope.binding_id
            && e.identity.binding_id == scope.binding_id
            && e.identity.domain == Domain::Data
            && p.domain == Domain::Data
            && p.class.domain == Domain::Data
            && digest(&p.id)
            && digest(&e.stored_digest)
            && p.id == e.pack_id
            && p.len <= S3_PREVIEW_PACK_MAX
            && m.entries.get(&format!("data:{}", e.identity.logical_id)) == Some(e)
            && m.packs.get(&p.id) == Some(p),
        "selected historical record mismatch"
    );
    let end = e
        .offset
        .checked_add(e.stored_len)
        .context("Data pack range overflow")?;
    ensure!(
        e.stored_len > 0
            && e.stored_len <= 9 * 1024 * 1024
            && end <= p.payload_len
            && p.payload_len < p.len,
        "Data pack range extent"
    );
    Ok(RangePlan {
        scope: scope.clone(),
        selected: v.clone(),
        historical_key: scope.historical_key(&v.historical)?,
        historical: v.historical.clone(),
        pack_key: scope.pack_key(&p.id)?,
        if_match: v.pack_etag.clone(),
        range: format!("bytes={}-{}", e.offset, end - 1),
        content_range: format!("bytes {}-{}/{}", e.offset, end - 1, p.len),
        length: e.stored_len,
        stored_digest: e.stored_digest.clone(),
    })
}

/// Future transport must enforce this exact signed GET, status206, unique
/// ETag/Content-Range and bounded digest; it must recheck owner before/after.
pub fn authorize_range(
    op: &Operator,
    owner: &impl Owner,
    v: &Selected,
    wire: &[u8],
    codec: &impl RecordCodec,
) -> Result<RangePlan> {
    let s = current(op, owner)?;
    let m = verify_manifest(&s, &v.historical, wire, codec)?;
    let p = range_plan(&s, v, &m)?;
    ensure!(
        owner.authorizes_selected(op, &s, v)? && current(op, owner)? == s,
        "Data pack selected owner changed"
    );
    Ok(p)
}

/// Actual live V2 member: authenticate the combined envelope, not a
/// legacy manifest or fabricated projection. Reuse exact common 206 plan.
pub(crate) fn authorize_reference_current_range(op:&Operator,owner:&impl Owner,v:&Selected,wire:&[u8],codec:&impl RecordCodec)->Result<RangePlan>{
    let s=current(op,owner)?;
    let head=s.head.as_ref().context("Data Pack reference current head absent")?;
    ensure!(v.historical==head.manifest&&v.catalog_generation==head.manifest.generation&&v.catalog_seal==head.manifest.digest&&v.baseline_seal==head.pointer_digest,"reference current selection differs from owner head");
    let combined=verify_reference_manifest(&s,&v.historical,wire,codec)?;
    let (reference,pack)=combined.catalog().select(&v.entry.identity.logical_id,v.entry.identity.logical_revision,&combined.manifest().packs)?;
    ensure!(reference.class==immutable_pack::reference_lifecycle::ReferenceClass::Live&&reference.member==v.entry&&pack==&v.pack,"reference current member not live/exact");
    let plan=range_plan(&s,v,combined.manifest())?;
    ensure!(owner.authorizes_selected(op,&s,v)?&&current(op,owner)?==s,"Data Pack reference selected owner changed");
    Ok(plan)
}

#[cfg(test)]
#[test]
fn s3_data_pack_namespace_cas_and_historical_range_stay_disjoint() -> Result<()> {
    use crate::immutable_pack::{Format, Identity, PackClass, Placement};
    let h = |s: &str| hash(s.as_bytes());
    let mut s = Scope {
        repo_id: h("repo"),
        binding_id: h("binding"),
        owner_incarnation: h("owner"),
        remote_epoch: h("epoch"),
        operator_name: "owned-synthetic".into(),
        operator_root: "/dedicated/".into(),
        head: None,
    };
    let seal = |g: u64, name: &str| HistoricalSeal {
        generation: g,
        digest: h(name),
        bytes: 128,
        etag: "\"manifest\"".into(),
    };
    let old = seal(1, "old");
    let new = seal(2, "new");
    assert_eq!(head_plan(&s, &old)?.condition, Condition::IfNoneMatchStar);
    assert!(head_plan(&s, &new).is_err());
    assert!(s.head_key()?.starts_with("data-pack/"));
    assert!(!s.head_key()?.starts_with("preview/"));
    s.head = Some(Head {
        etag: "\"head-old\"".into(),
        pointer_digest: h("pointer"),
        pointer_bytes: 64,
        manifest: old.clone(),
    });
    let next = head_plan(&s, &new)?;
    assert_eq!(next.condition, Condition::IfMatch("\"head-old\"".into()));
    assert_eq!(next.predecessor, s.head);
    assert_eq!(next.scope, s);
    assert_eq!(next.next_immutable_key, s.historical_key(&new)?);
    assert_ne!(
        s.historical_key(&new)?,
        s.historical_key(&seal(2, "rival"))?
    );
    assert!(head_plan(&s, &old).is_err());
    let p = PackInfo {
        domain: Domain::Data,
        class: PackClass {
            domain: Domain::Data,
            binding_id: s.binding_id.clone(),
            parent_id: h("parent"),
            directory_id: Some(h("dir")),
            policy_revision: 1,
            key_version: None,
            encrypted: false,
            temperature: 1,
        },
        id: h("pack"),
        len: 4096,
        payload_len: 2048,
    };
    let e = Entry {
        identity: Identity {
            logical_id: h("id"),
            source_version: h("version"),
            logical_revision: 1,
            binding_id: s.binding_id.clone(),
            directory_id: h("dir"),
            policy_revision: 1,
            domain: Domain::Data,
            format: Format::Raw,
            encrypted: false,
            key_version: None,
            plain_len: 100,
            plain_digest: h("plain"),
        },
        placement: Placement {
            parent_id: h("parent"),
            temperature: 1,
        },
        pack_id: p.id.clone(),
        offset: 100,
        stored_len: 100,
        stored_digest: h("range"),
    };
    let m = Manifest {
        generation: 1,
        binding_id: s.binding_id.clone(),
        entries: std::collections::BTreeMap::from([(
            format!("data:{}", e.identity.logical_id),
            e.clone(),
        )]),
        packs: std::collections::BTreeMap::from([(p.id.clone(), p.clone())]),
        tombstones: Default::default(),
    };
    s.head.as_mut().unwrap().manifest = new;
    let mut v = Selected {
        catalog_generation: 2,
        catalog_seal: h("catalog"),
        baseline_seal: h("baseline"),
        historical: old.clone(),
        entry: e.clone(),
        pack: p.clone(),
        pack_etag: "\"pack-tag\"".into(),
    };
    let q = range_plan(&s, &v, &m)?;
    assert_eq!(q.scope, s);
    assert_eq!(q.selected, v);
    assert_eq!(q.historical, old);
    assert_eq!(q.range, "bytes=100-199");
    assert_eq!(q.content_range, "bytes 100-199/4096");
    assert_eq!(q.if_match, "\"pack-tag\"");
    v.historical.generation = 3;
    assert!(range_plan(&s, &v, &m).is_err());
    v.historical = seal(2, "rival");
    assert!(range_plan(&s, &v, &m).is_err());
    v.historical = old;
    v.entry.identity.domain = Domain::Preview;
    assert!(range_plan(&s, &v, &m).is_err());
    v.entry = e;
    v.pack = p;
    v.pack_etag = "W/\"weak\"".into();
    assert!(range_plan(&s, &v, &m).is_err());
    s.operator_root = "/".into();
    assert!(s.head_key().is_err());
    Ok(())
}
