// Detached prospective host contract, not a provider or worker route.
// All observations are supplied by a future authenticated, held host owner.
// Equality here is necessary, not proof that the remote observation is true.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const SPLIT_NAMESPACE: &str = ".cloudsync-direct/processor-v1/s3-split";
const MAX_CATALOG_ROWS: usize = 65_536;

fn digest_text(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn digest<T: Serialize>(x: &T) -> Result<String> {
    Ok(blake3::hash(&serde_json::to_vec(x)?).to_hex().to_string())
}
fn canonical_path(path: &str) -> Result<String> {
    ensure!(!path.is_empty() && path.len() <= 4096 && crate::model::valid_path(path),
        "invalid selected logical path");
    let canonical = path.to_lowercase();
    ensure!(crate::model::valid_path(&canonical)
        && !canonical.split('/').any(|c| c == ".cloudsync-direct" || c.starts_with(".cloudsync-upload-")),
        "reserved or invalid selected path");
    Ok(canonical)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct HostSnapshot {
    pub(crate) binding_digest: String,
    pub(crate) destination_digest: String,
    pub(crate) root_identity_digest: String,
    pub(crate) state_identity_digest: String,
    pub(crate) owner_record_digest: String,
    pub(crate) index_epoch_digest: String,
    pub(crate) repo_id: String,
    pub(crate) qualification_digest: String,
    pub(crate) operator_root: String,
    pub(crate) selection_revision: u64,
    pub(crate) policy_revision: u64,
    pub(crate) split_revision: u64,
}
impl HostSnapshot {
    fn validate(&self) -> Result<()> {
        ensure!([&self.binding_digest, &self.destination_digest, &self.root_identity_digest,
            &self.state_identity_digest, &self.owner_record_digest, &self.index_epoch_digest,
            &self.repo_id, &self.qualification_digest].iter().all(|v| digest_text(v)),
            "invalid host identity digest");
        let prefix = &self.operator_root;
        ensure!(prefix.len() > 2 && prefix.len() <= 4096 && prefix.starts_with('/')
            && prefix.ends_with('/') && !prefix.contains("//")
            && !prefix.contains('\\') && !prefix.chars().any(char::is_control)
            && !prefix.split('/').any(|part| part == "." || part == ".."),
            "dedicated non-root operator prefix required");
        Ok(())
    }
    fn stable_scope(&self) -> Result<String> {
        self.validate()?;
        digest(&("direct-s3-host-catalog-v1", &self.binding_digest, &self.destination_digest,
            &self.root_identity_digest, &self.state_identity_digest, &self.owner_record_digest,
            &self.index_epoch_digest, &self.repo_id, &self.qualification_digest, &self.operator_root))
    }
    // Proposed new namespace only. Existing P6 keys are never redirected.
    // A production issuer must separately prove this namespace is excluded
    // from ordinary Direct scans and does not contain unowned existing data.
    fn split_head_key(&self, logical_id: &str) -> Result<String> {
        self.validate()?;
        ensure!(digest_text(logical_id), "invalid logical identity");
        Ok(format!("{}/{}/{}/{}/head", SPLIT_NAMESPACE, self.binding_digest, self.repo_id, logical_id))
    }
}

// Cold wire strings are checked before retaining their owned allocation.
// serde_json may use bounded scratch space for escaped strings; the enclosing
// input has its own byte cap and exact canonical re-encoding requirement.
fn cold_text<'de, D: serde::Deserializer<'de>>(d: D, max: usize, check: fn(&str) -> bool) -> std::result::Result<String, D::Error> {
    struct CheckedText { max: usize, check: fn(&str) -> bool }
    impl<'de> serde::de::Visitor<'de> for CheckedText {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "qualified cold text of at most {} bytes", self.max)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<String, E> {
            if v.len() > self.max || !(self.check)(v) { return Err(E::custom("cold text extent or value")); }
            Ok(v.to_owned())
        }
    }
    d.deserialize_str(CheckedText { max, check })
}
fn cold_digest<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    cold_text(d, 64, digest_text)
}
fn cold_path<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    cold_text(d, 4096, |p| canonical_path(p).is_ok())
}
fn cold_key<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    cold_text(d, 256, |k| k.starts_with(SPLIT_NAMESPACE) && k.ends_with("/head"))
}
fn cold_etag<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    cold_text(d, 256, strong_etag)
}
fn cold_positive<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    let n = u64::deserialize(d)?;
    if n == 0 { return Err(serde::de::Error::custom("cold positive integer required")); }
    Ok(n)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FreshSplit {
    #[serde(deserialize_with = "cold_path")]
    pub(crate) path: String,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) logical_id: String,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) source_identity_digest: String,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) logical_digest: String,
    #[serde(deserialize_with = "cold_positive")]
    pub(crate) logical_bytes: u64,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) prepared_manifest_digest: String,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) prepared_head_digest: String,
}
impl FreshSplit {
    fn validate(&self) -> Result<String> {
        ensure!([&self.logical_id, &self.source_identity_digest,
            &self.logical_digest, &self.prepared_manifest_digest, &self.prepared_head_digest].iter().all(|v| digest_text(v))
            && self.logical_bytes > 0, "invalid held prepared split candidate");
        canonical_path(&self.path)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservedSplitHead {
    #[serde(deserialize_with = "cold_key")]
    pub(crate) key: String,
    #[serde(deserialize_with = "cold_positive")]
    pub(crate) generation: u64,
    #[serde(deserialize_with = "cold_path")]
    pub(crate) path: String,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) logical_id: String,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) source_identity_digest: String,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) logical_digest: String,
    #[serde(deserialize_with = "cold_positive")]
    pub(crate) logical_bytes: u64,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) manifest_digest: String,
    #[serde(deserialize_with = "cold_digest")]
    pub(crate) head_digest: String,
    #[serde(deserialize_with = "cold_etag")]
    pub(crate) etag: String,
    pub(crate) policy_revision: u64,
    pub(crate) split_revision: u64,
}
fn strong_etag(s: &str) -> bool {
    s.len() >= 3 && s.len() <= 256 && s.starts_with('"') && s.ends_with('"')
        && s[1..s.len() - 1].bytes().all(|b| b >= 0x21 && b <= 0x7e && b != b'"')
}
impl ObservedSplitHead {
    fn validate(&self, host: &HostSnapshot) -> Result<String> {
        ensure!(self.generation > 0 && self.logical_bytes > 0 && strong_etag(&self.etag)
            && [&self.logical_id, &self.source_identity_digest, &self.logical_digest,
                &self.manifest_digest, &self.head_digest].iter().all(|v| digest_text(v))
            && self.key == host.split_head_key(&self.logical_id)?, "invalid split head observation");
        canonical_path(&self.path)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Catalog {
    host_scope: String,
    generation: u64,
    rows: BTreeMap<String, ObservedSplitHead>,
}
impl Catalog {
    // Only a draft empty value. Not a provider census and not index creation.
    pub(crate) fn empty_draft(host: &HostSnapshot) -> Result<Self> {
        Ok(Self { host_scope: host.stable_scope()?, generation: 0, rows: BTreeMap::new() })
    }
    fn validate(&self, host: &HostSnapshot) -> Result<()> {
        ensure!(self.host_scope == host.stable_scope()? && self.rows.len() <= MAX_CATALOG_ROWS,
            "catalog owner mismatch or bound exceeded");
        ensure!((self.generation == 0) == self.rows.is_empty(), "invalid empty catalog generation");
        let mut ids = BTreeSet::new();
        let mut sources = BTreeSet::new();
        for (path, row) in &self.rows {
            ensure!(row.validate(host)? == *path && ids.insert(&row.logical_id)
                && sources.insert(&row.source_identity_digest),
                "duplicate logical/source identity or path projection");
        }
        Ok(())
    }
    // Only the detached fresh-only catalog is restorable. The independently
    // qualified current host is mandatory; serialized identity is not authority.
    pub(crate) fn recover_cold(host: &HostSnapshot, raw: &[u8], seal: &str, generation: i64) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct ColdPath(#[serde(deserialize_with = "cold_path")] String);
        struct ColdRows(BTreeMap<String, ObservedSplitHead>);
        impl<'de> Deserialize<'de> for ColdRows {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                struct Rows;
                impl<'de> serde::de::Visitor<'de> for Rows {
                    type Value = ColdRows;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        write!(f, "bounded unique canonical fresh rows")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self::Value, A::Error> {
                        let mut rows = BTreeMap::new();
                        while let Some(ColdPath(path)) = map.next_key::<ColdPath>()? {
                            if rows.len() >= MAX_CATALOG_ROWS || rows.contains_key(&path)
                                || canonical_path(&path).ok().as_deref() != Some(path.as_str()) {
                                return Err(serde::de::Error::custom("cold row count, duplicate or path"));
                            }
                            let row: ObservedSplitHead = map.next_value()?;
                            if row.generation != 1 {
                                return Err(serde::de::Error::custom("cold row not fresh generation"));
                            }
                            rows.insert(path, row);
                        }
                        Ok(ColdRows(rows))
                    }
                }
                d.deserialize_map(Rows)
            }
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ColdCatalog {
            #[serde(deserialize_with = "cold_digest")]
            host_scope: String,
            generation: u64,
            rows: ColdRows,
        }
        ensure!(!raw.is_empty() && raw.len() <= 16 * 1024 * 1024 && digest_text(seal)
            && blake3::hash(raw).to_hex().as_str() == seal, "cold catalog extent/digest mismatch");
        let generation = u64::try_from(generation).context("cold catalog generation invalid")?;
        ensure!(generation <= MAX_CATALOG_ROWS as u64, "cold catalog generation exceeds bound");
        let wire: ColdCatalog = serde_json::from_slice(raw)?;
        ensure!(wire.generation == generation && generation == wire.rows.0.len() as u64
            && wire.rows.0.values().all(|r| r.generation == 1), "cold fresh-only generation/count mismatch");
        let restored = Self { host_scope: wire.host_scope, generation: wire.generation, rows: wire.rows.0 };
        restored.validate(host)?;
        ensure!(serde_json::to_vec(&restored)? == raw && restored.sealed_digest(host)? == seal,
            "cold catalog is not exact canonical bytes");
        Ok(restored)
    }

    pub(crate) fn contains_exact_head(&self, host: &HostSnapshot, observed: &ObservedSplitHead) -> Result<bool> {
        self.validate(host)?;
        let path = observed.validate(host)?;
        Ok(self.rows.get(&path) == Some(observed))
    }

    pub(crate) fn sealed_digest(&self, host: &HostSnapshot) -> Result<String> {
        self.validate(host)?;
        digest(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FreshDraft {
    host: HostSnapshot,
    prior_catalog_digest: String,
    prior_catalog_generation: u64,
    selected: FreshSplit,
    path_key: String,
    head_key: String,
}
impl FreshDraft {
    // Neither an absent head observation nor an empty catalog is authority:
    // the future issuer must independently observe and fence both.
    pub(crate) fn plan(expected: &HostSnapshot, current: &HostSnapshot, catalog: &Catalog,
        expected_catalog_digest: &str, selected: FreshSplit, observed_head: Option<&ObservedSplitHead>) -> Result<Self> {
        ensure!(expected == current, "current host/selection/policy changed");
        let path_key = selected.validate()?;
        let prior_catalog_digest = catalog.sealed_digest(current)?;
        ensure!(prior_catalog_digest == expected_catalog_digest && observed_head.is_none(),
            "catalog changed or remote head not absent");
        ensure!(catalog.rows.len() < MAX_CATALOG_ROWS && !catalog.rows.contains_key(&path_key)
            && !catalog.rows.values().any(|x| x.logical_id == selected.logical_id
                || x.source_identity_digest == selected.source_identity_digest),
            "fresh path or logical/source identity already has history");
        let head_key = current.split_head_key(&selected.logical_id)?;
        Ok(Self { host: current.clone(), prior_catalog_digest,
            prior_catalog_generation: catalog.generation, selected, path_key, head_key })
    }

    // Reconcile only an independently observed exact committed head; this
    // returns a proposed in-memory delta. No SQL, filesystem or provider
    // writes. Future caller must CAS prior catalog + pending in one transaction.
    pub(crate) fn observed_commit_delta(&self, current: &HostSnapshot, catalog: &Catalog,
        current_selected: &FreshSplit, observed: &ObservedSplitHead) -> Result<CatalogDelta> {
        ensure!(&self.host == current && &self.selected == current_selected,
            "current owner, policy or held source changed");
        ensure!(catalog.generation == self.prior_catalog_generation
            && catalog.sealed_digest(current)? == self.prior_catalog_digest,
            "catalog CAS predecessor changed");
        ensure!(observed.validate(current)? == self.path_key && observed.key == self.head_key
            && observed.path == self.selected.path && observed.generation == 1
            && observed.logical_id == self.selected.logical_id
            && observed.source_identity_digest == self.selected.source_identity_digest
            && observed.logical_digest == self.selected.logical_digest
            && observed.logical_bytes == self.selected.logical_bytes
            && observed.manifest_digest == self.selected.prepared_manifest_digest
            && observed.head_digest == self.selected.prepared_head_digest
            && observed.policy_revision == current.policy_revision
            && observed.split_revision == current.split_revision,
            "observed head does not prove the exact prepared generation");
        let mut next = catalog.clone();
        ensure!(next.rows.insert(self.path_key.clone(), observed.clone()).is_none(),
            "fresh path already exists");
        next.generation = next.generation.checked_add(1).context("catalog generation overflow")?;
        let next_digest = next.sealed_digest(current)?;
        Ok(CatalogDelta { expected_catalog_digest: self.prior_catalog_digest.clone(), next_digest, next })
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CatalogDelta {
    pub(crate) expected_catalog_digest: String,
    pub(crate) next_digest: String,
    pub(crate) next: Catalog,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(c: char) -> String { c.to_string().repeat(64) }
    fn owner() -> HostSnapshot {
        HostSnapshot { binding_digest: h('a'), destination_digest: h('b'), root_identity_digest: h('c'),
            state_identity_digest: h('d'), owner_record_digest: h('e'), index_epoch_digest: h('f'),
            repo_id: h('1'), qualification_digest: h('2'), operator_root: "/owned-prefix/".into(),
            selection_revision: 4, policy_revision: 5, split_revision: 6 }
    }
    fn selected(path: &str, id: char) -> FreshSplit {
        FreshSplit { path: path.into(), logical_id: h(id), source_identity_digest: h(id),
            logical_digest: h('4'), logical_bytes: 131_089, prepared_manifest_digest: h('5'), prepared_head_digest: h('6') }
    }
    fn observed(host: &HostSnapshot, s: &FreshSplit) -> Result<ObservedSplitHead> {
        Ok(ObservedSplitHead { key: host.split_head_key(&s.logical_id)?, generation: 1,
            path: s.path.clone(), logical_id: s.logical_id.clone(), source_identity_digest: s.source_identity_digest.clone(),
            logical_digest: s.logical_digest.clone(), logical_bytes: s.logical_bytes, manifest_digest: s.prepared_manifest_digest.clone(),
            head_digest: s.prepared_head_digest.clone(), etag: "\"fixture-etag\"".into(), policy_revision: host.policy_revision, split_revision: host.split_revision })
    }

    #[test]
    fn direct_s3_fresh_split_two_logical_heads_and_catalog_cas() -> Result<()> {
        let host = owner();
        let first = selected("Data/a.bin", '7');
        let second = selected("Data/b.bin", '8');
        let initial = Catalog::empty_draft(&host)?;
        let empty = initial.sealed_digest(&host)?;
        let a = FreshDraft::plan(&host, &host, &initial, &empty, first.clone(), None)?;
        let stale_b = FreshDraft::plan(&host, &host, &initial, &empty, second.clone(), None)?;
        assert_ne!(a.head_key, stale_b.head_key);
        let head_a = observed(&host, &first)?;
        let da = a.observed_commit_delta(&host, &initial, &first, &head_a)?;
        assert_eq!(initial.generation, 0);
        assert!(stale_b.observed_commit_delta(&host, &da.next, &second, &observed(&host, &second)?).is_err());
        let b = FreshDraft::plan(&host, &host, &da.next, &da.next_digest, second.clone(), None)?;
        let db = b.observed_commit_delta(&host, &da.next, &second, &observed(&host, &second)?)?;
        assert_eq!(db.next.generation, 2);
        assert_eq!(db.next.rows.get("data/a.bin"), Some(&head_a));
        assert_eq!(db.next.rows.len(), 2);
        assert!(a.observed_commit_delta(&host, &db.next, &first, &head_a).is_err());
        assert!(FreshDraft::plan(&host, &host, &db.next, &db.next_digest, selected("DATA/A.BIN", '9'), None).is_err());
        assert!(FreshDraft::plan(&host, &host, &db.next, &db.next_digest, selected("Data/new.bin", '7'), None).is_err());
        let mut alias = selected("Data/new.bin", '9');
        alias.source_identity_digest = first.source_identity_digest.clone();
        assert!(FreshDraft::plan(&host, &host, &db.next, &db.next_digest, alias, None).is_err());
        Ok(())
    }

    #[test]
    fn direct_s3_fresh_split_rejects_owner_policy_source_and_head_drift() -> Result<()> {
        let host = owner();
        let s = selected("d/file", '7');
        let catalog = Catalog::empty_draft(&host)?;
        let token = catalog.sealed_digest(&host)?;
        let plan = FreshDraft::plan(&host, &host, &catalog, &token, s.clone(), None)?;
        let head = observed(&host, &s)?;
        assert!(FreshDraft::plan(&host, &host, &catalog, &token, s.clone(), Some(&head)).is_err());
        for i in 0..6 {
            let mut changed = host.clone();
            match i {
                0 => changed.owner_record_digest = h('8'),
                1 => changed.root_identity_digest = h('9'),
                2 => changed.state_identity_digest = h('9'),
                3 => changed.selection_revision += 1,
                4 => changed.policy_revision += 1,
                _ => changed.split_revision += 1,
            }
            assert!(FreshDraft::plan(&host, &changed, &catalog, &token, s.clone(), None).is_err());
            assert!(plan.observed_commit_delta(&changed, &catalog, &s, &head).is_err());
        }
        let mut late = s.clone();
        late.source_identity_digest = h('9');
        assert!(plan.observed_commit_delta(&host, &catalog, &late, &head).is_err());
        for i in 0..6 {
            let mut rival = head.clone();
            match i {
                0 => rival.key = host.split_head_key(&h('8'))?,
                1 => rival.generation = 2,
                2 => rival.manifest_digest = h('8'),
                3 => rival.etag = "W/\"fixture\"".into(),
                4 => rival.policy_revision += 1,
                _ => rival.head_digest = h('8'),
            }
            assert!(plan.observed_commit_delta(&host, &catalog, &s, &rival).is_err());
        }
        assert!(FreshDraft::plan(&host, &host, &catalog, &token,
            selected(".cloudsync-direct/processor-v1/s3-split/other", '9'), None).is_err());
        assert_eq!(catalog.sealed_digest(&host)?, token);
        Ok(())
    }
}
