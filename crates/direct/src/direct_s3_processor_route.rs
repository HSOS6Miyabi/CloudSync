//! Direct S3 processor routing (pure planning model + owner-bound runtime).
//!
//! The pure `plan()` model stays side-effect-free and deterministic; the
//! companion `runtime` submodule implements explicit workspace opt-in binding,
//! selection/policy/split revision fencing, live S3 capability qualification,
//! held-source post-transform measurement, durable catalog/publication adapter
//! integration, and cold-readback verification with zero silent Raw fallback.
use cloudsync_base::{allow_roots::{Binding, Scope, Selection},large_file_chunk::Limits,model::valid_path,processor_policy::{Compression, NameMode, Policy}};
use cloudsync_formats::{immutable_pack::{Domain, Format, PackBuilder, MAX_RECORD},large_file_chunk_policy::{LargeFileSplitPolicyV2, SplitDecisionV2, SplitSettingV2}};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[path = "direct_s3_route_runtime.rs"]
pub mod runtime;
pub use runtime::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Admission { LegacyNotEnrolled, ExplicitOptIn }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendEvidence { QualifiedS3Conditional, Unsupported, Unknown }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hold { UnsupportedBackend, Selection, BindingOrRevision, UnknownWire, UnsupportedNaming, Policy, WireMismatch, Codec, NoSpecialLayout, IneligiblePack, Singleton, DuplicatePath, BatchLimit }

/// Evidence passed from a held-source transform stage. This is a pure value;
/// the live runtime verifies source ownership, revisions, capability
/// qualification, and durable owner/catalog fencing before acting on any plan.
#[derive(Clone, Copy, Debug)]
pub struct WireObservation<'a> {
    pub logical_bytes: u64,
    pub wire_bytes: u64,
    pub format: Format,
    pub encrypted: bool,
    pub key_version: Option<u32>,
    pub exact_small_wire: Option<&'a [u8]>,
}
#[derive(Clone, Copy, Debug)]
pub struct FileInput<'a> {
    pub path: &'a str,
    pub directory_id: &'a str,
    pub excluded_by_existing_rules: bool,
    pub observation: Option<WireObservation<'a>>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    LegacyUnchanged,
    Hold(Hold),
    SplitCandidate(SplitDecisionV2),
    /// Exactly observed nonsplit transform, not a raw legacy upload command.
    NonsplitTransformCandidate,
    /// Candidate peers share directory, format, encryption and key version.
    PackCandidate { peers: Vec<usize> },
}

pub struct RouteContext<'a> {
    pub admission: Admission,
    pub backend: BackendEvidence,
    pub binding: &'a Binding,
    pub selection: &'a Selection,
    pub policy: &'a Policy,
    pub split: &'a LargeFileSplitPolicyV2,
    pub expected_policy_revision: u64,
    pub expected_split_revision: u64,
    pub key_ready: bool,
    pub pack_target_bytes: usize,
    pub limits: Limits,
}
fn format_number(f: Format) -> u8 { match f { Format::Raw => 0, Format::Gzip => 1, Format::Zstd => 2 } }
fn expected_format(c: Compression) -> Format { match c { Compression::Off => Format::Raw, Compression::Gzip => Format::Gzip, Compression::Zstd => Format::Zstd } }
fn opaque_directory_id(s: &str) -> bool { s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) }

/// Plan only. An opted-in unsupported path is HOLD; there is intentionally no
/// route that turns a configured processor into the ordinary Raw publisher.
/// LegacyNotEnrolled is inert even if hypothetical policy values are present.
pub fn plan(ctx: &RouteContext<'_>, files: &[FileInput<'_>]) -> Vec<Route> {
    plan_with_directory_limit(
        ctx,
        files,
        &cloudsync_base::storage_capability::UnlimitedDirectoryUploadLimit,
    )
}

/// Plan with per-directory single-file upload limits. When a directory reports
/// a finite limit `<= wire_bytes`, mandatory forced chunking activates
/// implicitly and takes precedence over Pack for that oversized file.
pub fn plan_with_directory_limit(
    ctx: &RouteContext<'_>,
    files: &[FileInput<'_>],
    limit_provider: &dyn cloudsync_base::storage_capability::DirectoryUploadLimit,
) -> Vec<Route> {
    if ctx.admission == Admission::LegacyNotEnrolled { return vec![Route::LegacyUnchanged; files.len()]; }
    if ctx.backend != BackendEvidence::QualifiedS3Conditional { return vec![Route::Hold(Hold::UnsupportedBackend); files.len()]; }
    if ctx.policy.binding() != ctx.binding || ctx.split.binding() != ctx.binding ||
       ctx.policy.revision() != ctx.expected_policy_revision || ctx.split.revision() != ctx.expected_split_revision {
        return vec![Route::Hold(Hold::BindingOrRevision); files.len()];
    }
    if files.len() > 128 { return vec![Route::Hold(Hold::BatchLimit); files.len()]; }
    let selection = match ctx.selection.clone().checked() { Ok(v) => v, Err(_) => return vec![Route::Hold(Hold::Selection); files.len()] };
    let mut seen = BTreeSet::new();
    if files.iter().any(|f| !valid_path(f.path) || !seen.insert(f.path.to_lowercase())) {
        return vec![Route::Hold(Hold::DuplicatePath); files.len()];
    }
    // Include both normalized logical parent path and authenticated-directory
    // candidate ID. Neither alone is sufficient to group distinct directories.
    let mut groups: BTreeMap<(String, String, u8, bool, Option<u32>), Vec<(usize, u64)>> = BTreeMap::new();
    let mut out = vec![Route::Hold(Hold::UnknownWire); files.len()];
    for (i, file) in files.iter().enumerate() {
        if selection.classify(file.path, file.excluded_by_existing_rules) != Ok(Scope::Include) { out[i] = Route::Hold(Hold::Selection); continue; }
        let effective = match ctx.policy.resolve(ctx.binding, file.path, true, ctx.key_ready) { Ok(v) => v, Err(_) => { out[i] = Route::Hold(Hold::Policy); continue; } };
        // Candidate does not provide a full encrypted-name routing contract.
        if effective.name != NameMode::Plain { out[i] = Route::Hold(Hold::UnsupportedNaming); continue; }
        let wire = match file.observation { Some(v) => v, None => continue };
        if wire.format != expected_format(effective.compress) || wire.encrypted != effective.content_crypt ||
            (wire.format == Format::Raw && !wire.encrypted && wire.logical_bytes != wire.wire_bytes) ||
            (wire.encrypted && (!ctx.key_ready || wire.key_version.unwrap_or(0) == 0)) || (!wire.encrypted && wire.key_version.is_some()) {
            out[i] = Route::Hold(Hold::WireMismatch); continue;
        }
        let (setting, _forced) = match ctx.split.resolve_for_upload(ctx.binding, file.path, wire.wire_bytes, limit_provider) { Ok(v) => v, Err(_) => { out[i] = Route::Hold(Hold::Policy); continue; } };
        let decision = match setting.decide(wire.wire_bytes, wire.exact_small_wire, ctx.limits) { Ok(v) => v, Err(_) => { out[i] = Route::Hold(Hold::Codec); continue; } };
        match decision {
            SplitDecisionV2::ProposedSplit { .. } | SplitDecisionV2::OnePartWrapper { .. } => { out[i] = Route::SplitCandidate(decision); continue; }
            SplitDecisionV2::PassThrough => {}
        }
        if effective.pack {
            if !opaque_directory_id(file.directory_id) || !PackBuilder::supports_target(Domain::Data, ctx.pack_target_bytes) ||
                wire.logical_bytes == 0 || wire.logical_bytes > MAX_RECORD as u64 || wire.wire_bytes == 0 ||
                wire.wire_bytes >= ctx.pack_target_bytes as u64 {
                out[i] = Route::Hold(Hold::IneligiblePack); continue;
            }
            let parent = file.path.rsplit_once('/').map_or("", |(p, _)| p).to_lowercase();
            groups.entry((parent, file.directory_id.to_owned(), format_number(wire.format), wire.encrypted, wire.key_version)).or_default().push((i, wire.wire_bytes));
            out[i] = Route::Hold(Hold::Singleton);
        } else if setting != SplitSettingV2::Off {
            out[i] = Route::NonsplitTransformCandidate;
        } else {
            out[i] = Route::Hold(Hold::NoSpecialLayout);
        }
    }
    // Bound each proposed group by a conservative payload budget; the actual
    // Pack footer/record sealing and its exact rollover still require proof.
    let budget = (ctx.pack_target_bytes as u64).saturating_sub(1024 * 1024);
    let emit = |members: &[usize], out: &mut [Route]| {
        if members.len() >= 2 { for &i in members { out[i] = Route::PackCandidate { peers: members.to_vec() }; } }
    };
    for group in groups.into_values() {
        let mut members = Vec::new(); let mut size = 0u64;
        for (i, wire_len) in group {
            if wire_len > budget { out[i] = Route::Hold(Hold::IneligiblePack); continue; }
            if size.checked_add(wire_len).map_or(true, |n| n > budget) { emit(&members, &mut out); members.clear(); size = 0; }
            members.push(i); size += wire_len;
        }
        emit(&members, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_formats::large_file_chunk_policy::{SplitFormatV2, SplitRuleV2};
    use cloudsync_base::processor_policy::{Effective, Kind, Patch, Rule};

    #[test]
    fn explicit_s3_pure_routes_inherited_wire_split_pack_and_hold() {
        let binding = Binding::new("s3", "fixture", "owner").unwrap();
        let mut on = Effective::default(); on.pack = true; on.compress = Compression::Gzip;
        let policy = Policy::new(binding.clone(), Effective::default(), vec![
            Rule { kind: Kind::Directory, path: "docs".into(), patch: Patch { pack: Some(on.pack), compress: Some(on.compress), ..Patch::default() } },
            Rule { kind: Kind::File, path: "docs/plain".into(), patch: Patch { pack: Some(false), compress: Some(Compression::Off), ..Patch::default() } },
        ]).unwrap();
        let setting = SplitSettingV2::Configured { format: SplitFormatV2::OpenListFolder, threshold_bytes: 4096, part_bytes: 2048 };
        let split = LargeFileSplitPolicyV2::new(binding.clone(), 0, SplitSettingV2::Off, vec![SplitRuleV2 { kind: Kind::Directory, path: "docs".into(), setting }]).unwrap();
        let selection = Selection::All;
        let mut c = RouteContext { admission: Admission::ExplicitOptIn, backend: BackendEvidence::QualifiedS3Conditional, binding: &binding, selection: &selection, policy: &policy, split: &split, expected_policy_revision: 0, expected_split_revision: 0, key_ready: false, pack_target_bytes: 8 * 1024 * 1024, limits: Limits { max_object_bytes: 64 * 1024 * 1024, max_part_bytes: 8 * 1024 * 1024, max_parts: 64, max_name_bytes: 240 } };
        let dir = "1".repeat(64);
        let wire = |n, format| Some(WireObservation { logical_bytes: if format == Format::Raw { n } else { 8192 }, wire_bytes: n, format, encrypted: false, key_version: None, exact_small_wire: None });
        let files = [
            FileInput { path: "docs/a", directory_id: &dir, excluded_by_existing_rules: false, observation: wire(4096, Format::Gzip) },
            FileInput { path: "docs/b", directory_id: &dir, excluded_by_existing_rules: false, observation: wire(1024, Format::Gzip) },
            FileInput { path: "docs/big", directory_id: &dir, excluded_by_existing_rules: false, observation: wire(4097, Format::Gzip) },
            FileInput { path: "docs/sub/c", directory_id: &dir, excluded_by_existing_rules: false, observation: wire(1024, Format::Gzip) },
            FileInput { path: "docs/plain", directory_id: &dir, excluded_by_existing_rules: false, observation: wire(1024, Format::Raw) },
            FileInput { path: "docs/deny", directory_id: &dir, excluded_by_existing_rules: true, observation: wire(1024, Format::Gzip) },
            FileInput { path: "docs/unknown", directory_id: &dir, excluded_by_existing_rules: false, observation: None },
            FileInput { path: "other/file", directory_id: &dir, excluded_by_existing_rules: false, observation: wire(1024, Format::Raw) },
        ];
        let out = plan(&c, &files);
        assert_eq!(out[0], Route::PackCandidate { peers: vec![0, 1] }); assert_eq!(out[1], out[0]);
        assert!(matches!(out[2], Route::SplitCandidate(SplitDecisionV2::ProposedSplit { data_parts: 3, .. })));
        assert_eq!(out[3], Route::Hold(Hold::Singleton)); assert_eq!(out[4], Route::NonsplitTransformCandidate);
        assert_eq!(out[5], Route::Hold(Hold::Selection)); assert_eq!(out[6], Route::Hold(Hold::UnknownWire)); assert_eq!(out[7], Route::Hold(Hold::NoSpecialLayout));
        c.backend = BackendEvidence::Unknown; assert!(plan(&c, &files).iter().all(|r| *r == Route::Hold(Hold::UnsupportedBackend)));
        c.backend = BackendEvidence::Unsupported; assert!(plan(&c, &files).iter().all(|r| *r == Route::Hold(Hold::UnsupportedBackend)));
        c.admission = Admission::LegacyNotEnrolled; assert!(plan(&c, &files).iter().all(|r| *r == Route::LegacyUnchanged));
        c.admission = Admission::ExplicitOptIn; c.backend = BackendEvidence::QualifiedS3Conditional; c.expected_policy_revision = 1;
        assert!(plan(&c, &files).iter().all(|r| *r == Route::Hold(Hold::BindingOrRevision)));
    }

    #[test]
    fn directory_limits_force_observed_wire_split_before_pack_in_qualified_planner() {
        use cloudsync_base::storage_capability::{
            DirectoryUploadLimit, UnlimitedDirectoryUploadLimit, UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
        };
        use std::cell::RefCell;
        const DRIVER_MAX: u64 = 32 * 1024;
        struct ObservedDirectories(RefCell<Vec<String>>);
        impl DirectoryUploadLimit for ObservedDirectories {
            fn max_single_file_upload_bytes(&self, rel_dir: &str) -> u64 {
                self.0.borrow_mut().push(rel_dir.to_owned());
                match rel_dir {
                    "heterogeneous/limited" => DRIVER_MAX,
                    "heterogeneous/unlimited" => UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
                    _ => panic!("unexpected query instead of exact target parent"),
                }
            }
        }
        let binding = Binding::new("s3", "fixture", "owner").unwrap();
        let mut defaults = Effective::default();
        defaults.pack = true;
        let policy = Policy::new(binding.clone(), defaults, vec![
            Rule { kind: Kind::Directory, path: "heterogeneous/limited".into(),
                patch: Patch { compress: Some(Compression::Gzip), ..Patch::default() } },
        ]).unwrap();
        let split = LargeFileSplitPolicyV2::off(binding.clone()); // user split disabled
        let selection = Selection::All;
        let c = RouteContext { admission: Admission::ExplicitOptIn,
            backend: BackendEvidence::QualifiedS3Conditional, binding: &binding, selection: &selection,
            policy: &policy, split: &split, expected_policy_revision: 0, expected_split_revision: 0,
            key_ready: false, pack_target_bytes: 8 * 1024 * 1024,
            limits: Limits { max_object_bytes: 64 * 1024 * 1024, max_part_bytes: 8 * 1024 * 1024,
                max_parts: 64, max_name_bytes: 240 } };
        let limited_id = "1".repeat(64);
        let unlimited_id = "2".repeat(64);
        let gzip = |n| Some(WireObservation { logical_bytes: 64 * 1024, wire_bytes: n,
            format: Format::Gzip, encrypted: false, key_version: None, exact_small_wire: None });
        let raw = Some(WireObservation { logical_bytes: DRIVER_MAX, wire_bytes: DRIVER_MAX,
            format: Format::Raw, encrypted: false, key_version: None, exact_small_wire: None });
        let files = [
            FileInput { path: "heterogeneous/limited/at", directory_id: &limited_id,
                excluded_by_existing_rules: false, observation: gzip(DRIVER_MAX) },
            // Larger logical size alone is not a split decision: the exact
            // compressed wire sizes of these peers are well below the limit.
            FileInput { path: "heterogeneous/limited/a", directory_id: &limited_id,
                excluded_by_existing_rules: false, observation: gzip(8 * 1024) },
            FileInput { path: "heterogeneous/limited/b", directory_id: &limited_id,
                excluded_by_existing_rules: false, observation: gzip(7 * 1024) },
            FileInput { path: "heterogeneous/unlimited/a", directory_id: &unlimited_id,
                excluded_by_existing_rules: false, observation: raw },
            FileInput { path: "heterogeneous/unlimited/b", directory_id: &unlimited_id,
                excluded_by_existing_rules: false, observation: raw },
        ];
        let limits = ObservedDirectories(RefCell::new(Vec::new()));
        let out = plan_with_directory_limit(&c, &files, &limits);
        assert_eq!(out[0], Route::SplitCandidate(SplitDecisionV2::ProposedSplit {
            format: SplitFormatV2::RcloneSimpleJson, wire_bytes: DRIVER_MAX,
            part_bytes: 28 * 1024, data_parts: 2,
        }));
        assert_eq!(out[1], Route::PackCandidate { peers: vec![1, 2] });
        assert_eq!(out[2], out[1]); // oversized peer did not enter the pack
        assert_eq!(out[3], Route::PackCandidate { peers: vec![3, 4] });
        assert_eq!(out[4], out[3]);
        assert_eq!(*limits.0.borrow(), vec![
            "heterogeneous/limited".to_owned(), "heterogeneous/limited".to_owned(),
            "heterogeneous/limited".to_owned(), "heterogeneous/unlimited".to_owned(),
            "heterogeneous/unlimited".to_owned(),
        ]);
        // With the current production default, the public planner remains
        // byte-for-byte equivalent at the level of its pure route decisions.
        let previous = plan(&c, &files);
        assert_eq!(plan_with_directory_limit(&c, &files, &UnlimitedDirectoryUploadLimit), previous);
        assert_eq!(previous[0], Route::PackCandidate { peers: vec![0, 1, 2] });
        assert_eq!(previous[3], out[3]);
        assert_eq!(previous[4], out[4]);
    }

    #[test]
    fn pure_route_negative_matrix_preserves_no_authority_or_raw_fallback() {
        let binding = Binding::new("s3", "fixture", "owner").unwrap();
        let other_binding = Binding::new("s3", "fixture", "other").unwrap();
        let mut defaults = Effective::default(); defaults.pack = true;
        let policy = Policy::new(binding.clone(), defaults, vec![
            Rule { kind: Kind::Directory, path: "encrypted".into(), patch: Patch { content_crypt: Some(true), ..Patch::default() } },
            Rule { kind: Kind::File, path: "docs/gzip".into(), patch: Patch { compress: Some(Compression::Gzip), ..Patch::default() } },
        ]).unwrap();
        let split = LargeFileSplitPolicyV2::off(binding.clone());
        let wrong_split = LargeFileSplitPolicyV2::off(other_binding);
        let selection = Selection::All;
        let mut c = RouteContext { admission: Admission::ExplicitOptIn, backend: BackendEvidence::QualifiedS3Conditional, binding: &binding, selection: &selection, policy: &policy, split: &split, expected_policy_revision: 0, expected_split_revision: 0, key_ready: true, pack_target_bytes: 8 * 1024 * 1024, limits: Limits { max_object_bytes: 64 * 1024 * 1024, max_part_bytes: 8 * 1024 * 1024, max_parts: 64, max_name_bytes: 240 } };
        let id_a = "1".repeat(64); let id_b = "2".repeat(64);
        let observation = |logical: u64, wire: u64, format: Format, key: Option<u32>| Some(WireObservation { logical_bytes: logical, wire_bytes: wire, format, encrypted: key.is_some(), key_version: key, exact_small_wire: None });
        let pair = [
            FileInput { path: "docs/a", directory_id: &id_a, excluded_by_existing_rules: false, observation: observation(1024, 1024, Format::Raw, None) },
            FileInput { path: "docs/b", directory_id: &id_b, excluded_by_existing_rules: false, observation: observation(1024, 1024, Format::Raw, None) },
            FileInput { path: "docs/gzip", directory_id: &id_a, excluded_by_existing_rules: false, observation: observation(2048, 1024, Format::Gzip, None) },
            FileInput { path: "encrypted/a", directory_id: &id_a, excluded_by_existing_rules: false, observation: observation(1024, 1100, Format::Raw, Some(1)) },
            FileInput { path: "encrypted/b", directory_id: &id_a, excluded_by_existing_rules: false, observation: observation(1024, 1100, Format::Raw, Some(2)) },
            FileInput { path: "other/raw-drift", directory_id: &id_a, excluded_by_existing_rules: false, observation: observation(1024, 1023, Format::Raw, None) },
        ];
        let out = plan(&c, &pair);
        assert!(out[..5].iter().all(|r| *r == Route::Hold(Hold::Singleton)));
        assert_eq!(out[5], Route::Hold(Hold::WireMismatch));
        c.key_ready = false; assert_eq!(plan(&c, &pair)[3], Route::Hold(Hold::Policy)); c.key_ready = true;
        c.expected_split_revision = 1; assert!(plan(&c, &pair).iter().all(|r| *r == Route::Hold(Hold::BindingOrRevision))); c.expected_split_revision = 0;
        c.split = &wrong_split; assert!(plan(&c, &pair).iter().all(|r| *r == Route::Hold(Hold::BindingOrRevision))); c.split = &split;
        assert!(plan(&c, &[pair[0], FileInput { path: "DOCS/A", ..pair[0] }]).iter().all(|r| *r == Route::Hold(Hold::DuplicatePath)));
        assert!(plan(&c, &vec![pair[0]; 129]).iter().all(|r| *r == Route::Hold(Hold::BatchLimit)));
        let size = 4 * 1024 * 1024;
        let too_big_pair = [FileInput { path: "big/a", observation: observation(size, size, Format::Raw, None), ..pair[0] }, FileInput { path: "big/b", observation: observation(size, size, Format::Raw, None), ..pair[0] }];
        assert!(plan(&c, &too_big_pair).iter().all(|r| *r == Route::Hold(Hold::Singleton)));
        let rclone = LargeFileSplitPolicyV2::new(binding.clone(), 0, SplitSettingV2::Configured { format: SplitFormatV2::RcloneSimpleJson, threshold_bytes: 4096, part_bytes: 2048 }, vec![]).unwrap();
        c.split = &rclone;
        let data = br#"{"ver":1,"size":30,"nchunks":2}"#;
        let item = FileInput { path: "small/a", observation: Some(WireObservation { logical_bytes: data.len() as u64, wire_bytes: data.len() as u64, format: Format::Raw, encrypted: false, key_version: None, exact_small_wire: Some(data) }), ..pair[0] };
        assert!(matches!(plan(&c, &[item])[0], Route::SplitCandidate(SplitDecisionV2::OnePartWrapper { .. })));
        let absent = FileInput { observation: Some(WireObservation { exact_small_wire: None, ..item.observation.unwrap() }), ..item };
        assert_eq!(plan(&c, &[absent])[0], Route::Hold(Hold::Codec));
    }
}
