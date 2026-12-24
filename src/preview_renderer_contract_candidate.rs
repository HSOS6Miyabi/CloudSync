//! Candidate: pure authorization, format, and evidence contract for self-hosted previews.
//! Intentionally not registered. No file access, renderer, keys, network, or I/O.
//! Authority and metadata facts MUST come from the real trusted caller, not extensions,
//! request payloads, path guesses, or this module. Existing preview_pack remains independent.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub repository: u64,
    pub logical_id: u64,
    pub generation: u64,
    pub source_digest: [u8; 32],
    pub source_len: u64,
    pub directory: u64,
    pub policy_revision: u64,
    pub key_epoch: u64,
    pub authority_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format { Png, Jpeg, Bmp, Gif, Tiff, Pdf, Mp4H264, Office, Other }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renderer { BuiltinWic, WindowsPdf, MediaFoundationH264 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability { CompleteLocal, Placeholder, Partial, Unknown }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome { Unavailable, Hold }

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub source_bytes: u64,
    pub max_edge: u32,
    pub max_encoded: u64,
    pub deadline_ms: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Current {
    pub version: Version,
    pub authorized: bool,
    pub self_hosted: bool,
    pub key_available: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SourceEvidence {
    pub version: Version,
    pub availability: Availability,
    /// True only from trusted bounded classification of bytes, not filename/extension.
    pub recognized_format: Format,
    /// Caller proved private verified input and source digest/length before render.
    pub private_verified_input: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct RenderPlan {
    version: Version,
    renderer: Renderer,
    renderer_revision: u64,
    limits: Limits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding { Png, Jpeg, Other }

#[derive(Debug, Clone, Copy)]
pub struct RenderEvidence {
    pub version: Version,
    pub renderer: Renderer,
    pub renderer_revision: u64,
    pub source_rechecked: bool,
    pub completed: bool,
    pub elapsed_ms: u64,
    pub encoded_bytes: u64,
    pub encoding: Encoding,
    pub width: u32,
    pub height: u32,
    /// Caller has bounded, actually decoded the output; header dimensions alone do not suffice.
    pub valid_bounded_decode: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct EncryptedRecord {
    pub version: Version,
    pub renderer_revision: u64,
    pub requested_edge: u32,
    pub width: u32,
    pub height: u32,
    pub encoded_bytes: u64,
    pub encoding: Encoding,
    /// Established by authenticated manifest/record validation using the scoped key.
    pub authenticated_record: bool,
    pub scoped_encrypted_pack: bool,
    pub valid_bounded_decode: bool,
}

fn check_current(expected: Version, current: Current) -> Result<(), Outcome> {
    if current.authorized && current.self_hosted && current.key_available
        && expected == current.version && expected.key_epoch != 0
        && expected.generation != 0 && expected.policy_revision != 0
        && expected.authority_epoch != 0
    { Ok(()) } else { Err(Outcome::Hold) }
}

fn valid_limits(l: Limits) -> bool {
    l.source_bytes > 0 && l.deadline_ms > 0 && l.deadline_ms <= 30_000
        && (16..=1024).contains(&l.max_edge)
        && l.max_encoded > 0 && l.max_encoded <= 1024 * 1024
}

fn valid_output(l: Limits, w: u32, h: u32, bytes: u64, encoding: Encoding, decoded: bool) -> bool {
    decoded && matches!(encoding, Encoding::Png | Encoding::Jpeg)
        && w > 0 && h > 0 && w <= l.max_edge && h <= l.max_edge
        && bytes > 0 && bytes <= l.max_encoded
}

pub fn plan_render(expected: Version, now: Current, source: SourceEvidence,
    available_renderer: Option<(Renderer, u64)>, limits: Limits) -> Result<RenderPlan, Outcome> {
    check_current(expected, now)?;
    if !valid_limits(limits) || source.version != expected { return Err(Outcome::Hold); }
    if source.availability != Availability::CompleteLocal { return Err(Outcome::Unavailable); }
    if !source.private_verified_input { return Err(Outcome::Hold); }
    if expected.source_len == 0 || expected.source_len > limits.source_bytes {
        return Err(Outcome::Unavailable);
    }
    let allowed = match source.recognized_format {
        Format::Png | Format::Jpeg | Format::Bmp | Format::Gif | Format::Tiff => Renderer::BuiltinWic,
        Format::Pdf => Renderer::WindowsPdf,
        Format::Mp4H264 => Renderer::MediaFoundationH264,
        Format::Office | Format::Other => return Err(Outcome::Unavailable),
    };
    match available_renderer {
        Some((renderer, revision)) if renderer == allowed && revision != 0 =>
            Ok(RenderPlan { version: expected, renderer, renderer_revision: revision, limits }),
        _ => Err(Outcome::Unavailable),
    }
}

/// Evidence gate only: a trusted caller still must use the authenticated preview_pack
/// publisher, with scope/key/current-source checks at the actual commit.
pub fn accept_render(plan: RenderPlan, now: Current, evidence: RenderEvidence) -> Result<(), Outcome> {
    check_current(plan.version, now)?;
    if evidence.version != plan.version || evidence.renderer != plan.renderer
        || evidence.renderer_revision != plan.renderer_revision || !evidence.source_rechecked {
        return Err(Outcome::Hold);
    }
    if !evidence.completed || evidence.elapsed_ms > plan.limits.deadline_ms
        || !valid_output(plan.limits, evidence.width, evidence.height, evidence.encoded_bytes,
            evidence.encoding, evidence.valid_bounded_decode) {
        return Err(Outcome::Unavailable);
    }
    Ok(())
}

/// Cross-device reading has no source-file availability argument and no render fallback.
/// Only authenticated encrypted data for the exact requested version, scope and renderer is valid.
/// The real caller must perform authenticated manifest/range reads, decode, and authority rechecks.
pub fn accept_encrypted_read(expected: Version, before: Current, after: Current,
    renderer_revision: u64, limits: Limits, record: EncryptedRecord) -> Result<(), Outcome> {
    check_current(expected, before)?;
    check_current(expected, after)?;
    if !valid_limits(limits) || renderer_revision == 0 || record.version != expected
        || !record.authenticated_record || !record.scoped_encrypted_pack
        || record.renderer_revision != renderer_revision || record.requested_edge != limits.max_edge {
        return Err(Outcome::Hold);
    }
    if !valid_output(limits, record.width, record.height, record.encoded_bytes,
        record.encoding, record.valid_bounded_decode) { return Err(Outcome::Unavailable); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn version() -> Version { Version { repository: 1, logical_id: 2, generation: 3,
        source_digest: [4; 32], source_len: 1024, directory: 5,
        policy_revision: 6, key_epoch: 7, authority_epoch: 8 } }
    fn current() -> Current { Current { version: version(), authorized: true,
        self_hosted: true, key_available: true } }
    fn source(format: Format) -> SourceEvidence { SourceEvidence { version: version(),
        availability: Availability::CompleteLocal, recognized_format: format,
        private_verified_input: true } }
    fn limits() -> Limits { Limits { source_bytes: 4096, max_edge: 256,
        max_encoded: 4096, deadline_ms: 1000 } }
    fn plan() -> RenderPlan { plan_render(version(), current(), source(Format::Png),
        Some((Renderer::BuiltinWic, 1)), limits()).unwrap() }
    fn evidence() -> RenderEvidence { RenderEvidence { version: version(),
        renderer: Renderer::BuiltinWic, renderer_revision: 1, source_rechecked: true,
        completed: true, elapsed_ms: 500, encoded_bytes: 100, encoding: Encoding::Png,
        width: 256, height: 128, valid_bounded_decode: true } }
    fn record() -> EncryptedRecord { EncryptedRecord { version: version(), renderer_revision: 1,
        requested_edge: 256, width: 256, height: 128, encoded_bytes: 100, encoding: Encoding::Png,
        authenticated_record: true, scoped_encrypted_pack: true, valid_bounded_decode: true } }

    #[test] fn trusted_format_families_only() {
        for (f,r) in [(Format::Png,Renderer::BuiltinWic),(Format::Jpeg,Renderer::BuiltinWic),
            (Format::Bmp,Renderer::BuiltinWic),(Format::Gif,Renderer::BuiltinWic),
            (Format::Tiff,Renderer::BuiltinWic),(Format::Pdf,Renderer::WindowsPdf),
            (Format::Mp4H264,Renderer::MediaFoundationH264)] {
            assert!(plan_render(version(),current(),source(f),Some((r,1)),limits()).is_ok());
        }
        for f in [Format::Office,Format::Other] {
            assert_eq!(plan_render(version(),current(),source(f),Some((Renderer::BuiltinWic,1)),
                limits()).unwrap_err(),Outcome::Unavailable);
        }
        assert!(plan_render(version(),current(),source(Format::Pdf),
            Some((Renderer::BuiltinWic,1)),limits()).is_err());
    }
    #[test] fn unavailable_without_hydration_or_handler() {
        for a in [Availability::Placeholder,Availability::Partial,Availability::Unknown] {
            let s = SourceEvidence { availability:a, ..source(Format::Pdf) };
            assert_eq!(plan_render(version(),current(),s,Some((Renderer::WindowsPdf,1)),limits())
                .unwrap_err(),Outcome::Unavailable);
        }
        assert_eq!(plan_render(version(),current(),source(Format::Mp4H264),None,limits())
            .unwrap_err(),Outcome::Unavailable);
    }
    #[test] fn key_authority_and_verified_source_required() {
        for c in [Current {authorized:false,..current()},Current {key_available:false,..current()},
            Current {self_hosted:false,..current()}] {
            assert_eq!(plan_render(version(),c,source(Format::Png),Some((Renderer::BuiltinWic,1)),
                limits()).unwrap_err(),Outcome::Hold);
        }
        let s=SourceEvidence {private_verified_input:false,..source(Format::Png)};
        assert_eq!(plan_render(version(),current(),s,Some((Renderer::BuiltinWic,1)),limits())
            .unwrap_err(),Outcome::Hold);
    }
    #[test] fn exact_source_and_limits_required() {
        let s=SourceEvidence {version:Version { generation:4,..version() },..source(Format::Png)};
        assert_eq!(plan_render(version(),current(),s,Some((Renderer::BuiltinWic,1)),limits())
            .unwrap_err(),Outcome::Hold);
        assert!(plan_render(version(),current(),source(Format::Png),Some((Renderer::BuiltinWic,1)),
            Limits {source_bytes:1,..limits()}).is_err());
    }
    #[test] fn only_complete_bounded_decode_valid() {
        assert!(accept_render(plan(),current(),evidence()).is_ok());
        for e in [RenderEvidence {elapsed_ms:1001,..evidence()},
            RenderEvidence {completed:false,..evidence()},RenderEvidence {width:257,..evidence()},
            RenderEvidence {height:0,..evidence()},RenderEvidence {encoded_bytes:4097,..evidence()},
            RenderEvidence {encoding:Encoding::Other,..evidence()},
            RenderEvidence {valid_bounded_decode:false,..evidence()}] {
            assert_eq!(accept_render(plan(),current(),e).unwrap_err(),Outcome::Unavailable);
        }
    }
    #[test] fn current_source_rechecked_after_render() {
        let changed=Current {version:Version {generation:4,..version()},..current()};
        assert_eq!(accept_render(plan(),changed,evidence()).unwrap_err(),Outcome::Hold);
        assert_eq!(accept_render(plan(),current(),RenderEvidence {source_rechecked:false,..evidence()})
            .unwrap_err(),Outcome::Hold);
    }
    #[test] fn encrypted_cross_device_read_no_source() {
        assert!(accept_encrypted_read(version(),current(),current(),1,limits(),record()).is_ok());
        for r in [EncryptedRecord {authenticated_record:false,..record()},
            EncryptedRecord {scoped_encrypted_pack:false,..record()},
            EncryptedRecord {version:Version {key_epoch:8,..version()},..record()},
            EncryptedRecord {version:Version {directory:8,..version()},..record()},
            EncryptedRecord {renderer_revision:2,..record()}] {
            assert_eq!(accept_encrypted_read(version(),current(),current(),1,limits(),r)
                .unwrap_err(),Outcome::Hold);
        }
    }
    #[test] fn encrypted_cross_device_revocation_or_version_drift() {
        for c in [Current {authorized:false,..current()},Current {key_available:false,..current()},
            Current {version:Version {authority_epoch:9,..version()},..current()},
            Current {version:Version {source_digest:[0;32],..version()},..current()}] {
            assert_eq!(accept_encrypted_read(version(),current(),c,1,limits(),record())
                .unwrap_err(),Outcome::Hold);
        }
        assert_eq!(accept_encrypted_read(version(),current(),current(),1,limits(),
            EncryptedRecord {valid_bounded_decode:false,..record()}).unwrap_err(),Outcome::Unavailable);
    }
}

