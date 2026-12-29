// Per-subfolder and per-file transparent transform policy (V2).
// Included directly into `sdk/rust/src/transform.rs`.

use std::collections::{BTreeMap, BTreeSet};

const TRANSFORM_POLICY_MAX_RULES: usize = 4096;
const TRANSFORM_POLICY_MAX_JSON_BYTES: usize = 1024 * 1024;

/// Target kind for a relative path rule inside a workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformRuleKindV2 {
    Directory,
    File,
}

/// Optional per-stage overrides (`None` inherits from ancestor directories or workspace default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransformRulePatchV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypt: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress: Option<CompressModeV2>,
}

impl TransformRulePatchV2 {
    pub fn is_empty(&self) -> bool {
        self.encrypt.is_none() && self.compress.is_none()
    }
}

/// One directory-subtree or single-file transparent transform override rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransformPathRuleV2 {
    pub kind: TransformRuleKindV2,
    pub path: String,
    pub patch: TransformRulePatchV2,
}

/// Effective resolved transparent transform stages for a specific workspace-relative path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformEffectiveV2 {
    pub encrypt: bool,
    pub compress: CompressModeV2,
}

impl TransformEffectiveV2 {
    pub fn active(self) -> bool {
        self.encrypt || self.compress != CompressModeV2::Off
    }
    fn slot_index(self) -> usize {
        let c = match self.compress {
            CompressModeV2::Off => 0,
            CompressModeV2::Gzip => 1,
            CompressModeV2::Zstd => 2,
        };
        usize::from(self.encrypt) * 3 + c
    }
}

fn canonicalize_transform_rel_path(raw: &str) -> Result<String> {
    ensure!(
        !raw.is_empty() && raw.len() <= 4096 && !raw.starts_with('/') && !raw.ends_with('/') && !raw.contains('\\'),
        "invalid transform rule relative path: {raw:?}"
    );
    for segment in raw.split('/') {
        ensure!(
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && !segment.starts_with('.')
                && !segment.chars().any(|c| c.is_control()),
            "invalid transform rule path segment in {raw:?}"
        );
    }
    Ok(raw.to_lowercase())
}

fn canonicalize_transform_target_path(raw: &str) -> Result<String> {
    ensure!(
        !raw.is_empty() && raw.len() <= 4096 && !raw.starts_with('/') && !raw.ends_with('/') && !raw.contains('\\'),
        "invalid transform relative path: {raw:?}"
    );
    for segment in raw.split('/') {
        ensure!(
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && !segment.chars().any(|c| c.is_control()),
            "invalid transform path segment in {raw:?}"
        );
    }
    Ok(raw.to_lowercase())
}

/// Workspace-scoped transparent transform policy supporting default settings plus
/// nested directory-subtree (`Directory`) and exact-file (`File`) overrides.
///
/// Precedence:
/// 1. Workspace `base` (`encrypt`, `compress`).
/// 2. Matching `Directory` ancestor rules from shallowest to deepest.
/// 3. Matching exact `File` rule (when resolving a file path).
#[derive(Clone)]
pub struct TransformPolicyV2 {
    base: std::sync::Arc<TransformConfigV2>,
    rules: Vec<TransformPathRuleV2>,
    slots: std::sync::Arc<[Option<TransformV2>; 6]>,
}

impl fmt::Debug for TransformPolicyV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransformPolicyV2")
            .field("base", &self.base)
            .field("rules", &self.rules)
            .finish()
    }
}

impl PartialEq for TransformPolicyV2 {
    fn eq(&self, other: &Self) -> bool {
        self.base == other.base && self.rules == other.rules
    }
}
impl Eq for TransformPolicyV2 {}

impl TransformPolicyV2 {
    pub fn new(base: TransformConfigV2, rules: Vec<TransformPathRuleV2>) -> Result<Self> {
        ensure!((1..=9).contains(&base.gzip_level), "compression level must be between 1 and 9");
        ensure!(rules.len() <= TRANSFORM_POLICY_MAX_RULES, "transform rule count exceeds limit");

        let mut seen = BTreeSet::new();
        let mut normalized = Vec::with_capacity(rules.len());
        let mut needs_crypt = base.encrypt;
        for rule in rules {
            ensure!(!rule.patch.is_empty(), "transform rule patch cannot be empty for {:?}", rule.path);
            let path = canonicalize_transform_rel_path(&rule.path)?;
            ensure!(seen.insert((rule.kind, path.clone())), "duplicate transform rule for {:?} {}", rule.kind, path);
            if rule.patch.encrypt == Some(true) {
                needs_crypt = true;
            }
            normalized.push(TransformPathRuleV2 { kind: rule.kind, path, patch: rule.patch });
        }
        normalized.sort_by(|a, b| {
            a.path
                .len()
                .cmp(&b.path.len())
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.kind.cmp(&b.kind))
        });

        let shared_crypt = if needs_crypt {
            ensure!(
                !base.crypt_password.is_empty(),
                "transform encryption rule requires transform_crypt_password (option) or credentials.transform_crypt_password (environment variable name)"
            );
            Some(RcloneCrypt::new(&base.crypt_password, base.crypt_password2.as_deref())?)
        } else {
            None
        };

        let mut slots: [Option<TransformV2>; 6] = [None, None, None, None, None, None];
        for encrypt in [false, true] {
            if encrypt && shared_crypt.is_none() {
                continue;
            }
            for compress in [CompressModeV2::Off, CompressModeV2::Gzip, CompressModeV2::Zstd] {
                let eff = TransformEffectiveV2 { encrypt, compress };
                if !eff.active() {
                    continue;
                }
                let cfg = TransformConfigV2 {
                    encrypt,
                    compress,
                    crypt_password: if encrypt { base.crypt_password.clone() } else { String::new() },
                    crypt_password2: if encrypt { base.crypt_password2.clone() } else { None },
                    gzip_level: base.gzip_level,
                };
                let engine = TransformEngine {
                    compress,
                    level: base.gzip_level,
                    crypt: if encrypt { shared_crypt.clone() } else { None },
                };
                slots[eff.slot_index()] = Some(TransformV2 { config: cfg, engine });
            }
        }

        Ok(Self {
            base: std::sync::Arc::new(base),
            rules: normalized,
            slots: std::sync::Arc::new(slots),
        })
    }

    pub fn parse_rules_json(raw: Option<&str>) -> Result<Vec<TransformPathRuleV2>> {
        let Some(text) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        ensure!(text.len() <= TRANSFORM_POLICY_MAX_JSON_BYTES, "WPS option transform_rules exceeds 1 MiB");
        serde_json::from_str(text).context("parse WPS option transform_rules JSON array")
    }

    pub fn from_sources(
        option: impl Fn(&str) -> Option<String>,
        credential: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let rules = Self::parse_rules_json(option("transform_rules").as_deref())?;
        let base = TransformConfigV2::from_sources(option, credential)?;
        Self::new(base, rules)
    }

    pub fn from_options(options: &BTreeMap<String, String>, credentials: &BTreeMap<String, String>) -> Result<Self> {
        Self::from_sources(|k| options.get(k).cloned(), |k| credentials.get(k).cloned())
    }

    pub fn to_options(&self) -> Result<BTreeMap<String, String>> {
        let mut out = self.base.to_options();
        if !self.rules.is_empty() {
            out.insert("transform_rules".into(), serde_json::to_string(&self.rules)?);
        }
        Ok(out)
    }

    pub fn base(&self) -> &TransformConfigV2 {
        &self.base
    }

    pub fn rules(&self) -> &[TransformPathRuleV2] {
        &self.rules
    }

    pub fn has_rules(&self) -> bool {
        !self.rules.is_empty()
    }

    /// True when the default or at least one path rule can enable compression or encryption.
    pub fn any_active(&self) -> bool {
        self.base.active()
            || self.rules.iter().any(|r| {
                r.patch.encrypt == Some(true)
                    || matches!(r.patch.compress, Some(CompressModeV2::Gzip | CompressModeV2::Zstd))
            })
    }

    /// Workspace binding fingerprint.
    /// When `rules` is empty, returns the exact legacy `TransformConfigV2::fingerprint()`
    /// (`Some(...)` when active, `None` when completely off) for 100% compatibility.
    pub fn fingerprint(&self) -> Option<String> {
        if self.rules.is_empty() {
            return self.base.active().then(|| self.base.fingerprint());
        }
        if !self.any_active() {
            return None;
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"wps365-transform-policy-v2\0");
        hasher.update(&[u8::from(self.base.encrypt)]);
        hasher.update(&[match self.base.compress {
            CompressModeV2::Off => 0u8,
            CompressModeV2::Gzip => 1u8,
            CompressModeV2::Zstd => 2u8,
        }]);
        hasher.update(&self.base.gzip_level.to_le_bytes());
        if self.slots[TransformEffectiveV2 { encrypt: true, compress: CompressModeV2::Off }.slot_index()].is_some()
            || !self.base.crypt_password.is_empty()
        {
            hasher.update(blake3::hash(self.base.crypt_password.as_bytes()).as_bytes());
            hasher.update(blake3::hash(self.base.crypt_password2.as_deref().unwrap_or("").as_bytes()).as_bytes());
        }
        let canonical = serde_json::to_vec(&self.rules).expect("serialize canonical transform rules");
        hasher.update(&(canonical.len() as u64).to_le_bytes());
        hasher.update(&canonical);
        Some(hasher.finalize().to_hex().to_string())
    }

    fn resolve_inner(&self, relative_path: &str, is_directory: bool) -> Result<TransformEffectiveV2> {
        let target = canonicalize_transform_target_path(relative_path)?;
        let mut out = TransformEffectiveV2 { encrypt: self.base.encrypt, compress: self.base.compress };
        // Sorted exact ancestor lookups avoid a full rule scan for each file.
        let mut apply = |path: &str, kind: TransformRuleKindV2| {
            if let Ok(i) = self.rules.binary_search_by(|rule| {
                rule.path.len().cmp(&path.len())
                    .then_with(|| rule.path.as_str().cmp(path))
                    .then_with(|| rule.kind.cmp(&kind))
            }) {
                let patch = self.rules[i].patch;
                if let Some(enc) = patch.encrypt { out.encrypt = enc; }
                if let Some(comp) = patch.compress { out.compress = comp; }
            }
        };
        for (index, _) in target.match_indices('/') {
            apply(&target[..index], TransformRuleKindV2::Directory);
        }
        apply(&target, if is_directory { TransformRuleKindV2::Directory } else { TransformRuleKindV2::File });
        Ok(out)
    }

    /// Resolve effective stages for a workspace-relative file path.
    pub fn resolve(&self, relative_path: &str) -> Result<TransformEffectiveV2> {
        self.resolve_inner(relative_path, false)
    }

    /// Resolve effective stages for a workspace-relative directory path.
    pub fn resolve_directory(&self, relative_dir_path: &str) -> Result<TransformEffectiveV2> {
        self.resolve_inner(relative_dir_path, true)
    }

    /// Return the pre-initialized [`TransformV2`] for `relative_path`, or `None` when raw/off.
    pub fn transform_for_path(&self, relative_path: &str) -> Result<Option<&TransformV2>> {
        let eff = self.resolve(relative_path)?;
        if !eff.active() {
            return Ok(None);
        }
        Ok(Some(
            self.slots[eff.slot_index()]
                .as_ref()
                .expect("active transform slot pre-initialized in TransformPolicyV2::new"),
        ))
    }
}

#[cfg(test)]
mod transform_policy_tests {
    use super::*;

    #[test]
    fn per_subfolder_and_file_transform_policy_inheritance_and_override() {
        let base = TransformConfigV2 {
            encrypt: false,
            compress: CompressModeV2::Off,
            crypt_password: "subfolder-secret-key".into(),
            crypt_password2: Some("subfolder-salt".into()),
            gzip_level: 3,
        };
        let rules = vec![
            TransformPathRuleV2 {
                kind: TransformRuleKindV2::Directory,
                path: "Docs".into(),
                patch: TransformRulePatchV2 { encrypt: Some(true), compress: Some(CompressModeV2::Gzip) },
            },
            TransformPathRuleV2 {
                kind: TransformRuleKindV2::Directory,
                path: "Docs/Public".into(),
                patch: TransformRulePatchV2 { encrypt: Some(false), compress: Some(CompressModeV2::Off) },
            },
            TransformPathRuleV2 {
                kind: TransformRuleKindV2::File,
                path: "Docs/Public/vip.bin".into(),
                patch: TransformRulePatchV2 { encrypt: Some(true), compress: Some(CompressModeV2::Zstd) },
            },
            TransformPathRuleV2 {
                kind: TransformRuleKindV2::Directory,
                path: "Archive".into(),
                patch: TransformRulePatchV2 { encrypt: None, compress: Some(CompressModeV2::Zstd) },
            },
        ];
        let policy = TransformPolicyV2::new(base, rules).unwrap();
        assert!(policy.any_active());
        assert!(policy.has_rules());
        assert!(policy.fingerprint().is_some());

        assert_eq!(policy.resolve("readme.txt").unwrap(), TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Off });
        assert!(policy.transform_for_path("readme.txt").unwrap().is_none());

        assert_eq!(policy.resolve("docs/report.pdf").unwrap(), TransformEffectiveV2 { encrypt: true, compress: CompressModeV2::Gzip });
        assert_eq!(policy.resolve("Docs/Public/open.txt").unwrap(), TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Off });
        assert!(policy.transform_for_path("Docs/Public/open.txt").unwrap().is_none());

        assert_eq!(policy.resolve("docs/public/vip.bin").unwrap(), TransformEffectiveV2 { encrypt: true, compress: CompressModeV2::Zstd });
        assert_eq!(policy.resolve("Archive/2026/pack.tar").unwrap(), TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Zstd });

        // Verify actual wire encoding/decoding per path.
        let payload = b"per-subfolder transform verification payload ".repeat(64);
        let t_docs = policy.transform_for_path("Docs/report.pdf").unwrap().unwrap();
        let wire_docs = t_docs.encode_bytes(&payload).unwrap();
        assert_eq!(&wire_docs[..8], CRYPT_MAGIC);
        assert_eq!(t_docs.decode_bytes(&wire_docs).unwrap(), payload);

        let t_arch = policy.transform_for_path("Archive/data.log").unwrap().unwrap();
        let wire_arch = t_arch.encode_bytes(&payload).unwrap();
        assert_ne!(&wire_arch[..8], CRYPT_MAGIC);
        assert_eq!(t_arch.decode_bytes(&wire_arch).unwrap(), payload);
    }

    #[test]
    fn policy_rejects_missing_password_when_only_subfolder_rule_enables_encrypt() {
        let base = TransformConfigV2::default();
        let rules = vec![TransformPathRuleV2 {
            kind: TransformRuleKindV2::Directory,
            path: "Vault".into(),
            patch: TransformRulePatchV2 { encrypt: Some(true), compress: None },
        }];
        assert!(TransformPolicyV2::new(base, rules).is_err());
    }

    #[test]
    fn resolve_allows_dotfiles_and_dotdirs_while_rejecting_traversal() {
        let base = TransformConfigV2 {
            encrypt: false,
            compress: CompressModeV2::Gzip,
            crypt_password: "dotfile-secret-key".into(),
            crypt_password2: None,
            gzip_level: 3,
        };
        let rules = vec![TransformPathRuleV2 {
            kind: TransformRuleKindV2::Directory,
            path: "Docs".into(),
            patch: TransformRulePatchV2 { encrypt: Some(true), compress: Some(CompressModeV2::Zstd) },
        }];
        let policy = TransformPolicyV2::new(base, rules).unwrap();

        // Root-level dotfiles & dotdirs resolve cleanly against workspace default.
        assert_eq!(
            policy.resolve(".gitignore").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Gzip }
        );
        assert_eq!(
            policy.resolve(".env").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Gzip }
        );
        assert_eq!(
            policy.resolve(".github/ci.yml").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Gzip }
        );
        assert_eq!(
            policy.resolve(".github/workflows/ci.yml").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Gzip }
        );
        assert_eq!(
            policy.resolve_directory(".github").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Gzip }
        );

        // Dotfiles & dotdirs under a ruled ancestor inherit the ancestor rule.
        assert_eq!(
            policy.resolve("Docs/.gitignore").unwrap(),
            TransformEffectiveV2 { encrypt: true, compress: CompressModeV2::Zstd }
        );
        assert_eq!(
            policy.resolve("Docs/.github/ci.yml").unwrap(),
            TransformEffectiveV2 { encrypt: true, compress: CompressModeV2::Zstd }
        );

        // Traversal segments and invalid characters are still strictly rejected.
        assert!(policy.resolve(".").is_err());
        assert!(policy.resolve("..").is_err());
        assert!(policy.resolve("./.gitignore").is_err());
        assert!(policy.resolve("../.gitignore").is_err());
        assert!(policy.resolve("Docs/../secret.txt").is_err());
        assert!(policy.resolve("Docs/./a.txt").is_err());
        assert!(policy.resolve("Docs\\.gitignore").is_err());
        assert!(policy.resolve("Docs/\0.env").is_err());
    }
}
