// Per-subfolder and per-file transparent transform policy (V2).
// Included directly into `sdk/rust/src/transform.rs`.

use std::collections::{BTreeMap, BTreeSet};

const TRANSFORM_POLICY_MAX_RULES: usize = 4096;
const TRANSFORM_POLICY_MAX_JSON_BYTES: usize = 1024 * 1024;

/// Encoder preferences only. They never change the decoder, key binding or
/// the legacy format fingerprint used by existing WPS workspaces.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WriteLevels {
    pub default: u8,
    pub directories: BTreeMap<String, u8>,
    pub files: BTreeMap<String, u8>,
}

impl WriteLevels {
    pub fn is_empty(&self) -> bool {
        self.default == 0 && self.files.is_empty() && self.directories.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.directories.len() + self.files.len() <= TRANSFORM_POLICY_MAX_RULES,
            "too many compression level overrides");
        let max = max_compression_level(CompressModeV2::Zstd) as u8;
        ensure!(self.default <= max, "compression level must be 0..={max}");
        for (path, level) in self.directories.iter().chain(&self.files) {
            ensure!(*level <= max && canonicalize_transform_target_path(path)? == *path,
                "invalid compression level override");
        }
        Ok(())
    }

    pub fn from_json(raw: &str) -> Result<Self> {
        ensure!(raw.len() <= TRANSFORM_POLICY_MAX_JSON_BYTES, "compression levels exceed 1 MiB");
        let levels: Self = serde_json::from_str(raw)?;
        levels.validate()?;
        Ok(levels)
    }

    /// Caller supplies a normalized lowercase relative path.
    pub fn resolve(&self, path: &str, directory: bool) -> u8 {
        let mut level = self.default;
        for (end, _) in path.match_indices('/') {
            if let Some(&value) = self.directories.get(&path[..end]) { level = value; }
        }
        let exact = if directory { &self.directories } else { &self.files };
        exact.get(path).copied().unwrap_or(level)
    }

    /// Preserve the ancestor preference if a descendant switches back to Zstd.
    pub fn resolve_for_mode(&self, path: &str, directory: bool, mode: CompressModeV2) -> u8 {
        let level = self.resolve(path, directory);
        if u32::from(level) > max_compression_level(mode) { 0 } else { level }
    }

    pub fn encoder(level: u8, mode: CompressModeV2) -> u32 {
        match (level, mode) {
            (0, CompressModeV2::Zstd) => 3,
            (0, _) => 6,
            (n, _) => u32::from(n),
        }
    }
}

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
    pub fn codec_tag(self) -> &'static str {
        match (self.compress, self.encrypt) {
            (CompressModeV2::Off, false) => "plain",
            (CompressModeV2::Gzip, false) => "gzip",
            (CompressModeV2::Zstd, false) => "zstd",
            (CompressModeV2::Off, true) => "crypt",
            (CompressModeV2::Gzip, true) => "gzip+crypt",
            (CompressModeV2::Zstd, true) => "zstd+crypt",
        }
    }
    pub fn from_codec_tag(tag: &str) -> Option<Self> {
        match tag {
            "plain" => Some(Self { compress: CompressModeV2::Off, encrypt: false }),
            "gzip" => Some(Self { compress: CompressModeV2::Gzip, encrypt: false }),
            "zstd" => Some(Self { compress: CompressModeV2::Zstd, encrypt: false }),
            "crypt" => Some(Self { compress: CompressModeV2::Off, encrypt: true }),
            "gzip+crypt" => Some(Self { compress: CompressModeV2::Gzip, encrypt: true }),
            "zstd+crypt" => Some(Self { compress: CompressModeV2::Zstd, encrypt: true }),
            _ => None,
        }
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
                && !crate::model::is_reserved_dot_segment(segment)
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
    levels: Option<std::sync::Arc<WriteLevels>>,
    slots: std::sync::Arc<[Option<TransformV2>]>,
    shared_crypt: Option<RcloneCrypt>,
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
        self.base == other.base && self.rules == other.rules && self.levels == other.levels
    }
}
impl Eq for TransformPolicyV2 {}

impl TransformPolicyV2 {
    pub fn new(base: TransformConfigV2, rules: Vec<TransformPathRuleV2>) -> Result<Self> {
        Self::with_levels(base, rules, None)
    }

    pub fn with_levels(base: TransformConfigV2, rules: Vec<TransformPathRuleV2>, levels: Option<WriteLevels>) -> Result<Self> {
        Self::with_levels_inner(base,rules,levels,false)
    }
    /// Explicit CS-internal keyed metadata identity policy. The ordinary
    /// external SDK constructors and legacy persisted fingerprint readers do
    /// not derive a digest key; only consumers of the new identity opt in.
    pub fn with_internal_identity(base:TransformConfigV2,rules:Vec<TransformPathRuleV2>,
        levels:Option<WriteLevels>)->Result<Self>{
        Self::with_levels_inner(base,rules,levels,true)
    }
    fn with_levels_inner(base:TransformConfigV2,rules:Vec<TransformPathRuleV2>,
        levels:Option<WriteLevels>,internal:bool)->Result<Self>{
        if let Some(levels) = &levels { levels.validate()?; }
        ensure!(valid_compression_level(base.compress,base.gzip_level), "invalid base compression level");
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

        let shared_crypt = if needs_crypt || !base.crypt_password.is_empty() {
            ensure!(
                !base.crypt_password.is_empty(),
                "transform encryption rule requires transform_crypt_password (option) or credentials.transform_crypt_password (environment variable name)"
            );
            Some(if internal{
                RcloneCrypt::new_with_internal_digest_key(&base.crypt_password,base.crypt_password2.as_deref())?
            }else{
                RcloneCrypt::new(&base.crypt_password,base.crypt_password2.as_deref())?
            })
        } else {
            None
        };

        // Cache only requested strengths, sharing one key derivation.
        let mut used = BTreeSet::from([base.gzip_level, WriteLevels::encoder(0, CompressModeV2::Gzip)]);
        if let Some(settings) = &levels {
            for &level in std::iter::once(&settings.default).chain(settings.directories.values()).chain(settings.files.values()) {
                for mode in [CompressModeV2::Gzip, CompressModeV2::Zstd] {
                    used.insert(WriteLevels::encoder(level, mode));
                }
            }
        }
        let slot_count = 6 * max_compression_level(CompressModeV2::Zstd) as usize;
        let mut slots: Vec<Option<TransformV2>> = (0..slot_count).map(|_| None).collect();
        for level in used {
            for encrypt in [false, true] {
                if encrypt && shared_crypt.is_none() {
                    continue;
                }
                for compress in [CompressModeV2::Off, CompressModeV2::Gzip, CompressModeV2::Zstd] {
                    let eff = TransformEffectiveV2 { encrypt, compress };
                    if !eff.active() || !valid_compression_level(compress,level) {
                        continue;
                    }
                    let cfg = TransformConfigV2 {
                        encrypt,
                        compress,
                        crypt_password: if encrypt { base.crypt_password.clone() } else { String::new() },
                        crypt_password2: if encrypt { base.crypt_password2.clone() } else { None },
                        gzip_level: level,
                    };
                    let engine = TransformEngine {
                        compress,
                        level,
                        crypt: if encrypt { shared_crypt.clone() } else { None },
                    };
                    slots[Self::index(eff, level)] = Some(TransformV2 { config: cfg, engine });
                }
            }
        }
        let policy = Self {
            levels: levels.map(std::sync::Arc::new),
            base: std::sync::Arc::new(base),
            rules: normalized,
            slots: slots.into(),
            shared_crypt,
        };
        if let Some(settings) = &policy.levels {
            ensure!(u32::from(settings.default) <= max_compression_level(policy.base.compress),
                "invalid default compression level for {:?}", policy.base.compress);
            for (directory, entries) in [(true, &settings.directories), (false, &settings.files)] {
                for (path, &level) in entries {
                    let mode = policy.resolve_inner(path, directory)?.compress;
                    ensure!(u32::from(level) <= max_compression_level(mode),
                        "invalid explicit compression level for {mode:?}");
                }
            }
        }
        Ok(policy)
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
        let levels = option("transform_write_levels").as_deref().map(WriteLevels::from_json).transpose()?;
        let base = TransformConfigV2::from_sources(option, credential)?;
        Self::with_levels(base, rules, levels)
    }

    pub fn from_sources_with_resolver(
        option: impl Fn(&str) -> Option<String>,
        credential: impl Fn(&str) -> Option<String>,
        resolve_secret: impl Fn(&str, &str) -> Result<Option<String>>,
    ) -> Result<Self> {
        let rules = Self::parse_rules_json(option("transform_rules").as_deref())?;
        let levels = option("transform_write_levels").as_deref().map(WriteLevels::from_json).transpose()?;
        let base = TransformConfigV2::from_sources_with_resolver(option, credential, resolve_secret)?;
        Self::with_levels(base, rules, levels)
    }

    /// Load the actual config/secret resolution once, with the explicitly
    /// selected internal identity schema. No password hash on the keyed API.
    pub fn from_sources_with_resolver_internal(
        option:impl Fn(&str)->Option<String>,
        credential:impl Fn(&str)->Option<String>,
        resolve_secret:impl Fn(&str,&str)->Result<Option<String>>,
    )->Result<Self>{
        let rules=Self::parse_rules_json(option("transform_rules").as_deref())?;
        let levels=option("transform_write_levels").as_deref().map(WriteLevels::from_json).transpose()?;
        let base=TransformConfigV2::from_sources_with_resolver(option,credential,resolve_secret)?;
        Self::with_internal_identity(base,rules,levels)
    }
    pub fn from_options(options: &BTreeMap<String, String>, credentials: &BTreeMap<String, String>) -> Result<Self> {
        Self::from_sources(|k| options.get(k).cloned(), |k| credentials.get(k).cloned())
    }

    pub fn to_options(&self) -> Result<BTreeMap<String, String>> {
        let mut out = self.base.to_options();
        if let Some(settings) = &self.levels {
            out.insert("transform_write_levels".into(), serde_json::to_string(&**settings)?);
        }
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
        self.fingerprint_for(&self.base.crypt_password, self.base.crypt_password2.as_deref().unwrap_or(""))
    }

    /// Compare a recovery candidate without retaining it in cached encoders.
    #[doc(hidden)]
    pub fn matches_recovery_key(&self, password: &str, salt: &str, expected: &str) -> bool {
        self.fingerprint_for(password, salt).as_deref().unwrap_or("off") == expected
    }

    fn fingerprint_for(&self, password: &str, salt: &str) -> Option<String> {
        if self.rules.is_empty() {
            return self.base.active().then(|| self.base.fingerprint_for(password, salt));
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
        if self.slots[Self::index(TransformEffectiveV2 { encrypt: true, compress: CompressModeV2::Off }, WriteLevels::encoder(0, CompressModeV2::Off))].is_some()
            || !password.is_empty()
        {
            hasher.update(blake3::hash(password.as_bytes()).as_bytes());
            hasher.update(blake3::hash(salt.as_bytes()).as_bytes());
        }
        let canonical = serde_json::to_vec(&self.rules).expect("serialize canonical transform rules");
        hasher.update(&(canonical.len() as u64).to_le_bytes());
        hasher.update(&canonical);
        Some(hasher.finalize().to_hex().to_string())
    }

    fn resolve_inner(&self, relative_path: &str, is_directory: bool) -> Result<TransformEffectiveV2> {
        // Fast path: when there are no per-path override rules, skip
        // allocating a lowercased path and scanning `/` ancestors.
        if self.rules.is_empty() {
            let _ = is_directory;
            return Ok(TransformEffectiveV2 { encrypt: self.base.encrypt, compress: self.base.compress });
        }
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

    fn index(eff: TransformEffectiveV2, level: u32) -> usize {
        (level as usize - 1) * 6 + eff.slot_index()
    }

    pub(crate) fn default_encoder(&self) -> Option<TransformV2> {
        let eff = TransformEffectiveV2 { encrypt: self.base.encrypt, compress: self.base.compress };
        let level = self.levels.as_ref().map_or(self.base.gzip_level, |l| WriteLevels::encoder(l.default, eff.compress));
        self.slots[Self::index(eff, level)].as_ref().map(|t| TransformV2 {
            config: t.config.clone(),
            engine: TransformEngine { compress: eff.compress, level, crypt: t.engine.crypt.clone() },
        })
    }

    /// Non-secret BLAKE3 digest of ONLY the configured crypt key material
    /// (`password`, `password2`), independent of active compression/encryption rules.
    pub fn crypt_key_fingerprint(&self) -> Option<String> {
        if self.base.crypt_password.is_empty() {
            return None;
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cloudsync-crypt-key-v1\0");
        hasher.update(blake3::hash(self.base.crypt_password.as_bytes()).as_bytes());
        hasher.update(
            blake3::hash(self.base.crypt_password2.as_deref().unwrap_or("").as_bytes()).as_bytes(),
        );
        Some(hasher.finalize().to_hex().to_string())
    }

    /// Version 2 key identity from the already qualified crypt engine.
    /// Different password/salt inputs defining the same actual derived key
    /// have identical keyed identity. Never infer or fall back to legacy
    /// fingerprint_v1; callers must select their durable schema explicitly.
    pub fn crypt_key_identity_v2(&self)->Result<Option<blake3::Hash>>{
        let Some(crypt)=self.shared_crypt.as_ref() else{
            ensure!(self.base.crypt_password.is_empty(),"crypt key not admitted");
            return Ok(None)
        };
        Ok(Some(crypt.internal_key_identity(CryptIdentityDomain::ContentKeyIdentity,b"")
            .context("internal keyed identity constructor required")?))
    }
    /// Policy-only identity where an encrypted policy has already been
    /// independently authorized. No logical/payload digest changes. Separate
    /// domain from key identity so one is not an alternate verifier for the
    /// other. Preserve compression-level/rule bytes explicitly.
    pub fn encrypted_policy_identity_v2(&self)->Result<Option<blake3::Hash>>{
        if !self.any_active(){return Ok(None)}
        let Some(crypt)=self.shared_crypt.as_ref() else{return Ok(None)};
        let raw=serde_json::to_vec(&(self.base.encrypt,self.base.compress,self.base.gzip_level,&self.rules,self.levels.as_deref()))?;
        Ok(Some(crypt.internal_key_identity(CryptIdentityDomain::TransformPolicyIdentity,&raw)
            .context("internal keyed identity constructor required")?))
    }
    /// Explicit internal mounted-source metadata identity. The caller
    /// canonicalizes exact logical/stored locators and effective codec.
    /// Never derive a key here and never fall back to a legacy digest.
    #[doc(hidden)]
    pub fn held_mounted_source_recipe_identity(&self,canonical:&[u8])->Result<blake3::Hash>{
        self.shared_crypt.as_ref().context("held source encryption key unavailable")?
            .internal_key_identity(CryptIdentityDomain::HeldMountedSourceRecipe,canonical)
            .context("internal keyed identity constructor required")
    }
    pub fn has_crypt_key(&self) -> bool {
        !self.base.crypt_password.is_empty()
    }

    /// Build a decoder/encoder matching an explicit recorded codec tag.
    pub fn transform_for_codec(&self, codec: &str) -> Result<Option<TransformV2>> {
        let eff = TransformEffectiveV2::from_codec_tag(codec)
            .with_context(|| format!("unknown stored codec tag: {codec:?}"))?;
        if !eff.active() {
            return Ok(None);
        }
        let crypt = if eff.encrypt {
            ensure!(
                !self.base.crypt_password.is_empty(),
                "encrypted file requires the configured crypt key (codec {codec})"
            );
            // Reuse the pre-derived scrypt cipher cached on TransformPolicyV2
            // instead of re-running scrypt(N=16384, r=8, p=1) per file!
            Some(match self.shared_crypt.as_ref() {
                Some(cached) => cached.clone(),
                None => RcloneCrypt::new(
                    &self.base.crypt_password,
                    self.base.crypt_password2.as_deref(),
                )?,
            })
        } else {
            None
        };
        let level = WriteLevels::encoder(0, eff.compress);
        let cfg = TransformConfigV2 {
            encrypt: eff.encrypt,
            compress: eff.compress,
            crypt_password: if eff.encrypt { self.base.crypt_password.clone() } else { String::new() },
            crypt_password2: if eff.encrypt { self.base.crypt_password2.clone() } else { None },
            gzip_level: level,
        };
        let engine = TransformEngine { compress: eff.compress, level, crypt };
        Ok(Some(TransformV2 { config: cfg, engine }))
    }

    /// Decode `src` to `dst` using self-describing headers (`RCLONE\0\0`,
    /// `CSCOMP\0\x01`) unconditionally, falling back to `recorded_codec` or
    /// current path policy only for legacy unframed gzip/zstd objects.
    fn auto_legacy_hint(&self,relative_path:Option<&str>,recorded_codec:Option<&str>)->Result<Option<TransformEffectiveV2>>{
        Ok(if let Some(tag) = recorded_codec.filter(|t| !t.is_empty() && *t != "auto") {
            let eff = TransformEffectiveV2::from_codec_tag(tag)
                .with_context(|| format!("unknown stored codec tag: {tag:?}"))?;
            if eff.active() {
                Some(eff)
            } else {
                None
            }
        } else {
            relative_path
                .and_then(|p| self.resolve(p).ok())
                .or(Some(TransformEffectiveV2 {
                    encrypt: self.base.encrypt,
                    compress: self.base.compress,
                }))
        })
    }

    fn auto_recorded_check(recorded_codec:Option<&str>,detected:&str)->Result<()>{
        if let Some(tag) = recorded_codec.filter(|t| !t.is_empty() && *t != "auto" && *t != "plain") {
            if detected == "plain" {
                if let Some(eff) = TransformEffectiveV2::from_codec_tag(tag) {
                    if eff.encrypt {
                        bail!("encrypted object expected for recorded codec {tag:?}, got plaintext");
                    }
                }
            }
        }
        Ok(())
    }

    fn auto_decode_key(&self)->Result<Option<RcloneCrypt>>{
        if let Some(cached)=self.shared_crypt.as_ref(){Ok(Some(cached.clone()))}
        else if !self.base.crypt_password.is_empty(){Ok(Some(RcloneCrypt::new(
            &self.base.crypt_password,self.base.crypt_password2.as_deref())?))}
        else{Ok(None)}
    }

    pub fn decode_auto_file(
        &self,
        relative_path: Option<&str>,
        recorded_codec: Option<&str>,
        src: &Path,
        dst: &Path,
    ) -> Result<(u64, &'static str)> {
        let expected_legacy=self.auto_legacy_hint(relative_path,recorded_codec)?;
        let crypt=self.auto_decode_key()?;
        let (written, detected)=decode_self_describing_file(src,dst,crypt.as_ref(),expected_legacy)?;
        Self::auto_recorded_check(recorded_codec,detected)?;
        Ok((written,detected))
    }

    /// `decode_auto_file` for stored bytes that arrive as a stream.
    pub fn decode_auto_reader<R: Read, W: Write>(
        &self, relative_path: Option<&str>, recorded_codec: Option<&str>,
        reader: R, stored_len: u64, output: W,
    ) -> Result<(u64, &'static str)> {
        let expected_legacy = self.auto_legacy_hint(relative_path, recorded_codec)?;
        let crypt = self.auto_decode_key()?;
        let (written, detected) = decode_self_describing_reader(reader, stored_len, output, crypt.as_ref(), expected_legacy)?;
        Self::auto_recorded_check(recorded_codec, detected)?;
        Ok((written, detected))
    }

    /// Shared private-output stream decoder, same policy selection and key as
    /// decode_auto_file; caller must gate any publication on full verification.
    pub fn decode_auto_reader_bounded<R:Read,W:Write>(
        &self,relative_path:Option<&str>,recorded_codec:Option<&str>,
        reader:R,stored_len:u64,output:W,budget:BoundedDecodeBudget,
    )->Result<(u64,&'static str)>{
        let expected_legacy=self.auto_legacy_hint(relative_path,recorded_codec)?;
        let crypt=self.auto_decode_key()?;
        let (written,detected)=decode_self_describing_reader_bounded(reader,stored_len,output,crypt.as_ref(),expected_legacy,budget)?;
        Self::auto_recorded_check(recorded_codec,detected)?;
        Ok((written,detected))
    }

    /// Same policy and private-sink verification with optional transport
    /// framing. A missing Content-Length does not authorize a spill file.
    pub fn decode_auto_stream_bounded<R:Read,W:Write>(
        &self,relative_path:Option<&str>,recorded_codec:Option<&str>,
        reader:R,stored_len:Option<u64>,output:W,budget:BoundedDecodeBudget,
    )->Result<(u64,&'static str)>{
        let expected_legacy=self.auto_legacy_hint(relative_path,recorded_codec)?;
        let crypt=self.auto_decode_key()?;
        let (written,detected)=decode_self_describing_stream_bounded(reader,stored_len,output,crypt.as_ref(),expected_legacy,budget)?;
        Self::auto_recorded_check(recorded_codec,detected)?;
        Ok((written,detected))
    }

    /// Return the pre-initialized [`TransformV2`] for `relative_path`, or `None` when raw/off.
    pub fn transform_for_path(&self, relative_path: &str) -> Result<Option<&TransformV2>> {
        let eff = self.resolve(relative_path)?;
        if !eff.active() {
            return Ok(None);
        }
        let level = match &self.levels {
            Some(l) => WriteLevels::encoder(l.resolve_for_mode(&relative_path.to_lowercase(), false, eff.compress), eff.compress),
            None if valid_compression_level(eff.compress, self.base.gzip_level) => self.base.gzip_level,
            None => WriteLevels::encoder(0, eff.compress),
        };
        self.slots[Self::index(eff, level)].as_ref().map(Some)
            .context("active transform encoder missing")
    }
}

#[cfg(test)]
mod transform_policy_tests {
    use super::*;
    #[test]
    fn auto_reader_policy_matches_legacy_file_contract() -> Result<()> {
        let cfg=TransformConfigV2{encrypt:true,compress:CompressModeV2::Gzip,crypt_password:"synthetic-policy-crypt".into(),crypt_password2:None,gzip_level:3};
        let policy=TransformPolicyV2::new(cfg.clone(),Vec::new())?;
        let payload=vec![b'X';300*1024];
        let wire=TransformV2::new(cfg)?.encode_bytes(&payload)?;
        let budget=BoundedDecodeBudget{max_cipher_bytes:wire.len() as u64,max_decoded_bytes:payload.len() as u64,max_intermediate_bytes:wire.len() as u64,max_peak_bytes:(wire.len()+payload.len()) as u64,max_zstd_window_log:23};
        let mut actual=Vec::new();
        let (n,tag)=policy.decode_auto_reader_bounded(Some("sample.bin"),None,std::io::Cursor::new(&wire),wire.len() as u64,&mut actual,budget)?;
        assert_eq!(n,payload.len() as u64);assert_eq!(tag,"gzip+crypt");assert_eq!(actual,payload);
        let raw=b"not encrypted";
        assert!(policy.decode_auto_reader_bounded(Some("raw.bin"),Some("crypt"),std::io::Cursor::new(raw),raw.len() as u64,&mut std::io::sink(),budget).is_err());
        Ok(())
    }

    #[test]
    fn write_levels_zstd_21_22_roundtrip_and_cross_algorithm_inheritance() -> Result<()> {
        let mut options = BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_compress_level".into(), "-1".into()),
            ("transform_rules".into(), r#"[
                {"kind":"directory","path":"docs/gzip","patch":{"compress":"gzip"}},
                {"kind":"file","path":"docs/gzip/back","patch":{"compress":"zstd"}}
            ]"#.into()),
        ]);
        let creds = BTreeMap::new();
        let old = TransformPolicyV2::from_options(&options, &creds)?;
        assert_eq!(old.base().gzip_level, 3);
        options.insert("transform_write_levels".into(), r#"{
            "default":21,"directories":{"docs":22},"files":{"docs/reset":0}
        }"#.into());
        let policy = TransformPolicyV2::from_options(&options, &creds)?;
        assert_eq!(policy.fingerprint(),old.fingerprint());
        let reopened = TransformPolicyV2::from_options(&policy.to_options()?, &creds)?;
        for (path,level) in [("a",21),("DOCS/a",22),("docs/reset",3),("docs/gzip/a",6),("docs/gzip/back",22)] {
            assert_eq!(reopened.transform_for_path(path)?.unwrap().config().gzip_level,level);
        }
        let data = b"small repeated zstd test data".repeat(2048);
        for (path,level) in [("a",21),("docs/b",22)] {
            let new = reopened.transform_for_path(path)?.unwrap();
            let legacy = old.transform_for_path(path)?.unwrap();
            let encoded = new.encode_bytes(&data)?;
            assert_eq!(legacy.decode_bytes(&encoded)?,data);
            assert_eq!(new.decode_bytes(&legacy.encode_bytes(&data)?)?,data);
            let pair = compress_rclone_zstd_parts("fixture.bin",&data,level)?;
            assert_eq!(pair.metadata_struct.mode,RCLONE_COMPRESS_MODE_ZSTD);
            assert_eq!(decompress_rclone_parts(&pair.data_name,&pair.data,&pair.metadata)?,data);
        }
        options.insert("transform_write_levels".into(), r#"{"files":{"docs/gzip/a":10}}"#.into());
        assert!(TransformPolicyV2::from_options(&options, &creds).is_err());
        options.remove("transform_write_levels");
        options.insert("transform_compress_level".into(), "22".into());
        let high = TransformPolicyV2::from_options(&options,&creds)?;
        assert_eq!(high.transform_for_path("a")?.unwrap().config().gzip_level,22);
        assert_eq!(high.transform_for_path("docs/gzip/a")?.unwrap().config().gzip_level,6);
        options.insert("transform_compress_level".into(), "23".into());
        assert!(TransformPolicyV2::from_options(&options,&creds).is_err());
        options.insert("transform_compress".into(),"gzip".into());
        options.insert("transform_compress_level".into(), "10".into());
        assert!(TransformPolicyV2::from_options(&options,&creds).is_err());
        assert!(zstd_compress(&data[..],std::io::sink(),23).is_err());
        assert!(gzip_compress(&data[..],std::io::sink(),10).is_err());
        Ok(())
    }

    #[test]
    fn write_levels_inherit_without_rebinding_or_changing_old_decoders() -> Result<()> {
        for (compress, default_level) in [(CompressModeV2::Gzip,6),(CompressModeV2::Zstd,3)] {
            let base = TransformConfigV2 { compress, gzip_level:4, ..Default::default() };
            let old = TransformPolicyV2::new(base.clone(), vec![])?;
            let mut levels = WriteLevels { default: 1, ..Default::default() };
            levels.directories.insert("docs".into(), 9);
            levels.files.insert("docs/reset.bin".into(), 0);
            let new = TransformPolicyV2::with_levels(base, vec![], Some(levels))?;
            assert_eq!(old.fingerprint(), new.fingerprint());
            let reopened = TransformPolicyV2::from_options(&new.to_options()?, &BTreeMap::new())?;
            assert_eq!(new, reopened);
            let payload = b"managed compression level regression".repeat(4096);
            for (path, level) in [("Docs2/a",1),("docs/sub/a",9),("DOCS/Reset.bin",default_level)] {
                let encoder = reopened.transform_for_path(path)?.unwrap();
                assert_eq!(encoder.config().gzip_level,level);
                let legacy = old.transform_for_path(path)?.unwrap();
                assert_eq!(encoder.decode_bytes(&legacy.encode_bytes(&payload)?)?,payload);
                let actual = encoder.encode_bytes(&payload)?;
                assert_eq!(legacy.decode_bytes(&actual)?,payload);
                let reference = TransformV2::new(TransformConfigV2 { compress, gzip_level:level, ..Default::default() })?;
                assert_eq!(actual,reference.encode_bytes(&payload)?);
            }
        }
        assert!(WriteLevels::from_json(r#"{"default":23}"#).is_err());
        assert!(WriteLevels::from_json(r#"{"files":{"../a":5}}"#).is_err());
        Ok(())
    }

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

    #[test]
    fn unicode_folder_rules_and_case_folding_match_new_files() {
        let rules = TransformPolicyV2::parse_rules_json(Some(
            r#"[{"kind":"directory","path":"MoeTeam/新建文件夹 (2)","patch":{"compress":"zstd"}}]"#,
        ))
        .unwrap();
        let policy = TransformPolicyV2::new(TransformConfigV2::default(), rules).unwrap();
        assert_eq!(
            policy.resolve_directory("MoeTeam/新建文件夹 (2)").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Zstd }
        );
        assert_eq!(
            policy.resolve("MoeTeam/新建文件夹 (2)/重置集显.bat").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Zstd }
        );
        assert_eq!(
            policy.resolve("moeteam/新建文件夹 (2)/重置集显.BAT").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Zstd }
        );
        assert_eq!(
            policy.resolve("MoeTeam/other.bat").unwrap(),
            TransformEffectiveV2 { encrypt: false, compress: CompressModeV2::Off }
        );
    }
}

#[cfg(test)]
#[test]
fn explicit_internal_transform_identity_reuses_crypt_key_and_not_legacy_password_hash()->Result<()>{
    let base=TransformConfigV2{encrypt:true,compress:CompressModeV2::Zstd,
        crypt_password:"internal fixture password".into(),crypt_password2:None,gzip_level:3};
    let legacy=TransformPolicyV2::new(base.clone(),Vec::new())?;
    let internal=TransformPolicyV2::with_internal_identity(base.clone(),Vec::new(),None)?;
    assert!(legacy.crypt_key_identity_v2().is_err());
    let key=internal.crypt_key_identity_v2()?.context("keyed identity expected")?;
    assert_ne!(legacy.crypt_key_fingerprint().as_deref(),Some(key.to_hex().as_str()));
    assert_ne!(internal.encrypted_policy_identity_v2()?,Some(key));
    let other=TransformPolicyV2::with_internal_identity(TransformConfigV2{gzip_level:4,..base},Vec::new(),None)?;
    assert_eq!(other.crypt_key_identity_v2()?,Some(key));
    assert_ne!(other.encrypted_policy_identity_v2()?,internal.encrypted_policy_identity_v2()?);
    let off=TransformPolicyV2::with_internal_identity(TransformConfigV2::default(),Vec::new(),None)?;
    assert!(off.crypt_key_identity_v2()?.is_none());
    assert!(off.encrypted_policy_identity_v2()?.is_none());
    Ok(())
}