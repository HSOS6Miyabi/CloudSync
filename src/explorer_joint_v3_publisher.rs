//! Production Windows Explorer Joint V3 (7-definition) fresh-root lifecycle and
//! same-object actual DataPack (`ID5`, `-243`) / Split (`ID7`, `-245`) status
//! publisher.
//!
//! Invariants:
//! - Small-file `DataPack` (`ID5`) and large-file `Split` (`ID7`) are distinct
//!   committed layout states and are never emitted merely from configured
//!   preprocessor flags (`pack: true` or split route config).
//! - `ID5` requires a live callback-scoped `CurrentPackedLayoutProof` (`marker2`)
//!   with `actual_pack() && pack_members() >= 2`, verified authenticated
//!   manifest/range, and matching resident source `FileID` + BLAKE3 digest.
//! - `ID7` requires a live callback-scoped `CurrentV4LayoutProof` (`marker4`)
//!   whose post-transform (compress -> encrypt) primary `data_group` has at
//!   least 2 non-empty contiguous `PhysicalMemberRole::DataChunk` parts
//!   (`actual_split() && data_parts() >= 2`), never sidecar count or 1-part
//!   wrappers.
//! - Fresh V3 roots register all 7 definitions (`ID 1..7`) with `IdentityV3`
//!   (`"CloudSync.Joint.v3"` + fresh GUID generation + physical root ID).
//!   Existing legacy / V2 (`CloudSync.Joint.v2`) roots are never auto-upgraded.

#[path="explorer_joint_v3_direct_provenance.rs"] mod direct_provenance;
use crate::allow_roots::Binding;
use crate::cloud::{self, CustomStateEntry};
use crate::large_file_chunk_local::RootLease;
use crate::large_file_streaming_chunk::ContentKeyMaterial;
use crate::local_managed_repository::{
    self, CurrentV4LayoutProof, with_current_folder_packed_layout,
    with_current_manual_packed_layout, with_current_replaced_packed_layout,
    with_current_streaming_v4_layout_at_generation,
};
use crate::managed_local_security as security;
use crate::managed_streaming_catalog_v4_explorer_bridge::{
    PrimarySplit, fresh_first_generation, primary_split,
};
use crate::processor_policy::{self, Compression, NameMode, Policy, Preview};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wps365_sdk::transform::RcloneCrypt;

pub(crate) use crate::local_managed_repository::CurrentPackedLayoutProof;

pub const V3_PROPERTY_DEFINITIONS: [(u8, &str); 7] = [
    (1, "CloudSync selection scope / 同步范围"),
    (2, "CloudSync sync status / 同步状态"),
    (3, "CloudSync encryption policy / 加密策略"),
    (4, "CloudSync compression policy / 压缩策略"),
    (5, "CloudSync packing policy / 打包策略"),
    (6, "CloudSync preview policy / 预览策略"),
    (7, "CloudSync large-file splitting / 大文件分片"),
];

pub const ID1_INCLUDED_RESOURCE: (u8, u16) = (1, 202);
pub const ID1_EXCLUDED_RESOURCE: (u8, u16) = (1, 231);
pub const ID2_FAILED_RESOURCE: (u8, u16) = (2, 232);
pub const ID2_CONFLICT_RESOURCE: (u8, u16) = (2, 233);
pub const ID3_CRYPT_RESOURCE: (u8, u16) = (3, 241);
pub const ID4_COMPRESS_RESOURCE: (u8, u16) = (4, 242);
pub const ID5_PACK_RESOURCE: (u8, u16) = (5, 243);
pub const ID6_PREVIEW_RESOURCE: (u8, u16) = (6, 244);
pub const ID7_SPLIT_RESOURCE: (u8, u16) = (7, 245);

const OWNER_LOCK_FILE: &str = "joint-v3-owner.lock";
const OWNER_LOCK_MARKER: &[u8] = b"CS-joint-v3-root-owner-v1\n";
const OWNER_DB_FILE: &str = "joint-v3-owner.db";
const RESIDENT_FORBIDDEN_ATTRS: u32 = 0x400 | 0x1000 | 0x40000 | 0x400000;

type ReadRange = extern "C" fn(*mut c_void, *const u8, u32, i64, *mut u8, u32) -> i32;

extern "C" {
    fn cs_expose_placeholders() -> i32;
    fn cs_cloud_volume(root: *const u16) -> i32;
    fn cs_disconnect(p: *mut c_void, terminal: i32) -> i32;
    fn cs_revert(p: *const u16, allow_hydration: i32) -> i32;
    fn cs_sync_root_definitely_absent(p: *const u16) -> i32;
    fn cs_shell_observe_joint_v3_registration(
        root: *const u16,
        generation: *mut u8,
        volume: *mut u64,
        file: *mut u64,
    ) -> i32;
    fn cs_shell_register_fresh_joint_v3(
        root: *const u16,
        requested_generation: *const u8,
        expected_volume: u64,
        expected_file: u64,
        pre_register_failure: *mut i32,
    ) -> i32;
    fn cs_shell_unregister_joint_v3(
        root: *const u16,
        expected_generation: *const u8,
        expected_volume: u64,
        expected_file: u64,
    ) -> i32;
    fn cs_shell_publish_joint_v3_vector(
        root: *const u16,
        path: *const u16,
        generation: *const u8,
        root_volume: u64,
        root_file: u64,
        volume: u64,
        file: u64,
        is_directory: i32,
        prop_ids: *const u8,
        icon_ids: *const u16,
        count: u32,
        current_fence: Option<extern "C" fn(*mut c_void) -> i32>,
        fence_ctx: *mut c_void,
    ) -> i32;
    fn cs_shell_read_joint_v3_custom_states(
        root: *const u16,
        path: *const u16,
        expected_generation: *const u8,
        root_volume: u64,
        root_file: u64,
        item_volume: u64,
        item_file: u64,
        is_directory: i32,
        out: *mut u8,
        cap: u32,
        written: *mut u32,
    ) -> i32;
    fn cs_root_owned_joint_v3(
        root: *const u16,
        expected_generation: *const u8,
        expected_volume: u64,
        expected_file: u64,
    ) -> i32;
    fn cs_connect_joint_v3(
        root: *const u16,
        expected_generation: *const u8,
        expected_volume: u64,
        expected_file: u64,
        read: ReadRange,
        user: *mut c_void,
        reject_initial: i32,
        out: *mut *mut c_void,
    ) -> i32;
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn hr_check(code: i32) -> Result<i32> {
    if code < 0 {
        bail!("Win32/COM HRESULT 0x{:08X}", code as u32);
    }
    Ok(code)
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex_16(s: &str) -> Result<[u8; 16]> {
    ensure!(
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid 16-byte lowercase hex token"
    );
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    ensure!(out != [0u8; 16], "zero 16-byte token not admitted");
    Ok(out)
}

fn valid_digest_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes().any(|b| b != b'0')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Creates a new current-user-owned protected private NTFS directory (`SE_DACL_PROTECTED`).
pub fn create_private_dir(path: &Path) -> Result<()> {
    security::create_private(path)
}

pub fn parse_physical_id(id: &str) -> Result<(u64, u64)> {
    let (v, f) = id
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid physical FileID format"))?;
    ensure!(
        v.len() == 8
            && f.len() == 16
            && v.bytes()
                .chain(f.bytes())
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "non-canonical physical FileID"
    );
    let vol = u64::from(u32::from_str_radix(v, 16)?);
    let file = u64::from_str_radix(f, 16)?;
    ensure!(vol != 0 && file != 0, "zero physical FileID");
    Ok((vol, file))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn fresh_token_16() -> Result<[u8; 16]> {
    let mut out = [0u8; 16];
    getrandom::fill(&mut out).map_err(|e| anyhow::anyhow!("random token unavailable: {e}"))?;
    // Ensure RFC4122-style non-zero bits so GUID_NULL is impossible.
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    ensure!(out != [0u8; 16], "zero token");
    Ok(out)
}

pub fn expected_v3_label(prop_id: u8, icon_id: u16) -> Option<&'static str> {
    match (prop_id, icon_id) {
        (1, 202) => Some("Included in sync scope / 已纳入同步范围"),
        (1, 231) => Some("Excluded from sync / 已排除同步"),
        (2, 232) => Some("Sync failed / 同步失败"),
        (2, 233) => Some("Sync conflict / 已同步冲突").filter(|_| false).or(Some("Sync conflict / 同步冲突")),
        (3, 241) => Some("Encryption enabled / 已启用加密"),
        (4, 242) => Some("Compression enabled / 已启用压缩"),
        (5, 243) => Some("Packing enabled / 已启用打包"),
        (6, 244) => Some("Self-hosted preview enabled / 已启用自托管缩略图"),
        (7, 245) => Some("Large-file splitting active / 已采用大文件分片"),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointV3RegistrationObservation {
    pub generation: [u8; 16],
    pub root_volume: u64,
    pub root_file: u64,
}

pub fn observe_joint_v3_registration(
    root: &Path,
) -> Result<Option<JointV3RegistrationObservation>> {
    let (mut generation, mut root_volume, mut root_file) = ([0u8; 16], 0u64, 0u64);
    let result = unsafe {
        cs_shell_observe_joint_v3_registration(
            wide(root).as_ptr(),
            generation.as_mut_ptr(),
            &mut root_volume,
            &mut root_file,
        )
    };
    if result as u32 == 0x80070490 {
        return Ok(None);
    }
    let code = hr_check(result)?;
    Ok(
        (code == 0 && generation != [0; 16] && root_volume != 0 && root_file != 0).then_some(
            JointV3RegistrationObservation {
                generation,
                root_volume,
                root_file,
            },
        ),
    )
}

pub fn owned_root_joint_v3(
    root: &Path,
    expected_generation: Option<&[u8; 16]>,
    expected_volume: u64,
    expected_file: u64,
) -> Result<bool> {
    let gen_ptr = expected_generation.map_or(std::ptr::null(), |g| g.as_ptr());
    Ok(hr_check(unsafe {
        cs_root_owned_joint_v3(
            wide(root).as_ptr(),
            gen_ptr,
            expected_volume,
            expected_file,
        )
    })? == 0)
}

pub(crate) fn with_manual_packed_proof<T>(
    state: &Path,
    path: &str,
    master: &str,
    use_proof: impl FnOnce(&CurrentPackedLayoutProof<'_>, &dyn Fn() -> Result<()>) -> Result<T>,
) -> Result<T> {
    with_current_manual_packed_layout(state, path, master, use_proof)
}

pub(crate) fn with_folder_packed_proof<T>(
    state: &Path,
    path: &str,
    master: &str,
    use_proof: impl FnOnce(&CurrentPackedLayoutProof<'_>, &dyn Fn() -> Result<()>) -> Result<T>,
) -> Result<T> {
    with_current_folder_packed_layout(state, path, master, use_proof)
}

pub(crate) fn with_replaced_packed_proof<T>(
    state: &Path,
    path: &str,
    master: &str,
    use_proof: impl FnOnce(&CurrentPackedLayoutProof<'_>, &dyn Fn() -> Result<()>) -> Result<T>,
) -> Result<T> {
    with_current_replaced_packed_layout(state, path, master, use_proof)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum JointV3SyncHealth {
    #[default]
    Healthy,
    Failed,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointV3ConfiguredPolicy {
    pub included: bool,
    pub sync_health: JointV3SyncHealth,
    pub crypt_configured: bool,
    pub compress_configured: bool,
    /// Configured preprocessor `pack` flag. On V3, setting `pack_configured = true`
    /// NEVER emits `ID5` (`243`) without an actual `CurrentPackedLayoutProof`!
    pub pack_configured: bool,
    pub preview_configured: bool,
}

impl Default for JointV3ConfiguredPolicy {
    fn default() -> Self {
        Self {
            included: true,
            sync_health: JointV3SyncHealth::Healthy,
            crypt_configured: false,
            compress_configured: false,
            pack_configured: false,
            preview_configured: false,
        }
    }
}

impl JointV3ConfiguredPolicy {
    pub fn included_plain() -> Self {
        Self::default()
    }

    pub fn from_processor_policy(
        policy: &Policy,
        binding: &Binding,
        path: &str,
        owner_item_grant: bool,
        key_ready: bool,
        included: bool,
        sync_health: JointV3SyncHealth,
    ) -> Result<Self> {
        ensure!(owner_item_grant, "processor policy owner item grant required");
        let eff = policy.resolve(binding, path, owner_item_grant, key_ready)?;
        let preview_configured = match processor_policy::preview(eff, key_ready) {
            Preview::Provider => false,
            Preview::EncryptedSelfHosted => true,
            Preview::UnavailableMissingKey => {
                bail!("encrypted self-hosted preview key is unavailable")
            }
        };
        Ok(Self {
            included,
            sync_health,
            crypt_configured: eff.content_crypt || eff.name != NameMode::Plain,
            compress_configured: eff.compress != Compression::Off,
            pack_configured: eff.pack,
            preview_configured,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JointV3LayoutMode {
    ConfiguredPolicyUnpacked,
    PackedMarker2 { members: usize },
    SplitMarker4 { data_parts: u32, wire_bytes: u64 },
    NonSplitMarker4 { wire_bytes: u64 },
}

impl JointV3LayoutMode {
    fn tag(&self) -> &'static str {
        match self {
            Self::ConfiguredPolicyUnpacked => "configured_policy_unpacked",
            Self::PackedMarker2 { .. } => "packed_marker2",
            Self::SplitMarker4 { .. } => "split_marker4",
            Self::NonSplitMarker4 { .. } => "nonsplit_marker4",
        }
    }
}

/// Pure vector builder enforcing the core P2 product separation:
/// - `policy.pack_configured` is deliberately ignored for `ID5`; only
///   `JointV3LayoutMode::PackedMarker2 { members >= 2 }` emits `(5, 243)`.
/// - Only `JointV3LayoutMode::SplitMarker4 { data_parts >= 2, .. }` emits `(7, 245)`.
/// - `ID5` and `ID7` are mutually exclusive.
pub fn compose_v3_property_vector(
    policy: &JointV3ConfiguredPolicy,
    layout: JointV3LayoutMode,
    layout_crypt: Option<bool>,
    layout_compress: Option<bool>,
) -> Result<Vec<(u8, u16)>> {
    if !policy.included {
        ensure!(
            matches!(layout, JointV3LayoutMode::ConfiguredPolicyUnpacked),
            "excluded item cannot publish active packed/split layout status"
        );
        return Ok(vec![ID1_EXCLUDED_RESOURCE]);
    }

    let mut out = Vec::with_capacity(6);
    out.push(ID1_INCLUDED_RESOURCE);

    match policy.sync_health {
        JointV3SyncHealth::Healthy => {}
        JointV3SyncHealth::Failed => out.push(ID2_FAILED_RESOURCE),
        JointV3SyncHealth::Conflict => out.push(ID2_CONFLICT_RESOURCE),
    }

    let crypt = layout_crypt.unwrap_or(policy.crypt_configured);
    let compress = layout_compress.unwrap_or(policy.compress_configured);
    if crypt {
        out.push(ID3_CRYPT_RESOURCE);
    }
    if compress {
        out.push(ID4_COMPRESS_RESOURCE);
    }

    match layout {
        JointV3LayoutMode::PackedMarker2 { members } => {
            ensure!(
                members >= 2,
                "ID5 DataPack requires at least 2 committed same-pack Data entries"
            );
            out.push(ID5_PACK_RESOURCE);
        }
        JointV3LayoutMode::ConfiguredPolicyUnpacked
        | JointV3LayoutMode::SplitMarker4 { .. }
        | JointV3LayoutMode::NonSplitMarker4 { .. } => {
            // Deliberately omit ID5 even if policy.pack_configured == true!
        }
    }

    if policy.preview_configured && crypt {
        out.push(ID6_PREVIEW_RESOURCE);
    }

    if let JointV3LayoutMode::SplitMarker4 {
        data_parts,
        wire_bytes,
    } = layout
    {
        ensure!(
            data_parts >= 2 && u64::from(data_parts) <= wire_bytes,
            "ID7 Split requires at least 2 non-empty primary wire DataChunk parts"
        );
        out.push(ID7_SPLIT_RESOURCE);
    }

    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointV3PublicationReceipt {
    pub root_physical_id: String,
    pub item_physical_id: String,
    pub source_physical_id: String,
    pub relative_path: String,
    pub registration_generation_hex: String,
    pub catalog_generation: u64,
    pub layout_mode: JointV3LayoutMode,
    pub published_resources: Vec<(u8, u16)>,
    pub readback_states: Vec<CustomStateEntry>,
    pub ack_digest: String,
    pub id5_published: bool,
    pub id7_published: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointV3RetirementReceipt {
    pub root_physical_id: String,
    pub registration_generation_hex: String,
    pub reverted_placeholders: usize,
    pub registry_absent: bool,
    pub winrt_by_id_absent: bool,
    pub winrt_by_folder_absent: bool,
    pub cf_definitely_absent: bool,
    pub plain_tree_verified: bool,
}

static ACTIVE_V3_ROOTS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();

fn active_v3_roots() -> &'static Mutex<BTreeSet<String>> {
    ACTIVE_V3_ROOTS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

struct ActiveRootGuard(String);
impl Drop for ActiveRootGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = active_v3_roots().lock() {
            set.remove(&self.0);
        }
    }
}

struct JointV3CallbackHolder {
    reader: Box<dyn Fn(&[u8], u64, usize) -> Result<Vec<u8>> + Send + Sync>,
}

struct JointV3CfConnection {
    ptr: *mut c_void,
    holder: Option<Box<JointV3CallbackHolder>>,
    // A duplicated handle retains the exact owner lock while CF may still
    // retain the callback pointer, including after the owning Rust value drops.
    owner_witness: Option<File>,
    active_guard: Option<ActiveRootGuard>,
    close_held: bool,
}
unsafe impl Send for JointV3CfConnection {}
unsafe impl Sync for JointV3CfConnection {}

extern "C" fn joint_v3_cf_trampoline(
    user: *mut c_void,
    id: *const u8,
    idlen: u32,
    offset: i64,
    data: *mut u8,
    len: u32,
) -> i32 {
    if user.is_null() || id.is_null() || data.is_null() || offset < 0 {
        return 1;
    }
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let holder = unsafe { &*(user as *const JointV3CallbackHolder) };
        let ident = unsafe { std::slice::from_raw_parts(id, idlen as usize) };
        let bytes = (holder.reader)(ident, offset as u64, len as usize)?;
        ensure!(bytes.len() == len as usize, "Joint V3 hydration range mismatch");
        unsafe { std::slice::from_raw_parts_mut(data, len as usize) }.copy_from_slice(&bytes);
        Ok::<(), anyhow::Error>(())
    }));
    match res {
        Ok(Ok(())) => 0,
        _ => 1,
    }
}

impl JointV3CfConnection {
    fn connect(
        root: &Path,
        generation: &[u8; 16],
        root_volume: u64,
        root_file: u64,
        reject_initial: bool,
        reader: Box<dyn Fn(&[u8], u64, usize) -> Result<Vec<u8>> + Send + Sync>,
        owner_witness: File,
    ) -> Result<(Self, Option<i32>)> {
        ensure!(
            hr_check(unsafe { cs_cloud_volume(wide(root).as_ptr()) })? == 0,
            "Joint V3 sync root requires local NTFS volume"
        );
        hr_check(unsafe { cs_expose_placeholders() })?;
        let mut holder = Box::new(JointV3CallbackHolder { reader });
        let mut ptr = std::ptr::null_mut();
        let raw = unsafe {
            cs_connect_joint_v3(
                wide(root).as_ptr(),
                generation.as_ptr(),
                root_volume,
                root_file,
                joint_v3_cf_trampoline,
                (&mut *holder as *mut JointV3CallbackHolder).cast(),
                i32::from(reject_initial),
                &mut ptr,
            )
        };
        Self::from_native_result(ptr, raw, holder, Some(owner_witness))
    }

    fn from_native_result(
        ptr: *mut c_void,
        raw: i32,
        holder: Box<JointV3CallbackHolder>,
        owner_witness: Option<File>,
    ) -> Result<(Self, Option<i32>)> {
        // The native V3 entry returns a non-null context on a post-connect
        // qualification failure if it cannot confirm terminal disconnect.
        // Even on HRESULT failure that context must retain its Rust callback.
        if ptr.is_null() {
            hr_check(raw).context("connect Joint V3 Cloud Filter sync root")?;
            bail!("Joint V3 Cloud Filter connect declined");
        }
        let close_held = raw != 0;
        Ok((Self {
            ptr,
            holder: Some(holder),
            owner_witness,
            active_guard: None,
            close_held,
        }, close_held.then_some(raw)))
    }

    fn disconnect_with(&mut self, close: impl FnOnce(*mut c_void, i32) -> i32) -> Result<()> {
        if self.ptr.is_null() {
            return Ok(());
        }
        ensure!(!self.close_held, "Joint V3 disconnect outcome HOLD");
        // Fail closed on an uncertain close: native terminal mode rejects
        // new hydration callbacks while preserving its Context on failure.
        let raw = close(self.ptr, 1);
        if raw != 0 {
            self.close_held = true;
            hr_check(raw).context("disconnect Joint V3 Cloud Filter sync root")?;
            bail!("Joint V3 Cloud Filter disconnect declined");
        }
        self.ptr = std::ptr::null_mut();
        Ok(())
    }

    fn disconnect(&mut self) -> Result<()> {
        self.disconnect_with(|ptr, terminal| unsafe { cs_disconnect(ptr, terminal) })
    }

    fn retain_on_uncertain_close(&mut self) {
        // A failed native close may still retain callback references. Leak
        // only the callback and duplicate owner witness until process exit;
        // never retry or destroy an unconfirmed native Context.
        if let Some(holder) = self.holder.take() { let _ = Box::leak(holder); }
        if let Some(witness) = self.owner_witness.take() { let _ = Box::leak(Box::new(witness)); }
        // The state directory is caller supplied. Its lock alone cannot
        // exclude a different state_dir for the same physical root. Keep
        // the existing process-wide claim until process termination too.
        if let Some(guard) = self.active_guard.take() { let _ = Box::leak(Box::new(guard)); }
    }
}

impl Drop for JointV3CfConnection {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if !self.close_held { let _ = self.disconnect(); }
            if !self.ptr.is_null() { self.retain_on_uncertain_close(); }
        }
    }
}

enum StrictReadback {
    Exact(Vec<CustomStateEntry>),
    NotReady,
    MalformedOrDrifted,
}

fn raw_read_joint_v3_custom_states(
    root: &Path,
    target: &Path,
    expected_generation: &[u8; 16],
    root_volume: u64,
    root_file: u64,
    item_volume: u64,
    item_file: u64,
    is_directory: bool,
) -> Result<StrictReadback> {
    let r = wide(root);
    let p = wide(target);
    let mut buf = vec![0u8; 65536];
    let mut written = 0u32;
    let raw = unsafe {
        cs_shell_read_joint_v3_custom_states(
            r.as_ptr(),
            p.as_ptr(),
            expected_generation.as_ptr(),
            root_volume,
            root_file,
            item_volume,
            item_file,
            i32::from(is_directory),
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut written,
        )
    };
    if raw as u32 == 0x80070015 {
        return Ok(StrictReadback::NotReady);
    }
    let code = hr_check(raw)?;
    if code != 0 || written == 0 || written as usize > buf.len() {
        return Ok(StrictReadback::MalformedOrDrifted);
    }
    match serde_json::from_slice::<Vec<CustomStateEntry>>(&buf[..written as usize]) {
        Ok(entries) if !entries.is_empty() || &buf[..written as usize]==b"[]" => Ok(StrictReadback::Exact(entries)),
        _ => Ok(StrictReadback::MalformedOrDrifted),
    }
}

pub fn read_joint_v3_custom_states_strict(
    root: &Path,
    target: &Path,
) -> Result<Vec<CustomStateEntry>> {
    let root = root.canonicalize().context("canonicalize V3 root")?;
    let target = target.canonicalize().context("canonicalize V3 item")?;
    ensure!(
        target != root && target.starts_with(&root),
        "V3 item must be inside V3 root"
    );
    let obs = observe_joint_v3_registration(&root)?
        .ok_or_else(|| anyhow::anyhow!("root is not an active qualified Joint V3 registration"))?;
    let meta = fs::symlink_metadata(&target)?;
    let is_dir = meta.is_dir();
    let item_id = security::identity(&target, is_dir)?;
    let (item_vol, item_file) = parse_physical_id(&item_id)?;
    match raw_read_joint_v3_custom_states(
        &root,
        &target,
        &obs.generation,
        obs.root_volume,
        obs.root_file,
        item_vol,
        item_file,
        is_dir,
    )? {
        StrictReadback::Exact(entries) => Ok(entries),
        StrictReadback::NotReady => bail!("Joint V3 custom state property bag not ready"),
        StrictReadback::MalformedOrDrifted => {
            bail!("Joint V3 custom state readback malformed or ownership drifted")
        }
    }
}

fn projected_v3_resources(semantic:&[(u8,u16)])->Vec<(u8,u16)> {
    semantic.iter().copied().filter(|&entry|entry!=ID1_INCLUDED_RESOURCE).collect()
}

fn verify_entries_match_vector(
    entries: &[CustomStateEntry],
    expected: &[(u8, u16)],
) -> Result<String> {
    ensure!(
        entries.len() == expected.len(),
        "Joint V3 PKEY readback length {} != expected {}",
        entries.len(),
        expected.len()
    );
    for (entry, &(prop_id, icon_id)) in entries.iter().zip(expected.iter()) {
        let label = expected_v3_label(prop_id, icon_id)
            .ok_or_else(|| anyhow::anyhow!("unknown expected V3 resource ({prop_id}, {icon_id})"))?;
        let suffix = format!(",-{icon_id}");
        ensure!(
            entry.id == i32::from(prop_id)
                && entry.id_raw == prop_id.to_string()
                && entry.value == label
                && entry
                    .icon_reference
                    .to_ascii_lowercase()
                    .ends_with(&suffix),
            "Joint V3 PKEY readback entry mismatch for ID {prop_id}"
        );
    }
    let canonical = serde_json::to_vec(entries)?;
    Ok(blake3::hash(&canonical).to_hex().to_string())
}

fn verify_prior_v3_presentation(entries:&[CustomStateEntry],semantic:&[(u8,u16)],stored:&str)->Result<(String,bool)> {
    let projected=projected_v3_resources(semantic);
    if let Ok(digest)=verify_entries_match_vector(entries,&projected) {
        if digest==stored{return Ok((digest,true));}
    }
    let digest=verify_entries_match_vector(entries,semantic)?;
    ensure!(digest==stored,"prior Joint V3 PKEY ACK digest drifted from durable record");
    Ok((digest,false))
}

pub struct JointV3RootOwner {
    state_dir: PathBuf,
    state_lease: RootLease,
    owner_lock: File,
    owner_lock_id: String,
    db: Connection,
    sync_root: PathBuf,
    root_physical_id: String,
    root_volume: u64,
    root_file: u64,
    registration_generation: [u8; 16],
    owner_epoch: [u8; 16],
    cf_connection: Option<JointV3CfConnection>,
    _active_guard: Option<ActiveRootGuard>,
}

#[derive(Clone, Debug)]
struct StoredItemRow {
    relative_path: String,
    layout_tag: String,
    catalog_generation: u64,
    source_digest: String,
    manifest_digest: String,
    catalog_digest: String,
    baseline_digest: String,
    vector: Vec<(u8, u16)>,
    state: String,
    ack_digest: Option<String>,
}

struct PreparedProjection {
    held: File,
    pending: Option<projection_intent::Pending>,
    parent: projection_parent::ParentFence,
}
struct ProjectionNext<'a> {
    generation:u64, catalog:&'a str, baseline:&'a str,
    predecessor_catalog:Option<&'a str>, predecessor_baseline:Option<&'a str>,
    packed:bool,
}

struct ItemPublishSpec<'a> {
    target: &'a Path,
    relative_path: String,
    item_physical_id: String,
    source_physical_id: String,
    item_volume: u64,
    item_file: u64,
    layout_mode: JointV3LayoutMode,
    catalog_generation: u64,
    source_digest: String,
    manifest_digest: String,
    catalog_digest: String,
    baseline_digest: String,
    predecessor_catalog_digest: Option<String>,
    predecessor_baseline_digest: Option<String>,
    resources: Vec<(u8, u16)>,
}

impl JointV3RootOwner {
    fn open_state_db(state_dir: &Path, create: bool) -> Result<(PathBuf, RootLease, File, String, Connection)> {
        ensure!(
            state_dir.is_absolute() && state_dir.canonicalize()? == state_dir,
            "Joint V3 owner state_dir must be canonical"
        );
        let state_lease = RootLease::open(state_dir)?;
        let lock_path = state_dir.join(OWNER_LOCK_FILE);
        if create && !lock_path.exists() {
            use std::io::Write;
            let mut f = security::exclusive_lock(&lock_path)?;
            f.write_all(OWNER_LOCK_MARKER)?;
            f.sync_all()?;
            drop(f);
        }
        let mut owner_lock = security::existing_exclusive_lock(&lock_path)
            .context("acquire exclusive Joint V3 owner lock")?;
        security::private_file_locked(&owner_lock)?;
        let owner_lock_id = security::locked_id(&owner_lock)?;
        let mut marker = Vec::new();
        (&mut owner_lock)
            .take(OWNER_LOCK_MARKER.len() as u64 + 1)
            .read_to_end(&mut marker)?;
        ensure!(
            marker == OWNER_LOCK_MARKER,
            "Joint V3 owner lock marker mismatch"
        );

        let db_path = state_dir.join(OWNER_DB_FILE);
        if !create {
            ensure!(db_path.is_file(), "Joint V3 owner database missing");
        }
        let db = Connection::open(&db_path).context("open Joint V3 owner SQLite database")?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS joint_v3_root_lifecycle (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 root_physical_id TEXT NOT NULL,
                 root_path TEXT NOT NULL,
                 registration_generation TEXT NOT NULL,
                 owner_epoch TEXT NOT NULL,
                 state TEXT NOT NULL,
                 attempt_token TEXT NOT NULL,
                 updated_ms INTEGER NOT NULL,
                 note TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS joint_v3_item_publications (
                 root_physical_id TEXT NOT NULL,
                 registration_generation TEXT NOT NULL,
                 item_physical_id TEXT NOT NULL,
                 relative_path TEXT NOT NULL,
                 layout_tag TEXT NOT NULL,
                 catalog_generation INTEGER NOT NULL,
                 source_digest TEXT NOT NULL,
                 manifest_digest TEXT NOT NULL,
                 catalog_digest TEXT NOT NULL,
                 baseline_digest TEXT NOT NULL,
                 vector_json TEXT NOT NULL,
                 state TEXT NOT NULL,
                 attempt_token TEXT NOT NULL,
                 ack_digest TEXT,
                 updated_ms INTEGER NOT NULL,
                 PRIMARY KEY (root_physical_id, registration_generation, item_physical_id)
             );",
        )?;
        Ok((state_dir.to_path_buf(), state_lease, owner_lock, owner_lock_id, db))
    }

    fn claim_in_process_root(root_physical_id: &str) -> Result<ActiveRootGuard> {
        let mut set = active_v3_roots()
            .lock()
            .map_err(|_| anyhow::anyhow!("active V3 root registry poisoned"))?;
        ensure!(
            set.insert(root_physical_id.to_owned()),
            "Joint V3 physical root {root_physical_id} already has an active in-process owner"
        );
        Ok(ActiveRootGuard(root_physical_id.to_owned()))
    }

    /// Registers a brand-new empty isolated local NTFS directory as a 7-definition
    /// Joint V3 SyncRoot (`CloudSync.Joint.v3`).
    ///
    /// Strictly refuses non-empty directories, `AppData` descendants, existing V3
    /// roots, and existing legacy / V2 (`CloudSync.Joint.v2`) roots (never auto-upgrades).
    pub fn register_fresh_root(state_dir: &Path, sync_root: &Path) -> Result<Self> {
        Self::reject_direct_binding_markers(state_dir)?;
        Self::register_fresh_root_inner(state_dir,sync_root)
    }
    // Direct's private concrete fresh wrapper has already armed and holds its
    // own admission marker. Existing public legacy callers cannot use it.
    fn register_fresh_root_inner(state_dir: &Path, sync_root: &Path) -> Result<Self> {
        ensure!(
            state_dir.is_absolute()
                && sync_root.is_absolute()
                && state_dir.canonicalize()? == state_dir
                && sync_root.canonicalize()? == sync_root,
            "Joint V3 state_dir and sync_root must be canonical absolute paths"
        );
        ensure!(
            !state_dir.starts_with(sync_root) && !sync_root.starts_with(state_dir),
            "Joint V3 owner state_dir and sync_root must be disjoint"
        );
        security::local_ntfs(sync_root)?;
        security::private_dir(sync_root)?;
        ensure!(
            fs::read_dir(sync_root)?.next().is_none(),
            "fresh Joint V3 sync_root must be completely empty before registration"
        );

        // Pre-flight non-upgrade check: never touch or upgrade legacy/V2/existing roots.
        ensure!(
            !cloud::owned_root(sync_root)? && !cloud::explorer_registered(sync_root)?,
            "existing legacy or Joint V2 SyncRoot cannot be upgraded or overwritten as Joint V3"
        );
        ensure!(
            observe_joint_v3_registration(sync_root)?.is_none()
                && !owned_root_joint_v3(sync_root, None, 0, 0)?,
            "sync_root already has an active Joint V3 registration"
        );

        let root_physical_id = security::identity(sync_root, true)?;
        let (root_volume, root_file) = parse_physical_id(&root_physical_id)?;
        let active_guard = Self::claim_in_process_root(&root_physical_id)?;
        let (state_dir_buf, state_lease, owner_lock, owner_lock_id, db) =
            Self::open_state_db(state_dir, true)?;

        let existing_state: Option<String> = db
            .query_row(
                "SELECT state FROM joint_v3_root_lifecycle WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(st) = existing_state {
            ensure!(
                st == "RefusedBeforeMutation",
                "Joint V3 state_dir already holds lifecycle record in state '{st}'; refusing replay"
            );
            db.execute("DELETE FROM joint_v3_root_lifecycle WHERE singleton = 1", [])?;
        }

        let registration_generation = fresh_token_16()?;
        let owner_epoch = fresh_token_16()?;
        let attempt_token = fresh_token_16()?;
        let gen_hex = hex_bytes(&registration_generation);
        let epoch_hex = hex_bytes(&owner_epoch);
        let attempt_hex = hex_bytes(&attempt_token);
        let root_str = sync_root.to_string_lossy().into_owned();

        db.execute(
            "INSERT INTO joint_v3_root_lifecycle
             (singleton, root_physical_id, root_path, registration_generation, owner_epoch, state, attempt_token, updated_ms, note)
             VALUES (1, ?1, ?2, ?3, ?4, 'ArmedRegister', ?5, ?6, 'armed before Register')",
            params![
                &root_physical_id,
                &root_str,
                &gen_hex,
                &epoch_hex,
                &attempt_hex,
                now_unix_ms()
            ],
        )?;

        let mut pre_register_failure = 1i32;
        let raw = unsafe {
            cs_shell_register_fresh_joint_v3(
                wide(sync_root).as_ptr(),
                registration_generation.as_ptr(),
                root_volume,
                root_file,
                &mut pre_register_failure,
            )
        };
        if raw != 0 {
            let new_state = if pre_register_failure != 0 {
                "RefusedBeforeMutation"
            } else {
                "StickyUncertain"
            };
            let note = format!("native Register failed HRESULT 0x{:08X}", raw as u32);
            let _ = db.execute(
                "UPDATE joint_v3_root_lifecycle SET state = ?1, updated_ms = ?2, note = ?3
                 WHERE singleton = 1 AND attempt_token = ?4",
                params![new_state, now_unix_ms(), &note, &attempt_hex],
            );
            bail!(
                "fresh Joint V3 registration failed ({new_state}): HRESULT 0x{:08X}",
                raw as u32
            );
        }

        // Independent 4-way post-registration verification from Rust.
        let verify_post = || -> Result<()> {
            let observed = observe_joint_v3_registration(sync_root)?.ok_or_else(|| {
                anyhow::anyhow!("Joint V3 WinRT/CF observation missing after Register")
            })?;
            ensure!(
                observed.generation == registration_generation
                    && observed.root_volume == root_volume
                    && observed.root_file == root_file,
                "Joint V3 observed generation/root ID mismatch after Register"
            );
            ensure!(
                owned_root_joint_v3(
                    sync_root,
                    Some(&registration_generation),
                    root_volume,
                    root_file
                )?,
                "Joint V3 Cloud Filter identity ownership missing after Register"
            );
            // Old V2 owned_root MUST reject V3!
            ensure!(
                !cloud::owned_root(sync_root)?,
                "legacy/V2 owned_root unexpectedly accepted V3 identity"
            );
            let query = cloud::shell_query_sync_root(sync_root)?;
            ensure!(
                query.registry_present
                    && query.by_id_found
                    && query.by_folder_found
                    && query.by_id_property_ids == vec![1, 2, 3, 4, 5, 6, 7]
                    && query.by_folder_property_ids == vec![1, 2, 3, 4, 5, 6, 7],
                "Joint V3 dual WinRT 7-definition query mismatch"
            );
            Ok(())
        };

        if let Err(err) = verify_post() {
            let msg = format!("{err:#}");
            let _ = db.execute(
                "UPDATE joint_v3_root_lifecycle SET state = 'StickyUncertain', updated_ms = ?1, note = ?2
                 WHERE singleton = 1 AND attempt_token = ?3",
                params![now_unix_ms(), &msg, &attempt_hex],
            );
            return Err(err);
        }

        let updated = db.execute(
            "UPDATE joint_v3_root_lifecycle
             SET state = 'Registered', updated_ms = ?1, note = 'dual WinRT + Registry + CF 7-definition verified'
             WHERE singleton = 1 AND state = 'ArmedRegister' AND attempt_token = ?2",
            params![now_unix_ms(), &attempt_hex],
        )?;
        ensure!(updated == 1, "Joint V3 registration durable CAS failed");

        let owner = Self {
            state_dir: state_dir_buf,
            state_lease,
            owner_lock,
            owner_lock_id,
            db,
            sync_root: sync_root.to_path_buf(),
            root_physical_id,
            root_volume,
            root_file,
            registration_generation,
            owner_epoch,
            cf_connection: None,
            _active_guard: Some(active_guard),
        };
        owner.verify_live_owner()?;
        Ok(owner)
    }

    /// Reopens an existing registered Joint V3 SyncRoot from its durable owner state.
    /// Rejects sticky uncertain states, retired roots, V2 roots, or generation drift.
    fn reject_direct_binding_markers(state_dir:&Path)->Result<()>{
        for leaf in ["joint-v3-direct-v2-registration.pending","joint-v3-direct-v2-registration.complete",
            "joint-v3-direct-v2-projection-v1.binding"]{
            ensure!(fs::symlink_metadata(state_dir.join(leaf)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
                "Direct V2 dedicated projection cannot use the ordinary V3 owner route; HOLD");
        }
        Ok(())
    }
    pub fn open_existing_root(state_dir: &Path, sync_root: &Path) -> Result<Self> {
        Self::reject_direct_binding_markers(state_dir)?;
        ensure!(
            state_dir.is_absolute()
                && sync_root.is_absolute()
                && state_dir.canonicalize()? == state_dir
                && sync_root.canonicalize()? == sync_root,
            "Joint V3 state_dir and sync_root must be canonical"
        );
        ensure!(
            !state_dir.starts_with(sync_root) && !sync_root.starts_with(state_dir),
            "Joint V3 owner state_dir and sync_root must be disjoint"
        );
        let observed = observe_joint_v3_registration(sync_root)?.ok_or_else(|| {
            anyhow::anyhow!("sync_root is not an active qualified Joint V3 registration")
        })?;
        let (root_volume, root_file) = (observed.root_volume, observed.root_file);
        let root_physical_id = format!("{root_volume:08x}:{root_file:016x}");
        let active_guard = Self::claim_in_process_root(&root_physical_id)?;
        let (state_dir_buf, state_lease, owner_lock, owner_lock_id, db) =
            Self::open_state_db(state_dir, false)?;

        let (stored_root_id, stored_gen_hex, stored_epoch_hex, stored_state): (
            String,
            String,
            String,
            String,
        ) = db
            .query_row(
                "SELECT root_physical_id, registration_generation, owner_epoch, state
                 FROM joint_v3_root_lifecycle WHERE singleton = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .context("read durable Joint V3 root lifecycle record")?;

        ensure!(
            stored_state == "Registered",
            "Joint V3 durable owner is in state '{stored_state}', not 'Registered'"
        );
        ensure!(
            stored_root_id == root_physical_id,
            "Joint V3 root physical identity drifted ({stored_root_id} != {root_physical_id})"
        );
        let registration_generation = decode_hex_16(&stored_gen_hex)?;
        let owner_epoch = decode_hex_16(&stored_epoch_hex)?;

        let owner = Self {
            state_dir: state_dir_buf,
            state_lease,
            owner_lock,
            owner_lock_id,
            db,
            sync_root: sync_root.to_path_buf(),
            root_physical_id,
            root_volume,
            root_file,
            registration_generation,
            owner_epoch,
            cf_connection: None,
            _active_guard: Some(active_guard),
        };
        owner.verify_live_owner()?;
        Ok(owner)
    }

    pub fn sync_root(&self) -> &Path {
        &self.sync_root
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn root_physical_id(&self) -> &str {
        &self.root_physical_id
    }

    pub fn registration_generation(&self) -> [u8; 16] {
        self.registration_generation
    }

    pub fn registration_generation_hex(&self) -> String {
        hex_bytes(&self.registration_generation)
    }

    pub fn owner_epoch_hex(&self) -> String {
        hex_bytes(&self.owner_epoch)
    }

    /// Includes an uncertain retained context; true does not imply healthy
    /// ownership. verify_live_owner rejects a held connection.
    pub fn is_cf_connected(&self) -> bool {
        self.cf_connection.is_some()
    }

    pub fn verify_live_owner(&self) -> Result<()> {
        ensure!(!self.cf_connection.as_ref().is_some_and(|c| c.close_held),
            "Joint V3 Cloud Filter connection outcome HOLD");
        self.state_lease.verify()?;
        security::private_file_locked(&self.owner_lock)?;
        security::locked_path_matches(&self.owner_lock, &self.state_dir.join(OWNER_LOCK_FILE))?;
        ensure!(
            security::locked_id(&self.owner_lock)? == self.owner_lock_id,
            "Joint V3 owner lock file identity changed"
        );
        ensure!(
            self.sync_root.canonicalize()? == self.sync_root,
            "Joint V3 sync_root canonical path changed"
        );
        security::local_ntfs(&self.sync_root)?;
        let gen_hex = self.registration_generation_hex();
        let db_state: Option<(String, String, String)> = self
            .db
            .query_row(
                "SELECT root_physical_id, registration_generation, state
                 FROM joint_v3_root_lifecycle WHERE singleton = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        ensure!(
            db_state
                == Some((
                    self.root_physical_id.clone(),
                    gen_hex,
                    String::from("Registered")
                )),
            "Joint V3 durable root lifecycle state is no longer Registered"
        );
        let observed = observe_joint_v3_registration(&self.sync_root)?.ok_or_else(|| {
            anyhow::anyhow!("Joint V3 live WinRT/CF registration missing or drifted")
        })?;
        ensure!(
            observed.generation == self.registration_generation
                && observed.root_volume == self.root_volume
                && observed.root_file == self.root_file
                && format!("{:08x}:{:016x}", observed.root_volume, observed.root_file)
                    == self.root_physical_id,
            "Joint V3 live registration generation or root ID drifted"
        );
        ensure!(
            owned_root_joint_v3(
                &self.sync_root,
                Some(&self.registration_generation),
                self.root_volume,
                self.root_file
            )?,
            "Joint V3 live Cloud Filter SyncRootIdentity mismatch"
        );
        Ok(())
    }

    /// Connects the Cloud Filter provider callbacks (`CfConnectSyncRoot`) on this
    /// verified Joint V3 SyncRoot for resident/same-file Explorer integration.
    pub fn connect_cf(&mut self) -> Result<()> {
        self.connect_cf_with_reader(true, Box::new(|_id, _off, _len| {
            bail!("resident Joint V3 item has no remote dehydration stream")
        }))
    }

    pub fn connect_cf_with_reader(
        &mut self,
        reject_initial: bool,
        reader: Box<dyn Fn(&[u8], u64, usize) -> Result<Vec<u8>> + Send + Sync>,
    ) -> Result<()> {
        ensure!(
            self.cf_connection.is_none(),
            "Joint V3 Cloud Filter connection is already active"
        );
        self.verify_live_owner()?;
        ensure!(self._active_guard.is_some(), "Joint V3 physical-root claim missing");
        let witness = self.owner_lock.try_clone().context("retain Joint V3 owner witness")?;
        let (mut conn, retained_error) = JointV3CfConnection::connect(
            &self.sync_root,
            &self.registration_generation,
            self.root_volume,
            self.root_file,
            reject_initial,
            reader,
            witness,
        )?;
        // Move the original claim only once there is a native connection.
        // A failed early connect with no retained Context left it on self.
        conn.active_guard = self._active_guard.take();
        self.cf_connection = Some(conn);
        if let Some(raw) = retained_error {
            bail!("Joint V3 connect qualification/close HOLD HRESULT 0x{:08X}", raw as u32);
        }
        if let Err(error) = self.verify_live_owner() {
            self.disconnect_cf().context("retain qualified owner failure on close HOLD")?;
            return Err(error);
        }
        Ok(())
    }

    pub fn disconnect_cf(&mut self) -> Result<()> {
        // Do not take ownership until native close succeeds. An error must
        // leave the connection and its callback holder alive in this owner.
        if let Some(conn) = self.cf_connection.as_mut() {
            ensure!(conn.active_guard.is_some() && self._active_guard.is_none(),
                "Joint V3 physical-root claim ownership differs");
            conn.disconnect()?;
            // Return the claim to the still-live root owner only after
            // confirmed close. On HOLD the retained connection owns it.
            self._active_guard = conn.active_guard.take();
        }
        drop(self.cf_connection.take());
        Ok(())
    }

    fn read_stored_item(&self, item_physical_id: &str) -> Result<Option<StoredItemRow>> {
        let gen_hex = self.registration_generation_hex();
        let row: Option<(
            String,
            String,
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
        )> = self
            .db
            .query_row(
                "SELECT relative_path, layout_tag, catalog_generation, source_digest,
                        manifest_digest, catalog_digest, baseline_digest, vector_json,
                        state, ack_digest
                 FROM joint_v3_item_publications
                 WHERE root_physical_id = ?1 AND registration_generation = ?2 AND item_physical_id = ?3",
                params![&self.root_physical_id, &gen_hex, item_physical_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            relative_path,
            layout_tag,
            cat_gen,
            source_digest,
            manifest_digest,
            catalog_digest,
            baseline_digest,
            vector_json,
            state,
            ack_digest,
        )) = row
        else {
            return Ok(None);
        };
        let vector: Vec<(u8, u16)> = serde_json::from_str(&vector_json)?;
        Ok(Some(StoredItemRow {
            relative_path,
            layout_tag,
            catalog_generation: u64::try_from(cat_gen)?,
            source_digest,
            manifest_digest,
            catalog_digest,
            baseline_digest,
            vector,
            state,
            ack_digest,
        }))
    }

    fn read_acknowledged_item(
        &self, target: &Path, rel: &str, volume: u64, item_file: u64,
        old: &StoredItemRow,
    ) -> Result<(Vec<CustomStateEntry>, String, bool)> {
        ensure!(old.state == "Acknowledged" && old.relative_path == rel,
            "prior projection path or acknowledgement state changed");
        let expected = old.ack_digest.as_deref().context("prior item missing ACK")?;
        ensure!(valid_digest_hex(expected), "prior ACK digest invalid");
        self.verify_live_owner()?;
        let entries = match raw_read_joint_v3_custom_states(
            &self.sync_root, target, &self.registration_generation, self.root_volume,
            self.root_file, volume, item_file, false,
        )? {
            StrictReadback::Exact(v) => v,
            _ => bail!("prior acknowledged Joint V3 custom states missing or drifted on item"),
        };
        let (digest, prior_is_projected) = verify_prior_v3_presentation(&entries, &old.vector, expected)?;
        Ok((entries, digest, prior_is_projected))
    }

    fn execute_item_publication(
        &mut self,
        spec: ItemPublishSpec<'_>,
        live_proof_fence: &dyn Fn() -> Result<()>,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        let check_not_cancelled = || -> Result<()> {
            if let Some(c) = cancel {
                ensure!(!c(), "Joint V3 publication cancelled before completion");
            }
            Ok(())
        };
        check_not_cancelled()?;
        self.verify_live_owner()?;
        live_proof_fence()?;

        let gen_hex = self.registration_generation_hex();
        let published_resources=projected_v3_resources(&spec.resources);
        // Only Some(prior) can authorize a legacy presentation migration.
        // None preserves the initial-publication route; a missing row is
        // never treated as an old ACK or a proven empty display.
        let prior = self.read_stored_item(&spec.item_physical_id)?;
        if let Some(old) = &prior {
            ensure!(
                old.state == "Acknowledged",
                "Joint V3 item {} is held in non-acknowledged durable state '{}' (sticky hold; no automatic replay)",
                spec.relative_path,
                old.state
            );
            let old_ack = old
                .ack_digest
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("acknowledged V3 item missing durable ack_digest"))?;
            ensure!(
                spec.catalog_generation >= old.catalog_generation,
                "Joint V3 stale catalog generation {} < prior acknowledged generation {}",
                spec.catalog_generation,
                old.catalog_generation
            );

            let old_had_id5 = old.vector.contains(&ID5_PACK_RESOURCE);
            let old_had_id7 = old.vector.contains(&ID7_SPLIT_RESOURCE);
            let new_has_id5 = spec.resources.contains(&ID5_PACK_RESOURCE);
            let new_has_id7 = spec.resources.contains(&ID7_SPLIT_RESOURCE);

            if old_had_id7 && !new_has_id7 {
                // Removing a previously acknowledged ID7 requires an actual newer
                // committed V4 non-split successor linked to the prior catalog/baseline!
                ensure!(
                    matches!(spec.layout_mode, JointV3LayoutMode::NonSplitMarker4 { .. })
                        && spec.catalog_generation > old.catalog_generation
                        && spec.predecessor_catalog_digest.as_deref()
                            == Some(old.catalog_digest.as_str())
                        && spec.predecessor_baseline_digest.as_deref()
                            == Some(old.baseline_digest.as_str()),
                    "clearing prior acknowledged ID7 requires a newer committed V4 non-split successor proof"
                );
            }
            if old_had_id5 && !new_has_id5 {
                bail!("clearing prior acknowledged ID5 without committed unpacked successor is held");
            }
            if spec.catalog_generation == old.catalog_generation
                && old.layout_tag == spec.layout_mode.tag()
            {
                ensure!(
                    old.source_digest == spec.source_digest
                        && old.manifest_digest == spec.manifest_digest
                        && old.catalog_digest == spec.catalog_digest
                        && old.baseline_digest == spec.baseline_digest,
                    "Joint V3 same-generation layout digest conflict"
                );
            }

            // Shared exact native readback; the durable vector stays semantic.
            let (live_prior_entries, live_prior_digest, prior_is_projected) = self.read_acknowledged_item(
                spec.target, &spec.relative_path, spec.item_volume, spec.item_file, old)?;
            ensure!(&live_prior_digest == old_ack, "prior ACK changed");

            // Idempotent no-op if the exact vector and digests are already live and acknowledged!
            if prior_is_projected && old.vector == spec.resources
                && old.relative_path == spec.relative_path
                && old.layout_tag == spec.layout_mode.tag()
                && old.catalog_generation == spec.catalog_generation
                && old.source_digest == spec.source_digest
                && old.manifest_digest == spec.manifest_digest
                && old.catalog_digest == spec.catalog_digest
                && old.baseline_digest == spec.baseline_digest
            {
                live_proof_fence()?;
                self.verify_live_owner()?;
                return Ok(JointV3PublicationReceipt {
                    root_physical_id: self.root_physical_id.clone(),
                    item_physical_id: spec.item_physical_id,
                    source_physical_id: spec.source_physical_id,
                    relative_path: spec.relative_path,
                    registration_generation_hex: gen_hex,
                    catalog_generation: spec.catalog_generation,
                    layout_mode: spec.layout_mode,
                    id5_published: new_has_id5,
                    id7_published: new_has_id7,
                    published_resources,
                    readback_states: live_prior_entries,
                    ack_digest: live_prior_digest,
                });
            }
        }

        let attempt_hex = hex_bytes(&fresh_token_16()?);
        let vector_json = serde_json::to_string(&spec.resources)?;
        let now = now_unix_ms();

        if prior.is_some() {
            let rows = self.db.execute(
                "UPDATE joint_v3_item_publications
                 SET relative_path = ?1, layout_tag = ?2, catalog_generation = ?3,
                     source_digest = ?4, manifest_digest = ?5, catalog_digest = ?6,
                     baseline_digest = ?7, vector_json = ?8, state = 'ArmedAttempt',
                     attempt_token = ?9, ack_digest = NULL, updated_ms = ?10
                 WHERE root_physical_id = ?11 AND registration_generation = ?12
                   AND item_physical_id = ?13 AND state = 'Acknowledged'",
                params![
                    &spec.relative_path,
                    spec.layout_mode.tag(),
                    i64::try_from(spec.catalog_generation)?,
                    &spec.source_digest,
                    &spec.manifest_digest,
                    &spec.catalog_digest,
                    &spec.baseline_digest,
                    &vector_json,
                    &attempt_hex,
                    now,
                    &self.root_physical_id,
                    &gen_hex,
                    &spec.item_physical_id,
                ],
            )?;
            ensure!(rows == 1, "Joint V3 item durable CAS arm update failed");
        } else {
            self.db.execute(
                "INSERT INTO joint_v3_item_publications
                 (root_physical_id, registration_generation, item_physical_id, relative_path,
                  layout_tag, catalog_generation, source_digest, manifest_digest,
                  catalog_digest, baseline_digest, vector_json, state, attempt_token, ack_digest, updated_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'ArmedAttempt', ?12, NULL, ?13)",
                params![
                    &self.root_physical_id,
                    &gen_hex,
                    &spec.item_physical_id,
                    &spec.relative_path,
                    spec.layout_mode.tag(),
                    i64::try_from(spec.catalog_generation)?,
                    &spec.source_digest,
                    &spec.manifest_digest,
                    &spec.catalog_digest,
                    &spec.baseline_digest,
                    &vector_json,
                    &attempt_hex,
                    now,
                ],
            )?;
        }

        let prop_ids: Vec<u8> = spec.resources.iter().map(|(p, _)| *p).collect();
        let icon_ids: Vec<u16> = spec.resources.iter().map(|(_, i)| *i).collect();

        extern "C" fn fence_trampoline(ctx: *mut c_void) -> i32 {
            if ctx.is_null() {
                return 0;
            }
            let cb = unsafe { &mut *(ctx as *mut &mut dyn FnMut() -> bool) };
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb())) {
                Ok(true) => 1,
                _ => 0,
            }
        }

        let sync_root_path = self.sync_root.clone();
        let expected_gen = self.registration_generation;
        let expected_rvol = self.root_volume;
        let expected_rfile = self.root_file;
        let mut fence_err: Option<String> = None;
        let raw_publish = {
            let mut fence_fn = || -> bool {
                if let Some(c) = cancel {
                    if c() {
                        fence_err = Some(String::from("publication cancelled during native fence"));
                        return false;
                    }
                }
                if let Err(e) = live_proof_fence() {
                    fence_err = Some(format!("layout proof recheck failed: {e:#}"));
                    return false;
                }
                match observe_joint_v3_registration(&sync_root_path) {
                    Ok(Some(obs))
                        if obs.generation == expected_gen
                            && obs.root_volume == expected_rvol
                            && obs.root_file == expected_rfile =>
                    {
                        true
                    }
                    _ => {
                        fence_err = Some(String::from("V3 registration drifted during native fence"));
                        false
                    }
                }
            };
            let mut fence_dyn: &mut dyn FnMut() -> bool = &mut fence_fn;
            unsafe {
                cs_shell_publish_joint_v3_vector(
                    wide(&self.sync_root).as_ptr(),
                    wide(spec.target).as_ptr(),
                    self.registration_generation.as_ptr(),
                    self.root_volume,
                    self.root_file,
                    spec.item_volume,
                    spec.item_file,
                    0,
                    prop_ids.as_ptr(),
                    icon_ids.as_ptr(),
                    spec.resources.len() as u32,
                    Some(fence_trampoline),
                    (&mut fence_dyn as *mut &mut dyn FnMut() -> bool).cast(),
                )
            }
        };

        if raw_publish != 0 {
            if raw_publish == 1 && prior.is_none() {
                // Declined strictly before SetAsync on a brand-new never-published item:
                // clean up unattempted row so pre-flight refusal leaves no phantom state.
                let _ = self.db.execute(
                    "DELETE FROM joint_v3_item_publications
                     WHERE root_physical_id = ?1 AND registration_generation = ?2
                       AND item_physical_id = ?3 AND attempt_token = ?4",
                    params![
                        &self.root_physical_id,
                        &gen_hex,
                        &spec.item_physical_id,
                        &attempt_hex
                    ],
                );
            } else {
                let _ = self.db.execute(
                    "UPDATE joint_v3_item_publications
                     SET state = 'StickyUncertain', updated_ms = ?1
                     WHERE root_physical_id = ?2 AND registration_generation = ?3
                       AND item_physical_id = ?4 AND attempt_token = ?5",
                    params![
                        now_unix_ms(),
                        &self.root_physical_id,
                        &gen_hex,
                        &spec.item_physical_id,
                        &attempt_hex
                    ],
                );
            }
            let detail = fence_err.unwrap_or_else(|| format!("HRESULT 0x{:08X}", raw_publish as u32));
            bail!("Joint V3 SetAsync publication rejected/uncertain: {detail}");
        }

        // Strict PKEY 120->119/121/122/123 ACK readback with bounded NOT_READY retry.
        let mut readback_entries = None;
        for attempt in 0..25 {
            if let Err(e) = (|| -> Result<()> {
                check_not_cancelled()?;
                self.verify_live_owner()?;
                live_proof_fence()
            })() {
                let _ = self.db.execute(
                    "UPDATE joint_v3_item_publications
                     SET state = 'StickyUncertain', updated_ms = ?1
                     WHERE root_physical_id = ?2 AND registration_generation = ?3
                       AND item_physical_id = ?4 AND attempt_token = ?5",
                    params![
                        now_unix_ms(),
                        &self.root_physical_id,
                        &gen_hex,
                        &spec.item_physical_id,
                        &attempt_hex
                    ],
                );
                return Err(e);
            }
            match raw_read_joint_v3_custom_states(
                &self.sync_root,
                spec.target,
                &self.registration_generation,
                self.root_volume,
                self.root_file,
                spec.item_volume,
                spec.item_file,
                false,
            ) {
                Ok(StrictReadback::Exact(entries)) => {
                    readback_entries = Some(entries);
                    break;
                }
                Ok(StrictReadback::NotReady) if attempt + 1 < 25 => {
                    std::thread::sleep(Duration::from_millis(40));
                }
                Ok(StrictReadback::NotReady) => {
                    let _ = self.db.execute(
                        "UPDATE joint_v3_item_publications
                         SET state = 'StickyUncertain', updated_ms = ?1
                         WHERE root_physical_id = ?2 AND registration_generation = ?3
                           AND item_physical_id = ?4 AND attempt_token = ?5",
                        params![
                            now_unix_ms(),
                            &self.root_physical_id,
                            &gen_hex,
                            &spec.item_physical_id,
                            &attempt_hex
                        ],
                    );
                    bail!("Joint V3 strict PKEY ACK readback timed out (ERROR_NOT_READY)");
                }
                Ok(StrictReadback::MalformedOrDrifted) | Err(_) => {
                    let _ = self.db.execute(
                        "UPDATE joint_v3_item_publications
                         SET state = 'StickyUncertain', updated_ms = ?1
                         WHERE root_physical_id = ?2 AND registration_generation = ?3
                           AND item_physical_id = ?4 AND attempt_token = ?5",
                        params![
                            now_unix_ms(),
                            &self.root_physical_id,
                            &gen_hex,
                            &spec.item_physical_id,
                            &attempt_hex
                        ],
                    );
                    bail!("Joint V3 strict PKEY ACK readback malformed or drifted");
                }
            }
        }

        let entries = readback_entries.context("missing Joint V3 ACK readback")?;
        let ack_digest = match verify_entries_match_vector(&entries, &published_resources)
            .and_then(|d| {
                live_proof_fence()?;
                self.verify_live_owner()?;
                check_not_cancelled()?;
                Ok(d)
            }) {
            Ok(d) => d,
            Err(e) => {
                let _ = self.db.execute(
                    "UPDATE joint_v3_item_publications
                     SET state = 'StickyUncertain', updated_ms = ?1
                     WHERE root_physical_id = ?2 AND registration_generation = ?3
                       AND item_physical_id = ?4 AND attempt_token = ?5",
                    params![
                        now_unix_ms(),
                        &self.root_physical_id,
                        &gen_hex,
                        &spec.item_physical_id,
                        &attempt_hex
                    ],
                );
                return Err(e);
            }
        };

        let committed = self.db.execute(
            "UPDATE joint_v3_item_publications
             SET state = 'Acknowledged', ack_digest = ?1, updated_ms = ?2
             WHERE root_physical_id = ?3 AND registration_generation = ?4
               AND item_physical_id = ?5 AND state = 'ArmedAttempt' AND attempt_token = ?6",
            params![
                &ack_digest,
                now_unix_ms(),
                &self.root_physical_id,
                &gen_hex,
                &spec.item_physical_id,
                &attempt_hex,
            ],
        )?;
        ensure!(committed == 1, "Joint V3 item ACK durable CAS commit failed");

        let id5_published = spec.resources.contains(&ID5_PACK_RESOURCE);
        let id7_published = spec.resources.contains(&ID7_SPLIT_RESOURCE);
        Ok(JointV3PublicationReceipt {
            root_physical_id: self.root_physical_id.clone(),
            item_physical_id: spec.item_physical_id,
            source_physical_id: spec.source_physical_id,
            relative_path: spec.relative_path,
            registration_generation_hex: gen_hex,
            catalog_generation: spec.catalog_generation,
            layout_mode: spec.layout_mode,
            published_resources,
            readback_states: entries,
            ack_digest,
            id5_published,
            id7_published,
        })
    }

    fn resolve_same_root_file(&self, target: &Path) -> Result<(PathBuf, String, String, u64, u64)> {
        ensure!(
            target.is_absolute() && target.canonicalize()? == target,
            "Joint V3 target item path must be canonical"
        );
        ensure!(
            target != self.sync_root && target.starts_with(&self.sync_root),
            "Joint V3 target item must reside inside the Joint V3 SyncRoot"
        );
        let meta = security::ordinary(target, false)?;
        ensure!(
            meta.file_attributes() & RESIDENT_FORBIDDEN_ATTRS == 0,
            "Joint V3 resident target file cannot be offline/reparse/recall"
        );
        let rel = target
            .strip_prefix(&self.sync_root)?
            .to_str()
            .context("non-UTF8 relative path under Joint V3 SyncRoot")?
            .replace('\\', "/");
        ensure!(
            !rel.is_empty() && crate::model::valid_path(&rel),
            "invalid relative path under Joint V3 SyncRoot"
        );
        let item_id = security::identity(target, false)?;
        let (vol, file) = parse_physical_id(&item_id)?;
        ensure!(
            vol == self.root_volume && file != self.root_file,
            "Joint V3 target file volume differs from SyncRoot"
        );
        Ok((target.to_path_buf(), rel, item_id, vol, file))
    }

    fn verify_held_sync_root_file(
        sync_root: &Path,
        held: &File,
        canonical_target: &Path,
        expected_item_id: &str,
    ) -> Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

        ensure!(
            canonical_target.is_absolute() && canonical_target.canonicalize()? == canonical_target,
            "Joint V3 held target canonical path changed"
        );
        ensure!(
            canonical_target != sync_root && canonical_target.starts_with(sync_root),
            "Joint V3 held target escaped sync_root"
        );
        let meta = held.metadata()?;
        ensure!(
            meta.is_file()
                && meta.file_attributes() & RESIDENT_FORBIDDEN_ATTRS == 0
                && security::locked_id(held)? == expected_item_id
                && security::identity(canonical_target, false)? == expected_item_id,
            "Joint V3 held target FileID or attributes drifted"
        );
        let expected_wide: Vec<u16> = canonical_target.as_os_str().encode_wide().collect();
        let mut actual_wide = vec![0u16; 32768];
        let n = unsafe {
            GetFinalPathNameByHandleW(
                held.as_raw_handle() as _,
                actual_wide.as_mut_ptr(),
                actual_wide.len() as u32,
                0,
            )
        } as usize;
        ensure!(
            n > 0 && n < actual_wide.len(),
            "Joint V3 held target final path unavailable"
        );
        let fold = |c: u16| if (65..=90).contains(&c) { c + 32 } else { c };
        ensure!(
            n == expected_wide.len()
                && actual_wide[..n]
                    .iter()
                    .copied()
                    .map(fold)
                    .eq(expected_wide.into_iter().map(fold)),
            "Joint V3 held target path identity changed"
        );
        Ok(())
    }

    fn hash_file_streaming(path: &Path) -> Result<(u64, String)> {
        let mut f = security::open_regular_read(path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| anyhow::anyhow!("file byte count overflow"))?;
        }
        Ok((total, hasher.finalize().to_hex().to_string()))
    }

    // Guarded projection mutation uses a durable old/new intent for existing
    // files or a durable absence/new intent before any new path creation.
    // Do not ship before independent actual tests of both paths.
    fn prepare_display_file_guarded(
        &self, workspace: &Path, rel_path: &str, expected_source_id: &str,
        expected_bytes: u64, expected_digest: &str, next: ProjectionNext<'_>, recheck: &dyn Fn() -> Result<()>,
    ) -> Result<PreparedProjection> {
        self.verify_live_owner()?; recheck()?;
        projection_intent::check_idle(&self.db,&self.state_dir)?;
        ensure!(crate::model::valid_path(rel_path) && !rel_path.is_empty()
            && workspace.is_absolute() && workspace.canonicalize()? == workspace
            && !workspace.starts_with(&self.sync_root) && !self.sync_root.starts_with(workspace),
            "unsafe projection source scope");
        let rel_native = rel_path.replace('/', "\\");
        let source = workspace.join(&rel_native);
        let meta = security::ordinary(&source, false)?;
        ensure!(meta.file_attributes() & RESIDENT_FORBIDDEN_ATTRS == 0, "nonresident source");
        let mut src = fs::OpenOptions::new().read(true).share_mode(1)
            .custom_flags(0x00200000 | 0x00100000).open(&source)?;
        verify_guarded_projection_bytes(&mut src, expected_source_id, expected_bytes,
            expected_digest, expected_digest)?;
        security::locked_path_matches(&src,&source)?;
        recheck()?;
        let target = self.sync_root.join(&rel_native);
        match fs::symlink_metadata(&target) {
            Ok(_) => {
                let (canonical, actual_rel, item_id, vol, item_file) = self.resolve_same_root_file(&target)?;
                ensure!(actual_rel == rel_path, "projection relative path changed");
                let old = self.read_stored_item(&item_id)?.context("occupied projection has no durable ACK")?;
                let mut held = fs::OpenOptions::new().read(true).share_mode(1)
                    .custom_flags(0x00200000 | 0x00100000).open(&canonical)?;
                Self::verify_held_sync_root_file(&self.sync_root,&held,&canonical,&item_id)?;
                self.read_acknowledged_item(&canonical,rel_path,vol,item_file,&old)?;
                let parent=canonical.parent().context("projection parent")?;
                let parent_lease=projection_parent::ParentFence::existing(self,parent)?;
                if old.source_digest==expected_digest {
                    verify_guarded_projection_bytes(&mut held,&item_id,expected_bytes,&old.source_digest,expected_digest)?;
                    recheck()?;
                    Self::verify_held_sync_root_file(&self.sync_root,&held,&canonical,&item_id)?;
                    return Ok(PreparedProjection{held,pending:None,parent:parent_lease});
                }
                // Changed data requires a genuinely newer layout, exact prior
                // predecessor (for marker4), and immutable old/new backups.
                ensure!(next.generation>old.catalog_generation && valid_digest_hex(next.catalog)
                    && valid_digest_hex(next.baseline) && next.catalog!=old.catalog_digest
                    && (!next.packed||old.layout_tag=="packed_marker2")
                    &&next.predecessor_catalog==Some(old.catalog_digest.as_str())
                    &&next.predecessor_baseline==Some(old.baseline_digest.as_str()),
                    "projection successor not exact; no content mutation");
                let old_bytes=held.metadata()?.len();
                verify_guarded_projection_bytes(&mut held,&item_id,old_bytes,&old.source_digest,&old.source_digest)?;
                parent_lease.verify()?;
                drop(held);
                // Deny other byte writers and deletes, permit read-only native
                // observation if its sharing is compatible with this writer.
                let mut target_writer=fs::OpenOptions::new().read(true).write(true).share_mode(1)
                    .custom_flags(0x00200000|0x00100000).open(&canonical)?;
                parent_lease.verify_item_handle(&canonical,&target_writer,&item_id)?;
                verify_guarded_projection_bytes(&mut target_writer,&item_id,old_bytes,&old.source_digest,&old.source_digest)?;
                // The old read handle was released to acquire this writer.
                // Re-observe prior PKEY on the same held FileID. If native
                // cannot read while the writer is retained, HOLD.
                self.read_acknowledged_item(&canonical,rel_path,vol,item_file,&old)?;
                let dummy=projection_intent::Payload{id:String::new(),bytes:0,digest:String::new()};
                let plan=projection_intent::Plan {
                    token:hex_bytes(&fresh_token_16()?),root_id:self.root_physical_id.clone(),
                    registration:self.registration_generation_hex(),owner_epoch:self.owner_epoch_hex(),
                    item_id:item_id.clone(),relative:rel_path.to_owned(),source_id:expected_source_id.to_owned(),
                    old_ack:old.ack_digest.clone().context("projection prior ACK")?,fresh:false,missing_parents:vec![],
                    prior_generation:old.catalog_generation,next_generation:next.generation,
                    prior_catalog:old.catalog_digest.clone(),next_catalog:next.catalog.to_owned(),
                    prior_baseline:old.baseline_digest.clone(),next_baseline:next.baseline.to_owned(),
                    old:dummy.clone(),new:dummy,
                };
                let fence=||{self.verify_live_owner()?;parent_lease.verify()?;recheck()};
                let pending=projection_intent::arm(&self.db,&self.state_dir,plan,&mut target_writer,&mut src,
                    &old.source_digest,expected_bytes,expected_digest,&fence)?;
                let pending=pending.write_once_checked(&self.db,&mut target_writer,&fence,&||{
                    self.read_acknowledged_item(&canonical,rel_path,vol,item_file,&old)?;
                    Ok(())
                })?;
                parent_lease.verify_item_handle(&canonical,&target_writer,&item_id)?;drop(target_writer);
                let mut held=fs::OpenOptions::new().read(true).share_mode(1)
                    .custom_flags(0x00200000|0x00100000).open(&canonical)?;
                Self::verify_held_sync_root_file(&self.sync_root,&held,&canonical,&item_id)?;
                verify_guarded_projection_bytes(&mut held,&item_id,expected_bytes,expected_digest,expected_digest)?;
                fence()?;
                Ok(PreparedProjection{held,pending:Some(pending),parent:parent_lease})
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // An absent name must also have no durable prior publication.
                let n:i64=self.db.query_row("SELECT count(*) FROM joint_v3_item_publications WHERE root_physical_id=?1 AND registration_generation=?2 AND relative_path=?3",
                    params![self.root_physical_id,self.registration_generation_hex(),rel_path],|r|r.get(0))?;
                ensure!(n==0,"fresh projection name has prior publication; HOLD");
                let parent=target.parent().context("projection parent")?;
                let mut parent_lease=projection_parent::ParentFence::plan(self,parent)?;
                let dummy=projection_intent::Payload{id:String::new(),bytes:0,digest:String::new()};
                let plan=projection_intent::Plan{token:hex_bytes(&fresh_token_16()?),root_id:self.root_physical_id.clone(),
                    registration:self.registration_generation_hex(),owner_epoch:self.owner_epoch_hex(),
                    item_id:String::new(),relative:rel_path.to_owned(),source_id:expected_source_id.to_owned(),
                    old_ack:String::new(),fresh:true,missing_parents:parent_lease.missing_relative()?,
                    prior_generation:0,next_generation:next.generation,prior_catalog:String::new(),next_catalog:next.catalog.to_owned(),
                    prior_baseline:String::new(),next_baseline:next.baseline.to_owned(),old:dummy.clone(),new:dummy};
                let pending=projection_intent::arm_fresh(&self.db,&self.state_dir,plan,&mut src,expected_bytes,expected_digest,
                    &||{self.verify_live_owner()?;parent_lease.verify()?;recheck()})?;
                parent_lease.create_missing(&self.db,&pending,&||{self.verify_live_owner()?;recheck()})?;
                parent_lease.verify()?;self.verify_live_owner()?;recheck()?;
                let mut dst=fs::OpenOptions::new().read(true).write(true).share_mode(0)
                    .create_new(true).custom_flags(0x00200000|0x00100000).open(&target)?;
                let id=security::locked_id(&dst)?;parent_lease.verify_item_handle(&target,&dst,&id)?;
                let pending=pending.write_fresh_once(&self.db,&mut dst,&||{self.verify_live_owner()?;parent_lease.verify()?;recheck()})?;
                parent_lease.verify_item_handle(&target,&dst,&id)?;
                drop(dst);
                let canonical=target.canonicalize()?;
                let mut held=fs::OpenOptions::new().read(true).share_mode(1)
                    .custom_flags(0x00200000|0x00100000).open(&canonical)?;
                Self::verify_held_sync_root_file(&self.sync_root,&held,&canonical,&id)?;
                verify_guarded_projection_bytes(&mut held,&id,expected_bytes,expected_digest,expected_digest)?;
                parent_lease.verify()?;recheck()?;
                Ok(PreparedProjection{held,pending:Some(pending),parent:parent_lease})
            }
            Err(e) => Err(e.into()),
        }
    }

    fn finish_prepared_projection(&self,mut prepared:PreparedProjection,receipt:&JointV3PublicationReceipt,
        recheck:&dyn Fn()->Result<()>)->Result<JointV3PublicationReceipt>{
        prepared.parent.verify()?;
        if let Some(pending)=prepared.pending.take(){
            let old=self.read_stored_item(&receipt.item_physical_id)?.context("projection committed ACK missing")?;
            pending.require_ack_row(&old,receipt)?;
            pending.finish(&self.db,&mut prepared.held,receipt,&||{self.verify_live_owner()?;prepared.parent.verify()?;recheck()})?;
        }
        Ok(receipt.clone())
    }

    /// Publishes base scope + configured encryption/compression/preview properties
    /// for an unpacked / policy-only resident file under the Joint V3 SyncRoot.
    ///
    /// Even when `policy.pack_configured == true`, `ID5` (`243`) and `ID7` (`245`)
    /// are NEVER emitted without an actual committed multi-file pack or multi-chunk
    /// split proof.
    pub fn publish_configured_policy_only(
        &mut self,
        target: &Path,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        projection_intent::check_idle(&self.db,&self.state_dir)?;
        let (canonical_target, rel, item_id, vol, file) = self.resolve_same_root_file(target)?;
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x00200000 | 0x00100000)
            .open(&canonical_target)?;
        Self::verify_held_sync_root_file(&self.sync_root, &held, &canonical_target, &item_id)?;
        let (expected_len, source_digest) = Self::hash_file_streaming(&canonical_target)?;
        let policy_marker = blake3::hash(
            format!(
                "v3-policy-only:{}:{}:{}:{}:{}:{}",
                policy.included,
                policy.crypt_configured,
                policy.compress_configured,
                policy.pack_configured,
                policy.preview_configured,
                source_digest
            )
            .as_bytes(),
        )
        .to_hex()
        .to_string();

        let resources = compose_v3_property_vector(
            policy,
            JointV3LayoutMode::ConfiguredPolicyUnpacked,
            None,
            None,
        )?;
        debug_assert!(!resources.contains(&ID5_PACK_RESOURCE));
        debug_assert!(!resources.contains(&ID7_SPLIT_RESOURCE));

        let sync_root_copy = self.sync_root.clone();
        let expected_item_id = item_id.clone();
        let check_file = || -> Result<()> {
            Self::verify_held_sync_root_file(
                &sync_root_copy,
                &held,
                &canonical_target,
                &expected_item_id,
            )?;
            let (live_len, live_digest) = Self::hash_file_streaming(&canonical_target)?;
            ensure!(
                live_len == expected_len && live_digest == source_digest,
                "policy-only resident file bytes mutated during publication"
            );
            Ok(())
        };

        let spec = ItemPublishSpec {
            target: &canonical_target,
            relative_path: rel,
            item_physical_id: item_id.clone(),
            source_physical_id: item_id,
            item_volume: vol,
            item_file: file,
            layout_mode: JointV3LayoutMode::ConfiguredPolicyUnpacked,
            catalog_generation: 1,
            source_digest: source_digest.clone(),
            manifest_digest: policy_marker.clone(),
            catalog_digest: policy_marker.clone(),
            baseline_digest: policy_marker,
            predecessor_catalog_digest: None,
            predecessor_baseline_digest: None,
            resources,
        };
        self.execute_item_publication(spec, &check_file, cancel)
    }

    fn validate_packed_proof_precheck(
        workspace: &Path,
        proof: &CurrentPackedLayoutProof<'_>,
        recheck: &dyn Fn() -> Result<()>,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<(String, String, u64, String)> {
        if let Some(c) = cancel {
            ensure!(!c(), "Joint V3 packed publication cancelled before start");
        }
        recheck()?;
        ensure!(
            policy.included,
            "excluded item cannot publish ID5 DataPack status"
        );
        ensure!(
            proof.actual_pack() && proof.pack_members() >= 2,
            "ID5 DataPack publication requires actual_pack() && pack_members() >= 2"
        );
        ensure!(
            workspace.is_absolute() && workspace.canonicalize()? == workspace,
            "packed workspace must be canonical"
        );
        let ws_id = security::identity(workspace, true)?;
        ensure!(
            ws_id == proof.workspace_file_id(),
            "packed workspace physical identity mismatch ({ws_id} != {})",
            proof.workspace_file_id()
        );
        let (_offset, stored_len, stored_digest) = proof.stored_range();
        ensure!(
            proof.catalog_generation() >= 1
                && proof.pack_manifest_generation() >= 1
                && stored_len > 0
                && !proof.repository_id().is_empty()
                && !proof.binding_id().is_empty()
                && !proof.pack_id().is_empty()
                && crate::model::valid_path(proof.path())
                && valid_digest_hex(proof.catalog_seal_digest())
                && valid_digest_hex(proof.baseline_seal_digest())
                && valid_digest_hex(proof.profile_digest())
                && valid_digest_hex(proof.sealed_manifest_digest())
                && valid_digest_hex(proof.source_digest())
                && valid_digest_hex(stored_digest),
            "packed layout proof metadata/range/digest validation failed"
        );
        Ok((
            proof.path().to_owned(),
            proof.source_file_id().to_owned(),
            proof.source_bytes(),
            proof.source_digest().to_owned(),
        ))
    }

    /// Publishes Explorer status including `ID5` (`243`, `"Packing enabled / 已启用打包"`)
    /// strictly from a live callback-scoped `CurrentPackedLayoutProof` (`marker2`).
    pub(crate) fn publish_packed_proof(
        &mut self,
        workspace: &Path,
        proof: &CurrentPackedLayoutProof<'_>,
        recheck: &dyn Fn() -> Result<()>,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        let (rel_from_proof, source_file_id, expected_bytes, expected_digest) =
            Self::validate_packed_proof_precheck(workspace, proof, recheck, policy, cancel)?;
        let ws_id = security::identity(workspace, true)?;

        let display_candidate = self.sync_root.join(rel_from_proof.replace('/', "\\"));
        let (canonical_target, rel, item_id, vol, file) =
            self.resolve_same_root_file(&display_candidate)?;
        ensure!(
            rel == rel_from_proof,
            "projected relative path mismatch ({rel} != {rel_from_proof})"
        );
        let held_display = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x00200000 | 0x00100000)
            .open(&canonical_target)?;
        Self::verify_held_sync_root_file(
            &self.sync_root,
            &held_display,
            &canonical_target,
            &item_id,
        )?;
        let (disp_len, disp_digest) = Self::hash_file_streaming(&canonical_target)?;
        ensure!(
            disp_len == expected_bytes && disp_digest == expected_digest,
            "projected SyncRoot item content disagrees with packed proof source digest"
        );

        let layout_mode = JointV3LayoutMode::PackedMarker2 {
            members: proof.pack_members(),
        };
        let resources = compose_v3_property_vector(policy, layout_mode, None, None)?;
        ensure!(
            resources.contains(&ID5_PACK_RESOURCE) && !resources.contains(&ID7_SPLIT_RESOURCE),
            "packed vector invariant violated"
        );

        let sync_root_copy = self.sync_root.clone();
        let expected_ws_id = ws_id;
        let expected_item_id = item_id.clone();
        let fence = || -> Result<()> {
            recheck()?;
            Self::verify_held_sync_root_file(
                &sync_root_copy,
                &held_display,
                &canonical_target,
                &expected_item_id,
            )?;
            ensure!(
                security::identity(workspace, true)? == expected_ws_id
                    && held_display.metadata()?.len() == expected_bytes,
                "packed workspace or projected display FileID drifted"
            );
            Ok(())
        };

        let spec = ItemPublishSpec {
            target: &canonical_target,
            relative_path: rel,
            item_physical_id: item_id,
            source_physical_id: source_file_id,
            item_volume: vol,
            item_file: file,
            layout_mode,
            catalog_generation: proof.catalog_generation(),
            source_digest: expected_digest,
            manifest_digest: proof.sealed_manifest_digest().to_owned(),
            catalog_digest: proof.catalog_seal_digest().to_owned(),
            baseline_digest: proof.baseline_seal_digest().to_owned(),
            predecessor_catalog_digest: None,
            predecessor_baseline_digest: None,
            resources,
        };
        self.execute_item_publication(spec, &fence, cancel)
    }

    pub fn publish_manual_packed_state(
        &mut self,
        packed_state: &Path,
        workspace: &Path,
        path: &str,
        master: &str,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        if let Some(c) = cancel {
            ensure!(!c(), "Joint V3 packed publication cancelled before start");
        }
        with_current_manual_packed_layout(packed_state, path, master, |proof, recheck| {
            let (rel, src_id, src_bytes, src_digest) =
                Self::validate_packed_proof_precheck(workspace, proof, recheck, policy, cancel)?;
            let prepared = self.prepare_display_file_guarded(workspace, &rel, &src_id, src_bytes, &src_digest,
                ProjectionNext{generation:proof.catalog_generation(),catalog:proof.catalog_seal_digest(),
                    baseline:proof.baseline_seal_digest(),predecessor_catalog:proof.previous_catalog_seal_digest(),predecessor_baseline:proof.previous_baseline_seal_digest(),packed:true},recheck)?;
            let receipt=self.publish_packed_proof(workspace, proof, recheck, policy, cancel)?;
            self.finish_prepared_projection(prepared,&receipt,recheck)
        })
    }

    pub fn publish_folder_packed_state(
        &mut self,
        packed_state: &Path,
        workspace: &Path,
        path: &str,
        master: &str,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        if let Some(c) = cancel {
            ensure!(!c(), "Joint V3 packed publication cancelled before start");
        }
        with_current_folder_packed_layout(packed_state, path, master, |proof, recheck| {
            let (rel, src_id, src_bytes, src_digest) =
                Self::validate_packed_proof_precheck(workspace, proof, recheck, policy, cancel)?;
            let prepared = self.prepare_display_file_guarded(workspace, &rel, &src_id, src_bytes, &src_digest,
                ProjectionNext{generation:proof.catalog_generation(),catalog:proof.catalog_seal_digest(),
                    baseline:proof.baseline_seal_digest(),predecessor_catalog:proof.previous_catalog_seal_digest(),predecessor_baseline:proof.previous_baseline_seal_digest(),packed:true},recheck)?;
            let receipt=self.publish_packed_proof(workspace, proof, recheck, policy, cancel)?;
            self.finish_prepared_projection(prepared,&receipt,recheck)
        })
    }

    pub fn publish_replaced_packed_state(
        &mut self,
        packed_state: &Path,
        workspace: &Path,
        path: &str,
        master: &str,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        if let Some(c) = cancel {
            ensure!(!c(), "Joint V3 packed publication cancelled before start");
        }
        with_current_replaced_packed_layout(packed_state, path, master, |proof, recheck| {
            let (rel, src_id, src_bytes, src_digest) =
                Self::validate_packed_proof_precheck(workspace, proof, recheck, policy, cancel)?;
            let prepared = self.prepare_display_file_guarded(workspace, &rel, &src_id, src_bytes, &src_digest,
                ProjectionNext{generation:proof.catalog_generation(),catalog:proof.catalog_seal_digest(),
                    baseline:proof.baseline_seal_digest(),predecessor_catalog:proof.previous_catalog_seal_digest(),predecessor_baseline:proof.previous_baseline_seal_digest(),packed:true},recheck)?;
            let receipt=self.publish_packed_proof(workspace, proof, recheck, policy, cancel)?;
            self.finish_prepared_projection(prepared,&receipt,recheck)
        })
    }

    fn validate_v4_proof_precheck(
        workspace: &Path,
        proof: &CurrentV4LayoutProof<'_>,
        recheck: &dyn Fn() -> Result<()>,
        require_split: bool,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<(String, String, u64, String, JointV3LayoutMode)> {
        if let Some(c) = cancel {
            ensure!(!c(), "Joint V3 V4 publication cancelled before start");
        }
        recheck()?;
        ensure!(
            policy.included,
            "excluded item cannot publish V4 streaming layout status"
        );
        ensure!(
            workspace.is_absolute() && workspace.canonicalize()? == workspace,
            "V4 workspace must be canonical"
        );
        let ws_id = security::identity(workspace, true)?;
        ensure!(
            ws_id == proof.workspace_file_id(),
            "V4 workspace physical identity mismatch ({ws_id} != {})",
            proof.workspace_file_id()
        );

        let gen = proof.generation();
        ensure!(gen >= 1, "V4 proof generation must be >= 1");
        if gen == 1 {
            ensure!(
                fresh_first_generation(
                    gen,
                    proof.previous_catalog_seal_digest(),
                    proof.previous_baseline_digest()
                ),
                "V4 generation 1 proof cannot carry predecessor digests"
            );
        } else {
            let prev_cat = proof
                .previous_catalog_seal_digest()
                .ok_or_else(|| anyhow::anyhow!("V4 successor proof missing previous catalog digest"))?;
            let prev_base = proof
                .previous_baseline_digest()
                .ok_or_else(|| anyhow::anyhow!("V4 successor proof missing previous baseline digest"))?;
            ensure!(
                valid_digest_hex(prev_cat)
                    && valid_digest_hex(prev_base)
                    && prev_cat != proof.catalog_seal_digest()
                    && prev_base != proof.baseline_digest(),
                "V4 successor proof predecessor digests invalid"
            );
        }

        let row = proof.row();
        let manifest = proof.manifest();
        ensure!(
            manifest.version == 4
                && row.proposal_id == manifest.proposal_id
                && row.path == manifest.logical_name
                && crate::model::valid_path(&row.path)
                && row.logical_bytes == manifest.logical_bytes
                && row.logical_digest == manifest.logical_blake3
                && row.selection_revision != 0
                && !proof.repository_file_id().is_empty()
                && valid_digest_hex(proof.profile_digest())
                && valid_digest_hex(proof.baseline_digest())
                && valid_digest_hex(proof.catalog_seal_digest())
                && valid_digest_hex(proof.pending_digest())
                && valid_digest_hex(&row.sealed_manifest_digest)
                && valid_digest_hex(&row.physical_census_digest)
                && valid_digest_hex(&row.terminal_receipt_digest)
                && valid_digest_hex(&row.logical_digest)
                && valid_digest_hex(&manifest.data_group.wire_blake3),
            "V4 layout proof row/manifest/digest association invalid"
        );

        let split = primary_split(&manifest.data_group)?;
        ensure!(
            proof.actual_split() == split.is_some()
                && proof.data_wire_bytes() == manifest.data_group.wire_bytes,
            "V4 primary split classification disagrees with proof summary"
        );

        let layout_mode = match split {
            Some(PrimarySplit { parts, wire_bytes }) => {
                ensure!(
                    parts == proof.data_parts() && parts >= 2 && wire_bytes > 0,
                    "V4 primary split part count mismatch"
                );
                JointV3LayoutMode::SplitMarker4 {
                    data_parts: parts,
                    wire_bytes,
                }
            }
            None => {
                ensure!(
                    proof.data_parts() == 1,
                    "V4 non-split primary group must have data_parts == 1"
                );
                if require_split {
                    bail!(
                        "V4 primary wire data is not split (outcome {:?}, wire_bytes {}); ID7 refused",
                        manifest.data_group.outcome,
                        manifest.data_group.wire_bytes
                    );
                }
                JointV3LayoutMode::NonSplitMarker4 {
                    wire_bytes: manifest.data_group.wire_bytes,
                }
            }
        };

        Ok((
            row.path.clone(),
            proof.source_file_id().to_owned(),
            row.logical_bytes,
            row.logical_digest.clone(),
            layout_mode,
        ))
    }

    /// Publishes Explorer status for a `marker4` (`V4`) streaming object
    /// from a live callback-scoped `CurrentV4LayoutProof`.
    ///
    /// - Evaluates post-transform (compress -> encrypt) wire primary `data_group`
    ///   via `primary_split(&manifest.data_group)`.
    /// - Emits `ID7` (`245`, `"Large-file splitting active / 已采用大文件分片"`)
    ///   ONLY when `primary_split` confirms `>= 2` non-empty contiguous
    ///   `PhysicalMemberRole::DataChunk` parts summing to `wire_bytes`.
    /// - If the primary wire data is 1 chunk (`PassThrough` / `OnePartWrapper`,
    ///   including files compressed below the split threshold or having sidecars):
    ///   - when `require_split == true`, refuses with an error and performs no `SetAsync`;
    ///   - when `require_split == false`, publishes without `ID7` (and clears prior
    ///     acknowledged `ID7` only if this proof is a verified newer committed successor).
    pub(crate) fn publish_v4_proof(
        &mut self,
        workspace: &Path,
        proof: &CurrentV4LayoutProof<'_>,
        recheck: &dyn Fn() -> Result<()>,
        require_split: bool,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        let (rel_from_proof, source_file_id, expected_bytes, expected_digest, layout_mode) =
            Self::validate_v4_proof_precheck(
                workspace,
                proof,
                recheck,
                require_split,
                policy,
                cancel,
            )?;
        let ws_id = security::identity(workspace, true)?;
        let gen = proof.generation();
        let row = proof.row();
        let manifest = proof.manifest();

        let display_candidate = self.sync_root.join(rel_from_proof.replace('/', "\\"));
        let (canonical_target, rel, item_id, vol, file) =
            self.resolve_same_root_file(&display_candidate)?;
        ensure!(
            rel == rel_from_proof,
            "projected V4 relative path mismatch ({rel} != {rel_from_proof})"
        );
        let held_display = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x00200000 | 0x00100000)
            .open(&canonical_target)?;
        Self::verify_held_sync_root_file(
            &self.sync_root,
            &held_display,
            &canonical_target,
            &item_id,
        )?;
        let (disp_len, disp_digest) = Self::hash_file_streaming(&canonical_target)?;
        ensure!(
            disp_len == expected_bytes && disp_digest == expected_digest,
            "projected SyncRoot item content disagrees with V4 proof logical digest"
        );

        let actual_crypt = manifest.transform.encrypt;
        let actual_compress =
            manifest.transform.compress != wps365_sdk::transform::CompressModeV2::Off;
        let resources = compose_v3_property_vector(
            policy,
            layout_mode,
            Some(policy.crypt_configured || actual_crypt),
            Some(policy.compress_configured || actual_compress),
        )?;
        ensure!(
            !resources.contains(&ID5_PACK_RESOURCE),
            "V4 object must never emit ID5 DataPack"
        );
        if matches!(layout_mode, JointV3LayoutMode::SplitMarker4 { .. }) {
            ensure!(resources.contains(&ID7_SPLIT_RESOURCE), "V4 split must emit ID7");
        } else {
            ensure!(
                !resources.contains(&ID7_SPLIT_RESOURCE),
                "V4 single-chunk object must never emit ID7"
            );
        }

        let sync_root_copy = self.sync_root.clone();
        let expected_ws_id = ws_id;
        let expected_item_id = item_id.clone();
        let fence = || -> Result<()> {
            recheck()?;
            Self::verify_held_sync_root_file(
                &sync_root_copy,
                &held_display,
                &canonical_target,
                &expected_item_id,
            )?;
            ensure!(
                security::identity(workspace, true)? == expected_ws_id
                    && held_display.metadata()?.len() == expected_bytes,
                "V4 workspace or projected display FileID drifted"
            );
            Ok(())
        };

        let spec = ItemPublishSpec {
            target: &canonical_target,
            relative_path: rel,
            item_physical_id: item_id,
            source_physical_id: source_file_id,
            item_volume: vol,
            item_file: file,
            layout_mode,
            catalog_generation: gen,
            source_digest: expected_digest,
            manifest_digest: row.sealed_manifest_digest.clone(),
            catalog_digest: proof.catalog_seal_digest().to_owned(),
            baseline_digest: proof.baseline_digest().to_owned(),
            predecessor_catalog_digest: proof.previous_catalog_seal_digest().map(str::to_owned),
            predecessor_baseline_digest: proof.previous_baseline_digest().map(str::to_owned),
            resources,
        };
        self.execute_item_publication(spec, &fence, cancel)
    }

    pub fn publish_streaming_v4_state(
        &mut self,
        v4_state: &Path,
        workspace: &Path,
        selected_path: &str,
        expected_generation: u64,
        master: &str,
        content_secret: Option<(&str, Option<&str>)>,
        require_split: bool,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        if let Some(c) = cancel {
            ensure!(!c(), "Joint V3 V4 publication cancelled before start");
        }
        let built_crypt = match content_secret {
            Some((pw, salt)) => Some((RcloneCrypt::new(pw, salt)?, pw, salt)),
            None => None,
        };
        let material = built_crypt
            .as_ref()
            .map(|(crypt, pw, salt)| ContentKeyMaterial::new(1, crypt, pw, *salt));
        with_current_streaming_v4_layout_at_generation(
            v4_state, selected_path, expected_generation, master, material.as_ref(),
            |proof, recheck| {
                let (rel, src_id, src_bytes, src_digest, _) =
                    Self::validate_v4_proof_precheck(workspace,proof,recheck,require_split,policy,cancel)?;
                let prepared = self.prepare_display_file_guarded(workspace,&rel,&src_id,src_bytes,&src_digest,
                    ProjectionNext{generation:proof.generation(),catalog:proof.catalog_seal_digest(),baseline:proof.baseline_digest(),
                        predecessor_catalog:proof.previous_catalog_seal_digest(),predecessor_baseline:proof.previous_baseline_digest(),packed:false},recheck)?;
                let receipt=self.publish_v4_proof(workspace,proof,recheck,require_split,policy,cancel)?;
                self.finish_prepared_projection(prepared,&receipt,recheck)
            },
        )
    }

    /// Future automatic route: only publish a previously acknowledged projection
    /// whose held bytes already equal both prior and current authenticated data.
    /// No creation, truncation, overwrite, hydration or automatic reconstruction.
    /// A changed generation requiring new bytes needs a separate durable update
    /// protocol; HOLD rather than risk replacing user or stale projection data.
    #[allow(dead_code)]
    pub(crate) fn publish_streaming_v4_existing_guarded(
        &mut self,
        v4_state: &Path,
        workspace: &Path,
        selected_path: &str,
        expected_generation: u64,
        master: &str,
        material: Option<&ContentKeyMaterial<'_>>,
        prior: &JointV3PublicationReceipt,
        require_split: bool,
        policy: &JointV3ConfiguredPolicy,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<JointV3PublicationReceipt> {
        self.verify_live_owner()?;
        projection_intent::check_idle(&self.db,&self.state_dir)?;
        with_current_streaming_v4_layout_at_generation(
            v4_state, selected_path, expected_generation, master, material,
            |proof, recheck| {
                let (rel, source_id, bytes, digest, _) = Self::validate_v4_proof_precheck(
                    workspace, proof, recheck, require_split, policy, cancel)?;
                ensure!(prior.root_physical_id == self.root_physical_id
                    && prior.registration_generation_hex == self.registration_generation_hex()
                    && prior.relative_path == rel && prior.source_physical_id == source_id,
                    "guarded projection prior receipt scope changed");
                let candidate = self.sync_root.join(rel.replace('/', "\\"));
                let (target, actual_rel, item_id, _, _) = self.resolve_same_root_file(&candidate)?;
                ensure!(actual_rel == rel && item_id == prior.item_physical_id,
                    "guarded projection path or prior FileID changed");
                let old = self.read_stored_item(&item_id)?.context("guarded projection has no prior ACK")?;
                ensure!(old.relative_path == rel && old.state == "Acknowledged"
                    && old.catalog_generation == prior.catalog_generation
                    && old.ack_digest.as_deref() == Some(prior.ack_digest.as_str())
                    && valid_digest_hex(&prior.ack_digest),
                    "guarded projection durable prior ACK changed");
                // The receipt describes actual display, whereas old.vector
                // retains semantic scope. Require the exact old or projected
                // readback digest and receipt vector. publish_v4_proof then
                // independently checks the live PKEY before mutation.
                let (_,prior_projected)=verify_prior_v3_presentation(
                    &prior.readback_states,&old.vector,&prior.ack_digest)?;
                let prior_resources=if prior_projected{projected_v3_resources(&old.vector)}else{old.vector.clone()};
                ensure!(prior.published_resources==prior_resources,
                    "guarded projection prior receipt display vector changed");
                let mut held = fs::OpenOptions::new().read(true).share_mode(1)
                    .custom_flags(0x00200000 | 0x00100000).open(&target)?;
                Self::verify_held_sync_root_file(&self.sync_root, &held, &target, &item_id)?;
                verify_guarded_projection_bytes(&mut held, &item_id, bytes, &old.source_digest, &digest)?;
                recheck()?;
                Self::verify_held_sync_root_file(&self.sync_root, &held, &target, &item_id)?;
                // The original backend proof and the deny-write/delete target
                // handle both remain live through existing PKEY/ACK checks.
                let result = self.publish_v4_proof(workspace, proof, recheck, require_split, policy, cancel)?;
                Self::verify_held_sync_root_file(&self.sync_root, &held, &target, &item_id)?;
                recheck()?;
                Ok(result)
            })
    }

    /// Cleanly disconnects Cloud Filter, reverts any placeholders under `sync_root`
    /// while preserving 100% of original local file bytes, unregisters the Joint V3
    /// SyncRoot (`StorageProviderSyncRootManager::Unregister` + `CfUnregisterSyncRoot`),
    /// and verifies all 4 surfaces (Registry, WinRT ById, WinRT ByFolder, CF) are
    /// absent and the directory tree is plain NTFS.
    pub(crate) fn projection_retirement_ready(&self) -> Result<()> {
        self.verify_live_owner()?;
        projection_intent::check_idle(&self.db,&self.state_dir)?;
        Ok(())
    }

    pub fn retire_and_unregister(self) -> Result<JointV3RetirementReceipt> {
        self.retire_and_unregister_inner(None)
    }
    // Dedicated Direct already owns held ordinary resident display bytes;
    // never invoke the generic recursive revert on that private domain.
    // Recheck its exact tree immediately around native unregister.
    fn retire_and_unregister_inner(mut self,mut direct_plain_fence:Option<&mut dyn FnMut()->Result<()>>) -> Result<JointV3RetirementReceipt> {
        self.projection_retirement_ready()?;
        self.disconnect_cf()?;
        self.verify_live_owner()?;

        let reverted_placeholders = if let Some(fence)=direct_plain_fence.as_deref_mut(){fence()?;0}
            else{revert_placeholders_preserving_content(&self.sync_root)?};
        cloud::ensure_plain_tree(&self.sync_root)?;
        if let Some(fence)=direct_plain_fence.as_deref_mut(){fence()?;}

        let retire_attempt = hex_bytes(&fresh_token_16()?);
        let gen_hex = self.registration_generation_hex();
        let armed = self.db.execute(
            "UPDATE joint_v3_root_lifecycle
             SET state = 'ArmedRetire', attempt_token = ?1, updated_ms = ?2, note = 'armed before V3 unregister'
             WHERE singleton = 1 AND root_physical_id = ?3 AND registration_generation = ?4 AND state = 'Registered'",
            params![&retire_attempt, now_unix_ms(), &self.root_physical_id, &gen_hex],
        )?;
        ensure!(armed == 1, "Joint V3 retirement durable CAS arm failed");
        if let Some(fence)=direct_plain_fence.as_deref_mut(){
            if let Err(e)=fence(){
                let _=self.db.execute("UPDATE joint_v3_root_lifecycle SET state='StickyUncertain',updated_ms=?1,
                    note='direct pre-unregister exact tree proof changed after durable arm' WHERE singleton=1 AND attempt_token=?2 AND state='ArmedRetire'",
                    params![now_unix_ms(),&retire_attempt]);
                return Err(e)
            }
        }

        let raw = unsafe {
            cs_shell_unregister_joint_v3(
                wide(&self.sync_root).as_ptr(),
                self.registration_generation.as_ptr(),
                self.root_volume,
                self.root_file,
            )
        };
        if raw != 0 {
            let note = format!("native V3 unregister failed HRESULT 0x{:08X}", raw as u32);
            let _ = self.db.execute(
                "UPDATE joint_v3_root_lifecycle SET state = 'StickyUncertain', updated_ms = ?1, note = ?2
                 WHERE singleton = 1 AND attempt_token = ?3",
                params![now_unix_ms(), &note, &retire_attempt],
            );
            bail!(
                "Joint V3 unregistration failed: HRESULT 0x{:08X}",
                raw as u32
            );
        }

        let query = cloud::shell_query_sync_root(&self.sync_root)?;
        let cf_absent_hr =
            unsafe { cs_sync_root_definitely_absent(wide(&self.sync_root).as_ptr()) };
        let cf_definitely_absent = cf_absent_hr == 0 && query.cf_definitely_absent;
        let v3_obs_absent = observe_joint_v3_registration(&self.sync_root)?.is_none();
        let v3_cf_owned = owned_root_joint_v3(&self.sync_root, None, 0, 0)?;
        let v2_cf_owned = cloud::owned_root(&self.sync_root)?;
        let explorer_reg = cloud::explorer_registered(&self.sync_root)?;

        if query.registry_present
            || query.by_id_found
            || query.by_folder_found
            || !cf_definitely_absent
            || !v3_obs_absent
            || v3_cf_owned
            || v2_cf_owned
            || explorer_reg
        {
            let _ = self.db.execute(
                "UPDATE joint_v3_root_lifecycle SET state = 'StickyUncertain', updated_ms = ?1,
                 note = 'post-unregister 4-way absence verification incomplete'
                 WHERE singleton = 1 AND attempt_token = ?2",
                params![now_unix_ms(), &retire_attempt],
            );
            bail!("Joint V3 post-unregister 4-way absence verification failed");
        }

        if let Some(fence)=direct_plain_fence.as_deref_mut(){
            if let Err(e)=(||->Result<()>{fence()?;ensure!(security::identity(&self.sync_root,true)?==self.root_physical_id,
                "direct retired root physical identity changed");Ok(())})(){
                let _=self.db.execute("UPDATE joint_v3_root_lifecycle SET state='StickyUncertain',updated_ms=?1,
                    note='direct post-unregister exact tree proof incomplete' WHERE singleton=1 AND attempt_token=?2",
                    params![now_unix_ms(),&retire_attempt]);
                return Err(e)
            }
        }
        cloud::ensure_plain_tree(&self.sync_root)?;
        security::private_dir(&self.sync_root)?;

        let committed = self.db.execute(
            "UPDATE joint_v3_root_lifecycle
             SET state = 'Retired', updated_ms = ?1, note = '4-way absence and plain tree verified'
             WHERE singleton = 1 AND state = 'ArmedRetire' AND attempt_token = ?2",
            params![now_unix_ms(), &retire_attempt],
        )?;
        ensure!(committed == 1, "Joint V3 retirement durable CAS commit failed");

        let _ = local_managed_repository::PreviewAccessTelemetry::default();
        Ok(JointV3RetirementReceipt {
            root_physical_id: self.root_physical_id.clone(),
            registration_generation_hex: gen_hex,
            reverted_placeholders,
            registry_absent: !query.registry_present,
            winrt_by_id_absent: !query.by_id_found,
            winrt_by_folder_absent: !query.by_folder_found,
            cf_definitely_absent,
            plain_tree_verified: true,
        })
    }
}

// No mutation on mismatch, even when the live path/FileID is unchanged.
fn verify_guarded_projection_bytes(
    held: &mut File, expected_id: &str, expected_bytes: u64,
    prior_digest: &str, current_digest: &str,
) -> Result<()> {
    ensure!(valid_digest_hex(prior_digest) && prior_digest == current_digest,
        "guarded projection data changed; durable update required");
    let m = held.metadata()?;
    ensure!(m.is_file() && m.len() == expected_bytes
        && m.file_attributes() & RESIDENT_FORBIDDEN_ATTRS == 0
        && security::locked_id(held)? == expected_id,
        "guarded projection held identity/extent changed");
    let mut left = expected_bytes;
    let mut buf = [0u8; 64 * 1024];
    let mut hash = blake3::Hasher::new();
    while left != 0 {
        let n = usize::try_from(left.min(buf.len() as u64))?;
        held.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    ensure!(held.read(&mut buf[..1])? == 0 && hash.finalize().to_hex().as_str() == current_digest
        && security::locked_id(held)? == expected_id
        && held.metadata()?.len() == expected_bytes,
        "guarded projection bytes or EOF changed");
    Ok(())
}

#[cfg(test)]
mod guarded_projection_tests {
    use super::*;
    #[test]
    fn v3_guarded_existing_projection_holds_changed_data_without_overwrite() -> Result<()> {
        let t = tempfile::tempdir()?;
        let p = t.path().join("projection.bin");
        fs::write(&p,b"prior")?;
        let id = security::identity(&p,false)?;
        let digest = blake3::hash(b"prior").to_hex().to_string();
        let changed = blake3::hash(b"other").to_hex().to_string();
        let open = || fs::OpenOptions::new().read(true).share_mode(1)
            .custom_flags(0x00200000 | 0x00100000).open(&p);
        {
            let mut held = open()?;
            verify_guarded_projection_bytes(&mut held,&id,5,&digest,&digest)?;
        }
        {
            let mut held = open()?;
            assert!(verify_guarded_projection_bytes(&mut held,&id,5,&digest,&changed).is_err());
        }
        assert_eq!(fs::read(&p)?,b"prior");
        fs::write(&p,b"other")?;
        assert_eq!(security::identity(&p,false)?,id);
        {
            let mut held = open()?;
            assert!(verify_guarded_projection_bytes(&mut held,&id,5,&digest,&digest).is_err());
            assert!(verify_guarded_projection_bytes(&mut held,"bad",5,&changed,&changed).is_err());
        }
        assert_eq!(fs::read(&p)?,b"other");
        Ok(())
    }
}

fn revert_placeholders_preserving_content(root: &Path) -> Result<usize> {
    let mut count = 0usize;
    fn walk(dir: &Path, count: &mut usize) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let p = entry?.path();
            let m = fs::symlink_metadata(&p)?;
            ensure!(!m.file_type().is_symlink(), "unexpected symlink in V3 root");
            if m.is_dir() {
                walk(&p, count)?;
                if cloud::is_placeholder(&p) {
                    hr_check(unsafe { cs_revert(wide(&p).as_ptr(), 1) })?;
                    *count += 1;
                }
            } else if cloud::is_placeholder(&p) {
                hr_check(unsafe { cs_revert(wide(&p).as_ptr(), 1) })?;
                *count += 1;
            }
        }
        Ok(())
    }
    walk(root, &mut count)?;
    Ok(count)
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn display_projection_removes_only_default_inclusion_and_accepts_exact_empty() {
        assert!(projected_v3_resources(&[ID1_INCLUDED_RESOURCE]).is_empty());
        assert_eq!(projected_v3_resources(&[ID1_INCLUDED_RESOURCE,ID3_CRYPT_RESOURCE,ID7_SPLIT_RESOURCE]),
            vec![ID3_CRYPT_RESOURCE,ID7_SPLIT_RESOURCE]);
        assert_eq!(projected_v3_resources(&[(1,231)]),vec![(1,231)]);
        assert!(verify_entries_match_vector(&[],&[]).is_ok());
        assert!(verify_entries_match_vector(&[],&[ID7_SPLIT_RESOURCE]).is_err());
        let old=CustomStateEntry{id:1,id_raw:"1".into(),value:expected_v3_label(1,202).unwrap().into(),
            icon_reference:"fixture,-202".into()};
        let semantic=[ID1_INCLUDED_RESOURCE];
        let old_digest=verify_entries_match_vector(std::slice::from_ref(&old),&semantic).unwrap();
        assert_eq!(verify_prior_v3_presentation(std::slice::from_ref(&old),&semantic,&old_digest).unwrap(),(old_digest.clone(),false));
        let new_digest=verify_entries_match_vector(&[],&[]).unwrap();
        assert_eq!(verify_prior_v3_presentation(&[],&semantic,&new_digest).unwrap(),(new_digest.clone(),true));
        assert!(verify_prior_v3_presentation(&[],&semantic,&old_digest).is_err());
        assert!(verify_prior_v3_presentation(&[old],&semantic,&new_digest).is_err());
    }

    #[test]
    fn configured_pack_flag_never_emits_id5_without_packed_layout_proof() {
        let policy = JointV3ConfiguredPolicy {
            included: true,
            sync_health: JointV3SyncHealth::Healthy,
            crypt_configured: true,
            compress_configured: true,
            pack_configured: true,
            preview_configured: true,
        };
        let unpacked = compose_v3_property_vector(
            &policy,
            JointV3LayoutMode::ConfiguredPolicyUnpacked,
            None,
            None,
        )
        .unwrap();
        assert_eq!(unpacked, vec![(1, 202), (3, 241), (4, 242), (6, 244)]);
        assert!(!unpacked.contains(&ID5_PACK_RESOURCE));
        assert!(!unpacked.contains(&ID7_SPLIT_RESOURCE));
    }

    #[test]
    fn actual_two_member_pack_emits_id5_and_rejects_singleton() {
        let policy = JointV3ConfiguredPolicy {
            included: true,
            sync_health: JointV3SyncHealth::Healthy,
            crypt_configured: true,
            compress_configured: true,
            pack_configured: false,
            preview_configured: false,
        };
        assert!(compose_v3_property_vector(
            &policy,
            JointV3LayoutMode::PackedMarker2 { members: 1 },
            None,
            None,
        )
        .is_err());
        let packed = compose_v3_property_vector(
            &policy,
            JointV3LayoutMode::PackedMarker2 { members: 2 },
            None,
            None,
        )
        .unwrap();
        assert_eq!(packed, vec![(1, 202), (3, 241), (4, 242), (5, 243)]);
    }

    #[test]
    fn actual_multi_chunk_split_emits_id7_never_id5_and_rejects_single_chunk() {
        let policy = JointV3ConfiguredPolicy {
            included: true,
            sync_health: JointV3SyncHealth::Healthy,
            crypt_configured: true,
            compress_configured: true,
            pack_configured: true, // even if pack_configured is true!
            preview_configured: true,
        };
        assert!(compose_v3_property_vector(
            &policy,
            JointV3LayoutMode::SplitMarker4 {
                data_parts: 1,
                wire_bytes: 4096
            },
            Some(true),
            Some(true),
        )
        .is_err());

        let nonsplit = compose_v3_property_vector(
            &policy,
            JointV3LayoutMode::NonSplitMarker4 { wire_bytes: 4096 },
            Some(true),
            Some(true),
        )
        .unwrap();
        assert_eq!(nonsplit, vec![(1, 202), (3, 241), (4, 242), (6, 244)]);

        let split = compose_v3_property_vector(
            &policy,
            JointV3LayoutMode::SplitMarker4 {
                data_parts: 3,
                wire_bytes: 9_000_000,
            },
            Some(true),
            Some(true),
        )
        .unwrap();
        assert_eq!(
            split,
            vec![(1, 202), (3, 241), (4, 242), (6, 244), (7, 245)]
        );
        assert!(!split.contains(&ID5_PACK_RESOURCE));
    }
}

// Pure injected outcome check: no real CF handle, filesystem or provider.
#[cfg(test)]
mod joint_v3_connection_lifetime_tests {
    use super::*;
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

    struct DropWitness(Arc<AtomicUsize>);
    impl Drop for DropWitness {
        fn drop(&mut self) { self.0.fetch_add(1, Ordering::SeqCst); }
    }
    fn fake_holder(drops: &Arc<AtomicUsize>) -> Box<JointV3CallbackHolder> {
        let witness = DropWitness(drops.clone());
        Box::new(JointV3CallbackHolder { reader: Box::new(move |_, _, _| {
            let _ = &witness;
            Ok(Vec::new())
        }) })
    }
    fn fake_connection(drops: &Arc<AtomicUsize>) -> JointV3CfConnection {
        JointV3CfConnection::from_native_result(
            std::ptr::NonNull::<u8>::dangling().as_ptr().cast(), 0,
            fake_holder(drops), None,
        ).unwrap().0
    }

    #[test]
    fn joint_v3_disconnect_failure_retains_callback_and_denies_retry() {
        let connect_failed = Arc::new(AtomicUsize::new(0));
        let (mut retained, status) = JointV3CfConnection::from_native_result(
            std::ptr::NonNull::<u8>::dangling().as_ptr().cast(), 0x80004005u32 as i32,
            fake_holder(&connect_failed), None,
        ).unwrap();
        assert_eq!(status, Some(0x80004005u32 as i32));
        assert!(retained.close_held && retained.holder.is_some());
        let failed_root = "synthetic_v3_connect_lifetime_hold";
        retained.active_guard = Some(JointV3RootOwner::claim_in_process_root(failed_root).unwrap());
        assert!(retained.disconnect_with(|_, _| panic!("no failed-connect replay")).is_err());
        drop(retained);
        assert_eq!(connect_failed.load(Ordering::SeqCst), 0);
        assert!(JointV3RootOwner::claim_in_process_root(failed_root).is_err());
        let declined = Arc::new(AtomicUsize::new(0));
        assert!(JointV3CfConnection::from_native_result(std::ptr::null_mut(),
            0x80004005u32 as i32, fake_holder(&declined), None).is_err());
        assert_eq!(declined.load(Ordering::SeqCst), 1);

        let failed = Arc::new(AtomicUsize::new(0));
        let calls = AtomicUsize::new(0);
        let mut conn = fake_connection(&failed);
        let close_failed_root = "synthetic_v3_disconnect_lifetime_hold";
        conn.active_guard = Some(JointV3RootOwner::claim_in_process_root(close_failed_root).unwrap());
        assert!(conn.disconnect_with(|_, terminal| {
            assert_eq!(terminal, 1);
            calls.fetch_add(1, Ordering::SeqCst);
            0x80004005u32 as i32
        }).is_err());
        assert!(conn.close_held && !conn.ptr.is_null());
        assert!(conn.holder.is_some());
        assert!(conn.disconnect_with(|_, _| panic!("no close replay")).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(conn); // held path never calls real native CF, retains callback
        assert_eq!(failed.load(Ordering::SeqCst), 0);
        assert!(JointV3RootOwner::claim_in_process_root(close_failed_root).is_err());

        let confirmed = Arc::new(AtomicUsize::new(0));
        let mut conn = fake_connection(&confirmed);
        let confirmed_root = "synthetic_v3_disconnect_confirmed";
        conn.active_guard = Some(JointV3RootOwner::claim_in_process_root(confirmed_root).unwrap());
        conn.disconnect_with(|_, terminal| { assert_eq!(terminal, 1); 0 }).unwrap();
        assert!(conn.ptr.is_null());
        // A live owner takes its claim back before dropping the connection.
        let guard = conn.active_guard.take().unwrap();
        drop(conn);
        assert_eq!(confirmed.load(Ordering::SeqCst), 1);
        assert!(JointV3RootOwner::claim_in_process_root(confirmed_root).is_err());
        drop(guard);
        assert!(JointV3RootOwner::claim_in_process_root(confirmed_root).is_ok());
    }
}

#[allow(dead_code)]
#[path = "explorer_joint_v3_projection_intent.rs"]
mod projection_intent;

#[path = "explorer_joint_v3_projection_parent.rs"]
mod projection_parent;
