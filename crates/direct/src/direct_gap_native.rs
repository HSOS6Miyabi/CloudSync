//! Windows exact-handle non-atomic gap primitive, dormant. No production
//! constructor, route, or profile path accepted. Actual fixture ignored until
//! separately physically qualified. Reuses rename_locked (ReplaceIfExists=0)
//! with exact absolute names under retained full-ID ancestor chain.
//! NOT atomic CAS or power-loss namespace durability.
#![cfg(windows)]
use crate::direct_gap_publish::{
    GapBackend, GapIntent, Location, Object, ObjectId, Slot, Snapshot,
};
use cloudsync_store::direct_reverse_plan::{ContentVersion, LocalIdentity};
use cloudsync_base::managed_local_security as sec;
use anyhow::{ensure, Context, Result};
use std::os::windows::{
    ffi::{OsStrExt, OsStringExt},
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawHandle,
};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{Seek, SeekFrom},
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::{
    FileIdInfo, GetFileAttributesW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

const UNORDINARY: u32 = 0x400 | 0x1000 | 0x40000 | 0x400000; // reparse/offline/recall open/recall data
fn full_id(f: &File) -> Result<ObjectId> {
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe {
            GetFileInformationByHandleEx(
                f.as_raw_handle() as _,
                FileIdInfo,
                (&mut info as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        } != 0
            && info.VolumeSerialNumber != 0
            && info.FileId.Identifier != [0; 16],
        "full native ID unavailable"
    );
    Ok(ObjectId {
        volume: info.VolumeSerialNumber,
        file: info.FileId.Identifier,
    })
}
fn final_path(f: &File) -> Result<PathBuf> {
    let mut buf = vec![0u16; 32768];
    let n = unsafe {
        GetFinalPathNameByHandleW(
            f.as_raw_handle() as _,
            buf.as_mut_ptr(),
            buf.len() as u32,
            0,
        )
    } as usize;
    ensure!(n > 0 && n < buf.len(), "native held path unavailable");
    Ok(PathBuf::from(OsString::from_wide(&buf[..n])))
}
fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}
fn name_hash(s: &OsStr) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"Direct gap exact name v1\0");
    for u in s.encode_wide() {
        h.update(&u.to_le_bytes());
    }
    *h.finalize().as_bytes()
}
fn absent_or_unknown(p: &Path) -> Slot {
    // Keep the allocation alive until GetLastError is captured. HeapFree
    // between calls could otherwise change the missing-file evidence.
    let path = wide(p);
    let v = unsafe { GetFileAttributesW(path.as_ptr()) };
    if v != u32::MAX {
        return Slot::OccupiedUnknown;
    }
    // No path existence inference on access/sharing/network errors.
    match std::io::Error::last_os_error().raw_os_error() {
        Some(2) => Slot::Absent,
        _ => Slot::Unknown,
    }
}
// Metadata-only secondary name-to-ID cross-check: no content read and no
// authority from reopened handle. Access mask zero + share all is deliberate
// for compatibility with already-held exclusive source. If unsupported, HOLD.
fn named_id(p: &Path, dir: bool) -> Result<ObjectId> {
    let f = fs::OpenOptions::new()
        .read(true)
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT | if dir { FILE_FLAG_BACKUP_SEMANTICS } else { 0 },
        )
        .open(p)?;
    let m = f.metadata()?;
    ensure!(
        (if dir { m.is_dir() } else { m.is_file() }) && m.file_attributes() & UNORDINARY == 0,
        "native gap named metadata unavailable"
    );
    full_id(&f)
}
fn checked_leaf(p: &Path) -> Result<PathBuf> {
    let lexical = p.parent().context("native gap leaf parent")?;
    ensure!(p.is_absolute(), "native gap absolute exact path");
    // Never resolve a lexical reparse/alias first. All fixture paths are already
    // canonical absolute from the independent root. This is a precheck; retained
    // parent/name ID verification follows before and after native moves.
    for ancestor in lexical.ancestors() {
        let m = fs::symlink_metadata(ancestor)?;
        ensure!(
            m.is_dir() && m.file_attributes() & UNORDINARY == 0,
            "native gap lexical ancestor unsafe"
        );
    }
    let parent = lexical.canonicalize()?;
    ensure!(
        parent == lexical,
        "native gap canonical alias/referral refused"
    );
    let name = p.file_name().context("native gap leaf name")?;
    // This first proof deliberately rejects complex leaf encodings/ADS/aliases;
    // no guessed canonicalization of an absent destination leaf.
    let n = name.to_str().context("native gap leaf Unicode")?;
    ensure!(
        !n.is_empty()
            && n.len() <= 128
            && n.bytes()
                .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b'.'))
            && n != "."
            && n != ".."
            && !n.ends_with('.'),
        "native gap leaf unsupported"
    );
    Ok(parent.join(name))
}
fn hold_directory(path: &Path) -> std::io::Result<File> {
    // Attribute-only opens do not enforce delete sharing on Windows.
    fs::OpenOptions::new()
        .read(true)
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[test]
fn held_directory_blocks_rename_until_drop() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let original = temp.path().join("original");
    let moved = temp.path().join("moved");
    fs::create_dir(&original)?;
    let held = hold_directory(&original)?;
    fs::write(original.join("stage"), b"test")?;
    fs::rename(original.join("stage"), original.join("published"))?;
    fs::rename(&original, &moved).expect_err("held directory was renamed");
    drop(held);
    fs::rename(&original, &moved)?;
    Ok(())
}

struct Parent {
    file: File,
    id: ObjectId,
}
struct Anchors {
    all: BTreeMap<PathBuf, Parent>,
}
impl Anchors {
    fn open(leaves: &[&Path]) -> Result<Self> {
        let mut paths = Vec::new();
        for leaf in leaves {
            let p = leaf.parent().context("native gap parent")?;
            let mut chain = p.ancestors().collect::<Vec<_>>();
            chain.reverse();
            ensure!(chain.len() <= 128, "native gap ancestry bound");
            for d in chain {
                if !paths.contains(&d.to_owned()) {
                    paths.push(d.to_owned());
                }
            }
        }
        let mut all = BTreeMap::new();
        let mut volume = None;
        for p in paths {
            let file = hold_directory(&p)?;
            let m = file.metadata()?;
            ensure!(
                m.is_dir() && m.file_attributes() & UNORDINARY == 0 && final_path(&file)? == p,
                "unsafe held parent"
            );
            let id = full_id(&file)?;
            ensure!(
                volume.is_none_or(|v| v == id.volume),
                "native gap cross-volume ancestry"
            );
            volume = Some(id.volume);
            ensure!(
                all.insert(p, Parent { file, id }).is_none(),
                "duplicate anchor"
            );
        }
        let this = Self { all };
        this.verify()?;
        Ok(this)
    }
    fn verify(&self) -> Result<()> {
        for (p, a) in &self.all {
            let m = a.file.metadata()?;
            ensure!(
                m.is_dir()
                    && m.file_attributes() & UNORDINARY == 0
                    && full_id(&a.file)? == a.id
                    && final_path(&a.file)? == *p
                    && named_id(p, true)? == a.id,
                "native gap parent changed"
            );
        }
        Ok(())
    }
    fn location(&self, leaf: &Path) -> Result<Location> {
        self.verify()?;
        let p = leaf.parent().context("native gap parent")?;
        let mut chain = p.ancestors().collect::<Vec<_>>();
        chain.reverse();
        let mut h = blake3::Hasher::new();
        h.update(b"Direct gap full chain v1\0");
        for d in chain {
            let id = self.all.get(d).context("unheld native gap ancestor")?.id;
            h.update(&id.volume.to_le_bytes());
            h.update(&id.file);
        }
        Ok(Location {
            parent_chain: *h.finalize().as_bytes(),
            name_id: name_hash(leaf.file_name().context("native gap name")?),
        })
    }
    fn parent_volume(&self, p: &Path) -> Result<u64> {
        Ok(self
            .all
            .get(p.parent().context("parent")?)
            .context("unheld parent")?
            .id
            .volume)
    }
}
fn fingerprint(f: &File, max: u64) -> Result<Object> {
    let _ = sec::locked_id(f)?;
    sec::private_file_locked(f)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.file_attributes() & UNORDINARY == 0 && m.len() <= max,
        "unsafe native gap file"
    );
    let before = full_id(f)?;
    let mut reader = f;
    reader.seek(SeekFrom::Start(0))?;
    let body = cloudsync_base::ordinary_file::copy_checked(&mut reader, &mut std::io::sink(), max)?;
    ensure!(
        body.size == m.len() && full_id(f)? == before,
        "native gap file identity changed"
    );
    let digest = blake3::Hash::from_hex(body.digest.as_bytes()).context("native gap digest")?;
    Ok(Object {
        id: before,
        content: ContentVersion {
            bytes: body.size,
            digest: *digest.as_bytes(),
        },
    })
}
// All file handles are opened by existing open_move_locked/create helper,
// share_mode(0), DELETE retained. Future producer must transfer the SAME
// verified stage handle, not reopen an untrusted path. No public constructor.
struct HeldNative {
    old: File,
    stage: File,
    target: PathBuf,
    temp: PathBuf,
    recovery: PathBuf,
    parents: Anchors,
    old_object: Object,
    new_object: Object,
    old_acl: String,
    stage_acl: String,
}
impl HeldNative {
    fn bind(
        target: &Path,
        temp: &Path,
        recovery: &Path,
        old: File,
        stage: File,
        max_old: u64,
        max_new: u64,
    ) -> Result<Self> {
        let target = checked_leaf(target)?;
        let temp = checked_leaf(temp)?;
        let recovery = checked_leaf(recovery)?;
        ensure!(
            target != temp
                && target != recovery
                && temp != recovery
                && target.parent() == temp.parent()
                && target.parent() != recovery.parent(),
            "native gap path shape"
        );
        let parents = Anchors::open(&[&target, &temp, &recovery])?;
        ensure!(
            checked_leaf(&target)? == target
                && checked_leaf(&temp)? == temp
                && checked_leaf(&recovery)? == recovery,
            "native gap canonical parent changed"
        );
        // Only protected current-user recovery directory (caller additionally
        // verifies product ownership/exclusion before this private native binding).
        sec::local_ntfs(target.parent().context("target parent")?)?;
        sec::private_dir(recovery.parent().context("recovery parent")?)?;
        let old_object = fingerprint(&old, max_old)?;
        let new_object = fingerprint(&stage, max_new)?;
        ensure!(
            old_object.id != new_object.id
                && old_object.id.volume == new_object.id.volume
                && parents.parent_volume(&target)? == old_object.id.volume
                && parents.parent_volume(&recovery)? == old_object.id.volume
                && parents.parent_volume(&temp)? == old_object.id.volume,
            "native gap volume/ID mismatch"
        );
        ensure!(
            final_path(&old)? == target
                && final_path(&stage)? == temp
                && absent_or_unknown(&recovery) == Slot::Absent,
            "native gap initial exact locations"
        );
        let old_acl = sec::acl_fingerprint_handle(&old)?;
        let stage_acl = sec::acl_fingerprint_handle(&stage)?;
        ensure!(
            old_acl == stage_acl,
            "native gap staged owner/group/ACL differs"
        );
        Ok(Self {
            old,
            stage,
            target,
            temp,
            recovery,
            parents,
            old_object,
            new_object,
            old_acl,
            stage_acl,
        })
    }
    fn slot(&self, p: &Path, old_at: &Path, new_at: &Path) -> Slot {
        if p == old_at {
            return match named_id(p, false) {
                Ok(id) if id == self.old_object.id => Slot::Present(self.old_object),
                Ok(_) => Slot::OccupiedUnknown,
                Err(_) => Slot::Unknown,
            };
        }
        if p == new_at {
            return match named_id(p, false) {
                Ok(id) if id == self.new_object.id => Slot::Present(self.new_object),
                Ok(_) => Slot::OccupiedUnknown,
                Err(_) => Slot::Unknown,
            };
        }
        absent_or_unknown(p)
    }
    fn snapshot(&self, i: GapIntent) -> Result<Snapshot> {
        self.parents.verify()?;
        sec::private_dir(self.recovery.parent().context("recovery parent")?)?;
        let t = self.parents.location(&self.target)?;
        let s = self.parents.location(&self.temp)?;
        let r = self.parents.location(&self.recovery)?;
        ensure!(
            i.target == t
                && i.stage == s
                && i.recovery == r
                && i.original == self.old_object
                && i.staged == self.new_object,
            "native gap intent mismatch"
        );
        ensure!(
            fingerprint(&self.old, self.old_object.content.bytes)? == self.old_object
                && fingerprint(&self.stage, self.new_object.content.bytes)? == self.new_object,
            "held gap content/ID changed"
        );
        ensure!(
            sec::acl_fingerprint_handle(&self.old)? == self.old_acl
                && sec::acl_fingerprint_handle(&self.stage)? == self.stage_acl,
            "held gap ACL changed"
        );
        let old_at = final_path(&self.old)?;
        let new_at = final_path(&self.stage)?;
        ensure!(
            (old_at == self.target || old_at == self.recovery)
                && (new_at == self.temp || new_at == self.target)
                && old_at != new_at,
            "held native gap location unknown"
        );
        Ok(Snapshot {
            scope: i.scope,
            target: self.slot(&self.target, &old_at, &new_at),
            stage: self.slot(&self.temp, &old_at, &new_at),
            recovery: self.slot(&self.recovery, &old_at, &new_at),
            target_parent: t.parent_chain,
            stage_parent: s.parent_chain,
            recovery_parent: r.parent_chain,
        })
    }
}
struct NativeGap<F: Fn() -> Result<bool>> {
    held: Option<HeldNative>,
    current: F,
    #[cfg(test)]
    recreate_before_publish: bool,
    #[cfg(test)]
    competitor: Option<Object>,
    #[cfg(test)]
    competitor_marker: Option<PathBuf>,
}
struct NewLease {
    identity: LocalIdentity,
}
impl<F: Fn() -> Result<bool>> GapBackend for NativeGap<F> {
    type Held = HeldNative;
    type Published = NewLease;
    fn hold_live(&mut self, i: GapIntent) -> Result<Option<HeldNative>> {
        if !(self.current)()? {
            return Ok(None);
        }
        let Some(h) = self.held.take() else {
            return Ok(None);
        };
        let s = h.snapshot(i)?;
        ensure!(
            s.target == Slot::Present(i.original)
                && s.stage == Slot::Present(i.staged)
                && s.recovery == Slot::Absent,
            "native gap not prepared"
        );
        Ok(Some(h))
    }
    fn observe_held(&mut self, h: &HeldNative, i: GapIntent) -> Result<Snapshot> {
        h.snapshot(i)
    }
    fn authority_current(&mut self, h: &HeldNative, i: GapIntent) -> Result<bool> {
        h.snapshot(i)?;
        (self.current)()
    }
    fn archive_no_replace(&mut self, h: &mut HeldNative, i: GapIntent) -> Result<()> {
        let s = h.snapshot(i)?;
        ensure!(
            (self.current)()?
                && s.target == Slot::Present(i.original)
                && s.stage == Slot::Present(i.staged)
                && s.recovery == Slot::Absent,
            "native gap archive not authorized"
        );
        // Critical: same original handle, no replacement flag, exact protected
        // parent chain remains held; target absent checks are not rename authority.
        sec::rename_locked(&h.old, &h.recovery)?;
        let s = h.snapshot(i)?;
        ensure!(
            s.recovery == Slot::Present(i.original)
                && s.stage == Slot::Present(i.staged)
                && s.target == Slot::Absent,
            "native gap archive postcondition"
        );
        Ok(())
    }
    fn publish_no_replace(&mut self, h: &mut HeldNative, i: GapIntent) -> Result<NewLease> {
        let s = h.snapshot(i)?;
        ensure!(
            (self.current)()?
                && s.recovery == Slot::Present(i.original)
                && s.stage == Slot::Present(i.staged)
                && s.target == Slot::Absent,
            "native gap publish not authorized"
        );
        #[cfg(test)]
        if self.recreate_before_publish {
            use std::io::Write;
            // Same-owned synthetic competitor ONLY; caller fixture knows this is
            // freshly absent after archival. create_new cannot overwrite anything.
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&h.target)?;
            f.write_all(b"third party synthetic")?;
            f.sync_all()?;
            drop(f);
            // Own synthetic competitor witness, no foreign content inspection in
            // production. Close before attempting native no-replace.
            let f = sec::open_move_locked(&h.target, false)?;
            let competitor = fingerprint(&f, 128)?;
            // Durable metadata-only identity of the EXACT synthetic contender before
            // attempting publication; process restart can classify by name/full file ID
            // and size without reading its bytes. Never used as delete/write authority.
            let marker = self
                .competitor_marker
                .as_ref()
                .context("fixture contender marker")?;
            let metadata = contender_metadata(i, competitor);
            let mut log = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(marker)?;
            log.write_all(metadata.as_bytes())?;
            log.sync_all()?;
            self.competitor = Some(competitor);
        }
        // No second absence check necessary for safety: native no-replace rename
        // itself refuses any new occupant, including one created after our check.
        sec::rename_locked(&h.stage, &h.target)?;
        let s = h.snapshot(i)?;
        ensure!(
            s.target == Slot::Present(i.staged)
                && s.recovery == Slot::Present(i.original)
                && s.stage == Slot::Absent,
            "native gap publish postcondition"
        );
        Ok(NewLease {
            identity: LocalIdentity {
                volume: i.staged.id.volume,
                file_id: i.staged.id.file,
                parent_chain: i.target.parent_chain,
            },
        })
    }
    fn post_publish(
        &mut self,
        h: &HeldNative,
        p: &NewLease,
        i: GapIntent,
    ) -> Result<LocalIdentity> {
        let s = h.snapshot(i)?;
        ensure!(
            (self.current)()?
                && s.target == Slot::Present(i.staged)
                && s.recovery == Slot::Present(i.original)
                && s.stage == Slot::Absent,
            "native gap final witness changed"
        );
        Ok(p.identity)
    }
}

#[cfg(test)]
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
#[cfg(test)]
fn contender_metadata(i: GapIntent, o: Object) -> String {
    format!(
        "schema=1\noperation={}\nvolume={:016x}\nfile={}\nparent={}\nname={}\nsize={}\n",
        hex(&i.operation),
        o.id.volume,
        hex(&o.id.file),
        hex(&i.target.parent_chain),
        hex(&i.target.name_id),
        o.content.bytes
    )
}
#[cfg(test)]
fn verify_contender_metadata(
    i: GapIntent,
    root: &Path,
    marker: &Path,
    target: &Path,
    expected: Object,
) -> Result<()> {
    // Marker is only the exact already-created synthetic receipt, not the target.
    ensure!(
        marker.starts_with(root) && target.starts_with(root),
        "fixture marker/target scope"
    );
    let m = fs::symlink_metadata(marker)?;
    ensure!(
        m.is_file() && m.file_attributes() & UNORDINARY == 0 && m.len() <= 1024,
        "fixture contender marker invalid"
    );
    let b = fs::read(marker)?;
    ensure!(
        b == contender_metadata(i, expected).as_bytes(),
        "fixture contender identity receipt differs"
    );
    let f = fs::OpenOptions::new()
        .read(true)
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(target)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.file_attributes() & UNORDINARY == 0
            && full_id(&f)? == expected.id
            && m.len() == expected.content.bytes
            && final_path(&f)? == checked_leaf(target)?,
        "fixture contender name/full ID/size changed"
    );
    Ok(())
}
#[cfg(test)]
fn decode_hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    ensure!(
        s.len() == N * 2 && s.bytes().all(|v| v.is_ascii_hexdigit()),
        "fixture identity hex"
    );
    let mut out = [0u8; N];
    for (i, v) in out.iter_mut().enumerate() {
        *v = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}
#[cfg(test)]
fn verify_reopened_contender(root: &Path, pin: &str) -> Result<()> {
    // Separate read-only reopen: no old/stage or target bytes are read. Only
    // exact owned receipt metadata, bound parent/leaf and full target ID/size.
    // Same-size content edits are intentionally not detectable here. This is
    // identity/size classification only, never content proof or write authority.
    let marker = root
        .join("phase-receipts")
        .join("competing-target")
        .join("competitor-identity.txt");
    let target = root.join("competing-target").join("target.bin");
    let marker = checked_leaf(&marker)?;
    let target = checked_leaf(&target)?;
    ensure!(
        marker.starts_with(root) && target.starts_with(root),
        "reopened fixture scope"
    );
    let anchors = Anchors::open(&[&marker, &target])?;
    let m = fs::symlink_metadata(&marker)?;
    ensure!(
        m.is_file() && m.file_attributes() & UNORDINARY == 0 && m.len() <= 1024,
        "reopened marker invalid"
    );
    // Marker is read-only; no DELETE right requested. Hold its own exact
    // ordinary/private identity through checksum verification.
    let marker_file = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&marker)?;
    let meta = marker_file.metadata()?;
    ensure!(
        meta.is_file() && meta.file_attributes() & UNORDINARY == 0 && meta.len() <= 1024,
        "reopened marker held type/size"
    );
    sec::private_file_locked(&marker_file)?;
    let marker_id = full_id(&marker_file)?;
    let mut reader = &marker_file;
    use std::io::Read;
    let mut b = Vec::new();
    reader.take(1025).read_to_end(&mut b)?;
    ensure!(
        b.len() <= 1024
            && full_id(&marker_file)? == marker_id
            && final_path(&marker_file)? == marker
            && blake3::hash(&b).to_hex().as_str() == pin,
        "reopened exact marker pin"
    );
    let text = std::str::from_utf8(&b)?;
    let lines = text.lines().collect::<Vec<_>>();
    ensure!(
        lines.len() == 7 && lines[0] == "schema=1",
        "reopened marker schema"
    );
    let op = lines[1].strip_prefix("operation=").context("operation")?;
    ensure!(
        decode_hex::<32>(op)? == *blake3::hash(b"op:competing-target").as_bytes(),
        "reopened operation"
    );
    let volume = u64::from_str_radix(lines[2].strip_prefix("volume=").context("volume")?, 16)?;
    let id = ObjectId {
        volume,
        file: decode_hex::<16>(lines[3].strip_prefix("file=").context("file")?)?,
    };
    let loc = anchors.location(&target)?;
    ensure!(
        decode_hex::<32>(lines[4].strip_prefix("parent=").context("parent")?)? == loc.parent_chain
            && decode_hex::<32>(lines[5].strip_prefix("name=").context("name")?)? == loc.name_id,
        "reopened target location mismatch"
    );
    let size: u64 = lines[6].strip_prefix("size=").context("size")?.parse()?;
    let f = fs::OpenOptions::new()
        .read(true)
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&target)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.file_attributes() & UNORDINARY == 0
            && full_id(&f)? == id
            && m.len() == size
            && final_path(&f)? == target,
        "reopened contender ID/size changed"
    );
    anchors.verify()?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct_gap_publish::{self as gap, GapJournal, GapPolicy, GapResult, Phase};
    use cloudsync_store::direct_reverse_plan::{
        CommonBaseline, ItemScope, LocalVersion, RemoteVersion, RemoteVersionProof,
    };
    use crate::direct_reverse_pull::Intent as PullIntent;
    use std::io::Write;
    fn id_text(id: ObjectId) -> String {
        format!(
            "{:016x}:{}",
            id.volume,
            id.file
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }
    fn make(p: &Path, bytes: &[u8]) -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
    fn test_scope(expect_empty: bool) -> Result<(PathBuf, File, ObjectId)> {
        ensure!(
            std::env::var("CLOUDSYNC_USN_ACCESS").as_deref() == Ok("off"),
            "own fixture marker"
        );
        let root = PathBuf::from(
            std::env::var_os("CLOUDSYNC_GAP_NATIVE_FIXTURE_ROOT")
                .context("exact independently qualified fixture root")?,
        );
        // One prequalified fresh root only. Before any canonicalization, reject
        // alias/reparse on every lexical ancestor. Alternate fixture needs separate
        // source rebind and owner grant; no generic path configuration.
        let exact = PathBuf::from(
            option_env!("CLOUDSYNC_GAP_NATIVE_PIN_PATH")
                .context("missing compile-time fixture path")?,
        );
        let expected_id = option_env!("CLOUDSYNC_GAP_NATIVE_PIN_ID")
            .context("missing compile-time fixture identity")?;
        ensure!(
            matches!(exact.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
                && exact.is_absolute(),
            "fixture must be a local drive path"
        );
        let canonical = PathBuf::from(format!(
            r"\\?\{}",
            exact.to_str().context("invalid fixture path")?
        ));
        ensure!(
            root == exact,
            "native fixture not the independently qualified path"
        );
        for ancestor in root.ancestors() {
            let m = fs::symlink_metadata(ancestor)?;
            ensure!(
                m.is_dir() && m.file_attributes() & UNORDINARY == 0,
                "native fixture lexical ancestor unsafe"
            );
        }
        ensure!(
            root.canonicalize()? == canonical,
            "native fixture canonical alias/referral refused"
        );
        ensure!(
            root.is_absolute()
                && root
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|n| n.starts_with("cs-gap-native-") && n.len() >= 25),
            "native fixture root shape"
        );
        let root = root.canonicalize()?;
        sec::private_dir(&root)?;
        sec::local_ntfs(&root)?;
        let f = hold_directory(&root)?;
        let id = full_id(&f)?;
        ensure!(
            std::env::var("CLOUDSYNC_GAP_NATIVE_FIXTURE_ROOT_ID")? == expected_id
                && id_text(id) == expected_id
                && final_path(&f)? == root
                && named_id(&root, true)? == id
                && (!expect_empty || fs::read_dir(&root)?.next().is_none()),
            "native fixture root qualification"
        );
        Ok((root, f, id))
    }
    struct Journal {
        state: Option<(GapIntent, Phase)>,
        fail: Option<Phase>,
        exit_before: Option<Phase>,
        logs: PathBuf,
    }
    impl Journal {
        fn persist(&self, i: GapIntent, p: Phase) -> Result<()> {
            // Own per-phase synthetic create-new marker, flushed before transition.
            // This is NOT the production R3 SQLite row or a power-loss guarantee.
            make(
                &self.logs.join(format!("{p:?}.bin")),
                format!("{p:?} {:?}", i.operation).as_bytes(),
            )
        }
    }
    impl GapJournal for Journal {
        fn create_prepared(&mut self, i: GapIntent) -> Result<()> {
            ensure!(
                self.state.is_none() && self.fail != Some(Phase::Prepared),
                "fixture phase stop"
            );
            self.persist(i, Phase::Prepared)?;
            self.state = Some((i, Phase::Prepared));
            Ok(())
        }
        fn cas(&mut self, i: GapIntent, a: Phase, b: Phase) -> Result<()> {
            ensure!(
                self.state == Some((i, a)) && self.fail != Some(b),
                "fixture phase stop"
            );
            if self.exit_before == Some(b) {
                // No stack unwinding. run_live still owns both exclusive handles.
                std::process::exit(83);
            }
            self.persist(i, b)?;
            self.state = Some((i, b));
            Ok(())
        }
    }
    fn prepare(root: &Path, name: &str) -> Result<(HeldNative, GapIntent)> {
        let case = root.join(name);
        sec::create_private(&case)?;
        let recovery_dir = case.join("recovery");
        sec::create_private(&recovery_dir)?;
        let target = case.join("target.bin");
        let stage = case.join("stage.bin");
        let recovery = recovery_dir.join("old.bin");
        make(&target, b"original synthetic contents")?;
        make(&stage, b"remote synthetic contents")?;
        bind_case(name, target, stage, recovery, None)
    }
    fn bind_case(
        name: &str,
        target: PathBuf,
        stage: PathBuf,
        recovery: PathBuf,
        pins: Option<(String, String)>,
    ) -> Result<(HeldNative, GapIntent)> {
        let old = sec::open_move_locked(&target, false)?;
        let new = sec::open_move_locked(&stage, false)?;
        if let Some((a, b)) = pins {
            ensure!(
                id_text(full_id(&old)?) == a && id_text(full_id(&new)?) == b,
                "child refused replaced fixture"
            );
        }
        let h = HeldNative::bind(&target, &stage, &recovery, old, new, 128, 128)?;
        let target = h.parents.location(&h.target)?;
        let st = h.parents.location(&h.temp)?;
        let rec = h.parents.location(&h.recovery)?;
        let scope = ItemScope {
            owner: [1; 32],
            epoch: 1,
            item: *blake3::hash(name.as_bytes()).as_bytes(),
        };
        let old_id = LocalIdentity {
            volume: h.old_object.id.volume,
            file_id: h.old_object.id.file,
            parent_chain: target.parent_chain,
        };
        let new_id = LocalIdentity {
            volume: h.new_object.id.volume,
            file_id: h.new_object.id.file,
            parent_chain: st.parent_chain,
        };
        let local = LocalVersion {
            scope,
            identity: old_id,
            content: h.old_object.content,
        };
        let remote = RemoteVersion {
            scope,
            proof: RemoteVersionProof::StrongConditional { token: [2; 32] },
            content: h.new_object.content,
        };
        let pull = PullIntent {
            baseline: CommonBaseline {
                scope,
                local: old_id,
                remote: RemoteVersionProof::StrongConditional { token: [3; 32] },
                content: local.content,
            },
            local,
            remote,
            stage: new_id,
        };
        let i = GapIntent {
            operation: *blake3::hash(format!("op:{name}").as_bytes()).as_bytes(),
            scope,
            remote,
            pull,
            original: h.old_object,
            staged: h.new_object,
            target,
            stage: st,
            recovery: rec,
        };
        Ok((h, i))
    }
    fn check_owned(p: &Path, o: Object) -> Result<()> {
        let f = sec::open_move_locked(p, false)?;
        ensure!(fingerprint(&f, 128)? == o, "fixture owned file differs");
        Ok(())
    }
    #[test]
    #[ignore = "requires physically qualified independent empty NTFS fixture; no product paths"]
    fn direct_gap_native_exact_no_clobber_and_simulated_stop() -> Result<()> {
        let (root, root_lease, root_id) = test_scope(true)?;
        let logs = root.join("phase-receipts");
        sec::create_private(&logs)?;
        // Fixture-only durable create-new phase markers plus stop/handle close.
        // NOT actual abrupt process/power-loss acceptance or production SQLite.
        for (name, fail, race) in [
            ("normal", None, false),
            ("competing-target", None, true),
            ("before-archive", Some(Phase::ArchiveMayHaveMoved), false),
            ("after-archive", Some(Phase::Archived), false),
            ("before-publish", Some(Phase::PublishMayHaveMoved), false),
            ("after-publish", Some(Phase::Published), false),
        ] {
            ensure!(
                full_id(&root_lease)? == root_id
                    && final_path(&root_lease)? == root
                    && named_id(&root, true)? == root_id,
                "native fixture root changed"
            );
            let phase_dir = logs.join(name);
            sec::create_private(&phase_dir)?;
            let (h, i) = prepare(&root, name)?;
            let contender_path = phase_dir.join("competitor-identity.txt");
            let mut b = NativeGap {
                held: Some(h),
                current: || Ok(true),
                recreate_before_publish: race,
                competitor: None,
                competitor_marker: Some(contender_path.clone()),
            };
            let mut j = Journal {
                state: None,
                fail,
                exit_before: None,
                logs: phase_dir,
            };
            let result = gap::run_live(GapPolicy::ExplicitAcceptNonAtomicGap, i, &mut b, &mut j);
            let case = root.join(name);
            let target = case.join("target.bin");
            let stage = case.join("stage.bin");
            let recovery = case.join("recovery").join("old.bin");
            if name == "normal" {
                ensure!(
                    matches!(&result, Ok(GapResult::Published { .. }))
                        && j.state == Some((i, Phase::Published)),
                    "fixture native success"
                );
                drop(result);
                drop(b);
                check_owned(&target, i.staged)?;
                check_owned(&recovery, i.original)?;
                ensure!(absent_or_unknown(&stage) == Slot::Absent, "stage remains");
            } else {
                ensure!(result.is_err(), "fixture stop not reached");
                let competitor = b.competitor;
                drop(result);
                drop(b);
                let expected_phase = match name {
                    "competing-target" | "after-publish" => Phase::PublishMayHaveMoved,
                    "before-archive" => Phase::Prepared,
                    "after-archive" => Phase::ArchiveMayHaveMoved,
                    "before-publish" => Phase::Archived,
                    _ => unreachable!(),
                };
                ensure!(
                    j.state == Some((i, expected_phase))
                        && fs::read(j.logs.join(format!("{expected_phase:?}.bin")))?
                            == format!("{expected_phase:?} {:?}", i.operation).as_bytes(),
                    "fixture durable phase evidence"
                );
                match name {
                    "competing-target" => {
                        let own = competitor.context("fixture competitor witness")?;
                        verify_contender_metadata(i, &root, &contender_path, &target, own)?;
                        let pin = blake3::hash(contender_metadata(i, own).as_bytes())
                            .to_hex()
                            .to_string();
                        verify_reopened_contender(&root, &pin)?;
                        check_owned(&target, own)?;
                        ensure!(
                            fs::read(&target)? == b"third party synthetic",
                            "third party replaced"
                        );
                        check_owned(&stage, i.staged)?;
                        check_owned(&recovery, i.original)?;
                    }
                    "before-archive" => {
                        check_owned(&target, i.original)?;
                        check_owned(&stage, i.staged)?;
                        ensure!(
                            absent_or_unknown(&recovery) == Slot::Absent,
                            "recovery occupied"
                        );
                    }
                    "after-archive" | "before-publish" => {
                        ensure!(
                            absent_or_unknown(&target) == Slot::Absent,
                            "target should be gap"
                        );
                        check_owned(&stage, i.staged)?;
                        check_owned(&recovery, i.original)?;
                    }
                    "after-publish" => {
                        check_owned(&target, i.staged)?;
                        check_owned(&recovery, i.original)?;
                        ensure!(absent_or_unknown(&stage) == Slot::Absent, "stage remains");
                    }
                    _ => unreachable!(),
                }
            }
        }
        ensure!(
            full_id(&root_lease)? == root_id && final_path(&root_lease)? == root,
            "native fixture root changed"
        );
        // No deletion, cleanup, product launch, registry, or network.
        Ok(())
    }
    #[test]
    #[ignore = "read-only post-restart exact own fixture and marker pin only; no target content"]
    fn direct_gap_native_contender_metadata_only_reopen() -> Result<()> {
        let (root, root_lease, root_id) = test_scope(false)?;
        let pin = std::env::var("CLOUDSYNC_GAP_NATIVE_COMPETITOR_MARKER_BLAKE3")?;
        ensure!(
            pin.len() == 64 && pin.bytes().all(|v| v.is_ascii_hexdigit()),
            "exact synthetic marker pin"
        );
        verify_reopened_contender(&root, &pin)?;
        ensure!(
            full_id(&root_lease)? == root_id && final_path(&root_lease)? == root,
            "fixture root changed"
        );
        Ok(())
    }

    // Parent retains independent intent. Only child performs moves.
    // Synthetic receipts exercise process loss, not SQLite durability.
    #[test]
    #[ignore = "requires fresh independently pinned private NTFS fixture"]
    fn direct_gap_native_process_exit_reopen() -> Result<()> {
        const CHILD: &str = "CLOUDSYNC_GAP_CRASH_CHILD";
        const OLD: &str = "CLOUDSYNC_GAP_CRASH_OLD_ID";
        const NEW: &str = "CLOUDSYNC_GAP_CRASH_NEW_ID";
        const INTENT: &str = "CLOUDSYNC_GAP_CRASH_INTENT";
        let child = std::env::var_os(CHILD);
        let (root, lease, id) = test_scope(child.is_none())?;
        let cases = [
            (
                "archive-exit",
                Phase::Archived,
                Phase::ArchiveMayHaveMoved,
                gap::View::ArchivedGap,
            ),
            (
                "publish-exit",
                Phase::Published,
                Phase::PublishMayHaveMoved,
                gap::View::PublishedAndRetained,
            ),
        ];
        let pin = |i: GapIntent| {
            blake3::hash(format!("{i:?}").as_bytes())
                .to_hex()
                .to_string()
        };
        for (name, stop, phase, view) in cases {
            let case = root.join(name);
            let target = case.join("target.bin");
            let stage = case.join("stage.bin");
            let recovery = case.join("recovery").join("old.bin");
            let logs = case.join("receipts");
            if let Some(selected) = &child {
                if selected.as_os_str() != OsStr::new(name) {
                    continue;
                }
                let anchors = Anchors::open(&[
                    &checked_leaf(&target)?,
                    &checked_leaf(&stage)?,
                    &checked_leaf(&recovery)?,
                    &checked_leaf(&logs.join("Prepared.bin"))?,
                ])?;
                sec::private_dir(&logs)?;
                let (h, i) = bind_case(
                    name,
                    target,
                    stage,
                    recovery,
                    Some((std::env::var(OLD)?, std::env::var(NEW)?)),
                )?;
                ensure!(pin(i) == std::env::var(INTENT)?, "child intent changed");
                anchors.verify()?;
                let mut backend = NativeGap {
                    held: Some(h),
                    current: || Ok(true),
                    recreate_before_publish: false,
                    competitor: None,
                    competitor_marker: None,
                };
                let mut journal = Journal {
                    state: None,
                    fail: None,
                    exit_before: Some(stop),
                    logs,
                };
                gap::run_live(
                    GapPolicy::ExplicitAcceptNonAtomicGap,
                    i,
                    &mut backend,
                    &mut journal,
                )?;
                anyhow::bail!("child missed process exit");
            }
            let (held, i) = prepare(&root, name)?;
            sec::create_private(&logs)?;
            let log_anchor = Anchors::open(&[&logs.join("Prepared.bin")])?;
            let HeldNative {
                parents,
                old_acl,
                stage_acl,
                old,
                stage: new,
                ..
            } = held;
            drop((old, new));
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--ignored",
                    "--exact",
                    "direct_gap_native::tests::direct_gap_native_process_exit_reopen",
                ])
                .env(CHILD, name)
                .env(OLD, id_text(i.original.id))
                .env(NEW, id_text(i.staged.id))
                .env(INTENT, pin(i))
                .status()?;
            ensure!(
                status.code() == Some(83),
                "unexpected child status {status}"
            );
            parents.verify()?;
            log_anchor.verify()?;
            ensure!(
                full_id(&lease)? == id && final_path(&lease)? == root,
                "root changed"
            );
            let mut stopped = false;
            for p in [
                Phase::Prepared,
                Phase::ArchiveMayHaveMoved,
                Phase::Archived,
                Phase::PublishMayHaveMoved,
                Phase::Published,
            ] {
                let marker = logs.join(format!("{p:?}.bin"));
                stopped |= p == stop;
                if stopped {
                    ensure!(
                        absent_or_unknown(&marker) == Slot::Absent,
                        "unexpected receipt"
                    );
                    continue;
                }
                let expected = format!("{p:?} {:?}", i.operation);
                let mut receipt = sec::private_archive_locked(&marker)?;
                ensure!(
                    receipt.metadata()?.len() == expected.len() as u64,
                    "receipt length"
                );
                let mut bytes = vec![0; expected.len()];
                std::io::Read::read_exact(&mut receipt, &mut bytes)?;
                ensure!(bytes == expected.as_bytes(), "receipt changed");
            }
            let old = sec::open_move_locked(&recovery, false)?;
            let new = sec::open_move_locked(
                if stop == Phase::Archived {
                    &stage
                } else {
                    &target
                },
                false,
            )?;
            ensure!(
                full_id(&old)? == i.original.id && full_id(&new)? == i.staged.id,
                "replaced fixture after exit"
            );
            let reopened = HeldNative {
                old,
                stage: new,
                target,
                temp: stage,
                recovery,
                parents,
                old_object: i.original,
                new_object: i.staged,
                old_acl,
                stage_acl,
            };
            let before = reopened.snapshot(i)?;
            ensure!(
                gap::restart(i, phase, before) == (gap::Restart::Hold { phase, view }),
                "wrong restart disposition"
            );
            ensure!(reopened.snapshot(i)? == before, "restart changed fixture");
        }
        ensure!(child.is_none(), "unknown child case");
        Ok(())
    }
}
