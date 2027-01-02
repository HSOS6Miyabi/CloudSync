//! Read-only import of a standard one-wire-object group on private Local NTFS.
//! No export, existing-object publication, Managed catalog mutation, or provider
//! capability is exposed. Incomplete private sink files remain unclaimed.
use cloudsync_base::{large_file_chunk as chunk, managed_local_security as security, model};
use anyhow::{ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

#[cfg(test)]
#[path="large_file_chunk_writer_official_oracle.rs"]
pub(crate) mod writer_official_oracle;

const LEASED_MEMBERS_MAX: usize = 128;
const STAGE_PREFIX: &str = ".cloudsync-chunk-projection-";
#[derive(Clone, Copy, Debug)]
pub struct ProjectionQuota {
    pub max_stage_bytes: u64,
    pub reserve_free_bytes: u64,
}
impl ProjectionQuota {
    fn check(self, root: &Path, n: u64) -> Result<()> {
        ensure!(
            self.max_stage_bytes > 0 && n <= self.max_stage_bytes,
            "projection stage quota"
        );
        ensure!(
            fs2::available_space(root)?
                >= n.checked_add(self.reserve_free_bytes)
                    .context("projection reserve overflow")?,
            "projection free space"
        );
        Ok(())
    }
}
#[doc(hidden)] pub struct RootLease {
    root: PathBuf,
    ancestors: Vec<(PathBuf, File, String)>,
}
impl RootLease {
    #[doc(hidden)] pub fn open(root: &Path) -> Result<Self> {
        // Explicit canonical local private root only. Never follow an unqualified
        // root alias; hold each ordinary ancestor with deny-delete semantics.
        ensure!(
            root.is_absolute() && root.canonicalize()? == root,
            "projection needs canonical root"
        );
        security::local_ntfs(root)?;
        security::private_dir(root)?;
        let mut ancestors = Vec::new();
        let mut names: Vec<_> = root.ancestors().collect();
        names.reverse();
        for p in names {
            security::ordinary(p, true)?;
            let id = security::identity(p, true)?;
            let f = model::ordinary_directory_lease(p)?;
            ensure!(
                model::ordinary_handle_identity(&f, true)? == id
                    && security::identity(p, true)? == id,
                "projection ancestor acquisition changed"
            );
            ancestors.push((p.to_owned(), f, id));
        }
        let lease = Self {
            root: root.to_owned(),
            ancestors,
        };
        lease.verify()?;
        Ok(lease)
    }
    /// Runs for every buffer, so it looks up one path instead of every ancestor.
    /// Windows refuses to rename or delete a directory whose handle is held
    /// without delete sharing, so each ancestor path still names its handle. The
    /// handle shows if the directory was turned into a link in place. The lookup
    /// of the whole root path then has to end at the held root.
    #[doc(hidden)] pub fn verify(&self) -> Result<()> {
        for (p, f, id) in &self.ancestors {
            ensure!(
                security::handle_identity(f, p, true)? == *id,
                "projection ancestor changed"
            );
        }
        let (_, _, root) = self.ancestors.last().context("projection root not held")?;
        ensure!(
            security::private_dir_identity(&self.root)? == *root,
            "projection root changed"
        );
        Ok(())
    }
}
fn absent(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => anyhow::bail!("projection destination exists"),
    }
}
fn fresh_path(root: &Path) -> Result<PathBuf> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("projection random: {e}"))?;
    let leaf = b.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let path = root.join(format!("{STAGE_PREFIX}{leaf}"));
    absent(&path)?;
    Ok(path)
}
fn component_path(root: &Path, relative: &str, l: chunk::Limits) -> Result<PathBuf> {
    let parts: Vec<_> = relative.split('/').collect();
    ensure!((1..=2).contains(&parts.len()), "projection member depth");
    let mut p = root.to_owned();
    for n in parts {
        l.leaf(n)?;
        p.push(n)
    }
    Ok(p)
}
struct HeldDir {
    file: File,
    id: String,
    private_required: bool,
}
impl HeldDir {
    fn open(p: &Path, private_required: bool) -> Result<Self> {
        if private_required {
            security::private_dir(p)?;
        } else {
            security::ordinary(p, true)?;
            security::local_ntfs(p)?;
        }
        let id = security::identity(p, true)?;
        let f = model::ordinary_directory_lease(p)?;
        let result = Self {
            file: f,
            id,
            private_required,
        };
        result.verify(p)?;
        Ok(result)
    }
    fn verify(&self, p: &Path) -> Result<()> {
        if self.private_required {
            security::private_dir(p)?;
        } else {
            security::ordinary(p, true)?;
            security::local_ntfs(p)?;
        }
        ensure!(
            model::ordinary_handle_identity(&self.file, true)? == self.id
                && security::identity(p, true)? == self.id,
            "projection directory changed"
        );
        security::locked_path_matches(&self.file, p)
    }
}
struct HeldFile {
    file: File,
    id: String,
    size: u64,
    owned: bool,
}
impl HeldFile {
    fn from(f: File, p: &Path, size: u64, owned: bool) -> Result<Self> {
        let id = security::locked_id(&f)?;
        let v = Self {
            file: f,
            id,
            size,
            owned,
        };
        v.verify(p)?;
        Ok(v)
    }
    fn verify(&self, p: &Path) -> Result<()> {
        if self.owned {
            security::private_file_locked(&self.file)?;
        }
        ensure!(
            security::locked_id(&self.file)? == self.id && self.file.metadata()?.len() == self.size,
            "projection member changed"
        );
        security::locked_path_matches(&self.file, p)
    }
    fn reader(&self) -> Result<File> {
        let mut f = self.file.try_clone()?;
        f.seek(SeekFrom::Start(0))?;
        Ok(f)
    }
}
#[derive(Default)]
struct Group {
    dirs: BTreeMap<String, HeldDir>,
    files: BTreeMap<String, HeldFile>,
}
impl Group {
    fn add(&mut self, relative: &str, p: &Path, f: File, n: u64, owned: bool) -> Result<()> {
        let h = HeldFile::from(f, p, n, owned)?;
        ensure!(
            self.files.insert(relative.to_owned(), h).is_none(),
            "duplicate member"
        );
        Ok(())
    }
    fn read_member(&self, path: &str) -> Result<File> {
        self.files.get(path).context("member not held")?.reader()
    }
    fn members(&self) -> Vec<chunk::Member> {
        self.files
            .iter()
            .map(|(p, f)| chunk::Member {
                path: p.clone(),
                size: f.size,
                is_file: true,
            })
            .collect()
    }
    fn verify(&self, root: &Path, l: chunk::Limits) -> Result<()> {
        for (d, h) in &self.dirs {
            h.verify(&component_path(root, d, l)?)?;
        }
        for (p, h) in &self.files {
            h.verify(&component_path(root, p, l)?)?;
        }
        // Exact census, including unexpected empty folders. Bounded before storing.
        let mut files = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        let mut count = 0usize;
        for e in fs::read_dir(root)? {
            let e = e?;
            let n = e
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("nonunicode member"))?;
            l.leaf(&n)?;
            let m = fs::symlink_metadata(e.path())?;
            if m.is_dir() {
                security::ordinary(&e.path(), true)?;
                ensure!(
                    dirs.insert(n.clone()) && dirs.len() == 1,
                    "unexpected projection folder"
                );
                ensure!(self.dirs.contains_key(&n), "foreign folder");
                for c in fs::read_dir(e.path())? {
                    let c = c?;
                    let leaf = c
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("nonunicode part"))?;
                    l.leaf(&leaf)?;
                    security::ordinary(&c.path(), false)?;
                    count += 1;
                    ensure!(
                        count <= LEASED_MEMBERS_MAX && files.insert(format!("{n}/{leaf}")),
                        "unexpected projection member"
                    );
                }
            } else {
                security::ordinary(&e.path(), false)?;
                count += 1;
                ensure!(
                    count <= LEASED_MEMBERS_MAX && files.insert(n),
                    "unexpected projection member"
                );
            }
        }
        ensure!(
            files.iter().eq(self.files.keys()) && dirs.iter().eq(self.dirs.keys()),
            "projection census changed"
        );
        Ok(())
    }
    fn open_read(root: &Path, l: chunk::Limits) -> Result<Self> {
        let mut g = Self::default();
        for e in fs::read_dir(root)? {
            let e = e?;
            let n = e
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("nonunicode member"))?;
            l.leaf(&n)?;
            let m = fs::symlink_metadata(e.path())?;
            if m.is_dir() {
                ensure!(g.dirs.is_empty(), "multiple group folders");
                let d = HeldDir::open(&e.path(), false)?;
                g.dirs.insert(n.clone(), d);
                for e2 in fs::read_dir(e.path())? {
                    let e2 = e2?;
                    let leaf = e2
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("nonunicode part"))?;
                    l.leaf(&leaf)?;
                    g.open_read_file(&e2.path(), &format!("{n}/{leaf}"))?;
                }
            } else {
                g.open_read_file(&e.path(), &n)?;
            }
        }
        g.verify(root, l)?;
        Ok(g)
    }
    fn open_read_file(&mut self, path: &Path, name: &str) -> Result<()> {
        ensure!(
            self.files.len() < LEASED_MEMBERS_MAX && !self.files.contains_key(name),
            "member lease bound/collision"
        );
        security::ordinary(path, false)?;
        let f = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let n = f.metadata()?.len();
        self.add(name, path, f, n, false)
    }
}
pub enum PhysicalKind<'a> {
    Plain,
    RcloneSimpleJson(&'a chunk::RcloneFormat, u64),
    RcloneNoMetadata(&'a chunk::RcloneFormat, u64),
    OpenList(&'a chunk::OpenListFormat, u64),
}
/// A verified result remains an owned private file with a held handle, separate
/// from any public destination. Reading it does not grant publishing rights.
pub struct VerifiedImport {
    file: HeldFile,
    path: PathBuf,
    wire_blake3: [u8; 32],
    parent: RootLease,
}
impl VerifiedImport {
    pub fn wire_bytes(&self) -> u64 {
        self.file.size
    }
    pub fn wire_blake3(&self) -> [u8; 32] {
        self.wire_blake3
    }
    /// Sink must remain private and unclaimed until this method succeeds.
    pub fn copy_verified<W: Write>(&self, out: &mut W) -> Result<()> {
        self.parent.verify()?;
        self.file.verify(&self.path)?;
        let mut f = self.file.reader()?;
        let mut h = blake3::Hasher::new();
        let mut n = 0u64;
        let mut b = [0u8; 65536];
        loop {
            let k = f.read(&mut b)?;
            if k == 0 {
                break;
            }
            n = n.checked_add(k as u64).context("import read overflow")?;
            ensure!(n <= self.file.size, "private import size changed");
            h.update(&b[..k]);
            out.write_all(&b[..k])?;
        }
        self.parent.verify()?;
        self.file.verify(&self.path)?;
        ensure!(
            n == self.file.size && h.finalize().as_bytes() == &self.wire_blake3,
            "private import digest changed"
        );
        out.flush()?;
        Ok(())
    }
}
/// Explicit no-fallback import of an actual physical standard group in an
/// owned private read-only container. Caller must provide independent expected
/// wire extent and strong BLAKE3; no inferred-tail acceptance or mutation.
pub fn import_verified(
    source: &Path,
    private_sink_parent: &Path,
    name: &str,
    kind: PhysicalKind<'_>,
    expected_size: u64,
    expected_blake3: [u8; 32],
    l: chunk::Limits,
    quota: ProjectionQuota,
) -> Result<VerifiedImport> {
    l.leaf(name)?;
    let source = RootLease::open(source)?;
    let parent = RootLease::open(private_sink_parent)?;
    ensure!(
        parent.root != source.root && !parent.root.starts_with(&source.root),
        "import sink inside source"
    );
    quota.check(&parent.root, expected_size)?;
    let group = Group::open_read(&source.root, l)?;
    let inventory = group.members();
    let plan = match kind {
        PhysicalKind::Plain => {
            ensure!(inventory.len() == 1, "plain file shadow");
            chunk::read_plain(
                name,
                expected_size,
                chunk::WireHashes::default(),
                &inventory[0],
                l,
            )?
        }
        PhysicalKind::RcloneSimpleJson(f, part) => {
            let mut meta = group.read_member(name)?;
            let mut data = Vec::new();
            (&mut meta)
                .take(chunk::RCLONE_META_READ_MAX as u64 + 1)
                .read_to_end(&mut data)?;
            chunk::read_rclone(name, part, f, &data, &inventory, l)?
        }
        PhysicalKind::RcloneNoMetadata(f, part) => {
            chunk::read_rclone_no_metadata(name, part, f, &inventory, Some(expected_size), l)?
        }
        PhysicalKind::OpenList(f, part) => {
            chunk::read_openlist(name, part, f, &inventory, Some(expected_size), l)?
        }
    };
    plan.validate_under(l)?;
    ensure!(
        plan.total() == expected_size,
        "import trusted extent differs"
    );
    source.verify()?;
    parent.verify()?;
    group.verify(&source.root, l)?;
    let sink = fresh_path(&parent.root)?;
    let mut f = security::open_move_locked(&sink, true)?;
    security::private_file_locked(&f)?;
    let verified_blake3 = plan.verify_into(
        |name| group.read_member(name),
        &mut f,
        expected_blake3,
    )?;
    f.sync_all()?;
    let file = HeldFile::from(f, &sink, expected_size, true)?;
    source.verify()?;
    parent.verify()?;
    group.verify(&source.root, l)?;
    file.verify(&sink)?;
    ensure!(
        verified_blake3 == expected_blake3
            && fs2::available_space(&parent.root)? >= quota.reserve_free_bytes,
        "import verification/reserve changed"
    );
    Ok(VerifiedImport {
        file,
        path: sink,
        wire_blake3: verified_blake3,
        parent,
    })
}

#[cfg(test)]
mod root_lease_tests {
    use super::*;
    use std::process::Command;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    struct Fixture {
        _temp: tempfile::TempDir,
        parent: PathBuf,
        root: PathBuf,
    }
    fn fixture() -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap().join("parent");
        fs::create_dir(&parent).unwrap();
        let root = parent.join("root");
        security::create_private(&root).unwrap();
        Fixture { _temp: temp, parent, root }
    }
    /// Turn an existing empty directory into a junction, which needs no delete access.
    fn become_junction(dir: &Path, target: &Path) {
        use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
        let plain = target.to_str().unwrap().trim_start_matches(r"\\?\");
        let wide = |s: &str| std::ffi::OsStr::new(s).encode_wide().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let (sub, print) = (wide(&format!(r"\??\{plain}")), wide(plain));
        let mut data = Vec::new();
        for v in [0, sub.len(), sub.len() + 2, print.len()] {
            data.extend((v as u16).to_le_bytes());
        }
        data.extend(sub);
        data.extend([0; 2]);
        data.extend(print);
        data.extend([0; 2]);
        let mut raw = 0xA000_0003u32.to_le_bytes().to_vec();
        raw.extend((data.len() as u32).to_le_bytes());
        raw.extend(data);
        let f = fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
            .unwrap();
        let mut n = 0;
        let set_reparse_point = 0x0009_00A4;
        let ok = unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(f.as_raw_handle() as _, set_reparse_point,
                raw.as_ptr().cast(), raw.len() as u32, std::ptr::null_mut(), 0, &mut n, std::ptr::null_mut())
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }
    #[test]
    fn held_ancestors_cannot_be_renamed_or_deleted() {
        let f = fixture();
        let moved = f.parent.with_file_name("moved");
        let lease = RootLease::open(&f.root).unwrap();
        assert!(fs::rename(&f.parent, &moved).is_err());
        assert!(fs::rename(&f.root, f.parent.join("other")).is_err());
        assert!(fs::remove_dir(&f.root).is_err());
        lease.verify().unwrap();
        drop(lease);
        // It was the lease: the same operations succeed without it.
        fs::rename(&f.parent, &moved).unwrap();
        fs::remove_dir(moved.join("root")).unwrap();
    }
    #[test]
    fn verify_refuses_a_root_turned_into_a_link_or_opened_to_others() {
        for change in ["link", "acl"] {
            let f = fixture();
            let lease = RootLease::open(&f.root).unwrap();
            lease.verify().unwrap();
            if change == "link" {
                become_junction(&f.root, f.parent.parent().unwrap());
            } else {
                let plain = f.root.to_str().unwrap().trim_start_matches(r"\\?\");
                // S-1-1-0 is Everyone in every language.
                let done = Command::new("icacls").args([plain, "/grant", "*S-1-1-0:(R)"]).output().unwrap();
                assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
            }
            assert!(lease.verify().is_err(), "{change}");
        }
    }
    /// The path lookup has to find a swap by itself. So these handles share
    /// deletion, which the real lease never does.
    #[test]
    fn verify_refuses_a_replaced_directory_even_without_the_delete_lock() {
        for (case, level) in [("other root", 0), ("other parent", 1), ("linked parent", 1)] {
            let f = fixture();
            let mut dirs: Vec<_> = f.root.ancestors().collect();
            dirs.reverse();
            let ancestors = dirs.iter().map(|p| {
                let file = fs::OpenOptions::new()
                    .access_mode(FILE_READ_ATTRIBUTES | if *p == f.root || *p == f.parent { 0 } else { FILE_LIST_DIRECTORY })
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(p).unwrap();
                (p.to_path_buf(), file, security::identity(p, true).unwrap())
            }).collect();
            let lease = RootLease { root: f.root.clone(), ancestors };
            lease.verify().unwrap();
            let target = if level == 0 { &f.root } else { &f.parent };
            let moved = f.parent.with_file_name("moved");
            // Windows renames no directory with open handles below it, so release the root.
            let lease = if level == 0 { lease } else {
                let RootLease { root, mut ancestors } = lease;
                let (path, file, id) = ancestors.pop().unwrap();
                drop(file);
                fs::rename(target, &moved).unwrap();
                fs::create_dir(target).unwrap();
                if case == "linked parent" {
                    let elsewhere = moved.with_file_name("elsewhere");
                    fs::create_dir(&elsewhere).unwrap();
                    security::create_private(&elsewhere.join("root")).unwrap();
                    become_junction(target, &elsewhere);
                } else {
                    security::create_private(&f.root).unwrap();
                }
                ancestors.push((path, model::ordinary_directory_lease(&moved.join("root")).unwrap(), id));
                RootLease { root, ancestors }
            };
            if level == 0 {
                fs::rename(target, &moved).unwrap();
                security::create_private(target).unwrap();
            }
            let error = lease.verify().unwrap_err().to_string();
            assert!(error.contains("root changed"), "{case}: {error}");
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> Result<PathBuf> {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("{e}"))?;
        let n = b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let p = std::env::temp_dir().join(format!("cs-chunk-projection-{n}"));
        security::create_private(&p)?;
        Ok(p.canonicalize()?)
    }
    fn limits() -> chunk::Limits {
        chunk::Limits {
            max_object_bytes: 1024 * 1024,
            max_part_bytes: 65536,
            max_parts: 128,
            max_name_bytes: 255,
        }
    }
    fn quota() -> ProjectionQuota {
        ProjectionQuota {
            max_stage_bytes: 1024 * 1024,
            reserve_free_bytes: 1024 * 1024,
        }
    }
    #[test]
    fn local_import_independent_standard_physical_names_and_missing_tail() -> Result<()> {
        use protocol_digest::Digest as _;
        let root = root()?;
        let flat = root.join("foreign-rclone");
        let folder = root.join("foreign-openlist");
        let sink = root.join("import");
        let incomplete = root.join("incomplete");
        for p in [&flat, &folder, &sink, &incomplete] {
            security::create_private(p)?;
        }
        let flat = flat.canonicalize()?;
        let folder = folder.canonicalize()?;
        let sink = sink.canonicalize()?;
        let incomplete = incomplete.canonicalize()?;
        let data: Vec<_> = (0..145).map(|i| (i % 251) as u8).collect();
        let strong = *blake3::hash(&data).as_bytes();
        let md5 = ::hex::encode(protocol_digest::Md5::digest(&data));
        // Independent fixture uses actual standard names/metadata, not the
        // CS writer or Plan metadata generation.
        fs::write(
            flat.join("actual.bin"),
            serde_json::to_vec(&serde_json::json!({"ver":1,"size":145,"nchunks":3,"md5":md5}))?,
        )?;
        let open_dir = folder.join("[openlist_chunk]actual.bin");
        let bad_dir = incomplete.join("[openlist_chunk]actual.bin");
        fs::create_dir(&open_dir)?;
        fs::create_dir(&bad_dir)?;
        fs::write(open_dir.join(format!("hash_md5_{md5}.jpg")), [0u8])?;
        for (i, part) in data.chunks(64).enumerate() {
            fs::write(
                flat.join(format!("actual.bin.rclone_chunk.{:03}", i + 1)),
                part,
            )?;
            fs::write(open_dir.join(format!("{i}.jpg")), part)?;
            if i < 2 {
                fs::write(bad_dir.join(format!("{i}.jpg")), part)?;
            }
        }
        let r = chunk::RcloneFormat::default();
        let o = chunk::OpenListFormat {
            suffix: ".jpg".into(),
            ..Default::default()
        };
        for (base, kind) in [
            (&flat, PhysicalKind::RcloneSimpleJson(&r, 64)),
            (&folder, PhysicalKind::OpenList(&o, 64)),
        ] {
            let v = import_verified(
                base,
                &sink,
                "actual.bin",
                kind,
                145,
                strong,
                limits(),
                quota(),
            )?;
            let mut got = vec![];
            v.copy_verified(&mut got)?;
            assert_eq!(got, data);
        }
        assert!(import_verified(
            &incomplete,
            &sink,
            "actual.bin",
            PhysicalKind::OpenList(&o, 64),
            145,
            strong,
            limits(),
            quota()
        )
        .is_err());
        assert_eq!(fs::read(bad_dir.join("1.jpg"))?, &data[64..128]);
        assert!(!bad_dir.join("2.jpg").exists());
        assert_eq!(fs::read(open_dir.join("2.jpg"))?, &data[128..]);
        assert_eq!(
            fs::read(flat.join("actual.bin.rclone_chunk.003"))?,
            &data[128..]
        );
        Ok(())
    }
    /// Separate cross-project actual producer fixture: the Go driver must finish
    /// natural0 first, under a separate runner with immutable source/receipt pins.
    /// This consumer cannot synthesize missing members or infer a missing tail.
    #[test]
    #[ignore = "requires explicit owned real OpenList Chunk.Put/Get/Link fixture"]
    fn local_import_actual_openlist_chunk_driver_foreign_group() -> Result<()> {
        use protocol_digest::{Digest as _, Md5};
        use protocol_digest::Sha1;
        use protocol_digest::Sha256;
        const SIZE: u64 = 2 * 65536 + 17;
        ensure!(std::env::var("CS_OWN_OPENLIST_CHUNK_CONSUMER").ok().as_deref()
            == Some("EXACT_OPENLIST_CHUNK_LOCAL_FOREIGN_V1"), "explicit fixture permit required");
        let given=PathBuf::from(std::env::var("CS_OWN_OPENLIST_CHUNK_ROOT")?);
        ensure!(given.is_absolute(),"absolute owned fixture path");
        let root=given.canonicalize()?;
        let leaf=root.file_name().and_then(|n|n.to_str()).context("fixture name")?;
        let nonce=leaf.strip_prefix("olc-").context("fixture prefix")?;
        ensure!(nonce.len()==16 && nonce.bytes().all(|x|x.is_ascii_hexdigit()),"fixture nonce");
        let lease=RootLease::open(&root)?;
        let foreign=root.join("foreign");
        let sink=root.join("cs-import");
        ensure!(fs::read_dir(&root)?.count()==1 && foreign.is_dir(),"unexpected producer-root census");
        let foreign_lease=RootLease::open(&foreign)?;
        let group=foreign.join("[openlist_chunk]foreign.bin");
        let group_lease=RootLease::open(&group)?;
        ensure!(fs::read_dir(&foreign)?.count()==1,"unexpected source census");
        // Generate independent expected digest/extent from fixed deterministic
        // bytes; never derive trusted expected length or hash from listed chunks.
        let mut md=Md5::new();let mut s1=Sha1::new();let mut s256=Sha256::new();let mut b3=blake3::Hasher::new();
        let mut buf=[0u8;65536];let mut pos=0u64;
        while pos<SIZE {
            let n=(SIZE-pos).min(buf.len() as u64) as usize;
            for (i,b) in buf[..n].iter_mut().enumerate(){*b=((pos+i as u64)%251) as u8;}
            md.update(&buf[..n]);s1.update(&buf[..n]);s256.update(&buf[..n]);b3.update(&buf[..n]);pos+=n as u64;
        }
        let md=::hex::encode(md.finalize());let s1=::hex::encode(s1.finalize());let s256=::hex::encode(s256.finalize());
        let expected=*b3.finalize().as_bytes();
        let expected_members=BTreeMap::from([
            ("0.jpg".to_owned(),65536u64),("1.jpg".to_owned(),65536),("2.jpg".to_owned(),17),
            (format!("hash_md5_{md}.jpg"),1),(format!("hash_sha1_{s1}.jpg"),1),(format!("hash_sha256_{s256}.jpg"),1),
        ]);
        let census=||->Result<BTreeMap<String,(String,u64)>>{
            lease.verify()?;foreign_lease.verify()?;group_lease.verify()?;
            ensure!(fs::read_dir(&foreign)?.count()==1,"foreign root changed");
            let mut observed=BTreeMap::new();
            for entry in fs::read_dir(&group)? {
                let entry=entry?;let name=entry.file_name().into_string().map_err(|_|anyhow::anyhow!("nonunicode fixture leaf"))?;
                let extent=*expected_members.get(&name).context("unexpected actual OpenList member")?;
                security::ordinary(&entry.path(),false)?;
                ensure!(entry.metadata()?.len()==extent,"actual member extent mismatch");
                if extent==1 {ensure!(fs::read(entry.path())?==[0u8],"actual marker bytes mismatch");}
                ensure!(observed.insert(name,(security::identity(&entry.path(),false)?,extent)).is_none(),"duplicate member");
            }
            ensure!(observed.len()==expected_members.len(),"missing actual member");
            Ok(observed)
        };
        let before=census()?;
        ensure!(before.values().map(|(id,_)|id).collect::<BTreeSet<_>>().len()==before.len(),"physical member aliases");
        // Only after exact external census, create a private independent sink.
        security::create_private(&sink)?;
        let sink_lease=RootLease::open(&sink)?;
        let format=chunk::OpenListFormat{suffix:".jpg".to_owned(),large_only:true,..Default::default()};
        let verified=import_verified(&foreign,&sink,"foreign.bin",PhysicalKind::OpenList(&format,65536),SIZE,expected,limits(),quota())?;
        ensure!(verified.wire_bytes()==SIZE && verified.wire_blake3()==expected,"actual independent verified import identity");
        struct HashSink{n:u64,h:blake3::Hasher}
        impl Write for HashSink{
            fn write(&mut self,b:&[u8])->std::io::Result<usize>{
                self.n=self.n.checked_add(b.len() as u64).ok_or_else(||std::io::Error::other("count overflow"))?;
                if self.n>SIZE{return Err(std::io::Error::other("unexpected import extent"));}
                self.h.update(b);Ok(b.len())
            }
            fn flush(&mut self)->std::io::Result<()>{Ok(())}
        }
        let mut actual=HashSink{n:0,h:blake3::Hasher::new()};
        verified.copy_verified(&mut actual)?;
        ensure!(actual.n==SIZE && actual.h.finalize().as_bytes()==&expected,"independent cold readback differs");
        ensure!(census()?==before,"actual foreign source identities changed");
        sink_lease.verify()?;
        ensure!(fs::read_dir(&sink)?.count()==1,"unexpected private sink census");
        println!("CS_OPENLIST_CHUNK_CONSUMER actual_import=true bytes={SIZE} blake3={} sha256={s256} members={}",blake3::Hash::from_bytes(expected).to_hex(),before.len());
        Ok(())
    }

    #[test]
    fn local_import_failed_digest_and_quota_never_return_verified_sink() -> Result<()> {
        let root = root()?;
        let source = root.join("foreign");
        let sink = root.join("import");
        security::create_private(&source)?;
        security::create_private(&sink)?;
        let source = source.canonicalize()?;
        let sink = sink.canonicalize()?;
        let data = vec![3; 145];
        let strong = *blake3::hash(&data).as_bytes();
        let f = chunk::OpenListFormat::default();
        let folder = source.join("[openlist_chunk]actual.bin");
        fs::create_dir(&folder)?;
        for (i, part) in data.chunks(64).enumerate() {
            fs::write(folder.join(i.to_string()), part)?;
        }
        let before = fs::read_dir(&sink)?.count();
        for stricter in [
            chunk::Limits {
                max_part_bytes: 32,
                ..limits()
            },
            chunk::Limits {
                max_object_bytes: 144,
                ..limits()
            },
            chunk::Limits {
                max_parts: 2,
                ..limits()
            },
        ] {
            assert!(import_verified(
                &source,
                &sink,
                "actual.bin",
                PhysicalKind::OpenList(&f, 64),
                145,
                strong,
                stricter,
                quota()
            )
            .is_err());
            assert_eq!(fs::read_dir(&sink)?.count(), before);
        }
        assert!(import_verified(
            &source,
            &sink,
            "actual.bin",
            PhysicalKind::OpenList(&f, 64),
            145,
            strong,
            limits(),
            ProjectionQuota {
                max_stage_bytes: 100,
                reserve_free_bytes: 0
            }
        )
        .is_err());
        assert_eq!(fs::read_dir(&sink)?.count(), before);
        let mut wrong = strong;
        wrong[0] ^= 1;
        assert!(import_verified(
            &source,
            &sink,
            "actual.bin",
            PhysicalKind::OpenList(&f, 64),
            145,
            wrong,
            limits(),
            quota()
        )
        .is_err());
        // Exact source remains unchanged; any retained sink is private and not
        // a returned VerifiedImport or published destination.
        for (i, part) in data.chunks(64).enumerate() {
            assert_eq!(fs::read(folder.join(i.to_string()))?, part);
        }
        Ok(())
    }
}
