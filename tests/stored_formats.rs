//! Bytes that released versions wrote must stay readable. Roundtrip tests cannot
//! show that, since they change together with the code.
//!
//! `tests/fixtures/stored-formats.json` holds the same content as written by
//! 0.1.4 (f238e83, before the `CSCOMP` header) and by v14 (1b5f9ee). Never
//! regenerate an existing entry; add a new version next to it instead.
use anyhow::{ensure, Context, Result};
use cloudsync::{
    allow_roots::Binding,
    immutable_pack::{self, Domain, PackClass, PackInfo, PackStore},
    large_file_chunk::{self as chunk, RcloneMetadata},
    large_file_chunk_manifest_v2::{ChunkManifestCodecV2, ManifestContextV2, ManifestLimitsV2},
    repository_key_codec::{pack_binding, KeySuite, PublicParameters},
};
use std::{collections::BTreeMap, path::Path};
use wps365_sdk::transform::{decompress_rclone_parts, CompressModeV2, TransformConfigV2, TransformV2};

const PASSWORD: &str = "golden password";

fn plain() -> Vec<u8> {
    b"CloudSync stored format. ".repeat(40)
}
fn hash(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
fn binding() -> Binding {
    Binding::new("managed-local", "golden", "root").unwrap()
}
fn keys() -> PublicParameters {
    PublicParameters { scheme: 1, salt: [9; 32], key_version: 2 }
}

struct Golden(BTreeMap<String, String>);
impl Golden {
    fn bytes(&self, name: &str) -> Vec<u8> {
        hex::decode(&self.0[name]).unwrap()
    }
}
/// Run `check` for every version and report each one that fails.
fn for_each_version(check: impl Fn(&Golden) -> Result<()>) {
    let all: BTreeMap<String, BTreeMap<String, String>> =
        serde_json::from_str(include_str!("fixtures/stored-formats.json")).unwrap();
    assert_eq!(all.keys().collect::<Vec<_>>(), ["0.1.4", "v14"]);
    let failed: Vec<_> = all
        .into_iter()
        .filter_map(|(version, entries)| check(&Golden(entries)).err().map(|e| format!("{version}: {e:#}")))
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn encrypted_and_compressed_objects_still_decode() {
    for_each_version(|golden| {
        for (name, compress, encrypt) in [
            ("crypt", CompressModeV2::Off, true),
            ("gzip", CompressModeV2::Gzip, false),
            ("zstd", CompressModeV2::Zstd, false),
            ("gzip+crypt", CompressModeV2::Gzip, true),
            ("zstd+crypt", CompressModeV2::Zstd, true),
        ] {
            let decode = |password: &str| {
                TransformV2::new(TransformConfigV2 {
                    encrypt,
                    compress,
                    crypt_password: if encrypt { password.into() } else { String::new() },
                    crypt_password2: encrypt.then(|| "golden salt".into()),
                    ..Default::default()
                })?
                .decode_bytes(&golden.bytes(&format!("object {name}")))
            };
            ensure!(decode(PASSWORD).with_context(|| name.to_owned())? == plain(), "{name}: wrong content");
            ensure!(!encrypt || decode("other").is_err(), "{name}: wrong key accepted");
        }
        for mode in ["gzip", "zstd"] {
            let decoded = decompress_rclone_parts(
                &golden.0[&format!("pair {mode} name")],
                &golden.bytes(&format!("pair {mode} data")),
                &golden.bytes(&format!("pair {mode} metadata")),
            );
            ensure!(decoded.with_context(|| format!("pair {mode}"))? == plain(), "pair {mode}: wrong content");
        }
        Ok(())
    });
}

struct StoredPack {
    pack: Vec<u8>,
    manifest: Vec<u8>,
}
impl PackStore for StoredPack {
    fn permits(&self, _: &str, _: &str) -> bool {
        true
    }
    fn permits_binding(&self, _: &str) -> bool {
        true
    }
    fn may_rebuild_index(&self, _: &PackClass) -> bool {
        true
    }
    fn create_immutable(&self, _: &PackInfo, _: &Path) -> Result<()> {
        anyhow::bail!("read-only")
    }
    fn read_range(&self, pack: &PackInfo, offset: u64, len: u64) -> Result<Vec<u8>> {
        ensure!(pack.id == hash(&self.pack), "unknown pack");
        let range = offset as usize..(offset + len) as usize;
        Ok(self.pack.get(range).context("outside pack")?.to_vec())
    }
    fn publish_manifest(&self, _: u64, _: &[u8]) -> Result<()> {
        anyhow::bail!("read-only")
    }
    fn read_manifest(&self, _: u64) -> Result<Vec<u8>> {
        Ok(self.manifest.clone())
    }
}

#[test]
fn packs_and_their_manifests_still_decode() {
    for_each_version(|golden| {
        let codec = KeySuite::new(PASSWORD, &keys(), &binding())?;
        let bound = pack_binding(&binding())?;
        for kind in ["plain", "encrypted"] {
            let store = StoredPack {
                pack: golden.bytes(&format!("pack {kind}")),
                manifest: golden.bytes(&format!("pack {kind} manifest")),
            };
            let manifest = immutable_pack::load_manifest(&store, &bound, 1, &codec).with_context(|| format!("{kind} manifest"))?;
            ensure!(manifest.entries.len() == 3 && manifest.packs.len() == 1, "{kind}: entries lost");
            for name in ["raw", "gzip", "zstd"] {
                let id = hash(name.as_bytes());
                let read = immutable_pack::read_committed_record(&store, &bound, 1, &id, Domain::Data, &codec);
                ensure!(read.with_context(|| format!("{kind} {name} record"))? == plain(), "{kind} {name}: wrong content");
            }
            // The footer alone must still describe every record.
            let info = manifest.packs.values().next().unwrap();
            let entries = immutable_pack::rebuild_index(&store, info, &codec).with_context(|| format!("{kind} footer"))?;
            ensure!(entries.len() == 3, "{kind}: footer entries lost");
        }
        Ok(())
    });
}

#[test]
fn chunk_marker_and_sealed_manifest_still_decode() {
    for_each_version(|golden| {
        let limits = ManifestLimitsV2::current();
        let plain = plain();
        let marker = golden.bytes("chunk marker");
        ensure!(RcloneMetadata::parse(&marker)?.size == plain.len() as u64, "marker size");

        let repo_id = "1".repeat(64);
        let context = ManifestContextV2 {
            binding: binding(),
            repo_id: repo_id.clone(),
            logical_id: "2".repeat(64),
            proposal_id: "3".repeat(64),
            logical_path: "docs/payload.bin".into(),
            expected_catalog_generation: 7,
            object_generation: 1,
        };
        let sealed = golden.bytes("chunk manifest");
        let open = |password: &str| ChunkManifestCodecV2::new(password, &keys(), &binding(), &repo_id)?.open(&sealed, &context, limits);
        let manifest = open(PASSWORD).context("sealed manifest")?;
        ensure!(open("other").is_err(), "wrong key accepted");
        ensure!(manifest.base.logical_digest == hash(&plain), "logical digest");

        // Put the file back together from the parts that the old bytes name.
        let group = &manifest.groups[0];
        ensure!(group.markers[0].id == hash(&marker), "marker digest");
        let mut objects = BTreeMap::from([(group.markers[0].path.clone(), marker.clone())]);
        for part in &group.parts {
            let bytes = &plain[part.offset as usize..(part.offset + part.bytes) as usize];
            ensure!(part.id == hash(bytes), "part digest");
            objects.insert(part.path.clone(), bytes.to_vec());
        }
        let members: Vec<_> = objects
            .iter()
            .map(|(path, bytes)| chunk::Member { path: path.clone(), size: bytes.len() as u64, is_file: true })
            .collect();
        let chunk_limits = chunk::Limits {
            max_object_bytes: limits.max_wire_object,
            max_part_bytes: limits.max_part,
            max_parts: limits.max_members as u32,
            max_name_bytes: limits.max_name_bytes,
        };
        let plan = chunk::read_rclone("payload.bin", 400, &Default::default(), &marker, &members, chunk_limits).context("marker")?;
        let mut joined = Vec::new();
        plan.reassemble(|path| Ok(std::io::Cursor::new(objects[path].clone())), &mut joined, Some(*blake3::hash(&plain).as_bytes()))?;
        ensure!(joined == plain, "wrong content");
        Ok(())
    });
}
