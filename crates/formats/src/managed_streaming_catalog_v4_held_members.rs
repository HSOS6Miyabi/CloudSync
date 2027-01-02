//! Detached private membership observation, not a selection/admission issuer.
//! P5 importer may read compatible shared-read handles; do not use the older
//! Group::open_read exclusive share=0 path in this guard. No active caller.
use super::*;
use cloudsync_base::{large_file_chunk::Limits as ChunkLimits,managed_local_security as security};
use crate::{large_file_chunk_local::RootLease,large_file_streaming_chunk::{ContentKeyMaterial,import_large_streaming_logical}};
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{Read,Seek,SeekFrom},os::windows::fs::OpenOptionsExt,path::{Path,PathBuf}};
// First admission only: explicit bounded simultaneous handles, not a new P5
// external format/configuration limit. Larger cohorts remain unsupported here.
const MAX_HELD_MEMBERS:usize=128;
struct HeldMember { file:File, path:PathBuf, record:PhysicalMemberRecord }
struct HeldP5Members<'a> {
    path:PathBuf, root:RootLease, root_id:String,
    dirs:BTreeMap<String,(RootLease,String)>, files:BTreeMap<String,HeldMember>,
    manifest:LargeChunkManifestV4, sealed:&'a [u8], outcome:Option<&'a ExportOutcome>,
    retired:std::cell::Cell<bool>,
}
fn exact_tree(path:&Path,dirs:&BTreeSet<String>,members:&BTreeSet<String>) -> Result<()> {
    let mut actual_dirs=BTreeSet::new(); let mut actual_files=BTreeSet::new();
    // Reject an extra item at its first occurrence, rather than enumerating
    // or allocating a huge untrusted tree. No recursive walk beyond one level.
    for ent in fs::read_dir(path)? {
        let ent=ent?; let name=ent.file_name().into_string().map_err(|_|anyhow::anyhow!("P5 nonunicode name"))?;
        let meta=fs::symlink_metadata(ent.path())?;
        if meta.is_dir(){
            ensure!(dirs.contains(&name)&&actual_dirs.insert(name.clone()),"P5 unexpected directory");
            security::ordinary(&ent.path(),true)?;
            for child in fs::read_dir(ent.path())? {
                let child=child?;let leaf=child.file_name().into_string().map_err(|_|anyhow::anyhow!("P5 nonunicode part"))?;
                let rel=format!("{name}/{leaf}");
                ensure!(members.contains(&rel)&&actual_files.insert(rel),"P5 unexpected child");
                security::ordinary(&child.path(),false)?;
            }
        }else{
            ensure!(members.contains(&name)&&actual_files.insert(name),"P5 unexpected file");security::ordinary(&ent.path(),false)?;
        }
    }
    ensure!(&actual_dirs==dirs&&&actual_files==members,"P5 incomplete physical census"); Ok(())
}
// Reopen is not a bytes qualification: an attacker or another local process
// could alter same-ID/same-size output in the close/reopen gap. Independently
// hash the whole held no-write/delete handle with exact EOF and retain it.
fn held_output_check(f:&File,path:&Path,root:&RootLease,id:&str,bytes:u64)->Result<()>{
    root.verify()?;security::private_file_locked(f)?;security::locked_path_matches(f,path)?;
    ensure!(security::locked_id(f)?==id&&f.metadata()?.len()==bytes,"V4 output identity/extent changed");Ok(())
}
fn held_output_hash(f:&File,path:&Path,root:&RootLease,id:&str,bytes:u64,digest:&str)->Result<()>{
    held_output_check(f,path,root,id,bytes)?;
    let mut reader=f;reader.seek(SeekFrom::Start(0))?;
    let mut left=bytes;let mut buf=vec![0;64*1024];let mut hash=blake3::Hasher::new();
    while left>0{let n=left.min(buf.len() as u64) as usize;reader.read_exact(&mut buf[..n])?;hash.update(&buf[..n]);left-=n as u64;}
    ensure!(reader.read(&mut [0])?==0&&hash.finalize().to_hex().as_str()==digest,"V4 independent held output digest/EOF differs");
    held_output_check(f,path,root,id,bytes)
}
impl<'a> HeldP5Members<'a> {
    fn acquire(path:&Path,route:&StreamingRouteV4,binding:&Binding,repo:&str,logical_path:&str,
        expected_bytes:u64,expected_digest:&str,transform:&CombinedTransformSpec,outcome:&'a ExportOutcome,
        codec:&LargeChunkManifestCodecV4)->Result<Self>{
        let lim=LargeScaleLimits::standard_large();let export=committed_receipt(outcome)?;
        let sealed=export.sealed_manifest_v4.as_deref().context("P5 sealed committed manifest required")?;
        let manifest=codec.open(sealed,lim)?;
        ensure!(!export.auto_sync_registered&&manifest.binding==*binding&&manifest.repo_id==repo&&
            manifest.proposal_id==export.proposal_id&&manifest.logical_name==logical_path&&export.logical_name==logical_path&&
            manifest.logical_bytes==expected_bytes&&manifest.logical_blake3==expected_digest&&
            manifest.transform==*transform&&manifest.split_mode==LargeSplitMode::Explicit(route.explicit()?.clone())&&
            export.data_group==manifest.data_group&&export.sidecar_group==manifest.sidecar_group,
            "P5 held membership scope mismatch");
        Self::acquire_manifest(path,route,manifest,sealed,Some(outcome),Some(export.physical_members_total))
    }
    fn acquire_manifest(path:&Path,route:&StreamingRouteV4,manifest:LargeChunkManifestV4,sealed:&'a [u8],
        outcome:Option<&'a ExportOutcome>,expected_members:Option<usize>)->Result<Self>{
        let lim=LargeScaleLimits::standard_large();
        group_summary(&manifest.data_group,false,route)?;
        if let Some(side)=&manifest.sidecar_group{group_summary(side,true,route)?;}
        let all=member_census(manifest.data_group.members.iter().chain(manifest.sidecar_group.iter().flat_map(|g|g.members.iter())).collect())?;
        ensure!(!all.is_empty()&&all.len()<=MAX_HELD_MEMBERS&&expected_members.is_none_or(|n|n==all.len()),"P5 held member budget");
        let names: BTreeSet<_>=all.iter().map(|m|m.relative_path.clone()).collect();
        let mut dir_names=BTreeSet::new();
        let cl=ChunkLimits{max_object_bytes:lim.max_wire_bytes,max_part_bytes:lim.max_part_bytes,max_parts:lim.max_data_parts,max_name_bytes:lim.max_name_bytes};
        for member in &all {
            if matches!(member.role,PhysicalMemberRole::CommitMarker|PhysicalMemberRole::SidecarCommitMarker){
                let cap=match &route.explicit()?.format{ExternalChunkFormat::RcloneChunker{..}=>cloudsync_base::large_file_chunk::RCLONE_META_READ_MAX as u64,ExternalChunkFormat::OpenListFolder{..}=>1};
                ensure!((1..=cap).contains(&member.bytes),"P5 held marker read bound");
            }
            let pieces:Vec<_>=member.relative_path.split('/').collect();
            ensure!((1..=2).contains(&pieces.len())&&pieces.iter().all(|c|!c.is_empty()),"P5 member depth");
            for part in &pieces {cl.leaf(part)?;}
            if pieces.len()==2{dir_names.insert(pieces[0].to_owned());}
        }
        ensure!(dir_names.iter().all(|d|!names.contains(d))&&dir_names.len()<=2,"P5 file/dir collision");
        let root=RootLease::open(path)?;let root_id=security::identity(path,true)?;
        exact_tree(path,&dir_names,&names)?;
        let mut dirs=BTreeMap::new();
        for dir in dir_names {let p=path.join(&dir);let lease=RootLease::open(&p)?;dirs.insert(dir,(lease,security::identity(&p,true)?));}
        let mut files=BTreeMap::new();
        for member in all {
            let p=path.join(&member.relative_path);security::ordinary(&p,false)?;
            let f=OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000).open(&p)?;
            security::private_file_locked(&f)?;security::locked_path_matches(&f,&p)?;
            ensure!(security::locked_id(&f)?==member.win32_file_id&&f.metadata()?.len()==member.bytes,"P5 held member ID/extent differs");
            files.insert(member.relative_path.clone(),HeldMember{file:f,path:p,record:(*member).clone()});
        }
        let held=Self{path:path.to_owned(),root,root_id,dirs,files,manifest,sealed,outcome,retired:std::cell::Cell::new(false)};
        held.verify()?;Ok(held)
    }
    fn verify(&self)->Result<()> {
        ensure!(!self.retired.get(),"P5 held membership retired");
        let r=self.verify_inner();if r.is_err(){self.retired.set(true);}r
    }
    fn verify_inner(&self)->Result<()> {
        self.root.verify()?;ensure!(security::identity(&self.path,true)?==self.root_id,"P5 root ID changed");
        for (name,(lease,id)) in &self.dirs {lease.verify()?;ensure!(security::identity(&self.path.join(name),true)?==*id,"P5 directory ID changed");}
        for member in self.files.values(){
            security::private_file_locked(&member.file)?;security::locked_path_matches(&member.file,&member.path)?;
            ensure!(security::locked_id(&member.file)?==member.record.win32_file_id&&member.file.metadata()?.len()==member.record.bytes,"P5 retained member identity/extent");
        }
        exact_tree(&self.path,&self.dirs.keys().cloned().collect(),&self.files.keys().cloned().collect())
    }
    // Calls the unchanged P5 full independent importer while all members and
    // folders remain held. Its full read/EOF/hash and receipt checks supply
    // bytes proof; FileID/extent alone above never does. The scratch output
    // is explicitly private and newly created; no published output/baseline.
    fn observe_import(&self,route:&StreamingRouteV4,logical_id:&str,output:&Path,codec:&LargeChunkManifestCodecV4,
        content_key:Option<&ContentKeyMaterial<'_>>)->Result<(StreamingLayoutV4,File,RootLease,String)>{
        let r=(||->Result<_>{
            self.verify()?;
            let parent=output.parent().context("P5 private output parent")?;
            ensure!(!parent.starts_with(&self.path)&&!self.path.starts_with(parent),"P5 private output overlaps group");
            let scratch=RootLease::open(parent)?;
            ensure!(fs::symlink_metadata(output).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"P5 private output occupied");
            let m=&self.manifest;
            let actual=import_large_streaming_logical(&self.path,&m.logical_name,output,m.transform.clone(),content_key,&m.split_mode,
                Some(m.logical_bytes),Some(&m.logical_blake3),Some((self.sealed,codec)),LargeScaleLimits::standard_large())?;
            self.verify()?;scratch.verify()?;
            let held=OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000).open(output)?;
            ensure!(actual.output_path==output,"P5 private output path differs");
            held_output_hash(&held,output,&scratch,&actual.output_win32_file_id,actual.logical_bytes,&m.logical_blake3)?;
            let layout=candidate_from_p5_outcome(route,&m.binding,&m.repo_id,&m.logical_name,logical_id,m.logical_bytes,&m.logical_blake3,
                &m.transform,self.outcome.context("P5 actual export required for first candidate")?,&actual,codec)?;
            self.verify()?;scratch.verify()?;Ok((layout,held,scratch,actual.output_win32_file_id))
        })();if r.is_err(){self.retired.set(true);}r
    }
}
// Current read-only membership qualification, independent of the historical
// importer and without writing a scratch output. Every retained member is
// fully hashed while held no-write/delete. The sealed manifest/census is
// authoritative only under the already-authenticated committed row.
pub fn with_current_manifest_proof<T>(path:&Path,route:&StreamingRouteV4,binding:&Binding,repo:&str,row:&FirstRowV4,
    transform:&CombinedTransformSpec,sealed:&[u8],codec:&LargeChunkManifestCodecV4,
    use_proof:impl FnOnce(&LargeChunkManifestV4,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    let limits=LargeScaleLimits::standard_large();let manifest=codec.open(sealed,limits)?;
    ensure!(manifest.binding==*binding&&manifest.repo_id==repo&&manifest.proposal_id==row.proposal_id&&
        manifest.logical_name==row.path&&manifest.logical_bytes==row.logical_bytes&&manifest.logical_blake3==row.logical_digest&&
        manifest.transform==*transform&&manifest.split_mode==LargeSplitMode::Explicit(route.explicit()?.clone())&&
        blake3::hash(sealed).to_hex().as_str()==row.sealed_manifest_digest,"V4 current manifest/catalog association");
    let held=HeldP5Members::acquire_manifest(path,route,manifest,sealed,None,None)?;
    let m=&held.manifest;
    let expected=member_census(m.data_group.members.iter().chain(m.sidecar_group.iter().flat_map(|g|g.members.iter())).collect())?;
    ensure!(evidence_digest("CS/V4 historical P5 member census v1",&expected)?==row.physical_census_digest,
        "V4 current authenticated census differs");
    held.verify()?;let mut buf=vec![0;64*1024];
    for member in held.files.values(){
        let mut f=&member.file;f.seek(SeekFrom::Start(0))?;
        let mut left=member.record.bytes;let mut h=blake3::Hasher::new();
        while left>0{let n=left.min(buf.len() as u64) as usize;f.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
        ensure!(f.read(&mut [0])?==0&&h.finalize().to_hex().as_str()==member.record.blake3,"V4 current held member full digest/EOF differs");
    }
    held.verify()?;let out=use_proof(m,&||held.verify())?;held.verify()?;Ok(out)
}
pub struct ManifestGroupRef<'a>{
    #[doc(hidden)] pub path:&'a Path,#[doc(hidden)] pub row:&'a FirstRowV4,#[doc(hidden)] pub transform:&'a CombinedTransformSpec,#[doc(hidden)] pub sealed:&'a [u8],
}
// Flat heap-backed multi-generation membership holder (O(1) stack frames across
// 1..=8 generations while keeping every physical chunk handle locked together).
pub fn with_current_manifest_proofs_batch<T>(route:&StreamingRouteV4,binding:&Binding,repo:&str,
    groups:&[ManifestGroupRef<'_>],codec:&LargeChunkManifestCodecV4,
    use_proofs:impl FnOnce(&[&LargeChunkManifestV4],&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    let limits=LargeScaleLimits::standard_large();
    let mut held_groups=Vec::with_capacity(groups.len());
    let mut buf=vec![0;64*1024];
    for item in groups{
        let manifest=codec.open(item.sealed,limits)?;
        ensure!(manifest.binding==*binding&&manifest.repo_id==repo&&manifest.proposal_id==item.row.proposal_id&&
            manifest.logical_name==item.row.path&&manifest.logical_bytes==item.row.logical_bytes&&
            manifest.logical_blake3==item.row.logical_digest&&manifest.transform==*item.transform&&
            manifest.split_mode==LargeSplitMode::Explicit(route.explicit()?.clone())&&
            blake3::hash(item.sealed).to_hex().as_str()==item.row.sealed_manifest_digest,
            "V4 batch current manifest/catalog association");
        let held=HeldP5Members::acquire_manifest(item.path,route,manifest,item.sealed,None,None)?;
        let m=&held.manifest;
        let expected=member_census(m.data_group.members.iter().chain(m.sidecar_group.iter().flat_map(|g|g.members.iter())).collect())?;
        ensure!(evidence_digest("CS/V4 historical P5 member census v1",&expected)?==item.row.physical_census_digest,
            "V4 batch current authenticated census differs");
        held.verify()?;
        for member in held.files.values(){
            let mut f=&member.file;f.seek(SeekFrom::Start(0))?;
            let mut left=member.record.bytes;let mut h=blake3::Hasher::new();
            while left>0{let n=left.min(buf.len() as u64) as usize;f.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
            ensure!(f.read(&mut [0])?==0&&h.finalize().to_hex().as_str()==member.record.blake3,"V4 batch held member full digest/EOF differs");
        }
        held.verify()?;
        held_groups.push(held);
    }
    let manifests:Vec<&LargeChunkManifestV4>=held_groups.iter().map(|h|&h.manifest).collect();
    let recheck=||->Result<()>{for h in &held_groups{h.verify()?;}Ok(())};
    recheck()?;let out=use_proofs(&manifests,&recheck)?;recheck()?;Ok(out)
}
// A cold read never reconstructs historical ExportOutcome or its receipt.
// It opens the actual sealed manifest and verifies current independent members
// against the authenticated catalog row, then independently decodes to fresh output.
pub fn with_cold_verified_read<T>(path:&Path,route:&StreamingRouteV4,binding:&Binding,repo:&str,row:&FirstRowV4,
    transform:&CombinedTransformSpec,sealed:&[u8],codec:&LargeChunkManifestCodecV4,output:&Path,
    content_key:Option<&ContentKeyMaterial<'_>>,verify:impl FnOnce(&ImportReceipt,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    let limits=LargeScaleLimits::standard_large();let manifest=codec.open(sealed,limits)?;
    ensure!(manifest.binding==*binding&&manifest.repo_id==repo&&manifest.proposal_id==row.proposal_id&&
        manifest.logical_name==row.path&&manifest.logical_bytes==row.logical_bytes&&manifest.logical_blake3==row.logical_digest&&
        manifest.transform==*transform&&manifest.split_mode==LargeSplitMode::Explicit(route.explicit()?.clone())&&
        blake3::hash(sealed).to_hex().as_str()==row.sealed_manifest_digest,"V4 cold manifest/catalog association");
    let held=HeldP5Members::acquire_manifest(path,route,manifest,sealed,None,None)?;
    let m=&held.manifest;
    let expected=member_census(m.data_group.members.iter().chain(m.sidecar_group.iter().flat_map(|g|g.members.iter())).collect())?;
    ensure!(evidence_digest("CS/V4 historical P5 member census v1",&expected)?==row.physical_census_digest,
        "cold authenticated physical census differs");
    let parent=output.parent().context("V4 cold output parent")?;
    ensure!(!parent.starts_with(path)&&!path.starts_with(parent)&&parent.canonicalize()?==parent&&
        fs::symlink_metadata(output).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"V4 cold output scope/occupied");
    let scratch=RootLease::open(parent)?;held.verify()?;
    let actual=import_large_streaming_logical(path,&row.path,output,m.transform.clone(),content_key,&m.split_mode,
        Some(row.logical_bytes),Some(&row.logical_digest),Some((sealed,codec)),limits)?;
    let actual_members=member_census(actual.physical_members.iter().collect())?;
    ensure!(actual_members==expected&&actual.physical_members_total==expected.len()&&actual.logical_bytes==row.logical_bytes&&
        actual.logical_blake3==row.logical_digest&&actual.logical_name==row.path&&actual.output_path==output,
        "V4 cold independent logical/physical readback differs");
    let f=OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000).open(output)?;
    held_output_hash(&f,output,&scratch,&actual.output_win32_file_id,row.logical_bytes,&row.logical_digest)?;
    let check=||->Result<()>{held.verify()?;held_output_check(&f,output,&scratch,&actual.output_win32_file_id,row.logical_bytes)};
    check()?;let result=verify(&actual,&check)?;check()?;Ok(result)
}
// Retain the same actual member/file/root leases across the complete caller
// transaction. The candidate shape alone is not authority; the caller must
// hold current selected source, durable pending intent and repository lock.
pub fn with_observed_first_candidate<T>(path:&Path,route:&StreamingRouteV4,binding:&Binding,repo:&str,
    logical_path:&str,logical_id:&str,revision:u64,expected_bytes:u64,expected_digest:&str,
    transform:&CombinedTransformSpec,outcome:&ExportOutcome,codec:&LargeChunkManifestCodecV4,
    output:&Path,content_key:Option<&ContentKeyMaterial<'_>>,
    commit:impl FnOnce(&StreamingCatalogWireV4,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    let held=HeldP5Members::acquire(path,route,binding,repo,logical_path,expected_bytes,expected_digest,transform,outcome,codec)?;
        // The caller holds exact immutable members across admission. Independently
    // decode all content into a bounded hash sink; a scratch logical copy is
    // neither an actual destination nor necessary for this proof.
    let scratch=RootLease::open(output.parent().context("P5 proof scratch parent")?)?;
    ensure!(fs::symlink_metadata(output).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"P5 proof output occupied");
    held.verify()?;scratch.verify()?;
    let m=&held.manifest;
    let facts=crate::large_file_streaming_chunk::verify_large_streaming_logical(
        &held.path,&m.logical_name,m.transform.clone(),content_key,&m.split_mode,m.logical_bytes,
        &m.logical_blake3,(held.sealed,codec),LargeScaleLimits::standard_large())?;
    let observed=candidate_from_p5_verification(route,binding,repo,logical_path,logical_id,expected_bytes,
        expected_digest,transform,outcome,&facts,codec)?;
    held.verify()?;scratch.verify()?;
    let mut candidate=StreamingCatalogWireV4::fresh(route.clone(),binding.clone(),repo.to_owned(),revision)?;
    candidate.generation=1;
    candidate.entries.push(EntryV4{logical_id:logical_id.to_owned(),path:logical_path.to_owned(),object_generation:1,
        prior_catalog_generation:0,committed_catalog_generation:1,layout:EntryLayoutV4::StreamingV4{observed}});
    candidate.canonical_wire()?;
    let check=||->Result<()>{held.verify()?;scratch.verify()};
    check()?;let value=commit(&candidate,&check)?;check()?;Ok(value)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{large_file_streaming_chunk::{export_large_streaming_prepared,PreparedStreamingProposal,FaultInjection},repository_key_codec::PublicParameters};
    use std::io::Write;
    #[test]
    fn streaming_v4_same_id_size_output_requires_full_digest()->Result<()>{
        let root=std::env::temp_dir().canonicalize()?.join(format!("v4h-{}",&uuid::Uuid::new_v4().simple().to_string()[..12]));
        security::create_private(&root)?;let root=root.canonicalize()?;let lease=RootLease::open(&root)?;
        let path=root.join("output.bin");let mut f=security::open_move_locked(&path,true)?;
        f.write_all(b"abcd")?;f.sync_all()?;drop(f);let original=OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000).open(&path)?;let old_id=security::locked_id(&original)?;drop(original);
        let mut f=OpenOptions::new().write(true).open(&path)?;f.write_all(b"efgh")?;f.sync_all()?;drop(f);
        let held=OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000).open(&path)?;
        let id=security::locked_id(&held)?;assert_eq!(id,old_id);
        assert!(held_output_hash(&held,&path,&lease,&id,4,&blake3::hash(b"abcd").to_hex().to_string()).is_err());
        held_output_hash(&held,&path,&lease,&id,4,&blake3::hash(b"efgh").to_hex().to_string())
    }
    #[test]
    fn streaming_v4_held_p5_split_members_remain_current_during_import() -> Result<()> {
        let root=std::env::temp_dir().canonicalize()?.join(format!("v4m-{}",&uuid::Uuid::new_v4().simple().to_string()[..12]));
        security::create_private(&root)?;let lease=RootLease::open(&root)?;
        let src=root.join("s");let dest=root.join("d");let journal=root.join("j");let scratch=root.join("i");
        for p in [&src,&dest,&journal,&scratch]{security::create_private(p)?;}
        let source=src.join("sample.bin");let mut f=security::open_move_locked(&source,true)?;
        let block=vec![0x35u8;64*1024];let mut hash=blake3::Hasher::new();
        for _ in 0..64{f.write_all(&block)?;hash.update(&block);}f.write_all(&[0x7b])?;hash.update(&[0x7b]);f.sync_all()?;drop(f);
        let expected=hash.finalize().to_hex().to_string();let bytes=4*1024*1024+1;
        let route=StreamingRouteV4::FreshLocalStreaming{split:LargeSplitConfig{format:ExternalChunkFormat::rclone_default(None),
            threshold_bytes:4*1024*1024,part_bytes:4*1024*1024}};
        let split=LargeSplitMode::Explicit(route.explicit()?.clone());let binding=Binding::new("local","fixture","root").unwrap();
        let repo="a".repeat(64);let params=PublicParameters::generate(1)?;
        let codec=LargeChunkManifestCodecV4::new("synthetic-v4-held-members",&params,&binding,&repo)?;
        let transform=CombinedTransformSpec::default();
        let proposal=PreparedStreamingProposal::reserve()?;let expected_proposal=proposal.id().to_owned();
        let outcome=export_large_streaming_prepared(&source,"sample.bin",&dest,&journal,transform.clone(),None,&split,
            LargeScaleLimits::standard_large(),Some((&binding,&repo,&codec)),FaultInjection::None,proposal)?;
        assert_eq!(committed_receipt(&outcome)?.proposal_id,expected_proposal);
        let held=HeldP5Members::acquire(&dest,&route,&binding,&repo,"sample.bin",bytes,&expected,&transform,&outcome,&codec)?;
        assert_eq!(held.files.len(),3);
        let member=held.files.values().next().unwrap();assert!(OpenOptions::new().write(true).open(&member.path).is_err());
        let output=scratch.join("readback.bin");let(layout,output_hold,output_root,output_id)=held.observe_import(&route,&"b".repeat(64),&output,&codec,None)?;
        assert_eq!(layout.logical_bytes,bytes);assert_eq!(layout.logical_digest,expected);
        assert_eq!(blake3::hash(&fs::read(&output)?).to_hex().to_string(),expected);held.verify()?;
        assert!(OpenOptions::new().write(true).open(&output).is_err());
        held_output_check(&output_hold,&output,&output_root,&output_id,bytes)?;drop(output_hold);drop(output_root);drop(held);
        let second=scratch.join("candidate.bin");
        let row=with_observed_first_candidate(&dest,&route,&binding,&repo,"sample.bin",&"b".repeat(64),1,bytes,&expected,
            &transform,&outcome,&codec,&second,None,|candidate,verify|{
                verify()?;let row=candidate.first_row_scope()?;
                assert_eq!(row.proposal_id,expected_proposal);assert_eq!(row.storage_id,storage_id(&row.logical_id,&expected_proposal));
                verify()?;Ok(row)
            })?;
        assert_eq!(row.logical_digest,expected);assert!(!second.exists(),"candidate verify must not materialize logical output");
        let held=HeldP5Members::acquire(&dest,&route,&binding,&repo,"sample.bin",bytes,&expected,&transform,&outcome,&codec)?;
        // A separate unexpected own fixture leaf invalidates the whole census.
        let extra=dest.join("extra.bin");let mut extra_file=OpenOptions::new().write(true).create_new(true).open(&extra)?;
        extra_file.write_all(b"unrecognized")?;extra_file.sync_all()?;drop(extra_file);
        assert!(held.verify().is_err());assert!(held.retired.get());
        assert!(HeldP5Members::acquire(&dest,&route,&binding,&repo,"sample.bin",bytes,&expected,&transform,&outcome,&codec).is_err());
        lease.verify()?;Ok(())
    }
}
