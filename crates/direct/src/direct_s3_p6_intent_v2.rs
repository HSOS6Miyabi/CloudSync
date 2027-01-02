//! Staged P6 v2-only retained first-dispatch intent. Unregistered until the
//! real E session/store and SQL phase-3 caller are integrated. The private typed
//! constructors are for the actual parent Pack/Split staging paths, not caller
//! bytes, serialized receipts, or a replacement for the existing v1 journal.
use super::*;
use crate::direct::direct_processor_catalog::catalog_v2::{ArmedV2,DispatchArmedV2};
use cloudsync_base::managed_local_security as security;
use std::{fs::File,io::{Seek,SeekFrom},os::windows::fs::{MetadataExt,OpenOptionsExt}};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};

const FIRST_INTENT:&str="v2-dispatch-intent.json";
const MAX_INTENT:u64=1024*1024;
const NO_RECALL:u32=0x00100000;
const BAD_ATTRS:u32=0x400|0x1000|0x40000|0x400000;
fn resident(m:&fs::Metadata)->Result<()> {ensure!(m.file_attributes()&BAD_ATTRS==0&&!m.file_type().is_symlink(),"v2 P6 intent not ordinary resident");Ok(())}

// The original first-dispatch intent and its journal directory stay held
// against delete/rename and the intent file also against writes. No public
// constructor. E independently checks the same physical file before issuing
// its opaque witness, and SQL must commit phase 3 before any provider PUT.
pub(crate) struct P6V2PreparedIntent{
    operation:String,plan_digest:String,repository_id:String,session_fid:String,
    session_path:PathBuf,dir:File,dir_path:PathBuf,dir_id:String,file:File,path:PathBuf,
    relative:String,fid:String,raw:Vec<u8>,digest:String,
}
impl P6V2PreparedIntent{
    pub(super) fn create_pack(armed:&ArmedV2<'_, '_, '_>,intent:&PackJournalIntent)->Result<Self>{
        let created=armed.created_witness();
        ensure!(created.kind()=="pack"&&intent.schema==1&&intent.reference_schema==armed.pack_reference_schema()&&intent.repo_id==created.repository_id()
            &&intent.expected_predecessor.is_none()&&intent.next_generation==1&&intent.packs.len()==1
            &&(2..=8).contains(&intent.entries.len())&&intent.held_singleton_paths.is_empty()
            &&valid_hex64(&intent.sealed_manifest_digest)&&intent.sealed_manifest_bytes>0,
            "v2 P6 Pack first-generation intent shape refused");
        Self::create(armed,"s3-data-pack-journal",serde_json::to_vec_pretty(intent)?)
    }
    pub(super) fn create_split(armed:&ArmedV2<'_, '_, '_>,intent:&SplitJournalIntent)->Result<Self>{
        let created=armed.created_witness();
        ensure!(created.kind()=="split"&&intent.schema==1&&intent.generation==1
            &&created.logical().rsplit('/').next()==Some(intent.logical_name.as_str())&&intent.logical_bytes>0&&valid_hex64(&intent.logical_blake3)
            &&intent.envelope_digest.is_empty()&&intent.envelope_bytes==0
            &&(armed.crypt_split_recipe().is_some()||intent.members.len()<=256),"v2 P6 Split first-generation intent shape refused");
        let(wire_name,wire_bytes,primary_parts)=armed.split_wire_geometry()?;
        let Some(cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Configured{part_bytes,..})=armed.split_setting() else{bail!("v2 Split exact planned part extent absent")};
        let limits=LargeScaleLimits::standard_large();
        let shape=cloudsync_base::large_file_chunk::plan_rclone(&wire_name,wire_bytes,part_bytes,&cloudsync_base::large_file_chunk::RcloneFormat::default(),true,false,None,
            cloudsync_base::large_file_chunk::WireHashes::default(),cloudsync_base::large_file_chunk::Limits{
                max_object_bytes:limits.max_wire_bytes,max_part_bytes:limits.max_part_bytes,max_parts:limits.max_data_parts,max_name_bytes:limits.max_name_bytes})?;
        ensure!(shape.parts().len()==primary_parts as usize&&shape.markers().len()==1&&intent.members.len()==primary_parts as usize+1+usize::from(armed.zstd_split_recipe().is_some()),
            "v2 actual P6 Split primary/marker census mismatch");
        let mut parts=intent.members.iter().filter(|p|p.role==PhysicalMemberRole::DataChunk).collect::<Vec<_>>();
        parts.sort_by_key(|p|(p.offset_in_wire,p.index));ensure!(parts.len()==primary_parts as usize,"v2 actual primary Split count mismatch");
        for(i,(p,expect))in parts.iter().zip(shape.parts()).enumerate(){
            ensure!(p.index==Some(i as u32)&&p.relative_path==expect.path&&p.offset_in_wire==expect.offset&&p.bytes==expect.size
                &&valid_hex64(&p.blake3)&&p.etag.is_empty(),"v2 actual staged primary Split geometry mismatch");
        }
        let markers=intent.members.iter().filter(|p|p.role==PhysicalMemberRole::CommitMarker).collect::<Vec<_>>();
        ensure!(markers.len()==1&&markers[0].relative_path==shape.markers()[0].path&&markers[0].relative_path==wire_name
            &&markers[0].index.is_none()&&markers[0].offset_in_wire==wire_bytes
            &&markers[0].bytes==shape.markers()[0].bytes.len() as u64&&markers[0].bytes>0&&markers[0].bytes<=64*1024&&valid_hex64(&markers[0].blake3)&&markers[0].etag.is_empty(),
            "v2 actual staged Split commit marker mismatch");
        if let Some(recipe)=armed.zstd_split_recipe(){
            let side=intent.members.iter().filter(|m|m.role==PhysicalMemberRole::SidecarPlain).collect::<Vec<_>>();
            ensure!(side.len()==1&&side[0].relative_path==recipe.sidecar_name()&&side[0].index==Some(0)
                &&side[0].offset_in_wire==0&&side[0].bytes==recipe.sidecar_bytes()
                &&side[0].blake3==recipe.sidecar_blake3()&&side[0].etag.is_empty(),
                "v2 Zstd actual staged sidecar seal/geometry mismatch");
        }
        Self::create(armed,"s3-data-split-journal",serde_json::to_vec_pretty(intent)?)
    }
    fn create(armed:&ArmedV2<'_, '_, '_>,role:&str,raw:Vec<u8>)->Result<Self>{
        armed.verify()?;let created=armed.created_witness();created.verify_current()?;
        ensure!(!raw.is_empty()&&raw.len() as u64<=MAX_INTENT,"v2 P6 original intent byte bound");
        let session_path=created.session_path().to_owned();let session_fid=created.session_fid().to_owned();
        let dir_path=session_path.join(role);security::create_private(&dir_path)?;
        let dir=cloudsync_base::model::ordinary_directory_lease(&dir_path)?;
        let dir_id=cloudsync_base::model::ordinary_handle_identity(&dir,true)?;
        ensure!(security::identity(&dir_path,true)?==dir_id,"v2 P6 journal directory identity changed");
        let path=dir_path.join(FIRST_INTENT);
        let mut writer=security::create_direct_s3_p6_v2_retained_child(&path)?;
        let fid=security::locked_id(&writer)?;security::private_file_locked(&writer)?;
        security::locked_path_matches(&writer,&path)?;ensure!(writer.metadata()?.len()==0,"v2 P6 new intent extent");
        writer.write_all(&raw)?;writer.sync_all()?;drop(writer);
        // Reopen read-only against all later write/delete and require the exact
        // created FID and complete data before permitting witness issuance.
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|NO_RECALL).open(&path)?;
        let digest=hash_bytes(&raw);
        let out=Self{operation:created.operation().to_owned(),plan_digest:created.plan_digest().to_owned(),
            repository_id:created.repository_id().to_owned(),session_fid,session_path,dir,dir_path,dir_id,
            file,path,relative:format!("{role}/{FIRST_INTENT}"),fid,raw,digest};
        out.verify_before_dispatch()?;created.verify_current()?;armed.verify()?;Ok(out)
    }
    pub(crate) fn operation(&self)->&str{&self.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.plan_digest}
    pub(crate) fn repository_id(&self)->&str{&self.repository_id}
    pub(crate) fn session_fid(&self)->&str{&self.session_fid}
    pub(crate) fn intent_relative_path(&self)->&str{&self.relative}
    pub(crate) fn intent_fid(&self)->&str{&self.fid}
    pub(crate) fn intent_bytes(&self)->u64{self.raw.len() as u64}
    pub(crate) fn intent_digest(&self)->&str{&self.digest}
    pub(super) fn verify_gate(&self,gate:&DispatchArmedV2<'_, '_, '_>)->Result<()>{
        self.verify_before_dispatch()?;
        gate.verify_intent_reference(self.operation(),self.plan_digest(),self.repository_id(),self.session_fid(),
            self.intent_relative_path(),self.intent_fid(),self.intent_bytes(),self.intent_digest())
    }
    pub(crate) fn verify_before_dispatch(&self)->Result<()>{
        security::private_dir(&self.session_path)?;security::private_dir(&self.dir_path)?;
        ensure!(security::identity(&self.session_path,true)?==self.session_fid
            &&self.dir_path.parent()==Some(self.session_path.as_path())
            &&cloudsync_base::model::ordinary_handle_identity(&self.dir,true)?==self.dir_id
            &&security::identity(&self.dir_path,true)?==self.dir_id,"v2 retained P6 journal/session drift");
        let m=fs::symlink_metadata(&self.path)?;resident(&m)?;resident(&self.file.metadata()?)?;
        security::private_file_locked(&self.file)?;security::locked_path_matches(&self.file,&self.path)?;
        ensure!(m.is_file()&&m.len()==self.intent_bytes()&&self.file.metadata()?.len()==m.len()
            &&security::locked_id(&self.file)?==self.fid&&security::identity(&self.path,false)?==self.fid,
            "v2 retained P6 intent identity/extent drift");
        let mut held=self.file.try_clone()?;held.seek(SeekFrom::Start(0))?;
        let mut raw=Vec::new();held.take(MAX_INTENT+1).read_to_end(&mut raw)?;
        security::locked_path_matches(&self.file,&self.path)?;
        ensure!(raw==self.raw&&hash_bytes(&raw)==self.digest&&self.file.metadata()?.len()==self.intent_bytes(),
            "v2 retained P6 intent byte/digest drift");Ok(())
    }
}

// Subsequent files are CREATE_NEW receipts in the same held private journal.
// No replacement of the original first-dispatch intent and no legacy cleanup.
// A typed stage may only create the exact next retained leaf after the actual
// SQLite DISPATCH_ARMED gate. The eventual verified-publication issuer must
// additionally authenticate current remote head/data/receipt and held source.
const PACK_RECEIPTS:&[&str]=&["active-pack-body-receipt.json","active-manifest-receipt.json",
    "active-head-dispatched.marker","active-head-receipt.json","latest-baseline.json"];
const SPLIT_RECEIPTS:&[&str]=&["active-split-intent.json","active-split-parts-receipt.json",
    "active-split-head-receipt.json","latest-split-baseline.json"];

pub(crate) struct P6V2RetainedFile{file:File,path:PathBuf,relative:String,fid:String,raw:Vec<u8>,digest:String}
impl P6V2RetainedFile{
    pub(crate) fn relative_path(&self)->&str{&self.relative}
    pub(crate) fn fid(&self)->&str{&self.fid}
    pub(crate) fn bytes(&self)->u64{self.raw.len() as u64}
    pub(crate) fn digest(&self)->&str{&self.digest}
    fn verify(&self)->Result<()>{
        let m=fs::symlink_metadata(&self.path)?;resident(&m)?;resident(&self.file.metadata()?)?;
        security::private_file_locked(&self.file)?;security::locked_path_matches(&self.file,&self.path)?;
        ensure!(m.is_file()&&m.len()==self.bytes()&&self.file.metadata()?.len()==m.len()
            &&security::locked_id(&self.file)?==self.fid&&security::identity(&self.path,false)?==self.fid,
            "v2 retained P6 receipt identity/extent drift");
        let mut held=self.file.try_clone()?;held.seek(SeekFrom::Start(0))?;
        let mut raw=Vec::new();held.take(MAX_INTENT+1).read_to_end(&mut raw)?;
        security::locked_path_matches(&self.file,&self.path)?;
        ensure!(raw==self.raw&&hash_bytes(&raw)==self.digest&&self.file.metadata()?.len()==self.bytes(),
            "v2 retained P6 receipt bytes changed");Ok(())
    }
}

pub(crate) struct P6V2RetainedReceipts{initial:P6V2PreparedIntent,files:Vec<P6V2RetainedFile>,kind:&'static str}
impl P6V2RetainedReceipts{
    pub(super) fn new(initial:P6V2PreparedIntent,gate:&DispatchArmedV2<'_, '_, '_>)->Result<Self>{
        initial.verify_gate(gate)?;
        let kind=match initial.relative.as_str(){
            "s3-data-pack-journal/v2-dispatch-intent.json"=>"pack",
            "s3-data-split-journal/v2-dispatch-intent.json"=>"split",
            _=>bail!("unknown v2 P6 retained journal role")};
        let out=Self{initial,files:Vec::new(),kind};out.verify_census()?;Ok(out)
    }
    fn roles(&self)->&[&str]{if self.kind=="pack"{PACK_RECEIPTS}else{SPLIT_RECEIPTS}}
    fn verify_census(&self)->Result<()>{
        self.initial.verify_before_dispatch()?;
        let mut expected=BTreeSet::from([FIRST_INTENT.to_owned()]);
        for (i,file) in self.files.iter().enumerate(){
            let leaf=self.roles().get(i).context("unexpected v2 receipt count")?;
            ensure!(file.path==self.initial.dir_path.join(leaf)&&file.path.parent()==Some(self.initial.dir_path.as_path())
                &&expected.insert((*leaf).to_owned()),"v2 receipt role drift");file.verify()?;
        }
        let mut observed=BTreeSet::new();
        for entry in fs::read_dir(&self.initial.dir_path)?{
            let e=entry?;ensure!(observed.len()<expected.len(),"extra v2 P6 retained journal child");
            let name=e.file_name().into_string().map_err(|_|anyhow::anyhow!("invalid v2 retained name"))?;
            ensure!(expected.contains(&name)&&observed.insert(name),"unknown v2 P6 retained child");
        }
        ensure!(observed==expected,"v2 retained journal missing child");Ok(())
    }
    // Only parent actual publication code calls this; leaf is matched against
    // the typed first-intent layout and exact sequence (no arbitrary path).
    pub(super) fn write_next<T:Serialize>(&mut self,gate:&DispatchArmedV2<'_, '_, '_>,leaf:&str,value:&T)->Result<String>{
        self.initial.verify_gate(gate)?;self.verify_census()?;
        ensure!(self.roles().get(self.files.len()).copied()==Some(leaf),"v2 P6 retained receipt order mismatch");
        let raw=serde_json::to_vec_pretty(value)?;ensure!(!raw.is_empty()&&raw.len() as u64<=MAX_INTENT,"v2 P6 receipt byte bound");
        let path=self.initial.dir_path.join(leaf);let mut writer=security::create_direct_s3_p6_v2_receipt_child(&path)?;
        let fid=security::locked_id(&writer)?;security::private_file_locked(&writer)?;
        security::locked_path_matches(&writer,&path)?;ensure!(writer.metadata()?.len()==0,"v2 new receipt extent");
        writer.write_all(&raw)?;writer.sync_all()?;drop(writer);
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|NO_RECALL).open(&path)?;
        let relative=format!("{}/{}",self.initial.relative.rsplit_once('/').context("v2 retained role")?.0,leaf);
        let digest=hash_bytes(&raw);let retained=P6V2RetainedFile{file,path,relative,fid,raw,digest:digest.clone()};
        retained.verify()?;self.files.push(retained);self.verify_census()?;self.initial.verify_gate(gate)?;Ok(digest)
    }
    pub(crate) fn initial(&self)->&P6V2PreparedIntent{&self.initial}
    pub(crate) fn files(&self)->&[P6V2RetainedFile]{&self.files}
    pub(crate) fn baseline(&self)->Result<&P6V2RetainedFile>{self.verify_complete()?;self.files.last().context("v2 baseline absent")}
    pub(crate) fn verify_session_census(&self,cold:bool)->Result<()>{
        self.verify_complete()?;ensure!(!cold||self.kind=="split","v2 Pack cold-output role refused");
        let journal=self.initial.dir_path.file_name().and_then(|n|n.to_str()).context("v2 journal role")?;
        let mut expected=BTreeSet::from([journal.to_owned()]);if cold{expected.insert("ordinary-processor-cold.bin".to_owned());}
        let mut observed=BTreeSet::new();
        for entry in fs::read_dir(&self.initial.session_path)?{
            let e=entry?;ensure!(observed.len()<expected.len(),"v2 P6 unknown session child; HOLD");
            let name=e.file_name().into_string().map_err(|_|anyhow::anyhow!("v2 invalid session name"))?;
            ensure!(expected.contains(&name)&&observed.insert(name.clone()),"v2 P6 unknown session child; HOLD");
            let m=fs::symlink_metadata(e.path())?;resident(&m)?;
            if name==journal{ensure!(m.is_dir()&&security::identity(&e.path(),true)?==self.initial.dir_id,"v2 journal role/FID changed");}
            else{ensure!(m.is_file(),"v2 cold output role changed");security::private_file(&e.path())?;}
        }
        ensure!(observed==expected,"v2 P6 session member absent");self.verify_complete()?;Ok(())
    }
    pub(crate) fn verify_complete(&self)->Result<()>{
        self.verify_census()?;ensure!(self.files.len()==self.roles().len(),"v2 P6 receipt sequence incomplete; HOLD");Ok(())
    }
}

// Parent P6 owns this one-shot state. The gate only appears after exact
// issuer append AND SQL transition; neither closure results nor serialized
// witness data can manufacture it. On failure all durable files remain.
pub(super) struct P6V2Mutation<'a,'w,'s>{
    armed:Option<ArmedV2<'a,'w,'s>>,gate:Option<DispatchArmedV2<'a,'w,'s>>,retained:Option<P6V2RetainedReceipts>,
}
impl<'a,'w,'s> P6V2Mutation<'a,'w,'s>{
    pub(super) fn new(armed:ArmedV2<'a,'w,'s>)->Self{Self{armed:Some(armed),gate:None,retained:None}}
    pub(super) fn start_pack(&mut self,intent:&PackJournalIntent)->Result<()>{
        let a=self.armed.as_ref().context("v2 Pack staging already consumed")?;
        let p=P6V2PreparedIntent::create_pack(a,intent)?;self.arm(p)
    }
    pub(super) fn start_split(&mut self,intent:&SplitJournalIntent)->Result<()>{
        let a=self.armed.as_ref().context("v2 Split staging already consumed")?;
        a.verify_split_preliminary(&intent.logical_name,intent.logical_bytes,&intent.logical_blake3)?;
        let p=P6V2PreparedIntent::create_split(a,intent)?;self.arm(p)
    }
    fn arm(&mut self,intent:P6V2PreparedIntent)->Result<()>{
        ensure!(self.gate.is_none()&&self.retained.is_none(),"v2 P6 dispatch already armed");
        let a=self.armed.take().context("v2 P6 initial arm consumed")?;
        let witness=a.created_witness().issue_p6_dispatch(&a,&intent)?;
        let gate=a.arm_dispatch(witness)?;
        let retained=P6V2RetainedReceipts::new(intent,&gate)?;
        self.gate=Some(gate);self.retained=Some(retained);Ok(())
    }
    pub(super) fn verify_for_put(&self)->Result<()>{
        let gate=self.gate.as_ref().context("v2 P6 first PUT without SQL DISPATCH_ARMED")?;
        let retained=self.retained.as_ref().context("v2 P6 retained intent absent")?;
        retained.initial.verify_gate(gate)?;retained.verify_census()
    }
    pub(super) fn write<T:Serialize>(&mut self,path:&Path,value:&T)->Result<String>{
        let gate=self.gate.as_ref().context("v2 P6 receipt without SQL gate")?;
        let retained=self.retained.as_mut().context("v2 P6 retained receipt state absent")?;
        ensure!(path.parent()==Some(retained.initial.dir_path.as_path()),"v2 P6 receipt outside held journal");
        let leaf=path.file_name().and_then(|p|p.to_str()).context("v2 P6 receipt leaf")?;
        retained.write_next(gate,leaf,value)
    }
    pub(super) fn finish(self)->Result<(DispatchArmedV2<'a,'w,'s>,P6V2RetainedReceipts)>{
        self.verify_for_put()?;
        let gate=self.gate.context("v2 P6 SQL gate absent")?;let retained=self.retained.context("v2 P6 receipts absent")?;
        retained.verify_complete()?;Ok((gate,retained))
    }
}
