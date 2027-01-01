//! Narrow native same-stage replacement candidate. No Win32 rename/ACL
//! algorithms live here; reuse the shared security and source proof APIs.
//! No file content is written, copied or unlinked. Scope caller owns a
//! durable shared state.db connection and must project the receipt to Index.
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize};
use std::{fs::{self,File,OpenOptions},os::windows::fs::{OpenOptionsExt,MetadataExt},path::{Path,PathBuf}};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_READ_ATTRIBUTES,FILE_LIST_DIRECTORY,
    FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,
};
use crate::{managed_local_security as security,model, native_replacement_journal::{ReplacementJournal,Phase}};
use cloudsync_transfer_io::source::{StableSource,ContentDigest};

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryWitness{path:String,id:String,acl:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileWitness{
    id:String,full_id:String,legacy_key:String,acl:String,bytes:u64,b3:String,
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
pub(crate) enum StageLocation{#[default] Work,TargetParent}
impl StageLocation{
    fn is_work(&self)->bool{*self==Self::Work}
    fn leaf(self,op:&str)->String{match self{
        Self::Work=>format!("upload-{op}"),
        Self::TargetParent=>format!(".cloudsync-localapply-stage-{op}.tmp"),
    }}
    fn path(self,target:&Path,work:&Path,stage_leaf:&str)->Result<PathBuf>{
        Ok(match self{Self::Work=>work.join(stage_leaf),
            Self::TargetParent=>target.parent().context("replacement stage parent missing")?.join(stage_leaf)})
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeReplacementIntent{
    version:u32,scope:String,op:String,target:String,
    #[serde(default,skip_serializing_if="StageLocation::is_work")] stage_location:StageLocation,
    root:DirectoryWitness,work:DirectoryWitness,parents:Vec<DirectoryWitness>,
    stage_leaf:String,quarantine_leaf:String,history_leaf:String,
    old:FileWitness,new:FileWitness,old_acl:security::HistoryAclTransition,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeReplacementReceipt{
    intent_b3:String,target:String,old_history_leaf:String,old_archived:FileWitness,new_visible:FileWitness,
}
fn present(p:&Path)->Result<bool>{
    match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}
}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn native_id(s:&str)->bool{s.split_once(':').is_some_and(|(v,i)|hex(v,16)&&hex(i,32))}
fn leaf(s:&str)->bool{model::valid_path(s)&&!s.contains('/')&&s.len()<=240}
fn utf8(p:&Path)->Result<String>{Ok(p.to_str().context("native replacement Unicode path unavailable")?.to_owned())}
fn ordinary_directory(p:&Path)->Result<File>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink()&&m.file_attributes()&0x400==0,"replacement directory is not ordinary");
    security::local_ntfs(p)?;
    let f=OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|0x00020000)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    ensure!(model::ordinary_handle_identity(&f,true)?==security::identity(p,true)?,
        "replacement directory handle/path generation mismatch");
    Ok(f)
}
impl DirectoryWitness{
    fn capture(p:&Path)->Result<Self>{
        let f=ordinary_directory(p)?;
        Ok(Self{path:utf8(p)?,id:model::ordinary_handle_identity(&f,true)?,
            acl:security::wps_replace_directory_acl(&f)?})
    }
    fn open(&self)->Result<File>{
        let p=Path::new(&self.path);let f=ordinary_directory(p)?;
        ensure!(model::ordinary_handle_identity(&f,true)?==self.id&&security::wps_replace_directory_acl(&f)?==self.acl,
            "replacement directory identity/ACL changed");
        Ok(f)
    }
}
impl FileWitness{
    fn observe(p:&Path,bytes:u64,b3:&str,prior_id:Option<&str>)->Result<Self>{
        ensure!(hex(b3,64),"invalid replacement B3");
        let held=StableSource::open(p)?;let f=held.open_reader()?;
        ensure!(held.len()==bytes&&prior_id.is_none_or(|k|held.legacy_file_key()==k),"replacement basis identity/length differs");
        let result=Self{id:security::locked_id(&f)?,full_id:security::full_file_identity_handle(&f)?,
            legacy_key:held.legacy_file_key().to_owned(),acl:security::acl_fingerprint_handle(&f)?,
            bytes,b3:b3.to_owned()};
        result.verify_handle(&f,&result.acl)?;
        held.verify_no_body_content(ContentDigest::new(bytes,blake3::Hash::from_hex(b3)?))?;
        result.verify_handle(&f,&result.acl)?;security::locked_path_matches(&f,p)?;
        Ok(result)
    }
    fn verify_handle(&self,f:&File,acl:&str)->Result<()>{
        ensure!(native_id(&self.full_id)&&security::locked_id(f)?==self.id
            &&security::full_file_identity_handle(f)?==self.full_id&&security::acl_fingerprint_handle(f)?==acl
            &&f.metadata()?.len()==self.bytes,"replacement native identity/ACL/extent differs");
        Ok(())
    }
    // Never read the body of a foreign same-name/same-byte candidate.
    fn acquire(&self,p:&Path,acl:&str,move_access:bool)->Result<(StableSource,File)>{
        let held=StableSource::open(p)?;
        let f=if move_access{security::open_history_move_file(p)?}else{held.open_reader()?};
        self.verify_handle(&f,acl)?;security::locked_path_matches(&f,p)?;
        ensure!(held.legacy_file_key()==self.legacy_key&&held.len()==self.bytes,"replacement source guard differs");
        held.verify_no_body_content(ContentDigest::new(self.bytes,blake3::Hash::from_hex(&self.b3)?))?;
        self.verify_handle(&f,acl)?;security::locked_path_matches(&f,p)?;
        Ok((held,f))
    }
    fn with_acl(&self,acl:&str)->Self{let mut out=self.clone();out.acl=acl.to_owned();out}
}
pub(crate) struct ReplacementPaths{target:PathBuf,stage:PathBuf,quarantine:PathBuf,archive:PathBuf}
impl NativeReplacementIntent{
    fn paths(&self,owner:&dyn Fn()->Result<()>)->Result<ReplacementPaths>{
        owner()?;
        ensure!(self.version==3&&hex(&self.scope,64)&&hex(&self.op,64)&&model::valid_path(&self.target)
            &&leaf(&self.stage_leaf)&&leaf(&self.quarantine_leaf)&&leaf(&self.history_leaf)
            &&self.stage_leaf==self.stage_location.leaf(&self.op)
            &&self.quarantine_leaf==format!("replace-quarantine-{}",self.op)
            &&self.history_leaf.starts_with("retired-")
            &&hex(self.history_leaf.strip_prefix("retired-").unwrap_or_default(),32)
            &&self.old.full_id!=self.new.full_id&&self.old.acl==self.new.acl
            &&self.old_acl.original_acl==self.old.acl,"unqualified replacement intent");
        self.root.open()?;self.work.open()?;
        let r=Path::new(&self.root.path);let w=Path::new(&self.work.path);
        ensure!(w.parent()==Some(r)&&w.file_name().and_then(|l|l.to_str())==Some(model::WORK),"replacement work scope changed");
        let target=r.join(self.target.replace('/',std::path::MAIN_SEPARATOR_STR));
        let mut chain=Vec::new();let mut cursor=r.to_owned();
        let parts=self.target.split('/').collect::<Vec<_>>();
        chain.push(DirectoryWitness::capture(r)?);
        for part in &parts[..parts.len()-1]{
            cursor.push(part);chain.push(DirectoryWitness::capture(&cursor)?);
        }
        ensure!(chain==self.parents&&target.parent()==Some(cursor.as_path()),"replacement target ancestry changed");
        ensure!(!target.starts_with(w),"replacement target is internal work path");
        let stage=self.stage_location.path(&target,w,&self.stage_leaf)?;
        let paths=ReplacementPaths{target,stage,quarantine:w.join(&self.quarantine_leaf),archive:w.join(&self.history_leaf)};
        ensure!(paths.stage!=paths.quarantine&&paths.stage!=paths.archive&&paths.quarantine!=paths.archive,"replacement names alias");
        Ok(paths)
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare(root:&Path,work:&Path,scope:&str,op:&str,target:&str,history_id:&str,
        old:&model::Entry,new:&model::Entry,expected_stage_full_id:&str,expected_stage_acl:&str,
        owner:&dyn Fn()->Result<()>)->Result<Self>{
        owner()?;
        ensure!(old.kind=="file"&&new.kind=="file"&&old.valid()&&new.valid()&&!old.same(new)
            &&!old.file_key.is_empty()&&hex(history_id,32)&&hex(scope,64)&&hex(op,64)&&model::valid_path(target),
            "replacement requires distinct existing ordinary file and actual committed basis");
        let root=root.canonicalize()?;let work=work.canonicalize()?;
        let target_path=root.join(target.replace('/',std::path::MAIN_SEPARATOR_STR));
        ensure!(target_path.canonicalize()?==target_path,"replacement target path spelling changed");
        let mut parents=vec![DirectoryWitness::capture(&root)?];let mut cursor=root.clone();
        let parts=target.split('/').collect::<Vec<_>>();
        for part in &parts[..parts.len()-1]{cursor.push(part);parents.push(DirectoryWitness::capture(&cursor)?);}
        let stage_leaf=format!("upload-{op}");let quarantine_leaf=format!("replace-quarantine-{op}");let history_leaf=format!("retired-{history_id}");
        let stage=work.join(&stage_leaf);
        ensure!(!present(&work.join(&quarantine_leaf))?&&!present(&work.join(&history_leaf))?,"replacement private namespace occupied");
        let old_file=FileWitness::observe(&target_path,old.size,&old.hash,Some(&old.file_key))?;
        let new_file=FileWitness::observe(&stage,new.size,&new.hash,None)?;
        // Narrow first production qualification: preserve exact old ACL,
        // no arbitrary new-stage security rewrite. Unknown/different ACL is
        // HOLD, no silent fallback to copying.
        ensure!(new_file.full_id==expected_stage_full_id&&new_file.acl==expected_stage_acl
            &&old_file.acl==new_file.acl&&old_file.full_id!=new_file.full_id,
            "replacement stage owner or exact old/new ACL is not qualified");
        let (held,f)=old_file.acquire(&target_path,&old_file.acl,true)?;
        let old_acl=security::history_acl_plan(&f)?;
        held.verify_unchanged()?;
        let intent=Self{version:3,scope:scope.into(),op:op.into(),target:target.into(),
            root:DirectoryWitness::capture(&root)?,work:DirectoryWitness::capture(&work)?,parents,
            stage_location:StageLocation::Work,stage_leaf,quarantine_leaf,history_leaf,old:old_file,new:new_file,old_acl};
        intent.paths(owner)?;
        Ok(intent)
    }
    fn intent_b3(&self)->Result<String>{Ok(blake3::hash(&serde_json::to_vec(self)?).to_hex().to_string())}
    /// Bounded replacement state machine. No content copies, no deletes, no
    /// rollback onto a potentially user-created replacement. Each destructive
    /// edge is armed durably before dispatch; exact occupancy/identity
    /// classification on restart may continue only the same generation.
    pub(crate) fn recover(&self,journal:&mut ReplacementJournal,owner:&dyn Fn()->Result<()>,
        after_phase:&mut dyn FnMut(Phase)->Result<()>)->Result<NativeReplacementReceipt>{
        loop{
            let record=journal.load::<Self,NativeReplacementReceipt>(&self.op,&self.target)?;
            ensure!(&record.intent==self,"replacement durable intent changed");
            if let Some(receipt)=record.receipt{
                ensure!(receipt.intent_b3==self.intent_b3()?&&receipt.target==self.target,"replacement receipt differs");
                // Later visible user edits are independent. Never apply again.
                return Ok(receipt)
            }
            let p=self.paths(owner)?;
            let (target,stage,quarantine,archive)=(present(&p.target)?,present(&p.stage)?,present(&p.quarantine)?,present(&p.archive)?);
            match record.phase{
                Phase::Prepared=>{
                    ensure!(target&&stage&&!quarantine&&!archive,"replacement initial positions unknown");
                    self.old.acquire(&p.target,&self.old.acl,false)?;
                    self.new.acquire(&p.stage,&self.new.acl,false)?;
                    journal.advance(&self.op,self,Phase::Prepared,Phase::OldMoveArmed)?;
                    after_phase(Phase::OldMoveArmed)?;
                }
                Phase::OldMoveArmed=>{
                    ensure!(stage&&!archive,"replacement stage/archive positions unknown");
                    self.new.acquire(&p.stage,&self.new.acl,false)?;
                    if target&&!quarantine{
                        self.move_one(&p.target,&p.quarantine,&self.old,&self.old.acl,&self.work,owner,false)?;
                    }else{ensure!(!target&&quarantine,"replacement old rename completion ambiguous; preserve all");}
                    self.old.acquire(&p.quarantine,&self.old.acl,false)?;
                    ensure!(!present(&p.target)?,"replacement user occupied gap; preserve stage and old");
                    journal.advance(&self.op,self,Phase::OldMoveArmed,Phase::OldQuarantined)?;
                    after_phase(Phase::OldQuarantined)?;
                }
                Phase::OldQuarantined=>{
                    ensure!(!target&&stage&&quarantine&&!archive,"replacement gap changed before dispatch");
                    self.old.acquire(&p.quarantine,&self.old.acl,false)?;
                    self.new.acquire(&p.stage,&self.new.acl,false)?;
                    journal.advance(&self.op,self,Phase::OldQuarantined,Phase::NewMoveArmed)?;
                    after_phase(Phase::NewMoveArmed)?;
                }
                Phase::NewMoveArmed=>{
                    ensure!(quarantine&&!archive,"replacement old history position changed");
                    self.old.acquire(&p.quarantine,&self.old.acl,false)?;
                    if !target&&stage{
                        let parent=self.parents.last().context("replacement target parent missing")?;
                        self.move_one(&p.stage,&p.target,&self.new,&self.new.acl,parent,owner,false)?;
                    }else{ensure!(target&&!stage,"replacement new rename unknown/foreign occupied gap; preserve all");}
                    self.new.acquire(&p.target,&self.new.acl,false)?;
                    ensure!(!present(&p.stage)?,"replacement new stage pathname reoccupied");
                    journal.advance(&self.op,self,Phase::NewMoveArmed,Phase::NewVerified)?;
                    after_phase(Phase::NewVerified)?;
                }
                Phase::NewVerified=>{
                    ensure!(target&&!stage&&quarantine&&!archive,"replacement verified generation positions changed");
                    self.new.acquire(&p.target,&self.new.acl,false)?;
                    self.old.acquire(&p.quarantine,&self.old.acl,false)?;
                    journal.advance(&self.op,self,Phase::NewVerified,Phase::ArchiveArmed)?;
                    after_phase(Phase::ArchiveArmed)?;
                }
                Phase::ArchiveArmed=>{
                    ensure!(target&&!stage,"replacement new generation no longer exact");
                    self.new.acquire(&p.target,&self.new.acl,false)?;
                    if quarantine&&!archive{
                        let f=security::open_history_move_file(&p.quarantine)?;
                        let current=security::acl_fingerprint_handle(&f)?;
                        ensure!(current==self.old_acl.original_acl||current==self.old_acl.archive_acl,
                            "replacement quarantine ACL not recognized");
                        drop(f);
                        self.move_one(&p.quarantine,&p.archive,&self.old,&current,&self.work,owner,true)?;
                    }else{ensure!(!quarantine&&archive,"replacement archive rename completion ambiguous");}
                    let (_,archive_file)=self.old.acquire(&p.archive,&self.old_acl.archive_acl,false)?;
                    security::history_acl_verify(&archive_file,&self.old_acl)?;
                    journal.advance(&self.op,self,Phase::ArchiveArmed,Phase::Archived)?;
                    after_phase(Phase::Archived)?;
                }
                Phase::Archived=>{
                    ensure!(target&&!stage&&!quarantine&&archive,"replacement final positions unknown");
                    let (new_guard,new_file)=self.new.acquire(&p.target,&self.new.acl,false)?;
                    let (old_guard,old_file)=self.old.acquire(&p.archive,&self.old_acl.archive_acl,false)?;
                    security::history_acl_verify(&old_file,&self.old_acl)?;
                    self.paths(owner)?;
                    // Independent actual B3 was consumed in acquire. Continue
                    // to retain both exact shared guards through metadata CAS.
                    new_guard.verify_unchanged()?;old_guard.verify_unchanged()?;
                    self.new.verify_handle(&new_file,&self.new.acl)?;
                    self.old.verify_handle(&old_file,&self.old_acl.archive_acl)?;
                    security::locked_path_matches(&new_file,&p.target)?;
                    security::locked_path_matches(&old_file,&p.archive)?;
                    let receipt=NativeReplacementReceipt{intent_b3:self.intent_b3()?,target:self.target.clone(),
                        old_history_leaf:self.history_leaf.clone(),old_archived:self.old.with_acl(&self.old_acl.archive_acl),new_visible:self.new.clone()};
                    journal.commit(&self.op,self,&receipt)?;
                    return Ok(receipt)
                }
                Phase::Committed|Phase::Projected=>anyhow::bail!("replacement phase has no receipt"),
            }
        }
    }
    fn move_one(&self,from:&Path,to:&Path,witness:&FileWitness,acl:&str,dir:&DirectoryWitness,
        owner:&dyn Fn()->Result<()>,archive_acl:bool)->Result<()>{
        self.paths(owner)?;
        let (guard,file)=witness.acquire(from,acl,true)?;
        let parent=dir.open()?;
        ensure!(to.parent()==Some(Path::new(&dir.path))&&!present(to)?,"replacement destination occupied");
        // Only the destructive namespace switch is write-fenced; normal
        // source admission/read and unrelated applications remain shared.
        let fence=guard.acquire_replacement_write_fence()?;
        security::locked_path_matches(&file,from)?;
        if archive_acl{security::history_acl_apply(&file,&self.old_acl)?;}
        let desired=if archive_acl{&self.old_acl.archive_acl}else{acl};
        witness.verify_handle(&file,desired)?;
        security::rename_into_verified_directory(&file,&parent,to.file_name().context("replacement leaf")?,
            &witness.id,desired,&dir.id,Some(&dir.acl))?;
        drop(fence);drop(guard);
        security::locked_path_matches(&file,to)?;
        witness.verify_handle(&file,desired)?;
        model::sync_dir(to.parent().context("replacement parent")?)?;
        self.paths(owner)?;
        let (g,_)=witness.acquire(to,desired,false)?;g.verify_unchanged()?;
        Ok(())
    }
}
