//! Detached second immutable V4 generation for one previously selected file.
//! No ordinary/V1/V3 caller; no automatic replay, no deletion/replacement of
//! prior history. A later explicit current-reader/profile entry is separate.
use super::*;
#[path="managed_streaming_catalog_v4_chain.rs"] pub(super) mod chain;
const NEXT_DOMAIN:&str="catalog-v4-streaming-successor-v1";
const NEXT_PENDING:&str="catalog-v4-next-pending-v1";
const NEXT_INTENT:&str="catalog-v4-next-intent-v1";
const NEXT_ATTEMPT:&str="catalog-v4-next-attempt-v1";
const NEXT_BASELINE:&str="catalog-v4-next-baseline-v1";
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum SecondOutcome{NoChange,CommittedGeneration2,UncertainAfterAttempt}
pub(super) fn classify_second_result(attempted:bool,result:Result<SecondOutcome>)->Result<SecondOutcome>{
    match result{Err(_) if attempted=>Ok(SecondOutcome::UncertainAfterAttempt),other=>other}
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct SuccessorWire{
    schema:u32,expected:u64,generation:u64,binding:Binding,repo_id:String,selection_revision:u64,
    old:FirstRowV4,prior_catalog_digest:String,prior_baseline_digest:String,pending_digest:String,
    // Embedded generation-one *layout shape* from the fresh observed object,
    // not a second genesis or the active catalog generation. Outer CAS is 2.
    observed:StreamingCatalogWireV4,
}
impl SuccessorWire{
    fn checked(&self,route:&StreamingRouteV4,binding:&Binding,repo:&str,revision:u64,old:&FirstRowV4)->Result<FirstRowV4>{
        ensure!(self.schema==4&&self.expected==1&&self.generation==2&&self.binding==*binding&&self.repo_id==repo&&
            self.selection_revision==revision&&self.old==*old&&old.selection_revision==revision&&
            [&self.prior_catalog_digest,&self.prior_baseline_digest,&self.pending_digest].iter().all(|v|opaque(v)),
            "V4 successor predecessor/scope differs");
        let candidate=StreamingCatalogWireV4::parse_wire_shape(&self.observed.canonical_wire()?,(*route).clone(),binding,repo,revision,1)?;
        let next=candidate.first_row_scope()?;
        ensure!(next.logical_id==old.logical_id&&next.path==old.path&&next.proposal_id!=old.proposal_id&&
            next.storage_id!=old.storage_id&&next.logical_digest!=old.logical_digest,"V4 successor is not a fresh changed selected object");
        Ok(next)
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct NextPending{
    schema:u32,expected:u64,next:u64,prior_catalog_digest:String,prior_baseline_digest:String,profile_digest:String,
    previous:FirstRowV4,selected:SelectedPendingV4,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct NextIntent{
    schema:u32,expected:u64,next:u64,old_catalog_id:String,old_catalog_digest:String,old_baseline_digest:String,
    next_scope:ScopeV4,pending_file_id:String,pending_digest:String,manifest_file_id:String,
    new_catalog_file_id:String,new_catalog_digest:String,new_catalog_bytes:u64,root_id:String,
    marker_id:String,writer_id:String,catalog_dir_id:String,proposal_dir_id:String,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct NextAttempt{schema:u32,proposal_id:String,intent_file_id:String,intent_digest:String}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct NextBaseline{
    schema:u32,generation:u64,old:FirstRowV4,current:FirstRowV4,prior_catalog_digest:String,prior_baseline_digest:String,
    catalog_id:String,catalog_digest:String,pending_id:String,pending_digest:String,manifest_id:String,
    scope_profile_digest:String,requires_current_requalification:bool,
}
struct FirstCapture{row:FirstRowV4,selected:SelectedPendingV4,baseline:SelectedBaselineV4,group:PathBuf,manifest:Vec<u8>,baseline_digest:String}
// Borrowed only while exact immutable history objects, root and writer lock
// remain held. No serialization/clone or persistent authority token.
// Private exact extra census for authorized retained chain stages. Ordinary
// gen2 callers use an empty census and keep their original no-fallback gate.
#[derive(Default)]
struct ChainCensus{journal:Vec<String>,logical:Vec<String>,catalog:Vec<String>,proposal:Vec<String>}
fn exact_extra_names(path:&Path,base:&[&str],extra:&[String])->Result<()>{
    let mut names=base.to_vec();names.extend(extra.iter().map(String::as_str));
    exact_names(path,&names)
}
struct SecondContext<'a>{
    old:&'a FirstRowV4,row:&'a FirstRowV4,prior:&'a SelectedPendingV4,selected:&'a SelectedPendingV4,
    old_group:&'a Path,group:&'a Path,old_manifest:&'a [u8],manifest:&'a [u8],
    prior_catalog_digest:&'a str,prior_baseline_digest:&'a str,catalog_digest:&'a str,baseline_digest:&'a str,pending_digest:&'a str,
    // Private retained exact held metadata, ordered pending/manifest/intent/
    // attempt/catalog/baseline; used only by detached chain seed.
    first_metadata:[&'a Blob;6],second_metadata:[&'a Blob;6],
}
impl<A:Authority> FirstStore<'_,A>{
    pub(super) fn sync_second_selected(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,workspace:&Path,workspace_id:&str,
        logical_path:&str,logical_id:&str,journal_root:&Path,scratch_root:&Path,profile_digest:&str,
        content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,fault:u8)->Result<SecondOutcome>{
        ensure!(fault<=2&&(fault==0||cfg!(test))&&opaque(profile_digest),"V4 successor explicit scope/fault");
        // Qualify first exact committed history and scope before even opening a
        // new source. A first interrupted or prior-generation2 attempt stops.
        let old=self.with_committed_context(key,route,revision,logical_path,logical_id,journal_root,workspace_id,content_key,
            &current,|row,selected,baseline,group,manifest,digest,verify|{
                verify()?;Ok(FirstCapture{row:row.clone(),selected:selected.clone(),baseline:baseline.clone(),
                    group:group.to_owned(),manifest:manifest.to_vec(),baseline_digest:digest.to_owned()})
            })?;
        let journal_lease=RootLease::open(journal_root)?;let scratch_lease=RootLease::open(scratch_root)?;
        let workspace_lease=RootLease::open(workspace)?;
        ensure!(workspace.canonicalize()?==workspace&&security::identity(workspace,true)?==workspace_id&&
            scratch_root.canonicalize()?==scratch_root&&!scratch_root.starts_with(&self.path)&&
            !self.path.starts_with(scratch_root)&&!scratch_root.starts_with(journal_root)&&!journal_root.starts_with(scratch_root)&&
            !workspace.starts_with(scratch_root)&&!scratch_root.starts_with(workspace),"V4 successor roots differ");
        let next_journal=journal_root.join("next");let output=scratch_root.join("next-readback.bin");
        absent(&next_journal)?;absent(&output)?;
        v4_first_path_budget(workspace,&self.path,&next_journal,scratch_root,logical_path)?;v4_cold_output_budget(&output)?;
        // Reopen retained exact first metadata under the same writer lock.
        let (old_head,hw)=Blob::open(gen(&self.path.join(DIRS[1]),1),&self.catalog,META_CAP)?;
        let first_catalog:StreamingCatalogWireV4=key.open(CATALOG_DOMAIN,"1",&hw)?;
        ensure!(first_catalog.first_row_scope()?==old.row&&old_head.digest==old.baseline.catalog_digest&&
            old_head.id==old.baseline.catalog_file_id,"V4 predecessor head differs");
        let (pending,pw)=Blob::open(journal_root.join("selected.pending"),&journal_lease,META_CAP)?;
        let (manifest,mw)=Blob::open(journal_root.join("manifest.v4"),&journal_lease,META_CAP)?;
        let (baseline,bw)=Blob::open(journal_root.join("baseline.v4"),&journal_lease,META_CAP)?;
        ensure!(key.open::<SelectedPendingV4>(SELECTED_DOMAIN,&old.row.proposal_id,&pw)?==old.selected&&
            key.open::<SelectedBaselineV4>(BASELINE_DOMAIN,&old.row.proposal_id,&bw)?==old.baseline&&
            mw==old.manifest&&pending.digest==old.baseline.pending_digest&&pending.id==old.baseline.pending_file_id&&
            manifest.id==old.baseline.manifest_file_id&&baseline.digest==old.baseline_digest,"V4 predecessor state differs");
        let old_i=format!("{}.v4-intent",old.row.proposal_id);let old_a=format!("{}.v4-attempt",old.row.proposal_id);
        let (intent,iw)=Blob::open(self.path.join(DIRS[2]).join(&old_i),&self.journal,META_CAP)?;
        let (attempt,aw)=Blob::open(self.path.join(DIRS[2]).join(&old_a),&self.journal,META_CAP)?;
        let storage_id=security::identity(&old.group,true)?;
        let old_scope=ScopeV4{row:old.row.clone(),selected_pending_digest:pending.digest.clone(),
            source_file_id:old.selected.source_id.clone(),storage_dir_id:storage_id};
        ensure!(key.open::<IntentV4>(INTENT_DOMAIN,&old.row.proposal_id,&iw)?==(IntentV4{
            version:4,binding:self.binding.clone(),repo_id:self.repo_id.clone(),expected:0,next:1,scope:old_scope.clone(),
            root_id:self.root_id.clone(),marker_id:self.marker.id.clone(),lock_id:self.lock_id.clone(),
            catalog_dir_id:self.dirs[1].clone(),journal_dir_id:self.dirs[2].clone(),generation_file_id:old_head.id.clone(),
            seal_digest:old_head.digest.clone(),seal_bytes:old_head.bytes})&&
            key.open::<AttemptV4>(ATTEMPT_DOMAIN,&old.row.proposal_id,&aw)?==(AttemptV4{version:4,proposal:old.row.proposal_id.clone(),
                intent_file_id:intent.id.clone(),intent_digest:intent.digest.clone()}),"V4 predecessor transaction differs");
        let old_group=RootLease::open(&old.group)?;
        let history=||->Result<()>{self.guard()?;current()?;workspace_lease.verify()?;journal_lease.verify()?;scratch_lease.verify()?;
            old_group.verify()?;old_head.check(&self.catalog)?;pending.check(&journal_lease)?;manifest.check(&journal_lease)?;
            baseline.check(&journal_lease)?;intent.check(&self.journal)?;attempt.check(&self.journal)?;
            ensure!(security::identity(workspace,true)?==workspace_id&&self.authority.object(&self.binding,logical_id,logical_path),
                "V4 successor current selected owner changed");Ok(())};
        let source=workspace.join(logical_path);v4_resident_metadata(&security::ordinary(&source,false)?)?;
        ensure!(source.canonicalize()?==source,"V4 successor named selected source");
        let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
        let mut source_file=source_guard.open_reader()?;
        let source_id=security::locked_id(&source_file)?;let source_bytes=source_file.metadata()?.len();
        ensure!(source_id==old.selected.source_id,"V4 successor same selected physical file required");
        let mut limits=LargeScaleLimits::standard_large();limits.max_data_parts=60;
        ensure!(source_bytes<=limits.max_logical_bytes,"V4 successor source bound");
        let source_check=|f:&File|->Result<()>{source_guard.verify_unchanged()?;history()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
            v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
            ensure!(security::locked_id(f)?==source_id&&meta.len()==source_bytes,"V4 successor source identity/extent changed");Ok(())};
        source_check(&source_file)?;
        let mut buf=vec![0;64*1024];let mut h=blake3::Hasher::new();let mut left=source_bytes;
        while left>0{let n=left.min(buf.len() as u64) as usize;source_file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
        ensure!(source_file.read(&mut [0])?==0,"V4 successor source EOF");let source_digest=h.finalize().to_hex().to_string();source_check(&source_file)?;
        // The outer membership helper rechecks after its callback returns.
        // Any error there after the first attempted next-dir create must not
        // escape as an ordinary retryable/pre-attempt error.
        let attempted=std::cell::Cell::new(false);
        let observed=with_current_manifest_proof(&old.group,route,&self.binding,&self.repo_id,&old.row,&old.selected.transform,&old.manifest,codec,
            |_,old_members|{
                let check=||->Result<()>{source_check(&source_file)?;old_members()};
                check()?;exact_names(journal_root,&["selected.pending","manifest.v4","baseline.v4","p5"])?;
                exact_names(&self.path.join(DIRS[0]),&[&old.row.storage_id])?;
                exact_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001"])?;
                exact_names(&self.path.join(DIRS[2]),&[&old_i,&old_a])?;
                if source_bytes==old.row.logical_bytes&&source_digest==old.row.logical_digest{return Ok(SecondOutcome::NoChange)}
                let proposal=PreparedStreamingProposal::reserve()?;let next_storage=cloudsync_formats::managed_streaming_catalog_v4_model::storage_id(logical_id,proposal.id());
                ensure!(next_storage!=old.row.storage_id&&proposal.id()!=old.row.proposal_id,"V4 successor proposal collision");
                let group=self.path.join(DIRS[0]).join(&next_storage);absent(&group)?;
                // From attempted fresh next directory creation onward,
                // all errors are sticky unknown; first history remains and no replay.
                attempted.set(true);
                let result=(||->Result<SecondOutcome>{
                    security::create_private(&next_journal)?;let next_journal=next_journal.canonicalize()?;let next_lease=RootLease::open(&next_journal)?;
                    let selected=SelectedPendingV4{version:4,binding:self.binding.clone(),repo_id:self.repo_id.clone(),revision,
                        logical_path:logical_path.to_owned(),logical_id:logical_id.to_owned(),proposal_id:proposal.id().to_owned(),
                        storage_id:next_storage.clone(),source_id:source_id.clone(),source_bytes,source_digest:source_digest.clone(),
                        workspace_id:workspace_id.to_owned(),journal_id:security::identity(&next_journal,true)?,
                        repository_id:self.root_id.clone(),writer_id:self.lock_id.clone(),route:(*route).clone(),
                        transform:old.selected.transform.clone(),content_key_tag:old.selected.content_key_tag.clone()};
                    let next=NextPending{schema:4,expected:1,next:2,prior_catalog_digest:old_head.digest.clone(),
                        prior_baseline_digest:baseline.digest.clone(),profile_digest:profile_digest.to_owned(),previous:old.row.clone(),selected};
                    let id=&next.selected.proposal_id;
                    let mut next_pending=Blob::create(next_journal.join("selected.pending"),&next_lease,&key.seal(NEXT_PENDING,id,&next)?)?;
                    ensure!(key.open::<NextPending>(NEXT_PENDING,id,&next_pending.read(&next_lease)?)?==next,"V4 successor pending readback");
                    check()?;exact_names(journal_root,&["selected.pending","manifest.v4","baseline.v4","p5","next"])?;
                    security::create_private(&group)?;let group=group.canonicalize()?;let group_lease=RootLease::open(&group)?;
                    let p5_root=next_journal.join("p5");security::create_private(&p5_root)?;let p5_root=p5_root.canonicalize()?;
                    let p5_lease=RootLease::open(&p5_root)?;
                    check()?;group_lease.verify()?;p5_lease.verify()?;next_pending.check(&next_lease)?;
                    exact_names(&next_journal,&["selected.pending","p5"])?;exact_names(&group,&[])?;exact_names(&p5_root,&[])?;
                    exact_names(&self.path.join(DIRS[0]),&[&old.row.storage_id,&next_storage])?;
                    exact_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001"])?;
                    exact_names(&self.path.join(DIRS[2]),&[&old_i,&old_a])?;
                    let split=LargeSplitMode::Explicit(route.explicit()?.clone());
                    let outcome=export_large_streaming_prepared(&source,logical_path,&group,&p5_root,old.selected.transform.clone(),content_key,
                        &split,limits,Some((&self.binding,&self.repo_id,codec)),FaultInjection::None,proposal)?;
                    let ExportOutcome::Committed(receipt)=&outcome else{return Ok(SecondOutcome::UncertainAfterAttempt)};
                    ensure!(receipt.proposal_id==*id&&receipt.logical_bytes==source_bytes&&receipt.logical_blake3==source_digest,
                        "V4 successor P5 result differs from pending");
                    let sealed=receipt.sealed_manifest_v4.as_deref().context("V4 successor manifest absent")?;
                    let next_manifest=Blob::create(next_journal.join("manifest.v4"),&next_lease,sealed)?;
                    with_observed_first_candidate(&group,route,&self.binding,&self.repo_id,logical_path,logical_id,revision,source_bytes,&source_digest,
                        &old.selected.transform,&outcome,codec,&output,content_key,|candidate,new_members|{
                            let wire=SuccessorWire{schema:4,expected:1,generation:2,binding:self.binding.clone(),repo_id:self.repo_id.clone(),
                                selection_revision:revision,old:old.row.clone(),prior_catalog_digest:old_head.digest.clone(),
                                prior_baseline_digest:baseline.digest.clone(),pending_digest:next_pending.digest.clone(),observed:candidate.clone()};
                            let row=wire.checked(route,&self.binding,&self.repo_id,revision,&old.row)?;
                            ensure!(row.proposal_id==*id&&row.storage_id==next_storage&&row.sealed_manifest_digest==next_manifest.digest,
                                "V4 successor candidate mismatch");
                            ensure!(serde_json::to_vec(&wire)?.len()<=CATALOG_MAX/5,"V4 successor envelope bound");
                            let fence=||->Result<()>{check()?;group_lease.verify()?;p5_lease.verify()?;new_members()?;next_pending.check(&next_lease)?;
                                next_manifest.check(&next_lease)?;
                                exact_names(&self.path.join(DIRS[0]),&[&old.row.storage_id,&next_storage])?;
                                exact_names(journal_root,&["selected.pending","manifest.v4","baseline.v4","p5","next"])?;Ok(())};
                            fence()?;exact_names(&next_journal,&["selected.pending","p5","manifest.v4"])?;
                            exact_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001"])?;
                            exact_names(&self.path.join(DIRS[2]),&[&old_i,&old_a])?;
                            let stage_name=format!(".staging-v4-{id}");let intent_name=format!("{id}.v4-intent");let attempt_name=format!("{id}.v4-attempt");
                            let mut stage=Blob::create(self.path.join(DIRS[1]).join(&stage_name),&self.catalog,&key.seal(NEXT_DOMAIN,"2",&wire)?)?;
                            let next_scope=ScopeV4{row:row.clone(),selected_pending_digest:next_pending.digest.clone(),source_file_id:source_id.clone(),
                                storage_dir_id:security::identity(&group,true)?};
                            let i=NextIntent{schema:4,expected:1,next:2,old_catalog_id:old_head.id.clone(),old_catalog_digest:old_head.digest.clone(),
                                old_baseline_digest:baseline.digest.clone(),next_scope,pending_file_id:next_pending.id.clone(),
                                pending_digest:next_pending.digest.clone(),manifest_file_id:next_manifest.id.clone(),new_catalog_file_id:stage.id.clone(),
                                new_catalog_digest:stage.digest.clone(),new_catalog_bytes:stage.bytes,root_id:self.root_id.clone(),
                                marker_id:self.marker.id.clone(),writer_id:self.lock_id.clone(),catalog_dir_id:self.dirs[1].clone(),proposal_dir_id:self.dirs[2].clone()};
                            let mut intent=Blob::create(self.path.join(DIRS[2]).join(&intent_name),&self.journal,&key.seal(NEXT_INTENT,id,&i)?)?;
                            ensure!(key.open::<NextIntent>(NEXT_INTENT,id,&intent.read(&self.journal)?)?==i,"V4 successor intent readback");
                            fence()?;exact_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001",&stage_name])?;
                            exact_names(&self.path.join(DIRS[2]),&[&old_i,&old_a,&intent_name])?;
                            let a=NextAttempt{schema:4,proposal_id:id.clone(),intent_file_id:intent.id.clone(),intent_digest:intent.digest.clone()};
                            let mut attempt=Blob::create(self.path.join(DIRS[2]).join(&attempt_name),&self.journal,&key.seal(NEXT_ATTEMPT,id,&a)?)?;
                            ensure!(key.open::<NextAttempt>(NEXT_ATTEMPT,id,&attempt.read(&self.journal)?)?==a,"V4 successor attempt readback");
                            fence()?;intent.check(&self.journal)?;attempt.check(&self.journal)?;stage.check(&self.catalog)?;
                            exact_names(&next_journal,&["selected.pending","p5","manifest.v4"])?;
                            exact_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001",&stage_name])?;
                            exact_names(&self.path.join(DIRS[2]),&[&old_i,&old_a,&intent_name,&attempt_name])?;
                            ensure!(fault!=1,"V4 successor fixture interrupted after attempt");
                            let dest=gen(&self.path.join(DIRS[1]),2);absent(&dest)?;security::rename_locked(&stage.file,&dest)?;stage.path=dest;
                            ensure!(fault!=2,"V4 successor fixture lost result after rename");
                            fence()?;ensure!(key.open::<SuccessorWire>(NEXT_DOMAIN,"2",&stage.read(&self.catalog)?)?==wire,
                                "V4 successor exact generation2 readback");
                            exact_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002"])?;
                            exact_names(&next_journal,&["selected.pending","p5","manifest.v4"])?;
                            let base=NextBaseline{schema:4,generation:2,old:old.row.clone(),current:row,prior_catalog_digest:old_head.digest.clone(),
                                prior_baseline_digest:baseline.digest.clone(),catalog_id:stage.id.clone(),catalog_digest:stage.digest.clone(),
                                pending_id:next_pending.id.clone(),pending_digest:next_pending.digest.clone(),manifest_id:next_manifest.id.clone(),
                                scope_profile_digest:profile_digest.to_owned(),requires_current_requalification:true};
                            let mut saved=Blob::create(next_journal.join("baseline.v4"),&next_lease,&key.seal(NEXT_BASELINE,id,&base)?)?;
                            ensure!(key.open::<NextBaseline>(NEXT_BASELINE,id,&saved.read(&next_lease)?)?==base,"V4 successor baseline readback");
                            fence()?;saved.check(&next_lease)?;intent.check(&self.journal)?;attempt.check(&self.journal)?;stage.check(&self.catalog)?;
                            exact_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002"])?;
                            exact_names(&self.path.join(DIRS[2]),&[&old_i,&old_a,&intent_name,&attempt_name])?;
                            exact_names(&next_journal,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
                            Ok(SecondOutcome::CommittedGeneration2)
                        })
                })();
                Ok(result.unwrap_or(SecondOutcome::UncertainAfterAttempt))
            });
        classify_second_result(attempted.get(),observed)
    }

    // Independent cold generation2 read: exact retained predecessor and
    // current successor, both authenticated transaction histories, held old
    // and current physical members. Never resumes, repairs or commits.
    pub(super) fn read_second_selected(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,output:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>)->Result<()>{
        v4_cold_output_budget(output)?;
        let parent=output.parent().context("V4 successor cold output parent")?;
        ensure!(parent.canonicalize()?==parent&&!parent.starts_with(&self.path)&&!self.path.starts_with(parent)&&
            !parent.starts_with(journal_root)&&!journal_root.starts_with(parent),"V4 successor cold roots overlap");
        absent(output)?;let out_lease=RootLease::open(parent)?;
        self.with_second_committed_context(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            ||{current()?;out_lease.verify()},|ctx,verify|{
                with_current_manifest_proof(ctx.old_group,route,&self.binding,&self.repo_id,ctx.old,&ctx.prior.transform,ctx.old_manifest,codec,|_,old_held|{
                    verify()?;old_held()?;
                    with_cold_verified_read(ctx.group,route,&self.binding,&self.repo_id,ctx.row,&ctx.selected.transform,ctx.manifest,codec,
                        output,content_key,|_,new_held|{verify()?;old_held()?;new_held()?;Ok(())})
                })
            })
    }
    fn with_second_committed_context<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        current:impl Fn()->Result<()>,use_context:impl FnOnce(&SecondContext<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        self.with_second_history_context(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            current,&std::cell::RefCell::new(ChainCensus::default()),use_context)
    }
    fn with_second_history_context<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        current:impl Fn()->Result<()>,extra:&std::cell::RefCell<ChainCensus>,use_context:impl FnOnce(&SecondContext<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        self.guard()?;current()?;
        ensure!(key.binding==self.binding&&key.repo_id==self.repo_id&&opaque(profile_digest)&&
            self.authority.object(&self.binding,logical_id,logical_path),"V4 successor current owner denied");
        ensure!(journal_root.canonicalize()?==journal_root&&!journal_root.starts_with(&self.path)&&!self.path.starts_with(journal_root),
            "V4 successor current journal scope");
        let first_journal=RootLease::open(journal_root)?;
        exact_extra_names(journal_root,&["selected.pending","manifest.v4","baseline.v4","p5","next"],&extra.borrow().journal)?;
        let next_journal=journal_root.join("next");let next_lease=RootLease::open(&next_journal)?;
        exact_names(&next_journal,&["selected.pending","manifest.v4","baseline.v4","p5"])?;
        exact_extra_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002"],&extra.borrow().catalog)?;
        let(head1,hw1)=Blob::open(gen(&self.path.join(DIRS[1]),1),&self.catalog,META_CAP)?;
        let(head2,hw2)=Blob::open(gen(&self.path.join(DIRS[1]),2),&self.catalog,META_CAP)?;
        let first:StreamingCatalogWireV4=key.open(CATALOG_DOMAIN,"1",&hw1)?;
        let first=StreamingCatalogWireV4::parse_wire_shape(&first.canonical_wire()?,(*route).clone(),&self.binding,&self.repo_id,revision,1)?;
        let old=first.first_row_scope()?;ensure!(old.path==logical_path&&old.logical_id==logical_id,"V4 successor cold predecessor selection");
        let wire:SuccessorWire=key.open(NEXT_DOMAIN,"2",&hw2)?;let row=wire.checked(route,&self.binding,&self.repo_id,revision,&old)?;
        let(p1,pw1)=Blob::open(journal_root.join("selected.pending"),&first_journal,META_CAP)?;
        let(m1,mw1)=Blob::open(journal_root.join("manifest.v4"),&first_journal,META_CAP)?;
        let(b1,bw1)=Blob::open(journal_root.join("baseline.v4"),&first_journal,META_CAP)?;
        let selected:SelectedPendingV4=key.open(SELECTED_DOMAIN,&old.proposal_id,&pw1)?;
        ensure!(selected.version==4&&selected.binding==self.binding&&selected.repo_id==self.repo_id&&selected.revision==revision&&
            selected.logical_path==old.path&&selected.logical_id==old.logical_id&&selected.proposal_id==old.proposal_id&&
            selected.storage_id==old.storage_id&&selected.source_bytes==old.logical_bytes&&selected.source_digest==old.logical_digest&&
            selected.workspace_id==workspace_id&&selected.journal_id==security::identity(journal_root,true)?&&
            selected.repository_id==self.root_id&&selected.writer_id==self.lock_id&& &selected.route==route&&
            selected.content_key_tag==content_key.map(|k|k.key_tag().to_owned())&&m1.digest==old.sealed_manifest_digest,
            "V4 successor cold predecessor pending");
        let baseline:SelectedBaselineV4=key.open(BASELINE_DOMAIN,&old.proposal_id,&bw1)?;
        ensure!(baseline==(SelectedBaselineV4{version:4,row:old.clone(),pending_digest:p1.digest.clone(),pending_file_id:p1.id.clone(),
            manifest_file_id:m1.id.clone(),catalog_digest:head1.digest.clone(),catalog_file_id:head1.id.clone(),journal_id:selected.journal_id.clone(),
            owner_id:self.root_id.clone(),requires_current_requalification:true})&&wire.prior_catalog_digest==head1.digest&&
            wire.prior_baseline_digest==b1.digest,"V4 successor cold first baseline");
        let old_group=self.path.join(DIRS[0]).join(&old.storage_id);let group=self.path.join(DIRS[0]).join(&row.storage_id);
        let old_group_lease=RootLease::open(&old_group)?;let group_lease=RootLease::open(&group)?;
        exact_extra_names(&self.path.join(DIRS[0]),&[&old.storage_id,&row.storage_id],&extra.borrow().logical)?;
        let old_i=format!("{}.v4-intent",old.proposal_id);let old_a=format!("{}.v4-attempt",old.proposal_id);
        let new_i=format!("{}.v4-intent",row.proposal_id);let new_a=format!("{}.v4-attempt",row.proposal_id);
        exact_extra_names(&self.path.join(DIRS[2]),&[&old_i,&old_a,&new_i,&new_a],&extra.borrow().proposal)?;
        let(i1,iw1)=Blob::open(self.path.join(DIRS[2]).join(&old_i),&self.journal,META_CAP)?;
        let(a1,aw1)=Blob::open(self.path.join(DIRS[2]).join(&old_a),&self.journal,META_CAP)?;
        let old_scope=ScopeV4{row:old.clone(),selected_pending_digest:p1.digest.clone(),source_file_id:selected.source_id.clone(),
            storage_dir_id:security::identity(&old_group,true)?};
        ensure!(key.open::<IntentV4>(INTENT_DOMAIN,&old.proposal_id,&iw1)?==(IntentV4{version:4,binding:self.binding.clone(),
            repo_id:self.repo_id.clone(),expected:0,next:1,scope:old_scope,root_id:self.root_id.clone(),marker_id:self.marker.id.clone(),
            lock_id:self.lock_id.clone(),catalog_dir_id:self.dirs[1].clone(),journal_dir_id:self.dirs[2].clone(),generation_file_id:head1.id.clone(),
            seal_digest:head1.digest.clone(),seal_bytes:head1.bytes})&&
            key.open::<AttemptV4>(ATTEMPT_DOMAIN,&old.proposal_id,&aw1)?==(AttemptV4{version:4,proposal:old.proposal_id.clone(),
                intent_file_id:i1.id.clone(),intent_digest:i1.digest.clone()}),"V4 successor cold predecessor transaction");
        let(p2,pw2)=Blob::open(next_journal.join("selected.pending"),&next_lease,META_CAP)?;
        let(m2,mw2)=Blob::open(next_journal.join("manifest.v4"),&next_lease,META_CAP)?;
        let(b2,bw2)=Blob::open(next_journal.join("baseline.v4"),&next_lease,META_CAP)?;
        let next:NextPending=key.open(NEXT_PENDING,&row.proposal_id,&pw2)?;
        let ns=&next.selected;
        ensure!(next.schema==4&&next.expected==1&&next.next==2&&next.previous==old&&next.profile_digest==profile_digest&&
            next.prior_catalog_digest==head1.digest&&next.prior_baseline_digest==b1.digest&&wire.pending_digest==p2.digest&&
            ns.version==4&&ns.binding==self.binding&&ns.repo_id==self.repo_id&&ns.revision==revision&&ns.logical_path==row.path&&
            ns.logical_id==row.logical_id&&ns.proposal_id==row.proposal_id&&ns.storage_id==row.storage_id&&
            ns.source_id==selected.source_id&&ns.source_bytes==row.logical_bytes&&ns.source_digest==row.logical_digest&&
            ns.workspace_id==workspace_id&&ns.journal_id==security::identity(&next_journal,true)?&&ns.repository_id==self.root_id&&
            ns.writer_id==self.lock_id&& &ns.route==route&&ns.transform==selected.transform&&ns.content_key_tag==selected.content_key_tag&&
            m2.digest==row.sealed_manifest_digest,"V4 successor cold next pending/manifest");
        let(i2,iw2)=Blob::open(self.path.join(DIRS[2]).join(&new_i),&self.journal,META_CAP)?;
        let(a2,aw2)=Blob::open(self.path.join(DIRS[2]).join(&new_a),&self.journal,META_CAP)?;
        let next_scope=ScopeV4{row:row.clone(),selected_pending_digest:p2.digest.clone(),source_file_id:ns.source_id.clone(),
            storage_dir_id:security::identity(&group,true)?};
        ensure!(key.open::<NextIntent>(NEXT_INTENT,&row.proposal_id,&iw2)?==(NextIntent{schema:4,expected:1,next:2,
            old_catalog_id:head1.id.clone(),old_catalog_digest:head1.digest.clone(),old_baseline_digest:b1.digest.clone(),
            next_scope,pending_file_id:p2.id.clone(),pending_digest:p2.digest.clone(),manifest_file_id:m2.id.clone(),
            new_catalog_file_id:head2.id.clone(),new_catalog_digest:head2.digest.clone(),new_catalog_bytes:head2.bytes,
            root_id:self.root_id.clone(),marker_id:self.marker.id.clone(),writer_id:self.lock_id.clone(),catalog_dir_id:self.dirs[1].clone(),
            proposal_dir_id:self.dirs[2].clone()})&&key.open::<NextAttempt>(NEXT_ATTEMPT,&row.proposal_id,&aw2)?==(NextAttempt{
                schema:4,proposal_id:row.proposal_id.clone(),intent_file_id:i2.id.clone(),intent_digest:i2.digest.clone()}),
            "V4 successor cold next transaction");
        ensure!(key.open::<NextBaseline>(NEXT_BASELINE,&row.proposal_id,&bw2)?==(NextBaseline{schema:4,generation:2,old:old.clone(),current:row.clone(),
            prior_catalog_digest:head1.digest.clone(),prior_baseline_digest:b1.digest.clone(),catalog_id:head2.id.clone(),catalog_digest:head2.digest.clone(),
            pending_id:p2.id.clone(),pending_digest:p2.digest.clone(),manifest_id:m2.id.clone(),scope_profile_digest:profile_digest.to_owned(),
            requires_current_requalification:true}),"V4 successor cold next baseline");
        let verify=||->Result<()>{self.guard()?;current()?;first_journal.verify()?;next_lease.verify()?;
            old_group_lease.verify()?;group_lease.verify()?;
            for b in [&head1,&head2]{b.check(&self.catalog)?;}
            for b in [&i1,&a1,&i2,&a2]{b.check(&self.journal)?;}
            for b in [&p1,&m1,&b1]{b.check(&first_journal)?;}
            for b in [&p2,&m2,&b2]{b.check(&next_lease)?;}
            exact_extra_names(journal_root,&["selected.pending","manifest.v4","baseline.v4","p5","next"],&extra.borrow().journal)?;
            exact_names(&next_journal,&["selected.pending","manifest.v4","baseline.v4","p5"])?;
            exact_extra_names(&self.path.join(DIRS[0]),&[&old.storage_id,&row.storage_id],&extra.borrow().logical)?;
            exact_extra_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002"],&extra.borrow().catalog)?;
            exact_extra_names(&self.path.join(DIRS[2]),&[&old_i,&old_a,&new_i,&new_a],&extra.borrow().proposal)
        };
        let ctx=SecondContext{old:&old,row:&row,prior:&selected,selected:ns,old_group:&old_group,group:&group,
            old_manifest:&mw1,manifest:&mw2,prior_catalog_digest:&head1.digest,prior_baseline_digest:&b1.digest,
            catalog_digest:&head2.digest,baseline_digest:&b2.digest,pending_digest:&p2.digest,
            first_metadata:[&p1,&m1,&i1,&a1,&head1,&b1],second_metadata:[&p2,&m2,&i2,&a2,&head2,&b2]};
        verify()?;let value=use_context(&ctx,&verify)?;verify()?;Ok(value)
    }
    pub(super) fn inspect_second_watch_head(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,current:impl Fn()->Result<()>)->Result<WatchHead>{
        self.with_second_committed_context(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,
            content_key,current,|ctx,verify|{
                verify()?;Ok(WatchHead{generation:2,source_id:Some(ctx.selected.source_id.clone()),
                    logical_bytes:ctx.row.logical_bytes,logical_digest:Some(ctx.row.logical_digest.clone())})
            })
    }
    // Exact current-generation2 proof: original selected physical file must
    // still be resident and its *new* authenticated bytes must still match.
    // Hold predecessor and new groups together; cold source absence is not
    // live proof. Only the new primary Data outcome contributes split count.
    pub(super) fn with_current_second_layout<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,
        logical_path:&str,logical_id:&str,workspace:&Path,workspace_id:&str,journal_root:&Path,profile_digest:&str,
        content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,
        use_proof:impl FnOnce(&CurrentV4LayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        ensure!(workspace.canonicalize()?==workspace&&security::identity(workspace,true)?==workspace_id&&
            !workspace.starts_with(&self.path)&&!self.path.starts_with(workspace)&&
            !workspace.starts_with(journal_root)&&!journal_root.starts_with(workspace),"V4 generation2 live workspace scope");
        let workspace_lease=RootLease::open(workspace)?;
        self.with_second_committed_context(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            current,|ctx,verify|{
                let source=workspace.join(logical_path);v4_resident_metadata(&security::ordinary(&source,false)?)?;
                ensure!(source.canonicalize()?==source,"V4 generation2 current source canonical");
                let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                let mut file=source_guard.open_reader()?;
                let check_source=|f:&File|->Result<()>{source_guard.verify_unchanged()?;
                    workspace_lease.verify()?;verify()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
                    v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
                    ensure!(security::identity(workspace,true)?==workspace_id&&security::locked_id(f)?==ctx.selected.source_id&&
                        meta.len()==ctx.row.logical_bytes,"V4 generation2 current source differs");Ok(())
                };
                check_source(&file)?;
                let mut hash=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=ctx.row.logical_bytes;
                while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;hash.update(&buf[..n]);left-=n as u64;}
                ensure!(file.read(&mut [0])?==0&&hash.finalize().to_hex().as_str()==ctx.row.logical_digest,"V4 generation2 current source digest/EOF differs");
                check_source(&file)?;
                with_current_manifest_proof(ctx.old_group,route,&self.binding,&self.repo_id,ctx.old,&ctx.prior.transform,ctx.old_manifest,codec,
                    |_,old_held|{
                        check_source(&file)?;old_held()?;
                        with_current_manifest_proof(ctx.group,route,&self.binding,&self.repo_id,ctx.row,&ctx.selected.transform,ctx.manifest,codec,
                            |manifest,new_held|{
                                let(data_parts,actual_split)=match manifest.data_group.outcome{
                                    WireSplitOutcome::Split{data_parts}=>{ensure!(data_parts>=2&&manifest.data_group.wire_bytes>0,
                                        "V4 generation2 primary split evidence differs");(data_parts,true)},
                                    WireSplitOutcome::PassThrough|WireSplitOutcome::OnePartWrapper=>(1,false)
                                };
                                let proof=CurrentV4LayoutProof{row:ctx.row,manifest,source_file_id:&ctx.selected.source_id,workspace_file_id:workspace_id,
                                    repository_file_id:&self.root_id,profile_digest,baseline_digest:ctx.baseline_digest,catalog_seal_digest:ctx.catalog_digest,
                                    pending_digest:ctx.pending_digest,data_parts,data_wire_bytes:manifest.data_group.wire_bytes,actual_split,
                                    catalog_generation:2,previous_catalog_seal_digest:Some(ctx.prior_catalog_digest),
                                    previous_baseline_digest:Some(ctx.prior_baseline_digest)};
                                let qualify=||->Result<()>{check_source(&file)?;old_held()?;new_held()};
                                qualify()?;let result=use_proof(&proof,&qualify)?;qualify()?;Ok(result)
                            })
                    })
            })
    }
}
