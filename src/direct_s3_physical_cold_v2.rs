// Read-only V2 owner anchor component, deliberately not a data-bearing grant.
// The later local SQL/session/receipt chain and current P6 remote proof must
// qualify before any externally visible cold-read success. No mutation API.
use super::*;

struct HeldV2CatalogMarker{dir:DirectoryFence,file:std::sync::Mutex<File>,id:String,raw:Vec<u8>,owner:String,epoch:String}
impl HeldV2CatalogMarker{
    fn open(dir:DirectoryFence,scope:&str,physical_dir:&str,physical_journal:&str)->Result<Self>{
        dir.verify()?;security::private_dir(&dir.path)?;
        let path=dir.path.join(INTENT);let m=fs::symlink_metadata(&path)?;resident(&m)?;
        ensure!(m.is_file()&&m.len()>0&&m.len()<=MAX_RECORD as u64,"v2 cold catalog marker extent");
        let mut file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        let id=security::locked_id(&file)?;resident(&file.metadata()?)?;
        security::private_file_locked(&file)?;security::locked_path_matches(&file,&path)?;
        let mut raw=Vec::new();(&mut file).take(MAX_RECORD as u64+1).read_to_end(&mut raw)?;
        ensure!(raw.len() as u64==m.len(),"v2 cold marker extent changed");
        let v:serde_json::Value=serde_json::from_slice(&raw)?;
        let owner=text_fact(&v,"owner")?;let epoch=text_fact(&v,"epoch")?;
        ensure!(model::valid_hash(&owner)&&model::valid_hash(&epoch)&&raw==serde_json::to_vec(
            &serde_json::json!({"schema":2,"phase":"processor_catalog_owner_v2","scope":scope,"owner":owner,"epoch":epoch,
                "physical_dir":physical_dir,"physical_journal":physical_journal}))?,"v2 cold marker/anchor mismatch");
        let out=Self{dir,file:std::sync::Mutex::new(file),id,raw,owner,epoch};out.verify()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        self.dir.verify()?;security::private_dir(&self.dir.path)?;
        let path=self.dir.path.join(INTENT);let m=fs::symlink_metadata(&path)?;resident(&m)?;
        let mut f=self.file.lock().map_err(|_|anyhow::anyhow!("v2 cold catalog marker lock poisoned"))?;
        resident(&f.metadata()?)?;security::private_file_locked(&f)?;security::locked_path_matches(&f,&path)?;
        ensure!(m.is_file()&&m.len()==self.raw.len() as u64&&f.metadata()?.len()==m.len()&&security::locked_id(&f)?==self.id,
            "v2 cold catalog marker physical drift");
        f.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();(&mut *f).take(MAX_RECORD as u64+1).read_to_end(&mut raw)?;
        security::locked_path_matches(&f,&path)?;ensure!(raw==self.raw,"v2 cold catalog marker bytes changed");Ok(())
    }
}

struct ColdV2OwnerAnchor{
    owner:LocalDraftRequalification,config:HeldFixtureConfig,qualification_journal:AttemptJournal,
    physical:PhysicalJournalV2,marker:HeldV2CatalogMarker,binding:Binding,
    qualification:CompletedPrepublication,owner_bytes:Vec<u8>,bucket:String,prefix:String,
}
impl ColdV2OwnerAnchor{
    // No writable ordinary Workspace/Index/store operation; the existing
    // draft is read/no-delete locked. Ordinary/draft active writer excluded.
    // This alone never qualifies actual catalog or session state.
    fn open(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,reviewed:&str,explicit:bool)->Result<Self>{
        let owner=requalify_existing_local_draft(root,state,storage,reviewed,explicit)?;
        let config=HeldFixtureConfig::open(&owner)?;
        let(bucket,prefix)=literal_fixture_config(&config.config)?;
        let journal_dir=DirectoryFence::open(journal_state)?;let catalog_dir=DirectoryFence::open(catalog_state)?;let physical_dir=DirectoryFence::open(physical_state)?;
        for dir in [&journal_dir,&catalog_dir,&physical_dir]{
            ensure!(separated(&dir.path,&owner.root.path)&&separated(&dir.path,&owner.state.path)&&separated(&dir.path,&config.path),
                "v2 cold state overlaps selected owner");
        }
        ensure!(separated(&journal_dir.path,&catalog_dir.path)&&separated(&journal_dir.path,&physical_dir.path)
            &&separated(&catalog_dir.path,&physical_dir.path),"v2 cold independent state overlap");
        let physical=PhysicalJournalV2::read_cold(physical_dir)?;
        let parsed=physical.verify()?;
        ensure!(parsed.rows.len()>=2&&parsed.rows.len()<=82
            &&parsed.rows.last().is_some_and(|r|matches!(r.0,PhaseV2::CatalogCreated|PhaseV2::HostAckCommitted)),
            "v2 physical journal incomplete; HOLD");
        let(physical_dir_id,physical_id)=physical.anchor_ids()?;
        let marker=HeldV2CatalogMarker::open(catalog_dir,&owner.scope_digest,physical_dir_id,physical_id)?;
        let qualification_journal=AttemptJournal::inspect_sealed(journal_dir)?;
        let binding=Binding::new("direct-s3",&owner.draft.destination_digest,&owner.scope_digest)
            .map_err(|_|anyhow::anyhow!("v2 cold dedicated binding"))?;
        let v1_scope=qualification_scope_fields(&owner,&config,&qualification_journal,&marker.dir.id,&marker.id)?;
        let journal_scope=digest(&serde_json::to_vec(&("direct-s3-physical-v2",&v1_scope,physical_dir_id,physical_id))?);
        let owner_bytes=serde_json::to_vec(&serde_json::json!({"schema":2,"draft":owner.scope_digest,"destination":owner.draft.destination_digest,
            "local_database":owner.database_digest,"qualification_scope":journal_scope,"binding":binding,"owner":marker.owner,
            "epoch":marker.epoch,"physical_dir":physical_dir_id,"physical_journal":physical_id}))?;
        ensure!(owner_bytes.len()<=4096,"v2 cold owner bytes bound");
        let qualification=qualify_completed_journal_at_scope(&qualification_journal,&owner,&journal_scope,&owner_bytes,&marker.owner)?;
        let want=serde_json::json!({"owner":marker.owner,"epoch":marker.epoch,"binding":binding,"owner_etag":qualification.owner_etag,
            "owner_digest":digest(&owner_bytes),"qualification_journal_id":qualification_journal.id,
            "qualification_journal_digest":digest(&qualification_journal.raw),"physical_dir":physical_dir_id,
            "physical_journal":physical_id,"probe":qualification.probe_key,"probe_etag":qualification.probe_etag});
        ensure!(parsed.facts.first()==Some(&want),"v2 cold physical Qualified fact mismatch");
        // Check catalog-created physical admission fields before opening any
        // remote operator. The independent SQL inspector later reconstructs
        // exact canonical admission, and confirms actual DB/receipt FIDs.
        let created=parsed.facts.get(1).context("v2 cold catalog creation fact absent")?;
        ensure!(created.get("binding")==Some(&serde_json::to_value(&binding)?)
            &&created.get("owner").and_then(serde_json::Value::as_str)==Some(marker.owner.as_str())
            &&created.get("epoch").and_then(serde_json::Value::as_str)==Some(marker.epoch.as_str())
            &&created.get("root_fid").and_then(serde_json::Value::as_str)==Some(owner.root.id.as_str())
            &&created.get("catalog_root_fid").and_then(serde_json::Value::as_str)==Some(marker.dir.id.as_str())
            &&created.get("catalog_marker_fid").and_then(serde_json::Value::as_str)==Some(marker.id.as_str())
            &&created.get("qualification_prefix_digest").and_then(serde_json::Value::as_str)==parsed.qualification_prefix.as_deref(),
            "v2 cold catalog creation owner/physical anchor mismatch");
        let out=Self{owner,config,qualification_journal,physical,marker,binding,qualification,owner_bytes,bucket,prefix};
        out.verify_local_anchor()?;Ok(out)
    }
    fn verify_local_anchor(&self)->Result<()>{
        self.owner.verify()?;self.config.verify()?;self.qualification_journal.verify()?;self.physical.verify()?;self.marker.verify()
    }
    // This private method is called only after the full local catalog/session
    // and receipt chain is validated. No Store even constructed in open().
    fn verify_current_anchor(&self)->Result<Store>{
        self.verify_local_anchor()?;
        let store=self.config.config.open_direct()?;
        let(op,rt)=parts(&store)?;
        ensure!(op.info().scheme()=="s3"&&op.info().root()==self.prefix&&op.info().name()==self.bucket,"v2 cold operator changed");
        let owner=s3_active_qualification_get_full_once(op,rt,OWNER_KEY,&self.qualification.owner_etag,4096,
            Some(self.owner_bytes.len() as u64),Some(&digest(&self.owner_bytes)))
            .map_err(|_|anyhow::anyhow!("v2 cold current owner not verified"))?;
        ensure!(owner==self.owner_bytes,"v2 cold current owner bytes changed");
        let probe=s3_active_qualification_get_full_once(op,rt,&self.qualification.probe_key,&self.qualification.probe_etag,1024,
            Some(BODY2.len() as u64),Some(&digest(BODY2)))
            .map_err(|_|anyhow::anyhow!("v2 cold retained probe not verified"))?;
        ensure!(probe==BODY2,"v2 cold retained probe bytes changed");
        self.verify_local_anchor()?;Ok(store)
    }
}
