//! Bounded contiguous retention admission and filesystem census qualification
//! for marker4 generation chains (generations 2..=8, up to 512 held members).
//! Any gap, extra/staging entry, or incomplete journal holds without fallback.
use super::*;

#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct ChainInventory{
    pub(super) journal_root:Vec<String>,
    pub(super) chain_dirs:Vec<String>,
    pub(super) chain_members:Vec<(String,Vec<String>)>,
    pub(super) logical_groups:Vec<String>,
    pub(super) catalog_generations:Vec<String>,
    pub(super) proposal_records:Vec<String>,
}
fn generation_name(g:u64)->String{format!("generation-{g:020}")}
fn chain_name(g:u64,suffix:&str)->String{format!("chain-{g:020}.{suffix}")}
fn same_names(a:&[String],b:&[String])->bool{
    let aa:BTreeSet<_>=a.iter().collect();let bb:BTreeSet<_>=b.iter().collect();
    aa.len()==a.len()&&bb.len()==b.len()&&aa==bb
}
fn journal_member_names()->Vec<String>{["selected.pending","p5","manifest.v4","baseline.v4"].iter().map(|s|(*s).into()).collect()}
fn list_bounded_names(dir:&Path,cap:usize)->Result<Vec<String>>{
    let mut out=Vec::new();
    for entry in fs::read_dir(dir)?{
        let entry=entry?;
        ensure!(out.len()<cap,"V4 chain directory census exceeds bound");
        let name=entry.file_name().into_string().map_err(|_|anyhow::anyhow!("V4 chain nonunicode census entry"))?;
        out.push(name);
    }
    out.sort();
    Ok(out)
}
impl ChainInventory{
    pub(super) fn collect(repo_root:&Path,journal_root:&Path)->Result<Self>{
        let journal_entries=list_bounded_names(journal_root,32)?;
        let logical_groups=list_bounded_names(&repo_root.join(DIRS[0]),32)?;
        let catalog_generations=list_bounded_names(&repo_root.join(DIRS[1]),32)?;
        let proposal_records=list_bounded_names(&repo_root.join(DIRS[2]),64)?;
        let mut chain_dirs=Vec::new();
        let mut chain_members=Vec::new();
        let chain_path=journal_root.join("chain");
        if journal_entries.iter().any(|n|n=="chain"){
            security::ordinary(&chain_path,true)?;
            chain_dirs=list_bounded_names(&chain_path,32)?;
            for dir in &chain_dirs{
                let sub=chain_path.join(dir);
                let meta=fs::symlink_metadata(&sub)?;
                ensure!(meta.is_dir()&&!meta.file_type().is_symlink(),"V4 retained chain entry must be directory");
                security::ordinary(&sub,true)?;
                chain_members.push((dir.clone(),list_bounded_names(&sub,16)?));
            }
        }
        Ok(Self{journal_root:journal_entries,chain_dirs,chain_members,logical_groups,catalog_generations,proposal_records})
    }
    // This is a bounded hint for opening actual held chain metadata, not proof
    // of committed current generation. A stale/partial/staging/unknown name
    // must never cause a fallback to the preceding completed prefix.
    pub(super) fn discover_last(chain_dirs:&[String])->Result<u64>{
        ensure!(chain_dirs.len()<=(MAX_GENERATIONS-2) as usize,"V4 retained generation directory budget");
        let last=2+chain_dirs.len() as u64;
        let expected:Vec<_>=(3..=last).map(generation_name).collect();
        ensure!(same_names(chain_dirs,&expected),"V4 retained chain directory gap/extra/alias");
        Ok(last)
    }
    pub(super) fn expected(history:&BoundedHistory)->Result<Self>{
        let last=history.generation()?;
        ensure!((2..=MAX_GENERATIONS).contains(&last)&&history.anchors.len()==last as usize,"V4 contiguous authenticated history required");
        let mut journal_root:Vec<String>=["selected.pending","manifest.v4","baseline.v4","p5","next"].iter().map(|s|(*s).into()).collect();
        let mut chain_dirs=Vec::new();let mut chain_members=Vec::new();
        let mut logical_groups=Vec::new();let mut catalog_generations=Vec::new();let mut proposal_records=Vec::new();
        if last>=3{journal_root.push("chain".into());}
        for (index,anchor) in history.anchors.iter().enumerate(){
            anchor.check()?;let generation=(index+1) as u64;
            ensure!(anchor.core.generation==generation,"V4 retained authenticated anchor gap");
            if index>0{anchor.following(&history.anchors[index-1])?;}
            logical_groups.push(anchor.core.row.storage_id.clone());
            catalog_generations.push(generation_name(generation));
            if generation<=2{
                proposal_records.push(format!("{}.v4-intent",anchor.core.row.proposal_id));
                proposal_records.push(format!("{}.v4-attempt",anchor.core.row.proposal_id));
            }else{
                let name=generation_name(generation);chain_dirs.push(name.clone());
                chain_members.push((name,journal_member_names()));
                proposal_records.push(chain_name(generation,"intent"));
                proposal_records.push(chain_name(generation,"attempt"));
            }
        }
        Ok(Self{journal_root,chain_dirs,chain_members,logical_groups,catalog_generations,proposal_records})
    }
    pub(super) fn qualify_exact(&self,history:&BoundedHistory)->Result<()>{
        let expected=Self::expected(history)?;
        ensure!(Self::discover_last(&self.chain_dirs)?==history.generation()?&&
            same_names(&self.journal_root,&expected.journal_root)&&same_names(&self.chain_dirs,&expected.chain_dirs)&&
            same_names(&self.logical_groups,&expected.logical_groups)&&same_names(&self.catalog_generations,&expected.catalog_generations)&&
            same_names(&self.proposal_records,&expected.proposal_records)&&self.chain_members.len()==expected.chain_members.len(),
            "V4 retained chain incomplete/unexpected/staging census");
        let mut names=BTreeSet::new();
        for (generation,files) in &self.chain_members{
            ensure!(names.insert(generation),"V4 retained duplicate generation inventory");
            let (_,members)=expected.chain_members.iter().find(|(g,_)|g==generation).context("V4 unknown retained journal")?;
            ensure!(same_names(files,members),"V4 retained generation missing baseline or unexpected journal file");
        }
        Ok(())
    }
}

#[cfg(test)]
std::thread_local!{
    static TEST_EXTRA_HELD_MEMBERS:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};
}
#[cfg(test)]
pub(crate) fn set_test_extra_held_members(extra:usize){
    TEST_EXTRA_HELD_MEMBERS.with(|c|c.set(extra));
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum AdvanceObservation{NoChange,Prepare{generation:u64},GenerationLimit,MemberLimit}
// Shape classification only. Current source ID and bytes are required to
// originate from a retained resident handle with exact full BLAKE3+EOF. The
// existing committed history remains read-only even on exhaustion.
pub(super) fn classify_advance(history:&BoundedHistory,inventory:&ChainInventory,expected:u64,
    expected_catalog:&str,expected_baseline:&str,source_id:&str,source_bytes:u64,source_digest:&str)->Result<AdvanceObservation>{
    inventory.qualify_exact(history)?;
    let anchor=history.current()?;
    ensure!(expected==anchor.core.generation&&expected_catalog==anchor.core.catalog.digest&&expected_baseline==anchor.baseline.digest,
        "V4 stale current predecessor; no fallback");
    ensure!(source_id==anchor.core.scope.source_file_id&&source_bytes<=LargeScaleLimits::standard_large().max_logical_bytes&&hash_shape(source_digest),
        "V4 selected original source identity/extent/digest unqualified");
    if source_digest==anchor.core.row.logical_digest{
        ensure!(source_bytes==anchor.core.row.logical_bytes,"V4 contradictory unchanged selected extent");
        return Ok(AdvanceObservation::NoChange)
    }
    if expected>=MAX_GENERATIONS{return Ok(AdvanceObservation::GenerationLimit)}
    let effective_members={
        #[cfg(test)]
        {history.member_count.saturating_add(TEST_EXTRA_HELD_MEMBERS.with(|c|c.get()))}
        #[cfg(not(test))]
        {history.member_count}
    };
    if effective_members.checked_add(MAX_GROUP_MEMBERS).is_none_or(|n|n>MAX_HELD_HISTORY_MEMBERS){
        return Ok(AdvanceObservation::MemberLimit)
    }
    Ok(AdvanceObservation::Prepare{generation:expected+1})
}
