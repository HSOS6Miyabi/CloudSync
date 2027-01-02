//! Actual cold-source local hold for the future restricted read-only v2 route.
//! No provider access, no output file, no catalog/physical journal mutation.
//! This child is registered only with the independently qualified E/CF cold
//! product entry. Sources come solely from the held canonical SQL/journal chain.
use super::*;
use crate::direct_s3_catalog_enrollment::ReadonlyS3ProcessorGrant;
use crate::direct::direct_processor_catalog::catalog_v2::cold::LocalV2ColdGroup;

#[derive(Debug,PartialEq,Eq)]
#[doc(hidden)] pub struct ColdV2SourceDigests{pub bytes:u64,pub blake3:String}

#[doc(hidden)] pub struct ColdV2HeldSource{held:HeldProcessorSource,logical_id:String}
impl ColdV2HeldSource{
    #[doc(hidden)] pub fn relative(&self)->&str{self.held.relative()}
    #[doc(hidden)] pub fn logical_id(&self)->&str{&self.logical_id}
    #[doc(hidden)] pub fn physical_id(&self)->&str{self.held.physical_id()}
    #[doc(hidden)] pub fn size(&self)->u64{self.held.size()}
    #[doc(hidden)] pub fn hash(&self)->&str{self.held.hash()}
    pub(crate) fn verify(&self)->Result<()>{self.held.verify()}
    pub(crate) fn pack_plaintext(&self)->Result<Vec<u8>>{
        ensure!(self.size()<=PACK_PLAIN_MAX,"v2 cold Pack plaintext bound");
        self.held.read_exact(true)?.context("v2 cold held Pack plaintext absent")
    }
    // Capture read the held source through EOF. Keep full verification at transaction boundaries.
    #[doc(hidden)] pub fn digests(&self)->Result<ColdV2SourceDigests>{
        self.held.check_identity()?;
        Ok(ColdV2SourceDigests{bytes:self.size(),blake3:self.hash().to_owned()})
    }
}

#[doc(hidden)] pub struct ColdV2HeldGroup{operation:String,plan_digest:String,sources:Vec<ColdV2HeldSource>}
impl ColdV2HeldGroup{
    #[doc(hidden)] pub fn operation(&self)->&str{&self.operation}
    #[doc(hidden)] pub fn plan_digest(&self)->&str{&self.plan_digest}
    #[doc(hidden)] pub fn sources(&self)->&[ColdV2HeldSource]{&self.sources}
    fn verify(&self,group:&LocalV2ColdGroup)->Result<()>{
        ensure!(self.operation==group.operation()&&self.plan_digest==group.plan_digest()&&self.sources.len()==group.sources().len(),"v2 cold held source operation drift");
        for(s,c)in self.sources.iter().zip(group.sources()){
            ensure!(s.relative()==c.relative()&&s.logical_id()==c.logical_id()&&s.physical_id()==c.physical_id()
                &&s.size()==c.size()&&s.hash()==c.hash(),"v2 cold held source candidate drift");s.verify()?;
        }Ok(())
    }
}

#[doc(hidden)] pub struct ColdV2HeldSelection<'g>{grant:&'g ReadonlyS3ProcessorGrant,groups:Vec<ColdV2HeldGroup>}
impl<'g> ColdV2HeldSelection<'g>{
    #[doc(hidden)] pub fn open(grant:&'g ReadonlyS3ProcessorGrant)->Result<Self>{
        grant.verify_local()?;let chain=grant.local_chain();
        ensure!(chain.generation()>0&&chain.generation()<=16&&chain.groups().len()==chain.generation() as usize,"v2 cold completed operation bound");
        let mut groups=Vec::new();let(mut paths,mut ids,mut logicals)=(BTreeSet::new(),BTreeSet::new(),BTreeSet::new());let mut total=0u64;
        for group in chain.groups(){
            let mut sources=Vec::new();
            for c in group.sources(){
                ensure!(paths.len()<128&&paths.insert(c.relative().to_lowercase())&&ids.insert(c.physical_id().to_owned())&&logicals.insert(c.logical_id().to_owned()),
                    "v2 cold selected source census/alias");
                total=total.checked_add(c.size()).context("v2 cold selected extent")?;ensure!(total<=2*MAX_SOURCE,"v2 cold selected byte bound");
                let held=HeldProcessorSource::open(grant.root_path(),c.relative(),c.size(),c.hash(),chain.selection(),false)?;
                ensure!(held.physical_id()==c.physical_id(),"v2 cold selected source physical identity changed");
                sources.push(ColdV2HeldSource{held,logical_id:c.logical_id().to_owned()});
            }
            let g=ColdV2HeldGroup{operation:group.operation().to_owned(),plan_digest:group.plan_digest().to_owned(),sources};g.verify(group)?;groups.push(g);
        }
        let out=Self{grant,groups};out.verify()?;Ok(out)
    }
    #[doc(hidden)] pub fn grant(&self)->&ReadonlyS3ProcessorGrant{self.grant}
    #[doc(hidden)] pub fn groups(&self)->&[ColdV2HeldGroup]{&self.groups}
    #[doc(hidden)] pub fn verify(&self)->Result<()>{
        self.grant.verify_local()?;let chain=self.grant.local_chain();ensure!(self.groups.len()==chain.groups().len(),"v2 cold selected operation count changed");
        for(g,c)in self.groups.iter().zip(chain.groups()){g.verify(c)?;}
        self.grant.verify_local()
    }
}
