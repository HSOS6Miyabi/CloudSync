//! Actual cold-source local hold for the future restricted read-only v2 route.
//! No provider access, no output file, no catalog/physical journal mutation.
//! This child is registered only with the independently qualified E/CF cold
//! product entry. Sources come solely from the held canonical SQL/journal chain.
use super::*;
use crate::direct_s3_catalog_enrollment::ReadonlyS3ProcessorGrant;
use crate::direct::direct_processor_catalog::catalog_v2::cold::LocalV2ColdGroup;
use md5::{Digest as _,Md5};
use sha1::Sha1;
use sha2::Sha256;

#[derive(Debug,PartialEq,Eq)]
pub(crate) struct ColdV2SourceDigests{pub bytes:u64,pub blake3:String,pub sha256:String,pub md5:String,pub sha1:String}

pub(crate) struct ColdV2HeldSource{held:HeldProcessorSource,logical_id:String}
impl ColdV2HeldSource{
    pub(crate) fn relative(&self)->&str{self.held.relative()}
    pub(crate) fn logical_id(&self)->&str{&self.logical_id}
    pub(crate) fn physical_id(&self)->&str{self.held.physical_id()}
    pub(crate) fn size(&self)->u64{self.held.size()}
    pub(crate) fn hash(&self)->&str{self.held.hash()}
    pub(crate) fn verify(&self)->Result<()>{self.held.verify()}
    pub(crate) fn pack_plaintext(&self)->Result<Vec<u8>>{
        ensure!(self.size()<=PACK_PLAIN_MAX,"v2 cold Pack plaintext bound");
        self.held.read_exact(true)?.context("v2 cold held Pack plaintext absent")
    }
    // All four digests refer to the same actual held source+EOF. No pathname
    // reopen or output write. BLAKE3 must still match the durable candidate.
    pub(crate) fn digests(&self)->Result<ColdV2SourceDigests>{
        self.held.check_identity()?;
        let mut f=self.held.file.try_clone()?;f.seek(SeekFrom::Start(0))?;
        let(mut b3,mut sha256,mut md5,mut sha1)=(blake3::Hasher::new(),Sha256::new(),Md5::new(),Sha1::new());
        let mut remain=self.size();let mut buf=[0u8;64*1024];
        while remain>0{let n=remain.min(buf.len() as u64) as usize;f.read_exact(&mut buf[..n])?;
            b3.update(&buf[..n]);sha256.update(&buf[..n]);md5.update(&buf[..n]);sha1.update(&buf[..n]);remain-=n as u64;}
        ensure!(f.read(&mut buf[..1])?==0,"v2 cold source extent changed");self.held.check_identity()?;
        let blake3=b3.finalize().to_hex().to_string();ensure!(blake3==self.hash(),"v2 cold held source durable digest mismatch");
        Ok(ColdV2SourceDigests{bytes:self.size(),blake3,sha256:format!("{:x}",sha256.finalize()),
            md5:format!("{:x}",md5.finalize()),sha1:format!("{:x}",sha1.finalize())})
    }
}

pub(crate) struct ColdV2HeldGroup{operation:String,plan_digest:String,sources:Vec<ColdV2HeldSource>}
impl ColdV2HeldGroup{
    pub(crate) fn operation(&self)->&str{&self.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.plan_digest}
    pub(crate) fn sources(&self)->&[ColdV2HeldSource]{&self.sources}
    fn verify(&self,group:&LocalV2ColdGroup)->Result<()>{
        ensure!(self.operation==group.operation()&&self.plan_digest==group.plan_digest()&&self.sources.len()==group.sources().len(),"v2 cold held source operation drift");
        for(s,c)in self.sources.iter().zip(group.sources()){
            ensure!(s.relative()==c.relative()&&s.logical_id()==c.logical_id()&&s.physical_id()==c.physical_id()
                &&s.size()==c.size()&&s.hash()==c.hash(),"v2 cold held source candidate drift");s.verify()?;
        }Ok(())
    }
}

pub(crate) struct ColdV2HeldSelection<'g>{grant:&'g ReadonlyS3ProcessorGrant,groups:Vec<ColdV2HeldGroup>}
impl<'g> ColdV2HeldSelection<'g>{
    pub(crate) fn open(grant:&'g ReadonlyS3ProcessorGrant)->Result<Self>{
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
    pub(crate) fn grant(&self)->&ReadonlyS3ProcessorGrant{self.grant}
    pub(crate) fn groups(&self)->&[ColdV2HeldGroup]{&self.groups}
    pub(crate) fn verify(&self)->Result<()>{
        self.grant.verify_local()?;let chain=self.grant.local_chain();ensure!(self.groups.len()==chain.groups().len(),"v2 cold selected operation count changed");
        for(g,c)in self.groups.iter().zip(chain.groups()){g.verify(c)?;}
        self.grant.verify_local()
    }
}
