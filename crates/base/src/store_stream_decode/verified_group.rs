//! Authenticated multipart remote wire groups, no whole file spool.
use anyhow::{ensure,Context,Result};
use std::{collections::HashSet,io::{self,Read,Write}};
use crate::storage_config::Stat;
use super::RangeOutput;
const BLOCK:u64=4*1024*1024;
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct MemberPin {pub path:String,pub offset:u64,pub size:u64,pub hash:blake3::Hash}
pub struct VerifiedGroupReader<'a,F,S>{
    pins:&'a [MemberPin],fetch:F,stat:S,expected:u64,expected_hash:blake3::Hash,
    index:usize,member_pos:u64,member_stat:Option<Stat>,member_hash:blake3::Hasher,
    group_pos:u64,group_hash:blake3::Hasher,buffer:Vec<u8>,offset:usize,failed:bool,
}
impl<'a,F,S> VerifiedGroupReader<'a,F,S>
where F:FnMut(&str,u64,u64)->Result<Vec<u8>>,S:FnMut(&str)->Result<Stat>{
    pub fn new(pins:&'a[MemberPin],expected:u64,expected_hash:blake3::Hash,fetch:F,stat:S)->Result<Self>{
        ensure!(!pins.is_empty(),"empty authenticated wire group");
        let mut pos=0u64;let mut names=HashSet::new();
        for member in pins{
            ensure!(member.offset==pos&&names.insert(&member.path),"wire member overlap/order/duplicate");
            pos=pos.checked_add(member.size).context("wire group extent overflow")?;
        }
        ensure!(pos==expected,"wire group extent differs from manifest");
        Ok(Self{pins,fetch,stat,expected,expected_hash,index:0,member_pos:0,member_stat:None,member_hash:blake3::Hasher::new(),
            group_pos:0,group_hash:blake3::Hasher::new(),buffer:Vec::new(),offset:0,failed:false})
    }
    fn fill(&mut self)->Result<bool>{
        self.buffer=Vec::new();self.offset=0;
        while let Some(member)=self.pins.get(self.index){
            if self.member_stat.is_none(){
                let stamp=(self.stat)(&member.path)?;
                ensure!(stamp.file&&stamp.size==member.size,"wire member length differs from manifest");
                self.member_stat=Some(stamp);
            }
            let n=(member.size-self.member_pos).min(BLOCK);
            if n>0{
                let bytes=(self.fetch)(&member.path,self.member_pos,n)?;
                ensure!(bytes.len() as u64==n,"short authenticated wire member");
                self.member_hash.update(&bytes);self.group_hash.update(&bytes);
                self.member_pos+=n;self.group_pos+=n;self.buffer=bytes;
            }
            if self.member_pos==member.size{
                ensure!(self.member_hash.finalize()==member.hash,"wire member digest differs");
                ensure!(self.member_stat.as_ref()==Some(&(self.stat)(&member.path)?),"wire member changed during read");
                self.member_stat=None;self.member_pos=0;self.member_hash=blake3::Hasher::new();self.index+=1;
                if self.index==self.pins.len(){
                    ensure!(self.group_pos==self.expected&&self.group_hash.finalize()==self.expected_hash,
                        "authenticated wire group digest differs");
                }
            }
            if n>0{return Ok(true)}
        }
        Ok(false)
    }
    /// Verify EOF/consumption, including zero-byte terminal member.
    pub fn finish(&mut self)->Result<()>{
        let mut one=[0u8];
        if self.read(&mut one)?!=0||self.failed||self.index!=self.pins.len()
            ||self.group_pos!=self.expected||self.group_hash.finalize()!=self.expected_hash{
            self.failed=true;anyhow::bail!("wire group not fully consumed");
        }
        Ok(())
    }
}
impl<F,S> Read for VerifiedGroupReader<'_,F,S>
where F:FnMut(&str,u64,u64)->Result<Vec<u8>>,S:FnMut(&str)->Result<Stat>{
    fn read(&mut self,out:&mut[u8])->io::Result<usize>{
        if self.failed{return Err(io::Error::other("wire group already failed"))}
        if out.is_empty(){return Ok(0)}
        if self.offset==self.buffer.len(){
            match self.fill(){Ok(false)=>return Ok(0),Ok(true)=>{},Err(e)=>{self.failed=true;return Err(io::Error::other(e));}}
        }
        let n=out.len().min(self.buffer.len()-self.offset);
        out[..n].copy_from_slice(&self.buffer[self.offset..self.offset+n]);self.offset+=n;Ok(n)
    }
}

/// Private logical-range verifier; output never leaves caller before return.
/// Trusted external expected is required (manifest/known identity).
pub fn verified_logical_range(
    expected_len:u64,expected_hash:blake3::Hash,offset:u64,len:u64,
    decode:impl FnOnce(&mut dyn Write)->Result<()>,
)->Result<Vec<u8>>{
    let end=offset.checked_add(len).context("logical range overflow")?;
    ensure!(end<=expected_len&&len<=128*1024*1024,"logical range beyond bounded extent");
    let mut bytes=Vec::new();
    let mut range=RangeOutput::new(&mut bytes,offset,len)?;
    range.max_total=expected_len;
    decode(&mut range)?;
    ensure!(!range.failed&&range.total==expected_len&&range.hash.finalize()==expected_hash&&range.selected==len,
        "decoded logical digest or size differs from manifest");
    drop(range);
    Ok(bytes)
}
