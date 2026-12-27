//! Managed sync admission decisions, separate from persisted draft observations.
//! No active policy is read or installed by this module.
use anyhow::Result;
use crate::allow_roots::{Selection,Scope};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum DirectoryAdmission{Admitted,TransitOnly,Excluded}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum PendingKind{Upload,ConflictProposal,Replacement}
pub(crate) struct PendingScope<'a>{
 pub path:&'a str,pub kind:PendingKind,pub existing_rule_excludes:bool,
}
pub(crate) struct LegacyAnchor<'a>{
 pub path:&'a str,pub size:u64,pub existing_rule_excludes:bool,
 // Only caller-verified missing anchors with no retained local FileID belong here.
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum NewFileAdmission{Admitted,Excluded,HoldAmbiguousLegacyAnchor}
pub(crate) struct LegacyDirectoryAnchor<'a>{
 pub path:&'a str,pub existing_rule_excludes:bool,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum NewDirectoryAdmission{Admitted,TransitOnly,Excluded,HoldAmbiguousLegacyAnchor}

pub(crate) struct ManagedScopeGate{selection:Option<Selection>}
impl ManagedScopeGate{
 pub(crate) fn checked(selection:Option<Selection>)->Result<Self>{
  let selection=selection.map(Selection::checked).transpose().map_err(|_|anyhow::anyhow!("invalid managed scope selection"))?;
  // None or canonical All preserves the legacy path handling exactly: no
  // additional case-fold/path rejection is imposed on an unscoped sync.
  let selection=selection.filter(|s|*s!=Selection::All);
  Ok(Self{selection})
 }
 fn scope(&self,path:&str,existing_rule_excludes:bool)->Result<Scope>{
   if existing_rule_excludes{return Ok(Scope::Exclude);}
   match &self.selection{
      None=>Ok(Scope::Include),
      Some(s)=>s.classify(path,false).map_err(|_|anyhow::anyhow!("invalid managed scope item")),
   }
 }
 #[cfg(test)]
 pub(crate) fn fixture_only_roots(&self)->Option<&[String]>{match &self.selection{Some(Selection::Only(roots)) if !roots.is_empty()=>Some(roots),_=>None}}
 #[cfg(test)]
 pub(crate) fn fixture_qualified_parents(&self,path:&str)->Result<bool>{
    if !self.file(path,false)?{return Ok(false)}
    for (i,_) in path.match_indices('/'){let parent=&path[..i];match self.directory(parent,false)?{
       DirectoryAdmission::Admitted=>{},DirectoryAdmission::TransitOnly if self.transit_needed(parent,false,path,false)?=>{},_=>return Ok(false),
    }}Ok(true)
 }

 pub(crate) fn file(&self,path:&str,existing_rule_excludes:bool)->Result<bool>{
    Ok(self.scope(path,existing_rule_excludes)?==Scope::Include)
 }
 pub(crate) fn directory(&self,path:&str,existing_rule_excludes:bool)->Result<DirectoryAdmission>{
    Ok(match self.scope(path,existing_rule_excludes)?{
      Scope::Include=>DirectoryAdmission::Admitted,
      Scope::TraverseOnly=>DirectoryAdmission::TransitOnly,
      Scope::Exclude=>DirectoryAdmission::Excluded,
    })
 }
 // No payload reads, baseline resets, journal recovery or mutation here.
 // Activation must call this under the same existing sync.lock as the engine.
 // An affected unresolved operation is HOLD, not discarded or replayed out of scope.
 pub(crate) fn preflight_pending<'a>(&self,rows:impl IntoIterator<Item=PendingScope<'a>>)->Result<()>{
    for row in rows{
      if !self.file(row.path,row.existing_rule_excludes)?{
        match row.kind{
         PendingKind::Upload=>anyhow::bail!("managed scope affects unresolved upload"),
         PendingKind::ConflictProposal=>anyhow::bail!("managed scope affects unresolved conflict proposal"),
         PendingKind::Replacement=>anyhow::bail!("managed scope affects unresolved replacement"),
        }
      }
    }
    Ok(())
 }
 // For a genuinely new local path, a missing old anchor without FileID may
 // need legacy content matching. Do not read an excluded candidate or infer
 // a duplicate/move if an excluded missing anchor matches metadata size.
 // The caller retains the old baseline and performs only existing admitted
 // reconciliation after a positive decision; this is not a rename grant.
 pub(crate) fn new_file<'a>(&self,path:&str,size:u64,existing_rule_excludes:bool,
    missing_legacy_anchors:impl IntoIterator<Item=LegacyAnchor<'a>>)->Result<NewFileAdmission>{
    if !self.file(path,existing_rule_excludes)?{return Ok(NewFileAdmission::Excluded);}
    for anchor in missing_legacy_anchors{
      if anchor.size==size&&!self.file(anchor.path,anchor.existing_rule_excludes)?{
         return Ok(NewFileAdmission::HoldAmbiguousLegacyAnchor);
      }
    }
    Ok(NewFileAdmission::Admitted)
 }
 // A missing directory without a retained FileID has no content-size oracle.
 // Preserve the existing conservative ambiguity boundary across excluded scope.
 pub(crate) fn new_directory<'a>(&self,path:&str,existing_rule_excludes:bool,
    missing_legacy_anchors:impl IntoIterator<Item=LegacyDirectoryAnchor<'a>>)->Result<NewDirectoryAdmission>{
    let intended=self.directory(path,existing_rule_excludes)?;
    if intended==DirectoryAdmission::Excluded{return Ok(NewDirectoryAdmission::Excluded);}
    for anchor in missing_legacy_anchors{
      if self.directory(anchor.path,anchor.existing_rule_excludes)?!=DirectoryAdmission::Admitted{
         return Ok(NewDirectoryAdmission::HoldAmbiguousLegacyAnchor);
      }
    }
    Ok(match intended{
       DirectoryAdmission::Admitted=>NewDirectoryAdmission::Admitted,
       DirectoryAdmission::TransitOnly=>NewDirectoryAdmission::TransitOnly,
       DirectoryAdmission::Excluded=>NewDirectoryAdmission::Excluded,
    })
 }
 // Transit parent creation requires an actual admitted descendant operation.
 // This decision does not itself authorize that operation or parent creation.
 pub(crate) fn transit_needed(&self,parent:&str,parent_excluded:bool,child:&str,child_excluded:bool)->Result<bool>{
    if self.directory(parent,parent_excluded)?!=DirectoryAdmission::TransitOnly||!self.file(child,child_excluded)?{return Ok(false);}
    let p=parent.to_lowercase();let c=child.to_lowercase();
    Ok(c.strip_prefix(&p).is_some_and(|suffix|suffix.starts_with('/')))
 }
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test]
 fn managed_scope_gate_preserves_unscoped_and_explicit_all(){
    for selection in [None,Some(Selection::All)]{
      let gate=ManagedScopeGate::checked(selection).unwrap();
      // This deliberately unqualified path is not newly normalized by the
      // no-policy gate; the engine retains its existing path validation.
      assert!(gate.file("legacy\name",false).unwrap());
      assert_eq!(gate.directory("legacy\name",false).unwrap(),DirectoryAdmission::Admitted);
      assert!(gate.preflight_pending([PendingScope{path:"known",kind:PendingKind::Replacement,existing_rule_excludes:false}]).is_ok());
      assert_eq!(gate.new_file("new",3,false,[LegacyAnchor{path:"old",size:3,existing_rule_excludes:false}]).unwrap(),NewFileAdmission::Admitted);
      assert_eq!(gate.new_directory("new",false,[LegacyDirectoryAnchor{path:"old",existing_rule_excludes:false}]).unwrap(),NewDirectoryAdmission::Admitted);
    }
 }
 #[test]
 fn managed_scope_gate_classifies_transit_and_manual_exclusions(){
    let gate=ManagedScopeGate::checked(Some(Selection::Only(vec!["A/Included".into()]))).unwrap();
    assert_eq!(gate.directory("A",false).unwrap(),DirectoryAdmission::TransitOnly);
    assert!(!gate.file("A",false).unwrap());
    assert!(gate.file("A/Included/new.txt",false).unwrap());
    assert!(!gate.file("A/Included-other/new.txt",false).unwrap());
    assert!(!gate.file("A/Included/new.txt",true).unwrap());
    assert!(gate.transit_needed("A",false,"A/Included/new.txt",false).unwrap());
    assert!(!gate.transit_needed("A",false,"A-other/Included/new.txt",false).unwrap());
    assert!(!gate.transit_needed("A",false,"A/Included/new.txt",true).unwrap());
    assert!(!gate.transit_needed("A",true,"A/Included/new.txt",false).unwrap());
 }
 #[test]
 fn managed_scope_gate_holds_affected_pending_and_legacy_ambiguity(){
    let gate=ManagedScopeGate::checked(Some(Selection::Only(vec!["In".into()]))).unwrap();
    for(kind,message)in [(PendingKind::Upload,"managed scope affects unresolved upload"),(PendingKind::ConflictProposal,"managed scope affects unresolved conflict proposal"),(PendingKind::Replacement,"managed scope affects unresolved replacement")]{
      assert_eq!(gate.preflight_pending([PendingScope{path:"Out/old",kind,existing_rule_excludes:false}]).unwrap_err().to_string(),message);
      assert!(gate.preflight_pending([PendingScope{path:"In/old",kind,existing_rule_excludes:false}]).is_ok());
    }
    assert_eq!(gate.new_file("Out/new",4,false,std::iter::once_with(||panic!("excluded candidate must not inspect anchors"))).unwrap(),NewFileAdmission::Excluded);
    assert_eq!(gate.new_file("In/new",4,false,[LegacyAnchor{path:"Out/old",size:4,existing_rule_excludes:false}]).unwrap(),NewFileAdmission::HoldAmbiguousLegacyAnchor);
    assert_eq!(gate.new_file("In/new",4,false,[LegacyAnchor{path:"Out/old",size:5,existing_rule_excludes:false}]).unwrap(),NewFileAdmission::Admitted);
    assert_eq!(gate.new_file("In/new",4,false,[LegacyAnchor{path:"In/old",size:4,existing_rule_excludes:false}]).unwrap(),NewFileAdmission::Admitted);
    assert_eq!(gate.new_directory("In/new",false,[LegacyDirectoryAnchor{path:"Out/old",existing_rule_excludes:false}]).unwrap(),NewDirectoryAdmission::HoldAmbiguousLegacyAnchor);
    assert_eq!(gate.new_directory("In/new",false,[LegacyDirectoryAnchor{path:"In/old",existing_rule_excludes:false}]).unwrap(),NewDirectoryAdmission::Admitted);
    assert_eq!(gate.new_directory("Out/new",false,std::iter::once_with(||panic!("excluded directory must not inspect anchors"))).unwrap(),NewDirectoryAdmission::Excluded);
 }
}