//! Standalone pure contract for WPS folder selection. Not wired into a
//! provider, profile, or desktop. Inputs come from a caller-verified registered
//! workspace envelope, not an editable display label or a path guessed as ID.
//! A root draft is advisory only: uploading, saving account config, changing
//! the attached scope/index, and downloading are intentionally absent.
use std::collections::{BTreeMap, BTreeSet};

const MAX_ITEMS: usize = 100_000;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FolderId {
    pub group: i64,
    /// 0 is WPS's team/space root; group remains strictly positive.
    pub folder: i64,
}

impl FolderId {
    fn valid(self) -> bool { self.group > 0 && self.folder >= 0 }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ScopePin {
    pub account_id: i64,
    /// WPS distinguishes a personal space (company 0) and managed companies.
    pub company_id: i64,
    pub profile_id: String,
    pub workspace_root_id: String,
    pub index_epoch: String,
    pub verified_scope_generation: String,
    /// These are exactly the mounted/authorized cloud roots, not all groups
    /// an account could see. An empty/unknown binding cannot authorize editing.
    pub mounted_roots: BTreeSet<FolderId>,
}

impl ScopePin {
    fn valid(&self) -> bool {
        self.account_id > 0 && self.company_id >= 0
            && !self.mounted_roots.is_empty() && self.mounted_roots.len() <= MAX_ITEMS
            && self.mounted_roots.iter().all(|id|id.valid())
            && [&self.profile_id,&self.workspace_root_id,&self.index_epoch,&self.verified_scope_generation]
                .iter().all(|s|!s.is_empty()&&s.len()<=512&&s.trim()==s.as_str()&&!s.chars().any(char::is_control))
    }
}

#[derive(Clone, Copy)]
pub struct VerifiedFolder {
    pub id: FolderId,
    pub parent: Option<FolderId>,
    pub scope_root: FolderId,
}

/// Prior exact identity persisted under the same registered pin, independent
/// of whether this folder appears in the current partial page.
#[derive(Clone, Copy)]
pub struct SavedRoot {
    pub id: FolderId,
    pub scope_root: FolderId,
}

/// Projection of a verified local workspace directory (not an account path).
pub struct WorkspaceDirectory {
    pub id: FolderId,
    pub relative_path: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError {
    InvalidBinding,
    DifferentBinding,
    UnknownFolder,
    OutsideRoot,
    InvalidPath,
    StaleOrAmbiguous,
    EmptyCloudSelection,
    TooLarge,
}

pub enum RootEdit { Select(FolderId), Deselect(FolderId) }
pub enum WorkspaceEdit { Exclude(String), IncludeAgain(String) }

#[derive(Debug, PartialEq, Eq)]
pub struct RootDraft {
    pub selected: BTreeSet<FolderId>,
    pub preserved_unloaded: BTreeSet<FolderId>,
    /// Changed choices require the real account/setup flow and a compatible
    /// index later. Even false does not imply that anything was saved.
    pub changed_requires_existing_setup_flow: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct WorkspaceDraft {
    pub exclusions: BTreeSet<String>,
    pub changed: bool,
    /// Returns the authoritative mounted roots unchanged; a draft root
    /// selection or a local exclusion can never alter attachment.
    pub unchanged_mounted_roots: BTreeSet<FolderId>,
}

pub struct SelectionSession {
    binding: ScopePin,
    loaded: BTreeMap<FolderId, VerifiedFolder>,
    persisted: BTreeMap<FolderId, FolderId>,
    workspace: BTreeMap<String, FolderId>,
    previous_exclusions: BTreeSet<String>,
}

fn scope_ok(pin:&ScopePin,id:FolderId,root:FolderId)->bool {
    id.valid() && root.valid() && id.group==root.group && pin.mounted_roots.contains(&root)
}

fn relative(path:&str)->bool {
    path.len()<=1024 && path.split('/').count()<=MAX_DEPTH
        && path.split('/').all(|x|{
            if x.is_empty() || x=="." || x==".." || x.len()>255 || x.trim()!=x
                || x.ends_with('.') || x.chars().any(|c|c.is_control()||"\\:*?\"<>|".contains(c)) {
                return false;
            }
            let base=x.split('.').next().unwrap_or_default().to_ascii_uppercase();
            !matches!(base.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$")
                && !base.strip_prefix("COM").or_else(||base.strip_prefix("LPT"))
                    .is_some_and(|v|matches!(v,"0"|"1"|"2"|"3"|"4"|"5"|"6"|"7"|"8"|"9"|"¹"|"²"|"³"))
        })
}

impl SelectionSession {
    pub fn from_registered_inputs(
        expected:&ScopePin,
        verified:ScopePin,
        folder_rows:impl IntoIterator<Item=VerifiedFolder>,
        saved_roots:impl IntoIterator<Item=SavedRoot>,
        workspace_rows:impl IntoIterator<Item=WorkspaceDirectory>,
        existing_exclusions:impl IntoIterator<Item=String>,
    )->Result<Self,SelectionError> {
        if !expected.valid() || !verified.valid(){return Err(SelectionError::InvalidBinding)}
        if expected!=&verified{return Err(SelectionError::DifferentBinding)}

        let mut loaded=BTreeMap::new();
        for (i,v) in folder_rows.into_iter().enumerate(){
            if i>=MAX_ITEMS{return Err(SelectionError::TooLarge)}
            if !scope_ok(&verified,v.id,v.scope_root) {return Err(SelectionError::OutsideRoot)}
            if v.id==v.scope_root {
                if v.parent.is_some(){return Err(SelectionError::OutsideRoot)}
            } else if !v.parent.is_some_and(|p|p.valid()&&p.group==v.id.group) {
                return Err(SelectionError::OutsideRoot);
            }
            if loaded.insert(v.id,v).is_some(){return Err(SelectionError::StaleOrAmbiguous)}
        }
        // A claimed scope_root tag alone is insufficient. Require a bounded
        // parent chain to that precise authorized root. The root may be on a
        // page not yet loaded, but every intermediate ancestor must be known.
        for node in loaded.values(){
            let mut current=node.id;
            let mut reached=false;
            for _ in 0..=MAX_DEPTH {
                if current==node.scope_root{reached=true;break}
                let parent=loaded.get(&current).ok_or(SelectionError::UnknownFolder)?;
                if parent.scope_root!=node.scope_root{return Err(SelectionError::OutsideRoot)}
                current=parent.parent.ok_or(SelectionError::OutsideRoot)?;
            }
            if !reached{return Err(SelectionError::StaleOrAmbiguous)}
        }

        let mut persisted=BTreeMap::new();
        for (i,root) in saved_roots.into_iter().enumerate(){
            if i>=MAX_ITEMS{return Err(SelectionError::TooLarge)}
            if !scope_ok(&verified,root.id,root.scope_root){return Err(SelectionError::OutsideRoot)}
            if loaded.get(&root.id).is_some_and(|f|f.scope_root!=root.scope_root){
                return Err(SelectionError::OutsideRoot);
            }
            if persisted.insert(root.id,root.scope_root).is_some(){return Err(SelectionError::StaleOrAmbiguous)}
        }
        if persisted.is_empty(){return Err(SelectionError::EmptyCloudSelection)}

        let mut workspace=BTreeMap::new();
        let mut spelling=BTreeSet::new();
        let mut ancestors=BTreeMap::<String,String>::new();
        let mut identity=BTreeSet::new();
        for (i,node) in workspace_rows.into_iter().enumerate(){
            if i>=MAX_ITEMS{return Err(SelectionError::TooLarge)}
            if !relative(&node.relative_path){return Err(SelectionError::InvalidPath)}
            if !loaded.contains_key(&node.id){return Err(SelectionError::UnknownFolder)}
            if !spelling.insert(node.relative_path.to_lowercase()) || !identity.insert(node.id){
                return Err(SelectionError::StaleOrAmbiguous);
            }
            // Case disagreement in an ancestor is also ambiguous on Windows
            // even if two different complete paths never collide literally.
            for end in node.relative_path.match_indices('/').map(|(end,_)|end)
                .chain(std::iter::once(node.relative_path.len())) {
                let prefix=&node.relative_path[..end];
                if ancestors.insert(prefix.to_lowercase(),prefix.to_owned())
                    .is_some_and(|old|old.as_str()!=prefix) {
                    return Err(SelectionError::StaleOrAmbiguous);
                }
            }
            workspace.insert(node.relative_path,node.id);
        }

        let mut previous_exclusions=BTreeSet::new();
        let mut previous_folded=BTreeSet::new();
        for (i,path) in existing_exclusions.into_iter().enumerate(){
            if i>=MAX_ITEMS{return Err(SelectionError::TooLarge)}
            if !relative(&path){return Err(SelectionError::InvalidPath)}
            if !previous_folded.insert(path.to_lowercase()){return Err(SelectionError::StaleOrAmbiguous)}
            previous_exclusions.insert(path);
        }
        // If a prior exclusion and the catalogue differ only in spelling, hold
        // instead of silently dropping or duplicating a Windows rule.
        for path in &previous_exclusions{
            if spelling.contains(&path.to_lowercase()) && !workspace.contains_key(path){
                return Err(SelectionError::StaleOrAmbiguous);
            }
        }
        Ok(Self{binding:verified,loaded,persisted,workspace,previous_exclusions})
    }

    fn fresh(&self,expected:&ScopePin)->Result<(),SelectionError>{
        if !expected.valid(){return Err(SelectionError::InvalidBinding)}
        if expected!=&self.binding{return Err(SelectionError::DifferentBinding)}
        Ok(())
    }

    fn in_persisted_selection(&self,mut id:FolderId)->bool {
        for _ in 0..=MAX_DEPTH {
            if self.persisted.contains_key(&id){return true}
            if let Some(parent)=self.loaded.get(&id).and_then(|n|n.parent){id=parent}
            else{return false}
        }
        false
    }

    /// Full ordered set, built by deltas instead of replacing it with visible
    /// checkboxes. Never delete an unloaded persisted root as a side effect.
    pub fn preview_cloud_roots(
        &self, expected:&ScopePin, edits:impl IntoIterator<Item=RootEdit>,
    )->Result<RootDraft,SelectionError>{
        self.fresh(expected)?;
        let initial=self.persisted.keys().copied().collect::<BTreeSet<_>>();
        let mut selected=initial.clone();
        for (i,edit) in edits.into_iter().enumerate(){
            if i>=MAX_ITEMS{return Err(SelectionError::TooLarge)}
            let (id,select)=match edit{RootEdit::Select(id)=>(id,true),RootEdit::Deselect(id)=>(id,false)};
            if !id.valid()||!self.binding.mounted_roots.iter().any(|r|r.group==id.group){
                return Err(SelectionError::OutsideRoot);
            }
            if !self.loaded.contains_key(&id){return Err(SelectionError::UnknownFolder)}
            if select{selected.insert(id);}else{selected.remove(&id);}
        }
        if selected.is_empty(){return Err(SelectionError::EmptyCloudSelection)}
        let preserved_unloaded=initial.iter().copied().filter(|id|!self.loaded.contains_key(id)).collect();
        Ok(RootDraft {changed_requires_existing_setup_flow:selected!=initial,selected,preserved_unloaded})
    }

    /// Edits apply only to the *persisted* selected roots, never a pending
    /// RootDraft. An unknown path, even if textually below a valid path, is
    /// not a verified working-directory mapping.
    pub fn preview_workspace_exclusions(
        &self, expected:&ScopePin, edits:impl IntoIterator<Item=WorkspaceEdit>,
    )->Result<WorkspaceDraft,SelectionError>{
        self.fresh(expected)?;
        let mut exclusions=self.previous_exclusions.clone();
        for (i,edit) in edits.into_iter().enumerate(){
            if i>=MAX_ITEMS{return Err(SelectionError::TooLarge)}
            let (path,exclude)=match edit{WorkspaceEdit::Exclude(p)=>(p,true),WorkspaceEdit::IncludeAgain(p)=>(p,false)};
            if !relative(&path){return Err(SelectionError::InvalidPath)}
            let id=*self.workspace.get(&path).ok_or(SelectionError::UnknownFolder)?;
            if !self.in_persisted_selection(id){return Err(SelectionError::OutsideRoot)}
            if exclude{exclusions.insert(path);}else{exclusions.remove(&path);}
        }
        Ok(WorkspaceDraft {changed:exclusions!=self.previous_exclusions,exclusions,unchanged_mounted_roots:self.binding.mounted_roots.clone()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(group:i64,folder:i64)->FolderId{FolderId{group,folder}}
    fn pin()->ScopePin{
        ScopePin{account_id:11,company_id:0,profile_id:"synthetic-profile".into(),workspace_root_id:"synthetic-root".into(),index_epoch:"index-v1".into(),verified_scope_generation:"verified-1".into(),mounted_roots:[id(7,0),id(8,20)].into_iter().collect()}
    }
    fn node(id:FolderId,parent:Option<FolderId>,root:FolderId)->VerifiedFolder{
        VerifiedFolder{id,parent,scope_root:root}
    }
    fn saved(id:FolderId,scope_root:FolderId)->SavedRoot{SavedRoot{id,scope_root}}
    fn directory(path:&str,id:FolderId)->WorkspaceDirectory{WorkspaceDirectory{id,relative_path:path.into()}}
    fn rows()->[VerifiedFolder;5]{
        [node(id(7,0),None,id(7,0)),
         node(id(7,2),Some(id(7,0)),id(7,0)),
         node(id(7,3),Some(id(7,2)),id(7,0)),
         node(id(7,4),Some(id(7,0)),id(7,0)),
         node(id(8,20),None,id(8,20))]
    }
    fn session(p:&ScopePin)->SelectionSession{
        SelectionSession::from_registered_inputs(p,p.clone(),rows(),
            [saved(id(7,2),id(7,0)),saved(id(8,51),id(8,20))],
            [directory("Visible",id(7,2)),directory("Visible/Child",id(7,3)),directory("Other",id(7,4))],
            ["saved-unloaded-path".to_owned()]).unwrap()
    }

    #[test]
    fn never_drops_unloaded_prior_selection_or_guesses_unknown_folder(){
        let p=pin();let s=session(&p);
        let d=s.preview_cloud_roots(&p,[RootEdit::Select(id(7,0)),RootEdit::Deselect(id(7,2))]).unwrap();
        assert_eq!(d.preserved_unloaded,[id(8,51)].into_iter().collect());
        assert_eq!(d.selected,[id(7,0),id(8,51)].into_iter().collect());
        assert!(d.changed_requires_existing_setup_flow);
        assert_eq!(s.preview_cloud_roots(&p,[RootEdit::Deselect(id(8,51))]).unwrap_err(),SelectionError::UnknownFolder);
        assert_eq!(s.preview_cloud_roots(&p,[RootEdit::Select(id(8,99))]).unwrap_err(),SelectionError::UnknownFolder);
        assert!(!s.preview_cloud_roots(&p,[]).unwrap().changed_requires_existing_setup_flow);
    }

    #[test]
    fn rejects_foreign_account_profile_workspace_index_generation_and_mounted_root(){
        let p=pin();let s=session(&p);
        let mut a=p.clone();a.account_id=12;
        let mut b=p.clone();b.company_id=4;
        let mut c=p.clone();c.profile_id="another".into();
        let mut d=p.clone();d.workspace_root_id="elsewhere".into();
        let mut e=p.clone();e.index_epoch="old-index".into();
        let mut f=p.clone();f.verified_scope_generation="old-generation".into();
        let mut g=p.clone();g.mounted_roots.remove(&id(8,20));
        for other in [a,b,c,d,e,f,g]{
            assert_eq!(s.preview_cloud_roots(&other,[]).unwrap_err(),SelectionError::DifferentBinding);
            assert_eq!(s.preview_workspace_exclusions(&other,[]).unwrap_err(),SelectionError::DifferentBinding);
            assert_eq!(SelectionSession::from_registered_inputs(&p,other,rows(),[saved(id(7,2),id(7,0))],[],[]).err(),Some(SelectionError::DifferentBinding));
        }
    }

    #[test]
    fn rejects_unproven_cross_root_ancestry_cycles_and_empty_cloud_selection(){
        let p=pin();let s=session(&p);
        assert_eq!(s.preview_cloud_roots(&p,[RootEdit::Select(id(9,0))]).unwrap_err(),SelectionError::OutsideRoot);
        for bad in [
            node(id(8,22),Some(id(7,0)),id(8,20)),
            node(id(8,22),Some(id(8,2)),id(8,0)),
        ]{
            assert_eq!(SelectionSession::from_registered_inputs(&p,p.clone(),[bad],[saved(id(7,2),id(7,0))],[],[]).err(),Some(SelectionError::OutsideRoot));
        }
        let cycle=[node(id(8,22),Some(id(8,23)),id(8,20)),node(id(8,23),Some(id(8,22)),id(8,20))];
        assert_eq!(SelectionSession::from_registered_inputs(&p,p.clone(),cycle,[saved(id(7,2),id(7,0))],[],[]).err(),Some(SelectionError::StaleOrAmbiguous));
        let a=SelectionSession::from_registered_inputs(&p,p.clone(),rows(),[saved(id(7,2),id(7,0))],[],[]).unwrap();
        assert_eq!(a.preview_cloud_roots(&p,[RootEdit::Deselect(id(7,2))]).unwrap_err(),SelectionError::EmptyCloudSelection);
        assert_eq!(SelectionSession::from_registered_inputs(&p,p.clone(),rows(),[],[],[]).err(),Some(SelectionError::EmptyCloudSelection));
    }

    #[test]
    fn local_filter_cannot_borrow_a_root_draft_and_preserves_unloaded_exclusions(){
        let p=pin();let s=session(&p);
        let roots=s.preview_cloud_roots(&p,[RootEdit::Select(id(7,4))]).unwrap();
        assert!(roots.selected.contains(&id(7,4)));
        assert_eq!(s.preview_workspace_exclusions(&p,[WorkspaceEdit::Exclude("Other".into())]).unwrap_err(),SelectionError::OutsideRoot);
        let local=s.preview_workspace_exclusions(&p,[WorkspaceEdit::Exclude("Visible/Child".into())]).unwrap();
        assert_eq!(local.unchanged_mounted_roots,p.mounted_roots);
        assert!(local.exclusions.contains("Visible/Child") && local.exclusions.contains("saved-unloaded-path"));
        assert_eq!(s.preview_workspace_exclusions(&p,[WorkspaceEdit::IncludeAgain("saved-unloaded-path".into())]).unwrap_err(),SelectionError::UnknownFolder);
        assert!(!s.preview_workspace_exclusions(&p,[]).unwrap().changed);
        assert!(!s.preview_workspace_exclusions(&p,[WorkspaceEdit::IncludeAgain("Visible/Child".into())]).unwrap().changed);
    }

    #[test]
    fn exact_ids_and_paths_do_not_alias_and_missing_parent_does_not_gain_authority(){
        let p=pin();let s=session(&p);
        for path in ["","../foreign","Visible/../Other","Visible\\Child","Visible//Child","Visible/CON.txt"]{
            assert_eq!(s.preview_workspace_exclusions(&p,[WorkspaceEdit::Exclude(path.into())]).unwrap_err(),SelectionError::InvalidPath);
        }
        assert_eq!(s.preview_workspace_exclusions(&p,[WorkspaceEdit::Exclude("visible/Child".into())]).unwrap_err(),SelectionError::UnknownFolder);
        let no_parent=node(id(8,99),Some(id(8,98)),id(8,20));
        assert_eq!(SelectionSession::from_registered_inputs(&p,p.clone(),[no_parent],[saved(id(7,2),id(7,0))],[],[]).err(),Some(SelectionError::UnknownFolder));
        assert_eq!(SelectionSession::from_registered_inputs(&p,p.clone(),rows(),[saved(id(7,2),id(7,0))],
            [directory("Same",id(7,2)),directory("same",id(7,3))],[]).err(),Some(SelectionError::StaleOrAmbiguous));
        assert_eq!(SelectionSession::from_registered_inputs(&p,p.clone(),rows(),[saved(id(7,2),id(7,0))],
            [directory("Same/one",id(7,2)),directory("same/two",id(7,3))],[]).err(),Some(SelectionError::StaleOrAmbiguous));
    }
}