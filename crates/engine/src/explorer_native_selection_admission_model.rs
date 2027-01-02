//! Prospective test-only Native selective scope boundary. No CF callback,
//! actual registration, policy mutation, directory admission or Shell write.
//! Typed observations are not authority; a real owner must supply current
//! independently verified identities and persisted policy/epoch/receipts.
use cloudsync_base::{allow_roots::Scope,model::valid_path};
type Digest=[u8;32];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Physical{volume:u64,file:u64}
impl Physical{fn valid(self)->bool{self.volume!=0&&self.file!=0}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct PolicyEpoch{root:Physical,registration:[u8;16],owner:Digest,policy_revision:u64,scope_epoch:u64,digest:Digest}
impl PolicyEpoch{
    fn valid(self)->bool{self.root.valid()&&self.registration!=[0;16]&&self.owner!=[0;32]
        &&self.policy_revision>0&&self.scope_epoch>0&&self.digest!=[0;32]}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Ancestor<'a>{
    path:&'a str,physical:Physical,admitted_physical:Physical,admitted_epoch:PolicyEpoch,
    observed_epoch:PolicyEpoch,current_scope:Scope,actual_directory:bool,admission_complete:bool,manual_excluded:bool,
    catalog_generation:u64,typed_directory:Option<Digest>,admitted_catalog_generation:u64,admitted_typed_directory:Option<Digest>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Item<'a>{
    path:&'a str,physical:Physical,committed_physical:Physical,committed_epoch:PolicyEpoch,
    observed_epoch:PolicyEpoch,current_scope:Scope,manual_excluded:bool,directory:bool,committed:bool,object:Digest,revision:u64,size:u64,
    catalog_generation:u64,committed_catalog_generation:u64,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Feedback{
    LegacyUnchanged,
    RetainUnknown,
    TransitRetainsPrevious,
    ExcludedRequiresExistingV2Owner,
    IncludedRequiresCurrentV2Owner,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct HydrationGrant<'a>{
    epoch:PolicyEpoch,path:&'a str,physical:Physical,object:Digest,revision:u64,size:u64,catalog_generation:u64,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Hydration{
    LegacyPathUnchanged,
    Hold,
    RequiresCurrentNativeReadAuthority,
}
// Current scope observations must also refer to the exact ancestor chain,
// even for an excluded ancestor that is intentionally not admitted.
fn observed_chain(epoch:PolicyEpoch,item:Item<'_>,ancestors:&[Ancestor<'_>])->bool{
    if !valid_path(item.path)||ancestors.len()>32||item.observed_epoch!=epoch||item.catalog_generation==0
       ||!item.physical.valid()||item.physical.volume!=epoch.root.volume||item.physical==epoch.root{return false}
    let expected:Vec<_>=item.path.match_indices('/').map(|(i,_)|&item.path[..i]).collect();
    if expected.len()!=ancestors.len(){return false}
    let mut physical=std::collections::BTreeSet::from([epoch.root.file,item.physical.file]);
    expected.into_iter().zip(ancestors).all(|(path,a)|
       a.path==path&&a.observed_epoch==epoch&&a.actual_directory&&a.physical.valid()
       &&a.physical.volume==epoch.root.volume&&physical.insert(a.physical.file)
       &&a.catalog_generation==item.catalog_generation)
}
// All ancestor receipts must be the exact canonical logical chain, same
// active epoch/root, same observed physical directories and admitted scope.
// TraverseOnly permits traversal, not transfer or deletion of that directory.
fn chain_exact(epoch:PolicyEpoch,item:Item<'_>,ancestors:&[Ancestor<'_>])->bool{
    if !valid_path(item.path)||ancestors.len()>32{return false}
    let expected:Vec<_>=item.path.match_indices('/').map(|(i,_)|&item.path[..i]).collect();
    if expected.len()!=ancestors.len(){return false}
    let mut physical=std::collections::BTreeSet::new();
    physical.insert(epoch.root.file);
    if item.physical.volume!=epoch.root.volume||!item.physical.valid()||!physical.insert(item.physical.file){return false}
    expected.into_iter().zip(ancestors).all(|(path,a)|
        path==a.path&&a.physical.valid()&&a.physical.volume==epoch.root.volume&&physical.insert(a.physical.file)
        &&a.actual_directory&&a.admission_complete&&a.admitted_epoch==epoch&&a.admitted_physical==a.physical
        &&matches!(a.current_scope,Scope::Include|Scope::TraverseOnly)&&!a.manual_excluded
        // An explicit admitted ancestor needs a typed catalog directory ID;
        // physical-only implied transit may lead to the exact admitted child.
        &&a.catalog_generation==item.catalog_generation&&a.admitted_catalog_generation==item.catalog_generation
        &&a.admitted_typed_directory==a.typed_directory
        &&a.typed_directory.is_none_or(|id|id!=[0;32])
        &&(a.current_scope!=Scope::Include||a.typed_directory.is_some()))
}
fn feedback(configured:bool,persisted:Option<PolicyEpoch>,current:Option<PolicyEpoch>,
    item:Item<'_>,ancestors:&[Ancestor<'_>])->Feedback{
    if !configured{return Feedback::LegacyUnchanged}
    let Some(epoch)=persisted else{return Feedback::RetainUnknown};
    if !epoch.valid()||current!=Some(epoch)||!observed_chain(epoch,item,ancestors){return Feedback::RetainUnknown}
    // Positive current manual exclusion wins over an inherited selected child;
    // the existing actual V2 owner still has to prove the item before writing.
    if item.manual_excluded||item.current_scope==Scope::Exclude
       ||ancestors.iter().any(|a|a.manual_excluded||a.current_scope==Scope::Exclude){
        return Feedback::ExcludedRequiresExistingV2Owner
    }
    if item.current_scope==Scope::TraverseOnly{
        return if item.directory{Feedback::TransitRetainsPrevious}else{Feedback::RetainUnknown}
    }
    if !chain_exact(epoch,item,ancestors)||!item.committed||item.committed_epoch!=epoch
        ||item.committed_physical!=item.physical||item.committed_catalog_generation!=item.catalog_generation||item.object==[0;32]||item.revision==0
        ||(item.directory&&item.size!=0){
        return Feedback::RetainUnknown
    }
    // Not a SetAsync or clear receipt: existing V2 owner/queue/current
    // registration, actual readback and typed prior-state transition required.
    Feedback::IncludedRequiresCurrentV2Owner
}
fn hydration(configured:bool,persisted:Option<PolicyEpoch>,before:Option<PolicyEpoch>,after:Option<PolicyEpoch>,
    item:Item<'_>,ancestors:&[Ancestor<'_>],after_item:Item<'_>,after_ancestors:&[Ancestor<'_>],grant:Option<HydrationGrant<'_>>,offset:u64,len:u32)->Hydration{
    if !configured{return Hydration::LegacyPathUnchanged}
    let Some(epoch)=persisted else{return Hydration::Hold};
    if after!=Some(epoch)||item.directory||item!=after_item||ancestors!=after_ancestors
       ||feedback(true,persisted,before,item,ancestors)!=Feedback::IncludedRequiresCurrentV2Owner
       ||feedback(true,persisted,after,after_item,after_ancestors)!=Feedback::IncludedRequiresCurrentV2Owner
       ||offset.checked_add(u64::from(len)).is_none_or(|end|end>item.size){
        return Hydration::Hold
    }
    let expected=HydrationGrant{epoch,path:item.path,physical:item.physical,object:item.object,revision:item.revision,size:item.size,catalog_generation:item.catalog_generation};
    if grant!=Some(expected){return Hydration::Hold}
    Hydration::RequiresCurrentNativeReadAuthority
}
// This adapter is available only to the Windows queue fixture. Its synthetic
// catalog observations and epoch are not a real scope-owner/CF authorization.
#[cfg(windows)]
pub(crate) fn fixture_directory_feedback(
    root:(u64,u64), observed:(u64,u64), path:&str, selection:&cloudsync_base::allow_roots::Selection,
    committed:&cloudsync_base::model::Entry, local:&cloudsync_base::model::Entry,
    generation:u64, admitted_generation:u64,
    parents:&[(&str,(u64,u64),(u64,u64),Option<&cloudsync_base::model::Entry>,Option<&cloudsync_base::model::Entry>)],
)->bool{
    let physical=|v:(u64,u64)|Physical{volume:v.0,file:v.1};
    let epoch=PolicyEpoch{root:physical(root),registration:[1;16],owner:[2;32],
        policy_revision:1,scope_epoch:1,digest:[3;32]};
    let identity=|e:&cloudsync_base::model::Entry| {
        if e.kind=="dir"&&e.valid()&&!e.object_id.is_empty()&&e.revision>0{
            Some(*blake3::hash(&serde_json::to_vec(&e.wire()).ok()?).as_bytes())
        }else{None}
    };
    let Some(current_scope)=selection.classify(path,false).ok() else{return false};
    let object=identity(committed).unwrap_or([0;32]);
    let committed_ok=identity(committed).is_some()&&committed.file_key.is_empty()
        &&local.wire()==*committed&&local.file_key==format!("{:x}:{:x}",observed.0,observed.1);
    let item=Item{path,physical:physical(observed),committed_physical:physical(observed),
        committed_epoch:epoch,observed_epoch:epoch,current_scope,manual_excluded:false,directory:true,
        committed:committed_ok,object,revision:committed.revision,size:committed.size,
        catalog_generation:generation,committed_catalog_generation:admitted_generation};
    let ancestors=parents.iter().map(|&(name,actual,admitted,typed,prior_typed)|{
        let current_scope=selection.classify(name,false).ok()?;
        let typed=typed.and_then(identity);
        Some(Ancestor{path:name,physical:physical(actual),admitted_physical:physical(admitted),
            admitted_epoch:epoch,observed_epoch:epoch,current_scope,actual_directory:true,
            admission_complete:true,manual_excluded:false,catalog_generation:generation,
            typed_directory:typed,admitted_catalog_generation:admitted_generation,admitted_typed_directory:prior_typed.and_then(identity)})
    }).collect::<Option<Vec<_>>>();
    ancestors.is_some_and(|a|feedback(true,Some(epoch),Some(epoch),item,&a)==Feedback::IncludedRequiresCurrentV2Owner)
}

#[cfg(test)]
mod tests{
    use super::*;
    const ROOT:Physical=Physical{volume:1,file:2};
    const EPOCH:PolicyEpoch=PolicyEpoch{root:ROOT,registration:[3;16],owner:[4;32],policy_revision:5,scope_epoch:6,digest:[7;32]};
    const ITEM:Item<'static>=Item{path:"parent/selected/file",physical:Physical{volume:1,file:12},committed_physical:Physical{volume:1,file:12},
       committed_epoch:EPOCH,observed_epoch:EPOCH,current_scope:Scope::Include,manual_excluded:false,directory:false,committed:true,object:[8;32],revision:9,size:64,catalog_generation:10,committed_catalog_generation:10};
    const PARENTS:[Ancestor<'static>;2]=[
       Ancestor{path:"parent",physical:Physical{volume:1,file:10},admitted_physical:Physical{volume:1,file:10},admitted_epoch:EPOCH,observed_epoch:EPOCH,
         current_scope:Scope::TraverseOnly,actual_directory:true,admission_complete:true,manual_excluded:false,catalog_generation:10,typed_directory:None,admitted_catalog_generation:10,admitted_typed_directory:None},
       Ancestor{path:"parent/selected",physical:Physical{volume:1,file:11},admitted_physical:Physical{volume:1,file:11},admitted_epoch:EPOCH,observed_epoch:EPOCH,
         current_scope:Scope::Include,actual_directory:true,admission_complete:true,manual_excluded:false,catalog_generation:10,typed_directory:Some([11;32]),admitted_catalog_generation:10,admitted_typed_directory:Some([11;32])},
    ];
    #[test]
    fn native_selected_child_requires_exact_current_admitted_ancestor_chain(){
       let decide=|item,parents:&[Ancestor<'_>]|feedback(true,Some(EPOCH),Some(EPOCH),item,parents);
       assert_eq!(feedback(false,None,None,ITEM,&[]),Feedback::LegacyUnchanged);
       assert_eq!(decide(ITEM,&PARENTS),Feedback::IncludedRequiresCurrentV2Owner);
       assert_eq!(decide(ITEM,&PARENTS[..1]),Feedback::RetainUnknown);
       assert_eq!(decide(ITEM,&[PARENTS[0],Ancestor{typed_directory:None,admitted_typed_directory:None,..PARENTS[1]}]),Feedback::RetainUnknown);
       assert_eq!(decide(ITEM,&[PARENTS[0],Ancestor{typed_directory:Some([99;32]),..PARENTS[1]}]),Feedback::RetainUnknown);
       assert_eq!(decide(ITEM,&[PARENTS[0],Ancestor{admitted_catalog_generation:9,..PARENTS[1]}]),Feedback::RetainUnknown);
       assert_eq!(decide(ITEM,&[PARENTS[0],Ancestor{catalog_generation:9,..PARENTS[1]}]),Feedback::RetainUnknown);
       assert_eq!(decide(ITEM,&[Ancestor{typed_directory:Some([0;32]),..PARENTS[0]},PARENTS[1]]),Feedback::RetainUnknown);
       let directory=Item{directory:true,size:0,..ITEM};
       assert_eq!(decide(directory,&PARENTS),Feedback::IncludedRequiresCurrentV2Owner);
       assert_eq!(decide(Item{object:[0;32],..directory},&PARENTS),Feedback::RetainUnknown);
       assert_eq!(decide(Item{revision:0,..directory},&PARENTS),Feedback::RetainUnknown);
       assert_eq!(decide(Item{catalog_generation:0,..directory},&PARENTS),Feedback::RetainUnknown);
       assert_eq!(decide(Item{committed_catalog_generation:9,..directory},&PARENTS),Feedback::RetainUnknown);
       for bad in [Ancestor{admission_complete:false,..PARENTS[0]},Ancestor{actual_directory:false,..PARENTS[0]},
          Ancestor{physical:Physical{volume:1,file:44},..PARENTS[0]},Ancestor{path:"other",..PARENTS[0]},
          Ancestor{admitted_epoch:PolicyEpoch{scope_epoch:5,..EPOCH},..PARENTS[0]}]{
          assert_eq!(decide(ITEM,&[bad,PARENTS[1]]),Feedback::RetainUnknown);
       }
       assert_eq!(decide(Item{committed:false,..ITEM},&PARENTS),Feedback::RetainUnknown);
       assert_eq!(decide(Item{committed_physical:Physical{volume:1,file:20},..ITEM},&PARENTS),Feedback::RetainUnknown);
       assert_eq!(feedback(true,Some(EPOCH),Some(PolicyEpoch{scope_epoch:7,..EPOCH}),ITEM,&PARENTS),Feedback::RetainUnknown);
    }
    #[test]
    fn native_transit_retains_previous_and_manual_exclusion_dominates(){
       let decide=|item,parents:&[Ancestor<'_>]|feedback(true,Some(EPOCH),Some(EPOCH),item,parents);
       let transit=Item{path:"parent",current_scope:Scope::TraverseOnly,directory:true,..ITEM};
       assert_eq!(decide(transit,&[]),Feedback::TransitRetainsPrevious);
       assert_eq!(decide(Item{directory:false,..transit},&[]),Feedback::RetainUnknown);
       assert_eq!(decide(ITEM,&[Ancestor{manual_excluded:true,..PARENTS[0]},PARENTS[1]]),Feedback::ExcludedRequiresExistingV2Owner);
       assert_eq!(decide(ITEM,&[Ancestor{manual_excluded:true,path:"other",..PARENTS[0]},PARENTS[1]]),Feedback::RetainUnknown);
       assert_eq!(decide(ITEM,&[Ancestor{manual_excluded:true,observed_epoch:PolicyEpoch{scope_epoch:5,..EPOCH},..PARENTS[0]},PARENTS[1]]),Feedback::RetainUnknown);
       assert_eq!(decide(Item{manual_excluded:true,..ITEM},&PARENTS),Feedback::ExcludedRequiresExistingV2Owner);
       let sibling=Item{path:"parent/other",current_scope:Scope::Exclude,..ITEM};
       assert_eq!(decide(sibling,&PARENTS[..1]),Feedback::ExcludedRequiresExistingV2Owner);
    }
    #[test]
    fn native_selected_hydration_requires_exact_live_grant_and_range(){
       let grant=HydrationGrant{epoch:EPOCH,path:ITEM.path,physical:ITEM.physical,object:ITEM.object,revision:ITEM.revision,size:ITEM.size,catalog_generation:ITEM.catalog_generation};
       let before=Some(EPOCH);let run=|item,parents:&[Ancestor<'_>],g,offset,len|hydration(true,before,before,before,item,parents,item,parents,g,offset,len);
       assert_eq!(hydration(false,None,None,None,ITEM,&[],ITEM,&[],None,0,1),Hydration::LegacyPathUnchanged);
       assert_eq!(run(ITEM,&PARENTS,Some(grant),5,10),Hydration::RequiresCurrentNativeReadAuthority);
       assert_eq!(run(ITEM,&PARENTS,None,5,10),Hydration::Hold);
       assert_eq!(run(ITEM,&PARENTS,Some(HydrationGrant{catalog_generation:9,..grant}),5,10),Hydration::Hold);
       assert_eq!(run(ITEM,&PARENTS,Some(HydrationGrant{object:[99;32],..grant}),5,10),Hydration::Hold);
       assert_eq!(run(ITEM,&PARENTS,Some(grant),63,2),Hydration::Hold);
       assert_eq!(run(ITEM,&PARENTS,Some(grant),u64::MAX,2),Hydration::Hold);
       assert_eq!(run(ITEM,&[Ancestor{admission_complete:false,..PARENTS[0]},PARENTS[1]],Some(grant),0,1),Hydration::Hold);
       assert_eq!(hydration(true,before,before,Some(PolicyEpoch{scope_epoch:7,..EPOCH}),ITEM,&PARENTS,ITEM,&PARENTS,Some(grant),0,1),Hydration::Hold);
       assert_eq!(hydration(true,before,before,before,ITEM,&PARENTS,Item{physical:Physical{volume:1,file:21},..ITEM},&PARENTS,Some(grant),0,1),Hydration::Hold);
       assert_eq!(hydration(true,before,before,before,ITEM,&PARENTS,ITEM,&[Ancestor{physical:Physical{volume:1,file:21},..PARENTS[0]},PARENTS[1]],Some(grant),0,1),Hydration::Hold);
    }
}