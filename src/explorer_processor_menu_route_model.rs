//! Prospective Shell command-to-review boundary only. No COM verb, process
//! spawn, policy write, catalog mutation, file transform or icon publication.
//! Real backend authorization and atomic policy CAS must be separate.
use crate::{
    large_file_chunk_policy::{SplitFormatV2, SplitSettingV2},
    processor_policy::{Compression, Kind, NameMode},
};
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Choice<T>{Inherit,Set(T)}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Edit{
    ContentCrypt(Choice<bool>),
    Compression(Choice<Compression>),
    SmallPack(Choice<bool>),
    Split(Choice<SplitSettingV2>),
    SelfPreview(Choice<bool>),
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Selection{
    profile:[u8;32],repository:[u8;32],registration:[u8;16],root_file:u64,
    item:[u8;32],physical:u64,canonical_path:[u8;32],kind:Kind,
    catalog_generation:u64,policy_revision:u64,policy_digest:[u8;32],
}
impl Selection{
    fn valid(self)->bool{
        self.profile!=[0;32]&&self.repository!=[0;32]&&self.registration!=[0;16]&&self.root_file!=0
        &&self.item!=[0;32]&&self.physical!=0&&self.canonical_path!=[0;32]
        &&self.catalog_generation>0&&self.policy_digest!=[0;32]
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Capabilities{
    per_item_edit:bool,content_crypt:bool,compression:bool,small_pack:bool,split_v2:bool,
    self_preview:bool,key_ready:bool,plain_names:bool,max_part_bytes:u64,max_wire_bytes:u64,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Route{
    Hidden,
    Hold,
    ReviewOnly{selection:Selection,edit:Edit},
}
fn permitted(c:Capabilities,e:Edit)->bool{
    if !c.per_item_edit||!c.plain_names{return false}
    match e{
        Edit::ContentCrypt(Choice::Set(true))=>c.content_crypt&&c.key_ready,
        Edit::ContentCrypt(_)=>c.content_crypt,
        Edit::Compression(_)=>c.compression,
        Edit::SmallPack(_)=>c.small_pack,
        Edit::SelfPreview(Choice::Set(true))=>c.self_preview&&c.key_ready,
        Edit::SelfPreview(_)=>c.self_preview,
        Edit::Split(Choice::Set(SplitSettingV2::Configured{threshold_bytes,part_bytes,..}))=>
          c.split_v2&&part_bytes>=1024&&threshold_bytes>=part_bytes&&part_bytes<=c.max_part_bytes
          &&threshold_bytes<=c.max_wire_bytes&&threshold_bytes<=i64::MAX as u64,
        Edit::Split(_)=>c.split_v2,
    }
}
// Menu visibility is advisory. Invocation re-observes actual selection, typed
// item and exact current authorized backend capabilities. No path-based guess,
// no optimistic write, no automatic transformation/ID7.
fn review_route(cached:Option<(Selection,Capabilities)>,current:Option<(Selection,Capabilities)>,
    actual_single_selection:bool,explicit_directory:bool,actual_name_mode:NameMode,edit:Edit)->Route{
    let Some((before,old_caps))=cached else{return Route::Hidden};
    if !before.valid()||!permitted(old_caps,edit){return Route::Hidden}
    let Some((now,caps))=current else{return Route::Hold};
    if !actual_single_selection||!now.valid()||before!=now||old_caps!=caps
       ||!permitted(caps,edit)||actual_name_mode!=NameMode::Plain
       ||(now.kind==Kind::Directory&&!explicit_directory){
       return Route::Hold
    }
    Route::ReviewOnly{selection:now,edit}
}

#[cfg(test)]
mod tests{
 use super::*;
 const ITEM:Selection=Selection{
    profile:[1;32],repository:[2;32],registration:[3;16],root_file:4,item:[5;32],
    physical:6,canonical_path:[7;32],kind:Kind::File,catalog_generation:8,policy_revision:9,policy_digest:[10;32],
 };
 const CAPS:Capabilities=Capabilities{per_item_edit:true,content_crypt:true,compression:true,small_pack:false,split_v2:false,
    self_preview:true,key_ready:true,plain_names:true,max_part_bytes:1024*1024,max_wire_bytes:32*1024*1024};
 #[test]
 fn shell_processor_review_only_requires_exact_current_selection_and_capability(){
    let edit=Edit::ContentCrypt(Choice::Set(true));
    let now=Some((ITEM,CAPS));
    assert_eq!(review_route(now,now,true,true,NameMode::Plain,edit),Route::ReviewOnly{selection:ITEM,edit});
    let zero_catalog=Some((Selection{catalog_generation:0,..ITEM},CAPS));
    assert_eq!(review_route(zero_catalog,zero_catalog,true,true,NameMode::Plain,edit),Route::Hidden);
    let legacy=Selection{policy_revision:0,..ITEM};
    let legacy_observed=Some((legacy,CAPS));
    assert_eq!(review_route(legacy_observed,legacy_observed,true,true,NameMode::Plain,edit),Route::ReviewOnly{selection:legacy,edit});
    let hidden=Capabilities{per_item_edit:false,..CAPS};
    assert_eq!(review_route(Some((ITEM,hidden)),now,true,true,NameMode::Plain,edit),Route::Hidden);
    for changed in [Selection{physical:12,..ITEM},Selection{registration:[11;16],..ITEM},
      Selection{catalog_generation:10,..ITEM},Selection{policy_revision:10,..ITEM},
      Selection{policy_digest:[11;32],..ITEM},Selection{canonical_path:[15;32],..ITEM}]{
        assert_eq!(review_route(now,Some((changed,CAPS)),true,true,NameMode::Plain,edit),Route::Hold);
    }
    assert_eq!(review_route(now,None,true,true,NameMode::Plain,edit),Route::Hold);
    assert_eq!(review_route(now,now,false,true,NameMode::Plain,edit),Route::Hold);
    assert_eq!(review_route(now,now,true,true,NameMode::StandardBase32,edit),Route::Hold);
    let directory=Selection{kind:Kind::Directory,..ITEM};
    let dir=Some((directory,CAPS));
    assert_eq!(review_route(dir,dir,true,false,NameMode::Plain,edit),Route::Hold);
    assert_eq!(review_route(dir,dir,true,true,NameMode::Plain,edit),Route::ReviewOnly{selection:directory,edit});
    let no_key=Capabilities{key_ready:false,..CAPS};
    assert_eq!(review_route(now,Some((ITEM,no_key)),true,true,NameMode::Plain,edit),Route::Hold);
 }
 #[test]
 fn shell_processor_split_is_separate_capability_and_typed_desired_setting(){
    let unavailable=Some((ITEM,CAPS));
    let setting=SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes:4096,part_bytes:2048};
    let edit=Edit::Split(Choice::Set(setting));
    assert_eq!(review_route(unavailable,unavailable,true,true,NameMode::Plain,edit),Route::Hidden);
    let split_caps=Capabilities{split_v2:true,..CAPS};
    let ready=Some((ITEM,split_caps));
    assert_eq!(review_route(ready,ready,true,true,NameMode::Plain,edit),Route::ReviewOnly{selection:ITEM,edit});
    let invalid=Edit::Split(Choice::Set(SplitSettingV2::Configured{format:SplitFormatV2::OpenListFolder,threshold_bytes:2048,part_bytes:4096}));
    assert_eq!(review_route(ready,ready,true,true,NameMode::Plain,invalid),Route::Hidden);
    for edit in [Edit::Split(Choice::Inherit),Edit::Split(Choice::Set(SplitSettingV2::Off)),
       Edit::ContentCrypt(Choice::Set(false)),Edit::Compression(Choice::Set(Compression::Zstd)),Edit::SelfPreview(Choice::Set(false))]{
       assert_eq!(review_route(ready,ready,true,true,NameMode::Plain,edit),Route::ReviewOnly{selection:ITEM,edit});
    }
    assert_eq!(review_route(ready,ready,true,true,NameMode::Plain,Edit::SmallPack(Choice::Set(true))),Route::Hidden);
    assert_eq!(review_route(ready,unavailable,true,true,NameMode::Plain,edit),Route::Hold);
 }
}