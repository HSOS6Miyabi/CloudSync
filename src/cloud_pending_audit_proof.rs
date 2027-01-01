//! Strict provider-owned identity proof for the bounded Shell healing walk.
//! Parsing an identity says nothing about its current baseline. This does not
//! mutate the filesystem; native callers additionally recheck its exact file
//! identity and CF clean/current status immediately before presentation.
use crate::{model::Entry,repository_reference::Reference};
pub(crate) fn native_current(rel:&str,id_path:&str,id:&Entry,base:&Entry,size:u64)->bool{
    rel==id_path&&base.kind=="file"&&id.valid()&&base.valid()&&id.same(base)&&id.size==size
        &&id.revision>0&&id.revision==base.revision&&!id.object_id.is_empty()&&id.object_id==base.object_id
}
pub(crate) fn restic_current(current:&Reference,recorded:&Reference,size:u64)->bool{
    current.validate().is_ok()&&recorded.validate().is_ok()&&current==recorded&&current.size==size
}
#[cfg(test)] mod tests{
    use super::*;
    #[test] fn native_format_only_wrong_path_revision_object_content_never_current(){
        let current=Entry{kind:"file".into(),hash:"a".repeat(64),size:9,revision:3,object_id:"object".into(),..Entry::default()};
        assert!(native_current("d/x","d/x",&current,&current,9));assert!(!native_current("d/y","d/x",&current,&current,9));
        assert!(!native_current("d/x","d/x",&current,&current,8));
        for i in 0..4{let mut old=current.clone();match i{0=>old.revision=2,1=>old.hash="b".repeat(64),2=>old.object_id="different".into(),3=>old.object_id.clear(),_=>unreachable!()};assert!(!native_current("d/x","d/x",&old,&current,9));}
        let mut missing=current.clone();missing.revision=0;assert!(!native_current("d/x","d/x",&missing,&missing,9));
    }
    #[test] fn restic_clean_only_reference_must_equal_all_current_fields(){
        let current=Reference{repository:"a".repeat(64),snapshot:"b".repeat(64),content_id:"c".repeat(64),path:"dir/file".into(),size:9};
        assert!(restic_current(&current,&current,9));assert!(!restic_current(&current,&current,8));
        for i in 0..4{let mut old=current.clone();match i{0=>old.snapshot="d".repeat(64),1=>old.content_id="d".repeat(64),2=>old.repository="d".repeat(64),3=>old.path="other/file".into(),_=>unreachable!()};assert!(!restic_current(&old,&current,9));}
    }
}
