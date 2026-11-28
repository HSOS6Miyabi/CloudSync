use cloudsync::{index::{Index,Change},model::*};
#[test]
fn remote_pages_commit_the_cursor_and_entries_together(){
    let t=tempfile::tempdir().unwrap();let path=t.path().join("index.db");
    let a=Index::open(&path,t.path()).unwrap();
    a.save_remote(&Entries::new(),&Entries::new(),"epoch",0).unwrap();
    let e=manifest(&b"data"[..]).unwrap().entry();
    a.apply_remote_page("epoch",0,&[Change{seq:1,path:"one".into(),entry:e.clone()}]).unwrap();
    assert!(a.apply_remote_page("epoch",1,&[Change{seq:2,path:"two".into(),entry:e.clone()},Change{seq:4,path:"three".into(),entry:e}]).is_err());
    drop(a);
    let a=Index::open(&path,t.path()).unwrap();let s=a.client_state().unwrap();
    assert_eq!(s.seq,1);assert!(s.remote.contains_key("one"));assert!(!s.remote.contains_key("two"));
    a.apply_remote_page("epoch",1,&[Change{seq:2,path:"one".into(),entry:Entry::default()}]).unwrap();
    assert_eq!(a.client_state().unwrap().seq,2);assert!(a.client_state().unwrap().remote.is_empty());
}
