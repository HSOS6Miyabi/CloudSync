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

#[test]
fn pending_paths_remain_unique_across_scope_upserts(){
    let t=tempfile::tempdir().unwrap();let a=Index::open(&t.path().join("index.db"),t.path()).unwrap();
    let old=manifest(&b"before"[..]).unwrap().entry();let new=manifest(&b"after"[..]).unwrap().entry();
    let first=Entries::from([("item".into(),old.clone())]);
    let second=Entries::from([("item".into(),new.clone())]);
    a.save_remote(&Entries::new(),&first,"epoch",1).unwrap();
    a.save_observed(&Entries::new(),&first).unwrap();
    a.save_reconciled("item",&old,Some(&old)).unwrap();
    a.save_observed(&first,&second).unwrap();
    a.apply_remote_page("epoch",1,&[Change{seq:2,path:"item".into(),entry:new.clone()}]).unwrap();
    a.save_reconciled("item",&new,Some(&new)).unwrap();
    assert_eq!(a.db.query_row("SELECT COUNT(*) FROM client_pending",[],|r|r.get::<_,u64>(0)).unwrap(),1);
    cloudsync::clientdb::settle(&a).unwrap();
    assert!(!cloudsync::clientdb::has_pending(&a).unwrap());
}
