use cloudsync::{index::Index,model::*};
use std::fs;
#[test]
fn workspace_and_index_exclusive_use(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("files");fs::create_dir(&root).unwrap();
    let state=t.path().join("state");
    let w=Workspace::open(&root,&state).unwrap();
    assert!(Workspace::open(&root,&t.path().join("second-state")).is_err());
    let other=t.path().join("other");fs::create_dir(&other).unwrap();
    assert!(Workspace::open(&other,&state).is_err());
    drop(w);assert!(Workspace::open(&root,&state).is_ok());
}
#[test]
fn persisted_operation_identity_survives_restart(){
    let t=tempfile::tempdir().unwrap();
    let p=t.path().join("index.db");
    let e=manifest(&b"hello"[..]).unwrap().entry();
    let mut changed=e.clone();changed.modified=123;changed.file_key="different inode".into();
    let a=Index::open(&p,t.path()).unwrap();
    let op=a.operation("epoch","file",7,&e).unwrap();drop(a);
    let a=Index::open(&p,t.path()).unwrap();
    assert_eq!(op.id,a.operation("epoch","file",7,&changed).unwrap().id);
    assert_ne!(op.id,a.operation("epoch","file",8,&e).unwrap().id);
    let next=a.operation("epoch","file",8,&e).unwrap();a.save_base("file",&e).unwrap();
    assert_ne!(next.id,a.operation("epoch","file",8,&e).unwrap().id);
}

#[test]
fn paginated_snapshot_and_deferred_digests_are_exact(){
    let t=tempfile::tempdir().unwrap();let mut db=Index::open(&t.path().join("index.db"),t.path()).unwrap();
    let e=manifest(&b"content"[..]).unwrap().entry();
    let entries:Entries=(0..5013).map(|i|(format!("file-{i:06}"),e.clone())).collect();
    db.observe_scan(entries).unwrap();
    let snap=db.snapshot().unwrap();let mut after=String::new();let mut actual=Entries::new();
    loop{
        let page=db.snapshot_page(&snap.epoch,snap.seq,&after,137).unwrap();
        assert!(page.entries.len()<=137);actual.extend(page.entries);
        match page.next{Some(p)=>after=p,None=>break}
    }
    assert_eq!(actual,snap.entries);assert_eq!(db.ranges().unwrap().groups,summaries(&actual));
    actual.remove("file-000000");db.observe_scan(actual).unwrap();
    assert!(db.snapshot_page(&snap.epoch,snap.seq,"",10).is_err());
    assert_eq!(db.ranges().unwrap().groups,summaries(&db.snapshot().unwrap().entries));
}
