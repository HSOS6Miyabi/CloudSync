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
