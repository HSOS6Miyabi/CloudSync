use cloudsync::{index::Index,model::*,moves::*};
use std::fs;
#[test]
fn recovery_after_native_rename_before_database_commit(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root).unwrap();
    let w=Workspace::open(&root,&state).unwrap();fs::create_dir(root.join("old")).unwrap();fs::write(root.join("old/file"),b"content").unwrap();
    let path=state.join("index.db");let mut db=Index::open(&path,&w.root).unwrap();db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
    let old=db.subtree_entries("old").unwrap();let key=old["old"].file_key.clone();let object=old["old/file"].object_id.clone();
    let m=MoveRequest{id:digest(b"move"),epoch:db.epoch().unwrap(),source:"old".into(),destination:"new".into(),basis:digest_tree(&old,"old",true)};
    db.prepare_move(&MovePending{request:m.clone(),file_key:key}).unwrap();
    rename_no_replace(&root.join("old"),&root.join("new")).unwrap();drop(db);drop(w);
    let w=Workspace::open(&root,&state).unwrap();let mut db=Index::open(&path,&w.root).unwrap();
    db.recover(&w).unwrap();assert!(db.pending_move().unwrap().is_none());
    assert!(db.move_receipt(&m).unwrap().is_some());assert!(!db.entry("old").unwrap().exists());
    assert_eq!(db.entry("new/file").unwrap().object_id,object);
    assert_eq!(fs::read(root.join("new/file")).unwrap(),b"content");
    let seq=db.seq().unwrap();assert_eq!(execute(&w,&mut db,m).unwrap().seq,seq);
}
