//! Two-sided candidate planner; unknown/excluded cannot authorize writes.
use crate::ordinary_file::Identity;
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Seen{File(Identity),Missing,Unknown,Excluded}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]pub enum Side{Local,Remote}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Plan{Adopt(Option<Identity>),Copy{from:Side,content:Identity,expected:Option<Identity>},Delete{side:Side,expected:Identity},Conflict,Deferred}
#[derive(Default)]pub struct DeletePolicy{pub local:bool,pub remote:bool}
pub fn plan(base:Option<&Identity>,left:&Seen,right:&Seen,deletes:&DeletePolicy)->Plan{
 use Seen::*;
 let left=match left {File(i)=>Some(i),Missing=>None,Unknown|Excluded=>return Plan::Deferred};
 let right=match right {File(i)=>Some(i),Missing=>None,Unknown|Excluded=>return Plan::Deferred};
 if left==right{return Plan::Adopt(left.cloned())}
 if left==base{
   match (right,left){
     (Some(n),old)=>Plan::Copy{from:Side::Remote,content:n.clone(),expected:old.cloned()},
     (None,Some(old)) if deletes.local=>Plan::Delete{side:Side::Local,expected:old.clone()},
     (None,Some(_))=>Plan::Deferred,
     _=>Plan::Conflict
   }
 }else if right==base{
   match (left,right){
     (Some(n),old)=>Plan::Copy{from:Side::Local,content:n.clone(),expected:old.cloned()},
     (None,Some(old)) if deletes.remote=>Plan::Delete{side:Side::Remote,expected:old.clone()},
     (None,Some(_))=>Plan::Deferred,
     _=>Plan::Conflict
   }
 }else{Plan::Conflict}
}
/// Only a unique unchanged content match is a move suggestion. The transaction
/// planner must verify its identity and both paths before committing any delete.
pub fn unique_new_path<'a>(old:&Identity,candidates:&'a[(String,Identity)])->Option<&'a str>{
 let mut paths=candidates.iter().filter(|(_,id)|id==old);
 let (path,_)=paths.next()?; (crate::model::valid_path(path) && paths.next().is_none()).then_some(path.as_str())
}
#[cfg(test)] mod tests{
use super::*;use crate::ordinary_file::{copy_checked,StagingArea};use std::{fs,io,path::Path};
fn read(p:&Path)->Seen {match fs::File::open(p){Ok(mut f)=>Seen::File(copy_checked(&mut f,&mut io::sink(),1024*1024).unwrap()),Err(e)if e.kind()==io::ErrorKind::NotFound=>Seen::Missing,Err(_)=>Seen::Unknown}}
fn id(s:&Seen)->Identity{match s{Seen::File(i)=>i.clone(),_=>panic!("fixture file missing")}}
#[test]fn actual_two_roots_creation_and_conflicts(){
 let root=tempfile::tempdir().unwrap();let l=root.path().join("L");let r=root.path().join("R");fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();
 let stage=StagingArea::create(&root.path().join("S")).unwrap();
 let a=l.join("a");let b=r.join("a");fs::write(&a,b"local first").unwrap();
 assert_eq!(plan(None,&read(&a),&read(&b),&DeletePolicy::default()),Plan::Copy{from:Side::Local,content:id(&read(&a)),expected:None});
 stage.publish_new(stage.snapshot(&a,1024).unwrap(),&b).unwrap();
 let base=id(&read(&b));assert_eq!(plan(Some(&base),&read(&a),&read(&b),&DeletePolicy::default()),Plan::Adopt(Some(base.clone())));
 let c=l.join("from-remote");let d=r.join("from-remote");fs::write(&d,b"remote new").unwrap();
 assert_eq!(plan(None,&read(&c),&read(&d),&DeletePolicy::default()),Plan::Copy{from:Side::Remote,content:id(&read(&d)),expected:None});
 stage.publish_new(stage.snapshot(&d,1024).unwrap(),&c).unwrap();assert_eq!(fs::read(c).unwrap(),b"remote new");
 fs::write(&a,b"local changed offline").unwrap();fs::write(&b,b"remote changed offline").unwrap();
 assert_eq!(plan(Some(&base),&read(&a),&read(&b),&DeletePolicy{local:true,remote:true}),Plan::Conflict);
 assert_eq!(fs::read(&a).unwrap(),b"local changed offline");assert_eq!(fs::read(&b).unwrap(),b"remote changed offline");
 fs::remove_file(&a).unwrap();assert_eq!(plan(Some(&base),&read(&a),&read(&b),&DeletePolicy{local:true,remote:true}),Plan::Conflict);
 assert_eq!(fs::read(&b).unwrap(),b"remote changed offline");
}
#[test]fn actual_move_candidates_and_delete_opt_in(){
 let root=tempfile::tempdir().unwrap();let l=root.path().join("L");let r=root.path().join("R");fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();
 fs::create_dir(r.join("folder")).unwrap();let a=l.join("old");let b=r.join("old");fs::write(&a,b"same").unwrap();fs::write(&b,b"same").unwrap();let base=id(&read(&a));
 let moved=r.join("folder/new");fs::rename(&b,&moved).unwrap();
 assert_eq!(unique_new_path(&base,&[("folder/new".to_owned(),id(&read(&moved)))]),Some("folder/new"));
 assert_eq!(plan(Some(&base),&read(&a),&read(&b),&DeletePolicy::default()),Plan::Deferred);
 assert_eq!(plan(Some(&base),&read(&a),&read(&b),&DeletePolicy{local:true,remote:false}),Plan::Delete{side:Side::Local,expected:base.clone()});
 let other=r.join("other");fs::write(&other,b"same").unwrap();
 assert_eq!(unique_new_path(&base,&[("folder/new".to_owned(),id(&read(&moved))),("other".to_owned(),id(&read(&other)))]),None);
 assert_eq!(plan(Some(&base),&Seen::Unknown,&read(&b),&DeletePolicy{local:true,remote:true}),Plan::Deferred);
 assert_eq!(plan(Some(&base),&Seen::Excluded,&read(&b),&DeletePolicy{local:true,remote:true}),Plan::Deferred);
 assert_eq!(fs::read(&a).unwrap(),b"same");assert_eq!(fs::read(&moved).unwrap(),b"same");
}
}
