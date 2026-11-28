package main

import (
 "encoding/binary"
 "encoding/json"
 "errors"
 "fmt"
 "io/fs"
 "os"
 "path/filepath"
 "time"
 bolt "go.etcd.io/bbolt"
)

var (
 entriesB=[]byte("entries")
 logB=[]byte("changes")
 metaB=[]byte("meta")
 receiptB=[]byte("receipts")
 baseB=[]byte("base")
 remoteB=[]byte("remote")
 pendingB=[]byte("pending")
)
const retention=65536
type Change struct { Seq uint64; Path string; Entry Entry }
type Snapshot struct { Epoch string; Seq uint64; Entries map[string]Entry }
type Page struct { Epoch string; Seq uint64; Floor uint64; Reset bool; Changes []Change }
type Store struct { db *bolt.DB }
func openStore(dir string)(*Store,error){
 db,err:=bolt.Open(filepath.Join(dir,"index.db"),0600,&bolt.Options{Timeout:time.Second});if err!=nil{return nil,err}
 s:=&Store{db}
 err=db.Update(func(tx *bolt.Tx)error{
  for _,name:=range [][]byte{entriesB,logB,metaB,receiptB,baseB,remoteB,pendingB}{if _,err:=tx.CreateBucketIfNotExists(name);err!=nil{return err}}
  m:=tx.Bucket(metaB);if m.Get([]byte("epoch"))==nil{if err:=m.Put([]byte("epoch"),[]byte(randomID()));err!=nil{return err}};return initRanges(tx)
 });if err!=nil{db.Close();return nil,err};return s,nil
}
func put(b *bolt.Bucket,k []byte,v any)error{raw,err:=json.Marshal(v);if err!=nil{return err};return b.Put(k,raw)}
func get(b *bolt.Bucket,k []byte,v any)error{raw:=b.Get(k);if raw==nil{return fs.ErrNotExist};return json.Unmarshal(raw,v)}
func key(n uint64)[]byte{var b [8]byte;binary.BigEndian.PutUint64(b[:],n);return b[:]}
func number(b []byte)uint64{if len(b)!=8{return 0};return binary.BigEndian.Uint64(b)}
func readEntries(b *bolt.Bucket)(map[string]Entry,error){
 out:=map[string]Entry{}
 err:=b.ForEach(func(k,v []byte)error{var e Entry;if err:=json.Unmarshal(v,&e);err!=nil{return err};out[string(k)]=e;return nil});return out,err
}
func(s *Store)bindRoot(root *os.Root)error{return s.db.Update(func(tx *bolt.Tx)error{
 m:=tx.Bucket(metaB);v:=string(m.Get([]byte("workspaceRoot")))
 if v!=""&&v!=root.Name(){return fmt.Errorf("state directory belongs to another workspace")}
 return m.Put([]byte("workspaceRoot"),[]byte(root.Name()))
})}
func(s *Store)snapshot()(Snapshot,error){
 var r Snapshot
 err:=s.db.View(func(tx *bolt.Tx)error{m:=tx.Bucket(metaB);r.Epoch=string(m.Get([]byte("epoch")));r.Seq=number(m.Get([]byte("seq")));var err error;r.Entries,err=readEntries(tx.Bucket(entriesB));return err});return r,err
}
func(s *Store)entry(p string)(Entry,error){
 var e Entry;err:=s.db.View(func(tx *bolt.Tx)error{err:=get(tx.Bucket(entriesB),[]byte(p),&e);if errors.Is(err,fs.ErrNotExist){return nil};return err});return e,err
}
func(s *Store)page(epoch string,after uint64)(Page,error){
 var r Page
 err:=s.db.View(func(tx *bolt.Tx)error{
  m:=tx.Bucket(metaB);r.Epoch=string(m.Get([]byte("epoch")));r.Seq=number(m.Get([]byte("seq")));r.Floor=number(m.Get([]byte("floor")))
  if epoch!=r.Epoch||after<r.Floor||after>r.Seq{r.Reset=true;return nil}
  c:=tx.Bucket(logB).Cursor()
  for k,v:=c.Seek(key(after+1));k!=nil&&len(r.Changes)<1024;k,v=c.Next(){var e Change;if err:=json.Unmarshal(v,&e);err!=nil{return err};r.Changes=append(r.Changes,e)}
  return nil
 });return r,err
}
func commitEntry(tx *bolt.Tx,p string,e Entry)(Entry,bool,error){
 b:=tx.Bucket(entriesB);m:=tx.Bucket(metaB);var old Entry
 err:=get(b,[]byte(p),&old);if err!=nil&&!errors.Is(err,fs.ErrNotExist){return e,false,err}
 if e.Kind!=""{
  if old.Kind==e.Kind&&old.ObjectID!=""{e.ObjectID=old.ObjectID}
  if e.ObjectID==""{e.ObjectID=randomID()}
 }
 if equal(old,e)&&old.ObjectID==e.ObjectID{e.Revision=old.Revision;if e.Kind!=""&&(e.Mtime!=old.Mtime||e.FileKey!=old.FileKey){return e,false,put(b,[]byte(p),e)};return e,false,nil}
 seq:=number(m.Get([]byte("seq")))+1;e.Revision=seq
 if err=updateRangeIndex(tx,p,old,e);err!=nil{return e,false,err}
 if e.Kind==""{if err=b.Delete([]byte(p));err!=nil{return e,false,err}}else if err=put(b,[]byte(p),e);err!=nil{return e,false,err}
 if err=put(tx.Bucket(logB),key(seq),Change{seq,p,e});err!=nil{return e,false,err}
 if err=m.Put([]byte("seq"),key(seq));err!=nil{return e,false,err}
 if seq>retention{floor:=seq-retention;if err=tx.Bucket(logB).Delete(key(floor));err!=nil{return e,false,err};if err=m.Put([]byte("floor"),key(floor));err!=nil{return e,false,err}}
 return e,true,nil
}
func(s *Store)refresh(root *os.Root,force bool)(bool,error){return s.refreshUsing(root,force,nil)}
func(s *Store)refreshUsing(root *os.Root,force bool,o *Observer)(bool,error){
 snap,err:=s.snapshot();if err!=nil{return false,err}
 now,err:=o.observe(root,snap.Entries,force);if err!=nil{return false,err}
 for from,to:=range renamePairs(snap.Entries,now,false){e:=now[to];e.ObjectID=snap.Entries[from].ObjectID;now[to]=e}
 paths:=[]string{}
 for _,p:=range union(snap.Entries,now,nil){old,e:=snap.Entries[p],now[p];if !equal(old,e)||old.Mtime!=e.Mtime||old.FileKey!=e.FileKey||e.Kind!=""&&old.ObjectID==""{paths=append(paths,p)}}
 if len(paths)==0{return false,nil}
 changed:=false
 err=s.db.Update(func(tx *bolt.Tx)error{
  for _,p:=range paths{_,ch,err:=commitEntry(tx,p,now[p]);if err!=nil{return err};changed=changed||ch};return nil
 });return changed,err
}
type Receipt struct { Path, Operation, Basis, Target string; Entry Entry }
func(s *Store)receipt(id string)(Receipt,bool,error){
 var r Receipt;err:=s.db.View(func(tx *bolt.Tx)error{return get(tx.Bucket(receiptB),[]byte(id),&r)})
 if errors.Is(err,fs.ErrNotExist){return r,false,nil};return r,err==nil,err
}
func(s *Store)finish(p string,e Entry,r *Receipt)(Entry,bool,error){
 changed:=false
 err:=s.db.Update(func(tx *bolt.Tx)error{
  var err error;e,changed,err=commitEntry(tx,p,e);if err!=nil{return err}
  if r!=nil{r.Entry=e;if err=put(tx.Bucket(receiptB),[]byte(r.Operation),r);err!=nil{return err}}
  return tx.Bucket(pendingB).Delete([]byte("apply"))
 });return e,changed,err
}

type Apply struct { Path, Stage, Backup string; Old,New Entry; Receipt *Receipt }
func(s *Store)prepare(a Apply)error{return s.db.Update(func(tx *bolt.Tx)error{
 b:=tx.Bucket(pendingB);if b.Get([]byte("apply"))!=nil{return fmt.Errorf("unfinished filesystem transaction")};return put(b,[]byte("apply"),a)
})}
func(s *Store)pending()(Apply,bool,error){
 var a Apply;err:=s.db.View(func(tx *bolt.Tx)error{return get(tx.Bucket(pendingB),[]byte("apply"),&a)})
 if errors.Is(err,fs.ErrNotExist){return a,false,nil};return a,err==nil,err
}
func(s *Store)clearPending()error{return s.db.Update(func(tx *bolt.Tx)error{return tx.Bucket(pendingB).Delete([]byte("apply"))})}
func stageFile(root *os.Root)(*os.File,string,error){
 p:=workDir+"/stage-"+randomID();f,err:=root.OpenFile(p,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);return f,p,err
}
func backupPath()string{return workDir+"/saved-"+randomID()}
func exists(root *os.Root,p string)(bool,error){
 if p==""{return false,nil};_,err:=root.Lstat(p);if errors.Is(err,fs.ErrNotExist){return false,nil};return err==nil,err
}
func syncParent(root *os.Root,p string)error{
 f,err:=root.Open(p);if err!=nil{return err};defer f.Close();return syncDirectory(f)
}
// Files are installed without overwriting an unexpected directory entry. Retired
// files remain available for recovery, including writes through old open handles.
func apply(root *os.Root,a Apply)error{
 if err:=verifyRoot(root);err!=nil{return err}
 if err:=checkPath(root,a.Path);err!=nil{return err}
 current,err:=inspect(root,a.Path,Entry{},true);if err!=nil{return err}
 if equal(current,a.New){return syncParent(root,filepath.ToSlash(filepath.Dir(filepath.FromSlash(a.Path))))}
 saved,err:=exists(root,a.Backup);if err!=nil{return err}
 if !saved && !equal(current,a.Old){return errChanged}
 if saved && current.Kind!=""{return errChanged}
 if current.Kind=="dir" {
  if a.New.Kind!=""{return fmt.Errorf("directory type conflict")}
  if err=root.Remove(a.Path);err!=nil{return err}
 }else if current.Kind=="file"{
  if err=root.Rename(a.Path,a.Backup);err!=nil{return err}
  if err=syncParent(root,workDir);err!=nil{return err}
  // Validate the retired file after the rename, not just before it.
  f,err:=root.Open(a.Backup);if err!=nil{return err};m,err:=manifest(f);f.Close()
  if err!=nil||m.Hash!=a.Old.Hash{
   _=root.Link(a.Backup,a.Path)
   return errChanged
  }
 }
 if saved && a.Old.Kind=="file" {
  f,err:=root.Open(a.Backup);if err!=nil{return err};m,err:=manifest(f);f.Close()
  if err!=nil||m.Hash!=a.Old.Hash{return errChanged}
 }
 switch a.New.Kind {
 case "":
 case "dir":
  if err=root.Mkdir(a.Path,0755);err!=nil{return err}
 case "file":
  if a.Stage==""{return fs.ErrInvalid}
  f,err:=root.Open(a.Stage);if err!=nil{return err};m,err:=manifest(f);f.Close()
  if err!=nil{return err};if m.Hash!=a.New.Hash||m.Size!=a.New.Size{return errChanged}
  if err=root.Link(a.Stage,a.Path);err!=nil{return err}
 default:return fs.ErrInvalid
 }
 return syncParent(root,filepath.ToSlash(filepath.Dir(filepath.FromSlash(a.Path))))
}
func cleanupStage(root *os.Root,p string){if p!=""{_ = root.Remove(p)}}
func(s *Store)recover(root *os.Root,server bool)error{
 a,ok,err:=s.pending();if err!=nil||!ok{return err}
 if err=apply(root,a);err!=nil{
  // A competing writer may have changed the destination while the process
  // was stopped. Retain both the staged and retired files on conflict.
  current,e:=inspect(root,a.Path,Entry{},true);if e!=nil{return fmt.Errorf("recovery for %s: %w",a.Path,err)}
  saved,e:=exists(root,a.Backup);if e!=nil{return e}
  if equal(current,a.New){return err}
  if current.Kind==""&&saved{
   if e=root.Link(a.Backup,a.Path);e!=nil{return e}
   if e=syncParent(root,filepath.ToSlash(filepath.Dir(filepath.FromSlash(a.Path))));e!=nil{return e}
   current,e=inspect(root,a.Path,Entry{},true);if e!=nil{return e}
  }
  if current.Kind==""&&a.Old.Kind!=""{return fmt.Errorf("recovery for %s: %w",a.Path,err)}
  if server{_,_,e=s.finish(a.Path,current,nil)}else{e=s.clearPending()}
  return e
 }
 if server{_,_,err=s.finish(a.Path,localMetadata(root,a.Path,a.New),a.Receipt)}else{err=s.clearPending()}
 if err==nil{cleanupStage(root,a.Stage)};return err
}
