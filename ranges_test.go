package main

import (
 "context"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "sync/atomic"
 "testing"

 bolt "go.etcd.io/bbolt"
)
func TestExpiredLogRangeReconciliation(t *testing.T){
 s,_,_:=fixture(t)
 var full,leaf atomic.Int32
 h:=s.handler()
 ts:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path=="/v1/snapshot"{full.Add(1)}
  if r.URL.Path=="/v1/range"&&len(r.URL.Query().Get("prefix"))==4{leaf.Add(1)}
  h.ServeHTTP(w,r)
 }));defer ts.Close()
 write(t,s.root.Name(),"one",[]byte("one"));write(t,s.root.Name(),"two",[]byte("two"));if err:=s.refresh(true);err!=nil{t.Fatal(err)}
 c:=makeClient(t,ts.URL);pass(t,c)
 if full.Load()!=1{t.Fatal("initial snapshot missing")}
 write(t,s.root.Name(),"one",[]byte("updated"));if err:=os.Remove(filepath.Join(s.root.Name(),"two"));err!=nil{t.Fatal(err)}
 write(t,s.root.Name(),"three",[]byte("three"));if err:=s.refresh(true);err!=nil{t.Fatal(err)}
 n,err:=s.getNotice();if err!=nil{t.Fatal(err)}
 if err=s.store.db.Update(func(tx *bolt.Tx)error{return tx.Bucket(metaB).Put([]byte("floor"),key(n.Seq))});err!=nil{t.Fatal(err)}
 pass(t,c);if full.Load()!=1||leaf.Load()==0{t.Fatalf("full snapshots=%d leaf requests=%d",full.Load(),leaf.Load())}
 read(t,c.root.Name(),"one",[]byte("updated"));read(t,c.root.Name(),"three",[]byte("three"))
 if _,err:=os.Stat(filepath.Join(c.root.Name(),"two"));!os.IsNotExist(err){t.Fatalf("deleted file: %v",err)}
 state,err:=c.state();if err!=nil{t.Fatal(err)};if state.Seq!=n.Seq{t.Fatal("wrong recovered sequence")}
 root,err:=c.remoteRange(context.Background(),"","",0);if err!=nil{t.Fatal(err)}
 own,err:=c.localChildren(nil);if err!=nil||len(differences(own,root.Children))!=0{t.Fatalf("summary mismatch: %v",err)}
}
