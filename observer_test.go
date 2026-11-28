package main

import (
 "bytes"
 "os"
 "path/filepath"
 "testing"
 "time"
)
func TestIncrementalObservation(t *testing.T){
 root,_,err:=openWorkspace(t.TempDir(),t.TempDir());if err!=nil{t.Fatal(err)};defer root.Close()
 write(t,root.Name(),"untouched",[]byte("old"))
 o:=startObserver(root);if o==nil{t.Fatal("filesystem watcher unavailable")};defer o.close()
 old,err:=o.observe(root,map[string]Entry{},true);if err!=nil{t.Fatal(err)}
 write(t,root.Name(),"dir/new",[]byte("new"))
 deadline:=time.Now().Add(5*time.Second)
 for{
  select{case <-o.notify():case <-time.After(100*time.Millisecond):}
  next,err:=o.observe(root,old,false);if err!=nil{t.Fatal(err)}
  if next["dir/new"].Hash==digest([]byte("new")){old=next;break}
  if time.Now().After(deadline){t.Fatal("new directory was not observed")};old=next
 }
 if err=os.RemoveAll(filepath.Join(root.Name(),"dir"));err!=nil{t.Fatal(err)}
 deadline=time.Now().Add(5*time.Second)
 for{
  select{case <-o.notify():case <-time.After(100*time.Millisecond):}
  next,err:=o.observe(root,old,false);if err!=nil{t.Fatal(err)}
  if next["dir/new"].Kind==""&&next["dir"].Kind==""{break}
  if time.Now().After(deadline){t.Fatal("removed directory was not observed")};old=next
 }
}
func TestCompressedDelta(t *testing.T){
 data:=bytes.Repeat([]byte("compressible native synchronization\n"),50000)
 m,err:=manifest(bytes.NewReader(data));if err!=nil{t.Fatal(err)}
 var wire bytes.Buffer;if err=writeDelta(&wire,bytes.NewReader(data),m,Manifest{});err!=nil{t.Fatal(err)}
 if wire.Len()>len(data)/10{t.Fatal("expected compressed payload")}
 decoded,err:=readManifest(&wire);if err!=nil{t.Fatal(err)}
 var out bytes.Buffer;if err=reconstruct(&out,&wire,nil,decoded);err!=nil||!bytes.Equal(out.Bytes(),data){t.Fatal("compressed reconstruction",err)}
}
