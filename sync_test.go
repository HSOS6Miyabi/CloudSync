package main

import (
 "bytes"
 "context"
 "encoding/binary"
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "net/http/httptest"
 "net/http/httputil"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/gorilla/websocket"
)
const testToken="test-only-long-token-abc123"
func fixture(t *testing.T)(*Server,string,string){
 t.Helper();root,state:=t.TempDir(),t.TempDir();s,err:=newServer(root,state,testToken);if err!=nil{t.Fatal(err)}
 ts:=httptest.NewServer(s.handler());t.Cleanup(func(){ts.Close();s.close()});return s,state,ts.URL
}
func makeClient(t *testing.T,u string)*Client{
 t.Helper();c,err:=newClient(t.TempDir(),t.TempDir(),u,testToken,false);if err!=nil{t.Fatal(err)};t.Cleanup(c.close);return c
}
func write(t *testing.T,root,p string,b []byte){
 t.Helper();name:=filepath.Join(root,filepath.FromSlash(p));if err:=os.MkdirAll(filepath.Dir(name),0755);err!=nil{t.Fatal(err)};if err:=os.WriteFile(name,b,0644);err!=nil{t.Fatal(err)}
}
func read(t *testing.T,root,p string,want []byte){
 t.Helper();b,err:=os.ReadFile(filepath.Join(root,filepath.FromSlash(p)));if err!=nil||!bytes.Equal(b,want){t.Fatalf("%s: got %d bytes, want %d: %v",p,len(b),len(want),err)}
}
func pass(t *testing.T,c *Client){
 t.Helper();ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel();if err:=c.syncOnce(ctx,true);err!=nil{t.Fatal(err)}
}
func TestOfflineAndConcurrentChanges(t *testing.T){
 s,_,u:=fixture(t);a,b:=makeClient(t,u),makeClient(t,u)
 write(t,a.root.Name(),"dir/hello.txt",[]byte("initial"));pass(t,a);pass(t,b)
 read(t,b.root.Name(),"dir/hello.txt",[]byte("initial"))
 write(t,a.root.Name(),"dir/hello.txt",[]byte("offline A"))
 write(t,b.root.Name(),"dir/hello.txt",[]byte("offline B"))
 write(t,s.root.Name(),"remote.txt",[]byte("server edit"))
 if err:=s.refresh(true);err!=nil{t.Fatal(err)}
 pass(t,a);pass(t,b);pass(t,a);pass(t,b)
 read(t,a.root.Name(),"dir/hello.txt",[]byte("offline A"))
 read(t,b.root.Name(),"dir/hello.txt",[]byte("offline A"))
 cp:=conflictPath("dir/hello.txt",b.id,digest([]byte("offline B")))
 read(t,a.root.Name(),cp,[]byte("offline B"));read(t,b.root.Name(),cp,[]byte("offline B"))
 read(t,b.root.Name(),"remote.txt",[]byte("server edit"))
 if err:=os.Remove(filepath.Join(a.root.Name(),"remote.txt"));err!=nil{t.Fatal(err)}
 pass(t,a);pass(t,b);if _,err:=os.Stat(filepath.Join(b.root.Name(),"remote.txt"));!os.IsNotExist(err){t.Fatalf("delete: %v",err)}
}
func TestServerRestartAndClientOffline(t *testing.T){
 root,state:=t.TempDir(),t.TempDir();s,err:=newServer(root,state,testToken);if err!=nil{t.Fatal(err)}
 srv:=httptest.NewUnstartedServer(s.handler());srv.Start()
 endpoint:=srv.URL
 c:=makeClient(t,endpoint);write(t,c.root.Name(),"a.txt",[]byte("a"));pass(t,c)
 srv.Close();s.close()
 write(t,root,"server.txt",[]byte("offline server"));write(t,c.root.Name(),"client.txt",[]byte("offline client"))
 s2,err:=newServer(root,state,testToken);if err!=nil{t.Fatal(err)};defer s2.close()
 // A new HTTP listener is equivalent to a restarted backend behind a proxy.
 ts:=httptest.NewServer(s2.handler());defer ts.Close();c.endpoint=ts.URL
 pass(t,c);read(t,root,"client.txt",[]byte("offline client"));read(t,c.root.Name(),"server.txt",[]byte("offline server"))
}
func TestDeltaAndResume(t *testing.T){
 s,_,u:=fixture(t);c:=makeClient(t,u)
 b:=make([]byte,5<<20);x:=uint64(0x983abd);for i:=range b{x^=x<<13;x^=x>>7;x^=x<<17;b[i]=byte(x)}
 write(t,s.root.Name(),"large.bin",b);if err:=s.refresh(true);err!=nil{t.Fatal(err)}
 snap,_:=s.store.snapshot();e:=snap.Entries["large.bin"]
 m,err:=c.remoteManifest(context.Background(),"large.bin",e);if err!=nil{t.Fatal(err)}
 if len(m.Chunks)<3{t.Fatal("insufficient chunks")}
 stage:=workDir+"/download-"+digest([]byte("large.bin\x00"+e.Hash))
 if err:=c.root.WriteFile(stage,b[:m.Chunks[0].Length],0600);err!=nil{t.Fatal(err)}
 pass(t,c);read(t,c.root.Name(),"large.bin",b)
 next:=append([]byte("inserted prefix"),b...)
 oldM,_:=manifest(bytes.NewReader(b));newM,_:=manifest(bytes.NewReader(next))
 var wire bytes.Buffer;if err=writeDelta(&wire,bytes.NewReader(next),newM,oldM);err!=nil{t.Fatal(err)}
 if wire.Len()>=len(next)/2{t.Fatalf("delta too large: %d of %d",wire.Len(),len(next))}
 outM,err:=readManifest(&wire);if err!=nil{t.Fatal(err)};var reconstructed bytes.Buffer
 if err=reconstruct(&reconstructed,&wire,bytes.NewReader(b),outM);err!=nil||!bytes.Equal(reconstructed.Bytes(),next){t.Fatal("delta reconstruction",err)}
 write(t,c.root.Name(),"large.bin",next);pass(t,c);read(t,s.root.Name(),"large.bin",next)
}
func TestBadDelta(t *testing.T){
 m,_:=manifest(strings.NewReader("correct"));var b bytes.Buffer
 _=encodeManifest(&b,m);b.WriteByte(1);b.WriteString("corrupt")
 v,err:=readManifest(&b);if err!=nil{t.Fatal(err)}
 if err=reconstruct(io.Discard,&b,nil,v);err==nil{t.Fatal("accepted corrupt data")}
 b.Reset();_ = binary.Write(&b,binary.BigEndian,uint32(maxManifest+1));if _,err=readManifest(&b);err==nil{t.Fatal("oversized manifest accepted")}
}
func TestHTTPWebDAVAndNotifications(t *testing.T){
 s,_,u:=fixture(t);target,_:=url.Parse(u);proxy:=httptest.NewServer(httputil.NewSingleHostReverseProxy(target));defer proxy.Close()
 do:=func(method,p,body string,headers map[string]string)*http.Response{
  t.Helper();req,err:=http.NewRequest(method,proxy.URL+p,strings.NewReader(body));if err!=nil{t.Fatal(err)};req.SetBasicAuth("cloudsync",testToken)
  for k,v:=range headers{req.Header.Set(k,v)}
  resp,err:=http.DefaultClient.Do(req);if err!=nil{t.Fatal(err)};return resp
 }
 check:=func(method,p,body string,headers map[string]string,want int){
  t.Helper();r:=do(method,p,body,headers);defer r.Body.Close();if r.StatusCode!=want{b,_:=io.ReadAll(r.Body);t.Fatalf("%s %s: %d want %d: %s",method,p,r.StatusCode,want,b)}
 }
 check("MKCOL","/dav/folder/","",nil,201)
 check("PUT","/dav/folder/test.txt","from WebDAV",nil,201)
 check("PROPFIND","/dav/folder/","",map[string]string{"Depth":"1"},207)
 check("MOVE","/dav/folder/test.txt","",map[string]string{"Destination":proxy.URL+"/dav/folder/moved.txt"},201)
 c:=makeClient(t,proxy.URL);pass(t,c);read(t,c.root.Name(),"folder/moved.txt",[]byte("from WebDAV"))
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 r,_:=c.request(ctx,"GET","/v1/events",nil,nil);resp,err:=c.do(r);if err!=nil{t.Fatal(err)};buf:=make([]byte,128);n,err:=resp.Body.Read(buf);resp.Body.Close();if n==0||!strings.Contains(string(buf[:n]),"event: change"){t.Fatalf("SSE %s %v",buf[:n],err)}
 ws:="ws"+strings.TrimPrefix(proxy.URL,"http")+"/v1/ws"
 conn,_,err:=websocket.DefaultDialer.Dial(ws,http.Header{"Authorization":{"Bearer "+testToken}});if err!=nil{t.Fatal(err)};defer conn.Close();_ = conn.SetReadDeadline(time.Now().Add(5*time.Second))
 var notice Notice;if err=conn.ReadJSON(&notice);err!=nil||notice.Seq==0{t.Fatalf("WS %v %+v",err,notice)}
 write(t,s.root.Name(),"next.txt",[]byte("next"));if err=s.refresh(true);err!=nil{t.Fatal(err)}
 var next Notice;if err=conn.ReadJSON(&next);err!=nil||next.Seq<=notice.Seq{t.Fatalf("WS update %v %+v",err,next)}
}
func TestAuthAndPaths(t *testing.T){
 _,_,u:=fixture(t)
 resp,err:=http.Get(u+"/v1/snapshot");if err!=nil{t.Fatal(err)};resp.Body.Close();if resp.StatusCode!=401{t.Fatal(resp.StatusCode)}
 c:=makeClient(t,u)
 for _,p:=range []string{"../escape","/absolute","a/../b","C:/file","a\\b",workDir+"/secret","AUX.txt"}{
  r,_:=c.request(context.Background(),"GET","/v1/file",url.Values{"path":{p},"hash":{digest(nil)}},nil)
  resp,err:=c.http.Do(r);if err!=nil{t.Fatal(err)};resp.Body.Close();if resp.StatusCode!=400{t.Fatalf("%q: %d",p,resp.StatusCode)}
 }
}
func TestRecoveryAndIdempotency(t *testing.T){
 root,state:=t.TempDir(),t.TempDir();s,err:=newServer(root,state,testToken);if err!=nil{t.Fatal(err)}
 write(t,root,"old",[]byte("old"));if err=s.refresh(true);err!=nil{t.Fatal(err)}
 old,_:=s.store.entry("old");f,stage,err:=stageFile(s.root);if err!=nil{t.Fatal(err)};_,_=f.WriteString("new");_ = f.Sync();_ = f.Close()
 e:=Entry{Kind:"file",Hash:digest([]byte("new")),Size:3}
 mut:=Receipt{Path:"old",Operation:digest([]byte("operation")),Basis:fmt.Sprint(old.Revision),Target:e.Hash}
 a:=Apply{Path:"old",Stage:stage,Backup:backupPath(),Old:old,New:e,Receipt:&mut}
 if err=s.store.prepare(a);err!=nil{t.Fatal(err)}
 if err=s.root.Rename("old",a.Backup);err!=nil{t.Fatal(err)}
 s.close()
 s,err=newServer(root,state,testToken);if err!=nil{t.Fatal(err)};defer s.close();read(t,root,"old",[]byte("new"))
 r,ok,err:=s.store.receipt(mut.Operation);if err!=nil||!ok||!equal(r.Entry,e){t.Fatalf("receipt: %+v %v %v",r,ok,err)}
 before,_:=s.getNotice();ts:=httptest.NewServer(s.handler());defer ts.Close()
 req,_:=http.NewRequest("PUT",ts.URL+"/v1/file?"+url.Values{"path":{"old"},"basis":{mut.Basis},"target":{mut.Target}}.Encode(),nil);req.Header.Set("X-Operation-ID",mut.Operation);req.Header.Set("Authorization","Bearer "+testToken)
 resp,err:=http.DefaultClient.Do(req);if err!=nil{t.Fatal(err)};defer resp.Body.Close();var out Entry;if resp.StatusCode!=200||json.NewDecoder(resp.Body).Decode(&out)!=nil||!equal(out,e){t.Fatal("retry failed")}
 after,_:=s.getNotice();if before!=after{t.Fatal("duplicate mutation")}
}
func BenchmarkManifest(b *testing.B){
 data:=make([]byte,32<<20);x:=uint64(0x987654321);for i:=range data{x^=x<<13;x^=x>>7;x^=x<<17;data[i]=byte(x)}
 b.SetBytes(int64(len(data)));b.ReportAllocs();b.ResetTimer()
 for i:=0;i<b.N;i++{if _,err:=manifest(bytes.NewReader(data));err!=nil{b.Fatal(err)}}
}
