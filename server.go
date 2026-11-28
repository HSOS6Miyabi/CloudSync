package main

import (
 "context"
 "crypto/subtle"
 "encoding/binary"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "io/fs"
 "log"
 "net/http"
 "os"
 "strconv"
 "strings"
 "sync"
 "time"

 "github.com/gorilla/websocket"
 "github.com/klauspost/compress/zstd"
 "golang.org/x/net/webdav"
)

type Hub struct{mu sync.Mutex;ch chan struct{}}
func newHub()*Hub{return &Hub{ch:make(chan struct{})}}
func(h *Hub)listen()<-chan struct{}{h.mu.Lock();defer h.mu.Unlock();return h.ch}
func(h *Hub)publish(){h.mu.Lock();close(h.ch);h.ch=make(chan struct{});h.mu.Unlock()}
type Server struct {
 root *os.Root
 store *Store
 token string
 mu sync.Mutex
 hub *Hub
 locks webdav.LockSystem
 observer *Observer
 uploadLocks [64]sync.Mutex
}
func newServer(root,state,token string)(*Server,error){
 if len(token)<16{return nil,fmt.Errorf("token must contain at least 16 characters")}
 r,d,err:=openWorkspace(root,state);if err!=nil{return nil,err}
 s,err:=openStore(d);if err!=nil{r.Close();return nil,err}
 v:=&Server{root:r,store:s,token:token,hub:newHub(),locks:webdav.NewMemLS()}
 if err=s.bindRoot(r);err!=nil{v.close();return nil,err}
 v.observer=startObserver(r)
 if err=s.recover(r,true);err==nil{_,err=s.refreshUsing(r,true,v.observer)}
 if err!=nil{v.close();return nil,err};return v,nil
}
func(s *Server)close(){s.observer.close();s.store.db.Close();s.root.Close()}
func(s *Server)refresh(force bool)error{
 s.mu.Lock();defer s.mu.Unlock()
 if err:=s.store.recover(s.root,true);err!=nil{return err}
 ch,err:=s.store.refreshUsing(s.root,force,s.observer);if ch{s.hub.publish()};return err
}
func(s *Server)watch(ctx context.Context,interval time.Duration){
 t:=time.NewTicker(interval);defer t.Stop();full:=time.Now()
 for{select{
 case <-ctx.Done():return
 case <-s.observer.notify():
  select{case <-ctx.Done():return;case <-time.After(200*time.Millisecond):}
  if err:=s.refresh(false);err!=nil{log.Printf("observe server: %v",err)}
 case <-t.C:force:=time.Since(full)>15*time.Minute;if err:=s.refresh(force);err!=nil{log.Printf("observe server: %v",err)}else if force{full=time.Now()}
 }}
}
func(s *Server)auth(w http.ResponseWriter,r *http.Request)bool{
 a:="";if h:=r.Header.Get("Authorization");strings.HasPrefix(h,"Bearer "){a=strings.TrimPrefix(h,"Bearer ")}
 if u,p,ok:=r.BasicAuth();ok&&u=="cloudsync"{a=p}
 if subtle.ConstantTimeCompare([]byte(a),[]byte(s.token))==1{return true}
 w.Header().Set("WWW-Authenticate","Basic realm=\"CloudSync\", charset=\"UTF-8\"");http.Error(w,"Unauthorized",401);return false
}
func reply(w http.ResponseWriter,v any){w.Header().Set("Content-Type","application/json");w.Header().Set("Cache-Control","no-store");if err:=json.NewEncoder(w).Encode(v);err!=nil{log.Printf("response: %v",err)}}
func fail(w http.ResponseWriter,err error){status:=500;if errors.Is(err,errChanged){status=409}else if errors.Is(err,fs.ErrNotExist){status=404}else if errors.Is(err,fs.ErrInvalid){status=400};if status==500{log.Printf("request: %v",err);http.Error(w,"Filesystem or database error",status)}else{http.Error(w,http.StatusText(status),status)}}
func(s *Server)handler()http.Handler{
 m:=http.NewServeMux()
 m.HandleFunc("GET /v1/snapshot",func(w http.ResponseWriter,r *http.Request){
  snap,err:=s.store.snapshot();if err!=nil{fail(w,err);return};reply(w,snap)
 })
 m.HandleFunc("GET /v1/changes",func(w http.ResponseWriter,r *http.Request){
  n,err:=strconv.ParseUint(r.URL.Query().Get("after"),10,64);if err!=nil{fail(w,fs.ErrInvalid);return}
  p,err:=s.store.page(r.URL.Query().Get("epoch"),n);if err!=nil{fail(w,err);return};reply(w,p)
 })
 m.HandleFunc("GET /v1/range",s.ranges)
 m.HandleFunc("GET /v1/file",s.getFile)
 m.HandleFunc("GET /v1/manifest",s.getManifest)
 m.HandleFunc("PUT /v1/file",s.putFile)
 m.HandleFunc("GET /v1/upload",s.uploadStatus)
 m.HandleFunc("POST /v1/dir",s.mutate)
 m.HandleFunc("DELETE /v1/file",s.mutate)
 m.HandleFunc("GET /v1/events",s.events)
 m.HandleFunc("GET /v1/ws",s.ws)
 dav:=&webdav.Handler{Prefix:"/dav",FileSystem:&DAVFS{s.root},LockSystem:s.locks}
 m.Handle("/dav/",http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Method=="GET"||r.Method=="HEAD"||r.Method=="PROPFIND"||r.Method=="OPTIONS"{dav.ServeHTTP(w,r);return}
  s.mu.Lock();defer s.mu.Unlock()
  if err:=s.store.recover(s.root,true);err!=nil{fail(w,err);return}
  dav.ServeHTTP(w,r)
  ch,err:=s.store.refresh(s.root,false);if err!=nil{log.Printf("observe WebDAV: %v",err)}else if ch{s.hub.publish()}
 }))
 m.HandleFunc("/dav",func(w http.ResponseWriter,r *http.Request){http.Redirect(w,r,"/dav/",http.StatusPermanentRedirect)})
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){if s.auth(w,r){m.ServeHTTP(w,r)}})
}
func(s *Server)pathEntry(r *http.Request)(string,Entry,error){
 p:=r.URL.Query().Get("path");if err:=checkPath(s.root,p);err!=nil{return p,Entry{},err}
 e,err:=s.store.entry(p);return p,e,err
}
func(s *Server)getFile(w http.ResponseWriter,r *http.Request){
 p,e,err:=s.pathEntry(r);if err!=nil{fail(w,err);return}
 if e.Kind!="file"{fail(w,fs.ErrNotExist);return}
 if r.URL.Query().Get("hash")!=e.Hash{fail(w,errChanged);return}
 f,err:=s.root.Open(p);if err!=nil{fail(w,err);return};defer f.Close()
 st,err:=f.Stat();if err!=nil{fail(w,err);return};if !st.Mode().IsRegular()||st.Size()!=e.Size{fail(w,errChanged);return}
 w.Header().Set("ETag","\""+e.Hash+"\"");w.Header().Set("Cache-Control","no-store")
 w.Header().Set("Content-Type","application/octet-stream")
 http.ServeContent(w,r,p,time.Time{},f)
}
func(s *Server)getManifest(w http.ResponseWriter,r *http.Request){
 p,e,err:=s.pathEntry(r);if err!=nil{fail(w,err);return}
 if e.Kind!="file"{fail(w,fs.ErrNotExist);return}
 if e.Hash!=r.URL.Query().Get("hash"){fail(w,errChanged);return}
 m,err:=fileManifest(s.root,p,e.Hash);if err!=nil{fail(w,err);return};reply(w,m)
}

func readManifest(r io.Reader)(Manifest,error){
 var n uint32;if err:=binary.Read(r,binary.BigEndian,&n);err!=nil{return Manifest{},err}
 if n==0||n>maxManifest{return Manifest{},fs.ErrInvalid}
 b:=make([]byte,n);if _,err:=io.ReadFull(r,b);err!=nil{return Manifest{},err}
 var m Manifest;if err:=json.Unmarshal(b,&m);err!=nil{return m,fs.ErrInvalid};if !m.valid(){return m,fs.ErrInvalid};return m,nil
}
func encodeManifest(w io.Writer,m Manifest)error{
 b,err:=json.Marshal(m);if err!=nil{return err};if len(b)>maxManifest{return fs.ErrInvalid}
 if err=binary.Write(w,binary.BigEndian,uint32(len(b)));err!=nil{return err};_,err=w.Write(b);return err
}
func reconstruct(w io.Writer,r io.Reader,old io.ReaderAt,m Manifest)error{
 buf:=make([]byte,maxChunk)
 var decoder *zstd.Decoder
 defer func(){if decoder!=nil{decoder.Close()}}()
 for _,c:=range m.Chunks{
  var kind [1]byte;if _,err:=io.ReadFull(r,kind[:]);err!=nil{return err}
  b:=buf[:c.Length]
  switch kind[0] {
  case 0:
   var off int64;if err:=binary.Read(r,binary.BigEndian,&off);err!=nil{return err}
   if old==nil||off<0||off>int64(^uint64(0)>>1)-int64(c.Length){return fs.ErrInvalid}
   if _,err:=old.ReadAt(b,off);err!=nil{return errChanged}
  case 1:
   if _,err:=io.ReadFull(r,b);err!=nil{return err}
  case 2:
   var size uint32;if err:=binary.Read(r,binary.BigEndian,&size);err!=nil{return err}
   if size==0||size>uint32(c.Length)||size>maxChunk{return fs.ErrInvalid}
   compressed:=make([]byte,size);if _,err:=io.ReadFull(r,compressed);err!=nil{return err}
   if decoder==nil{var err error;decoder,err=zstd.NewReader(nil,zstd.WithDecoderConcurrency(1),zstd.WithDecoderMaxMemory(8<<20),zstd.WithDecoderMaxWindow(maxChunk));if err!=nil{return err}}
   decoded,err:=decoder.DecodeAll(compressed,b[:0]);if err!=nil||len(decoded)!=c.Length{return fs.ErrInvalid};copy(b,decoded)
  default:return fs.ErrInvalid
  }
  if digest(b)!=c.Hash{return errChanged};if _,err:=w.Write(b);err!=nil{return err}
 }
 var x [1]byte;n,err:=r.Read(x[:]);if n!=0||err!=io.EOF{return fs.ErrInvalid};return nil
}
func writeDelta(w io.Writer,source io.ReaderAt,m,basis Manifest)error{return writeDeltaFrom(w,source,m,basis,0)}
func writeDeltaFrom(w io.Writer,source io.ReaderAt,m,basis Manifest,offset int64)error{
 if err:=encodeManifest(w,m);err!=nil{return err}
 old:=map[string]Chunk{};for _,c:=range basis.Chunks{old[c.Hash]=c}
 encoder,err:=zstd.NewWriter(nil,zstd.WithEncoderLevel(zstd.SpeedFastest),zstd.WithEncoderConcurrency(1));if err!=nil{return err};defer encoder.Close()
 buf:=make([]byte,maxChunk);var compressed []byte
 for _,c:=range m.Chunks{
  if c.Offset<offset{continue}
  if b,ok:=old[c.Hash];ok&&b.Length==c.Length {
   if _,err:=w.Write([]byte{0});err!=nil{return err};if err:=binary.Write(w,binary.BigEndian,b.Offset);err!=nil{return err}
  }else{
   data:=buf[:c.Length];if _,err:=source.ReadAt(data,c.Offset);err!=nil{return err};if digest(data)!=c.Hash{return errChanged}
   if len(data)>=1024{
    compressed=encoder.EncodeAll(data,compressed[:0])
    if len(compressed)+64<len(data){if _,err:=w.Write([]byte{2});err!=nil{return err};if err:=binary.Write(w,binary.BigEndian,uint32(len(compressed)));err!=nil{return err};if _,err:=w.Write(compressed);err!=nil{return err};continue}
   }
   if _,err:=w.Write([]byte{1});err!=nil{return err};if _,err:=w.Write(data);err!=nil{return err}
  }
 }
 return nil
}
func mutation(r *http.Request)(Receipt,error){
 q:=r.URL.Query();p:=q.Get("path");id:=r.Header.Get("X-Operation-ID");basis:=q.Get("basis");target:=q.Get("target")
 if !validPath(p)||!hashOK(id)||basis==""||target==""{return Receipt{},fs.ErrInvalid}
 if _,err:=strconv.ParseUint(basis,10,64);err!=nil{return Receipt{},fs.ErrInvalid}
 return Receipt{Path:p,Operation:id,Basis:basis,Target:target},nil
}
func matchesReceipt(a,b Receipt)bool{return a.Path==b.Path&&a.Operation==b.Operation&&a.Basis==b.Basis&&a.Target==b.Target}
func(s *Server)existing(w http.ResponseWriter,mut Receipt)bool{
 prior,ok,err:=s.store.receipt(mut.Operation);if err!=nil{fail(w,err);return true};if !ok{return false}
 if !matchesReceipt(prior,mut){fail(w,fs.ErrInvalid);return true};reply(w,prior.Entry);return true
}
type UploadStatus struct{Offset int64}
func uploadStage(id string)string{return workDir+"/upload-"+id}
func(s *Server)lockUpload(id string)func(){n,_:=strconv.ParseUint(id[:2],16,8);m:=&s.uploadLocks[int(n)%len(s.uploadLocks)];m.Lock();return m.Unlock}
func(s *Server)uploadStatus(w http.ResponseWriter,r *http.Request){
 mut,err:=mutation(r);if err!=nil||!hashOK(mut.Target){fail(w,fs.ErrInvalid);return}
 unlock:=s.lockUpload(mut.Operation);defer unlock()
 st,err:=s.root.Lstat(uploadStage(mut.Operation))
 if errors.Is(err,fs.ErrNotExist){reply(w,UploadStatus{});return}
 if err!=nil{fail(w,err);return}
 if !st.Mode().IsRegular(){fail(w,fs.ErrInvalid);return}
 reply(w,UploadStatus{st.Size()})
}
// Only complete, verified chunks survive a resumed request.
func verifiedPrefix(f *os.File,m Manifest,offset int64)(int,error){
 st,err:=f.Stat();if err!=nil{return 0,err}
 if offset<0||offset>m.Size||offset>st.Size(){return 0,errChanged}
 buf:=make([]byte,maxChunk);var pos int64
 for i,c:=range m.Chunks{
  if pos==offset{return i,nil}
  if c.Offset+int64(c.Length)>offset{return 0,fs.ErrInvalid}
  data:=buf[:c.Length]
  if _,err=f.ReadAt(data,c.Offset);err!=nil||digest(data)!=c.Hash{
   if err=f.Truncate(pos);err!=nil{return 0,err};if err=f.Sync();err!=nil{return 0,err}
   return 0,errChanged
  }
  pos+=int64(c.Length)
 }
 if pos!=offset{return 0,errChanged};return len(m.Chunks),nil
}
func(s *Server)putFile(w http.ResponseWriter,r *http.Request){
 mut,err:=mutation(r);if err!=nil||!hashOK(mut.Target){fail(w,fs.ErrInvalid);return}
 unlock:=s.lockUpload(mut.Operation);defer unlock()
 if s.existing(w,mut){return}
 offset:=int64(0)
 if h:=r.Header.Get("X-Resume-Offset");h!=""{offset,err=strconv.ParseInt(h,10,64);if err!=nil||offset<0{fail(w,fs.ErrInvalid);return}}
 m,err:=readManifest(r.Body);if err!=nil||m.Hash!=mut.Target{fail(w,fs.ErrInvalid);return}
 old,err:=s.store.entry(mut.Path);if err!=nil{fail(w,err);return}
 if strconv.FormatUint(old.Revision,10)!=mut.Basis||old.Kind=="dir"{fail(w,errChanged);return}
 var basis *os.File
 if old.Kind=="file"{if err=checkPath(s.root,mut.Path);err!=nil{fail(w,err);return};basis,err=s.root.Open(mut.Path);if err!=nil{fail(w,err);return};defer basis.Close()}
 stage:=uploadStage(mut.Operation)
 if st,e:=s.root.Lstat(stage);e==nil&&!st.Mode().IsRegular(){fail(w,fs.ErrInvalid);return}else if e!=nil&&!errors.Is(e,fs.ErrNotExist){fail(w,e);return}
 f,err:=s.root.OpenFile(stage,os.O_RDWR|os.O_CREATE,0600);if err!=nil{fail(w,err);return}
 defer f.Close()
 start,err:=verifiedPrefix(f,m,offset);if err!=nil{fail(w,err);return}
 if err=f.Truncate(offset);err!=nil{fail(w,err);return}
 if _,err=f.Seek(offset,io.SeekStart);err!=nil{fail(w,err);return}
 tail:=m;tail.Chunks=m.Chunks[start:]
 if basis==nil{err=reconstruct(f,r.Body,nil,tail)}else{err=reconstruct(f,r.Body,basis,tail);basis.Close()}
 syncErr:=f.Sync();closeErr:=f.Close()
 if err!=nil{fail(w,err);return};if syncErr!=nil{fail(w,syncErr);return};if closeErr!=nil{fail(w,closeErr);return}
 if err=syncParent(s.root,workDir);err!=nil{fail(w,err);return}
 keep:=s.commit(w,mut,Entry{Kind:"file",Hash:m.Hash,Size:m.Size},stage)
 if !keep{if _,ok,_:=s.store.receipt(mut.Operation);ok{cleanupStage(s.root,stage)}}
}
func(s *Server)mutate(w http.ResponseWriter,r *http.Request){
 mut,err:=mutation(r);if err!=nil{fail(w,err);return}
 e:=Entry{}
 if r.Method=="POST"&&mut.Target=="dir"{e.Kind="dir"}else if r.Method!="DELETE"||mut.Target!="-"{fail(w,fs.ErrInvalid);return}
 s.commit(w,mut,e,"")
}
func(s *Server)commit(w http.ResponseWriter,mut Receipt,newEntry Entry,stage string)bool{
 s.mu.Lock();defer s.mu.Unlock()
 if s.existing(w,mut){return false}
 if err:=s.store.recover(s.root,true);err!=nil{fail(w,err);return false}
 token,err:=s.locks.Create(time.Now(),webdav.LockDetails{Root:"/"+mut.Path,Duration:-1,ZeroDepth:false})
 if err!=nil{http.Error(w,"Locked",423);return false};defer s.locks.Unlock(time.Now(),token)
 old,err:=s.store.entry(mut.Path);if err!=nil{fail(w,err);return false}
 actual,err:=inspect(s.root,mut.Path,old,true);if err!=nil{fail(w,err);return false}
 if !equal(actual,old){
  _,ch,err:=s.store.finish(mut.Path,actual,nil);if ch{s.hub.publish()};if err!=nil{fail(w,err);return false}
  fail(w,errChanged);return false
 }
 if strconv.FormatUint(old.Revision,10)!=mut.Basis{fail(w,errChanged);return false}
 if old.Kind!=""&&newEntry.Kind!=""&&old.Kind!=newEntry.Kind{fail(w,errChanged);return false}
 a:=Apply{Path:mut.Path,Stage:stage,Backup:backupPath(),Old:old,New:newEntry,Receipt:&mut}
 if err=s.store.prepare(a);err!=nil{fail(w,err);return false}
 if err=apply(s.root,a);err!=nil{fail(w,err);return true}
 e,ch,err:=s.store.finish(mut.Path,localMetadata(s.root,mut.Path,newEntry),&mut);if err!=nil{fail(w,err);return true};if ch{s.hub.publish()}
 reply(w,e);return false
}
type Notice struct{Epoch string;Seq uint64}
func(s *Server)events(w http.ResponseWriter,r *http.Request){
 flusher,ok:=w.(http.Flusher);if !ok{http.Error(w,"Streaming unavailable",500);return}
 w.Header().Set("Content-Type","text/event-stream");w.Header().Set("Cache-Control","no-cache");w.Header().Set("X-Accel-Buffering","no")
 tick:=time.NewTicker(15*time.Second);defer tick.Stop()
 for{
  ch:=s.hub.listen()
  n,err:=s.getNotice();if err!=nil{return}
  b,_:=json.Marshal(n);if _,err=fmt.Fprintf(w,"id: %d\nevent: change\ndata: %s\n\n",n.Seq,b);err!=nil{return};flusher.Flush()
  select{case <-r.Context().Done():return;case <-ch:case <-tick.C:}
 }
}
func(s *Server)ws(w http.ResponseWriter,r *http.Request){
 u:=websocket.Upgrader{HandshakeTimeout:10*time.Second};c,err:=u.Upgrade(w,r,nil);if err!=nil{return};defer c.Close()
 done:=make(chan struct{});c.SetReadLimit(1024);_ = c.SetReadDeadline(time.Now().Add(60*time.Second));c.SetPongHandler(func(string)error{return c.SetReadDeadline(time.Now().Add(60*time.Second))})
 go func(){defer close(done);for{if _,_,err:=c.ReadMessage();err!=nil{return}}}()
 tick:=time.NewTicker(15*time.Second);defer tick.Stop()
 for{
  ch:=s.hub.listen();n,err:=s.getNotice();if err!=nil{return};_ = c.SetWriteDeadline(time.Now().Add(10*time.Second));if err=c.WriteJSON(n);err!=nil{return}
  select{case <-done:return;case <-r.Context().Done():return;case <-ch:case <-tick.C:if err=c.WriteControl(websocket.PingMessage,nil,time.Now().Add(10*time.Second));err!=nil{return}}
 }
}

type DAVFS struct{root *os.Root}
func(d *DAVFS)name(n string)(string,error){
 n=strings.Trim(n,"/");if n==""||n=="."{return ".",nil}
 if !validPath(n){return "",fs.ErrInvalid};return n,checkPath(d.root,n)
}
func(d *DAVFS)Mkdir(ctx context.Context,n string,perm os.FileMode)error{
 p,err:=d.name(n);if err!=nil{return err};if p=="."{return fs.ErrPermission};return d.root.Mkdir(p,perm)
}
func(d *DAVFS)OpenFile(ctx context.Context,n string,flag int,perm os.FileMode)(webdav.File,error){
 p,err:=d.name(n);if err!=nil{return nil,err};if p=="."&&flag!=os.O_RDONLY{return nil,fs.ErrPermission}
 f,err:=d.root.OpenFile(p,flag,perm);if err!=nil{return nil,err};return &DAVFile{f},nil
}
func(d *DAVFS)RemoveAll(ctx context.Context,n string)error{p,err:=d.name(n);if err!=nil{return err};if p=="."{return fs.ErrPermission};return d.root.RemoveAll(p)}
func(d *DAVFS)Rename(ctx context.Context,a,b string)error{p,err:=d.name(a);if err!=nil{return err};q,err:=d.name(b);if err!=nil{return err};if p=="."||q=="."{return fs.ErrPermission};return d.root.Rename(p,q)}
func(d *DAVFS)Stat(ctx context.Context,n string)(os.FileInfo,error){p,err:=d.name(n);if err!=nil{return nil,err};return d.root.Stat(p)}
type DAVFile struct{*os.File}
func(f *DAVFile)Readdir(n int)([]os.FileInfo,error){
 if n<=0{a,err:=f.File.Readdir(n);out:=a[:0];for _,v:=range a{if validPath(v.Name())&&v.Mode()&os.ModeSymlink==0{out=append(out,v)}};return out,err}
 out:=make([]os.FileInfo,0,n)
 for len(out)<n{a,err:=f.File.Readdir(n-len(out));for _,v:=range a{if validPath(v.Name())&&v.Mode()&os.ModeSymlink==0{out=append(out,v)}};if err!=nil{if len(out)>0&&err==io.EOF{return out,nil};return out,err}}
 return out,nil
}
