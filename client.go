package main

import (
 "bufio"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "io/fs"
 "log"
 "net/http"
 "net/url"
 "os"
 "path"
 "sort"
 "strconv"
 "strings"
 "time"

 "github.com/gorilla/websocket"
 bolt "go.etcd.io/bbolt"
)

type Client struct{
 root *os.Root
 store *Store
 endpoint,token,id string
 http *http.Client
 cloud bool
 disconnect func()
 observer *Observer
}
type ClientState struct{Epoch string;Seq uint64;Base,Remote,Observed map[string]Entry}
func newClient(root,state,endpoint,token string,cloud bool)(*Client,error){
 u,err:=url.Parse(endpoint);if err!=nil||u.Host==""||(u.Scheme!="http"&&u.Scheme!="https")||u.User!=nil||u.RawQuery!=""||u.Fragment!=""{return nil,fmt.Errorf("invalid server URL")}
 if len(token)<16{return nil,fmt.Errorf("token must contain at least 16 characters")}
 r,d,err:=openWorkspace(root,state);if err!=nil{return nil,err};s,err:=openStore(d);if err!=nil{r.Close();return nil,err}
 tr:=http.DefaultTransport.(*http.Transport).Clone();tr.MaxIdleConns=64;tr.MaxIdleConnsPerHost=32;tr.ResponseHeaderTimeout=60*time.Second
 c:=&Client{root:r,store:s,endpoint:strings.TrimRight(u.String(),"/"),token:token,cloud:cloud,http:&http.Client{Transport:tr,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}}
 err=s.db.Update(func(tx *bolt.Tx)error{
  b:=tx.Bucket(metaB);c.id=string(b.Get([]byte("clientID")));if c.id==""{c.id=randomID();if err:=b.Put([]byte("clientID"),[]byte(c.id));err!=nil{return err}}
  if prior:=string(b.Get([]byte("endpoint")));prior!=""&&prior!=c.endpoint{return fmt.Errorf("state belongs to another endpoint")}
  return b.Put([]byte("endpoint"),[]byte(c.endpoint))
 })
 if err==nil{err=s.bindRoot(r)}
 if err==nil&&cloud{c.disconnect,err=startCloud(c)}
 if err==nil{err=s.recover(r,false)}
 if err==nil{c.observer=startObserver(r)}
 if err!=nil{c.close();return nil,err};return c,nil
}
func(c *Client)close(){c.observer.close();if c.disconnect!=nil{c.disconnect()};c.http.CloseIdleConnections();c.store.db.Close();c.root.Close()}
func(c *Client)state()(ClientState,error){
 var s ClientState
 err:=c.store.db.View(func(tx *bolt.Tx)error{
  m:=tx.Bucket(metaB);s.Epoch=string(m.Get([]byte("remoteEpoch")));s.Seq=number(m.Get([]byte("remoteSeq")))
  var err error;s.Base,err=readEntries(tx.Bucket(baseB));if err!=nil{return err};s.Remote,err=readEntries(tx.Bucket(remoteB));if err!=nil{return err};s.Observed,err=readEntries(tx.Bucket(entriesB));return err
 });return s,err
}
func writeMap(b *bolt.Bucket,old,next map[string]Entry)error{
 for _,p:=range union(old,next,nil){
  e,ok:=next[p];if !ok{if err:=b.Delete([]byte(p));err!=nil{return err}}else if old[p]!=e{if err:=put(b,[]byte(p),e);err!=nil{return err}}
 };return nil
}
func(c *Client)saveRemote(old,next ClientState)error{
 return c.store.db.Update(func(tx *bolt.Tx)error{
  for _,p:=range union(old.Remote,next.Remote,nil){
   if old.Remote[p]==next.Remote[p]{continue};if err:=updateSummary(tx.Bucket(remoteSummariesB),p,old.Remote[p],next.Remote[p]);err!=nil{return err}
  }
  if err:=writeMap(tx.Bucket(remoteB),old.Remote,next.Remote);err!=nil{return err}
  m:=tx.Bucket(metaB);if err:=m.Put([]byte("remoteEpoch"),[]byte(next.Epoch));err!=nil{return err};return m.Put([]byte("remoteSeq"),key(next.Seq))
 })
}
func(c *Client)saveBase(p string,e Entry)error{
 e=localMetadata(c.root,p,e)
 return c.store.db.Update(func(tx *bolt.Tx)error{b:=tx.Bucket(baseB);if e.Kind==""{return b.Delete([]byte(p))};return put(b,[]byte(p),e)})
}
func cloneEntries(m map[string]Entry)map[string]Entry{r:=make(map[string]Entry,len(m));for k,v:=range m{r[k]=v};return r}
func(c *Client)request(ctx context.Context,method,route string,q url.Values,body io.Reader)(*http.Request,error){
 u:=c.endpoint+route;if q!=nil{u+="?"+q.Encode()}
 r,err:=http.NewRequestWithContext(ctx,method,u,body);if err!=nil{return nil,err};r.Header.Set("Authorization","Bearer "+c.token);return r,nil
}
func(c *Client)do(r *http.Request)(*http.Response,error){
 resp,err:=c.http.Do(r);if err!=nil{return nil,err}
 if resp.StatusCode>=200&&resp.StatusCode<300{return resp,nil}
 defer resp.Body.Close();b,_:=io.ReadAll(io.LimitReader(resp.Body,4096))
 if resp.StatusCode==409{return nil,errChanged};if resp.StatusCode==404{return nil,fs.ErrNotExist}
 return nil,fmt.Errorf("%s %s: HTTP %d %s",r.Method,r.URL.Path,resp.StatusCode,strings.TrimSpace(string(b)))
}
func(c *Client)json(ctx context.Context,route string,q url.Values,v any)error{
 r,err:=c.request(ctx,"GET",route,q,nil);if err!=nil{return err};resp,err:=c.do(r);if err!=nil{return err};defer resp.Body.Close()
 return json.NewDecoder(resp.Body).Decode(v)
}
func(c *Client)fetch(ctx context.Context,s ClientState)(ClientState,error){
 next:=s;next.Remote=cloneEntries(s.Remote)
 for{
  var p Page
  err:=c.json(ctx,"/v1/changes",url.Values{"epoch":{next.Epoch},"after":{strconv.FormatUint(next.Seq,10)}},&p);if err!=nil{return s,err}
  if p.Reset{
   if next.Epoch!=""&&(p.Epoch!=next.Epoch||p.Seq<next.Seq){return s,errHistory}
   if next.Epoch!=""&&next.Seq==s.Seq{
    repaired,err:=c.rangeReconcile(ctx,s)
    if err==nil{next=repaired;break}
    if !errors.Is(err,errDense){return s,err}
   }
   var snap Snapshot;if err=c.json(ctx,"/v1/snapshot",nil,&snap);err!=nil{return s,err}
   if next.Epoch!=""&&(snap.Epoch!=next.Epoch||snap.Seq<next.Seq){return s,errHistory}
   next.Epoch=snap.Epoch;next.Seq=snap.Seq;next.Remote=snap.Entries
   break
  }
  if p.Epoch!=next.Epoch||p.Seq<next.Seq{return s,errHistory}
  for _,v:=range p.Changes{
   if v.Seq!=next.Seq+1||!validPath(v.Path){return s,fmt.Errorf("invalid change sequence")}
   if v.Entry.Kind==""{delete(next.Remote,v.Path)}else{next.Remote[v.Path]=v.Entry};next.Seq=v.Seq
  }
  if next.Seq==p.Seq{break};if len(p.Changes)==0{return s,fmt.Errorf("empty change page")}
 }
 for p,e:=range next.Remote{if !validPath(p)||e.Kind!="dir"&&(e.Kind!="file"||!hashOK(e.Hash)||e.Size<0){return s,fmt.Errorf("invalid remote entry")}}
 if err:=c.saveRemote(s,next);err!=nil{return s,err};return next,nil
}
func(c *Client)remoteManifest(ctx context.Context,p string,e Entry)(Manifest,error){
 var m Manifest
 err:=c.json(ctx,"/v1/manifest",url.Values{"path":{p},"hash":{e.Hash}},&m)
 if err==nil&&(!m.valid()||m.Hash!=e.Hash||m.Size!=e.Size){err=errChanged};return m,err
}
func(c *Client)rangeRead(ctx context.Context,p string,e Entry,start,end int64)(io.ReadCloser,error){
 if start<0||end<start||end>=e.Size{return nil,fs.ErrInvalid}
 r,err:=c.request(ctx,"GET","/v1/file",url.Values{"path":{p},"hash":{e.Hash}},nil);if err!=nil{return nil,err}
 r.Header.Set("Range",fmt.Sprintf("bytes=%d-%d",start,end));resp,err:=c.do(r);if err!=nil{return nil,err}
 want:=fmt.Sprintf("bytes %d-%d/%d",start,end,e.Size)
 if resp.StatusCode!=206||resp.Header.Get("Content-Range")!=want||resp.Header.Get("ETag")!="\""+e.Hash+"\""{resp.Body.Close();return nil,errChanged}
 return resp.Body,nil
}
func(c *Client)push(ctx context.Context,s ClientState,p,source string,e,remote Entry)(Entry,error){
 method,route:="PUT","/v1/file"
 if e.Kind==""{method="DELETE"}else if e.Kind=="dir"{method="POST";route="/v1/dir"}
 q:=url.Values{"path":{p},"basis":{strconv.FormatUint(remote.Revision,10)},"target":{fingerprint(e)}}
 id:=digest([]byte(c.id+"\x00"+s.Epoch+"\x00"+strconv.FormatUint(s.Seq,10)+"\x00"+p+"\x00"+q.Get("basis")+"\x00"+q.Get("target")))
 var body io.Reader
 var resume int64
 var writerDone chan error
 var pipe *io.PipeReader
 if e.Kind=="file"{
  if err:=checkPath(c.root,source);err!=nil{return Entry{},err}
  f,err:=c.root.Open(source);if err!=nil{return Entry{},err};defer f.Close()
  m,err:=manifest(f);if err!=nil{return Entry{},err};if m.Hash!=e.Hash||m.Size!=e.Size{return Entry{},errChanged}
  var b Manifest
  if remote.Kind=="file"{b,err=c.remoteManifest(ctx,p,remote);if err!=nil{return Entry{},err}}
  statusReq,err:=c.request(ctx,"GET","/v1/upload",q,nil);if err!=nil{return Entry{},err};statusReq.Header.Set("X-Operation-ID",id)
  statusResp,err:=c.do(statusReq);if err!=nil{return Entry{},err}
  var status UploadStatus;err=json.NewDecoder(statusResp.Body).Decode(&status);statusResp.Body.Close();if err!=nil{return Entry{},err}
  for _,ch:=range m.Chunks{end:=ch.Offset+int64(ch.Length);if end>status.Offset{break};resume=end}
  var pw *io.PipeWriter;pipe,pw=io.Pipe();body=pipe;writerDone=make(chan error,1)
  go func(){err:=writeDeltaFrom(pw,f,m,b,resume);_ = pw.CloseWithError(err);writerDone<-err}()
  defer func(){pipe.Close();<-writerDone}()
 }
 r,err:=c.request(ctx,method,route,q,body);if err!=nil{return Entry{},err};r.Header.Set("X-Operation-ID",id)
 if e.Kind=="file"{r.Header.Set("Content-Type","application/vnd.cloudsync.delta");r.Header.Set("X-Resume-Offset",strconv.FormatInt(resume,10))}
 resp,err:=c.do(r);if err!=nil{return Entry{},err};defer resp.Body.Close()
 var out Entry;if err=json.NewDecoder(resp.Body).Decode(&out);err!=nil{return out,err}
 if !equal(e,out){return out,errChanged};return out,nil
}

// Partial output survives reconnects. Previously received bytes are verified
// against the current manifest before they are reused.
func(c *Client)download(ctx context.Context,p string,e,local Entry)(string,error){
 m,err:=c.remoteManifest(ctx,p,e);if err!=nil{return "",err}
 stage:=workDir+"/download-"+digest([]byte(p+"\x00"+e.Hash))
 f,err:=c.root.OpenFile(stage,os.O_RDWR|os.O_CREATE,0600);if err!=nil{return "",err};defer f.Close()
 st,err:=f.Stat();if err!=nil{return "",err};existing:=st.Size()
 var old *os.File;byHash:=map[string]Chunk{}
 if local.Kind=="file"{
  if old,err=c.root.Open(p);err==nil{
   defer old.Close();if om,e2:=manifest(old);e2==nil&&om.Hash==local.Hash{for _,b:=range om.Chunks{byHash[b.Hash]=b}}
  }
 }
 buf:=make([]byte,maxChunk);present:=make([]bool,len(m.Chunks))
 for i,b:=range m.Chunks{
  data:=buf[:b.Length]
  if b.Offset+int64(b.Length)<=existing{
   if _,err=f.ReadAt(data,b.Offset);err==nil&&digest(data)==b.Hash{present[i]=true;continue}
  }
  if loc,ok:=byHash[b.Hash];ok&&loc.Length==b.Length&&old!=nil{
   if _,err=old.ReadAt(data,loc.Offset);err==nil&&digest(data)==b.Hash{if _,err=f.WriteAt(data,b.Offset);err!=nil{return "",err};present[i]=true}
  }
 }
 for i:=0;i<len(m.Chunks);{
  if present[i]{i++;continue};j:=i+1
  start:=m.Chunks[i].Offset;end:=start+int64(m.Chunks[i].Length)-1
  for j<len(m.Chunks)&&!present[j]&&end-start<16<<20{end=m.Chunks[j].Offset+int64(m.Chunks[j].Length)-1;j++}
  body,err:=c.rangeRead(ctx,p,e,start,end);if err!=nil{return "",err}
  for k:=i;k<j;k++{b:=m.Chunks[k];data:=buf[:b.Length];if _,err=io.ReadFull(body,data);err==nil&&digest(data)!=b.Hash{err=errChanged};if err==nil{_,err=f.WriteAt(data,b.Offset)};if err!=nil{body.Close();return "",err}}
  body.Close();i=j
 }
 if err=f.Truncate(e.Size);err!=nil{return "",err}
 if _,err=f.Seek(0,io.SeekStart);err!=nil{return "",err};out,err:=manifest(f);if err!=nil{return "",err};if out.Hash!=e.Hash{return "",errChanged}
 if err=f.Sync();err!=nil{return "",err};if err=f.Close();err!=nil{return "",err};if err=syncParent(c.root,workDir);err!=nil{return "",err};return stage,nil
}
func(c *Client)pull(ctx context.Context,p string,e,local Entry)error{
 current,err:=inspect(c.root,p,local,true);if err!=nil{return err};if !equal(current,local){return errChanged}
 if equal(local,e){return nil}
 if local.Kind!=""&&e.Kind!=""&&local.Kind!=e.Kind{return fmt.Errorf("type conflict at %s",p)}
 if c.cloud{
  if local.Kind==""&&e.Kind=="file"{return createCloud(c,p,e)}
  if handled,err:=changeCloud(c,p,local,e);handled||err!=nil{return err}
 }
 var stage string
 if e.Kind=="file"{stage,err=c.download(ctx,p,e,local);if err!=nil{return err}}
 a:=Apply{Path:p,Stage:stage,Backup:backupPath(),Old:local,New:e}
 if err=c.store.prepare(a);err!=nil{return err}
 if err=apply(c.root,a);err!=nil{return err}
 if err=c.store.clearPending();err!=nil{return err};cleanupStage(c.root,stage);return nil
}
func conflictPath(p,id,hash string)string{
 name:=path.Base(p);ext:=path.Ext(name);stem:=strings.TrimSuffix(name,ext)
 // Bound the generated component independently of the user's original name.
 if len(stem)>80{stem="file-"+digest([]byte(name))[:12]};if len(ext)>24{ext=""}
 return path.Join(path.Dir(p),stem+".conflict-"+id[:8]+"-"+hash[:12]+ext)
}
func(c *Client)reconcile(ctx context.Context,s ClientState,local map[string]Entry,p string)error{
 b,l,r:=s.Base[p],local[p],s.Remote[p]
 if equal(l,b)&&equal(r,b)&&r.Revision==b.Revision&&l.FileKey==b.FileKey&&r.ObjectID==b.ObjectID{return nil}
 if equal(l,r){if c.cloud&&l.Kind=="file"{if err:=markCloud(c,p,r);err!=nil{return err}};return c.saveBase(p,r)}
 if equal(l,b){if err:=c.pull(ctx,p,r,l);err!=nil{return err};return c.saveBase(p,r)}
 if equal(r,b){
  if l.Kind!=""&&r.Kind!=""&&l.Kind!=r.Kind{return fmt.Errorf("type conflict at %s",p)}
  e,err:=c.push(ctx,s,p,p,l,r);if err!=nil{return err};if c.cloud&&e.Kind=="file"{if err=markCloud(c,p,e);err!=nil{return err}};return c.saveBase(p,e)
 }
 if l.Kind=="dir"||r.Kind=="dir"||b.Kind=="dir"{return fmt.Errorf("directory conflict at %s",p)}
 if l.Kind=="file"{
  cp:=conflictPath(p,c.id,l.Hash);cr:=s.Remote[cp];cl:=local[cp]
  if (cr.Kind!=""&&!equal(cr,l))||(cl.Kind!=""&&!equal(cl,l)){return fmt.Errorf("conflict destination occupied: %s",cp)}
  if !equal(cr,l){if _,err:=c.push(ctx,s,cp,p,l,cr);err!=nil{return err}}
  log.Printf("preserved concurrent version: %s",cp)
 }
 if err:=c.pull(ctx,p,r,l);err!=nil{return err};return c.saveBase(p,r)
}
func(c *Client)syncOnce(ctx context.Context,force bool)error{
 if err:=c.store.recover(c.root,false);err!=nil{return err}
 state,err:=c.state();if err!=nil{return err}
 local,err:=c.observer.observe(c.root,state.Observed,force);if err!=nil{return err}
 if err=c.store.db.Update(func(tx *bolt.Tx)error{return writeMap(tx.Bucket(entriesB),state.Observed,local)});err!=nil{return err}
 state,err=c.fetch(ctx,state);if err!=nil{return err}
 paths:=union(state.Base,local,state.Remote)
 // Create parents first, and remove descendants before their parents.
 sort.SliceStable(paths,func(i,j int)bool{
  classify:=func(p string)int{l,r:=local[p],state.Remote[p];if l.Kind=="dir"&&r.Kind!=""||r.Kind=="dir"&&l.Kind!=""||l.Kind=="dir"&&state.Base[p].Kind==""||r.Kind=="dir"&&state.Base[p].Kind==""{return 0};if l.Kind==""||r.Kind==""{if state.Base[p].Kind!=""{return 2}};return 1}
  a,b:=classify(paths[i]),classify(paths[j]);if a!=b{return a<b};di,dj:=strings.Count(paths[i],"/"),strings.Count(paths[j],"/");if di!=dj{if a==2{return di>dj};return di<dj};return paths[i]<paths[j]
 })
 var errs []error
 for _,p:=range paths{
  if err:=ctx.Err();err!=nil{return err}
  if err=c.reconcile(ctx,state,local,p);err!=nil{errs=append(errs,fmt.Errorf("%s: %w",p,err));if len(errs)>=32{break}}
 }
 return errors.Join(errs...)
}
func(c *Client)notifications(ctx context.Context,mode string,signal chan<- struct{}){
 wake:=func(){select{case signal<-struct{}{}:default:}}
 for ctx.Err()==nil{
  if mode=="websocket"{
   u,_:=url.Parse(c.endpoint+"/v1/ws");if u.Scheme=="https"{u.Scheme="wss"}else{u.Scheme="ws"}
   d:=websocket.Dialer{Proxy:http.ProxyFromEnvironment,HandshakeTimeout:10*time.Second}
   conn,resp,err:=d.DialContext(ctx,u.String(),http.Header{"Authorization":{"Bearer "+c.token}})
   if err==nil{
    stop:=context.AfterFunc(ctx,func(){conn.Close()})
    for{_ = conn.SetReadDeadline(time.Now().Add(50*time.Second));var n Notice;if err=conn.ReadJSON(&n);err!=nil{break};wake()}
    stop();conn.Close()
   }else if resp!=nil{resp.Body.Close()}
  }else{
   r,err:=c.request(ctx,"GET","/v1/events",nil,nil)
   if err==nil{if resp,err:=c.do(r);err==nil{
    scan:=bufio.NewScanner(resp.Body);for scan.Scan(){if strings.HasPrefix(scan.Text(),"data: "){wake()}}
    resp.Body.Close()
   }}
  }
  select{case <-ctx.Done():return;case <-time.After(3*time.Second):}
 }
}
func(c *Client)run(ctx context.Context,interval time.Duration,mode string){
 signal:=make(chan struct{},1)
 if mode!="poll"{go c.notifications(ctx,mode,signal)}
 tick:=time.NewTicker(interval);defer tick.Stop();first:=true;full:=time.Time{}
 for{
  if err:=ctx.Err();err!=nil{return}
  force:=first||time.Since(full)>15*time.Minute
  run,cancel:=context.WithTimeout(ctx,2*time.Hour);err:=c.syncOnce(run,force);cancel();first=false
  if err!=nil{log.Printf("synchronization: %v",err)}else if force{full=time.Now()}
  select{case <-ctx.Done():return;case <-signal:case <-c.observer.notify():
   select{case <-ctx.Done():return;case <-time.After(200*time.Millisecond):}
  case <-tick.C:}
 }
}
