package main

import (
 "bufio"
 "crypto/rand"
 "github.com/zeebo/blake3"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "io/fs"
 "os"
 "path"
 "path/filepath"
 "sort"
 "strings"
 "unicode"
)

const workDir = ".cloudsync-work"
const maxManifest = 64 << 20
const maxChunk = 1 << 20

var errChanged = errors.New("file changed during operation")
var errHistory = errors.New("remote history changed; recover the workspace before synchronizing")

type Entry struct {
 Kind string
 Hash string
 Size int64
 Mtime int64
 Revision uint64
 ObjectID string `json:",omitempty"`
 FileKey string `json:",omitempty"`
}
func equal(a,b Entry) bool { return a.Kind==b.Kind && a.Hash==b.Hash && a.Size==b.Size }
func fingerprint(e Entry) string { if e.Kind=="" {return "-"}; if e.Kind=="dir" {return "dir"}; return e.Hash }
func randomID() string { var b [16]byte; if _,err:=rand.Read(b[:]);err!=nil { panic(err) }; return hex.EncodeToString(b[:]) }
func digest(b []byte) string { h:=blake3.Sum256(b);return hex.EncodeToString(h[:]) }
func hashOK(s string) bool { b,e:=hex.DecodeString(s);return e==nil && len(b)==32 && s==strings.ToLower(s) }

func validPath(p string) bool {
 if p=="" || !fs.ValidPath(p) || p=="." || len(p)>8192 || strings.ContainsAny(p,"\\:\x00") {return false}
 for _,c:=range strings.Split(p,"/") {
  if strings.EqualFold(c,workDir) || strings.HasSuffix(c,".") || strings.HasSuffix(c," ") || strings.ContainsAny(c,"<>\"|?*") {return false}
  for _,r:=range c {if unicode.IsControl(r) {return false}}
  stem:=strings.ToUpper(strings.SplitN(c,".",2)[0])
  if stem=="CON"||stem=="PRN"||stem=="AUX"||stem=="NUL"||stem=="CONIN$"||stem=="CONOUT$" {return false}
  if len(stem)==4 && (strings.HasPrefix(stem,"COM")||strings.HasPrefix(stem,"LPT")) && stem[3]>='1'&&stem[3]<='9' {return false}
 }
 return true
}
func checkPath(root *os.Root,p string) error {
 if !validPath(p) {return fs.ErrInvalid}
 for cur:=p;cur!=".";cur=path.Dir(cur) {
  st,err:=root.Lstat(cur)
  if errors.Is(err,fs.ErrNotExist) {continue}
  if err!=nil{return err}
  if st.Mode()&os.ModeSymlink!=0 || (!st.IsDir()&&!regularEntry(root,cur,st)){return fmt.Errorf("unsupported filesystem entry %s (%s): %w",cur,st.Mode(),fs.ErrInvalid)}
  if cur!=p&&!st.IsDir(){return fs.ErrInvalid}
 }
 return nil
}
func openWorkspace(dir,state string)(*os.Root,string,error){
 a,err:=filepath.Abs(dir);if err!=nil{return nil,"",err}
 a,err=filepath.EvalSymlinks(a);if err!=nil{return nil,"",err}
 b,err:=filepath.Abs(state);if err!=nil{return nil,"",err}
 if err=os.MkdirAll(b,0700);err!=nil{return nil,"",err}
 b,err=filepath.EvalSymlinks(b);if err!=nil{return nil,"",err}
 rel,err:=filepath.Rel(a,b);if err!=nil{return nil,"",err}
 if rel=="." || (rel!=".."&&!strings.HasPrefix(rel,".."+string(os.PathSeparator))){return nil,"",fmt.Errorf("state directory must be outside workspace")}
 root,err:=os.OpenRoot(a);if err!=nil{return nil,"",err}
 st,err:=root.Lstat(workDir)
 if errors.Is(err,fs.ErrNotExist){err=root.Mkdir(workDir,0700)} else if err==nil && (!st.IsDir()||st.Mode()&os.ModeSymlink!=0){err=fs.ErrInvalid}
 if err!=nil{root.Close();return nil,"",err}
 return root,b,nil
}

func inspect(root *os.Root,p string,old Entry,force bool)(Entry,error){
 if err:=checkPath(root,p);err!=nil{return Entry{},err}
 st,err:=root.Lstat(p)
 if errors.Is(err,fs.ErrNotExist){return Entry{},nil}
 if err!=nil{return Entry{},err}
 localKey:=fileKey(root,p,st)
 if st.IsDir(){return Entry{Kind:"dir",FileKey:localKey},nil}
 if !regularEntry(root,p,st){return Entry{},fs.ErrInvalid}
 if e,ok,err:=placeholderEntry(root,p,st);err!=nil{return Entry{},err}else if ok{e.FileKey=localKey;return e,nil}
 if !force&&old.Kind=="file"&&old.Size==st.Size()&&old.Mtime==st.ModTime().UnixNano()&&old.FileKey==localKey{return old,nil}
 f,err:=root.Open(p);if err!=nil{return Entry{},err};defer f.Close()
 before,err:=f.Stat();if err!=nil{return Entry{},err}
 if !os.SameFile(st,before)||!regularEntry(root,p,before){return Entry{},errChanged}
 h:=blake3.New();n,err:=io.Copy(h,f);if err!=nil{return Entry{},err}
 after,err:=f.Stat();if err!=nil{return Entry{},err}
 current,err:=root.Lstat(p);if err!=nil{return Entry{},err}
 if n!=before.Size()||after.Size()!=n||!before.ModTime().Equal(after.ModTime())||!os.SameFile(before,current)||!after.ModTime().Equal(current.ModTime()){return Entry{},errChanged}
 return Entry{Kind:"file",Hash:hex.EncodeToString(h.Sum(nil)),Size:n,Mtime:after.ModTime().UnixNano(),FileKey:localKey},nil
}
func verifyRoot(root *os.Root)error{
 a,err:=os.Stat(root.Name());if err!=nil{return err}
 b,err:=root.Stat(".");if err!=nil{return err}
 if !a.IsDir()||!os.SameFile(a,b){return fmt.Errorf("workspace root changed or was unmounted")};return nil
}
func scan(root *os.Root,old map[string]Entry,force bool)(map[string]Entry,error){
 if err:=verifyRoot(root);err!=nil{return nil,err}
 out:=map[string]Entry{}
 names:=map[string]string{}
 err:=fs.WalkDir(root.FS(),".",func(p string,d fs.DirEntry,err error)error{
  if err!=nil{return err};if p=="."{return nil}
  if p==workDir {return fs.SkipDir}
  if !validPath(p){return fmt.Errorf("unsupported path %q",p)}
  folded:=strings.ToLower(p);if prev,ok:=names[folded];ok&&prev!=p{return fmt.Errorf("case collision: %s and %s",prev,p)};names[folded]=p
  e,err:=inspect(root,p,old[p],force);if err!=nil{return fmt.Errorf("%s: %w",p,err)};if e.Kind==""{return errChanged};out[p]=e;return nil
 })
 if err==nil{err=verifyRoot(root)};return out,err
}

type Chunk struct { Offset int64; Length int; Hash string }
type Manifest struct { Size int64; Hash string; Chunks []Chunk }
var gear=func()[256]uint64{var t [256]uint64;x:=uint64(0x9e3779b97f4a7c15);for i:=range t{x^=x<<13;x^=x>>7;x^=x<<17;t[i]=x};return t}()
func split(b []byte)int {
 if len(b)<=64<<10{return len(b)}
 var h uint64
 for i:=64<<10;i<len(b);i++ {
  h=(h<<1)+gear[b[i]]
  mask:=uint64((1<<19)-1);if i>=256<<10{mask=(1<<17)-1}
  if h&mask==0{return i+1}
 }
 return len(b)
}
func manifest(r io.Reader)(Manifest,error){
 m:=Manifest{};h:=blake3.New();br:=bufio.NewReaderSize(r,maxChunk)
 for {
  b,err:=br.Peek(maxChunk)
  if err!=nil&&err!=io.EOF{return m,err}
  if len(b)==0{break}
  n:=split(b);m.Chunks=append(m.Chunks,Chunk{m.Size,n,digest(b[:n])})
  h.Write(b[:n]);m.Size+=int64(n)
  if _,err=br.Discard(n);err!=nil{return m,err}
 }
 m.Hash=hex.EncodeToString(h.Sum(nil));return m,nil
}
func (m Manifest) valid()bool{
 if !hashOK(m.Hash)||m.Size<0{return false};var n int64
 for _,c:=range m.Chunks{if c.Offset!=n||c.Length<=0||c.Length>maxChunk||!hashOK(c.Hash)||int64(c.Length)>m.Size-n{return false};n+=int64(c.Length)}
 return n==m.Size
}
func fileManifest(root *os.Root,p,hash string)(Manifest,error){
 if err:=checkPath(root,p);err!=nil{return Manifest{},err};f,err:=root.Open(p);if err!=nil{return Manifest{},err};defer f.Close()
 m,err:=manifest(f);if err==nil&&m.Hash!=hash{err=errChanged};return m,err
}
func canonical(e Entry)[]byte{e.Mtime=0;e.FileKey="";b,_:=json.Marshal(e);return b}
func union(a,b,c map[string]Entry)[]string{
 seen:=map[string]bool{};for _,m:=range []map[string]Entry{a,b,c}{for p:=range m{seen[p]=true}}
 out:=make([]string,0,len(seen));for p:=range seen{out=append(out,p)};sort.Strings(out);return out
}

func localMetadata(root *os.Root,p string,e Entry)Entry{
 if e.Kind==""{return e}
 if st,err:=root.Lstat(p);err==nil{e.FileKey=fileKey(root,p,st);e.Mtime=st.ModTime().UnixNano()}
 return e
}
// Match only unambiguous identities. Hard links and identity collisions fall
// back to independent synchronization operations.
func renamePairs(before,after map[string]Entry,byObject bool)map[string]string{
 type location struct{path string;count int}
 a,b:=map[string]location{},map[string]location{}
 add:=func(dst map[string]location,entries map[string]Entry){
  for p,e:=range entries{if e.Kind!="file"{continue};k:=e.FileKey;if byObject{k=e.ObjectID};if k==""{continue};v:=dst[k];v.path=p;v.count++;dst[k]=v}
 }
 add(a,before);add(b,after)
 out:=map[string]string{}
 for k,x:=range a{y:=b[k];if x.count==1&&y.count==1&&x.path!=y.path&&after[x.path].Kind==""&&before[y.path].Kind==""{out[x.path]=y.path}}
 return out
}
