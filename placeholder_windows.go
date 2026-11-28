//go:build windows

package main

import (
 "context"
 "encoding/binary"
 "encoding/json"
 "fmt"
 "io"
 "io/fs"
 "log"
 "os"
 "path"
 "path/filepath"
 "runtime"
 "sort"
 "sync"
 "syscall"
 "time"
 "unsafe"

 bolt "go.etcd.io/bbolt"
 "golang.org/x/sys/windows"
)

var (
 cld=windows.NewLazySystemDLL("cldapi.dll")
 cfRegister=cld.NewProc("CfRegisterSyncRoot")
 cfConnect=cld.NewProc("CfConnectSyncRoot")
 cfDisconnect=cld.NewProc("CfDisconnectSyncRoot")
 cfCreate=cld.NewProc("CfCreatePlaceholders")
 cfExecute=cld.NewProc("CfExecute")
 cfInfo=cld.NewProc("CfGetPlaceholderInfo")
 cfState=cld.NewProc("CfGetPlaceholderStateFromAttributeTag")
 cfUpdate=cld.NewProc("CfUpdatePlaceholder")
 cfConvert=cld.NewProc("CfConvertToPlaceholder")
 cfUnregister=cld.NewProc("CfUnregisterSyncRoot")
 cfPin=cld.NewProc("CfSetPinState")
 cfHydrate=cld.NewProc("CfHydratePlaceholder")
 kernel=windows.NewLazySystemDLL("kernel32.dll")
 getTag=kernel.NewProc("GetFileInformationByHandleEx")
 setInfo=kernel.NewProc("SetFileInformationByHandle")
)
type cfRegistration struct{
 Size uint32
 Name,Version *uint16
 RootIdentity unsafe.Pointer
 RootLength uint32
 Identity unsafe.Pointer
 IdentityLength uint32
 Provider windows.GUID
}
type cfPolicies struct{
 Size uint32
 Hydration,HydrationModifier uint16
 Population,PopulationModifier uint16
 InSync,HardLink,Management uint32
}
type cfRegistrationCallback struct{Type uint32;Callback uintptr}
type cfMetadata struct{Creation,Access,Write,Change int64;Attributes uint32;_ uint32;Size int64}
type cfPlaceholder struct{Name *uint16;Metadata cfMetadata;Identity unsafe.Pointer;IdentityLength,Flags uint32;Result int32;USN int64}
type cfCallbackInfo struct{
 Size uint32
 Connection int64
 Context,VolumeGUID,VolumeDOS unsafe.Pointer
 VolumeSerial uint32
 RootFileID int64
 RootIdentity unsafe.Pointer
 RootIdentityLength uint32
 FileID,FileSize int64
 Identity unsafe.Pointer
 IdentityLength uint32
 NormalizedPath unsafe.Pointer
 Transfer int64
 Priority byte
 Correlation,Process unsafe.Pointer
 Request int64
}
type cfFetch struct{Size uint32;_ uint32;Flags uint32;_ uint32;Offset,Length int64}
type cfOperation struct{Size,Type uint32;Connection,Transfer int64;Correlation,Status unsafe.Pointer;Request int64}
type cfTransfer struct{Size uint32;_ uint32;Flags uint32;Completion int32;Buffer unsafe.Pointer;Offset,Length int64}
type cloudIdentity struct{Magic,Path string;Entry Entry}
func hr(v uintptr)error{if int32(v)<0{return fmt.Errorf("Cloud Filter HRESULT 0x%08x",uint32(v))};return nil}
func identity(p string,e Entry)([]byte,error){
 b,err:=json.Marshal(cloudIdentity{"CloudSync1",p,e});if err==nil&&len(b)>4096{err=fmt.Errorf("Cloud Files identity exceeds 4096 bytes")};return b,err
}
func parseIdentity(b []byte)(cloudIdentity,error){
 var id cloudIdentity;err:=json.Unmarshal(b,&id)
 if err!=nil||id.Magic!="CloudSync1"||!validPath(id.Path)||id.Entry.Kind!="file"||!hashOK(id.Entry.Hash)||id.Entry.Size<0{return id,fs.ErrInvalid};return id,nil
}
func filePath(root *os.Root,p string)(*uint16,error){
 if err:=checkPath(root,p);err!=nil{return nil,err}
 return windows.UTF16PtrFromString(filepath.Join(root.Name(),filepath.FromSlash(p)))
}
func cloudHandle(root *os.Root,p string,access,share uint32)(windows.Handle,error){
 if err:=checkPath(root,p);err!=nil{return windows.InvalidHandle,err}
 return rawCloudHandle(root,p,access,share)
}
func rawCloudHandle(root *os.Root,p string,access,share uint32)(windows.Handle,error){
 if !validPath(p){return windows.InvalidHandle,fs.ErrInvalid}
 name,err:=windows.UTF16PtrFromString(filepath.Join(root.Name(),filepath.FromSlash(p)));if err!=nil{return windows.InvalidHandle,err}
 return windows.CreateFile(name,access,share,nil,windows.OPEN_EXISTING,0x00200000|0x02000000,0)
}
// Cloud placeholders are reparse points that Go may report as ModeIrregular.
// The Cloud Filter API identifies them without reading or hydrating file data.
func regularEntry(root *os.Root,p string,st fs.FileInfo)bool{
 if st.Mode().IsRegular(){return true}
 if st.Mode()&os.ModeSymlink!=0||st.Mode()&os.ModeIrregular==0{return false}
 h,err:=rawCloudHandle(root,p,0x80,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE);if err!=nil{return false};defer windows.CloseHandle(h)
 yes,err:=isCloud(h);return err==nil&&yes
}
func isCloud(h windows.Handle)(bool,error){
 var data [2]uint32
 v,_,err:=getTag.Call(uintptr(h),9,uintptr(unsafe.Pointer(&data[0])),8);if v==0{return false,err}
 if data[0]&0x400==0{return false,nil}
 if err:=cfState.Find();err!=nil{return false,err}
 v,_,_=cfState.Call(uintptr(data[0]),uintptr(data[1]))
 if uint32(v)==0xffffffff{return false,fs.ErrInvalid};return v&1!=0,nil
}
func readCloud(h windows.Handle)(cloudIdentity,bool,uint32,error){
 var b [8192]byte;var used uint32
 v,_,_:=cfInfo.Call(uintptr(h),0,uintptr(unsafe.Pointer(&b[0])),uintptr(len(b)),uintptr(unsafe.Pointer(&used)))
 if err:=hr(v);err!=nil{return cloudIdentity{},false,0,err}
 n:=binary.LittleEndian.Uint32(b[24:28]);if n==0||n>4096||n+28>used{return cloudIdentity{},false,0,fs.ErrInvalid}
 id,err:=parseIdentity(b[28:28+n]);return id,binary.LittleEndian.Uint32(b[4:8])==1,binary.LittleEndian.Uint32(b[:4]),err
}
func placeholderEntry(root *os.Root,p string,st fs.FileInfo)(Entry,bool,error){
 a,ok:=st.Sys().(*syscall.Win32FileAttributeData)
 if !ok||a.FileAttributes&0x400==0{return Entry{},false,nil}
 h,err:=cloudHandle(root,p,0x80,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE);if err!=nil{return Entry{},false,err};defer windows.CloseHandle(h)
 yes,err:=isCloud(h);if err!=nil{return Entry{},false,err};if !yes{return Entry{},false,fmt.Errorf("unrecognized cloud reparse point: %w",fs.ErrInvalid)}
 id,clean,_,err:=readCloud(h);if err!=nil{return Entry{},false,err}
 if !clean{return Entry{},false,nil}
 if id.Entry.Size!=st.Size(){return Entry{},false,errChanged}
 e:=id.Entry;e.Mtime=st.ModTime().UnixNano();return e,true,nil
}
func startCloud(c *Client)(func(),error){
 if unsafe.Sizeof(uintptr(0))!=8{return nil,fmt.Errorf("Cloud Files requires a 64-bit client")}
 for _,p:=range []*windows.LazyProc{cfRegister,cfConnect,cfDisconnect,cfCreate,cfExecute,cfInfo,cfState,cfUpdate,cfConvert,cfPin,cfHydrate}{if err:=p.Find();err!=nil{return nil,err}}
 root,err:=windows.UTF16PtrFromString(c.root.Name());if err!=nil{return nil,err}
 name,_:=windows.UTF16PtrFromString("CloudSync");version,_:=windows.UTF16PtrFromString("0.1")
 reg:=cfRegistration{Name:name,Version:version,Provider:windows.GUID{Data1:0x1ad49c5d,Data2:0x3a78,Data3:0x441d,Data4:[8]byte{0x94,0x72,0xd1,0xb0,0x83,0x2e,0x72,0x01}}};reg.Size=uint32(unsafe.Sizeof(reg))
 policy:=cfPolicies{Hydration:1,Population:3,InSync:0x0055550f};policy.Size=uint32(unsafe.Sizeof(policy))
 var registered string
 if err=c.store.db.View(func(tx *bolt.Tx)error{registered=string(tx.Bucket(metaB).Get([]byte("cloudRoot")));return nil});err!=nil{return nil,err}
 if registered!=""&&registered!=c.root.Name(){return nil,fmt.Errorf("Cloud Files state belongs to another root")}
 if registered==""{
  v,_,_:=cfRegister.Call(uintptr(unsafe.Pointer(root)),uintptr(unsafe.Pointer(&reg)),uintptr(unsafe.Pointer(&policy)),0)
  runtime.KeepAlive(name);runtime.KeepAlive(version);runtime.KeepAlive(reg);runtime.KeepAlive(policy)
  if err=hr(v);err!=nil{return nil,err}
  if err=c.store.db.Update(func(tx *bolt.Tx)error{return tx.Bucket(metaB).Put([]byte("cloudRoot"),[]byte(c.root.Name()))});err!=nil{cfUnregister.Call(uintptr(unsafe.Pointer(root)));return nil,err}
 }
 var requests sync.Map
 lifetime,cancelAll:=context.WithCancel(context.Background())
 type requestKey struct{Transfer,Request int64}
 fetch:=syscall.NewCallback(func(info *cfCallbackInfo,params *cfFetch)uintptr{
  if info==nil||params==nil||info.Size<uint32(unsafe.Sizeof(cfCallbackInfo{}))||params.Size<uint32(unsafe.Sizeof(cfFetch{})){return 0}
  ctx,cancel:=context.WithTimeout(lifetime,55*time.Second);defer cancel()
  k:=requestKey{info.Transfer,info.Request};requests.Store(k,cancel);defer requests.Delete(k)
  if err:=hydrate(ctx,c,info,params);err!=nil{
   log.Printf("Cloud Files hydration: %v",err)
   n:=params.Length;if n<0{n=info.FileSize-params.Offset};if n>0{_ = transfer(info,params.Offset,n,nil,-1073741823)}
  }
  return 0
 })
 cancel:=syscall.NewCallback(func(info *cfCallbackInfo,params *cfFetch)uintptr{
  if info!=nil&&info.Size>=uint32(unsafe.Sizeof(cfCallbackInfo{})){if v,ok:=requests.Load(requestKey{info.Transfer,info.Request});ok{v.(context.CancelFunc)()}}
  return 0
 })
 callbacks:=[3]cfRegistrationCallback{{0,fetch},{2,cancel},{0xffffffff,0}}
 var connection int64
 v,_,_:=cfConnect.Call(uintptr(unsafe.Pointer(root)),uintptr(unsafe.Pointer(&callbacks[0])),0,0,uintptr(unsafe.Pointer(&connection)))
 runtime.KeepAlive(callbacks);runtime.KeepAlive(root)
 if err=hr(v);err!=nil{cancelAll();return nil,err}
 return func(){cancelAll();cfDisconnect.Call(uintptr(connection))},nil
}
func metadata(e Entry)cfMetadata{
 var stamp int64;if e.Mtime>0{stamp=e.Mtime/100+116444736000000000}
 return cfMetadata{Creation:stamp,Access:stamp,Write:stamp,Change:stamp,Attributes:0x80,Size:e.Size}
}
func createCloud(c *Client,p string,e Entry)error{
 if err:=checkPath(c.root,p);err!=nil{return err}
 parent,err:=windows.UTF16PtrFromString(filepath.Join(c.root.Name(),filepath.FromSlash(path.Dir(p))));if err!=nil{return err}
 name,err:=windows.UTF16PtrFromString(path.Base(p));if err!=nil{return err}
 id,err:=identity(p,e);if err!=nil{return err}
 ph:=cfPlaceholder{Name:name,Metadata:metadata(e),Identity:unsafe.Pointer(&id[0]),IdentityLength:uint32(len(id)),Flags:2}
 var processed uint32
 v,_,_:=cfCreate.Call(uintptr(unsafe.Pointer(parent)),uintptr(unsafe.Pointer(&ph)),1,0,uintptr(unsafe.Pointer(&processed)))
 runtime.KeepAlive(id);runtime.KeepAlive(name);runtime.KeepAlive(parent)
 if err=hr(v);err!=nil{return err};if err=hr(uintptr(uint32(ph.Result)));err!=nil{return err};if processed!=1{return errChanged};return nil
}
func changeCloud(c *Client,p string,old,next Entry)(handled bool,retErr error){
 if old.Kind!="file"{return false,nil}
 h,err:=cloudHandle(c.root,p,windows.GENERIC_READ|windows.GENERIC_WRITE|0x10000,0);if err!=nil{return true,err};defer windows.CloseHandle(h)
 cloud,err:=isCloud(h);if err!=nil||!cloud{return cloud,err}
 id,clean,pin,err:=readCloud(h);if err!=nil{return true,err}
 if !clean{return false,nil};if !equal(id.Entry,old){return true,errChanged}
 if next.Kind==""{
  var remove uint32=1;v,_,err:=setInfo.Call(uintptr(h),4,uintptr(unsafe.Pointer(&remove)),4);if v==0{return true,err};return true,nil
 }
 if next.Kind!="file"{return true,errChanged}
 // Preserve the user's pin preference when a new revision invalidates
 // cached content. The handle is exclusive until the metadata update ends.
 if pin==1{
  v,_,_:=cfPin.Call(uintptr(h),0,0,0);if err=hr(v);err!=nil{return true,err}
  defer func(){
   v,_,_:=cfPin.Call(uintptr(h),1,0,0)
   if e:=hr(v);e!=nil&&retErr==nil{retErr=e}
   if retErr==nil{
    v,_,_:=cfHydrate.Call(uintptr(h),0,^uintptr(0),0,0)
    retErr=hr(v)
   }
  }()
 }
 b,err:=identity(p,next);if err!=nil{return true,err};meta:=metadata(next)
 v,_,_:=cfUpdate.Call(uintptr(h),uintptr(unsafe.Pointer(&meta)),uintptr(unsafe.Pointer(&b[0])),uintptr(len(b)),0,0,7,0,0)
 runtime.KeepAlive(b);return true,hr(v)
}
func markCloud(c *Client,p string,e Entry)error{
 h,err:=cloudHandle(c.root,p,windows.GENERIC_READ|windows.GENERIC_WRITE,0);if err!=nil{return err}
 cloud,err:=isCloud(h);if err!=nil{windows.CloseHandle(h);return err}
 if cloud{
  id,clean,_,err:=readCloud(h);if err!=nil{windows.CloseHandle(h);return err}
  if clean&&equal(id.Entry,e)&&id.Path==p{windows.CloseHandle(h);return nil}
  if clean&&equal(id.Entry,e){
   b,err:=identity(p,e);if err!=nil{windows.CloseHandle(h);return err}
   v,_,_:=cfUpdate.Call(uintptr(h),0,uintptr(unsafe.Pointer(&b[0])),uintptr(len(b)),0,0,3,0,0)
   runtime.KeepAlive(b);windows.CloseHandle(h);return hr(v)
  }
 }
 // Read the exact exclusive handle that will be marked as synchronized.
 f:=os.NewFile(uintptr(h),p);if f==nil{windows.CloseHandle(h);return fs.ErrInvalid};defer f.Close()
 m,err:=manifest(f);if err!=nil{return err};if m.Hash!=e.Hash||m.Size!=e.Size{return errChanged}
 b,err:=identity(p,e);if err!=nil{return err}
 var v uintptr
 if cloud{v,_,_=cfUpdate.Call(uintptr(h),0,uintptr(unsafe.Pointer(&b[0])),uintptr(len(b)),0,0,2,0,0)}else{v,_,_=cfConvert.Call(uintptr(h),uintptr(unsafe.Pointer(&b[0])),uintptr(len(b)),1,0,0)}
 runtime.KeepAlive(b);return hr(v)
}
func transfer(i *cfCallbackInfo,off,n int64,b []byte,status int32)error{
 op:=cfOperation{Type:0,Connection:i.Connection,Transfer:i.Transfer,Correlation:i.Correlation,Request:i.Request}
 op.Size=uint32(unsafe.Sizeof(op))
 data:=cfTransfer{Completion:status,Offset:off,Length:n};data.Size=uint32(unsafe.Sizeof(data));if len(b)>0{data.Buffer=unsafe.Pointer(&b[0])}
 v,_,_:=cfExecute.Call(uintptr(unsafe.Pointer(&op)),uintptr(unsafe.Pointer(&data)));runtime.KeepAlive(b);return hr(v)
}
func hydrate(ctx context.Context,c *Client,i *cfCallbackInfo,p *cfFetch)error{
 if i.Identity==nil||i.IdentityLength==0||i.IdentityLength>4096{return fs.ErrInvalid}
 id,err:=parseIdentity(unsafe.Slice((*byte)(i.Identity),int(i.IdentityLength)));if err!=nil{return err}
 e:=id.Entry;if e.Size!=i.FileSize||p.Offset<0||p.Offset>e.Size{return fs.ErrInvalid}
 end:=e.Size
 if p.Length>=0&&p.Length<=e.Size-p.Offset{end=p.Offset+p.Length}
 if end<=p.Offset{return nil}
 start:=p.Offset&^int64(4095);if end<e.Size{end=(end+4095)&^int64(4095);if end>e.Size{end=e.Size}}
 m,err:=c.remoteManifest(ctx,id.Path,e);if err!=nil{return err}
 for start<end{
  stop:=min(start+4<<20,end);buf:=make([]byte,stop-start)
  first:=sort.Search(len(m.Chunks),func(j int)bool{return m.Chunks[j].Offset+int64(m.Chunks[j].Length)>start})
  last:=sort.Search(len(m.Chunks),func(j int)bool{return m.Chunks[j].Offset>=stop})
  if first>=last{return errChanged}
  endChunk:=m.Chunks[last-1]
  body,err:=c.rangeRead(ctx,id.Path,e,m.Chunks[first].Offset,endChunk.Offset+int64(endChunk.Length)-1);if err!=nil{return err}
  chunkData:=make([]byte,maxChunk)
  for _,b:=range m.Chunks[first:last]{
   data:=chunkData[:b.Length];_,err=io.ReadFull(body,data);if err!=nil{body.Close();return err}
   if digest(data)!=b.Hash{body.Close();return errChanged}
   finish:=b.Offset+int64(b.Length);a,z:=max(start,b.Offset),min(stop,finish);copy(buf[a-start:z-start],data[a-b.Offset:z-b.Offset])
  }
  body.Close()
  if err=transfer(i,start,stop-start,buf,0);err!=nil{return err};start=stop
 }
 return nil
}
