//go:build windows

package main

import (
 "context"
 "os"
 "path/filepath"
 "testing"
 "unsafe"
 "golang.org/x/sys/windows"
)

func TestCloudABI(t *testing.T){
 if unsafe.Sizeof(uintptr(0))!=8{t.Skip("64-bit ABI")}
 sizes:=[]struct{got,want uintptr}{{unsafe.Sizeof(cfRegistration{}),72},{unsafe.Sizeof(cfPolicies{}),24},{unsafe.Sizeof(cfMetadata{}),48},{unsafe.Sizeof(cfPlaceholder{}),88},{unsafe.Sizeof(cfCallbackInfo{}),152},{unsafe.Sizeof(cfOperation{}),48},{unsafe.Sizeof(cfTransfer{}),40},{unsafe.Offsetof(cfCallbackInfo{}.Identity),88},{unsafe.Offsetof(cfFetch{}.Offset),16}}
 for _,v:=range sizes{if v.got!=v.want{t.Fatalf("Cloud ABI size/offset: got %d want %d",v.got,v.want)}}
}
func TestCloudHydration(t *testing.T){
 if os.Getenv("CLOUDSYNC_CFAPI_TEST")!="1"{t.Skip("requires Windows Cloud Files and NTFS")}
 s,_,url:=fixture(t)
 write(t,s.root.Name(),"cloud.txt",[]byte("hydration test"))
 if err:=s.refresh(true);err!=nil{t.Fatal(err)}
 root:=t.TempDir();c,err:=newClient(root,t.TempDir(),url,testToken,true);if err!=nil{t.Fatal(err)}
 defer func(){c.close();p,_:=windows.UTF16PtrFromString(root);cfUnregister.Call(uintptr(unsafe.Pointer(p)))}()
 if err=c.syncOnce(context.Background(),true);err!=nil{t.Fatal(err)}
 data,err:=os.ReadFile(filepath.Join(root,"cloud.txt"));if err!=nil||string(data)!="hydration test"{t.Fatalf("hydrate %q: %v",data,err)}
 write(t,s.root.Name(),"cloud.txt",[]byte("remote revision"))
 if err=s.refresh(true);err!=nil{t.Fatal(err)}
 pass(t,c);read(t,root,"cloud.txt",[]byte("remote revision"))
 write(t,root,"cloud.txt",[]byte("local revision"))
 pass(t,c);read(t,s.root.Name(),"cloud.txt",[]byte("local revision"))
 h,err:=cloudHandle(c.root,"cloud.txt",windows.GENERIC_READ|windows.GENERIC_WRITE,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE);if err!=nil{t.Fatal(err)}
 v,_,_:=cfPin.Call(uintptr(h),1,0,0);windows.CloseHandle(h);if err=hr(v);err!=nil{t.Fatal(err)}
 write(t,s.root.Name(),"cloud.txt",[]byte("pinned remote revision"))
 if err=s.refresh(true);err!=nil{t.Fatal(err)}
 pass(t,c);read(t,root,"cloud.txt",[]byte("pinned remote revision"))
 h,err=cloudHandle(c.root,"cloud.txt",windows.GENERIC_READ,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE);if err!=nil{t.Fatal(err)}
 _,_,pin,err:=readCloud(h);windows.CloseHandle(h);if err!=nil||pin!=1{t.Fatalf("pin state %d: %v",pin,err)}
 if err=os.Remove(filepath.Join(s.root.Name(),"cloud.txt"));err!=nil{t.Fatal(err)}
 if err=s.refresh(true);err!=nil{t.Fatal(err)}
 pass(t,c);if _,err=os.Stat(filepath.Join(root,"cloud.txt"));!os.IsNotExist(err){t.Fatalf("remote deletion: %v",err)}
}
