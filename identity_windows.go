//go:build windows
package main
import("fmt";"io/fs";"os";"golang.org/x/sys/windows")
func fileKey(root *os.Root,p string,st fs.FileInfo)string{
 h,err:=cloudHandle(root,p,0x80,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE);if err!=nil{return ""};defer windows.CloseHandle(h)
 var info windows.ByHandleFileInformation;if err=windows.GetFileInformationByHandle(h,&info);err!=nil{return ""}
 return fmt.Sprintf("%x:%08x%08x",info.VolumeSerialNumber,info.FileIndexHigh,info.FileIndexLow)
}
