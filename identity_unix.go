//go:build unix
package main
import("fmt";"io/fs";"os";"syscall")
func fileKey(root *os.Root,p string,st fs.FileInfo)string{
 a,ok:=st.Sys().(*syscall.Stat_t);if !ok||a.Ino==0{return ""}
 return fmt.Sprintf("%x:%x",a.Dev,a.Ino)
}
