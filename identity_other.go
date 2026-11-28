//go:build !unix && !windows
package main
import("io/fs";"os")
func fileKey(root *os.Root,p string,st fs.FileInfo)string{return ""}
