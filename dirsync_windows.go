//go:build windows

package main

import "os"
// Windows does not expose POSIX directory fsync through os.File.
func syncDirectory(f *os.File)error{return nil}
